//! TSA 本体：設定を読み込み、要求に応答する。
use std::fs;

use anyhow::{Context, Result, bail};
use der::{
    Decode, Encode,
    asn1::{Int, ObjectIdentifier, Uint},
};
use x509_cert::{
    Certificate,
    ext::pkix::{ExtendedKeyUsage, KeyUsage, KeyUsages, name::GeneralName},
};

use crate::{
    asn1::{Accuracy, FailureInfo, PkiStatusInfo, TimeStampResp, TstInfo, status},
    config::{Config, IncludeCerts, PolicyConfig},
    gentime::GenTime,
    oid,
    request::{self, Reject},
    serial::{self, SerialAllocator},
    signer::{Algorithm, DigestAlg, TokenSigner, load_signer_with, verify_signature},
    token::{self, SigningIdentity},
};

/// 1つのポリシー（ポリシー OID ごとの鍵と証明書）。
pub struct Policy {
    /// ポリシー OID（要求の reqPolicy と TSTInfo の policy）
    pub oid: ObjectIdentifier,
    /// このポリシーで署名する鍵と TSA 証明書
    pub identity: SigningIdentity,
    /// TSTInfo の tsa に入れる名前（TSA 証明書の subject）
    pub tsa_name: Option<GeneralName>,
    /// 設定で止めた方式。要求は unacceptedPolicy で拒否する
    pub disabled: bool,
}

/// 設定から作った TSA。ポリシーと採番の状態を持ち、要求ごとに [`Tsa::respond`] で応答を作る。
pub struct Tsa {
    /// 要求に reqPolicy がないときに使うポリシー OID
    pub default_policy: ObjectIdentifier,
    /// 設定のポリシー（OID は重複しない）
    pub policies: Vec<Policy>,
    /// TSTInfo の accuracy（設定の `accuracy_ms` から作る）
    pub accuracy: Accuracy,
    /// 設定で止めた要求のハッシュ
    pub disabled_hashes: Vec<DigestAlg>,
    serial: SerialAllocator,
}

/// 発行結果（記録用）
#[derive(Debug)]
pub struct Issued {
    /// TSTInfo の serialNumber
    pub serial: u128,
    /// TSTInfo の genTime
    pub gen_time: GenTime,
    /// TSTInfo の policy
    pub policy: ObjectIdentifier,
    /// トークンの署名のアルゴリズム
    pub algorithm: Algorithm,
}

impl Tsa {
    /// 設定から作る。HSM の鍵を使うポリシーがあれば HSM を開いてログインする。
    ///
    /// # Errors
    ///
    /// - HSM を開けないとき
    /// - [`Tsa::from_config_with_hsm`] が失敗するとき
    pub fn from_config(cfg: &Config) -> crate::Result<Self> {
        crate::error::with(crate::ErrorKind::Config, || {
            // HSM は使うポリシーがあるときだけ開く（ログインは1回）
            let hsm = match &cfg.hsm {
                Some(h) if cfg.policies.iter().any(|p| p.hsm_key.is_some()) => {
                    Some(crate::hsm::Hsm::open(h)?)
                }
                _ => None,
            };
            Ok(Self::from_config_with_hsm(cfg, hsm.as_ref())?)
        })
    }

    /// 開いてある HSM を使って作る（C_Initialize はプロセスで1回なので、試験などで接続を共有するとき）。
    ///
    /// # Errors
    ///
    /// - ポリシー OID の形式が不正、重複している、または既定のポリシーが policy にないとき
    /// - ポリシーの鍵の設定が不正（鍵のファイルも HSM のラベルもない、または HSM が開かれていない）とき
    /// - 鍵・証明書を読めない、または形式が不正なとき
    /// - TSA 証明書が使えない（アルゴリズム・鍵の一致・EKU・keyUsage・有効期間）、
    ///   または中間 CA・ルートの連なりが不正なとき
    /// - ポリシーの digest が書けない方式で書かれている、または弱すぎるとき
    /// - 採番の状態ファイルを開けないとき（[`SerialAllocator::open`]）
    /// - すべてのポリシーの方式が disabled_algorithms で止められているとき
    pub fn from_config_with_hsm(
        cfg: &Config,
        hsm: Option<&std::sync::Arc<crate::hsm::Hsm>>,
    ) -> crate::Result<Self> {
        crate::error::with(crate::ErrorKind::Config, || {
            let default_policy = parse_oid(&cfg.tsa.default_policy)?;
            let mut policies = Vec::new();
            for p in &cfg.policies {
                let oid = parse_oid(&p.oid)?;
                if policies.iter().any(|x: &Policy| x.oid == oid) {
                    bail!("ポリシー OID が重複しています: {oid}");
                }
                policies.push(load_policy(p, oid, cfg, hsm)?);
            }
            if !policies.iter().any(|p| p.oid == default_policy) {
                bail!("既定のポリシー {default_policy} が policy にありません");
            }
            let ms = cfg.tsa.accuracy_ms;
            let accuracy = Accuracy {
                seconds: (ms >= 1000).then_some(ms / 1000),
                millis: (!ms.is_multiple_of(1000)).then_some((ms % 1000) as u16),
                micros: None,
            };
            let serial = SerialAllocator::open(
                &cfg.serial.state_file,
                &cfg.serial.registry_file,
                cfg.serial.reserve,
            )?;
            if policies.iter().all(|p| p.disabled) {
                bail!("すべてのポリシーの方式が disabled_algorithms で止められています");
            }
            Ok(Self {
                default_policy,
                policies,
                accuracy,
                disabled_hashes: cfg.tsa.disabled_hashes.clone(),
                serial,
            })
        })
    }

    /// 要求（DER）に応答（DER）を返す。失敗も rejection の応答として返す。
    pub fn respond(&mut self, req_der: &[u8]) -> (Vec<u8>, Option<Issued>) {
        match self.issue(req_der) {
            Ok((resp, issued)) => (resp, Some(issued)),
            Err(r) => (rejection(r), None),
        }
    }

    fn issue(&mut self, req_der: &[u8]) -> Result<(Vec<u8>, Issued), Reject> {
        const SYSTEM: Reject = Reject::new(FailureInfo::SystemFailure, "internal error");
        let req = request::parse(req_der)?;
        if self.disabled_hashes.contains(&req.hash) {
            return Err(Reject::new(
                FailureInfo::BadAlg,
                "hash algorithm not accepted",
            ));
        }
        let policy_oid = req.req_policy.unwrap_or(self.default_policy);
        // 止めた方式のポリシーは、ないものと同じに扱う
        let idx = self
            .policies
            .iter()
            .position(|p| p.oid == policy_oid && !p.disabled)
            .ok_or(Reject::new(
                FailureInfo::UnacceptedPolicy,
                "policy not supported",
            ))?;

        // 時刻管理は未対応：OS の時計をそのまま使い、時刻源とのずれの監視、うるう秒での停止、
        // genTime の単調性の保証、timeNotAvailable での拒否はしない（README の「未対応のもの」）
        let gen_time = GenTime::now();
        let policy = &self.policies[idx];
        // 証明書の有効期間の外では発行しない（起動後に期限が切れた場合）
        if let Err(e) = check_validity(&policy.identity.cert, gen_time.datetime()) {
            eprintln!("TSA 証明書が有効ではありません: {e:#}");
            return Err(Reject::new(
                FailureInfo::SystemFailure,
                "TSA certificate not valid",
            ));
        }
        // 通番は、断る理由を確かめ終えてから取る（断るたびに通番が飛ばないように）
        let serial = self.serial.allocate().map_err(|e| {
            eprintln!("採番に失敗しました: {e:#}");
            SYSTEM
        })?;
        let tst = TstInfo {
            version: Int::new(&[1]).expect("valid"),
            policy: policy_oid,
            message_imprint: req.message_imprint,
            serial_number: Uint::new(&serial::to_be_bytes_trimmed(serial)).expect("valid"),
            gen_time,
            accuracy: Some(self.accuracy.clone()),
            ordering: None,
            nonce: req.nonce,
            tsa: policy.tsa_name.clone(),
            extensions: None,
        };
        let token = token::build(&policy.identity, &tst, req.cert_req).map_err(|e| {
            eprintln!("トークンを作れません: {e:#}");
            SYSTEM
        })?;
        let resp = TimeStampResp {
            status: PkiStatusInfo {
                status: status::GRANTED,
                status_string: None,
                fail_info: None,
            },
            time_stamp_token: Some(token),
        };
        let der = resp.to_der().map_err(|_| SYSTEM)?;
        Ok((
            der,
            Issued {
                serial,
                gen_time,
                policy: policy_oid,
                algorithm: policy.identity.signer.algorithm(),
            },
        ))
    }
}

/// 設定の 1 つのポリシーから鍵・TSA 証明書・連なりを読み込み、使えることを確かめる。
/// HSS/LMS の鍵ファイルを、ポリシーの状態ファイル（lms_state）と組で読み込む。
#[cfg(feature = "lms")]
fn load_hss_key_file(p: &PolicyConfig, key: &[u8]) -> Result<Box<dyn TokenSigner>> {
    let state = p
        .lms_state
        .as_deref()
        .context("HSS-LMS の鍵ファイルには lms_state が要ります")?;
    Ok(Box::new(crate::lms::HssSigner::open(
        key,
        state,
        p.lms_reserve.unwrap_or(100),
    )?))
}

#[cfg(not(feature = "lms"))]
fn load_hss_key_file(_: &PolicyConfig, _: &[u8]) -> Result<Box<dyn TokenSigner>> {
    bail!("HSS-LMS で署名するには `lms` feature を有効にしてビルドしてください")
}

/// XMSS の鍵ファイルを、ポリシーの状態ファイル（xmss_state）と組で読み込む。
#[cfg(feature = "xmss")]
fn load_xmss_key_file(p: &PolicyConfig, key: &[u8]) -> Result<Box<dyn TokenSigner>> {
    let state = p
        .xmss_state
        .as_deref()
        .context("XMSS の鍵ファイルには xmss_state が要ります")?;
    let signer = crate::xmss::XmssSigner::open(key, state, p.xmss_reserve.unwrap_or(100))?;
    anyhow::ensure!(
        signer.algorithm() == p.algorithm,
        "秘密鍵のアルゴリズム（{}）が設定（{}）と一致しません",
        signer.algorithm().name(),
        p.algorithm.name()
    );
    Ok(Box::new(signer))
}

#[cfg(not(feature = "xmss"))]
fn load_xmss_key_file(_: &PolicyConfig, _: &[u8]) -> Result<Box<dyn TokenSigner>> {
    bail!("XMSS で署名するには `xmss` feature を有効にしてビルドしてください")
}

fn load_policy(
    p: &PolicyConfig,
    oid: ObjectIdentifier,
    cfg: &Config,
    hsm: Option<&std::sync::Arc<crate::hsm::Hsm>>,
) -> Result<Policy> {
    let signer: Box<dyn TokenSigner> = match (&p.key, &p.hsm_key, hsm) {
        (Some(path), _, _) => {
            let key = zeroize::Zeroizing::new(
                fs::read(path)
                    .with_context(|| format!("秘密鍵を読めません: {}", path.display()))?,
            );
            if p.algorithm == Algorithm::HssLms {
                load_hss_key_file(p, &key)?
            } else if matches!(p.algorithm, Algorithm::Xmss | Algorithm::XmssMt) {
                load_xmss_key_file(p, &key)?
            } else {
                load_signer_with(p.algorithm, &key, cfg.tsa.slh_dsa_double_sign)?
            }
        }
        (None, Some(label), Some(hsm)) => crate::hsm::load_token_signer(
            hsm,
            p.algorithm,
            label,
            p.hsm_composite.unwrap_or_default(),
        )?,
        _ => bail!("ポリシー {oid} の鍵の設定が不正です"),
    };
    let cert_der =
        fs::read(&p.cert).with_context(|| format!("証明書を読めません: {}", p.cert.display()))?;
    let cert = Certificate::from_der(&cert_der)
        .with_context(|| format!("証明書の形式が不正です: {}", p.cert.display()))?;
    check_tsa_cert(&cert, p.algorithm, &signer.public_key())
        .with_context(|| format!("TSA 証明書を使えません: {}", p.cert.display()))?;
    check_validity(&cert, time::OffsetDateTime::now_utc())
        .with_context(|| format!("TSA 証明書を使えません: {}", p.cert.display()))?;
    let read_cert = |c: &std::path::Path| -> Result<Certificate> {
        let d = fs::read(c).with_context(|| format!("証明書を読めません: {}", c.display()))?;
        Certificate::from_der(&d)
            .with_context(|| format!("証明書の形式が不正です: {}", c.display()))
    };
    let chain = p
        .chain
        .iter()
        .map(|c| read_cert(c))
        .collect::<Result<Vec<_>>>()?;
    let root = p.root.as_deref().map(read_cert).transpose()?;
    check_chain(&cert, &chain, root.as_ref())
        .with_context(|| format!("ポリシー {oid} の証明書の連なりが不正です"))?;
    let digest = match p.algorithm {
        // XMSS の digestAlgorithm は鍵の木のハッシュ（CMS での規格がないので、RFC 9708 の HSS/LMS と同じ考え方）
        Algorithm::Xmss | Algorithm::XmssMt if p.digest.is_none() => {
            crate::xmss::cms_digest(p.algorithm == Algorithm::XmssMt, &signer.public_key())?
        }
        _ => policy_digest(p, oid)?,
    };
    let extra_certs = match p.include_certs {
        IncludeCerts::Tsa => vec![],
        IncludeCerts::Chain => chain,
        IncludeCerts::Root => chain.into_iter().chain(root).collect(),
    };
    let tsa_name = p
        .tsa_name
        .then(|| GeneralName::DirectoryName(cert.tbs_certificate().subject().clone()));
    Ok(Policy {
        oid,
        tsa_name,
        disabled: cfg.tsa.disabled_algorithms.contains(&p.algorithm),
        identity: SigningIdentity {
            signer,
            cert,
            cert_der,
            digest,
            extra_certs,
        },
    })
}

/// ポリシーの署名属性のハッシュ（digestAlgorithm）を決める。書けるのは ML-DSA のときだけで、強さも確かめる
fn policy_digest(p: &PolicyConfig, oid: ObjectIdentifier) -> Result<DigestAlg> {
    let Some(d) = p.digest else {
        return Ok(p.algorithm.digest_algorithm());
    };
    if !matches!(
        p.algorithm,
        Algorithm::MlDsa44 | Algorithm::MlDsa65 | Algorithm::MlDsa87
    ) {
        bail!(
            "ポリシー {oid} の digest は ML-DSA のときだけ書けます（{} は決まっています）",
            p.algorithm.name()
        );
    }
    if d.output_len() < p.algorithm.min_digest_len() {
        bail!(
            "ポリシー {oid} の digest（{}）は {} には弱すぎます（RFC 9882 3.3 節）",
            d.name(),
            p.algorithm.name()
        );
    }
    Ok(d)
}

/// 拒否の応答（status が rejection で、statusString と failInfo を入れたもの）を DER で作る。
///
/// # Panics
///
/// 起こりえない：statusString は短い固定の文で、DER に符号化できない長さや値にならないため。
pub fn rejection(r: Reject) -> Vec<u8> {
    let resp = TimeStampResp {
        status: PkiStatusInfo {
            status: status::REJECTION,
            status_string: Some(vec![r.message.to_string()]),
            fail_info: Some(r.fail.to_bit_string()),
        },
        time_stamp_token: None,
    };
    resp.to_der().expect("rejection encodes")
}

fn parse_oid(s: &str) -> Result<ObjectIdentifier> {
    ObjectIdentifier::new(s).with_context(|| format!("OID の形式が不正です: {s}"))
}

/// TSA 証明書 → 中間 CA（`chain` の順）→ ルートの連なりを確かめる。各証明書の発行者名が次の証明書の主体者名と
/// 一致し、署名を次の証明書の公開鍵で検証できること（pqctsa が扱える署名方式のとき）。ルートは自己署名であること。
///
/// # Errors
///
/// - ある証明書の発行者名が次の証明書の主体者名と一致しないとき
/// - 署名のアルゴリズムが発行者の鍵と一致しない、または署名を検証できないとき
/// - ルートが自己署名でない、またはその自己署名を検証できないとき
pub fn check_chain(
    tsa: &Certificate,
    chain: &[Certificate],
    root: Option<&Certificate>,
) -> crate::Result<()> {
    crate::error::with_fixed(crate::ErrorKind::Certificate, || {
        let mut path: Vec<&Certificate> = std::iter::once(tsa).chain(chain).collect();
        if let Some(r) = root {
            path.push(r);
        }
        let subject = |c: &Certificate| c.tbs_certificate().subject().to_string();
        for w in path.windows(2) {
            let (child, parent) = (w[0], w[1]);
            if child.tbs_certificate().issuer() != parent.tbs_certificate().subject() {
                bail!(
                    "{} の発行者名が次の証明書 {} と一致しません（chain は TSA 証明書の発行元から順に並べてください）",
                    subject(child),
                    subject(parent)
                );
            }
            verify_cert_signature(child, parent).with_context(|| {
                format!(
                    "{} の署名を {} で検証できません",
                    subject(child),
                    subject(parent)
                )
            })?;
        }
        if let Some(r) = root {
            if r.tbs_certificate().issuer() != r.tbs_certificate().subject() {
                bail!("root の証明書 {} が自己署名ではありません", subject(r));
            }
            verify_cert_signature(r, r).with_context(|| {
                format!("root の証明書 {} の自己署名を検証できません", subject(r))
            })?;
        }
        Ok(())
    })
}

/// 証明書の署名を発行者の公開鍵で検証する。pqctsa が扱えない署名方式（RSA・ECDSA の CA など）は名前の照合だけにする
fn verify_cert_signature(child: &Certificate, parent: &Certificate) -> Result<()> {
    let Some(alg) = Algorithm::from_oid(&child.signature_algorithm().oid) else {
        return Ok(());
    };
    let pk = parent.tbs_certificate().subject_public_key_info();
    if pk.algorithm.oid != alg.oid() {
        bail!(
            "署名のアルゴリズム（{}）が発行者の鍵と一致しません",
            alg.name()
        );
    }
    Ok(verify_signature(
        alg,
        pk.subject_public_key.raw_bytes(),
        &crate::rawcert::tbs_der(child)?,
        child.signature().raw_bytes(),
    )?)
}

/// TSA 証明書の確認：アルゴリズム、鍵の一致、EKU が timeStamping だけでクリティカル（RFC 3161 §2.3）、
/// keyUsage が digitalSignature だけ。
///
/// # Errors
///
/// - 公開鍵のアルゴリズムが `alg` と違う、または parameters があるとき
/// - 証明書の公開鍵が `public_key` と一致しないとき
/// - 拡張鍵用途・鍵用途が上の条件を満たさないとき（[`check_timestamping_eku`]・[`check_key_usage`]）
pub fn check_tsa_cert(cert: &Certificate, alg: Algorithm, public_key: &[u8]) -> crate::Result<()> {
    crate::error::with(crate::ErrorKind::Certificate, || {
        let tbs = cert.tbs_certificate();
        let spki = tbs.subject_public_key_info();
        if spki.algorithm.oid != alg.oid() {
            bail!(
                "証明書の公開鍵のアルゴリズムが設定（{}）と一致しません",
                alg.name()
            );
        }
        if spki.algorithm.parameters.is_some() {
            bail!("証明書の公開鍵のアルゴリズムに parameters があります");
        }
        if spki.subject_public_key.raw_bytes() != public_key {
            bail!("秘密鍵と証明書の公開鍵が一致しません");
        }
        check_timestamping_eku(cert)?;
        Ok(check_key_usage(cert)?)
    })
}

/// 鍵用途（keyUsage）が digitalSignature だけであること
///
/// # Errors
///
/// - keyUsage の拡張が壊れている、ない、または digitalSignature 以外のビットがあるとき
pub fn check_key_usage(cert: &Certificate) -> crate::Result<()> {
    crate::error::with(crate::ErrorKind::Certificate, || {
        match cert.tbs_certificate().get_extension::<KeyUsage>()? {
            Some((_, ku)) if ku.0 == KeyUsages::DigitalSignature => Ok(()),
            Some(_) => bail!("鍵用途（keyUsage）が digitalSignature だけではありません"),
            None => bail!("鍵用途（keyUsage）がありません（digitalSignature だけにしてください）"),
        }
    })
}

/// 拡張鍵用途が timeStamping だけで、クリティカルであること（RFC 3161 §2.3）
///
/// # Errors
///
/// - 拡張鍵用途の拡張が壊れている、ない、クリティカルでない、または timeStamping 以外を含むとき
pub fn check_timestamping_eku(cert: &Certificate) -> crate::Result<()> {
    crate::error::with(crate::ErrorKind::Certificate, || {
        match cert.tbs_certificate().get_extension::<ExtendedKeyUsage>()? {
            Some((true, eku)) if eku.0 == [oid::KP_TIME_STAMPING] => Ok(()),
            Some((false, _)) => bail!("拡張鍵用途がクリティカルではありません"),
            Some(_) => bail!("拡張鍵用途が timeStamping だけではありません"),
            None => bail!("拡張鍵用途（timeStamping）がありません"),
        }
    })
}

/// 時刻 `at` が証明書の有効期間（notBefore 以上 notAfter 以下）に入っていること
///
/// # Errors
///
/// - `at` が notBefore より前、または notAfter より後のとき
pub fn check_validity(cert: &Certificate, at: time::OffsetDateTime) -> crate::Result<()> {
    crate::error::with(crate::ErrorKind::Certificate, || {
        let v = cert.tbs_certificate().validity();
        let t = i128::from(at.unix_timestamp());
        let nb = i128::from(v.not_before.to_unix_duration().as_secs());
        let na = i128::from(v.not_after.to_unix_duration().as_secs());
        if t < nb {
            bail!(
                "{} の有効期間（{} から）より前です",
                cert.tbs_certificate().subject(),
                v.not_before
            );
        }
        if t > na {
            bail!(
                "{} の有効期間（{} まで）を過ぎています",
                cert.tbs_certificate().subject(),
                v.not_after
            );
        }
        Ok(())
    })
}
