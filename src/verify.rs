//! 発行したトークンの検証。
//!
//! 署名、署名属性（contentType・messageDigest・signingCertificateV2・CMSAlgorithmProtection）、
//! 要求との対応（messageImprint・nonce・ポリシー）を確かめる。
//! 署名者の証明書は、EKU（timeStamping だけでクリティカル）と、genTime が有効期間に入っていることを常に確かめる。
//! TSTInfo に tsa（TSA 名）があれば、署名者の証明書の名前と一致することも確かめる。
//! 信頼点への結びつけ（どちらかを指定したときだけ。指定しなければ `Verified::trusted` が false）：
//! - `VerifyOptions::trust_anchors`：署名者の証明書から信頼点までのチェーンを作り、各証明書の署名・CA であること・
//!   genTime での有効期間を確かめる（pqctsa が扱える署名方式の CA に限る）。`VerifyOptions::crls` を渡すと、
//!   チェーンの各証明書の失効も CRL で確かめる（src/crl.rs）
//! - `extra_cert`（CLI の `--cert`）：署名者の証明書がこの証明書そのものであること（トークンの中の証明書より優先）
use anyhow::{Context, Result, anyhow, bail, ensure};
use cms::{
    cert::CertificateChoices,
    content_info::ContentInfo,
    signed_data::{SignedAttributes, SignedData, SignerIdentifier, SignerInfo},
};
use der::{Decode, Encode, asn1::OctetString};
use x509_cert::{
    Certificate,
    crl::CertificateList,
    ext::pkix::{BasicConstraints, KeyUsage, KeyUsages, SubjectAltName, name::GeneralName},
};

use crate::{
    asn1::{
        CmsAlgorithmProtection, FailureInfo, SigningCertificateV2, TimeStampReq, TimeStampResp,
        TstInfo, status,
    },
    error::{ErrorKind, KindExt, fail},
    oid,
    signer::{Algorithm, DigestAlg, verify_signature},
    tsa::{check_timestamping_eku, check_validity},
};

/// 検証の結果
#[derive(Debug)]
pub struct Verified {
    /// トークンの TSTInfo
    pub tst: TstInfo,
    /// SignerInfo の署名アルゴリズム
    pub algorithm: Algorithm,
    /// 署名者の証明書（トークンの中のもの、または `extra_cert`）
    pub signer_cert: Certificate,
    /// トークン（ContentInfo）の DER の長さ（バイト）
    pub token_len: usize,
    /// 受け入れたが注意が要る点（CMSAlgorithmProtection がない、など）
    pub warnings: Vec<String>,
    /// 署名者の証明書を信頼点（`trust_anchors` か `extra_cert`）に結びつけられたか
    pub trusted: bool,
    /// チェーンの失効を CRL で確かめたか（`VerifyOptions::crls` を渡したとき）
    pub revocation_checked: bool,
}

/// 検証の厳しさと信頼点
#[derive(Clone, Debug, Default)]
pub struct VerifyOptions {
    /// CMSAlgorithmProtection（RFC 6211）がないトークンを拒否する。既定は警告にとどめる
    /// （RFC 9882・9814・10082 では SHOULD。自分の TSA のトークンを検証するときは、拒否する設定を勧める）
    pub require_cms_algorithm_protection: bool,
    /// 信頼点（ルート CA など）。空でなければ、署名者の証明書からここまでのチェーンを確かめる
    pub trust_anchors: Vec<Certificate>,
    /// チェーンを作るときに使う中間 CA の証明書（トークンの中の証明書に加えて）
    pub intermediates: Vec<Certificate>,
    /// 失効を確かめる CRL。空でなければ、チェーンの各証明書（信頼点を除く）について発行者の CRL が要る。
    /// `trust_anchors` が要る
    pub crls: Vec<CertificateList>,
    /// CRL が新しいかを判断する時刻（既定は今）
    pub at: Option<time::OffsetDateTime>,
}

/// チェーンの長さの上限（署名者を除く）
const MAX_CHAIN: usize = 8;

/// 応答（TimeStampResp）を検証する（既定の厳しさ）。
///
/// # Errors
///
/// - [`verify_response_with`] と同じ
pub fn verify_response(
    resp_der: &[u8],
    extra_cert: Option<&Certificate>,
) -> crate::Result<Verified> {
    verify_response_with(resp_der, extra_cert, &VerifyOptions::default())
}

/// 応答（TimeStampResp）を、厳しさを指定して検証する。
///
/// # Errors
///
/// - 応答が TimeStampResp の DER として正しくないとき
/// - status が granted・grantedWithMods でない（発行が拒否されている）とき
/// - 応答にトークンがないとき
/// - トークンの検証に失敗したとき（[`verify_token_with`]）
pub fn verify_response_with(
    resp_der: &[u8],
    extra_cert: Option<&Certificate>,
    opts: &VerifyOptions,
) -> crate::Result<Verified> {
    crate::error::with(ErrorKind::Format, || {
        let resp = TimeStampResp::from_der(resp_der).context("応答の形式が不正です")?;
        let st = &resp.status;
        if st.status != status::GRANTED && st.status != status::GRANTED_WITH_MODS {
            let fails = st
                .fail_info
                .as_ref()
                .map_or_default(FailureInfo::from_bit_string);
            return Err(fail(
                ErrorKind::Rejected,
                format!(
                    "発行が拒否されています（status={}, failInfo={:?}, statusString={:?}）",
                    st.status, fails, st.status_string
                ),
            ));
        }
        let token = resp
            .time_stamp_token
            .context("応答にトークンがありません")?;
        Ok(verify_token_with(&token, extra_cert, opts)?)
    })
}

/// 入力（DER）がトークン（ContentInfo）だけのものかを決める。
///
/// `token_in` が true（CLI の `--token_in`。openssl と同じ）ならトークンとして読めることだけを確かめる。
/// false なら形で見分ける：応答（TimeStampResp）は SEQUENCE（PKIStatusInfo）で、トークンは OID（contentType）で
/// 始まるので、両方として読めることはない。
///
/// # Errors
///
/// - `token_in` が true で、トークンとして読めないとき
/// - `token_in` が false で、応答としてもトークンとしても読めないとき
pub fn input_is_token(der_bytes: &[u8], token_in: bool) -> crate::Result<bool> {
    crate::error::with(ErrorKind::Format, || {
        if token_in {
            ContentInfo::from_der(der_bytes)
                .context("トークン（TimeStampToken）の形式が不正です（--token_in を外すと応答としても読みます）")?;
            return Ok(true);
        }
        if TimeStampResp::from_der(der_bytes).is_ok() {
            return Ok(false);
        }
        ContentInfo::from_der(der_bytes)
            .context("応答（TimeStampResp）でもトークン（TimeStampToken）でもありません")?;
        Ok(true)
    })
}

/// トークン（ContentInfo）を検証する（既定の厳しさ）。
///
/// # Errors
///
/// - [`verify_token_with`] と同じ
pub fn verify_token(
    token: &ContentInfo,
    extra_cert: Option<&Certificate>,
) -> crate::Result<Verified> {
    verify_token_with(token, extra_cert, &VerifyOptions::default())
}

/// トークン（ContentInfo）を、厳しさを指定して検証する。
///
/// # Errors
///
/// - トークンの形式が不正なとき（SignedData でない、eContentType が TSTInfo でない、TSTInfo が読めない、
///   version が 1 でない、署名者がちょうど1つでない、など）
/// - 署名アルゴリズム・ハッシュに対応していない、parameters がある、または digestAlgorithm が弱すぎるとき
/// - 署名者の証明書が見つからない、または `extra_cert` と一致しないとき
/// - 署名者の証明書の EKU が不正、genTime に有効でない、または TSTInfo の tsa と名前が一致しないとき
/// - 署名属性が不正なとき（contentType・messageDigest・signingCertificateV2 の不一致、
///   CMSAlgorithmProtection の不一致、または `require_cms_algorithm_protection` でそれがないとき、DER の順でないとき）
/// - 証明書の鍵のアルゴリズムが署名と一致しない、または署名を検証できないとき
/// - `trust_anchors` を指定して信頼点までのチェーンを検証できない、`crls` で失効を確かめられない、
///   または `trust_anchors` なしで `crls` を指定したとき
pub fn verify_token_with(
    token: &ContentInfo,
    extra_cert: Option<&Certificate>,
    opts: &VerifyOptions,
) -> crate::Result<Verified> {
    crate::error::with(ErrorKind::Format, || {
        let mut warnings = Vec::new();
        let (sd, econtent, tst) = open_token(token)?;
        let token_len = token.to_der()?.len();

        let signers: Vec<_> = sd.signer_infos.0.iter().collect();
        ensure!(signers.len() == 1, "署名者がちょうど 1 つではありません");
        let si = signers[0];
        let (algorithm, digest_alg) = signer_algorithms(si).kind(ErrorKind::Algorithm)?;

        let token_certs: Vec<Certificate> = sd
            .certificates
            .iter()
            .flat_map(|cs| cs.0.iter())
            .filter_map(|c| match c {
                CertificateChoices::Certificate(c) => Some(c.clone()),
                CertificateChoices::Other(_) => None,
            })
            .collect();
        let cert = signer_cert(si, &token_certs, extra_cert).kind(ErrorKind::Certificate)?;
        // 署名者の証明書：EKU と、genTime での有効期間（RFC 3161 §2.3、RFC 5280）
        check_timestamping_eku(&cert).context("署名者の証明書を TSA に使えません")?;
        check_key_profile(&cert, false)
            .kind(ErrorKind::Certificate)
            .context("署名者の証明書を TSA に使えません")?;
        check_validity(&cert, tst.gen_time.datetime())
            .context("genTime に署名者の証明書が有効ではありません")?;
        check_tsa_name(&tst, &cert)?;

        let attrs = check_signed_attrs(si, digest_alg, &econtent, &cert, opts, &mut warnings)
            .kind(ErrorKind::Signature)?;

        // 署名は受け取った SignedAttributes のバイト列（タグを SET に替えたもの）で確かめる。
        // der クレートは SET OF を読むときに並べ替えるので、並べ替えた後のものと一致しなければ DER ではない（RFC 5652 §5.3 の MUST）
        let raw_attrs = raw_signed_attrs(&token.content.to_der()?)?;
        ensure!(
            raw_attrs == attrs.to_der()?,
            "署名属性が DER の順に並んでいません（RFC 5652 5.3 節）"
        );
        let spki = cert.tbs_certificate().subject_public_key_info();
        if spki.algorithm.oid != algorithm.oid() {
            return Err(fail(
                ErrorKind::Certificate,
                "証明書の鍵のアルゴリズムが署名と一致しません",
            ));
        }
        verify_signature(
            algorithm,
            spki.subject_public_key.raw_bytes(),
            &raw_attrs,
            si.signature.as_bytes(),
        )?;

        let (trusted, revocation_checked) =
            anchor(&cert, &token_certs, &tst, extra_cert, opts, &mut warnings)?;
        Ok(Verified {
            tst,
            algorithm,
            signer_cert: cert,
            token_len,
            warnings,
            trusted,
            revocation_checked,
        })
    })
}

/// トークンを開き、SignedData・eContent（TSTInfo の DER）・TSTInfo を取り出す。
fn open_token(token: &ContentInfo) -> Result<(SignedData, OctetString, TstInfo)> {
    ensure!(
        token.content_type == oid::ID_SIGNED_DATA,
        "トークンが SignedData ではありません"
    );
    let sd: SignedData = token
        .content
        .decode_as()
        .context("SignedData の形式が不正です")?;
    ensure!(
        sd.encap_content_info.econtent_type == oid::ID_CT_TST_INFO,
        "eContentType が TSTInfo ではありません"
    );
    let econtent: OctetString = sd
        .encap_content_info
        .econtent
        .as_ref()
        .context("eContent がありません")?
        .decode_as()
        .context("eContent の形式が不正です")?;
    let tst = TstInfo::from_der(econtent.as_bytes()).context("TSTInfo の形式が不正です")?;
    ensure!(
        tst.version.as_bytes() == [1],
        "TSTInfo の version が 1 ではありません"
    );
    Ok((sd, econtent, tst))
}

/// SignerInfo の署名アルゴリズムとダイジェストを読み、組み合わせの強さを確かめる。
fn signer_algorithms(si: &SignerInfo) -> Result<(Algorithm, DigestAlg)> {
    let algorithm = Algorithm::from_oid(&si.signature_algorithm.oid).ok_or_else(|| {
        anyhow!(
            "対応していない署名アルゴリズムです: {}",
            si.signature_algorithm.oid
        )
    })?;
    ensure!(
        si.signature_algorithm.parameters.is_none(),
        "署名アルゴリズムに parameters があります"
    );
    let digest_alg = DigestAlg::from_oid(&si.digest_alg.oid)
        .ok_or_else(|| anyhow!("対応していないハッシュです: {}", si.digest_alg.oid))?;
    // SHA-2 の parameters は省略と NULL のどちらも受け入れる（RFC 5754 2 章）。ほかのハッシュは省略だけ
    // （SHAKE は RFC 8702）。署名アルゴリズムの parameters（上で省略を求める）とは別の決まり
    let null_ok = matches!(
        digest_alg,
        DigestAlg::Sha256 | DigestAlg::Sha384 | DigestAlg::Sha512
    );
    ensure!(
        si.digest_alg.parameters.as_ref().is_none_or(|p| null_ok
            && der::Tagged::tag(p) == der::Tag::Null
            && p.value().is_empty()),
        "digestAlgorithm に parameters があります"
    );
    // digestAlgorithm の強さ（署名属性があるとき。pqctsa のトークンは必ず署名属性を持つ）
    // - HSS/LMS：木のハッシュと同じでなければならない（RFC 9708 5 章の MUST。対応する木のハッシュは SHA-256 だけ）
    // - コンポジット：PH と同じでなければならない（RFC 10082 の MUST）
    // - ML-DSA：パラメータセットの強さ λ に対し、出力が 2λ ビット以上（RFC 9882 3.3 節の表 1。検証側の拒否は MAY だが拒否する）
    // - SLH-DSA：木のハッシュの 2 倍以上の出力（RFC 9814 4 章の MUST）
    if algorithm == Algorithm::HssLms {
        ensure!(
            digest_alg == algorithm.digest_algorithm(),
            "digestAlgorithm（{}）が HSS/LMS の木のハッシュ（{}）と一致しません（RFC 9708 5 章）",
            digest_alg.name(),
            algorithm.digest_algorithm().name()
        );
    } else if algorithm.composite().is_some() {
        ensure!(
            digest_alg == algorithm.digest_algorithm(),
            "digestAlgorithm（{}）が {} の PH と一致しません",
            digest_alg.name(),
            algorithm.name()
        );
    } else {
        ensure!(
            digest_alg.output_len() >= algorithm.min_digest_len(),
            "digestAlgorithm（{}）は {} には弱すぎます（{} バイト以上の出力が必要。RFC 9882 / RFC 9814）",
            digest_alg.name(),
            algorithm.name(),
            algorithm.min_digest_len()
        );
    }
    Ok((algorithm, digest_alg))
}

/// 署名者の証明書を探す（`extra_cert` を指定したら、その証明書でなければならない）。
fn signer_cert(
    si: &SignerInfo,
    token_certs: &[Certificate],
    extra_cert: Option<&Certificate>,
) -> Result<Certificate> {
    let is_signer = |c: &Certificate| match &si.sid {
        SignerIdentifier::IssuerAndSerialNumber(isn) => {
            c.tbs_certificate().issuer() == &isn.issuer
                && c.tbs_certificate().serial_number() == &isn.serial_number
        }
        SignerIdentifier::SubjectKeyIdentifier(_) => false,
    };
    let in_token = token_certs.iter().find(|c| is_signer(c));
    match extra_cert {
        Some(pin) => {
            ensure!(
                is_signer(pin),
                "署名者が指定した証明書（--cert）ではありません"
            );
            if let Some(c) = in_token {
                ensure!(
                    crate::rawcert::cert_der(c)? == crate::rawcert::cert_der(pin)?,
                    "トークンの中の署名者の証明書が、指定した証明書（--cert）と異なります"
                );
            }
            Ok(pin.clone())
        }
        None => in_token
            .cloned()
            .context("署名者の証明書が見つかりません（--cert で指定できます）"),
    }
}

/// 署名属性（contentType・messageDigest・CMSAlgorithmProtection・signingCertificateV2）を確かめ、
/// 署名属性を返す。
fn check_signed_attrs<'a>(
    si: &'a SignerInfo,
    digest_alg: DigestAlg,
    econtent: &OctetString,
    cert: &Certificate,
    opts: &VerifyOptions,
    warnings: &mut Vec<String>,
) -> Result<&'a SignedAttributes> {
    let attrs = si.signed_attrs.as_ref().context("署名属性がありません")?;
    let one = |o: der::asn1::ObjectIdentifier| -> Result<der::Any> {
        let found: Vec<_> = attrs.iter().filter(|a| a.oid == o).collect();
        ensure!(
            found.len() == 1,
            "署名属性 {o} がちょうど 1 つではありません"
        );
        let vals: Vec<_> = found[0].values.iter().collect();
        ensure!(
            vals.len() == 1,
            "署名属性 {o} の値がちょうど 1 つではありません"
        );
        Ok(vals[0].clone())
    };
    let ct: der::asn1::ObjectIdentifier = one(oid::ATTR_CONTENT_TYPE)?.decode_as()?;
    ensure!(
        ct == oid::ID_CT_TST_INFO,
        "contentType 属性が TSTInfo ではありません"
    );
    let md: OctetString = one(oid::ATTR_MESSAGE_DIGEST)?.decode_as()?;
    ensure!(
        md.as_bytes() == digest_alg.digest(econtent.as_bytes()),
        "messageDigest が一致しません"
    );
    // CMSAlgorithmProtection：あれば必ず照合する。ないときは既定では警告にとどめる
    // （SignerInfo のアルゴリズムの差し替えは、署名の検証と上のダイジェストの強さの検査で防ぐ）
    if attrs
        .iter()
        .any(|a| a.oid == oid::ATTR_CMS_ALGORITHM_PROTECTION)
    {
        let cap: CmsAlgorithmProtection = one(oid::ATTR_CMS_ALGORITHM_PROTECTION)?.decode_as()?;
        ensure!(
            cap.digest_algorithm == si.digest_alg
                && cap.signature_algorithm.as_ref() == Some(&si.signature_algorithm),
            "CMSAlgorithmProtection が SignerInfo のアルゴリズムと一致しません"
        );
    } else {
        ensure!(
            !opts.require_cms_algorithm_protection,
            "署名属性に CMSAlgorithmProtection がありません"
        );
        warnings.push(
            "署名属性に CMSAlgorithmProtection がありません（RFC 9882・9814・10082 では SHOULD）"
                .into(),
        );
    }
    let ess: SigningCertificateV2 = one(oid::ATTR_SIGNING_CERTIFICATE_V2)?.decode_as()?;
    check_ess_cert_id(&ess, cert)?;
    Ok(attrs)
}

/// signingCertificateV2 の最初の ESSCertIDv2 が署名者の証明書を指していることを確かめる。
fn check_ess_cert_id(ess: &SigningCertificateV2, cert: &Certificate) -> Result<()> {
    let first = ess.certs.first().context("signingCertificateV2 が空です")?;
    let ess_hash = match &first.hash_algorithm {
        None => DigestAlg::Sha256,
        Some(a) => DigestAlg::from_oid(&a.oid)
            .context("signingCertificateV2 のハッシュに対応していません")?,
    };
    ensure!(
        first.cert_hash.as_bytes() == ess_hash.digest(&crate::rawcert::cert_der(cert)?),
        "signingCertificateV2 が署名者の証明書と一致しません"
    );
    // issuerSerial があれば、署名者の証明書の発行者名と通番に一致しなければならない（RFC 5035 §5.4.1.1）
    if let Some(is) = &first.issuer_serial {
        let tbs = cert.tbs_certificate();
        let issuer_ok = is
            .issuer
            .iter()
            .any(|g| matches!(g, GeneralName::DirectoryName(n) if n == tbs.issuer()));
        ensure!(
            issuer_ok && &is.serial_number == tbs.serial_number(),
            "signingCertificateV2 の issuerSerial が署名者の証明書と一致しません"
        );
    }
    Ok(())
}

/// 署名者の証明書を信頼点に結びつける。（信頼点に結びつけたか, 失効を確かめたか）を返す。
fn anchor(
    cert: &Certificate,
    token_certs: &[Certificate],
    tst: &TstInfo,
    extra_cert: Option<&Certificate>,
    opts: &VerifyOptions,
    warnings: &mut Vec<String>,
) -> Result<(bool, bool)> {
    if !opts.crls.is_empty() && opts.trust_anchors.is_empty() {
        return Err(fail(
            ErrorKind::Config,
            "CRL で失効を確かめるには、信頼する CA（trust_anchors。CLI の --ca）が要ります",
        ));
    }
    let mut revocation_checked = false;
    let trusted = if opts.trust_anchors.is_empty() {
        extra_cert.is_some()
    } else {
        let pool: Vec<Certificate> = token_certs
            .iter()
            .chain(&opts.intermediates)
            .cloned()
            .collect();
        let chain = check_path(cert, &pool, &opts.trust_anchors, tst.gen_time.datetime())
            .set_kind(ErrorKind::Untrusted)
            .context("署名者の証明書を信頼点まで検証できません")?;
        if !opts.crls.is_empty() {
            crate::crl::check_revocation(
                &chain,
                &opts.crls,
                tst.gen_time.datetime(),
                opts.at.unwrap_or_else(time::OffsetDateTime::now_utc),
                warnings,
            )
            .context("失効の確認に失敗しました")?;
            revocation_checked = true;
        }
        true
    };
    if !trusted {
        warnings.push(
            "署名者の証明書を信頼点に結びつけていません（信頼する CA か TSA の証明書を指定してください）"
                .into(),
        );
    }
    Ok((trusted, revocation_checked))
}

/// TSTInfo の tsa があれば、署名者の証明書の subject（directoryName）か subjectAltName のどれかと一致すること
/// （RFC 3161 §2.4.2）。なければ確かめない。
///
/// # Errors
///
/// - subjectAltName の拡張が壊れているとき
/// - tsa がどの名前とも一致しないとき
pub fn check_tsa_name(tst: &TstInfo, cert: &Certificate) -> crate::Result<()> {
    crate::error::with(ErrorKind::Certificate, || {
        let Some(name) = &tst.tsa else {
            return Ok(());
        };
        let tbs = cert.tbs_certificate();
        if matches!(name, GeneralName::DirectoryName(n) if n == tbs.subject()) {
            return Ok(());
        }
        if let Some((_, san)) = tbs.get_extension::<SubjectAltName>()?
            && san.0.contains(name)
        {
            return Ok(());
        }
        bail!("TSTInfo の tsa（TSA 名）が署名者の証明書の名前と一致しません（RFC 3161 2.4.2 節）")
    })
}

/// 署名者の証明書から信頼点までのチェーンを作って確かめる。
/// 各段で発行者名の一致・署名・CA であること（basicConstraints の cA、keyUsage の keyCertSign。CA の keyUsage は必須）・
/// 時刻 `at` での有効期間を確かめる。信頼点の証明書そのもの（バイト列の一致）に着いたら成功。
/// 証明書とその発行者の組を、署名者から信頼点の手前まで返す（失効の確認に使う）。
fn check_path(
    leaf: &Certificate,
    pool: &[Certificate],
    anchors: &[Certificate],
    at: time::OffsetDateTime,
) -> Result<Vec<(Certificate, Certificate)>> {
    let anchor_ders = anchors
        .iter()
        .map(crate::rawcert::cert_der)
        .collect::<der::Result<Vec<_>>>()?;
    let mut cur = leaf.clone();
    let mut chain = Vec::new();
    for _ in 0..=MAX_CHAIN {
        if anchor_ders.contains(&crate::rawcert::cert_der(&cur)?) {
            return Ok(chain);
        }
        let subject = cur.tbs_certificate().subject().to_string();
        ensure!(
            cur.tbs_certificate().issuer() != cur.tbs_certificate().subject(),
            "{subject} は自己署名の証明書ですが、指定した信頼点ではありません"
        );
        let mut last_err = None;
        let mut next = None;
        for cand in anchors.iter().chain(pool) {
            if cand.tbs_certificate().subject() != cur.tbs_certificate().issuer()
                || crate::rawcert::cert_der(cand)? == crate::rawcert::cert_der(&cur)?
            {
                continue;
            }
            match check_issued_by(&cur, cand, at) {
                Ok(()) => {
                    next = Some(cand.clone());
                    break;
                }
                Err(e) => last_err = Some(e),
            }
        }
        let issuer = match (next, last_err) {
            (Some(n), _) => n,
            (None, Some(e)) => return Err(e.context(format!("{subject} の発行者"))),
            (None, None) => bail!(
                "{subject} の発行者（{}）の証明書が見つかりません",
                cur.tbs_certificate().issuer()
            ),
        };
        chain.push((cur, issuer.clone()));
        cur = issuer;
    }
    bail!("チェーンが長すぎます（{MAX_CHAIN} 段まで）")
}

/// 証明書の公開鍵と鍵用途の形（RFC 9881・RFC 9909・RFC 9708 4 章・RFC 9802 6 章・RFC 10073・RFC 5280 4.2.1.3）。
///
/// - 公開鍵のアルゴリズムの parameters は省略（pqctsa の扱うどの方式も parameters を持たない）
/// - keyUsage に認める用途は、TSA の証明書（`ca` が false）では digitalSignature・nonRepudiation・cRLSign、
///   CA の証明書ではこれに keyCertSign を足したものだけ（RFC 9708 4 章・RFC 9802 6 章の役割ごとの決まり。
///   keyCertSign は CA にだけ認める RFC 5280 4.2.1.3 とも合う）。ほかの方式の RFC が禁じる暗号化・鍵共有の
///   用途もこれで拒否する
/// - TSA の証明書では digitalSignature か nonRepudiation を含む。CA の keyCertSign・cRLSign は、
///   それぞれ証明書・CRL を確かめるところで見る
/// - CA の証明書には keyUsage があることを求める（RFC 5280 4.2.1.3 の MUST）。TSA の証明書では、
///   keyUsage がないことは拒否しない（用途は RFC 3161 の extendedKeyUsage の timeStamping で確かめる）
pub(crate) fn check_key_profile(cert: &Certificate, ca: bool) -> Result<()> {
    let tbs = cert.tbs_certificate();
    let name = tbs.subject().to_string();
    ensure!(
        tbs.subject_public_key_info().algorithm.parameters.is_none(),
        "{name} の公開鍵のアルゴリズムに parameters があります"
    );
    let Some((_, ku)) = tbs.get_extension::<KeyUsage>()? else {
        ensure!(
            !ca,
            "{name} は CA ですが keyUsage がありません（RFC 5280 4.2.1.3）"
        );
        return Ok(());
    };
    let mut allowed = KeyUsages::DigitalSignature | KeyUsages::NonRepudiation | KeyUsages::CRLSign;
    if ca {
        allowed |= KeyUsages::KeyCertSign;
    }
    let extra = ku.0 & !allowed;
    ensure!(
        extra.is_empty(),
        "{name} の keyUsage に、{}の署名の鍵には認められない用途があります（{extra:?}）",
        if ca { "CA " } else { "TSA " }
    );
    ensure!(
        ca || ku.0.contains(KeyUsages::DigitalSignature)
            || ku.0.contains(KeyUsages::NonRepudiation),
        "{name} の keyUsage に digitalSignature も nonRepudiation もありません"
    );
    Ok(())
}

/// `child` が `issuer` から発行されたこと（署名）、`issuer` が CA で、時刻 `at` に有効であること
fn check_issued_by(
    child: &Certificate,
    issuer: &Certificate,
    at: time::OffsetDateTime,
) -> Result<()> {
    let name = issuer.tbs_certificate().subject().to_string();
    let alg = Algorithm::from_oid(&child.signature_algorithm().oid).with_context(|| {
        format!(
            "{name} の署名方式（{}）は、pqctsa が扱う PQC（またはコンポジット）の署名方式ではないので受け入れません（チェーンに従来方式の署名があると、量子計算機に耐えません）",
            child.signature_algorithm().oid
        )
    })?;
    let pk = issuer.tbs_certificate().subject_public_key_info();
    ensure!(
        pk.algorithm.oid == alg.oid(),
        "{name} の鍵のアルゴリズムが署名と一致しません"
    );
    // 証明書の署名方式：内（tbsCertificate.signature）と外が同じで（RFC 5280 4.1.1.2）、parameters は省略
    ensure!(
        child.tbs_certificate().signature() == child.signature_algorithm(),
        "{} の署名方式が内外で一致しません",
        child.tbs_certificate().subject()
    );
    ensure!(
        child.signature_algorithm().parameters.is_none(),
        "{} の署名方式に parameters があります",
        child.tbs_certificate().subject()
    );
    verify_signature(
        alg,
        pk.subject_public_key.raw_bytes(),
        &crate::rawcert::tbs_der(child)?,
        child.signature().raw_bytes(),
    )
    .with_context(|| format!("{name} の鍵で署名を検証できません"))?;
    match issuer
        .tbs_certificate()
        .get_extension::<BasicConstraints>()?
    {
        Some((_, bc)) if bc.ca => {}
        _ => bail!("{name} は CA ではありません（basicConstraints の cA）"),
    }
    check_key_profile(issuer, true)?;
    // keyUsage があることは check_key_profile で確かめた
    if let Some((_, ku)) = issuer.tbs_certificate().get_extension::<KeyUsage>()? {
        ensure!(
            ku.0.contains(KeyUsages::KeyCertSign),
            "{name} の keyUsage に keyCertSign がありません"
        );
    }
    Ok(check_validity(issuer, at)?)
}

/// SignedData の DER から、最初の SignerInfo の signedAttrs（[0] IMPLICIT）を、タグを SET（0x31）に替えて取り出す
fn raw_signed_attrs(signed_data: &[u8]) -> Result<Vec<u8>> {
    /// 先頭の TLV の（タグ、中身の開始位置、全体の長さ）
    fn tlv(b: &[u8]) -> Result<(u8, usize, usize)> {
        ensure!(b.len() >= 2, "SignedData が短すぎます");
        let (len, hl) = match b[1] {
            l if l < 0x80 => (l as usize, 2),
            0x81..=0x84 => {
                let n = (b[1] & 0x7f) as usize;
                ensure!(b.len() >= 2 + n, "SignedData が短すぎます");
                (
                    b[2..2 + n]
                        .iter()
                        .fold(0usize, |a, &x| (a << 8) | x as usize),
                    2 + n,
                )
            }
            _ => bail!("SignedData の長さの形式に対応していません"),
        };
        let total = hl.checked_add(len).context("長さが大きすぎます")?;
        ensure!(b.len() >= total, "SignedData が短すぎます");
        Ok((b[0], hl, total))
    }
    let (_, hl, total) = tlv(signed_data)?;
    let mut rest = &signed_data[hl..total];
    // version, digestAlgorithms, encapContentInfo, [0] certificates?, [1] crls?, signerInfos
    for _ in 0..3 {
        let (_, _, t) = tlv(rest)?;
        rest = &rest[t..];
    }
    loop {
        let (tag, _, t) = tlv(rest)?;
        if tag == 0xa0 || tag == 0xa1 {
            rest = &rest[t..];
        } else {
            break;
        }
    }
    let (_, hl, _) = tlv(rest)?; // signerInfos（SET）
    let (_, hl2, t2) = tlv(&rest[hl..])?; // SignerInfo（SEQUENCE）
    let mut si = &rest[hl + hl2..hl + t2];
    for _ in 0..3 {
        // version, sid, digestAlgorithm
        let (_, _, t) = tlv(si)?;
        si = &si[t..];
    }
    let (tag, _, t) = tlv(si)?;
    ensure!(tag == 0xa0, "署名属性がありません");
    let mut out = si[..t].to_vec();
    out[0] = 0x31;
    Ok(out)
}

/// 要求との対応を確かめる。
///
/// # Errors
///
/// - 要求が TimeStampReq の DER として正しくないとき
/// - messageImprint・nonce が要求と一致しない、または reqPolicy があってポリシーが一致しないとき
pub fn check_against_request(v: &Verified, req_der: &[u8]) -> crate::Result<()> {
    crate::error::with(ErrorKind::Mismatch, || {
        let req = TimeStampReq::from_der(req_der)
            .context("要求の形式が不正です")
            .kind(ErrorKind::Format)?;
        ensure!(
            v.tst.message_imprint == req.message_imprint,
            "messageImprint が要求と一致しません"
        );
        ensure!(v.tst.nonce == req.nonce, "nonce が要求と一致しません");
        if let Some(p) = req.req_policy {
            ensure!(v.tst.policy == p, "ポリシーが要求と一致しません");
        }
        Ok(())
    })
}

/// データの内容と messageImprint を照らし合わせる。
///
/// # Errors
///
/// - messageImprint のハッシュに対応していないとき
/// - データのハッシュが messageImprint と一致しないとき
pub fn check_against_data(v: &Verified, data: &[u8]) -> crate::Result<()> {
    crate::error::with(ErrorKind::Mismatch, || {
        let mi = &v.tst.message_imprint;
        let h = DigestAlg::from_oid(&mi.hash_algorithm.oid)
            .context("messageImprint のハッシュに対応していません")
            .kind(ErrorKind::Algorithm)?;
        ensure!(
            mi.hashed_message.as_bytes() == h.digest(data),
            "データのハッシュが messageImprint と一致しません"
        );
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 試験用の証明書の keyUsage の BIT STRING（4 バイト）を `ku` に替える（署名は確かめないので壊れてよい）
    fn with_key_usage(file: &str, ku: [u8; 4]) -> Certificate {
        let mut d = std::fs::read(format!(
            "{}/testdata/pki/mldsa/{file}",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap();
        let pat = [0x06, 0x03, 0x55, 0x1d, 0x0f, 0x01, 0x01, 0xff, 0x04, 0x04];
        let at = d.windows(pat.len()).position(|w| w == pat).unwrap() + pat.len();
        d[at..at + 4].copy_from_slice(&ku);
        Certificate::from_der(&d).unwrap()
    }

    /// 試験用の証明書の keyUsage の OID を、知られていない OID（2.5.29.63）に替えて、keyUsage がない証明書にする
    fn without_key_usage(file: &str) -> Certificate {
        let mut d = std::fs::read(format!(
            "{}/testdata/pki/mldsa/{file}",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap();
        let pat = [0x06, 0x03, 0x55, 0x1d, 0x0f];
        let at = d.windows(pat.len()).position(|w| w == pat).unwrap();
        d[at + 4] = 0x3f;
        Certificate::from_der(&d).unwrap()
    }

    /// keyUsage：役割ごとに認める用途だけを受け入れる（RFC 9708 4 章・RFC 9802 6 章・RFC 5280 4.2.1.3）
    #[test]
    fn key_usage_profile() {
        let tsa = |ku| check_key_profile(&with_key_usage("tsa-65.der", ku), false);
        let ca = |ku| check_key_profile(&with_key_usage("inter.der", ku), true);
        // そのまま（TSA は digitalSignature、CA は keyCertSign・cRLSign）
        tsa([3, 2, 7, 0x80]).unwrap();
        ca([3, 2, 1, 0x06]).unwrap();
        // nonRepudiation だけの TSA、digitalSignature と cRLSign の TSA は受け入れる
        tsa([3, 2, 6, 0x40]).unwrap();
        tsa([3, 2, 1, 0x82]).unwrap();
        // CA は digitalSignature・nonRepudiation も持ってよい
        ca([3, 2, 1, 0xc6]).unwrap();
        // keyEncipherment（TSA）・keyAgreement（CA）は拒否する
        let e = tsa([3, 2, 5, 0xa0]).unwrap_err();
        assert!(format!("{e:#}").contains("認められない用途"), "{e:#}");
        let e = ca([3, 2, 1, 0x0e]).unwrap_err();
        assert!(format!("{e:#}").contains("認められない用途"), "{e:#}");
        // TSA に keyCertSign は認めない（digitalSignature と一緒でも、keyCertSign だけでも）
        let e = tsa([3, 2, 2, 0x84]).unwrap_err();
        assert!(format!("{e:#}").contains("認められない用途"), "{e:#}");
        let e = tsa([3, 2, 2, 0x04]).unwrap_err();
        assert!(format!("{e:#}").contains("認められない用途"), "{e:#}");
        // cRLSign だけの TSA は拒否する
        let e = tsa([3, 2, 1, 0x02]).unwrap_err();
        assert!(format!("{e:#}").contains("digitalSignature も"), "{e:#}");
        // keyUsage がない：TSA は受け入れ、CA は拒否する
        check_key_profile(&without_key_usage("tsa-65.der"), false).unwrap();
        let e = check_key_profile(&without_key_usage("inter.der"), true).unwrap_err();
        assert!(format!("{e:#}").contains("keyUsage がありません"), "{e:#}");
    }
}
