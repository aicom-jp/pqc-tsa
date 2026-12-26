//! PKCS#11 3.2 による鍵の操作。設計：`docs/hsm-design.md`。
//!
//! 疑似 HSM（Kryoptic、自作の疑似 HSM）と本物の HSM を、読み込む PKCS#11 モジュールだけで切り替える。
//! 使うのは PKCS#11 3.2 の標準の関数と機構だけ（ベンダー独自の機構は使わない）。
//!
//! - ML-DSA・SLH-DSA のトークン署名：[`load_signer`]（[`TokenSigner`] として使う）
//! - コンポジットの成分（ML-DSA 部・古典成分の2つの鍵）：[`load_composite`]（方式1）
//! - 鍵の生成：[`generate_pq`]、[`generate_composite`]
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result, anyhow, bail, ensure};
use cryptoki::{
    context::{CInitializeArgs, CInitializeFlags, Pkcs11},
    mechanism::{
        Mechanism, MechanismType,
        dsa::{HedgeType, SignAdditionalContext},
        eddsa::{EddsaParams, EddsaSignatureScheme},
        rsa::{PkcsMgfType, PkcsPssParams},
        vendor_defined::VendorDefinedMechanism,
    },
    object::{
        Attribute, AttributeType, KeyType, MlDsaParameterSetType, ObjectClass, ObjectHandle,
        ParameterSetType, SlhDsaParameterSetType,
    },
    session::{Session, UserType},
    types::{AuthPin, Ulong},
};
use der::{
    Encode, Sequence,
    asn1::{BitString, ObjectIdentifier, OctetString, UintRef},
};
use spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned};

use crate::{
    composite::{
        CompositeAlg, CompositeError, CompositePublicKey, CompositeSigningKey, Curve,
        MlDsaComponent, RsaHash, Trad, TradComponent,
    },
    config::{CompositeKeyMode, HsmConfig},
    signer::{Algorithm, TokenSigner, verify_signature},
};

/// id-Ed25519（RFC 8410）。Edwards 曲線の鍵の `CKA_EC_PARAMS` に使う。
const OID_ED25519: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.101.112");

// ---------------------------------------------------------------------------
// トークンとの接続
// ---------------------------------------------------------------------------

/// ログイン済みのトークン。セッションは1つで、署名は排他で行う。
pub struct Hsm {
    session: Mutex<Session>,
    slot: cryptoki::slot::Slot,
    ctx: Pkcs11,
    /// モジュールのパス（HSS の機構を p11-hss で呼ぶときに、同じモジュールを読み込む）
    #[cfg_attr(not(any(feature = "lms", feature = "xmss")), allow(dead_code))]
    module: std::path::PathBuf,
    #[cfg(any(feature = "lms", feature = "xmss"))]
    raw: std::sync::OnceLock<p11_hss::Module>,
}

impl std::fmt::Debug for Hsm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Hsm").finish_non_exhaustive()
    }
}

fn p11<T>(r: cryptoki::error::Result<T>, what: &str) -> Result<T> {
    r.map_err(|e| anyhow!("PKCS#11: {what}に失敗しました（{e}）"))
}

impl Hsm {
    /// モジュールを読み込み、ラベルの一致するトークンに利用者としてログインする。
    /// PIN は環境変数（`pin_env`）から読む（設定ファイルには書かない）。
    ///
    /// # Errors
    ///
    /// - モジュールを読み込めない、または初期化・スロットの一覧・トークンの情報の取得に失敗したとき
    /// - ラベルの一致するトークンがない、または複数あるとき
    /// - セッションを開始できない、環境変数に PIN がない、またはログインに失敗したとき
    pub fn open(cfg: &HsmConfig) -> crate::Result<Arc<Self>> {
        crate::error::with(crate::ErrorKind::Hsm, || {
            let ctx = Pkcs11::new(&cfg.module).with_context(|| {
                format!(
                    "PKCS#11 モジュールを読み込めません: {}",
                    cfg.module.display()
                )
            })?;
            p11(
                ctx.initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK)),
                "初期化",
            )?;
            let mut found = Vec::new();
            for slot in p11(ctx.get_slots_with_token(), "スロットの一覧の取得")? {
                let info = p11(ctx.get_token_info(slot), "トークンの情報の取得")?;
                if info.label().trim_end() == cfg.token_label {
                    found.push(slot);
                }
            }
            let slot = match found.as_slice() {
                [s] => *s,
                [] => bail!("ラベル {} のトークンがありません", cfg.token_label),
                _ => bail!("ラベル {} のトークンが複数あります", cfg.token_label),
            };
            let session = p11(ctx.open_rw_session(slot), "セッションの開始")?;
            let pin = std::env::var(&cfg.pin_env)
                .with_context(|| format!("環境変数 {} に PIN がありません", cfg.pin_env))?;
            p11(
                session.login(UserType::User, Some(&AuthPin::from(pin))),
                "ログイン",
            )?;
            Ok(Arc::new(Self {
                session: Mutex::new(session),
                slot,
                ctx,
                module: cfg.module.clone(),
                #[cfg(any(feature = "lms", feature = "xmss"))]
                raw: std::sync::OnceLock::new(),
            }))
        })
    }

    /// トークンがその機構に対応しているか（C_GetMechanismInfo が成功するか）。
    pub fn supports(&self, mech: MechanismType) -> bool {
        self.ctx.get_mechanism_info(self.slot, mech).is_ok()
    }

    /// セッションを使う（排他）。試験と、この型にない操作のため。
    ///
    /// # Errors
    ///
    /// - セッションのロックが壊れている（保持したまま別のスレッドが panic した）とき
    /// - `f` がエラーを返したとき（そのまま返す）
    pub fn with<T>(&self, f: impl FnOnce(&Session) -> Result<T>) -> crate::Result<T> {
        crate::error::with(crate::ErrorKind::Hsm, || {
            let s = self
                .session
                .lock()
                .map_err(|_| anyhow!("PKCS#11 のセッションが壊れています"))?;
            f(&s)
        })
    }

    fn find(&self, template: &[Attribute]) -> Result<Vec<ObjectHandle>> {
        Ok(self.with(|s| p11(s.find_objects(template), "オブジェクトの検索"))?)
    }

    fn attr(&self, h: ObjectHandle, t: AttributeType) -> Result<Attribute> {
        let mut v = self.with(|s| p11(s.get_attributes(h, &[t]), "属性の取得"))?;
        match v.pop() {
            Some(a) if v.is_empty() => Ok(a),
            _ => bail!("属性 {t:?} を取得できません"),
        }
    }

    fn bytes_attr(&self, h: ObjectHandle, t: AttributeType) -> Result<Vec<u8>> {
        match self.attr(h, t)? {
            Attribute::Value(v)
            | Attribute::EcPoint(v)
            | Attribute::Modulus(v)
            | Attribute::PublicExponent(v)
            | Attribute::Id(v) => Ok(v),
            _ => bail!("属性 {t:?} の型が想定と違います"),
        }
    }

    /// 秘密鍵の属性を確かめる（設計 3 章）。外に出せない鍵であること。
    ///
    /// # Errors
    ///
    /// - 属性を取得できないとき
    /// - `CKA_SENSITIVE`・`CKA_TOKEN`・`CKA_ALWAYS_SENSITIVE`・`CKA_NEVER_EXTRACTABLE` のどれかが true でない、
    ///   または `CKA_EXTRACTABLE` が false でないとき（トークンが属性を返さなかったときも含む）
    pub fn check_private_key_protected(&self, h: ObjectHandle) -> crate::Result<()> {
        crate::error::with(crate::ErrorKind::Hsm, || {
            let attrs = self.with(|s| {
                p11(
                    s.get_attributes(
                        h,
                        &[
                            AttributeType::Sensitive,
                            AttributeType::Extractable,
                            AttributeType::Token,
                            AttributeType::AlwaysSensitive,
                            AttributeType::NeverExtractable,
                        ],
                    ),
                    "属性の取得",
                )
            })?;
            // トークンが返さなかった属性は cryptoki が落とすので、5 つとも期待どおりの値で返ってきたことを確かめる
            let (mut sens, mut no_ext, mut token, mut always, mut never) =
                (false, false, false, false, false);
            for a in attrs {
                match a {
                    Attribute::Sensitive(v) => sens = v,
                    Attribute::Extractable(v) => no_ext = !v,
                    Attribute::Token(v) => token = v,
                    Attribute::AlwaysSensitive(v) => always = v,
                    Attribute::NeverExtractable(v) => never = v,
                    _ => {}
                }
            }
            ensure!(
                sens,
                "秘密鍵が CKA_SENSITIVE ではありません（または属性を確かめられません）"
            );
            ensure!(
                no_ext,
                "秘密鍵が取り出せます（CKA_EXTRACTABLE が false ではないか、確かめられません）"
            );
            ensure!(
                token,
                "秘密鍵がトークンに保存されていません（または属性を確かめられません）"
            );
            ensure!(
                always && never,
                "秘密鍵が HSM の中で作られたものと確かめられません（CKA_ALWAYS_SENSITIVE・CKA_NEVER_EXTRACTABLE）"
            );
            Ok(())
        })
    }

    fn sign(&self, mech: &Mechanism, key: ObjectHandle, data: &[u8]) -> Result<Vec<u8>> {
        Ok(self.with(|s| p11(s.sign(mech, key, data), "署名"))?)
    }

    /// ラベルと鍵の型で、秘密鍵と公開鍵の組を1つだけ探す。CKA_ID が一致することも確かめる。
    fn key_pair(&self, label: &str, key_type: KeyType) -> Result<KeyPair> {
        let find_one = |class: ObjectClass, what: &str| -> Result<ObjectHandle> {
            let v = self.find(&[
                Attribute::Class(class),
                Attribute::KeyType(key_type),
                Attribute::Label(label.as_bytes().to_vec()),
            ])?;
            match v.as_slice() {
                [h] => Ok(*h),
                [] => bail!("ラベル {label} の{what}（{key_type}）がありません"),
                _ => bail!("ラベル {label} の{what}（{key_type}）が複数あります"),
            }
        };
        let private = find_one(ObjectClass::PRIVATE_KEY, "秘密鍵")?;
        let public = find_one(ObjectClass::PUBLIC_KEY, "公開鍵")?;
        let id_priv = self.bytes_attr(private, AttributeType::Id)?;
        let id_pub = self.bytes_attr(public, AttributeType::Id)?;
        if id_priv.is_empty() || id_priv != id_pub {
            bail!("ラベル {label} の秘密鍵と公開鍵の CKA_ID が一致しません");
        }
        self.check_private_key_protected(private)?;
        Ok(KeyPair {
            private,
            public,
            id: id_priv,
        })
    }

    /// ラベルを使った鍵がすでにあれば拒否する（鍵の使い回しと取り違えの防止）。
    fn ensure_label_unused(&self, label: &str) -> Result<()> {
        if !self
            .find(&[Attribute::Label(label.as_bytes().to_vec())])?
            .is_empty()
        {
            bail!("ラベル {label} の鍵がすでにあります");
        }
        Ok(())
    }
}

struct KeyPair {
    private: ObjectHandle,
    public: ObjectHandle,
    id: Vec<u8>,
}

// ---------------------------------------------------------------------------
// アルゴリズムと PKCS#11 の対応
// ---------------------------------------------------------------------------

fn pq_key_type(alg: Algorithm) -> KeyType {
    match alg {
        Algorithm::MlDsa44 | Algorithm::MlDsa65 | Algorithm::MlDsa87 => KeyType::ML_DSA,
        Algorithm::HssLms => unreachable!("HSS/LMS は load_hss で扱う"),
        Algorithm::Xmss | Algorithm::XmssMt => unreachable!("XMSS は xmss::load_xmss で扱う"),
        _ => KeyType::SLH_DSA,
    }
}

fn pq_parameter_set(alg: Algorithm) -> ParameterSetType {
    use Algorithm::*;
    match alg {
        MlDsa44 => MlDsaParameterSetType::ML_DSA_44.into(),
        MlDsa65 => MlDsaParameterSetType::ML_DSA_65.into(),
        MlDsa87 => MlDsaParameterSetType::ML_DSA_87.into(),
        SlhDsaSha2_128s => SlhDsaParameterSetType::SHA2_128S.into(),
        SlhDsaSha2_128f => SlhDsaParameterSetType::SHA2_128F.into(),
        SlhDsaSha2_192s => SlhDsaParameterSetType::SHA2_192S.into(),
        SlhDsaSha2_192f => SlhDsaParameterSetType::SHA2_192F.into(),
        SlhDsaSha2_256s => SlhDsaParameterSetType::SHA2_256S.into(),
        SlhDsaSha2_256f => SlhDsaParameterSetType::SHA2_256F.into(),
        SlhDsaShake128s => SlhDsaParameterSetType::SHAKE_128S.into(),
        SlhDsaShake128f => SlhDsaParameterSetType::SHAKE_128F.into(),
        SlhDsaShake192s => SlhDsaParameterSetType::SHAKE_192S.into(),
        SlhDsaShake192f => SlhDsaParameterSetType::SHAKE_192F.into(),
        SlhDsaShake256s => SlhDsaParameterSetType::SHAKE_256S.into(),
        SlhDsaShake256f => SlhDsaParameterSetType::SHAKE_256F.into(),
        HssLms => unreachable!("HSS/LMS は load_hss で扱う"),
        Xmss | XmssMt => unreachable!("XMSS は xmss::load_xmss で扱う"),
        Composite(_) => unreachable!("コンポジットは load_token_signer で分ける"),
    }
}

fn mldsa_algorithm(level: crate::composite::MlDsaLevel) -> Algorithm {
    match level {
        crate::composite::MlDsaLevel::L44 => Algorithm::MlDsa44,
        crate::composite::MlDsaLevel::L65 => Algorithm::MlDsa65,
        crate::composite::MlDsaLevel::L87 => Algorithm::MlDsa87,
    }
}

/// pure の ML-DSA・SLH-DSA の機構（ヘッジは推奨、context は指定のとおり）。
fn pq_mechanism(alg: Algorithm, ctx: &[u8]) -> Mechanism<'_> {
    let params = SignAdditionalContext::new(HedgeType::Preferred, (!ctx.is_empty()).then_some(ctx));
    match pq_key_type(alg) {
        KeyType::ML_DSA => Mechanism::MlDsa(params),
        _ => Mechanism::SlhDsa(params),
    }
}

fn pq_mechanism_type(alg: Algorithm) -> MechanismType {
    match pq_key_type(alg) {
        KeyType::ML_DSA => MechanismType::ML_DSA,
        _ => MechanismType::SLH_DSA,
    }
}

fn trad_key_type(t: Trad) -> KeyType {
    match t {
        Trad::RsaPss { .. } | Trad::RsaPkcs15 { .. } => KeyType::RSA,
        Trad::Ecdsa(_) => KeyType::EC,
        Trad::Ed25519 | Trad::Ed448 => KeyType::EC_EDWARDS,
    }
}

fn ulong(n: usize) -> Result<Ulong> {
    Ulong::try_from(n).map_err(|_| anyhow!("数値が CK_ULONG に収まりません"))
}

fn trad_mechanism(t: Trad) -> Result<Mechanism<'static>> {
    let pss = |hash: RsaHash| -> Result<PkcsPssParams> {
        Ok(match hash {
            RsaHash::Sha256 => PkcsPssParams {
                hash_alg: MechanismType::SHA256,
                mgf: PkcsMgfType::MGF1_SHA256,
                s_len: ulong(32)?,
            },
            RsaHash::Sha384 => PkcsPssParams {
                hash_alg: MechanismType::SHA384,
                mgf: PkcsMgfType::MGF1_SHA384,
                s_len: ulong(48)?,
            },
        })
    };
    Ok(match t {
        Trad::RsaPss {
            hash: RsaHash::Sha256,
            ..
        } => Mechanism::Sha256RsaPkcsPss(pss(RsaHash::Sha256)?),
        Trad::RsaPss {
            hash: RsaHash::Sha384,
            ..
        } => Mechanism::Sha384RsaPkcsPss(pss(RsaHash::Sha384)?),
        Trad::RsaPkcs15 {
            hash: RsaHash::Sha256,
            ..
        } => Mechanism::Sha256RsaPkcs,
        Trad::RsaPkcs15 {
            hash: RsaHash::Sha384,
            ..
        } => Mechanism::Sha384RsaPkcs,
        Trad::Ecdsa(Curve::P256) => Mechanism::EcdsaSha256,
        Trad::Ecdsa(Curve::P384) => Mechanism::EcdsaSha384,
        Trad::Ecdsa(Curve::P521) => Mechanism::EcdsaSha512,
        Trad::Ed25519 => Mechanism::Eddsa(EddsaParams::new(EddsaSignatureScheme::Pure)),
        _ => bail!("未対応の古典成分です"),
    })
}

fn trad_mechanism_type(t: Trad) -> Result<MechanismType> {
    Ok(trad_mechanism(t)?.mechanism_type())
}

/// `CKA_EC_POINT` を生の点にする（生のまま、または DER の OCTET STRING で包まれた形を受け付ける）。
fn unwrap_ec_point(v: Vec<u8>, raw_len: usize) -> Result<Vec<u8>> {
    if v.len() == raw_len {
        return Ok(v);
    }
    let o = <OctetString as der::Decode>::from_der(&v)
        .map_err(|_| anyhow!("CKA_EC_POINT の形式が不正です"))?;
    if o.as_bytes().len() != raw_len {
        bail!("CKA_EC_POINT の長さが不正です");
    }
    Ok(o.as_bytes().to_vec())
}

/// RSAPublicKey（RFC 8017 A.1.1）を組み立てる。
fn rsa_public_key(modulus: &[u8], exponent: &[u8]) -> Result<Vec<u8>> {
    #[derive(Sequence)]
    struct RsaPublicKey<'a> {
        modulus: UintRef<'a>,
        public_exponent: UintRef<'a>,
    }
    Ok(RsaPublicKey {
        modulus: UintRef::new(modulus)?,
        public_exponent: UintRef::new(exponent)?,
    }
    .to_der()?)
}

/// PKCS#11 の ECDSA の出力（r‖s）を Ecdsa-Sig-Value（RFC 3279）の DER にする。
///
/// # Errors
///
/// - `raw` の長さが `field_len` の2倍でないとき
/// - r・s を INTEGER として DER に符号化できないとき
pub fn ecdsa_raw_to_der(raw: &[u8], field_len: usize) -> crate::Result<Vec<u8>> {
    crate::error::with(crate::ErrorKind::Format, || {
        #[derive(Sequence)]
        struct EcdsaSig<'a> {
            r: UintRef<'a>,
            s: UintRef<'a>,
        }
        if raw.len() != 2 * field_len {
            bail!("ECDSA の署名の長さが不正です");
        }
        let (r, s) = raw.split_at(field_len);
        Ok(EcdsaSig {
            r: UintRef::new(r)?,
            s: UintRef::new(s)?,
        }
        .to_der()?)
    })
}

/// 古典成分の公開鍵を RFC 10073 4 章の形で取り出す。
fn trad_public_key(hsm: &Hsm, t: Trad, h: ObjectHandle) -> Result<Vec<u8>> {
    match t {
        Trad::RsaPss { .. } | Trad::RsaPkcs15 { .. } => rsa_public_key(
            &hsm.bytes_attr(h, AttributeType::Modulus)?,
            &hsm.bytes_attr(h, AttributeType::PublicExponent)?,
        ),
        Trad::Ecdsa(c) => unwrap_ec_point(
            hsm.bytes_attr(h, AttributeType::EcPoint)?,
            1 + 2 * c.field_len(),
        ),
        Trad::Ed25519 => unwrap_ec_point(hsm.bytes_attr(h, AttributeType::EcPoint)?, 32),
        Trad::Ed448 => bail!("未対応の古典成分です"),
    }
}

// ---------------------------------------------------------------------------
// ML-DSA・SLH-DSA のトークン署名
// ---------------------------------------------------------------------------

/// HSM の鍵で署名する ML-DSA・SLH-DSA の署名器（pure、context 空）。
pub struct HsmSigner {
    hsm: Arc<Hsm>,
    alg: Algorithm,
    key: ObjectHandle,
    public: Vec<u8>,
}

impl TokenSigner for HsmSigner {
    fn algorithm(&self) -> Algorithm {
        self.alg
    }
    fn public_key(&self) -> Vec<u8> {
        self.public.clone()
    }
    fn sign(&self, msg: &[u8]) -> crate::Result<Vec<u8>> {
        crate::error::with(crate::ErrorKind::Sign, || {
            let sig = self.hsm.sign(&pq_mechanism(self.alg, b""), self.key, msg)?;
            // HSM の出力を HSM の外の実装で検証する
            verify_signature(self.alg, &self.public, msg, &sig)
                .context("自己検証に失敗しました（署名を破棄します）")?;
            Ok(sig)
        })
    }
}

/// ラベルの鍵を、アルゴリズム（鍵の型とパラメータセット）を確かめて読み込む。
///
/// # Errors
///
/// - `alg` がコンポジットのとき（[`load_token_signer`] を使う）
/// - ラベルの秘密鍵・公開鍵の組が1つに定まらない、CKA_ID が一致しない、または秘密鍵が保護されていないとき
/// - 鍵のパラメータセットが `alg` と違う、または公開鍵の値を取得できないとき
/// - 試しの署名か、その自己検証に失敗したとき
pub fn load_signer(hsm: &Arc<Hsm>, alg: Algorithm, label: &str) -> crate::Result<HsmSigner> {
    crate::error::with(crate::ErrorKind::Hsm, || {
        if alg.composite().is_some() {
            bail!("コンポジットは load_token_signer で読み込んでください");
        }
        ensure!(
            alg != Algorithm::HssLms,
            "HSS/LMS は load_token_signer で読み込んでください（試しの署名をしない）"
        );
        ensure!(
            !matches!(alg, Algorithm::Xmss | Algorithm::XmssMt),
            "XMSS は load_token_signer で読み込んでください（試しの署名をしない。xmss 機能が要る）"
        );
        let kp = hsm.key_pair(label, pq_key_type(alg))?;
        match hsm.attr(kp.public, AttributeType::ParameterSet)? {
            Attribute::ParameterSet(p) if *p == *pq_parameter_set(alg) => {}
            _ => bail!(
                "ラベル {label} の鍵のパラメータセットが {} ではありません",
                alg.name()
            ),
        }
        let public = hsm.bytes_attr(kp.public, AttributeType::Value)?;
        let signer = HsmSigner {
            hsm: hsm.clone(),
            alg,
            key: kp.private,
            public,
        };
        // 読み込んだ時点で一度署名して確かめる（鍵の取り違え・壊れた鍵の検出）
        signer
            .sign(b"pqctsa hsm self-test")
            .with_context(|| format!("ラベル {label} の鍵で試しの署名ができません"))?;
        Ok(signer)
    })
}

// ---------------------------------------------------------------------------
// コンポジット（方式1：成分ごとの2つの鍵）
// ---------------------------------------------------------------------------

struct HsmMlDsa {
    hsm: Arc<Hsm>,
    alg: Algorithm,
    key: ObjectHandle,
    public: Vec<u8>,
}

impl MlDsaComponent for HsmMlDsa {
    fn public_key(&self) -> Result<Vec<u8>, CompositeError> {
        Ok(self.public.clone())
    }
    fn sign(&self, mp: &[u8], ctx: &[u8]) -> Result<Vec<u8>, CompositeError> {
        self.hsm
            .sign(&pq_mechanism(self.alg, ctx), self.key, mp)
            .map_err(|_| CompositeError::SigningFailed)
    }
}

struct HsmTrad {
    hsm: Arc<Hsm>,
    trad: Trad,
    key: ObjectHandle,
    public: Vec<u8>,
}

impl TradComponent for HsmTrad {
    fn public_key(&self) -> Result<Vec<u8>, CompositeError> {
        Ok(self.public.clone())
    }
    fn sign(&self, mp: &[u8]) -> Result<Vec<u8>, CompositeError> {
        let mech = trad_mechanism(self.trad).map_err(|_| CompositeError::SigningFailed)?;
        let sig = self
            .hsm
            .sign(&mech, self.key, mp)
            .map_err(|_| CompositeError::SigningFailed)?;
        match self.trad {
            Trad::Ecdsa(c) => {
                ecdsa_raw_to_der(&sig, c.field_len()).map_err(|_| CompositeError::SigningFailed)
            }
            _ => Ok(sig),
        }
    }
}

/// ラベルの2つの鍵（ML-DSA 部と古典成分）からコンポジットの署名鍵を作る。
/// 2つの鍵の CKA_ID が同じであること（同時に作った組であること）を確かめる。
///
/// # Errors
///
/// - `alg` に対応していないとき
/// - ML-DSA 部・古典成分のどちらかの鍵の組が1つに定まらない、CKA_ID が一致しない、または秘密鍵が保護されていないとき
/// - ML-DSA の鍵の水準が `alg` と違う、または2つの鍵の CKA_ID が一致しないとき
/// - 公開鍵を取得できない、またはその形式が不正なとき
/// - 2つの成分からコンポジットの署名鍵を作れないとき
pub fn load_composite(
    hsm: &Arc<Hsm>,
    alg: CompositeAlg,
    label: &str,
) -> crate::Result<CompositeSigningKey> {
    crate::error::with(crate::ErrorKind::Hsm, || {
        if !alg.is_supported() {
            bail!("{} には対応していません", alg.name());
        }
        let ml_alg = mldsa_algorithm(alg.mldsa());
        let ml = hsm.key_pair(label, KeyType::ML_DSA)?;
        match hsm.attr(ml.public, AttributeType::ParameterSet)? {
            Attribute::ParameterSet(p) if *p == *pq_parameter_set(ml_alg) => {}
            _ => bail!(
                "ラベル {label} の ML-DSA の鍵の水準が {} と違います",
                alg.name()
            ),
        }
        let tr = hsm.key_pair(label, trad_key_type(alg.trad()))?;
        if ml.id != tr.id {
            bail!("ラベル {label} の2つの鍵の CKA_ID が一致しません（同じ組の鍵ではありません）");
        }
        let mldsa = HsmMlDsa {
            hsm: hsm.clone(),
            alg: ml_alg,
            key: ml.private,
            public: hsm.bytes_attr(ml.public, AttributeType::Value)?,
        };
        let trad = HsmTrad {
            hsm: hsm.clone(),
            trad: alg.trad(),
            key: tr.private,
            public: trad_public_key(hsm, alg.trad(), tr.public)?,
        };
        CompositeSigningKey::from_components(alg, Box::new(mldsa), Box::new(trad))
            .with_context(|| format!("ラベル {label} の鍵の組をコンポジットとして使えません"))
    })
}

/// コンポジットの成分の鍵が、許可していない機構では使えないことを確かめる（設計 4 章。鍵の生成の後の確認用）。
///
/// ML-DSA 部は HashML-DSA（`CKM_HASH_ML_DSA_SHA512`）、ECDSA 部はハッシュなしの `CKM_ECDSA`、
/// RSA 部は `CKM_RSA_PKCS`（ハッシュなし）で署名を試み、どれかが通ったらエラーにする。
/// Ed25519 部は `CKM_EDDSA` 以外に試す機構がないので確かめない。
///
/// # Errors
///
/// - ML-DSA 部・古典成分の鍵の組を読み込めないとき
/// - 許可していない機構での署名が通ったとき（ML-DSA 部の HashML-DSA、古典成分のハッシュなしの機構、
///   RSA の別のパディング）
pub fn check_composite_restrictions(
    hsm: &Arc<Hsm>,
    alg: CompositeAlg,
    label: &str,
) -> crate::Result<()> {
    crate::error::with(crate::ErrorKind::Hsm, || {
        let ml = hsm.key_pair(label, KeyType::ML_DSA)?;
        let digest = [0u8; 64];
        let forbidden_ml =
            Mechanism::HashMlDsaSha512(SignAdditionalContext::new(HedgeType::Preferred, None));
        if hsm.sign(&forbidden_ml, ml.private, &digest).is_ok() {
            bail!("ラベル {label} の ML-DSA の鍵が HashML-DSA で使えてしまいます");
        }
        let tr = hsm.key_pair(label, trad_key_type(alg.trad()))?;
        let forbidden_tr = match alg.trad() {
            Trad::Ecdsa(c) => Some((Mechanism::Ecdsa, c.field_len().min(digest.len()))),
            Trad::RsaPss { .. } | Trad::RsaPkcs15 { .. } => Some((Mechanism::RsaPkcs, 32)),
            _ => None,
        };
        if let Some((mech, n)) = forbidden_tr
            && hsm.sign(&mech, tr.private, &digest[..n]).is_ok()
        {
            bail!("ラベル {label} の古典暗号の鍵が許可していない機構で使えてしまいます");
        }
        // RSA は、同じハッシュでパディングだけ違う機構（PSS と PKCS#1 v1.5 の取り違え）も拒否されること
        let sibling = match alg.trad() {
            Trad::RsaPss { bits, hash } => Some(Trad::RsaPkcs15 { bits, hash }),
            Trad::RsaPkcs15 { bits, hash } => Some(Trad::RsaPss { bits, hash }),
            _ => None,
        };
        if let Some(t) = sibling
            && hsm.sign(&trad_mechanism(t)?, tr.private, b"pqctsa").is_ok()
        {
            bail!("ラベル {label} の RSA の鍵が別のパディングで使えてしまいます");
        }
        Ok(())
    })
}

// ---------------------------------------------------------------------------
// 鍵の生成
// ---------------------------------------------------------------------------

fn random_id() -> Result<Vec<u8>> {
    let mut id = vec![0u8; 16];
    aws_lc_rs::rand::fill(&mut id).map_err(|_| anyhow!("乱数を取得できません"))?;
    Ok(id)
}

fn templates(
    label: &str,
    id: &[u8],
    allowed: MechanismType,
    extra_pub: Vec<Attribute>,
) -> (Vec<Attribute>, Vec<Attribute>) {
    let mut pub_t = vec![
        Attribute::Token(true),
        Attribute::Verify(true),
        Attribute::Label(label.as_bytes().to_vec()),
        Attribute::Id(id.to_vec()),
    ];
    pub_t.extend(extra_pub);
    let priv_t = vec![
        Attribute::Token(true),
        Attribute::Private(true),
        Attribute::Sensitive(true),
        Attribute::Extractable(false),
        Attribute::Sign(true),
        Attribute::Label(label.as_bytes().to_vec()),
        Attribute::Id(id.to_vec()),
        // 成分の鍵を別の機構で使わせない（設計 4 章）
        Attribute::AllowedMechanisms(vec![allowed]),
    ];
    (pub_t, priv_t)
}

fn spki_der(oid: ObjectIdentifier, public_key: &[u8]) -> Result<Vec<u8>> {
    Ok(SubjectPublicKeyInfoOwned {
        algorithm: AlgorithmIdentifierOwned {
            oid,
            parameters: None,
        },
        subject_public_key: BitString::from_bytes(public_key)?,
    }
    .to_der()?)
}

/// HSM の中で ML-DSA・SLH-DSA の鍵を作り、公開鍵の SubjectPublicKeyInfo（DER）を返す。
///
/// # Errors
///
/// - `alg` がコンポジットのとき
/// - ラベルを使った鍵がすでにあるとき
/// - 乱数を取得できない、または鍵の生成に失敗したとき
/// - 作った鍵を [`load_signer`] で読み込めないとき
/// - SubjectPublicKeyInfo を DER に符号化できないとき
pub fn generate_pq(hsm: &Arc<Hsm>, alg: Algorithm, label: &str) -> crate::Result<Vec<u8>> {
    crate::error::with(crate::ErrorKind::Hsm, || {
        if alg.composite().is_some() {
            bail!("コンポジットは generate_composite・generate_composite_native で作ってください");
        }
        ensure!(
            alg != Algorithm::HssLms,
            "HSS/LMS の鍵は generate_hss で作ってください（層の型を指定する）"
        );
        ensure!(
            !matches!(alg, Algorithm::Xmss | Algorithm::XmssMt),
            "XMSS の鍵は generate_xmss で作ってください（組を指定する。xmss 機能が要る）"
        );
        hsm.ensure_label_unused(label)?;
        let id = random_id()?;
        let (pub_t, priv_t) = templates(
            label,
            &id,
            pq_mechanism_type(alg),
            vec![Attribute::ParameterSet(pq_parameter_set(alg))],
        );
        let mech = match pq_key_type(alg) {
            KeyType::ML_DSA => Mechanism::MlDsaKeyPairGen,
            _ => Mechanism::SlhDsaKeyPairGen,
        };
        hsm.with(|s| p11(s.generate_key_pair(&mech, &pub_t, &priv_t), "鍵の生成"))?;
        let signer = load_signer(hsm, alg, label)?;
        spki_der(alg.oid(), &signer.public_key())
    })
}

/// HSM の中でコンポジットの2つの鍵を同時に新しく作り（RFC 10073 3.1 節）、
/// コンポジットの公開鍵の SubjectPublicKeyInfo（DER）を返す。
///
/// # Errors
///
/// - `alg` に対応していない、または古典成分が未対応の種類（Ed448）のとき
/// - ラベルを使った鍵がすでにあるとき
/// - 乱数を取得できない、テンプレートの値を作れない、または鍵の生成に失敗したとき
///   （ML-DSA 部を作った後で失敗すると、ML-DSA 部の鍵はトークンに残る）
/// - 作った鍵を [`load_composite`] で読み込めないとき
/// - SubjectPublicKeyInfo を DER に符号化できないとき
pub fn generate_composite(
    hsm: &Arc<Hsm>,
    alg: CompositeAlg,
    label: &str,
) -> crate::Result<Vec<u8>> {
    crate::error::with(crate::ErrorKind::Hsm, || {
        if !alg.is_supported() {
            bail!("{} には対応していません", alg.name());
        }
        hsm.ensure_label_unused(label)?;
        let id = random_id()?;
        // ML-DSA 部
        let ml_alg = mldsa_algorithm(alg.mldsa());
        let (pub_t, priv_t) = templates(
            label,
            &id,
            MechanismType::ML_DSA,
            vec![Attribute::ParameterSet(pq_parameter_set(ml_alg))],
        );
        hsm.with(|s| {
            p11(
                s.generate_key_pair(&Mechanism::MlDsaKeyPairGen, &pub_t, &priv_t),
                "鍵の生成（ML-DSA 部）",
            )
        })?;
        // 古典成分
        let t = alg.trad();
        let (mech, extra) = match t {
            Trad::RsaPss { bits, .. } | Trad::RsaPkcs15 { bits, .. } => (
                Mechanism::RsaPkcsKeyPairGen,
                vec![
                    Attribute::ModulusBits(ulong(bits)?),
                    Attribute::PublicExponent(vec![0x01, 0x00, 0x01]),
                ],
            ),
            Trad::Ecdsa(c) => (
                Mechanism::EccKeyPairGen,
                vec![Attribute::EcParams(c.oid().to_der()?)],
            ),
            Trad::Ed25519 => (
                Mechanism::EccEdwardsKeyPairGen,
                vec![Attribute::EcParams(OID_ED25519.to_der()?)],
            ),
            Trad::Ed448 => bail!("未対応の古典成分です"),
        };
        let (pub_t, priv_t) = templates(label, &id, trad_mechanism_type(t)?, extra);
        hsm.with(|s| {
            p11(
                s.generate_key_pair(&mech, &pub_t, &priv_t),
                "鍵の生成（古典成分）",
            )
        })?;
        let key = load_composite(hsm, alg, label)?;
        spki_der(alg.oid(), key.public_key().as_bytes())
    })
}

// ---------------------------------------------------------------------------
// コンポジット（方式2：1つの鍵。自作の疑似 HSM で試す）
// ---------------------------------------------------------------------------

/// コンポジットを1つの鍵として扱う鍵の型と機構（docs/pqhsm-design.md 6 章）。
///
/// PKCS#11 v3.3 の作業中の案（CKK_COMP_SIG=0x4d、CKM_COMP_SIG_KEY_PAIR_GEN=0x403d、CKM_COMP_SIG=0x403e）は
/// 公開前で変わりうるため、ベンダー定義の範囲に `VENDOR_BASE | 案の番号` として置く。
/// v3.3 が出たら、ここだけを標準の番号に替える（TSA と pqhsm で共有）。
pub mod comp_sig {
    use cryptoki_sys::{CK_KEY_TYPE, CK_MECHANISM_TYPE, CK_ULONG};

    use crate::composite::CompositeAlg;

    /// 案の番号を置くベンダー定義の範囲の基点（`CKK_VENDOR_DEFINED`・`CKM_VENDOR_DEFINED` 以上）。
    pub const VENDOR_BASE: CK_ULONG = 0xD051_0000;
    /// コンポジットの鍵の型（案の CKK_COMP_SIG）。
    pub const CKK_COMP_SIG: CK_KEY_TYPE = VENDOR_BASE | 0x4d;
    /// コンポジットの鍵の組を作る機構（案の CKM_COMP_SIG_KEY_PAIR_GEN）。
    pub const CKM_COMP_SIG_KEY_PAIR_GEN: CK_MECHANISM_TYPE = VENDOR_BASE | 0x403d;
    /// コンポジットの署名の機構（案の CKM_COMP_SIG）。引数は `CK_SIGN_ADDITIONAL_CONTEXT`。
    pub const CKM_COMP_SIG: CK_MECHANISM_TYPE = VENDOR_BASE | 0x403e;

    /// CKA_PARAMETER_SET の値：RFC 10073 の表の順（OID の最後の数 37〜54）に 1〜18。
    // CK_ULONG は Windows で u32、Linux で u64。From は Windows で同じ型の変換（useless_conversion）になるので as を使う
    #[allow(clippy::cast_lossless)]
    pub fn parameter_set(alg: CompositeAlg) -> CK_ULONG {
        (alg.oid_arc() - 36) as CK_ULONG
    }

    /// [`parameter_set`] の逆。どのアルゴリズムにも当たらない値は `None`。
    pub fn from_parameter_set(p: CK_ULONG) -> Option<CompositeAlg> {
        CompositeAlg::ALL
            .into_iter()
            .find(|a| parameter_set(*a) == p)
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        #[test]
        fn parameter_sets_follow_rfc_table() {
            for (i, a) in CompositeAlg::ALL.into_iter().enumerate() {
                assert_eq!(parameter_set(a), CK_ULONG::try_from(i + 1).unwrap());
                assert_eq!(from_parameter_set(parameter_set(a)), Some(a));
            }
            assert_eq!(from_parameter_set(0), None);
            assert_eq!(from_parameter_set(19), None);
        }
    }
}

fn vendor_mech(m: cryptoki_sys::CK_MECHANISM_TYPE) -> Result<MechanismType> {
    MechanismType::new_vendor_defined(m).map_err(|e| anyhow!("機構の番号が不正です（{e}）"))
}

fn comp_sig_key_type() -> Result<KeyType> {
    KeyType::new_vendor_defined(comp_sig::CKK_COMP_SIG)
        .map_err(|e| anyhow!("鍵の型の番号が不正です（{e}）"))
}

fn comp_sig_parameter_set(alg: CompositeAlg) -> Result<ParameterSetType> {
    ParameterSetType::try_from(Ulong::from(comp_sig::parameter_set(alg)))
        .map_err(|e| anyhow!("パラメータセットが不正です（{e}）"))
}

/// HSM の中の1つの鍵で、コンポジットの署名をまるごと作る署名器（方式2）。
pub struct HsmCompositeSigner {
    hsm: Arc<Hsm>,
    key: ObjectHandle,
    public: CompositePublicKey,
}

impl HsmCompositeSigner {
    /// 鍵のコンポジットのアルゴリズム。
    pub fn algorithm(&self) -> CompositeAlg {
        self.public.algorithm()
    }

    /// コンポジットの公開鍵（読み込んだときに HSM から取得したもの）。
    pub fn public_key(&self) -> &CompositePublicKey {
        &self.public
    }

    /// Composite-ML-DSA.Sign(sk, M, ctx)。HSM の出力は HSM の外で検証してから返す。
    ///
    /// # Errors
    ///
    /// - `ctx` が 255 バイトを超えるとき
    /// - 機構の番号が不正、または HSM での署名に失敗したとき
    /// - 署名の自己検証に失敗したとき
    pub fn sign(&self, m: &[u8], ctx: &[u8]) -> crate::Result<Vec<u8>> {
        crate::error::with(crate::ErrorKind::Hsm, || {
            if ctx.len() > crate::composite::MAX_CTX_LEN {
                bail!("ctx が長すぎます");
            }
            let params = cryptoki_sys::CK_SIGN_ADDITIONAL_CONTEXT {
                hedgeVariant: cryptoki_sys::CKH_HEDGE_PREFERRED,
                pContext: if ctx.is_empty() {
                    std::ptr::null_mut()
                } else {
                    ctx.as_ptr().cast_mut()
                },
                // 上で MAX_CTX_LEN（255）以下と確かめたので収まる
                ulContextLen: cryptoki_sys::CK_ULONG::try_from(ctx.len())?,
            };
            let mech = Mechanism::VendorDefined(VendorDefinedMechanism::new(
                vendor_mech(comp_sig::CKM_COMP_SIG)?,
                Some(&params),
            ));
            let sig = self.hsm.sign(&mech, self.key, m)?;
            self.public
                .verify(m, &sig, ctx)
                .map_err(|e| anyhow!("自己検証に失敗しました（署名を破棄します）: {e}"))?;
            Ok(sig)
        })
    }
}

/// 方式2の署名器でトークンに署名する（ctx は空。RFC 10082）。
impl TokenSigner for HsmCompositeSigner {
    fn algorithm(&self) -> Algorithm {
        Algorithm::Composite(HsmCompositeSigner::algorithm(self))
    }
    fn public_key(&self) -> Vec<u8> {
        HsmCompositeSigner::public_key(self).as_bytes().to_vec()
    }
    fn sign(&self, msg: &[u8]) -> crate::Result<Vec<u8>> {
        HsmCompositeSigner::sign(self, msg, b"")
    }
}

/// TSA のポリシーの鍵を読み込む。コンポジットは `mode` で方式1（2つの鍵）か方式2（1つの鍵）かを選ぶ。
///
/// # Errors
///
/// - 選んだ方式の読み込み（[`load_signer`]・[`load_composite`]・[`load_composite_native`]）に失敗したとき
pub fn load_token_signer(
    hsm: &Arc<Hsm>,
    alg: Algorithm,
    label: &str,
    mode: CompositeKeyMode,
) -> crate::Result<Box<dyn TokenSigner>> {
    crate::error::with(crate::ErrorKind::Hsm, || -> Result<Box<dyn TokenSigner>> {
        Ok(match (alg.composite(), mode) {
            #[cfg(feature = "lms")]
            (None, _) if alg == Algorithm::HssLms => Box::new(hss::load_hss(hsm, label)?),
            #[cfg(not(feature = "lms"))]
            (None, _) if alg == Algorithm::HssLms => {
                bail!("HSS/LMS には lms 機能を付けてビルドしたときだけ対応します")
            }
            #[cfg(feature = "xmss")]
            (None, _) if matches!(alg, Algorithm::Xmss | Algorithm::XmssMt) => {
                Box::new(xmss::load_xmss(hsm, alg == Algorithm::XmssMt, label)?)
            }
            (None, _) => Box::new(load_signer(hsm, alg, label)?),
            (Some(c), CompositeKeyMode::Pair) => Box::new(load_composite(hsm, c, label)?),
            (Some(c), CompositeKeyMode::Native) => Box::new(load_composite_native(hsm, c, label)?),
        })
    })
}

/// ラベルのコンポジットの鍵（方式2）を読み込む。
///
/// # Errors
///
/// - ラベルの鍵の組が1つに定まらない、CKA_ID が一致しない、または秘密鍵が保護されていないとき
/// - 鍵のパラメータセットが `alg` と違う、または公開鍵の値が不正なとき
/// - 試しの署名か、その自己検証に失敗したとき
pub fn load_composite_native(
    hsm: &Arc<Hsm>,
    alg: CompositeAlg,
    label: &str,
) -> crate::Result<HsmCompositeSigner> {
    crate::error::with(crate::ErrorKind::Hsm, || {
        let kp = hsm.key_pair(label, comp_sig_key_type()?)?;
        match hsm.attr(kp.public, AttributeType::ParameterSet)? {
            Attribute::ParameterSet(p) if *p == *comp_sig_parameter_set(alg)? => {}
            _ => bail!("ラベル {label} の鍵が {} ではありません", alg.name()),
        }
        let public =
            CompositePublicKey::from_bytes(alg, &hsm.bytes_attr(kp.public, AttributeType::Value)?)
                .map_err(|e| anyhow!("ラベル {label} の公開鍵が不正です: {e}"))?;
        let signer = HsmCompositeSigner {
            hsm: hsm.clone(),
            key: kp.private,
            public,
        };
        signer
            .sign(b"pqctsa hsm self-test", b"")
            .with_context(|| format!("ラベル {label} の鍵で試しの署名ができません"))?;
        Ok(signer)
    })
}

/// HSM の中でコンポジットの鍵（方式2）を作り、公開鍵の SubjectPublicKeyInfo（DER）を返す。
///
/// # Errors
///
/// - `alg` に対応していないとき
/// - ラベルを使った鍵がすでにあるとき
/// - 乱数を取得できない、機構・パラメータセットの番号が不正、または鍵の生成に失敗したとき
/// - 作った鍵を [`load_composite_native`] で読み込めないとき
/// - SubjectPublicKeyInfo を DER に符号化できないとき
pub fn generate_composite_native(
    hsm: &Arc<Hsm>,
    alg: CompositeAlg,
    label: &str,
) -> crate::Result<Vec<u8>> {
    crate::error::with(crate::ErrorKind::Hsm, || {
        if !alg.is_supported() {
            bail!("{} には対応していません", alg.name());
        }
        hsm.ensure_label_unused(label)?;
        let id = random_id()?;
        let (pub_t, priv_t) = templates(
            label,
            &id,
            vendor_mech(comp_sig::CKM_COMP_SIG)?,
            vec![Attribute::ParameterSet(comp_sig_parameter_set(alg)?)],
        );
        let mech = Mechanism::VendorDefined(VendorDefinedMechanism::new::<()>(
            vendor_mech(comp_sig::CKM_COMP_SIG_KEY_PAIR_GEN)?,
            None,
        ));
        hsm.with(|s| {
            p11(
                s.generate_key_pair(&mech, &pub_t, &priv_t),
                "鍵の生成（コンポジット）",
            )
        })?;
        let signer = load_composite_native(hsm, alg, label)?;
        spki_der(alg.oid(), signer.public_key().as_bytes())
    })
}

// ---------------------------------------------------------------------------
// HSS/LMS（CKK_HSS・CKM_HSS。PKCS#11 3.1 以降）
// ---------------------------------------------------------------------------

/// 状態のある署名（HSS・XMSS）の鍵を、cryptoki の知らない機構と属性で扱うための部品
#[cfg(any(feature = "lms", feature = "xmss"))]
mod raw {
    use anyhow::{Result, anyhow, bail, ensure};
    use cryptoki::{
        object::{Attribute, AttributeType, ObjectClass, ObjectHandle},
        session::Session,
    };
    use cryptoki_sys::{CK_ATTRIBUTE_TYPE, CK_KEY_TYPE, CK_ULONG, CKA_KEY_TYPE};

    use super::Hsm;

    pub(super) fn ulong_bytes(v: CK_ULONG) -> Vec<u8> {
        v.to_ne_bytes().to_vec()
    }

    #[cfg(feature = "lms")]
    pub(super) fn ulongs_bytes(v: impl IntoIterator<Item = u32>) -> Vec<u8> {
        v.into_iter()
            .flat_map(|x| ulong_bytes(CK_ULONG::from(x)))
            .collect()
    }

    pub(super) fn read_ulongs(b: &[u8]) -> Result<Vec<CK_ULONG>> {
        const W: usize = size_of::<CK_ULONG>();
        ensure!(b.len().is_multiple_of(W), "CK_ULONG の配列の長さが不正です");
        Ok(b.as_chunks::<W>()
            .0
            .iter()
            .map(|c| CK_ULONG::from_ne_bytes(*c))
            .collect())
    }

    /// 属性の番号のまま渡す（cryptoki の AttributeType にない番号でも、そのまま PKCS#11 に渡る）
    pub(super) fn raw_attr(t: CK_ATTRIBUTE_TYPE, v: Vec<u8>) -> Attribute {
        Attribute::VendorDefined((AttributeType::VendorDefined(t), v))
    }

    impl Hsm {
        fn raw_module(&self) -> Result<&p11_hss::Module> {
            if let Some(m) = self.raw.get() {
                return Ok(m);
            }
            // cryptoki がすでに読み込んで初期化した、設定の PKCS#11 モジュールと同じもの
            let m = p11_hss::Module::open(&self.module)
                .map_err(|e| anyhow!("PKCS#11 モジュール（状態のある署名の機構）: {e}"))?;
            Ok(self.raw.get_or_init(|| m))
        }

        pub(super) fn with_raw<T>(
            &self,
            what: &str,
            f: impl FnOnce(&p11_hss::Module, &Session) -> Result<T, p11_hss::Error>,
        ) -> Result<T> {
            let m = self.raw_module()?;
            Ok(self
                .with(|s| f(m, s).map_err(|e| anyhow!("PKCS#11: {what}に失敗しました（{e}）")))?)
        }

        /// ラベルの、鍵の型が `key_type`（CKK_HSS・CKK_XMSS・CKK_XMSSMT）の秘密鍵と公開鍵の組を探す
        pub(super) fn stateful_key_pair(
            &self,
            label: &str,
            key_type: CK_KEY_TYPE,
            name: &str,
        ) -> Result<super::KeyPair> {
            let find_one = |class: ObjectClass, what: &str| -> Result<ObjectHandle> {
                let v = self.find(&[
                    Attribute::Class(class),
                    raw_attr(CKA_KEY_TYPE, ulong_bytes(key_type)),
                    Attribute::Label(label.as_bytes().to_vec()),
                ])?;
                match v.as_slice() {
                    [h] => Ok(*h),
                    [] => bail!("ラベル {label} の {name} の{what}がありません"),
                    _ => bail!("ラベル {label} の {name} の{what}が複数あります"),
                }
            };
            let private = find_one(ObjectClass::PRIVATE_KEY, "秘密鍵")?;
            let public = find_one(ObjectClass::PUBLIC_KEY, "公開鍵")?;
            let id_priv = self.bytes_attr(private, AttributeType::Id)?;
            let id_pub = self.bytes_attr(public, AttributeType::Id)?;
            if id_priv.is_empty() || id_priv != id_pub {
                bail!("ラベル {label} の秘密鍵と公開鍵の CKA_ID が一致しません");
            }
            self.check_private_key_protected(private)?;
            Ok(super::KeyPair {
                private,
                public,
                id: id_priv,
            })
        }

        /// cryptoki の知らない番号の属性（CKA_HSS_*・CKA_PARAMETER_SET など）を読む
        pub(super) fn raw_attr_value(
            &self,
            h: ObjectHandle,
            t: CK_ATTRIBUTE_TYPE,
        ) -> Result<Vec<u8>> {
            self.with_raw("属性の取得", |m, s| {
                m.attribute(s.handle(), h.handle(), t)
            })
        }
    }
}

#[cfg(feature = "lms")]
/// HSM の HSS/LMS の鍵。状態（次に使う葉）は HSM が持ち、署名のたびに HSM が進める。
///
/// cryptoki 0.12 は HSS の機構を持たないので、鍵の生成と署名は p11-hss で PKCS#11 を直接呼ぶ。
/// 鍵の型（CKK_HSS）と HSS の属性は、cryptoki のベンダー定義の属性の形で渡す（番号はそのまま渡る）。
/// 読み込むときに試しの署名はしない（署名のたびに状態が進むため）。代わりに公開鍵の形と層の型を確かめる。
pub mod hss {
    use std::sync::Arc;

    use anyhow::{Context, Result, ensure};
    use cryptoki::object::{AttributeType, ObjectHandle};
    use cryptoki_sys::{
        CK_ULONG, CKA_ALLOWED_MECHANISMS, CKA_CLASS, CKA_EXTRACTABLE, CKA_HSS_KEYS_REMAINING,
        CKA_HSS_LEVELS, CKA_HSS_LMOTS_TYPES, CKA_HSS_LMS_TYPES, CKA_ID, CKA_KEY_TYPE, CKA_LABEL,
        CKA_PRIVATE, CKA_SENSITIVE, CKA_SIGN, CKA_TOKEN, CKA_VERIFY, CKK_HSS, CKM_HSS,
        CKO_PRIVATE_KEY, CKO_PUBLIC_KEY,
    };

    use super::{
        Hsm, random_id,
        raw::{read_ulongs, ulong_bytes, ulongs_bytes},
    };
    use crate::{
        lms::{LmsParam, levels_name, parse_public_key, spki_der, verify},
        signer::{Algorithm, TokenSigner},
    };

    impl Hsm {
        /// ラベルの HSS の秘密鍵と公開鍵の組を探す（鍵の型は CKK_HSS）
        fn hss_key_pair(&self, label: &str) -> Result<super::KeyPair> {
            self.stateful_key_pair(label, CKK_HSS, "HSS")
        }
    }

    /// HSM の HSS/LMS の鍵で署名する署名器。
    pub struct HsmHssSigner {
        hsm: Arc<Hsm>,
        key: ObjectHandle,
        public: Vec<u8>,
        levels: Vec<LmsParam>,
    }

    impl HsmHssSigner {
        /// 層の型（上の層から）
        pub fn levels(&self) -> &[LmsParam] {
            &self.levels
        }

        /// HSM が返す、まだ使える回数（CKA_HSS_KEYS_REMAINING）。HSM が返さないときは None。
        // CK_ULONG は Windows では u32、Linux などでは u64。下の u64::from はどちらでも u64 にするための
        // 変換で、Linux では同じ型の変換になる
        #[allow(clippy::useless_conversion)]
        pub fn remaining(&self) -> Option<u64> {
            let v = self
                .hsm
                .raw_attr_value(self.key, CKA_HSS_KEYS_REMAINING)
                .ok()?;
            read_ulongs(&v).ok()?.first().map(|x| u64::from(*x))
        }
    }

    impl TokenSigner for HsmHssSigner {
        fn algorithm(&self) -> Algorithm {
            Algorithm::HssLms
        }
        fn public_key(&self) -> Vec<u8> {
            self.public.clone()
        }
        fn sign(&self, msg: &[u8]) -> crate::Result<Vec<u8>> {
            crate::error::with(crate::ErrorKind::Sign, || {
                let sig = self.hsm.with_raw("署名", |m, s| {
                    m.sign_hss(s.handle(), self.key.handle(), msg)
                })?;
                // HSM の出力を HSM の外の実装で検証する
                verify(&self.public, msg, &sig)
                    .context("自己検証に失敗しました（署名を破棄します）")?;
                Ok(sig)
            })
        }
    }

    /// ラベルの HSS/LMS の鍵を読み込む。公開鍵（CKA_VALUE）の形と、層の型の属性が公開鍵と合うことを確かめる。
    /// 試しの署名はしない（署名のたびに HSM の状態が進むため）。
    ///
    /// # Errors
    ///
    /// - ラベルの鍵の組が 1 つに定まらない、CKA_ID が一致しない、または秘密鍵が保護されていないとき
    /// - 公開鍵の値の形が不正、または層の属性が公開鍵と合わないとき
    pub fn load_hss(hsm: &Arc<Hsm>, label: &str) -> crate::Result<HsmHssSigner> {
        crate::error::with(crate::ErrorKind::Hsm, || {
            let kp = hsm.hss_key_pair(label)?;
            let public = hsm.bytes_attr(kp.public, AttributeType::Value)?;
            let pk = parse_public_key(&public)
                .with_context(|| format!("ラベル {label} の HSS の公開鍵の形が不正です"))?;
            // 公開鍵からわかるのは、いちばん上の層の型と層の数。下の層の型は属性から読む
            let lms = read_ulongs(&hsm.raw_attr_value(kp.public, CKA_HSS_LMS_TYPES)?)?;
            let ots = read_ulongs(&hsm.raw_attr_value(kp.public, CKA_HSS_LMOTS_TYPES)?)?;
            ensure!(
                lms.len() == pk.levels as usize && ots.len() == pk.levels as usize,
                "ラベル {label} の HSS の層の属性が公開鍵（{} 層）と合いません",
                pk.levels
            );
            let levels = lms
                .iter()
                .zip(&ots)
                // CK_ULONG は Windows では u32、ほかでは u64
                .map(
                    #[allow(clippy::useless_conversion)]
                    |(l, o)| -> Result<LmsParam> {
                        Ok(LmsParam::new(u32::try_from(*l)?, u32::try_from(*o)?)?)
                    },
                )
                .collect::<Result<Vec<_>>>()?;
            ensure!(
                levels[0] == pk.top,
                "ラベル {label} の HSS のいちばん上の層の型が公開鍵と合いません"
            );
            Ok(HsmHssSigner {
                hsm: hsm.clone(),
                key: kp.private,
                public,
                levels,
            })
        })
    }

    /// HSM の中で HSS/LMS の鍵を作り、公開鍵の SubjectPublicKeyInfo（DER）を返す。
    /// `levels` は層の型（上の層から）。
    ///
    /// # Errors
    ///
    /// - 層の数が 1〜8 でないとき、ラベルを使った鍵がすでにあるとき
    /// - 乱数を取得できない、または鍵の生成に失敗したとき（HSM が層の型に対応していないときを含む）
    /// - 作った鍵を [`load_hss`] で読み込めないとき
    pub fn generate_hss(
        hsm: &Arc<Hsm>,
        levels: &[LmsParam],
        label: &str,
    ) -> crate::Result<Vec<u8>> {
        crate::error::with(crate::ErrorKind::Hsm, || {
            ensure!(
                (1..=crate::lms::MAX_LEVELS).contains(&levels.len()),
                "HSS の層の数は 1〜{} です",
                crate::lms::MAX_LEVELS
            );
            hsm.ensure_label_unused(label)?;
            let id = random_id()?;
            let t = |b: bool| vec![u8::from(b)];
            let common = |class: CK_ULONG| {
                vec![
                    (CKA_CLASS, ulong_bytes(class)),
                    (CKA_KEY_TYPE, ulong_bytes(CKK_HSS)),
                    (CKA_TOKEN, t(true)),
                    (CKA_LABEL, label.as_bytes().to_vec()),
                    (CKA_ID, id.clone()),
                ]
            };
            let mut pub_raw = common(CKO_PUBLIC_KEY);
            pub_raw.extend([
                (CKA_VERIFY, t(true)),
                (
                    CKA_HSS_LEVELS,
                    ulong_bytes(CK_ULONG::try_from(levels.len())?),
                ),
                (
                    CKA_HSS_LMS_TYPES,
                    ulongs_bytes(levels.iter().map(|p| p.lms_type)),
                ),
                (
                    CKA_HSS_LMOTS_TYPES,
                    ulongs_bytes(levels.iter().map(|p| p.ots_type)),
                ),
            ]);
            let mut priv_raw = common(CKO_PRIVATE_KEY);
            priv_raw.extend([
                (CKA_PRIVATE, t(true)),
                (CKA_SENSITIVE, t(true)),
                (CKA_EXTRACTABLE, t(false)),
                (CKA_SIGN, t(true)),
                // 鍵を別の機構で使わせない（設計 4 章）
                (CKA_ALLOWED_MECHANISMS, ulong_bytes(CKM_HSS)),
            ]);
            hsm.with_raw("HSS の鍵の生成", |m, s| {
                m.generate_hss(s.handle(), &pub_raw, &priv_raw)
            })?;
            let signer = load_hss(hsm, label)?;
            ensure!(
                signer.levels == levels,
                "作った鍵の層の型（{}）が指定（{}）と違います",
                levels_name(&signer.levels),
                levels_name(levels)
            );
            Ok(spki_der(&signer.public)?)
        })
    }
}

/// HSM の XMSS・XMSS^MT の鍵。状態（次に使う番号）は HSM が持ち、署名のたびに HSM が進める。
///
/// - 機構は PKCS#11 3.1 の CKM_XMSS・CKM_XMSSMT（引数なし。データそのものに署名する）と、
///   CKM_XMSS_KEY_PAIR_GEN・CKM_XMSSMT_KEY_PAIR_GEN（組は公開鍵のテンプレートの CKA_PARAMETER_SET に、
///   RFC 8391・SP 800-208 の番号で書く）。cryptoki 0.12 はどれも持たないので、p11-hss で直接呼ぶ。
/// - 公開鍵の CKA_VALUE は RFC 8391 の公開鍵のバイト列（番号 ‖ root ‖ SEED）とみなす。**実機の HSM では
///   確かめていない**（試したのは自作の疑似 HSM の pqhsm だけ）。
/// - PKCS#11 には XMSS の残りの回数の属性がない（HSS には CKA_HSS_KEYS_REMAINING がある）ので、
///   残りの回数は表示しない。
/// - 読み込むときに試しの署名はしない（署名のたびに状態が進むため）。代わりに公開鍵の形と、
///   CKA_PARAMETER_SET が公開鍵の番号と合うことを確かめる。
#[cfg(feature = "xmss")]
pub mod xmss {
    use std::sync::Arc;

    use anyhow::{Context, ensure};
    use cryptoki::object::{AttributeType, ObjectHandle};
    use cryptoki_sys::{
        CK_ULONG, CKA_ALLOWED_MECHANISMS, CKA_CLASS, CKA_EXTRACTABLE, CKA_ID, CKA_KEY_TYPE,
        CKA_LABEL, CKA_PARAMETER_SET, CKA_PRIVATE, CKA_SENSITIVE, CKA_SIGN, CKA_TOKEN, CKA_VERIFY,
        CKK_XMSS, CKK_XMSSMT, CKM_XMSS, CKM_XMSS_KEY_PAIR_GEN, CKM_XMSSMT, CKM_XMSSMT_KEY_PAIR_GEN,
        CKO_PRIVATE_KEY, CKO_PUBLIC_KEY,
    };

    use super::{
        Hsm, random_id,
        raw::{read_ulongs, ulong_bytes},
    };
    use crate::{
        signer::{Algorithm, TokenSigner},
        xmss::{XmssParam, parse_public_key, spki_der, verify},
    };

    fn kinds(mt: bool) -> (CK_ULONG, CK_ULONG, CK_ULONG, &'static str) {
        if mt {
            (CKK_XMSSMT, CKM_XMSSMT, CKM_XMSSMT_KEY_PAIR_GEN, "XMSS^MT")
        } else {
            (CKK_XMSS, CKM_XMSS, CKM_XMSS_KEY_PAIR_GEN, "XMSS")
        }
    }

    /// HSM の XMSS・XMSS^MT の鍵で署名する署名器。
    pub struct HsmXmssSigner {
        hsm: Arc<Hsm>,
        key: ObjectHandle,
        mechanism: CK_ULONG,
        public: Vec<u8>,
        param: XmssParam,
    }

    impl HsmXmssSigner {
        /// パラメータの組
        pub fn param(&self) -> XmssParam {
            self.param
        }
    }

    impl TokenSigner for HsmXmssSigner {
        fn algorithm(&self) -> Algorithm {
            self.param.algorithm()
        }
        fn public_key(&self) -> Vec<u8> {
            self.public.clone()
        }
        fn sign(&self, msg: &[u8]) -> crate::Result<Vec<u8>> {
            crate::error::with(crate::ErrorKind::Sign, || {
                let sig = self.hsm.with_raw("署名", |m, s| {
                    m.sign(s.handle(), self.mechanism, self.key.handle(), msg)
                })?;
                // HSM の出力を HSM の外の実装で検証する
                verify(self.param.mt, &self.public, msg, &sig)
                    .context("自己検証に失敗しました（署名を破棄します）")?;
                Ok(sig)
            })
        }
    }

    /// ラベルの XMSS（`mt` なら XMSS^MT）の鍵を読み込む。
    ///
    /// # Errors
    ///
    /// - ラベルの鍵の組が 1 つに定まらない、CKA_ID が一致しない、または秘密鍵が保護されていないとき
    /// - 公開鍵の値の形が不正、または CKA_PARAMETER_SET が公開鍵と合わないとき
    pub fn load_xmss(hsm: &Arc<Hsm>, mt: bool, label: &str) -> crate::Result<HsmXmssSigner> {
        crate::error::with(crate::ErrorKind::Hsm, || {
            let (key_type, mechanism, _, name) = kinds(mt);
            let kp = hsm.stateful_key_pair(label, key_type, name)?;
            let public = hsm.bytes_attr(kp.public, AttributeType::Value)?;
            let param = parse_public_key(mt, &public)
                .with_context(|| format!("ラベル {label} の {name} の公開鍵の形が不正です"))?;
            let set = read_ulongs(&hsm.raw_attr_value(kp.public, CKA_PARAMETER_SET)?)?;
            ensure!(
                set.as_slice() == [CK_ULONG::from(param.oid)],
                "ラベル {label} の {name} の CKA_PARAMETER_SET が公開鍵（{}）と合いません",
                param.name()
            );
            Ok(HsmXmssSigner {
                hsm: hsm.clone(),
                key: kp.private,
                mechanism,
                public,
                param,
            })
        })
    }

    /// HSM の中で XMSS・XMSS^MT の鍵を作り、公開鍵の SubjectPublicKeyInfo（DER）を返す。
    ///
    /// # Errors
    ///
    /// - ラベルを使った鍵がすでにあるとき
    /// - 鍵の生成に失敗したとき（HSM が組に対応していないときを含む）
    /// - 作った鍵を [`load_xmss`] で読み込めない、または組が指定と違うとき
    pub fn generate_xmss(hsm: &Arc<Hsm>, param: XmssParam, label: &str) -> crate::Result<Vec<u8>> {
        crate::error::with(crate::ErrorKind::Hsm, || {
            hsm.ensure_label_unused(label)?;
            let (key_type, mechanism, keygen, name) = kinds(param.mt);
            let id = random_id()?;
            let t = |b: bool| vec![u8::from(b)];
            let common = |class: CK_ULONG| {
                vec![
                    (CKA_CLASS, ulong_bytes(class)),
                    (CKA_KEY_TYPE, ulong_bytes(key_type)),
                    (CKA_TOKEN, t(true)),
                    (CKA_LABEL, label.as_bytes().to_vec()),
                    (CKA_ID, id.clone()),
                ]
            };
            let mut pub_raw = common(CKO_PUBLIC_KEY);
            pub_raw.extend([
                (CKA_VERIFY, t(true)),
                (CKA_PARAMETER_SET, ulong_bytes(CK_ULONG::from(param.oid))),
            ]);
            let mut priv_raw = common(CKO_PRIVATE_KEY);
            priv_raw.extend([
                (CKA_PRIVATE, t(true)),
                (CKA_SENSITIVE, t(true)),
                (CKA_EXTRACTABLE, t(false)),
                (CKA_SIGN, t(true)),
                // 鍵を別の機構で使わせない
                (CKA_ALLOWED_MECHANISMS, ulong_bytes(mechanism)),
            ]);
            hsm.with_raw(&format!("{name} の鍵の生成"), |m, s| {
                m.generate_key_pair(s.handle(), keygen, &pub_raw, &priv_raw)
            })?;
            let signer = load_xmss(hsm, param.mt, label)?;
            ensure!(
                signer.param == param,
                "作った鍵の組（{}）が指定（{}）と違います",
                signer.param.name(),
                param.name()
            );
            Ok(spki_der(param.mt, &signer.public)?)
        })
    }
}
