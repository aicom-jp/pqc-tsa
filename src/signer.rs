//! 署名処理の抽象化と実装。
//!
//! - ML-DSA-44 / 65 / 87：aws-lc-rs（pure モード、context は空、hedged）
//! - SLH-DSA（SHA2 系・SHAKE 系）：RustCrypto `slh-dsa`（`slh-dsa` feature、pure、乱数付き）
//!
//! 署名後には必ず自己検査を行う。ML-DSA・SLH-DSA とも、作った署名を公開鍵で検証してから使う
//! （SLH-DSA は RFC 9909 §9）。鍵ファイルの SLH-DSA は、さらに同じ乱数で 2 回署名して一致を確かめる
//! （故障注入への対策。設定の `[tsa] slh_dsa_double_sign` でオン・オフでき、既定はオン。
//! HSM の鍵は HSM の対策に任せる）。
use anyhow::{Context, Result, anyhow, bail};
use aws_lc_rs::{
    digest,
    signature::{self as lc_sig, KeyPair, PqdsaKeyPair, UnparsedPublicKey},
};
use der::asn1::ObjectIdentifier;
use serde::Deserialize;
use spki::AlgorithmIdentifierOwned;
use zeroize::Zeroizing;

use crate::{
    composite::{CompositeAlg, CompositePublicKey, CompositeSigningKey, PreHash},
    oid,
};

/// 署名アルゴリズム（設定ファイルの `algorithm`。名前は大文字小文字を区別しない）。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Algorithm {
    /// ML-DSA-44（FIPS 204）
    MlDsa44,
    /// ML-DSA-65（FIPS 204）
    MlDsa65,
    /// ML-DSA-87（FIPS 204）
    MlDsa87,
    /// SLH-DSA-SHA2-128s（FIPS 205）
    SlhDsaSha2_128s,
    /// SLH-DSA-SHA2-128f（FIPS 205）
    SlhDsaSha2_128f,
    /// SLH-DSA-SHA2-192s（FIPS 205）
    SlhDsaSha2_192s,
    /// SLH-DSA-SHA2-192f（FIPS 205）
    SlhDsaSha2_192f,
    /// SLH-DSA-SHA2-256s（FIPS 205）
    SlhDsaSha2_256s,
    /// SLH-DSA-SHA2-256f（FIPS 205）
    SlhDsaSha2_256f,
    /// SLH-DSA-SHAKE-128s（FIPS 205）
    SlhDsaShake128s,
    /// SLH-DSA-SHAKE-128f（FIPS 205）
    SlhDsaShake128f,
    /// SLH-DSA-SHAKE-192s（FIPS 205）
    SlhDsaShake192s,
    /// SLH-DSA-SHAKE-192f（FIPS 205）
    SlhDsaShake192f,
    /// SLH-DSA-SHAKE-256s（FIPS 205）
    SlhDsaShake256s,
    /// SLH-DSA-SHAKE-256f（FIPS 205）
    SlhDsaShake256f,
    /// HSS/LMS（RFC 8554、CMS は RFC 9708）。木の高さと W は公開鍵の中にある（SHA-256 だけ。`lms` feature）
    HssLms,
    /// XMSS（RFC 8391・SP 800-208、X.509 は RFC 9802）。ハッシュと木の高さは公開鍵の中にある。発行は `xmss` feature
    Xmss,
    /// XMSS^MT（RFC 8391・SP 800-208、X.509 は RFC 9802）。発行は `xmss` feature
    XmssMt,
    /// コンポジット ML-DSA（RFC 10073 / RFC 10082）。aws-lc-rs で扱える 15 種だけを使う
    /// （`from_name`・`from_oid` は扱えないものを返さない）。
    Composite(CompositeAlg),
}

impl<'de> Deserialize<'de> for Algorithm {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        let name = String::deserialize(d)?;
        Algorithm::from_name(&name).ok_or_else(|| {
            serde::de::Error::custom(format!("対応していない署名アルゴリズムです: {name}"))
        })
    }
}

impl Algorithm {
    /// 署名アルゴリズムの OID（signatureAlgorithm と公開鍵の algorithm に使う）
    pub fn oid(self) -> ObjectIdentifier {
        use Algorithm::*;
        match self {
            MlDsa44 => oid::ML_DSA_44,
            MlDsa65 => oid::ML_DSA_65,
            MlDsa87 => oid::ML_DSA_87,
            SlhDsaSha2_128s => oid::SLH_DSA_SHA2_128S,
            SlhDsaSha2_128f => oid::SLH_DSA_SHA2_128F,
            SlhDsaSha2_192s => oid::SLH_DSA_SHA2_192S,
            SlhDsaSha2_192f => oid::SLH_DSA_SHA2_192F,
            SlhDsaSha2_256s => oid::SLH_DSA_SHA2_256S,
            SlhDsaSha2_256f => oid::SLH_DSA_SHA2_256F,
            SlhDsaShake128s => oid::SLH_DSA_SHAKE_128S,
            SlhDsaShake128f => oid::SLH_DSA_SHAKE_128F,
            SlhDsaShake192s => oid::SLH_DSA_SHAKE_192S,
            SlhDsaShake192f => oid::SLH_DSA_SHAKE_192F,
            SlhDsaShake256s => oid::SLH_DSA_SHAKE_256S,
            SlhDsaShake256f => oid::SLH_DSA_SHAKE_256F,
            HssLms => oid::HSS_LMS,
            Xmss => oid::XMSS,
            XmssMt => oid::XMSS_MT,
            Composite(c) => c.oid(),
        }
    }

    /// ML-DSA・SLH-DSA の 15 種（コンポジットは `composites` で別に列挙する）。
    pub const ALL: [Algorithm; 15] = {
        use Algorithm::*;
        [
            MlDsa44,
            MlDsa65,
            MlDsa87,
            SlhDsaSha2_128s,
            SlhDsaSha2_128f,
            SlhDsaSha2_192s,
            SlhDsaSha2_192f,
            SlhDsaSha2_256s,
            SlhDsaSha2_256f,
            SlhDsaShake128s,
            SlhDsaShake128f,
            SlhDsaShake192s,
            SlhDsaShake192f,
            SlhDsaShake256s,
            SlhDsaShake256f,
        ]
    };

    /// 対応するコンポジット（15 種）。
    pub fn composites() -> impl Iterator<Item = Algorithm> {
        CompositeAlg::ALL
            .into_iter()
            .filter(|c| c.is_supported())
            .map(Algorithm::Composite)
    }

    fn all() -> impl Iterator<Item = Algorithm> {
        Self::ALL
            .into_iter()
            .chain([Algorithm::HssLms, Algorithm::Xmss, Algorithm::XmssMt])
            .chain(Self::composites())
    }

    /// OID から求める。対応しない OID（扱えないコンポジットを含む）は None
    pub fn from_oid(o: &ObjectIdentifier) -> Option<Self> {
        Self::all().find(|a| a.oid() == *o)
    }

    /// 名前（`ML-DSA-65`、`MLDSA65-ECDSA-P256-SHA512` など。大文字小文字は区別しない）から求める。
    pub fn from_name(name: &str) -> Option<Self> {
        Self::all().find(|a| a.name().eq_ignore_ascii_case(name))
    }

    /// コンポジットならその組み合わせ、そうでなければ None
    pub fn composite(self) -> Option<CompositeAlg> {
        match self {
            Algorithm::Composite(c) => Some(c),
            _ => None,
        }
    }

    /// 検証だけに対応し、発行（署名）には使えないもの（`xmss` 機能なしでビルドしたときの XMSS・XMSS^MT）
    pub fn verify_only(self) -> bool {
        cfg!(not(feature = "xmss")) && matches!(self, Algorithm::Xmss | Algorithm::XmssMt)
    }

    /// 既定では使えず、設定の `enable_algorithms` に書いたときだけ使えるもの（P-256 などを含むコンポジット）。
    pub fn needs_explicit_enable(self) -> bool {
        self.composite()
            .is_some_and(CompositeAlg::needs_explicit_enable)
    }

    /// 設定ファイルや表示に使う名前（`ML-DSA-65`、`SLH-DSA-SHA2-128s` など）
    pub fn name(self) -> &'static str {
        use Algorithm::*;
        match self {
            MlDsa44 => "ML-DSA-44",
            MlDsa65 => "ML-DSA-65",
            MlDsa87 => "ML-DSA-87",
            SlhDsaSha2_128s => "SLH-DSA-SHA2-128s",
            SlhDsaSha2_128f => "SLH-DSA-SHA2-128f",
            SlhDsaSha2_192s => "SLH-DSA-SHA2-192s",
            SlhDsaSha2_192f => "SLH-DSA-SHA2-192f",
            SlhDsaSha2_256s => "SLH-DSA-SHA2-256s",
            SlhDsaSha2_256f => "SLH-DSA-SHA2-256f",
            SlhDsaShake128s => "SLH-DSA-SHAKE-128s",
            SlhDsaShake128f => "SLH-DSA-SHAKE-128f",
            SlhDsaShake192s => "SLH-DSA-SHAKE-192s",
            SlhDsaShake192f => "SLH-DSA-SHAKE-192f",
            SlhDsaShake256s => "SLH-DSA-SHAKE-256s",
            SlhDsaShake256f => "SLH-DSA-SHAKE-256f",
            HssLms => "HSS-LMS",
            Xmss => "XMSS",
            XmssMt => "XMSSMT",
            Composite(c) => c.name(),
        }
    }

    /// SignerInfo の digestAlgorithm の既定。ML-DSA は SHA-512（ポリシーの `digest` で SHAKE256 なども選べる）、
    /// SLH-DSA は RFC 9814 の対応、コンポジットは PH と同じ（RFC 10082 の MUST）。
    pub fn digest_algorithm(self) -> DigestAlg {
        use Algorithm::*;
        match self {
            MlDsa44 | MlDsa65 | MlDsa87 => DigestAlg::Sha512,
            SlhDsaSha2_128s | SlhDsaSha2_128f => DigestAlg::Sha256,
            SlhDsaSha2_192s | SlhDsaSha2_192f | SlhDsaSha2_256s | SlhDsaSha2_256f => {
                DigestAlg::Sha512
            }
            SlhDsaShake128s | SlhDsaShake128f => DigestAlg::Shake128,
            SlhDsaShake192s | SlhDsaShake192f | SlhDsaShake256s | SlhDsaShake256f => {
                DigestAlg::Shake256
            }
            // RFC 9708 5 章：木のハッシュ（対応するのは SHA-256 だけ）
            HssLms => DigestAlg::Sha256,
            // CMS での使い方の規格がない。発行には使わないので、検証の下限（min_digest_len）と同じ SHA-256 にしておく
            Xmss | XmssMt => DigestAlg::Sha256,
            Composite(c) => match c.pre_hash() {
                PreHash::Sha256 => DigestAlg::Sha256,
                PreHash::Sha512 => DigestAlg::Sha512,
                // SHAKE256 の組（Ed448）は from_name・from_oid が返さない
                PreHash::Shake256_64 => unreachable!("未対応のコンポジット"),
            },
        }
    }

    /// 署名属性に使う digestAlgorithm の出力の最小の長さ（バイト）。
    /// ML-DSA は 2λ ビット（RFC 9882 3.3 節の表 1：44 は 256、65 は 384、87 は 512 ビット）、
    /// SLH-DSA は木のハッシュ n の 2 倍（RFC 9814 4 章）。コンポジットは PH と同じでなければならない（別に検査する）。
    pub fn min_digest_len(self) -> usize {
        use Algorithm::*;
        match self {
            MlDsa44 | SlhDsaSha2_128s | SlhDsaSha2_128f | SlhDsaShake128s | SlhDsaShake128f => 32,
            MlDsa65 | SlhDsaSha2_192s | SlhDsaSha2_192f | SlhDsaShake192s | SlhDsaShake192f => 48,
            MlDsa87 | SlhDsaSha2_256s | SlhDsaSha2_256f | SlhDsaShake256s | SlhDsaShake256f => 64,
            // 木のハッシュ SHA-256（n = 32）
            HssLms => 32,
            // 規格がないので、SP 800-208 の組のいちばん弱い木のハッシュ（n = 24）にも足りる SHA-256 以上とする
            Xmss | XmssMt => 32,
            Composite(_) => self.digest_algorithm().output_len(),
        }
    }

    /// parameters を省略した AlgorithmIdentifier
    pub fn algorithm_identifier(self) -> AlgorithmIdentifierOwned {
        AlgorithmIdentifierOwned {
            oid: self.oid(),
            parameters: None,
        }
    }
}

/// ハッシュアルゴリズム（要求の messageImprint と、署名属性の messageDigest に使う）。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DigestAlg {
    /// SHA-256（FIPS 180-4）
    Sha256,
    /// SHA-384（FIPS 180-4）
    Sha384,
    /// SHA-512（FIPS 180-4）
    Sha512,
    /// SHA3-256（FIPS 202）
    Sha3_256,
    /// SHA3-384（FIPS 202）
    Sha3_384,
    /// SHA3-512（FIPS 202）
    Sha3_512,
    /// SHAKE128（出力 256 ビット。RFC 8702）
    Shake128,
    /// SHAKE256（出力 512 ビット。RFC 8702）
    Shake256,
}

impl<'de> Deserialize<'de> for DigestAlg {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        let name = String::deserialize(d)?;
        DigestAlg::from_name(&name).ok_or_else(|| {
            serde::de::Error::custom(format!("対応していないハッシュアルゴリズムです: {name}"))
        })
    }
}

impl DigestAlg {
    /// 対応するハッシュすべて（受け付けるかどうかは設定の disabled_hashes で別に決める）
    pub const ALL: [DigestAlg; 8] = {
        use DigestAlg::*;
        [
            Sha256, Sha384, Sha512, Sha3_256, Sha3_384, Sha3_512, Shake128, Shake256,
        ]
    };
    /// 名前（`SHA-512`、`SHA3-512`、`SHAKE256` など。大文字小文字は区別しない）から求める。
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|d| d.name().eq_ignore_ascii_case(name))
    }
    /// ハッシュの OID
    pub fn oid(self) -> ObjectIdentifier {
        match self {
            DigestAlg::Sha256 => oid::SHA256,
            DigestAlg::Sha384 => oid::SHA384,
            DigestAlg::Sha512 => oid::SHA512,
            DigestAlg::Sha3_256 => oid::SHA3_256,
            DigestAlg::Sha3_384 => oid::SHA3_384,
            DigestAlg::Sha3_512 => oid::SHA3_512,
            DigestAlg::Shake128 => oid::SHAKE128,
            DigestAlg::Shake256 => oid::SHAKE256,
        }
    }
    /// OID から求める。対応しない OID（SHA-1・MD5 を含む）は None
    pub fn from_oid(o: &ObjectIdentifier) -> Option<Self> {
        Self::ALL.into_iter().find(|d| d.oid() == *o)
    }
    /// 出力の長さ（バイト）。SHAKE は CMS で使う長さ（32・64）
    pub fn output_len(self) -> usize {
        match self {
            DigestAlg::Sha256 | DigestAlg::Sha3_256 | DigestAlg::Shake128 => 32,
            DigestAlg::Sha384 | DigestAlg::Sha3_384 => 48,
            DigestAlg::Sha512 | DigestAlg::Sha3_512 | DigestAlg::Shake256 => 64,
        }
    }
    /// 設定ファイルや表示に使う名前（`SHA-512`、`SHAKE256` など）
    pub fn name(self) -> &'static str {
        match self {
            DigestAlg::Sha256 => "SHA-256",
            DigestAlg::Sha384 => "SHA-384",
            DigestAlg::Sha512 => "SHA-512",
            DigestAlg::Sha3_256 => "SHA3-256",
            DigestAlg::Sha3_384 => "SHA3-384",
            DigestAlg::Sha3_512 => "SHA3-512",
            DigestAlg::Shake128 => "SHAKE128",
            DigestAlg::Shake256 => "SHAKE256",
        }
    }
    /// `data` のハッシュ値を計算する。SHAKE は [`Self::output_len`] の長さだけ出力する
    pub fn digest(self, data: &[u8]) -> Vec<u8> {
        use shake::{ExtendableOutput, Update};
        fn xof<H: Default + Update + ExtendableOutput>(data: &[u8], len: usize) -> Vec<u8> {
            let mut h = H::default();
            h.update(data);
            let mut out = vec![0u8; len];
            h.finalize_xof_into(&mut out);
            out
        }
        let alg = match self {
            DigestAlg::Shake128 => return xof::<shake::Shake128>(data, 32),
            DigestAlg::Shake256 => return xof::<shake::Shake256>(data, 64),
            DigestAlg::Sha256 => &digest::SHA256,
            DigestAlg::Sha384 => &digest::SHA384,
            DigestAlg::Sha512 => &digest::SHA512,
            DigestAlg::Sha3_256 => &digest::SHA3_256,
            DigestAlg::Sha3_384 => &digest::SHA3_384,
            DigestAlg::Sha3_512 => &digest::SHA3_512,
        };
        digest::digest(alg, data).as_ref().to_vec()
    }
    /// SHA-2 は parameters を NULL にする実装と省略する実装があるが、ここでは省略する。
    /// SHAKE は parameters を省略しなければならない（RFC 8702）。
    pub fn algorithm_identifier(self) -> AlgorithmIdentifierOwned {
        AlgorithmIdentifierOwned {
            oid: self.oid(),
            parameters: None,
        }
    }
}

/// トークンに署名する部品。鍵ファイルの署名器と HSM（PKCS#11）の署名器がある。
pub trait TokenSigner: Send + Sync {
    /// この鍵の署名アルゴリズム
    fn algorithm(&self) -> Algorithm;
    /// 生の公開鍵（証明書の subjectPublicKey と照合する）
    fn public_key(&self) -> Vec<u8>;
    /// 署名して自己検査する。
    ///
    /// # Errors
    ///
    /// - 署名に失敗したとき（乱数を取れない場合、HSM では PKCS#11 の呼び出しの失敗を含む）
    /// - 自己検査で署名を検証できないとき（署名は返さない）
    fn sign(&self, msg: &[u8]) -> crate::Result<Vec<u8>>;
}

/// コンポジットの署名鍵（鍵ファイルと、HSM の方式1）。ctx は空（RFC 10082）。
/// 署名ごとの自己検証は `CompositeSigningKey::sign` が行う。
impl TokenSigner for CompositeSigningKey {
    fn algorithm(&self) -> Algorithm {
        Algorithm::Composite(CompositeSigningKey::algorithm(self))
    }
    fn public_key(&self) -> Vec<u8> {
        CompositeSigningKey::public_key(self).as_bytes().to_vec()
    }
    fn sign(&self, msg: &[u8]) -> crate::Result<Vec<u8>> {
        crate::error::with(crate::ErrorKind::Sign, || {
            CompositeSigningKey::sign(self, msg, b"").map_err(|e| anyhow!("署名できません: {e}"))
        })
    }
}

/// PKCS#8（DER）から署名部品を作る。
///
/// # Errors
///
/// - PKCS#8 として読めない、または鍵のアルゴリズムが `alg` と一致しないとき
/// - ML-DSA で [`MlDsaSigner::from_pkcs8`] が失敗したとき
/// - SLH-DSA を、`slh-dsa` feature なしでビルドしたとき
pub fn load_signer(alg: Algorithm, pkcs8_der: &[u8]) -> crate::Result<Box<dyn TokenSigner>> {
    load_signer_with(alg, pkcs8_der, true)
}

/// [`load_signer`] に、SLH-DSA の 2 回署名のオン・オフを付けたもの。
/// `slh_dsa_double_sign` は SLH-DSA だけに効き、ほかの方式では無視する（設定の `[tsa] slh_dsa_double_sign`）。
///
/// # Errors
///
/// [`load_signer`] と同じ。
pub fn load_signer_with(
    alg: Algorithm,
    pkcs8_der: &[u8],
    slh_dsa_double_sign: bool,
) -> crate::Result<Box<dyn TokenSigner>> {
    crate::error::with(
        crate::ErrorKind::Config,
        || -> Result<Box<dyn TokenSigner>> {
            use Algorithm::*;
            match alg {
                MlDsa44 | MlDsa65 | MlDsa87 => {
                    Ok(Box::new(MlDsaSigner::from_pkcs8(alg, pkcs8_der)?))
                }
                Composite(c) => {
                    // 鍵ファイルのコンポジットは試験用（本番は HSM）
                    let key = CompositeSigningKey::from_pkcs8_der(pkcs8_der)
                        .map_err(|e| anyhow!("コンポジットの秘密鍵を読めません: {e}"))?;
                    if key.algorithm() != c {
                        bail!("秘密鍵のアルゴリズムが設定（{}）と一致しません", c.name());
                    }
                    Ok(Box::new(key))
                }
                // 状態のある署名なので、状態ファイルを持つ lms::HssSigner で読み込む
                HssLms => bail!(
                    "HSS/LMS の鍵は状態ファイルと組で読み込みます（設定のポリシーに lms_state を書いてください）"
                ),
                // 状態のある署名なので、状態ファイルを持つ xmss::XmssSigner で読み込む
                Xmss | XmssMt => bail!(
                    "XMSS の鍵は状態ファイルと組で読み込みます（設定のポリシーに xmss_state を書いてください）"
                ),
                _ => load_slh_dsa(alg, pkcs8_der, slh_dsa_double_sign),
            }
        },
    )
}

/// 署名を公開鍵で検証する（検証コマンドと自己検査で使う）。
///
/// # Errors
///
/// - 公開鍵や署名の形式が不正なとき、または署名が合わないとき
/// - SLH-DSA を、`slh-dsa` feature なしでビルドしたとき
pub fn verify_signature(
    alg: Algorithm,
    public_key: &[u8],
    msg: &[u8],
    sig: &[u8],
) -> crate::Result<()> {
    crate::error::with(crate::ErrorKind::Signature, || {
        use Algorithm::*;
        match alg {
            MlDsa44 | MlDsa65 | MlDsa87 => {
                UnparsedPublicKey::new(ml_dsa_verify_alg(alg), public_key)
                    .verify(msg, sig)
                    .map_err(|_| anyhow!("署名の検証に失敗しました"))
            }
            // RFC 10082：CMS では ctx は空
            Composite(c) => CompositePublicKey::from_bytes(c, public_key)
                .and_then(|pk| pk.verify(msg, sig, b""))
                .map_err(|e| anyhow!("署名の検証に失敗しました: {e}")),
            HssLms => verify_hss_lms(public_key, msg, sig),
            Xmss => Ok(crate::xmss::verify(false, public_key, msg, sig)?),
            XmssMt => Ok(crate::xmss::verify(true, public_key, msg, sig)?),
            _ => verify_slh_dsa(alg, public_key, msg, sig),
        }
    })
}

fn ml_dsa_verify_alg(alg: Algorithm) -> &'static lc_sig::PqdsaVerificationAlgorithm {
    match alg {
        Algorithm::MlDsa44 => &lc_sig::ML_DSA_44,
        Algorithm::MlDsa65 => &lc_sig::ML_DSA_65,
        _ => &lc_sig::ML_DSA_87,
    }
}

/// aws-lc-rs の鍵で ML-DSA の署名をする部品（pure、context は空）
pub struct MlDsaSigner {
    alg: Algorithm,
    key: PqdsaKeyPair,
}

impl MlDsaSigner {
    /// seed 形式、expandedKey 形式、両方を含む形式のいずれも受け付ける。
    /// 両方を含む場合、aws-lc-rs が seed と expandedKey の一致を確かめる。
    ///
    /// # Errors
    ///
    /// - `alg` が ML-DSA でないとき
    /// - `fips` feature のとき、expandedKey だけの形式の鍵
    /// - aws-lc-rs が鍵を読めないとき（形式の不正、seed と expandedKey の不一致など）
    pub fn from_pkcs8(alg: Algorithm, pkcs8_der: &[u8]) -> crate::Result<Self> {
        crate::error::with(crate::ErrorKind::Config, || {
            let signing = match alg {
                Algorithm::MlDsa44 => &lc_sig::ML_DSA_44_SIGNING,
                Algorithm::MlDsa65 => &lc_sig::ML_DSA_65_SIGNING,
                Algorithm::MlDsa87 => &lc_sig::ML_DSA_87_SIGNING,
                _ => bail!("ML-DSA ではありません"),
            };
            // AWS-LC の FIPS 版 4.x は、expandedKey だけの鍵の tr・t0 の不整合（RFC 9881 付録C.4）を
            // 読み込みで拒否しない（FIPS 版でない 5.x は拒否する）。t0 の不整合は署名と検証でも見つからないため、
            // FIPS 版では seed を含む形式だけを受け付ける（seed があれば AWS-LC が鍵を作り直して確かめる）
            #[cfg(feature = "fips")]
            if mldsa_expanded_key_only(pkcs8_der) {
                bail!(
                    "{} の秘密鍵が expandedKey だけの形式です。FIPS 版では seed を含む形式を使ってください",
                    alg.name()
                );
            }
            let key = PqdsaKeyPair::from_pkcs8(signing, pkcs8_der)
                .map_err(|e| anyhow!("{} の秘密鍵を読み込めません: {e}", alg.name()))?;
            Ok(Self { alg, key })
        })
    }
}

/// ML-DSA の PKCS#8 の privateKey が expandedKey だけの形式（OCTET STRING）かどうか（RFC 9881 6 章）。
/// seed は [0]（0x80）、両方は SEQUENCE（0x30）、expandedKey だけは OCTET STRING（0x04）で始まる。
/// 読めないものは false を返し、判断は aws-lc-rs の読み込みに任せる。
#[cfg(feature = "fips")]
fn mldsa_expanded_key_only(pkcs8_der: &[u8]) -> bool {
    use der::{Decode, Reader, asn1::Any, asn1::OctetString};
    let parse = || -> der::Result<bool> {
        let outer = Any::from_der(pkcs8_der)?;
        let mut r = der::SliceReader::new(outer.value())?;
        let _version: Any = r.decode()?;
        let _algorithm: Any = r.decode()?;
        let private_key: OctetString = r.decode()?;
        Ok(private_key.as_bytes().first() == Some(&0x04))
    };
    parse().unwrap_or(false)
}

impl TokenSigner for MlDsaSigner {
    fn algorithm(&self) -> Algorithm {
        self.alg
    }
    fn public_key(&self) -> Vec<u8> {
        self.key.public_key().as_ref().to_vec()
    }
    fn sign(&self, msg: &[u8]) -> crate::Result<Vec<u8>> {
        crate::error::with(crate::ErrorKind::Sign, || {
            let mut sig = vec![0u8; self.key.algorithm().signature_len()];
            let n = self
                .key
                .sign(msg, &mut sig)
                .map_err(|_| anyhow!("署名に失敗しました"))?;
            sig.truncate(n);
            // 自己検証
            verify_signature(self.alg, &self.public_key(), msg, &sig)
                .context("自己検証に失敗しました（署名を破棄します）")?;
            Ok(sig)
        })
    }
}

// ---------------- SLH-DSA ----------------

#[cfg(feature = "slh-dsa")]
mod slh {
    // 同じファイルの中の内部のモジュールなので、親の名前をまとめて使う
    #[allow(clippy::wildcard_imports)]
    use super::*;
    use slh_dsa::{ParameterSet, Signature, SigningKey, VerifyingKey};

    pub struct SlhDsaSigner<P: ParameterSet> {
        pub alg: Algorithm,
        pub key: SigningKey<P>,
        /// 同じ乱数で 2 回署名し、一致を確かめる
        pub double_sign: bool,
    }

    pub fn load<P: ParameterSet + 'static>(
        alg: Algorithm,
        pkcs8_der: &[u8],
        double_sign: bool,
    ) -> Result<Box<dyn TokenSigner>> {
        let pki = pkcs8_private_key(pkcs8_der)?;
        if pki.0 != alg.oid() {
            bail!("秘密鍵のアルゴリズムが設定（{}）と一致しません", alg.name());
        }
        let key = SigningKey::<P>::try_from(pki.1.as_slice())
            .map_err(|_| anyhow!("{} の秘密鍵を読み込めません", alg.name()))?;
        Ok(Box::new(SlhDsaSigner {
            alg,
            key,
            double_sign,
        }))
    }

    impl<P: ParameterSet> TokenSigner for SlhDsaSigner<P> {
        fn algorithm(&self) -> Algorithm {
            self.alg
        }
        fn public_key(&self) -> Vec<u8> {
            AsRef::<VerifyingKey<P>>::as_ref(&self.key).to_vec()
        }
        fn sign(&self, msg: &[u8]) -> crate::Result<Vec<u8>> {
            crate::error::with(crate::ErrorKind::Sign, || {
                // FIPS 205 の乱数付き方式。乱数は OS の CSPRNG（aws-lc-rs 経由）から取る。
                let n = AsRef::<VerifyingKey<P>>::as_ref(&self.key).to_vec().len() / 2;
                let mut rand = Zeroizing::new(vec![0u8; n]);
                aws_lc_rs::rand::fill(&mut rand).map_err(|_| anyhow!("乱数を取得できません"))?;
                let sign_once = || -> Result<Vec<u8>> {
                    Ok(self
                        .key
                        .try_sign_with_context(msg, &[], Some(&rand))
                        .map_err(|_| anyhow!("署名に失敗しました"))?
                        .to_vec())
                };
                let s1 = sign_once()?;
                // 同じ乱数で 2 回署名し、一致を確かめる。SLH-DSA は乱数を決めれば署名が決まるので、
                // 一致しなければ計算の途中で故障が起きたとみなす（署名後の検証だけでは防げない。RFC 9909 §9）
                let s1 = if self.double_sign {
                    check_same_twice(s1, sign_once)?
                } else {
                    s1
                };
                // 公開鍵で検証してから使う（RFC 9909 §9）。故障による誤った署名に加えて、
                // 秘密鍵と鍵ファイルの中の公開鍵（PK.root）が合っていない鍵も、ここで検出する
                if verify_slh_dsa(self.alg, &self.public_key(), msg, &s1).is_err() {
                    bail!("自己検査で署名を検証できません（署名を破棄します）");
                }
                Ok(s1)
            })
        }
    }

    pub fn verify<P: ParameterSet>(public_key: &[u8], msg: &[u8], sig: &[u8]) -> Result<()> {
        let vk =
            VerifyingKey::<P>::try_from(public_key).map_err(|_| anyhow!("公開鍵が不正です"))?;
        let sig = Signature::<P>::try_from(sig).map_err(|_| anyhow!("署名の形式が不正です"))?;
        vk.try_verify_with_context(msg, &[], &sig)
            .map_err(|_| anyhow!("署名の検証に失敗しました"))
    }
}

#[cfg(feature = "lms")]
fn verify_hss_lms(pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<()> {
    Ok(crate::lms::verify(pk, msg, sig)?)
}

#[cfg(not(feature = "lms"))]
fn verify_hss_lms(_: &[u8], _: &[u8], _: &[u8]) -> Result<()> {
    bail!("HSS-LMS を検証するには `lms` feature を有効にしてビルドしてください")
}

/// PKCS#8 の (アルゴリズム OID, privateKey の中身) を取り出す。
#[allow(dead_code)]
pub(crate) fn pkcs8_private_key(
    der_bytes: &[u8],
) -> Result<(ObjectIdentifier, Zeroizing<Vec<u8>>)> {
    use der::{Decode, Sequence, asn1::OctetString};
    #[derive(Sequence)]
    struct OneAsymmetricKey {
        version: u8,
        algorithm: AlgorithmIdentifierOwned,
        private_key: OctetString,
        #[asn1(
            context_specific = "0",
            tag_mode = "IMPLICIT",
            constructed = "true",
            optional = "true"
        )]
        attributes: Option<x509_cert::attr::Attributes>,
        #[asn1(context_specific = "1", tag_mode = "IMPLICIT", optional = "true")]
        public_key: Option<der::asn1::BitString>,
    }
    let k = OneAsymmetricKey::from_der(der_bytes).context("PKCS#8 の形式が不正です")?;
    if k.version > 1 || k.algorithm.parameters.is_some() {
        bail!("PKCS#8 の形式が不正です");
    }
    Ok((
        k.algorithm.oid,
        Zeroizing::new(k.private_key.as_bytes().to_vec()),
    ))
}

/// 1 回目の署名 `first` と、`again` でもう一度作った署名を比べ、一致すれば `first` を返す。
/// 一致しなければ、故障の疑いとして両方を捨ててエラーにする。
#[cfg_attr(not(feature = "slh-dsa"), allow(dead_code))]
fn check_same_twice(first: Vec<u8>, again: impl FnOnce() -> Result<Vec<u8>>) -> Result<Vec<u8>> {
    let second = again()?;
    if first != second {
        bail!("同じ乱数で 2 回作った署名が一致しません（故障の疑いがあるので、署名を破棄します）");
    }
    Ok(first)
}

#[cfg(feature = "slh-dsa")]
fn load_slh_dsa(alg: Algorithm, pkcs8_der: &[u8], twice: bool) -> Result<Box<dyn TokenSigner>> {
    use Algorithm::*;
    // SLH-DSA の 12 種のパラメータセットの型をまとめて取り込む
    #[allow(clippy::wildcard_imports)]
    use slh_dsa::*;
    match alg {
        SlhDsaSha2_128s => slh::load::<Sha2_128s>(alg, pkcs8_der, twice),
        SlhDsaSha2_128f => slh::load::<Sha2_128f>(alg, pkcs8_der, twice),
        SlhDsaSha2_192s => slh::load::<Sha2_192s>(alg, pkcs8_der, twice),
        SlhDsaSha2_192f => slh::load::<Sha2_192f>(alg, pkcs8_der, twice),
        SlhDsaSha2_256s => slh::load::<Sha2_256s>(alg, pkcs8_der, twice),
        SlhDsaSha2_256f => slh::load::<Sha2_256f>(alg, pkcs8_der, twice),
        SlhDsaShake128s => slh::load::<Shake128s>(alg, pkcs8_der, twice),
        SlhDsaShake128f => slh::load::<Shake128f>(alg, pkcs8_der, twice),
        SlhDsaShake192s => slh::load::<Shake192s>(alg, pkcs8_der, twice),
        SlhDsaShake192f => slh::load::<Shake192f>(alg, pkcs8_der, twice),
        SlhDsaShake256s => slh::load::<Shake256s>(alg, pkcs8_der, twice),
        SlhDsaShake256f => slh::load::<Shake256f>(alg, pkcs8_der, twice),
        _ => unreachable!(),
    }
}

#[cfg(feature = "slh-dsa")]
fn verify_slh_dsa(alg: Algorithm, pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<()> {
    use Algorithm::*;
    // SLH-DSA の 12 種のパラメータセットの型をまとめて取り込む
    #[allow(clippy::wildcard_imports)]
    use slh_dsa::*;
    match alg {
        SlhDsaSha2_128s => slh::verify::<Sha2_128s>(pk, msg, sig),
        SlhDsaSha2_128f => slh::verify::<Sha2_128f>(pk, msg, sig),
        SlhDsaSha2_192s => slh::verify::<Sha2_192s>(pk, msg, sig),
        SlhDsaSha2_192f => slh::verify::<Sha2_192f>(pk, msg, sig),
        SlhDsaSha2_256s => slh::verify::<Sha2_256s>(pk, msg, sig),
        SlhDsaSha2_256f => slh::verify::<Sha2_256f>(pk, msg, sig),
        SlhDsaShake128s => slh::verify::<Shake128s>(pk, msg, sig),
        SlhDsaShake128f => slh::verify::<Shake128f>(pk, msg, sig),
        SlhDsaShake192s => slh::verify::<Shake192s>(pk, msg, sig),
        SlhDsaShake192f => slh::verify::<Shake192f>(pk, msg, sig),
        SlhDsaShake256s => slh::verify::<Shake256s>(pk, msg, sig),
        SlhDsaShake256f => slh::verify::<Shake256f>(pk, msg, sig),
        _ => unreachable!(),
    }
}

#[cfg(not(feature = "slh-dsa"))]
fn load_slh_dsa(alg: Algorithm, _: &[u8], _: bool) -> Result<Box<dyn TokenSigner>> {
    bail!(
        "{} を使うには `slh-dsa` feature を有効にしてビルドしてください",
        alg.name()
    )
}

#[cfg(not(feature = "slh-dsa"))]
fn verify_slh_dsa(alg: Algorithm, _: &[u8], _: &[u8], _: &[u8]) -> Result<()> {
    bail!(
        "{} を検証するには `slh-dsa` feature を有効にしてビルドしてください",
        alg.name()
    )
}

#[cfg(test)]
mod double_sign_tests {
    use super::check_same_twice;

    /// 2 回の署名が一致すれば 1 回目を返し、1 バイトでも違えば捨てる（故障を模した値で確かめる）
    #[test]
    fn mismatch_is_refused() {
        let sig = vec![1u8, 2, 3, 4];
        assert_eq!(
            check_same_twice(sig.clone(), || Ok(sig.clone())).unwrap(),
            sig
        );
        let mut broken = sig.clone();
        broken[2] ^= 0x01;
        let e = check_same_twice(sig.clone(), || Ok(broken)).unwrap_err();
        assert!(e.to_string().contains("一致しません"), "{e}");
        assert!(check_same_twice(sig, || anyhow::bail!("2 回目の署名に失敗")).is_err());
    }
}

#[cfg(test)]
mod digest_tests {
    use super::DigestAlg;

    /// SHAKE の出力（CMS での長さ：SHAKE128 は 256 ビット、SHAKE256 は 512 ビット）。期待値は Python の hashlib と同じ
    #[test]
    fn shake_known_answers() {
        let cases = [
            (
                DigestAlg::Shake128,
                &b""[..],
                "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26",
            ),
            (
                DigestAlg::Shake128,
                b"abc",
                "5881092dd818bf5cf8a3ddb793fbcba74097d5c526a6d35f97b83351940f2cc8",
            ),
            (
                DigestAlg::Shake256,
                b"",
                "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762fd75dc4ddd8c0f200cb05019d67b592f6fc821c49479ab48640292eacb3b7c4be",
            ),
            (
                DigestAlg::Shake256,
                b"abc",
                "483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739d5a15bef186a5386c75744c0527e1faa9f8726e462a12a4feb06bd8801e751e4",
            ),
        ];
        for (d, m, want) in cases {
            assert_eq!(hex::encode(d.digest(m)), want, "{}", d.name());
            assert_eq!(d.digest(m).len(), d.output_len());
        }
    }

    #[test]
    fn names_and_oids_roundtrip() {
        for d in DigestAlg::ALL {
            assert_eq!(DigestAlg::from_name(d.name()), Some(d));
            assert_eq!(DigestAlg::from_oid(&d.oid()), Some(d));
        }
        assert_eq!(DigestAlg::from_name("shake256"), Some(DigestAlg::Shake256));
    }
}
