//! RFC 10073 コンポジット ML-DSA の部品。設計：`docs/composite-design.md`。
//!
//! 自前で書くのは「組み合わせ」だけ（M′ の組み立て、鍵と署名の連結と分割、成分の鍵の検査、
//! 成分の呼び出し）。暗号の計算は次に任せる。
//! - ML-DSA：AWS-LC（`mldsa-lc`。aws-lc-rs 1.19 は context を指定できないので、context = Label を入れた external μ を作って署名させる）
//! - RSA・ECDSA・Ed25519・ハッシュ・乱数：aws-lc-rs
//!
//! トークンの発行（ポリシー、証明書、HSM）は、ここでは扱わない。
use std::fmt;

use aws_lc_rs::{
    digest,
    rand::{self as lc_rand, SystemRandom},
    signature::{self as lc_sig, EcdsaKeyPair, Ed25519KeyPair, KeyPair, RsaKeyPair},
};
use der::{
    Decode, Encode, Sequence,
    asn1::{AnyRef, BitStringRef, ObjectIdentifier, OctetStringRef, UintRef},
};
use spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned};
use zeroize::Zeroizing;

/// 2.2 節の Prefix（ASCII、32 バイト）。
pub const PREFIX: &[u8; 32] = b"CompositeAlgorithmSignatures2025";
/// ML-DSA の秘密鍵（seed）の長さ（4.2 節）。
pub const SEED_LEN: usize = 32;
/// ctx の最大長（3.2 節・3.3 節の手順1）。
pub const MAX_CTX_LEN: usize = 255;

// ---------------------------------------------------------------------------
// エラー
// ---------------------------------------------------------------------------

/// コンポジットの処理のエラー。
///
/// 検証の失敗は理由を問わず [`CompositeError::InvalidSignature`] の一つにまとめる（設計 3.3 節の7）。
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CompositeError {
    /// ctx が 255 バイトを超えている。
    ContextTooLong,
    /// このアルゴリズムの成分を扱えない（brainpool、Ed448）。
    Unsupported(CompositeAlg),
    /// OID がコンポジットのものではない、または AlgorithmIdentifier の形が不正。
    UnknownAlgorithm,
    /// 署名が不正（形の誤り、どちらかの成分の検証の失敗を含む）。
    InvalidSignature,
    /// 公開鍵の形が不正。
    InvalidPublicKey,
    /// 秘密鍵の形が不正、または公開鍵と一致しない。理由は固定の文字列で、鍵の値は含めない。
    InvalidPrivateKey(&'static str),
    /// 署名の生成に失敗した（乱数、成分の失敗、自己検証の失敗）。片方だけの署名は返さない。
    SigningFailed,
}

impl fmt::Display for CompositeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ContextTooLong => write!(f, "ctx が 255 バイトを超えています"),
            Self::Unsupported(a) => write!(f, "{} には対応していません", a.name()),
            Self::UnknownAlgorithm => write!(f, "コンポジットのアルゴリズムではありません"),
            Self::InvalidSignature => write!(f, "署名が不正です"),
            Self::InvalidPublicKey => write!(f, "公開鍵の形式が不正です"),
            Self::InvalidPrivateKey(why) => write!(f, "秘密鍵が不正です（{why}）"),
            Self::SigningFailed => write!(f, "署名の生成に失敗しました"),
        }
    }
}

impl std::error::Error for CompositeError {}

impl CompositeError {
    /// ライブラリのエラーの種類（[`crate::error::ErrorKind`]）に当てはめる。
    pub const fn kind(&self) -> crate::error::ErrorKind {
        use crate::error::ErrorKind;
        match self {
            Self::ContextTooLong | Self::InvalidPublicKey => ErrorKind::Format,
            Self::Unsupported(_) | Self::UnknownAlgorithm => ErrorKind::Algorithm,
            Self::InvalidSignature => ErrorKind::Signature,
            Self::InvalidPrivateKey(_) => ErrorKind::Config,
            Self::SigningFailed => ErrorKind::Sign,
        }
    }
}

type Result<T> = std::result::Result<T, CompositeError>;

// ---------------------------------------------------------------------------
// アルゴリズムの表（RFC 10073 6 章、6.1 節）
// ---------------------------------------------------------------------------

/// ML-DSA の成分（表1）。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MlDsaLevel {
    /// ML-DSA-44（FIPS 204）
    L44,
    /// ML-DSA-65（FIPS 204）
    L65,
    /// ML-DSA-87（FIPS 204）
    L87,
}

impl MlDsaLevel {
    /// 公開鍵の長さ（バイト、FIPS 204 の表2）
    pub const fn public_key_len(self) -> usize {
        match self {
            Self::L44 => 1312,
            Self::L65 => 1952,
            Self::L87 => 2592,
        }
    }
    /// 署名の長さ（バイト、FIPS 204 の表2）
    pub const fn signature_len(self) -> usize {
        match self {
            Self::L44 => 2420,
            Self::L65 => 3309,
            Self::L87 => 4627,
        }
    }
}

/// 事前ハッシュ PH（名前の末尾。古典成分の内部ハッシュとは別物）。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PreHash {
    /// SHA-256（32 バイト）
    Sha256,
    /// SHA-512（64 バイト）
    Sha512,
    /// SHAKE256 の 64 バイト出力（Ed448 の組だけ。未対応）。
    Shake256_64,
}

/// RSA 成分の内部ハッシュ。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RsaHash {
    /// SHA-256（RSA2048・RSA3072 の組）
    Sha256,
    /// SHA-384（RSA4096 の組）
    Sha384,
}

/// ECDSA 成分の曲線。内部ハッシュは曲線で決まる（P-256 と BP256 は SHA-256、P-384 と BP384 は SHA-384、P-521 は SHA-512）。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Curve {
    /// NIST P-256（secp256r1）
    P256,
    /// NIST P-384（secp384r1）
    P384,
    /// NIST P-521（secp521r1）
    P521,
    /// brainpoolP256r1（RFC 5639）
    BrainpoolP256r1,
    /// brainpoolP384r1（RFC 5639）
    BrainpoolP384r1,
}

impl Curve {
    /// 曲線の OID（namedCurve。NIST の曲線は RFC 5480、brainpool は RFC 5639）
    pub fn oid(self) -> ObjectIdentifier {
        ObjectIdentifier::new_unwrap(match self {
            Self::P256 => "1.2.840.10045.3.1.7",
            Self::P384 => "1.3.132.0.34",
            Self::P521 => "1.3.132.0.35",
            Self::BrainpoolP256r1 => "1.3.36.3.3.2.8.1.1.7",
            Self::BrainpoolP384r1 => "1.3.36.3.3.2.8.1.1.11",
        })
    }
    /// 体の大きさ（バイト）。秘密鍵の長さと、非圧縮点の X・Y の長さ。
    pub const fn field_len(self) -> usize {
        match self {
            Self::P256 | Self::BrainpoolP256r1 => 32,
            Self::P384 | Self::BrainpoolP384r1 => 48,
            Self::P521 => 66,
        }
    }
}

/// 古典成分。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Trad {
    /// RSASSA-PSS（MGF1 は同じハッシュ、salt はハッシュ長：表2・表3）。
    RsaPss {
        /// 法の長さ（ビット）
        bits: usize,
        /// 内部ハッシュ（MGF1 も同じ）
        hash: RsaHash,
    },
    /// RSASSA-PKCS1-v1_5。
    RsaPkcs15 {
        /// 法の長さ（ビット）
        bits: usize,
        /// 内部ハッシュ
        hash: RsaHash,
    },
    /// ECDSA（内部ハッシュは曲線で決まる）
    Ecdsa(Curve),
    /// Ed25519（RFC 8032）
    Ed25519,
    /// Ed448（RFC 8032。aws-lc-rs が扱えないため未対応）
    Ed448,
}

/// RFC 10073 6 章のコンポジットのアルゴリズム（18 種）。
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum CompositeAlg {
    /// id-MLDSA44-RSA2048-PSS-SHA256（RFC 10073）
    MlDsa44Rsa2048PssSha256,
    /// id-MLDSA44-RSA2048-PKCS15-SHA256（RFC 10073）
    MlDsa44Rsa2048Pkcs15Sha256,
    /// id-MLDSA44-Ed25519-SHA512（RFC 10073）
    MlDsa44Ed25519Sha512,
    /// id-MLDSA44-ECDSA-P256-SHA256（RFC 10073）
    MlDsa44EcdsaP256Sha256,
    /// id-MLDSA65-RSA3072-PSS-SHA512（RFC 10073）
    MlDsa65Rsa3072PssSha512,
    /// id-MLDSA65-RSA3072-PKCS15-SHA512（RFC 10073）
    MlDsa65Rsa3072Pkcs15Sha512,
    /// id-MLDSA65-RSA4096-PSS-SHA512（RFC 10073）
    MlDsa65Rsa4096PssSha512,
    /// id-MLDSA65-RSA4096-PKCS15-SHA512（RFC 10073）
    MlDsa65Rsa4096Pkcs15Sha512,
    /// id-MLDSA65-ECDSA-P256-SHA512（RFC 10073）
    MlDsa65EcdsaP256Sha512,
    /// id-MLDSA65-ECDSA-P384-SHA512（RFC 10073）
    MlDsa65EcdsaP384Sha512,
    /// id-MLDSA65-ECDSA-brainpoolP256r1-SHA512（RFC 10073）
    MlDsa65EcdsaBrainpoolP256r1Sha512,
    /// id-MLDSA65-Ed25519-SHA512（RFC 10073）
    MlDsa65Ed25519Sha512,
    /// id-MLDSA87-ECDSA-P384-SHA512（RFC 10073）
    MlDsa87EcdsaP384Sha512,
    /// id-MLDSA87-ECDSA-brainpoolP384r1-SHA512（RFC 10073）
    MlDsa87EcdsaBrainpoolP384r1Sha512,
    /// id-MLDSA87-Ed448-SHAKE256（RFC 10073）
    MlDsa87Ed448Shake256,
    /// id-MLDSA87-RSA3072-PSS-SHA512（RFC 10073）
    MlDsa87Rsa3072PssSha512,
    /// id-MLDSA87-RSA4096-PSS-SHA512（RFC 10073）
    MlDsa87Rsa4096PssSha512,
    /// id-MLDSA87-ECDSA-P521-SHA512（RFC 10073）
    MlDsa87EcdsaP521Sha512,
}

struct Params {
    /// OID `1.3.6.1.5.5.7.6.<arc>` の最後の値。
    arc: u32,
    /// RFC 10073 の名前（`id-` を除く）。
    name: &'static str,
    label: &'static str,
    ph: PreHash,
    mldsa: MlDsaLevel,
    trad: Trad,
}

const fn p(
    arc: u32,
    name: &'static str,
    label: &'static str,
    ph: PreHash,
    mldsa: MlDsaLevel,
    trad: Trad,
) -> Params {
    Params {
        arc,
        name,
        label,
        ph,
        mldsa,
        trad,
    }
}

impl CompositeAlg {
    /// 18 種すべて（aws-lc-rs で扱えないものも含む。[`Self::is_supported`] で絞る）
    pub const ALL: [CompositeAlg; 18] = {
        use CompositeAlg::*;
        [
            MlDsa44Rsa2048PssSha256,
            MlDsa44Rsa2048Pkcs15Sha256,
            MlDsa44Ed25519Sha512,
            MlDsa44EcdsaP256Sha256,
            MlDsa65Rsa3072PssSha512,
            MlDsa65Rsa3072Pkcs15Sha512,
            MlDsa65Rsa4096PssSha512,
            MlDsa65Rsa4096Pkcs15Sha512,
            MlDsa65EcdsaP256Sha512,
            MlDsa65EcdsaP384Sha512,
            MlDsa65EcdsaBrainpoolP256r1Sha512,
            MlDsa65Ed25519Sha512,
            MlDsa87EcdsaP384Sha512,
            MlDsa87EcdsaBrainpoolP384r1Sha512,
            MlDsa87Ed448Shake256,
            MlDsa87Rsa3072PssSha512,
            MlDsa87Rsa4096PssSha512,
            MlDsa87EcdsaP521Sha512,
        ]
    };

    // RFC 10073 の 18 種の表をそのまま写した対応表なので、分けずに 1 つの関数に置く
    #[allow(clippy::too_many_lines)]
    const fn params(self) -> Params {
        use CompositeAlg::*;
        use Curve::*;
        use MlDsaLevel::*;
        use PreHash::*;
        use RsaHash::Sha256 as R256;
        use RsaHash::Sha384 as R384;
        match self {
            MlDsa44Rsa2048PssSha256 => p(
                37,
                "MLDSA44-RSA2048-PSS-SHA256",
                "COMPSIG-MLDSA44-RSA2048-PSS-SHA256",
                Sha256,
                L44,
                Trad::RsaPss {
                    bits: 2048,
                    hash: R256,
                },
            ),
            MlDsa44Rsa2048Pkcs15Sha256 => p(
                38,
                "MLDSA44-RSA2048-PKCS15-SHA256",
                "COMPSIG-MLDSA44-RSA2048-PKCS15-SHA256",
                Sha256,
                L44,
                Trad::RsaPkcs15 {
                    bits: 2048,
                    hash: R256,
                },
            ),
            MlDsa44Ed25519Sha512 => p(
                39,
                "MLDSA44-Ed25519-SHA512",
                "COMPSIG-MLDSA44-Ed25519-SHA512",
                Sha512,
                L44,
                Trad::Ed25519,
            ),
            MlDsa44EcdsaP256Sha256 => p(
                40,
                "MLDSA44-ECDSA-P256-SHA256",
                "COMPSIG-MLDSA44-ECDSA-P256-SHA256",
                Sha256,
                L44,
                Trad::Ecdsa(P256),
            ),
            MlDsa65Rsa3072PssSha512 => p(
                41,
                "MLDSA65-RSA3072-PSS-SHA512",
                "COMPSIG-MLDSA65-RSA3072-PSS-SHA512",
                Sha512,
                L65,
                Trad::RsaPss {
                    bits: 3072,
                    hash: R256,
                },
            ),
            MlDsa65Rsa3072Pkcs15Sha512 => p(
                42,
                "MLDSA65-RSA3072-PKCS15-SHA512",
                "COMPSIG-MLDSA65-RSA3072-PKCS15-SHA512",
                Sha512,
                L65,
                Trad::RsaPkcs15 {
                    bits: 3072,
                    hash: R256,
                },
            ),
            MlDsa65Rsa4096PssSha512 => p(
                43,
                "MLDSA65-RSA4096-PSS-SHA512",
                "COMPSIG-MLDSA65-RSA4096-PSS-SHA512",
                Sha512,
                L65,
                Trad::RsaPss {
                    bits: 4096,
                    hash: R384,
                },
            ),
            MlDsa65Rsa4096Pkcs15Sha512 => p(
                44,
                "MLDSA65-RSA4096-PKCS15-SHA512",
                "COMPSIG-MLDSA65-RSA4096-PKCS15-SHA512",
                Sha512,
                L65,
                Trad::RsaPkcs15 {
                    bits: 4096,
                    hash: R384,
                },
            ),
            MlDsa65EcdsaP256Sha512 => p(
                45,
                "MLDSA65-ECDSA-P256-SHA512",
                "COMPSIG-MLDSA65-ECDSA-P256-SHA512",
                Sha512,
                L65,
                Trad::Ecdsa(P256),
            ),
            MlDsa65EcdsaP384Sha512 => p(
                46,
                "MLDSA65-ECDSA-P384-SHA512",
                "COMPSIG-MLDSA65-ECDSA-P384-SHA512",
                Sha512,
                L65,
                Trad::Ecdsa(P384),
            ),
            MlDsa65EcdsaBrainpoolP256r1Sha512 => p(
                47,
                "MLDSA65-ECDSA-brainpoolP256r1-SHA512",
                "COMPSIG-MLDSA65-ECDSA-BP256-SHA512",
                Sha512,
                L65,
                Trad::Ecdsa(BrainpoolP256r1),
            ),
            MlDsa65Ed25519Sha512 => p(
                48,
                "MLDSA65-Ed25519-SHA512",
                "COMPSIG-MLDSA65-Ed25519-SHA512",
                Sha512,
                L65,
                Trad::Ed25519,
            ),
            MlDsa87EcdsaP384Sha512 => p(
                49,
                "MLDSA87-ECDSA-P384-SHA512",
                "COMPSIG-MLDSA87-ECDSA-P384-SHA512",
                Sha512,
                L87,
                Trad::Ecdsa(P384),
            ),
            MlDsa87EcdsaBrainpoolP384r1Sha512 => p(
                50,
                "MLDSA87-ECDSA-brainpoolP384r1-SHA512",
                "COMPSIG-MLDSA87-ECDSA-BP384-SHA512",
                Sha512,
                L87,
                Trad::Ecdsa(BrainpoolP384r1),
            ),
            MlDsa87Ed448Shake256 => p(
                51,
                "MLDSA87-Ed448-SHAKE256",
                "COMPSIG-MLDSA87-Ed448-SHAKE256",
                Shake256_64,
                L87,
                Trad::Ed448,
            ),
            MlDsa87Rsa3072PssSha512 => p(
                52,
                "MLDSA87-RSA3072-PSS-SHA512",
                "COMPSIG-MLDSA87-RSA3072-PSS-SHA512",
                Sha512,
                L87,
                Trad::RsaPss {
                    bits: 3072,
                    hash: R256,
                },
            ),
            MlDsa87Rsa4096PssSha512 => p(
                53,
                "MLDSA87-RSA4096-PSS-SHA512",
                "COMPSIG-MLDSA87-RSA4096-PSS-SHA512",
                Sha512,
                L87,
                Trad::RsaPss {
                    bits: 4096,
                    hash: R384,
                },
            ),
            MlDsa87EcdsaP521Sha512 => p(
                54,
                "MLDSA87-ECDSA-P521-SHA512",
                "COMPSIG-MLDSA87-ECDSA-P521-SHA512",
                Sha512,
                L87,
                Trad::Ecdsa(P521),
            ),
        }
    }

    /// OID の最後の値（37〜54）。
    pub const fn oid_arc(self) -> u32 {
        self.params().arc
    }

    /// OID `1.3.6.1.5.5.7.6.<37..54>`。
    ///
    /// # Panics
    ///
    /// 起こりえない：固定の OID に 37〜54 の値を 1 つ足すだけなので、OID の長さの上限に届かないため。
    pub fn oid(self) -> ObjectIdentifier {
        ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.6")
            .push_arc(self.oid_arc())
            .expect("固定の OID")
    }

    /// OID から求める（18 種のどれか。扱えないものも返す）。コンポジットの OID でなければ None
    pub fn from_oid(oid: &ObjectIdentifier) -> Option<Self> {
        Self::ALL.into_iter().find(|a| a.oid() == *oid)
    }

    /// RFC 10073 の名前（`id-` を除く）。
    pub const fn name(self) -> &'static str {
        self.params().name
    }

    /// Label（ASCII）。
    pub const fn label(self) -> &'static str {
        self.params().label
    }

    /// M′ に入れる事前ハッシュ PH
    pub const fn pre_hash(self) -> PreHash {
        self.params().ph
    }

    /// ML-DSA 成分の水準
    pub const fn mldsa(self) -> MlDsaLevel {
        self.params().mldsa
    }

    /// 古典成分の種類
    pub const fn trad(self) -> Trad {
        self.params().trad
    }

    /// 128 ビット級の古典成分（ECDSA P-256・brainpoolP256r1、Ed25519）を含むか。
    /// これらは既定で使えず、設定で明示的に有効にしたときだけ使う。
    pub const fn needs_explicit_enable(self) -> bool {
        matches!(
            self.trad(),
            Trad::Ecdsa(Curve::P256 | Curve::BrainpoolP256r1) | Trad::Ed25519
        )
    }

    /// aws-lc-rs で成分を扱えるか（brainpool と Ed448 は扱えない）。
    pub const fn is_supported(self) -> bool {
        !matches!(
            self.trad(),
            Trad::Ed448 | Trad::Ecdsa(Curve::BrainpoolP256r1 | Curve::BrainpoolP384r1)
        )
    }

    /// AlgorithmIdentifier（parameters は absent：5 章）。
    pub fn algorithm_identifier(self) -> AlgorithmIdentifierOwned {
        AlgorithmIdentifierOwned {
            oid: self.oid(),
            parameters: None,
        }
    }

    /// AlgorithmIdentifier から求める。parameters があれば不正とする。
    ///
    /// # Errors
    ///
    /// - parameters があるとき、または OID がコンポジットのものでないとき（[`CompositeError::UnknownAlgorithm`]）
    pub fn from_algorithm_identifier(ai: &AlgorithmIdentifierOwned) -> Result<Self> {
        if ai.parameters.is_some() {
            return Err(CompositeError::UnknownAlgorithm);
        }
        Self::from_oid(&ai.oid).ok_or(CompositeError::UnknownAlgorithm)
    }

    fn ensure_supported(self) -> Result<()> {
        if self.is_supported() {
            Ok(())
        } else {
            Err(CompositeError::Unsupported(self))
        }
    }
}

// ---------------------------------------------------------------------------
// M′（2.2 節、3.2 節 手順2）
// ---------------------------------------------------------------------------

/// `M′ = Prefix ‖ Label ‖ len(ctx) ‖ ctx ‖ PH(M)` を返す。
///
/// # Errors
///
/// - ctx が 255 バイトを超えるとき（[`CompositeError::ContextTooLong`]）
/// - PH が SHAKE256 の組（Ed448）のとき（[`CompositeError::Unsupported`]）
///
/// # Panics
///
/// 起こりえない：ctx の長さが 255 以下であることを先に確かめてから u8 に変換するため。
pub fn message_representative(alg: CompositeAlg, m: &[u8], ctx: &[u8]) -> Result<Vec<u8>> {
    if ctx.len() > MAX_CTX_LEN {
        return Err(CompositeError::ContextTooLong);
    }
    let ph = match alg.pre_hash() {
        PreHash::Sha256 => digest::digest(&digest::SHA256, m),
        PreHash::Sha512 => digest::digest(&digest::SHA512, m),
        PreHash::Shake256_64 => return Err(CompositeError::Unsupported(alg)),
    };
    let label = alg.label().as_bytes();
    let mut out = Vec::with_capacity(PREFIX.len() + label.len() + 1 + ctx.len() + 64);
    out.extend_from_slice(PREFIX);
    out.extend_from_slice(label);
    out.push(u8::try_from(ctx.len()).expect("255 以下を確認済み"));
    out.extend_from_slice(ctx);
    out.extend_from_slice(ph.as_ref());
    Ok(out)
}

// ---------------------------------------------------------------------------
// ML-DSA 成分（AWS-LC）
// ---------------------------------------------------------------------------

/// ML-DSA の成分は AWS-LC で署名・検証する（`mldsa-lc` クレート。`fips` 機能のときは AWS-LC の FIPS 版）。
///
/// コンポジットは ML-DSA.Sign(sk, M′, ctx = Label) を使うが、aws-lc-rs は ctx を受け付けないため、
/// `mldsa-lc` が FIPS 204 の external μ で ctx を扱う。AWS-LC を呼ぶ `unsafe` はそちらに閉じ込め、
/// pqctsa は `forbid(unsafe_code)` のままにする。
mod mldsa {
    // 同じファイルの中の内部のモジュールなので、親の名前をまとめて使う
    #[allow(clippy::wildcard_imports)]
    use super::*;

    fn level(l: MlDsaLevel) -> mldsa_lc::Level {
        match l {
            MlDsaLevel::L44 => mldsa_lc::Level::MlDsa44,
            MlDsaLevel::L65 => mldsa_lc::Level::MlDsa65,
            MlDsaLevel::L87 => mldsa_lc::Level::MlDsa87,
        }
    }

    /// seed から作った ML-DSA の署名鍵（AWS-LC が持つ）。
    pub(super) struct SigningKey(mldsa_lc::SigningKey);

    impl SigningKey {
        /// `seed` は呼び出し側の秘密鍵のバッファの一部（長さ `SEED_LEN`）。ここでは写しを持たず、
        /// AWS-LC に直接渡す（設計 5 章）。
        pub(super) fn from_seed(l: MlDsaLevel, seed: &[u8]) -> Result<Self> {
            assert_eq!(seed.len(), SEED_LEN, "長さは呼び出し側で確認済み");
            mldsa_lc::SigningKey::from_seed(level(l), seed)
                .map(Self)
                .ok_or(CompositeError::InvalidPrivateKey("ML-DSA の鍵を作れない"))
        }

        pub(super) fn public_key(&self) -> Vec<u8> {
            self.0.public_key().to_vec()
        }

        /// ML-DSA.Sign(sk, M′, ctx = Label)（FIPS 204 Algorithm 2、hedged）。
        pub(super) fn sign(&self, mp: &[u8], ctx: &[u8]) -> Result<Vec<u8>> {
            self.0.sign(mp, ctx).ok_or(CompositeError::SigningFailed)
        }
    }

    /// ML-DSA.Verify(pk, M′, sig, ctx)（FIPS 204 Algorithm 3）。
    pub(super) fn verify(l: MlDsaLevel, pk: &[u8], mp: &[u8], sig: &[u8], ctx: &[u8]) -> bool {
        mldsa_lc::verify(level(l), pk, mp, sig, ctx)
    }
}

// ---------------------------------------------------------------------------
// 古典成分（aws-lc-rs）
// ---------------------------------------------------------------------------

mod trad {
    // 同じファイルの中の内部のモジュールなので、親の名前をまとめて使う
    #[allow(clippy::wildcard_imports)]
    use super::*;

    /// RSAPublicKey（RFC 8017 A.1.1）。
    #[derive(Sequence)]
    struct RsaPublicKey<'a> {
        modulus: UintRef<'a>,
        public_exponent: UintRef<'a>,
    }

    /// RSAPrivateKey（RFC 8017 A.1.2）。otherPrimeInfos はないこと（あれば末尾が余って DER の解析に失敗する）。
    #[derive(Sequence)]
    struct RsaPrivateKey<'a> {
        version: u8,
        modulus: UintRef<'a>,
        public_exponent: UintRef<'a>,
        private_exponent: UintRef<'a>,
        prime1: UintRef<'a>,
        prime2: UintRef<'a>,
        exponent1: UintRef<'a>,
        exponent2: UintRef<'a>,
        coefficient: UintRef<'a>,
    }

    /// ECPrivateKey（RFC 5915）。
    #[derive(Sequence)]
    struct EcPrivateKey<'a> {
        version: u8,
        private_key: &'a OctetStringRef,
        #[asn1(context_specific = "0", tag_mode = "EXPLICIT", optional = "true")]
        parameters: Option<ObjectIdentifier>,
        #[asn1(context_specific = "1", tag_mode = "EXPLICIT", optional = "true")]
        public_key: Option<BitStringRef<'a>>,
    }

    const RSA_E_65537: &[u8] = &[0x01, 0x00, 0x01];

    fn bit_len(u: &UintRef<'_>) -> usize {
        let b = u.as_bytes();
        match b.first() {
            None => 0,
            Some(&top) => b.len() * 8 - top.leading_zeros() as usize,
        }
    }

    fn rsa_encoding(t: Trad) -> &'static dyn lc_sig::RsaEncoding {
        match t {
            Trad::RsaPss {
                hash: RsaHash::Sha256,
                ..
            } => &lc_sig::RSA_PSS_SHA256,
            Trad::RsaPss {
                hash: RsaHash::Sha384,
                ..
            } => &lc_sig::RSA_PSS_SHA384,
            Trad::RsaPkcs15 {
                hash: RsaHash::Sha256,
                ..
            } => &lc_sig::RSA_PKCS1_SHA256,
            Trad::RsaPkcs15 {
                hash: RsaHash::Sha384,
                ..
            } => &lc_sig::RSA_PKCS1_SHA384,
            _ => unreachable!("RSA 以外"),
        }
    }

    fn rsa_verification(t: Trad) -> &'static lc_sig::RsaParameters {
        match t {
            Trad::RsaPss {
                hash: RsaHash::Sha256,
                ..
            } => &lc_sig::RSA_PSS_2048_8192_SHA256,
            Trad::RsaPss {
                hash: RsaHash::Sha384,
                ..
            } => &lc_sig::RSA_PSS_2048_8192_SHA384,
            Trad::RsaPkcs15 {
                hash: RsaHash::Sha256,
                ..
            } => &lc_sig::RSA_PKCS1_2048_8192_SHA256,
            Trad::RsaPkcs15 {
                hash: RsaHash::Sha384,
                ..
            } => &lc_sig::RSA_PKCS1_2048_8192_SHA384,
            _ => unreachable!("RSA 以外"),
        }
    }

    fn ecdsa_signing(c: Curve) -> &'static lc_sig::EcdsaSigningAlgorithm {
        match c {
            Curve::P256 => &lc_sig::ECDSA_P256_SHA256_ASN1_SIGNING,
            Curve::P384 => &lc_sig::ECDSA_P384_SHA384_ASN1_SIGNING,
            Curve::P521 => &lc_sig::ECDSA_P521_SHA512_ASN1_SIGNING,
            _ => unreachable!("未対応の曲線"),
        }
    }

    fn ecdsa_verification(c: Curve) -> &'static lc_sig::EcdsaVerificationAlgorithm {
        match c {
            Curve::P256 => &lc_sig::ECDSA_P256_SHA256_ASN1,
            Curve::P384 => &lc_sig::ECDSA_P384_SHA384_ASN1,
            Curve::P521 => &lc_sig::ECDSA_P521_SHA512_ASN1,
            _ => unreachable!("未対応の曲線"),
        }
    }

    fn rsa_bits(t: Trad) -> usize {
        match t {
            Trad::RsaPss { bits, .. } | Trad::RsaPkcs15 { bits, .. } => bits,
            _ => unreachable!("RSA 以外"),
        }
    }

    /// 公開鍵の形を検査する（設計 4.2 節）。対応済みのアルゴリズムだけで呼ぶ。
    pub(super) fn check_public_key(t: Trad, pk: &[u8]) -> bool {
        match t {
            Trad::RsaPss { .. } | Trad::RsaPkcs15 { .. } => match RsaPublicKey::from_der(pk) {
                Ok(k) => bit_len(&k.modulus) == rsa_bits(t),
                Err(_) => false,
            },
            Trad::Ecdsa(c) => pk.len() == 1 + 2 * c.field_len() && pk[0] == 0x04,
            Trad::Ed25519 => pk.len() == 32,
            Trad::Ed448 => false,
        }
    }

    /// 古典成分の検証。公開鍵の形は確認済みであること。
    pub(super) fn verify(t: Trad, pk: &[u8], mp: &[u8], sig: &[u8]) -> bool {
        match t {
            Trad::RsaPss { .. } | Trad::RsaPkcs15 { .. } => {
                sig.len() == rsa_bits(t) / 8
                    && lc_sig::UnparsedPublicKey::new(rsa_verification(t), pk)
                        .verify(mp, sig)
                        .is_ok()
            }
            Trad::Ecdsa(c) => lc_sig::UnparsedPublicKey::new(ecdsa_verification(c), pk)
                .verify(mp, sig)
                .is_ok(),
            Trad::Ed25519 => {
                sig.len() == 64
                    && lc_sig::UnparsedPublicKey::new(&lc_sig::ED25519, pk)
                        .verify(mp, sig)
                        .is_ok()
            }
            Trad::Ed448 => false,
        }
    }

    /// 古典成分の秘密鍵を新しく作り、4 章の符号化（RSAPrivateKey、ECPrivateKey（publicKey なし）、
    /// Ed25519 の 32 バイト）で返す。
    pub(super) fn generate(t: Trad) -> Result<Zeroizing<Vec<u8>>> {
        use CompositeError::SigningFailed as Fail;
        use aws_lc_rs::encoding::{AsBigEndian, AsDer, Pkcs8V1Der};
        match t {
            Trad::RsaPss { .. } | Trad::RsaPkcs15 { .. } => {
                // PrivateKeyInfo の privateKey（RSAPrivateKey）を取り出す
                #[derive(Sequence)]
                struct PrivateKeyInfo<'a> {
                    version: u8,
                    algorithm: AlgorithmIdentifierOwned,
                    private_key: &'a OctetStringRef,
                }
                let size = match rsa_bits(t) {
                    2048 => aws_lc_rs::rsa::KeySize::Rsa2048,
                    3072 => aws_lc_rs::rsa::KeySize::Rsa3072,
                    _ => aws_lc_rs::rsa::KeySize::Rsa4096,
                };
                let kp = RsaKeyPair::generate(size).map_err(|_| Fail)?;
                let p8: Pkcs8V1Der = kp.as_der().map_err(|_| Fail)?;
                let info = PrivateKeyInfo::from_der(p8.as_ref()).map_err(|_| Fail)?;
                if info.version != 0 {
                    return Err(Fail);
                }
                Ok(Zeroizing::new(info.private_key.as_bytes().to_vec()))
            }
            Trad::Ecdsa(c) => {
                let kp = EcdsaKeyPair::generate(ecdsa_signing(c)).map_err(|_| Fail)?;
                let scalar = kp.private_key().as_be_bytes().map_err(|_| Fail)?;
                let k = EcPrivateKey {
                    version: 1,
                    private_key: OctetStringRef::new(scalar.as_ref()).map_err(|_| Fail)?,
                    parameters: Some(c.oid()),
                    public_key: None,
                };
                Ok(Zeroizing::new(k.to_der().map_err(|_| Fail)?))
            }
            Trad::Ed25519 => {
                let kp = Ed25519KeyPair::generate().map_err(|_| Fail)?;
                let seed = kp.seed().and_then(|s| s.as_be_bytes()).map_err(|_| Fail)?;
                Ok(Zeroizing::new(seed.as_ref().to_vec()))
            }
            Trad::Ed448 => Err(Fail),
        }
    }

    /// 古典成分の署名鍵。
    pub(super) enum Signer {
        Rsa(RsaKeyPair, &'static dyn lc_sig::RsaEncoding),
        Ecdsa(EcdsaKeyPair),
        Ed25519(Ed25519KeyPair),
    }

    impl Signer {
        /// 4 章の符号化の秘密鍵を読み、形を検査する（設計 4.1 節）。
        pub(super) fn from_bytes(t: Trad, sk: &[u8]) -> Result<Self> {
            use CompositeError::InvalidPrivateKey as Bad;
            match t {
                Trad::RsaPss { .. } | Trad::RsaPkcs15 { .. } => {
                    let k = RsaPrivateKey::from_der(sk).map_err(|_| Bad("RSAPrivateKey の形式"))?;
                    if k.version != 0 {
                        return Err(Bad("RSAPrivateKey の version"));
                    }
                    if bit_len(&k.modulus) != rsa_bits(t) {
                        return Err(Bad("RSA の鍵長"));
                    }
                    if k.public_exponent.as_bytes() != RSA_E_65537 {
                        return Err(Bad("RSA の公開指数が 65537 でない"));
                    }
                    let kp = RsaKeyPair::from_der(sk).map_err(|_| Bad("RSA の鍵の検査"))?;
                    Ok(Self::Rsa(kp, rsa_encoding(t)))
                }
                Trad::Ecdsa(c) => {
                    let k = EcPrivateKey::from_der(sk).map_err(|_| Bad("ECPrivateKey の形式"))?;
                    if k.version != 1 {
                        return Err(Bad("ECPrivateKey の version"));
                    }
                    if k.parameters != Some(c.oid()) {
                        return Err(Bad("ECPrivateKey の曲線"));
                    }
                    if k.public_key.is_some() {
                        return Err(Bad("ECPrivateKey に publicKey がある"));
                    }
                    if k.private_key.as_bytes().len() != c.field_len() {
                        return Err(Bad("ECDSA の秘密鍵の長さ"));
                    }
                    let kp = EcdsaKeyPair::from_private_key_der(ecdsa_signing(c), sk)
                        .map_err(|_| Bad("ECDSA の鍵の検査"))?;
                    Ok(Self::Ecdsa(kp))
                }
                Trad::Ed25519 => {
                    if sk.len() != 32 {
                        return Err(Bad("Ed25519 の秘密鍵の長さ"));
                    }
                    let kp = Ed25519KeyPair::from_seed_unchecked(sk)
                        .map_err(|_| Bad("Ed25519 の鍵の検査"))?;
                    Ok(Self::Ed25519(kp))
                }
                Trad::Ed448 => unreachable!("未対応は呼び出し側で除外"),
            }
        }

        /// 4 章の符号化の公開鍵（RSAPublicKey、非圧縮点、生の 32 バイト）。
        pub(super) fn public_key(&self) -> Vec<u8> {
            match self {
                Self::Rsa(kp, _) => kp.public_key().as_ref().to_vec(),
                Self::Ecdsa(kp) => kp.public_key().as_ref().to_vec(),
                Self::Ed25519(kp) => kp.public_key().as_ref().to_vec(),
            }
        }

        pub(super) fn sign(&self, mp: &[u8]) -> Result<Vec<u8>> {
            let rng = SystemRandom::new();
            match self {
                Self::Rsa(kp, enc) => {
                    let mut sig = vec![0u8; kp.public_modulus_len()];
                    kp.sign(*enc, &rng, mp, &mut sig)
                        .map_err(|_| CompositeError::SigningFailed)?;
                    Ok(sig)
                }
                Self::Ecdsa(kp) => kp
                    .sign(&rng, mp)
                    .map(|s| s.as_ref().to_vec())
                    .map_err(|_| CompositeError::SigningFailed),
                Self::Ed25519(kp) => Ok(kp.sign(mp).as_ref().to_vec()),
            }
        }
    }
}

// ---------------------------------------------------------------------------
// 公開鍵と検証（3.3 節、4.1 節、4.3 節）
// ---------------------------------------------------------------------------

/// コンポジットの公開鍵 `mldsaPK ‖ tradPK`。
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CompositePublicKey {
    alg: CompositeAlg,
    bytes: Vec<u8>,
}

impl CompositePublicKey {
    /// 連結された公開鍵を読み、成分の形を検査する。
    ///
    /// # Errors
    ///
    /// - aws-lc-rs で扱えない組（brainpool、Ed448）のとき（[`CompositeError::Unsupported`]）
    /// - ML-DSA 部の後に古典成分がない、または古典成分の公開鍵の形が不正なとき（[`CompositeError::InvalidPublicKey`]）
    pub fn from_bytes(alg: CompositeAlg, bytes: &[u8]) -> Result<Self> {
        alg.ensure_supported()?;
        let n = alg.mldsa().public_key_len();
        if bytes.len() <= n || !trad::check_public_key(alg.trad(), &bytes[n..]) {
            return Err(CompositeError::InvalidPublicKey);
        }
        Ok(Self {
            alg,
            bytes: bytes.to_vec(),
        })
    }

    /// SubjectPublicKeyInfo から読む（OID はコンポジット、parameters は absent）。
    ///
    /// # Errors
    ///
    /// - algorithm がコンポジットでない、または parameters があるとき（[`CompositeError::UnknownAlgorithm`]）
    /// - subjectPublicKey に未使用ビットがあるとき（[`CompositeError::InvalidPublicKey`]）
    /// - [`Self::from_bytes`] が失敗したとき
    pub fn from_spki(spki: &SubjectPublicKeyInfoOwned) -> Result<Self> {
        let alg = CompositeAlg::from_algorithm_identifier(&spki.algorithm)?;
        let bytes = spki
            .subject_public_key
            .as_bytes()
            .ok_or(CompositeError::InvalidPublicKey)?;
        Self::from_bytes(alg, bytes)
    }

    /// この公開鍵の組み合わせ
    pub fn algorithm(&self) -> CompositeAlg {
        self.alg
    }

    /// 連結した公開鍵 `mldsaPK ‖ tradPK`（subjectPublicKey の中身）
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    fn split(&self) -> (&[u8], &[u8]) {
        self.bytes.split_at(self.alg.mldsa().public_key_len())
    }

    /// Composite-ML-DSA.Verify(pk, M, s, ctx)。両方の成分が通ったときだけ `Ok(())`。
    ///
    /// # Errors
    ///
    /// - [`message_representative`] が失敗したとき（ctx が長すぎる、PH が未対応）
    /// - 署名が ML-DSA 部より短い、またはどちらかの成分の検証に失敗したとき（[`CompositeError::InvalidSignature`]）
    pub fn verify(&self, m: &[u8], sig: &[u8], ctx: &[u8]) -> Result<()> {
        let alg = self.alg;
        let mp = message_representative(alg, m, ctx)?;
        let n = alg.mldsa().signature_len();
        if sig.len() <= n {
            return Err(CompositeError::InvalidSignature);
        }
        let (mldsa_sig, trad_sig) = sig.split_at(n);
        let (mldsa_pk, trad_pk) = self.split();
        let ok = mldsa::verify(
            alg.mldsa(),
            mldsa_pk,
            &mp,
            mldsa_sig,
            alg.label().as_bytes(),
        ) && trad::verify(alg.trad(), trad_pk, &mp, trad_sig);
        if ok {
            Ok(())
        } else {
            Err(CompositeError::InvalidSignature)
        }
    }
}

/// 証明書の署名を検証する（5 章：M は TBSCertificate の DER、ctx は空）。
///
/// 署名アルゴリズムの OID が発行者の鍵のアルゴリズムと一致し、parameters が absent であることも確かめる。
/// 有効期間・拡張などの検査はしない。
///
/// # Errors
///
/// - 証明書の形が不正、署名に未使用ビットがある、署名アルゴリズムが `issuer` と違う、
///   または署名が合わないとき（[`CompositeError::InvalidSignature`]）
/// - signatureAlgorithm がコンポジットでない、または parameters があるとき（[`CompositeError::UnknownAlgorithm`]）
pub fn verify_certificate_signature(cert_der: &[u8], issuer: &CompositePublicKey) -> Result<()> {
    #[derive(Sequence)]
    struct CertificateRaw<'a> {
        tbs: AnyRef<'a>,
        signature_algorithm: AlgorithmIdentifierOwned,
        signature: BitStringRef<'a>,
    }
    let c = CertificateRaw::from_der(cert_der).map_err(|_| CompositeError::InvalidSignature)?;
    let alg = CompositeAlg::from_algorithm_identifier(&c.signature_algorithm)?;
    if alg != issuer.algorithm() {
        return Err(CompositeError::InvalidSignature);
    }
    let tbs = c
        .tbs
        .to_der()
        .map_err(|_| CompositeError::InvalidSignature)?;
    let sig = c
        .signature
        .as_bytes()
        .ok_or(CompositeError::InvalidSignature)?;
    issuer.verify(&tbs, sig, b"")
}

// ---------------------------------------------------------------------------
// 秘密鍵と署名（3.2 節、4.2 節）
// ---------------------------------------------------------------------------

/// コンポジットの ML-DSA 部の署名器（ソフトウェアの鍵、PKCS#11 の鍵など）。設計 hsm-design.md 4 章。
pub trait MlDsaComponent: Send + Sync {
    /// FIPS 204 の形の公開鍵。
    ///
    /// # Errors
    ///
    /// - 署名器から公開鍵を取り出せないとき（PKCS#11 の呼び出しの失敗など。ソフトウェアの鍵では失敗しない）
    fn public_key(&self) -> Result<Vec<u8>>;
    /// ML-DSA.Sign(sk, M′, ctx)（pure、hedged）。
    ///
    /// # Errors
    ///
    /// - 署名の生成に失敗したとき
    fn sign(&self, mp: &[u8], ctx: &[u8]) -> Result<Vec<u8>>;
}

/// コンポジットの古典成分の署名器。入出力は RFC 10073 4 章の符号化（RSAPublicKey、非圧縮点、Ecdsa-Sig-Value など）。
pub trait TradComponent: Send + Sync {
    /// 古典成分の公開鍵（RFC 10073 4 章の符号化）。
    ///
    /// # Errors
    ///
    /// - 署名器から公開鍵を取り出せないとき（PKCS#11 の呼び出しの失敗など。ソフトウェアの鍵では失敗しない）
    fn public_key(&self) -> Result<Vec<u8>>;
    /// Trad.Sign(tradSK, M′)。ハッシュは成分の署名器の中で行う。
    ///
    /// # Errors
    ///
    /// - 署名の生成に失敗したとき
    fn sign(&self, mp: &[u8]) -> Result<Vec<u8>>;
}

impl MlDsaComponent for mldsa::SigningKey {
    fn public_key(&self) -> Result<Vec<u8>> {
        Ok(mldsa::SigningKey::public_key(self))
    }
    fn sign(&self, mp: &[u8], ctx: &[u8]) -> Result<Vec<u8>> {
        mldsa::SigningKey::sign(self, mp, ctx)
    }
}

impl TradComponent for trad::Signer {
    fn public_key(&self) -> Result<Vec<u8>> {
        Ok(trad::Signer::public_key(self))
    }
    fn sign(&self, mp: &[u8]) -> Result<Vec<u8>> {
        trad::Signer::sign(self, mp)
    }
}

/// コンポジットの署名鍵。作った時点で成分の形を検査し、公開鍵を作っておく。
pub struct CompositeSigningKey {
    alg: CompositeAlg,
    mldsa: Box<dyn MlDsaComponent>,
    trad: Box<dyn TradComponent>,
    public: CompositePublicKey,
}

impl fmt::Debug for CompositeSigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CompositeSigningKey")
            .field("alg", &self.alg)
            .finish_non_exhaustive()
    }
}

impl CompositeSigningKey {
    /// 4.2 節の `seed(32) ‖ tradSK` から読む。
    ///
    /// # Errors
    ///
    /// - aws-lc-rs で扱えない組のとき（[`CompositeError::Unsupported`]）
    /// - 長さが seed 以下、seed から ML-DSA の鍵を作れない、tradSK の形・鍵長・曲線などが不正なとき
    ///   （[`CompositeError::InvalidPrivateKey`]）
    /// - [`Self::from_components`] の検査に通らないとき
    pub fn from_bytes(alg: CompositeAlg, sk: &[u8]) -> Result<Self> {
        alg.ensure_supported()?;
        if sk.len() <= SEED_LEN {
            return Err(CompositeError::InvalidPrivateKey("長さが足りない"));
        }
        // 分割はスライスの参照だけで、seed の写しは作らない（呼び出し側のバッファの消去は呼び出し側の責任）
        let (seed, trad_sk) = sk.split_at(SEED_LEN);
        let mldsa = mldsa::SigningKey::from_seed(alg.mldsa(), seed)?;
        let trad = trad::Signer::from_bytes(alg.trad(), trad_sk)?;
        Self::from_components(alg, Box::new(mldsa), Box::new(trad))
    }

    /// 新しい秘密鍵（4.2 節の `seed(32) ‖ tradSK`）を作る。2つの成分は、そのたびに新しく作る
    /// （3.1 節。既存の鍵を使い回さない）。作った鍵は `from_bytes` に通して形を検査し、試しに署名する。
    ///
    /// # Errors
    ///
    /// - aws-lc-rs で扱えない組のとき（[`CompositeError::Unsupported`]）
    /// - 乱数や古典成分の鍵を作れないとき（[`CompositeError::SigningFailed`]）
    /// - [`Self::from_bytes`] が失敗したとき
    pub fn generate(alg: CompositeAlg) -> Result<(Self, Zeroizing<Vec<u8>>)> {
        alg.ensure_supported()?;
        let mut sk = Zeroizing::new(vec![0u8; SEED_LEN]);
        lc_rand::fill(&mut sk[..]).map_err(|_| CompositeError::SigningFailed)?;
        sk.extend_from_slice(&trad::generate(alg.trad())?);
        let key = Self::from_bytes(alg, &sk)?;
        Ok((key, sk))
    }

    /// 秘密鍵（`seed ‖ tradSK`）を OneAsymmetricKey（RFC 5958 v1、5.1 節）にする。試験用の鍵ファイル向け。
    ///
    /// # Errors
    ///
    /// - DER の長さの上限を超えるなどで符号化できないとき（[`CompositeError::InvalidPrivateKey`]）。`sk` の中身は検査しない
    pub fn private_key_to_pkcs8_der(alg: CompositeAlg, sk: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        #[derive(Sequence)]
        struct PrivateKeyInfo<'a> {
            version: u8,
            algorithm: AlgorithmIdentifierOwned,
            private_key: &'a OctetStringRef,
        }
        let k = PrivateKeyInfo {
            version: 0,
            algorithm: alg.algorithm_identifier(),
            private_key: OctetStringRef::new(sk)
                .map_err(|_| CompositeError::InvalidPrivateKey("長さ"))?,
        };
        Ok(Zeroizing::new(k.to_der().map_err(|_| {
            CompositeError::InvalidPrivateKey("PKCS#8 を作れない")
        })?))
    }

    /// 成分の署名器から作る（PKCS#11 の2つの鍵など。RFC 10073 3.1.1 節）。
    ///
    /// 成分の公開鍵の形を検査し、試しに署名して検証する。成分の取り違え（ML-DSA の水準違い、
    /// 曲線違い、別の鍵の組など）はここで見つける。
    ///
    /// # Errors
    ///
    /// - aws-lc-rs で扱えない組のとき（[`CompositeError::Unsupported`]）
    /// - 成分から公開鍵を取り出せないとき（成分の返すエラー）
    /// - ML-DSA 部の公開鍵の長さが水準と合わない、連結した公開鍵の形が不正、
    ///   または試しの署名を検証できないとき（[`CompositeError::InvalidPrivateKey`]）
    pub fn from_components(
        alg: CompositeAlg,
        mldsa: Box<dyn MlDsaComponent>,
        trad: Box<dyn TradComponent>,
    ) -> Result<Self> {
        alg.ensure_supported()?;
        let mut pk = mldsa.public_key()?;
        if pk.len() != alg.mldsa().public_key_len() {
            return Err(CompositeError::InvalidPrivateKey("ML-DSA 部の水準が違う"));
        }
        pk.extend_from_slice(&trad.public_key()?);
        let public = CompositePublicKey::from_bytes(alg, &pk)
            .map_err(|_| CompositeError::InvalidPrivateKey("公開鍵を作れない"))?;
        let key = Self {
            alg,
            mldsa,
            trad,
            public,
        };
        key.sign(b"pqctsa composite self-test", b"")
            .map_err(|_| CompositeError::InvalidPrivateKey("試しの署名を検証できない"))?;
        Ok(key)
    }

    /// OneAsymmetricKey（RFC 5958、5.1 節）から読む。version は 0、parameters・attributes・publicKey はないこと。
    ///
    /// # Errors
    ///
    /// - DER の形が不正、version が 0 でない、attributes か publicKey がある、
    ///   またはアルゴリズムがコンポジットでない（parameters がある場合を含む）とき（[`CompositeError::InvalidPrivateKey`]）
    /// - [`Self::from_bytes`] が失敗したとき
    pub fn from_pkcs8_der(der_bytes: &[u8]) -> Result<Self> {
        #[derive(Sequence)]
        struct OneAsymmetricKey<'a> {
            version: u8,
            algorithm: AlgorithmIdentifierOwned,
            private_key: &'a OctetStringRef,
            #[asn1(
                context_specific = "0",
                tag_mode = "IMPLICIT",
                constructed = "true",
                optional = "true"
            )]
            attributes: Option<x509_cert::attr::Attributes>,
            #[asn1(context_specific = "1", tag_mode = "IMPLICIT", optional = "true")]
            public_key: Option<BitStringRef<'a>>,
        }
        use CompositeError::InvalidPrivateKey as Bad;
        let k = OneAsymmetricKey::from_der(der_bytes).map_err(|_| Bad("PKCS#8 の形式"))?;
        if k.version != 0 || k.attributes.is_some() || k.public_key.is_some() {
            return Err(Bad("PKCS#8 の version・attributes・publicKey"));
        }
        let alg = CompositeAlg::from_algorithm_identifier(&k.algorithm)
            .map_err(|_| Bad("PKCS#8 のアルゴリズム"))?;
        Self::from_bytes(alg, k.private_key.as_bytes())
    }

    /// この鍵の組み合わせ
    pub fn algorithm(&self) -> CompositeAlg {
        self.alg
    }

    /// 対応する公開鍵（作ったときに成分から組み立てたもの）
    pub fn public_key(&self) -> &CompositePublicKey {
        &self.public
    }

    /// 証明書などの公開鍵と一致するか確かめる（TSA の起動時の検査と同じ考え方）。
    ///
    /// # Errors
    ///
    /// - 一致しないとき（[`CompositeError::InvalidPrivateKey`]）
    pub fn check_matches(&self, expected: &CompositePublicKey) -> Result<()> {
        if &self.public == expected {
            Ok(())
        } else {
            Err(CompositeError::InvalidPrivateKey("公開鍵と一致しない"))
        }
    }

    /// Composite-ML-DSA.Sign(sk, M, ctx)。署名したら自分の公開鍵で検証し直す。
    ///
    /// # Errors
    ///
    /// - [`message_representative`] が失敗したとき（ctx が長すぎる、PH が未対応）
    /// - どちらかの成分の署名に失敗したとき（成分の返すエラー）
    /// - ML-DSA 部の署名の長さが水準と合わない、または自己検証に失敗したとき（[`CompositeError::SigningFailed`]）
    pub fn sign(&self, m: &[u8], ctx: &[u8]) -> Result<Vec<u8>> {
        let mp = message_representative(self.alg, m, ctx)?;
        let mut sig = self.mldsa.sign(&mp, self.alg.label().as_bytes())?;
        if sig.len() != self.alg.mldsa().signature_len() {
            return Err(CompositeError::SigningFailed);
        }
        sig.extend_from_slice(&self.trad.sign(&mp)?);
        self.public
            .verify(m, &sig, ctx)
            .map_err(|_| CompositeError::SigningFailed)?;
        Ok(sig)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn table_is_consistent() {
        let mut arcs = HashSet::new();
        let mut labels = HashSet::new();
        for a in CompositeAlg::ALL {
            assert!(arcs.insert(a.oid_arc()), "{a:?}");
            assert!(labels.insert(a.label()), "{a:?}");
            assert!((37..=54).contains(&a.oid_arc()));
            assert_eq!(CompositeAlg::from_oid(&a.oid()), Some(a));
            assert!(a.label().starts_with("COMPSIG-MLDSA"));
            assert!(a.label().is_ascii());
            // Label は名前と同じ（brainpool だけ短縮形）
            let expected = a
                .name()
                .replace("brainpoolP256r1", "BP256")
                .replace("brainpoolP384r1", "BP384");
            assert_eq!(a.label(), format!("COMPSIG-{expected}"));
            // ML-DSA の水準は名前と一致
            let lvl = match a.mldsa() {
                MlDsaLevel::L44 => "MLDSA44-",
                MlDsaLevel::L65 => "MLDSA65-",
                MlDsaLevel::L87 => "MLDSA87-",
            };
            assert!(a.name().starts_with(lvl));
        }
        assert_eq!(arcs.len(), 18);
        assert_eq!(
            CompositeAlg::ALL
                .iter()
                .filter(|a| a.is_supported())
                .count(),
            15
        );
    }

    #[test]
    fn ctx_too_long_is_rejected() {
        let a = CompositeAlg::MlDsa65EcdsaP256Sha512;
        assert!(message_representative(a, b"m", &[0u8; 255]).is_ok());
        assert_eq!(
            message_representative(a, b"m", &[0u8; 256]),
            Err(CompositeError::ContextTooLong)
        );
    }

    #[test]
    fn generate_roundtrips_through_pkcs8() {
        // RSA は時間がかかるので、成分の種類ごとに1つ
        for a in [
            CompositeAlg::MlDsa44Rsa2048PssSha256,
            CompositeAlg::MlDsa65EcdsaP256Sha512,
            CompositeAlg::MlDsa87EcdsaP521Sha512,
            CompositeAlg::MlDsa44Ed25519Sha512,
        ] {
            let (k1, sk) = CompositeSigningKey::generate(a).unwrap();
            let p8 = CompositeSigningKey::private_key_to_pkcs8_der(a, &sk).unwrap();
            let k2 = CompositeSigningKey::from_pkcs8_der(&p8).unwrap();
            assert_eq!(k2.algorithm(), a);
            k2.check_matches(k1.public_key()).unwrap();
            let sig = k2.sign(b"m", b"").unwrap();
            k1.public_key().verify(b"m", &sig, b"").unwrap();
            // 毎回新しい鍵（seed も古典成分も違う）
            let (k3, sk3) = CompositeSigningKey::generate(a).unwrap();
            assert_ne!(sk[..SEED_LEN], sk3[..SEED_LEN]);
            assert_ne!(k3.public_key(), k1.public_key());
        }
        assert!(CompositeSigningKey::generate(CompositeAlg::MlDsa87Ed448Shake256).is_err());
    }
}
