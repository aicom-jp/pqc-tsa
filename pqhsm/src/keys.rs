//! 鍵の生成と署名（設計 4・5・6 章）。暗号の計算は ml-dsa・slh-dsa・aws-lc-rs・pqctsa::composite に任せる。
use aws_lc_rs::{
    rand::{self, SystemRandom},
    rsa::KeySize,
    signature::{
        self, EcdsaKeyPair, EcdsaSigningAlgorithm, Ed25519KeyPair, KeyPair, RsaEncoding, RsaKeyPair,
    },
};
// PKCS#11 の定数・型は数百あり、名前の頭（CKA_・CKM_・CKR_ など）で区別できるので、まとめて取り込む
#[allow(clippy::wildcard_imports)]
use cryptoki_sys::*;
use ml_dsa::{Keypair, MlDsa44, MlDsa65, MlDsa87, MlDsaParams};
use pqctsa::{
    composite::{CompositeAlg, CompositeSigningKey, Curve, MlDsaLevel},
    hsm::comp_sig,
    lms::{HssPrivateKey, LmsParam},
};
use zeroize::Zeroizing;

pub type Rv<T> = Result<T, CK_RV>;

// ---------------------------------------------------------------------------
// DER の最小限の読み書き（鍵の符号化だけに使う）
// ---------------------------------------------------------------------------

pub fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut v = vec![tag];
    let n = content.len();
    if let Ok(short) = u8::try_from(n)
        && short < 0x80
    {
        v.push(short);
    } else {
        let b = n.to_be_bytes();
        let skip = b.iter().take_while(|x| **x == 0).count();
        // 長さのバイト数は usize のバイト数（8）以下なので u8 に収まる
        v.push(0x80 | u8::try_from(b.len() - skip).expect("usize は 127 バイトより短い"));
        v.extend_from_slice(&b[skip..]);
    }
    v.extend_from_slice(content);
    v
}

/// 先頭の TLV を (タグ, 中身, 残り) に分ける。
pub fn der_read(b: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = b.split_first()?;
    let (&l0, rest) = rest.split_first()?;
    let (len, rest) = if l0 < 0x80 {
        (l0 as usize, rest)
    } else {
        let k = (l0 & 0x7f) as usize;
        if k == 0 || k > 4 || rest.len() < k {
            return None;
        }
        let len = rest[..k].iter().fold(0usize, |a, x| (a << 8) | *x as usize);
        (len, &rest[k..])
    };
    if rest.len() < len {
        return None;
    }
    Some((tag, &rest[..len], &rest[len..]))
}

/// RSAPublicKey（DER）から (modulus, publicExponent) を取り出す（先頭の 0 は除く）。
pub fn rsa_public_parts(der: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    let (0x30, seq, _) = der_read(der)? else {
        return None;
    };
    let (0x02, n, rest) = der_read(seq)? else {
        return None;
    };
    let (0x02, e, _) = der_read(rest)? else {
        return None;
    };
    let strip = |x: &[u8]| {
        x.iter()
            .skip_while(|b| **b == 0)
            .copied()
            .collect::<Vec<_>>()
    };
    Some((strip(n), strip(e)))
}

/// PKCS#8 の privateKey の中身を取り出す。
fn pkcs8_private_key(der: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let (0x30, seq, _) = der_read(der)? else {
        return None;
    };
    let (0x02, _, rest) = der_read(seq)? else {
        return None;
    };
    let (0x30, _, rest) = der_read(rest)? else {
        return None;
    };
    let (0x04, key, _) = der_read(rest)? else {
        return None;
    };
    Some(Zeroizing::new(key.to_vec()))
}

const OID_P256: &[u8] = &[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
const OID_P384: &[u8] = &[0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22];
const OID_P521: &[u8] = &[0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x23];
const OID_ED25519: &[u8] = &[0x06, 0x03, 0x2b, 0x65, 0x70];
/// PrintableString "edwards25519"（OpenSC などが CKA_EC_PARAMS に使う別の書き方）
const NAME_ED25519: &[u8] = b"\x13\x0cedwards25519";

fn curve_oid_der(c: Curve) -> Rv<&'static [u8]> {
    match c {
        Curve::P256 => Ok(OID_P256),
        Curve::P384 => Ok(OID_P384),
        Curve::P521 => Ok(OID_P521),
        _ => Err(CKR_CURVE_NOT_SUPPORTED),
    }
}

fn curve_from_params(p: &[u8]) -> Rv<Curve> {
    match p {
        OID_P256 => Ok(Curve::P256),
        OID_P384 => Ok(Curve::P384),
        OID_P521 => Ok(Curve::P521),
        _ => Err(CKR_CURVE_NOT_SUPPORTED),
    }
}

fn ecdsa_alg(c: Curve) -> Rv<&'static EcdsaSigningAlgorithm> {
    match c {
        Curve::P256 => Ok(&signature::ECDSA_P256_SHA256_FIXED_SIGNING),
        Curve::P384 => Ok(&signature::ECDSA_P384_SHA384_FIXED_SIGNING),
        Curve::P521 => Ok(&signature::ECDSA_P521_SHA512_FIXED_SIGNING),
        _ => Err(CKR_CURVE_NOT_SUPPORTED),
    }
}

// ---------------------------------------------------------------------------
// 鍵の種類
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SlhSet {
    S128s,
    S128f,
    S192s,
    S192f,
    S256s,
    S256f,
    Shake128s,
    Shake128f,
    Shake192s,
    Shake192f,
    Shake256s,
    Shake256f,
}

/// SLH-DSA のパラメータセットと CKA_PARAMETER_SET の値（SHA2 の 6 種と SHAKE の 6 種）
const SLH_SETS: [(SlhSet, CK_ULONG); 12] = [
    (SlhSet::S128s, CKP_SLH_DSA_SHA2_128S),
    (SlhSet::S128f, CKP_SLH_DSA_SHA2_128F),
    (SlhSet::S192s, CKP_SLH_DSA_SHA2_192S),
    (SlhSet::S192f, CKP_SLH_DSA_SHA2_192F),
    (SlhSet::S256s, CKP_SLH_DSA_SHA2_256S),
    (SlhSet::S256f, CKP_SLH_DSA_SHA2_256F),
    (SlhSet::Shake128s, CKP_SLH_DSA_SHAKE_128S),
    (SlhSet::Shake128f, CKP_SLH_DSA_SHAKE_128F),
    (SlhSet::Shake192s, CKP_SLH_DSA_SHAKE_192S),
    (SlhSet::Shake192f, CKP_SLH_DSA_SHAKE_192F),
    (SlhSet::Shake256s, CKP_SLH_DSA_SHAKE_256S),
    (SlhSet::Shake256f, CKP_SLH_DSA_SHAKE_256F),
];

/// 署名に使える鍵の種類（属性から決まる）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyKind {
    MlDsa(MlDsaLevel),
    SlhDsa(SlhSet),
    Ec(Curve),
    Ed25519,
    Rsa(usize),
    Composite(CompositeAlg),
    /// HSS/LMS（層の型は秘密鍵の中身にある）
    Hss,
    /// XMSS（false）・XMSS^MT（true）。組は秘密鍵の中身にある
    Xmss(bool),
}

/// XMSS・XMSS^MT の秘密鍵の、次に使う番号（u64、リトルエンディアン 8 バイト）。PKCS#11 には XMSS の残りの回数の
/// 属性がないので、pqhsm だけのベンダー定義の属性に置く（読み出しはできるが、書き換えはできない）
pub const CKA_PQHSM_XMSS_NEXT: CK_ATTRIBUTE_TYPE = comp_sig::VENDOR_BASE | 0x0001;

pub fn mldsa_level(p: CK_ULONG) -> Rv<MlDsaLevel> {
    match p {
        CKP_ML_DSA_44 => Ok(MlDsaLevel::L44),
        CKP_ML_DSA_65 => Ok(MlDsaLevel::L65),
        CKP_ML_DSA_87 => Ok(MlDsaLevel::L87),
        _ => Err(CKR_PARAMETER_SET_NOT_SUPPORTED),
    }
}

pub fn slh_set(p: CK_ULONG) -> Rv<SlhSet> {
    SLH_SETS
        .iter()
        .find(|(_, v)| *v == p)
        .map(|(s, _)| *s)
        .ok_or(CKR_PARAMETER_SET_NOT_SUPPORTED)
}

fn slh_parameter_set(set: SlhSet) -> CK_ULONG {
    SLH_SETS
        .iter()
        .find(|(s, _)| *s == set)
        .map(|(_, v)| *v)
        .unwrap()
}

/// 鍵の型と属性（パラメータセット、曲線、鍵長）から種類を決める。
pub fn key_kind(
    key_type: CK_KEY_TYPE,
    parameter_set: Option<CK_ULONG>,
    ec_params: Option<&[u8]>,
    modulus_bits: Option<CK_ULONG>,
) -> Rv<KeyKind> {
    match key_type {
        CKK_ML_DSA => Ok(KeyKind::MlDsa(mldsa_level(
            parameter_set.ok_or(CKR_TEMPLATE_INCOMPLETE)?,
        )?)),
        CKK_SLH_DSA => Ok(KeyKind::SlhDsa(slh_set(
            parameter_set.ok_or(CKR_TEMPLATE_INCOMPLETE)?,
        )?)),
        CKK_EC => Ok(KeyKind::Ec(curve_from_params(
            ec_params.ok_or(CKR_TEMPLATE_INCOMPLETE)?,
        )?)),
        CKK_EC_EDWARDS => match ec_params.ok_or(CKR_TEMPLATE_INCOMPLETE)? {
            OID_ED25519 | NAME_ED25519 => Ok(KeyKind::Ed25519),
            _ => Err(CKR_CURVE_NOT_SUPPORTED),
        },
        CKK_RSA => match modulus_bits.ok_or(CKR_TEMPLATE_INCOMPLETE)? {
            2048 => Ok(KeyKind::Rsa(2048)),
            3072 => Ok(KeyKind::Rsa(3072)),
            4096 => Ok(KeyKind::Rsa(4096)),
            _ => Err(CKR_KEY_SIZE_RANGE),
        },
        CKK_HSS => Ok(KeyKind::Hss),
        CKK_XMSS => Ok(KeyKind::Xmss(false)),
        CKK_XMSSMT => Ok(KeyKind::Xmss(true)),
        comp_sig::CKK_COMP_SIG => {
            let alg = comp_sig::from_parameter_set(parameter_set.ok_or(CKR_TEMPLATE_INCOMPLETE)?)
                .ok_or(CKR_PARAMETER_SET_NOT_SUPPORTED)?;
            if !alg.is_supported() {
                return Err(CKR_PARAMETER_SET_NOT_SUPPORTED);
            }
            Ok(KeyKind::Composite(alg))
        }
        _ => Err(CKR_KEY_TYPE_INCONSISTENT),
    }
}

// ---------------------------------------------------------------------------
// 鍵の生成
// ---------------------------------------------------------------------------

/// 作った鍵。公開鍵の属性（公開鍵と秘密鍵の両方に付ける）と、秘密鍵の中身。
pub struct Generated {
    pub key_type: CK_KEY_TYPE,
    pub public_attrs: Vec<(CK_ATTRIBUTE_TYPE, Vec<u8>)>,
    /// 公開鍵のオブジェクトにだけ付ける属性（CKA_VALUE など）
    pub public_only: Vec<(CK_ATTRIBUTE_TYPE, Vec<u8>)>,
    pub secret: Zeroizing<Vec<u8>>,
}

pub fn ulong_bytes(v: CK_ULONG) -> Vec<u8> {
    v.to_ne_bytes().to_vec()
}

fn random<const N: usize>() -> Rv<Zeroizing<[u8; N]>> {
    let mut b = Zeroizing::new([0u8; N]);
    rand::fill(&mut b[..]).map_err(|_| CKR_FUNCTION_FAILED)?;
    Ok(b)
}

fn mldsa_public<P: MlDsaParams>(seed: &[u8; 32]) -> Vec<u8> {
    let s = ml_dsa::Seed::from(*seed);
    let sk = ml_dsa::SigningKey::<P>::from_seed(&s);
    sk.verifying_key().encode().to_vec()
}

fn mldsa_public_level(level: MlDsaLevel, seed: &[u8; 32]) -> Vec<u8> {
    match level {
        MlDsaLevel::L44 => mldsa_public::<MlDsa44>(seed),
        MlDsaLevel::L65 => mldsa_public::<MlDsa65>(seed),
        MlDsaLevel::L87 => mldsa_public::<MlDsa87>(seed),
    }
}

macro_rules! with_slh {
    ($set:expr, $P:ident => $body:expr) => {
        match $set {
            SlhSet::S128s => {
                type $P = slh_dsa::Sha2_128s;
                $body
            }
            SlhSet::S128f => {
                type $P = slh_dsa::Sha2_128f;
                $body
            }
            SlhSet::S192s => {
                type $P = slh_dsa::Sha2_192s;
                $body
            }
            SlhSet::S192f => {
                type $P = slh_dsa::Sha2_192f;
                $body
            }
            SlhSet::S256s => {
                type $P = slh_dsa::Sha2_256s;
                $body
            }
            SlhSet::S256f => {
                type $P = slh_dsa::Sha2_256f;
                $body
            }
            SlhSet::Shake128s => {
                type $P = slh_dsa::Shake128s;
                $body
            }
            SlhSet::Shake128f => {
                type $P = slh_dsa::Shake128f;
                $body
            }
            SlhSet::Shake192s => {
                type $P = slh_dsa::Shake192s;
                $body
            }
            SlhSet::Shake192f => {
                type $P = slh_dsa::Shake192f;
                $body
            }
            SlhSet::Shake256s => {
                type $P = slh_dsa::Shake256s;
                $body
            }
            SlhSet::Shake256f => {
                type $P = slh_dsa::Shake256f;
                $body
            }
        }
    };
}

fn slh_n(set: SlhSet) -> usize {
    match set {
        SlhSet::S128s | SlhSet::S128f | SlhSet::Shake128s | SlhSet::Shake128f => 16,
        SlhSet::S192s | SlhSet::S192f | SlhSet::Shake192s | SlhSet::Shake192f => 24,
        SlhSet::S256s | SlhSet::S256f | SlhSet::Shake256s | SlhSet::Shake256f => 32,
    }
}

/// ECPrivateKey（RFC 5915。publicKey なし、parameters あり：RFC 10073 の古典成分の形）
fn ec_private_key_der(c: Curve, scalar: &[u8]) -> Rv<Zeroizing<Vec<u8>>> {
    let mut body = Zeroizing::new(der_tlv(0x02, &[1]));
    body.extend_from_slice(&Zeroizing::new(der_tlv(0x04, scalar)));
    body.extend_from_slice(&der_tlv(0xa0, curve_oid_der(c)?));
    Ok(Zeroizing::new(der_tlv(0x30, &body)))
}

fn gen_ec(c: Curve) -> Rv<(Zeroizing<Vec<u8>>, Vec<u8>)> {
    use aws_lc_rs::encoding::AsBigEndian;
    let kp = EcdsaKeyPair::generate(ecdsa_alg(c)?).map_err(|_| CKR_FUNCTION_FAILED)?;
    let scalar = kp
        .private_key()
        .as_be_bytes()
        .map_err(|_| CKR_FUNCTION_FAILED)?;
    let sk = ec_private_key_der(c, scalar.as_ref())?;
    Ok((sk, kp.public_key().as_ref().to_vec()))
}

fn gen_ed25519() -> Rv<(Zeroizing<Vec<u8>>, Vec<u8>)> {
    use aws_lc_rs::encoding::AsBigEndian;
    let kp = Ed25519KeyPair::generate().map_err(|_| CKR_FUNCTION_FAILED)?;
    let seed = kp
        .seed()
        .and_then(|s| s.as_be_bytes())
        .map_err(|_| CKR_FUNCTION_FAILED)?;
    Ok((
        Zeroizing::new(seed.as_ref().to_vec()),
        kp.public_key().as_ref().to_vec(),
    ))
}

/// (RSAPrivateKey の DER, RSAPublicKey の DER)
fn gen_rsa(bits: usize) -> Rv<(Zeroizing<Vec<u8>>, Vec<u8>)> {
    use aws_lc_rs::encoding::{AsDer, Pkcs8V1Der};
    let size = match bits {
        2048 => KeySize::Rsa2048,
        3072 => KeySize::Rsa3072,
        4096 => KeySize::Rsa4096,
        _ => return Err(CKR_KEY_SIZE_RANGE),
    };
    let kp = RsaKeyPair::generate(size).map_err(|_| CKR_FUNCTION_FAILED)?;
    let p8: Pkcs8V1Der = kp.as_der().map_err(|_| CKR_FUNCTION_FAILED)?;
    let sk = pkcs8_private_key(p8.as_ref()).ok_or(CKR_FUNCTION_FAILED)?;
    Ok((sk, kp.public_key().as_ref().to_vec()))
}

fn rsa_attrs(pub_der: &[u8], bits: usize) -> Rv<Vec<(CK_ATTRIBUTE_TYPE, Vec<u8>)>> {
    let (n, e) = rsa_public_parts(pub_der).ok_or(CKR_FUNCTION_FAILED)?;
    Ok(vec![
        (CKA_MODULUS, n),
        (CKA_PUBLIC_EXPONENT, e),
        (
            CKA_MODULUS_BITS,
            ulong_bytes(CK_ULONG::try_from(bits).map_err(|_| CKR_KEY_SIZE_RANGE)?),
        ),
    ])
}

/// HSS/LMS の鍵を作る。`levels` は（LMS の型, LM-OTS の型）を上の層から。
/// 秘密の値は pqctsa の鍵ファイルと同じ形（PKCS#8）。木の高さは pqctsa の鍵ファイルと同じく 1 層 10 まで。
pub fn generate_hss(levels: &[(CK_ULONG, CK_ULONG)]) -> Rv<(Generated, u64)> {
    let params = levels
        .iter()
        // CK_ULONG は Windows では u32、ほかでは u64
        .map(
            #[allow(clippy::useless_conversion)]
            |(l, o)| {
                let l = u32::try_from(*l).map_err(|_| CKR_ATTRIBUTE_VALUE_INVALID)?;
                let o = u32::try_from(*o).map_err(|_| CKR_ATTRIBUTE_VALUE_INVALID)?;
                LmsParam::new(l, o).map_err(|_| CKR_ATTRIBUTE_VALUE_INVALID)
            },
        )
        .collect::<Rv<Vec<_>>>()?;
    let key = HssPrivateKey::generate(&params).map_err(|_| CKR_ATTRIBUTE_VALUE_INVALID)?;
    let pk = key.public_key().map_err(|_| CKR_FUNCTION_FAILED)?;
    let secret = key.to_pkcs8_der().map_err(|_| CKR_FUNCTION_FAILED)?;
    let arr = |f: fn(&LmsParam) -> u32| -> Vec<u8> {
        params
            .iter()
            .flat_map(|p| ulong_bytes(CK_ULONG::from(f(p))))
            .collect()
    };
    let n = CK_ULONG::try_from(params.len()).map_err(|_| CKR_ATTRIBUTE_VALUE_INVALID)?;
    Ok((
        Generated {
            key_type: CKK_HSS,
            public_attrs: vec![
                (CKA_HSS_LEVELS, ulong_bytes(n)),
                (
                    CKA_HSS_LMS_TYPE,
                    ulong_bytes(CK_ULONG::from(params[0].lms_type)),
                ),
                (
                    CKA_HSS_LMOTS_TYPE,
                    ulong_bytes(CK_ULONG::from(params[0].ots_type)),
                ),
                (CKA_HSS_LMS_TYPES, arr(|p| p.lms_type)),
                (CKA_HSS_LMOTS_TYPES, arr(|p| p.ots_type)),
            ],
            public_only: vec![(CKA_VALUE, pk)],
            secret,
        },
        key.capacity(),
    ))
}

/// XMSS・XMSS^MT の鍵を作る。`parameter_set` は RFC 8391・SP 800-208 の番号（公開鍵のテンプレートの
/// CKA_PARAMETER_SET）。秘密の値は pqctsa の鍵ファイルと同じ形（PKCS#8）。いちばん上の木を計算するので、
/// 1 層の高さが 20 の組は時間がかかる。返すのは（作ったもの, 容量）
pub fn generate_xmss(mt: bool, parameter_set: CK_ULONG) -> Rv<(Generated, u64)> {
    use pqctsa::xmss::{XmssParam, XmssPrivateKey, XmssTrees};
    // CK_ULONG は Windows では u32、ほかでは u64
    #[allow(clippy::useless_conversion)]
    let oid = u32::try_from(parameter_set).map_err(|_| CKR_PARAMETER_SET_NOT_SUPPORTED)?;
    let param = XmssParam::from_oid(mt, oid).ok_or(CKR_PARAMETER_SET_NOT_SUPPORTED)?;
    let key = XmssPrivateKey::generate(param).map_err(|_| CKR_FUNCTION_FAILED)?;
    let secret = key.to_pkcs8_der().map_err(|_| CKR_FUNCTION_FAILED)?;
    let pk = XmssTrees::new(key).public_key().to_vec();
    Ok((
        Generated {
            key_type: if mt { CKK_XMSSMT } else { CKK_XMSS },
            public_attrs: vec![(CKA_PARAMETER_SET, ulong_bytes(parameter_set))],
            public_only: vec![(CKA_VALUE, pk)],
            secret,
        },
        param.capacity_u64(),
    ))
}

/// 鍵を作る。`kind` はテンプレートから決めたもの。
pub fn generate(kind: KeyKind) -> Rv<Generated> {
    match kind {
        // 層の型が要るので generate_hss で作る。XMSS は generate_xmss で作る
        KeyKind::Hss | KeyKind::Xmss(_) => Err(CKR_TEMPLATE_INCOMPLETE),
        KeyKind::MlDsa(level) => {
            let seed = random::<32>()?;
            let pk = mldsa_public_level(level, &seed);
            let p = match level {
                MlDsaLevel::L44 => CKP_ML_DSA_44,
                MlDsaLevel::L65 => CKP_ML_DSA_65,
                MlDsaLevel::L87 => CKP_ML_DSA_87,
            };
            Ok(Generated {
                key_type: CKK_ML_DSA,
                public_attrs: vec![(CKA_PARAMETER_SET, ulong_bytes(p))],
                public_only: vec![(CKA_VALUE, pk)],
                secret: Zeroizing::new(seed.to_vec()),
            })
        }
        KeyKind::SlhDsa(set) => {
            let n = slh_n(set);
            let seeds = random::<96>()?;
            let (sk, pk) = with_slh!(set, P => {
                let k = slh_dsa::SigningKey::<P>::slh_keygen_internal(
                    &seeds[..n], &seeds[n..2 * n], &seeds[2 * n..3 * n]);
                let pk = AsRef::<slh_dsa::VerifyingKey<P>>::as_ref(&k).to_vec();
                (Zeroizing::new(k.to_vec()), pk)
            });
            let p = slh_parameter_set(set);
            Ok(Generated {
                key_type: CKK_SLH_DSA,
                public_attrs: vec![(CKA_PARAMETER_SET, ulong_bytes(p))],
                public_only: vec![(CKA_VALUE, pk)],
                secret: sk,
            })
        }
        KeyKind::Ec(c) => {
            let (sk, point) = gen_ec(c)?;
            Ok(Generated {
                key_type: CKK_EC,
                public_attrs: vec![(CKA_EC_PARAMS, curve_oid_der(c)?.to_vec())],
                public_only: vec![(CKA_EC_POINT, der_tlv(0x04, &point))],
                secret: sk,
            })
        }
        KeyKind::Ed25519 => {
            let (sk, pk) = gen_ed25519()?;
            Ok(Generated {
                key_type: CKK_EC_EDWARDS,
                public_attrs: vec![(CKA_EC_PARAMS, OID_ED25519.to_vec())],
                public_only: vec![(CKA_EC_POINT, der_tlv(0x04, &pk))],
                secret: sk,
            })
        }
        KeyKind::Rsa(bits) => {
            let (sk, pk) = gen_rsa(bits)?;
            Ok(Generated {
                key_type: CKK_RSA,
                public_attrs: rsa_attrs(&pk, bits)?,
                public_only: vec![],
                secret: sk,
            })
        }
        KeyKind::Composite(alg) => {
            // RFC 10073 3.1 節：2つの成分の鍵を、そのたびに新しく作る。形の検査と試しの署名も
            // composite.rs が行う（実装は TSA の試験用の鍵の生成と同じもの）
            if !alg.is_supported() {
                return Err(CKR_PARAMETER_SET_NOT_SUPPORTED);
            }
            let (key, sk) = CompositeSigningKey::generate(alg).map_err(|_| CKR_FUNCTION_FAILED)?;
            Ok(Generated {
                key_type: comp_sig::CKK_COMP_SIG,
                public_attrs: vec![(CKA_PARAMETER_SET, ulong_bytes(comp_sig::parameter_set(alg)))],
                public_only: vec![(CKA_VALUE, key.public_key().as_bytes().to_vec())],
                secret: sk,
            })
        }
    }
}

// ---------------------------------------------------------------------------
// 署名
// ---------------------------------------------------------------------------

/// C_SignInit で検査済みの機構。
#[derive(Clone, Debug)]
pub enum SignMech {
    /// ML-DSA・SLH-DSA・コンポジット（pure。context と決定的かどうか）
    Pq {
        deterministic: bool,
        ctx: Vec<u8>,
    },
    Ecdsa,
    Eddsa,
    Rsa(&'static dyn RsaEncoding),
    /// HSS/LMS（引数なし。状態はトークンのファイルの CKA_HSS_KEYS_REMAINING）
    Hss,
    /// XMSS・XMSS^MT（引数なし。状態はトークンのファイルの CKA_PQHSM_XMSS_NEXT）
    Xmss,
}

/// 機構と鍵の組み合わせを検査する（引数は別に読む）。
pub fn check_mechanism(kind: KeyKind, mech: CK_MECHANISM_TYPE) -> Rv<()> {
    let ok = matches!(
        (kind, mech),
        (KeyKind::MlDsa(_), CKM_ML_DSA)
            | (KeyKind::SlhDsa(_), CKM_SLH_DSA)
            | (KeyKind::Composite(_), comp_sig::CKM_COMP_SIG)
            | (KeyKind::Hss, CKM_HSS)
            | (KeyKind::Xmss(false), CKM_XMSS)
            | (KeyKind::Xmss(true), CKM_XMSSMT)
            | (KeyKind::Ec(Curve::P256), CKM_ECDSA_SHA256)
            | (KeyKind::Ec(Curve::P384), CKM_ECDSA_SHA384)
            | (KeyKind::Ec(Curve::P521), CKM_ECDSA_SHA512)
            | (KeyKind::Ed25519, CKM_EDDSA)
            | (
                KeyKind::Rsa(_),
                CKM_SHA256_RSA_PKCS
                    | CKM_SHA384_RSA_PKCS
                    | CKM_SHA256_RSA_PKCS_PSS
                    | CKM_SHA384_RSA_PKCS_PSS
            )
    );
    if ok {
        Ok(())
    } else if SIGN_MECHANISMS.contains(&mech) {
        Err(CKR_KEY_TYPE_INCONSISTENT)
    } else {
        Err(CKR_MECHANISM_INVALID)
    }
}

pub fn rsa_encoding(mech: CK_MECHANISM_TYPE) -> Rv<&'static dyn RsaEncoding> {
    Ok(match mech {
        CKM_SHA256_RSA_PKCS => &signature::RSA_PKCS1_SHA256,
        CKM_SHA384_RSA_PKCS => &signature::RSA_PKCS1_SHA384,
        CKM_SHA256_RSA_PKCS_PSS => &signature::RSA_PSS_SHA256,
        CKM_SHA384_RSA_PKCS_PSS => &signature::RSA_PSS_SHA384,
        _ => return Err(CKR_MECHANISM_INVALID),
    })
}

/// aws-lc-rs の DRBG を ML-DSA の rnd の乱数源にする。
struct LcRng;

#[derive(Debug)]
struct RngError;
impl core::fmt::Display for RngError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "rng")
    }
}
impl core::error::Error for RngError {}

impl rand_core::TryRng for LcRng {
    type Error = RngError;
    fn try_next_u32(&mut self) -> Result<u32, RngError> {
        let mut b = [0u8; 4];
        self.try_fill_bytes(&mut b)?;
        Ok(u32::from_le_bytes(b))
    }
    fn try_next_u64(&mut self) -> Result<u64, RngError> {
        let mut b = [0u8; 8];
        self.try_fill_bytes(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), RngError> {
        rand::fill(dst).map_err(|_| RngError)
    }
}
impl rand_core::TryCryptoRng for LcRng {}

fn mldsa_sign<P: MlDsaParams>(seed: &[u8], m: &[u8], ctx: &[u8], det: bool) -> Rv<Vec<u8>> {
    let mut s = Zeroizing::new(ml_dsa::Seed::default());
    if seed.len() != s.len() {
        return Err(CKR_FUNCTION_FAILED);
    }
    s.as_mut_slice().copy_from_slice(seed);
    let sk = ml_dsa::SigningKey::<P>::from_seed(&s);
    let k = sk.expanded_key();
    let sig = if det {
        k.sign_deterministic(m, ctx)
    } else {
        k.sign_randomized(m, ctx, &mut LcRng)
    };
    sig.map(|s| s.encode().to_vec())
        .map_err(|_| CKR_FUNCTION_FAILED)
}

/// 秘密鍵の中身で署名する。
pub fn sign(kind: KeyKind, mech: &SignMech, secret: &[u8], data: &[u8]) -> Rv<Vec<u8>> {
    let rng = SystemRandom::new();
    match (kind, mech) {
        (KeyKind::MlDsa(level), SignMech::Pq { deterministic, ctx }) => match level {
            MlDsaLevel::L44 => mldsa_sign::<MlDsa44>(secret, data, ctx, *deterministic),
            MlDsaLevel::L65 => mldsa_sign::<MlDsa65>(secret, data, ctx, *deterministic),
            MlDsaLevel::L87 => mldsa_sign::<MlDsa87>(secret, data, ctx, *deterministic),
        },
        (KeyKind::SlhDsa(set), SignMech::Pq { deterministic, ctx }) => {
            let n = slh_n(set);
            let opt = random::<32>()?;
            with_slh!(set, P => {
                let k = slh_dsa::SigningKey::<P>::try_from(secret).map_err(|_| CKR_FUNCTION_FAILED)?;
                let opt_rand = if *deterministic { None } else { Some(&opt[..n]) };
                k.try_sign_with_context(data, ctx, opt_rand)
                    .map(|s| s.to_vec())
                    .map_err(|_| CKR_FUNCTION_FAILED)
            })
        }
        (KeyKind::Composite(alg), SignMech::Pq { ctx, .. }) => {
            let key =
                CompositeSigningKey::from_bytes(alg, secret).map_err(|_| CKR_FUNCTION_FAILED)?;
            key.sign(data, ctx).map_err(|_| CKR_FUNCTION_FAILED)
        }
        (KeyKind::Ec(c), SignMech::Ecdsa) => {
            let kp = EcdsaKeyPair::from_private_key_der(ecdsa_alg(c)?, secret)
                .map_err(|_| CKR_FUNCTION_FAILED)?;
            kp.sign(&rng, data)
                .map(|s| s.as_ref().to_vec())
                .map_err(|_| CKR_FUNCTION_FAILED)
        }
        (KeyKind::Ed25519, SignMech::Eddsa) => {
            let kp =
                Ed25519KeyPair::from_seed_unchecked(secret).map_err(|_| CKR_FUNCTION_FAILED)?;
            Ok(kp.sign(data).as_ref().to_vec())
        }
        (KeyKind::Rsa(_), SignMech::Rsa(enc)) => {
            let kp = RsaKeyPair::from_der(secret).map_err(|_| CKR_FUNCTION_FAILED)?;
            let mut sig = vec![0u8; kp.public_modulus_len()];
            kp.sign(*enc, &rng, data, &mut sig)
                .map_err(|_| CKR_FUNCTION_FAILED)?;
            Ok(sig)
        }
        _ => Err(CKR_FUNCTION_FAILED),
    }
}

/// 署名に使える機構
pub const SIGN_MECHANISMS: [CK_MECHANISM_TYPE; 14] = [
    CKM_ML_DSA,
    CKM_SLH_DSA,
    CKM_ECDSA_SHA256,
    CKM_ECDSA_SHA384,
    CKM_ECDSA_SHA512,
    CKM_EDDSA,
    CKM_SHA256_RSA_PKCS,
    CKM_SHA384_RSA_PKCS,
    CKM_SHA256_RSA_PKCS_PSS,
    CKM_SHA384_RSA_PKCS_PSS,
    comp_sig::CKM_COMP_SIG,
    CKM_HSS,
    CKM_XMSS,
    CKM_XMSSMT,
];

/// 鍵の生成の機構と、作る鍵の型
pub const KEYGEN_MECHANISMS: [(CK_MECHANISM_TYPE, CK_KEY_TYPE); 9] = [
    (CKM_ML_DSA_KEY_PAIR_GEN, CKK_ML_DSA),
    (CKM_SLH_DSA_KEY_PAIR_GEN, CKK_SLH_DSA),
    (CKM_EC_KEY_PAIR_GEN, CKK_EC),
    (CKM_EC_EDWARDS_KEY_PAIR_GEN, CKK_EC_EDWARDS),
    (CKM_RSA_PKCS_KEY_PAIR_GEN, CKK_RSA),
    (comp_sig::CKM_COMP_SIG_KEY_PAIR_GEN, comp_sig::CKK_COMP_SIG),
    (CKM_HSS_KEY_PAIR_GEN, CKK_HSS),
    (CKM_XMSS_KEY_PAIR_GEN, CKK_XMSS),
    (CKM_XMSSMT_KEY_PAIR_GEN, CKK_XMSSMT),
];

/// PSS の引数が設計 5 章の組み合わせか
pub fn check_pss(
    mech: CK_MECHANISM_TYPE,
    hash: CK_MECHANISM_TYPE,
    mgf: CK_ULONG,
    slen: CK_ULONG,
) -> Rv<()> {
    let ok = match mech {
        CKM_SHA256_RSA_PKCS_PSS => hash == CKM_SHA256 && mgf == CKG_MGF1_SHA256 && slen == 32,
        CKM_SHA384_RSA_PKCS_PSS => hash == CKM_SHA384 && mgf == CKG_MGF1_SHA384 && slen == 48,
        _ => false,
    };
    if ok {
        Ok(())
    } else {
        Err(CKR_MECHANISM_PARAM_INVALID)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roundtrip(kind: KeyKind, mech: &SignMech) {
        let g = generate(kind).unwrap();
        let sig = sign(kind, mech, &g.secret, b"pqhsm").unwrap();
        assert!(!sig.is_empty(), "{kind:?}");
    }

    #[test]
    fn der_helpers() {
        let long = vec![7u8; 300];
        let t = der_tlv(0x04, &long);
        let (tag, c, rest) = der_read(&t).unwrap();
        assert_eq!((tag, c, rest.len()), (0x04, &long[..], 0));
        assert!(der_read(&t[..10]).is_none());
    }

    #[test]
    fn generate_and_sign_each_kind() {
        let pq = || SignMech::Pq {
            deterministic: false,
            ctx: b"c".to_vec(),
        };
        roundtrip(KeyKind::MlDsa(MlDsaLevel::L65), &pq());
        roundtrip(KeyKind::SlhDsa(SlhSet::S128f), &pq());
        roundtrip(KeyKind::SlhDsa(SlhSet::Shake128f), &pq());
        roundtrip(KeyKind::Ec(Curve::P384), &SignMech::Ecdsa);
        roundtrip(KeyKind::Ed25519, &SignMech::Eddsa);
        roundtrip(
            KeyKind::Rsa(2048),
            &SignMech::Rsa(&signature::RSA_PSS_SHA256),
        );
        roundtrip(
            KeyKind::Composite(CompositeAlg::MlDsa65EcdsaP256Sha512),
            &pq(),
        );
    }

    #[test]
    fn mechanism_and_key_must_match() {
        assert_eq!(
            check_mechanism(KeyKind::Ec(Curve::P256), CKM_ECDSA_SHA384),
            Err(CKR_KEY_TYPE_INCONSISTENT)
        );
        assert_eq!(
            check_mechanism(KeyKind::MlDsa(MlDsaLevel::L44), CKM_SLH_DSA),
            Err(CKR_KEY_TYPE_INCONSISTENT)
        );
        assert_eq!(
            check_mechanism(KeyKind::Ec(Curve::P256), CKM_ECDSA),
            Err(CKR_MECHANISM_INVALID)
        );
        assert!(check_mechanism(KeyKind::Rsa(3072), CKM_SHA384_RSA_PKCS_PSS).is_ok());
    }
}
