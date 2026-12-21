//! 要求（TimeStampReq）の解析と検証。
use der::{Decode, Tagged, asn1::ObjectIdentifier};

use crate::{
    asn1::{FailureInfo, MessageImprint, TimeStampReq},
    oid,
    signer::DigestAlg,
};

/// 要求を拒否する理由。statusString は利用者向けの短い文だけにする。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Reject {
    /// 応答の failInfo に立てるビット（RFC 3161 §2.4.2）
    pub fail: FailureInfo,
    /// 応答の statusString に入れる短い英文
    pub message: &'static str,
}

impl Reject {
    /// failInfo と statusString の組から作る。
    pub const fn new(fail: FailureInfo, message: &'static str) -> Self {
        Self { fail, message }
    }
}

/// 検証済みの要求
#[derive(Clone, Debug)]
pub struct ValidRequest {
    /// 要求の messageImprint（そのまま TSTInfo に写す）
    pub message_imprint: MessageImprint,
    /// messageImprint のハッシュのアルゴリズム（受け付けるものと確かめたもの）
    pub hash: DigestAlg,
    /// 要求の reqPolicy（ないときは `None`）
    pub req_policy: Option<ObjectIdentifier>,
    /// 要求の nonce（ないときは `None`）。あれば TSTInfo にそのまま入れる
    pub nonce: Option<der::asn1::Int>,
    /// certReq（省略時は false）
    pub cert_req: bool,
}

/// 受け付ける要求の大きさの上限（長すぎる入力を拒否する）
pub const MAX_REQUEST_LEN: usize = 16 * 1024;

/// 要求（DER）を解析し、受け付けられるかを確かめる。
///
/// # Errors
///
/// 次のときは、応答に入れる拒否の理由（[`Reject`]）を返す。
/// - 大きさが [`MAX_REQUEST_LEN`] を超える、DER として正しくない、version が 1 でない、
///   または certReq の FALSE を明示しているとき（badDataFormat）
/// - 拡張があるとき（unacceptedExtension）
/// - ハッシュが SHA-1・MD5・未対応のもの、または parameters が NULL 以外のとき（badAlg）
/// - ハッシュ値の長さがハッシュの出力長と合わないとき（badDataFormat）
pub fn parse(der_bytes: &[u8]) -> Result<ValidRequest, Reject> {
    if der_bytes.len() > MAX_REQUEST_LEN {
        return Err(Reject::new(FailureInfo::BadDataFormat, "request too large"));
    }
    // der クレートは DER だけを受け付け、BER・非正規形式・末尾の余分なデータを拒否する
    let req = TimeStampReq::from_der(der_bytes)
        .map_err(|_| Reject::new(FailureInfo::BadDataFormat, "malformed request"))?;

    if req.version.as_bytes() != [1] {
        return Err(Reject::new(
            FailureInfo::BadDataFormat,
            "unsupported version",
        ));
    }
    // certReq の DEFAULT FALSE を明示的に符号化したものは DER ではない
    if req.cert_req == Some(false) {
        return Err(Reject::new(FailureInfo::BadDataFormat, "malformed request"));
    }
    if req.extensions.is_some() {
        return Err(Reject::new(
            FailureInfo::UnacceptedExtension,
            "extensions are not supported",
        ));
    }

    let mi = &req.message_imprint;
    let alg_oid = &mi.hash_algorithm.oid;
    if *alg_oid == oid::SHA1 || *alg_oid == oid::MD5 {
        return Err(Reject::new(
            FailureInfo::BadAlg,
            "hash algorithm not accepted",
        ));
    }
    let hash = DigestAlg::from_oid(alg_oid).ok_or(Reject::new(
        FailureInfo::BadAlg,
        "hash algorithm not supported",
    ))?;
    // parameters は省略か NULL だけを認める
    if let Some(p) = &mi.hash_algorithm.parameters
        && (p.tag() != der::Tag::Null || !p.value().is_empty())
    {
        return Err(Reject::new(
            FailureInfo::BadAlg,
            "hash algorithm not supported",
        ));
    }
    if mi.hashed_message.as_bytes().len() != hash.output_len() {
        return Err(Reject::new(
            FailureInfo::BadDataFormat,
            "hash length mismatch",
        ));
    }

    Ok(ValidRequest {
        message_imprint: mi.clone(),
        hash,
        req_policy: req.req_policy,
        nonce: req.nonce,
        cert_req: req.cert_req.unwrap_or(false),
    })
}

/// 要求を作るときの指定（openssl ts -query に当たる）
#[derive(Clone, Debug)]
pub struct QueryParams {
    /// messageImprint のハッシュ
    pub hash: DigestAlg,
    /// ハッシュ値（`hash` の長さ）
    pub hashed_message: Vec<u8>,
    /// reqPolicy（TSA のポリシー OID）
    pub req_policy: Option<ObjectIdentifier>,
    /// 64 ビットの乱数の nonce を入れるか（openssl ts -query と同じく既定で入れる）
    pub nonce: bool,
    /// TSA の証明書をトークンに入れるよう求めるか（certReq）
    pub cert_req: bool,
}

/// 要求（TimeStampReq）を DER で作る。
///
/// # Errors
///
/// - `hashed_message` の長さが `hash` の出力長と合わないとき
/// - 要求を DER に符号化できないとき
pub fn build(p: &QueryParams) -> crate::Result<Vec<u8>> {
    crate::error::with(crate::ErrorKind::Format, || {
        use der::{
            Encode,
            asn1::{Int, OctetString},
        };
        anyhow::ensure!(
            p.hashed_message.len() == p.hash.output_len(),
            "ハッシュ値の長さ（{} バイト）が {}（{} バイト）と合いません",
            p.hashed_message.len(),
            p.hash.name(),
            p.hash.output_len()
        );
        let nonce = if p.nonce {
            Some(Int::new(&random_positive_u64())?)
        } else {
            None
        };
        let req = TimeStampReq {
            version: Int::new(&[1])?,
            message_imprint: MessageImprint {
                hash_algorithm: p.hash.algorithm_identifier(),
                hashed_message: OctetString::new(p.hashed_message.clone())?,
            },
            req_policy: p.req_policy,
            nonce,
            // DEFAULT FALSE は符号化しない（DER）
            cert_req: p.cert_req.then_some(true),
            extensions: None,
        };
        Ok(req.to_der()?)
    })
}

/// 正の 64 ビット以下の乱数を、INTEGER の最小の符号化（先頭の余分な 0 を除いたもの）で返す。
fn random_positive_u64() -> Vec<u8> {
    let mut b = [0u8; 8];
    aws_lc_rs::rand::fill(&mut b).expect("乱数を作れません");
    b[0] &= 0x7f;
    if b.iter().all(|&x| x == 0) {
        b[7] = 1;
    }
    let start = b
        .windows(2)
        .position(|w| !(w[0] == 0 && w[1] & 0x80 == 0))
        .unwrap_or(7);
    b[start..].to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;
    use der::{
        Encode,
        asn1::{Int, OctetString},
    };
    use spki::AlgorithmIdentifierOwned;

    fn req(alg: ObjectIdentifier, len: usize) -> TimeStampReq {
        TimeStampReq {
            version: Int::new(&[1]).unwrap(),
            message_imprint: MessageImprint {
                hash_algorithm: AlgorithmIdentifierOwned {
                    oid: alg,
                    parameters: None,
                },
                hashed_message: OctetString::new(vec![0xab; len]).unwrap(),
            },
            req_policy: None,
            nonce: Some(Int::new(&[0x01, 0x02]).unwrap()),
            cert_req: Some(true),
            extensions: None,
        }
    }

    fn fail_of(b: &[u8]) -> FailureInfo {
        parse(b).unwrap_err().fail
    }

    #[test]
    fn accepts_valid() {
        for (o, l) in [
            (oid::SHA256, 32),
            (oid::SHA384, 48),
            (oid::SHA512, 64),
            (oid::SHA3_256, 32),
            (oid::SHA3_512, 64),
        ] {
            let v = parse(&req(o, l).to_der().unwrap()).unwrap();
            assert!(v.cert_req);
        }
    }

    #[test]
    fn accepts_null_params() {
        let mut r = req(oid::SHA256, 32);
        r.message_imprint.hash_algorithm.parameters = Some(der::Any::from(der::asn1::Null));
        parse(&r.to_der().unwrap()).unwrap();
    }

    #[test]
    fn rejects_bad_alg_and_length() {
        assert_eq!(
            fail_of(&req(oid::SHA1, 20).to_der().unwrap()),
            FailureInfo::BadAlg
        );
        assert_eq!(
            fail_of(&req(oid::MD5, 16).to_der().unwrap()),
            FailureInfo::BadAlg
        );
        assert_eq!(
            fail_of(&req(oid::ML_DSA_65, 32).to_der().unwrap()),
            FailureInfo::BadAlg
        );
        assert_eq!(
            fail_of(&req(oid::SHA256, 31).to_der().unwrap()),
            FailureInfo::BadDataFormat
        );
        assert_eq!(
            fail_of(&req(oid::SHA512, 32).to_der().unwrap()),
            FailureInfo::BadDataFormat
        );
    }

    #[test]
    fn rejects_non_der() {
        let good = req(oid::SHA256, 32).to_der().unwrap();
        // 末尾の余分なデータ
        let mut t = good.clone();
        t.push(0);
        assert_eq!(fail_of(&t), FailureInfo::BadDataFormat);
        // 不定長（BER）
        let mut ber = vec![0x30, 0x80];
        ber.extend_from_slice(&good[2..]);
        ber.extend_from_slice(&[0, 0]);
        assert_eq!(fail_of(&ber), FailureInfo::BadDataFormat);
        // 長さの非正規形式（0x81 で 1 バイトの短い長さ）
        let mut long = vec![0x30, 0x81, good[1]];
        long.extend_from_slice(&good[2..]);
        assert_eq!(fail_of(&long), FailureInfo::BadDataFormat);
        // 切り詰め・空
        assert_eq!(fail_of(&good[..good.len() - 1]), FailureInfo::BadDataFormat);
        assert_eq!(fail_of(&[]), FailureInfo::BadDataFormat);
        // 長すぎる入力：形式を調べる前に、大きさで拒否する（形式の誤りとは別のメッセージ）
        let r = parse(&vec![0u8; MAX_REQUEST_LEN + 1]).unwrap_err();
        assert_eq!(
            (r.fail, r.message),
            (FailureInfo::BadDataFormat, "request too large")
        );
        assert_ne!(parse(&[0u8; 16]).unwrap_err().message, "request too large");
    }

    #[test]
    fn rejects_version_and_explicit_default() {
        let mut r = req(oid::SHA256, 32);
        r.version = Int::new(&[2]).unwrap();
        assert_eq!(fail_of(&r.to_der().unwrap()), FailureInfo::BadDataFormat);
        let mut r = req(oid::SHA256, 32);
        r.cert_req = Some(false);
        assert_eq!(fail_of(&r.to_der().unwrap()), FailureInfo::BadDataFormat);
    }

    #[test]
    fn builds_requests_that_parse() {
        for hash in DigestAlg::ALL {
            for (nonce, cert_req) in [(true, true), (false, false)] {
                let der = build(&QueryParams {
                    hash,
                    hashed_message: vec![0x5a; hash.output_len()],
                    req_policy: Some(ObjectIdentifier::new_unwrap("0.1.2.1.1")),
                    nonce,
                    cert_req,
                })
                .unwrap();
                let v = parse(&der).unwrap();
                assert_eq!(v.hash, hash);
                assert_eq!(v.nonce.is_some(), nonce);
                assert_eq!(v.cert_req, cert_req);
            }
        }
        // 長さの合わないハッシュ値は作らない
        assert!(
            build(&QueryParams {
                hash: DigestAlg::Sha512,
                hashed_message: vec![0; 32],
                req_policy: None,
                nonce: true,
                cert_req: false,
            })
            .is_err()
        );
    }

    #[test]
    fn nonce_is_minimal_positive() {
        for _ in 0..200 {
            let n = random_positive_u64();
            assert!(!n.is_empty() && n.len() <= 8);
            assert_eq!(n[0] & 0x80, 0);
            assert!(n.len() == 1 || n[0] != 0 || n[1] & 0x80 != 0);
            Int::new(&n).unwrap();
        }
    }

    #[test]
    fn rejects_extensions() {
        let mut r = req(oid::SHA256, 32);
        r.extensions = Some(vec![x509_cert::ext::Extension {
            extn_id: ObjectIdentifier::new_unwrap("1.2.3.4"),
            critical: false,
            extn_value: OctetString::new(vec![5]).unwrap(),
        }]);
        assert_eq!(
            fail_of(&r.to_der().unwrap()),
            FailureInfo::UnacceptedExtension
        );
    }
}
