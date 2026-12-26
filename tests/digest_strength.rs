//! digestAlgorithm の強さの検査（RFC 9882 3.3 節、RFC 9814 4 章、RFC 10082）。
//!
//! TSA が発行したトークンの digestAlgorithm を別のハッシュに替え、messageDigest と CMSAlgorithmProtection も
//! 揃えて、同じ鍵で署名し直す（署名としては正しいトークン）。弱いハッシュは拒否し、表 1 で認められるものは受け入れる。
mod common;

use common::{POLICIES, edit_signer_info, issue, resign, resign_with, set_attr, setup};
use der::{Any, Decode};
use pqctsa::{
    asn1::CmsAlgorithmProtection,
    oid,
    signer::{Algorithm, DigestAlg},
    verify,
};

#[test]
fn digest_strength_follows_rfc9882_table1() {
    use DigestAlg::*;
    let mut tsa = setup("table1");
    // (ポリシーの番号, 受け入れるもの, 拒否するもの)。表 1：44 は 256 ビット以上、65 は 384 以上、87 は 512 以上
    let cases: [(usize, &[DigestAlg], &[DigestAlg]); 3] = [
        (2, &[Sha256, Sha3_256, Sha384, Sha512], &[]),
        (
            0,
            &[Sha384, Sha3_384, Sha512, Sha3_512],
            &[Sha256, Sha3_256],
        ),
        (1, &[Sha512, Sha3_512], &[Sha256, Sha384, Sha3_384]),
    ];
    for (i, ok, ng) in cases {
        let (p, a, k, _) = POLICIES[i];
        let alg = Algorithm::from_name(a).unwrap();
        let resp = issue(&mut tsa, p);
        for d in ok {
            verify::verify_response(&resign(&resp, k, alg, *d), None)
                .unwrap_or_else(|e| panic!("{a} {}: {e:#}", d.name()));
        }
        for d in ng {
            let e = verify::verify_response(&resign(&resp, k, alg, *d), None).unwrap_err();
            assert!(
                format!("{e:#}").contains("弱すぎます"),
                "{a} {}: {e:#}",
                d.name()
            );
        }
    }
}

/// コンポジットは PH と同じものだけ（SHA-512 より強いものはないので、SHA3-512 でも拒否する）
#[test]
fn composite_requires_ph_even_if_stronger() {
    let mut tsa = setup("composite");
    let (p, a, k, _) = POLICIES[3];
    let alg = Algorithm::from_name(a).unwrap();
    let resp = issue(&mut tsa, p);
    verify::verify_response(&resign(&resp, k, alg, DigestAlg::Sha512), None).unwrap();
    let e = verify::verify_response(&resign(&resp, k, alg, DigestAlg::Sha3_512), None).unwrap_err();
    assert!(format!("{e:#}").contains("PH と一致しません"), "{e:#}");
}

/// 発行に使う digestAlgorithm は、すべてのアルゴリズムで制限を満たす
#[test]
fn issued_digest_meets_minimum() {
    for alg in Algorithm::ALL.into_iter().chain(Algorithm::composites()) {
        assert!(
            alg.digest_algorithm().output_len() >= alg.min_digest_len(),
            "{}",
            alg.name()
        );
    }
}

/// SHA-2 の digestAlgorithm の parameters は、省略と NULL のどちらも受け入れる（RFC 5754 2 章）。
/// CMSAlgorithmProtection にも同じ NULL を書いて署名し直したトークンで確かめる
#[test]
fn sha2_digest_with_null_parameters_is_accepted() {
    let mut tsa = setup("null");
    let (p, a, k, _) = POLICIES[1];
    let alg = Algorithm::from_name(a).unwrap();
    let resp = issue(&mut tsa, p);
    let null = || Some(Any::from_der(&[0x05, 0x00]).unwrap());
    let resigned = resign_with(&resp, k, alg, DigestAlg::Sha512, |attrs| {
        let mut d = DigestAlg::Sha512.algorithm_identifier();
        d.parameters = null();
        set_attr(
            &attrs,
            oid::ATTR_CMS_ALGORITHM_PROTECTION,
            &CmsAlgorithmProtection {
                digest_algorithm: d,
                signature_algorithm: Some(alg.algorithm_identifier()),
                mac_algorithm: None,
            },
        )
    });
    let with_null = edit_signer_info(&resigned, |si| si.digest_alg.parameters = null());
    verify::verify_response(&with_null, None).unwrap();
}
