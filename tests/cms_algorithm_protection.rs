//! CMSAlgorithmProtection（RFC 6211）の扱い（属性の値が SignerInfo と食い違えば失敗。
//! 属性がない場合は、既定では警告、`--require-cms-algorithm-protection` で失敗）。
//!
//! - 自 TSA のトークンは属性を持ち、厳しい指定（`require_cms_algorithm_protection`）でも警告なしに通る
//! - 属性を取り除いて署名し直したトークンは、既定では警告つきで通り、厳しい指定では拒否する
//! - 属性が 2 つあるもの、値が食い違うものは既定でも拒否する
//! - 属性がなくても、弱いダイジェストへの差し替え（RFC 9882 の表 1）は拒否する
//! - 他の実装が発行したトークン（testdata/interop）：sigstore timestamp-authority v2.2.2（属性なし）は警告つきで通り、
//!   SignServer CE 7.7.1（属性あり。ML-DSA-65、コンポジット MLDSA87-RSA3072-PSS-SHA512）は警告なしに通る
mod common;

use std::{fs, path::PathBuf};

use common::{POLICIES, issue, resign_with, setup};
use der::{
    Any, Decode, Encode,
    asn1::{ObjectIdentifier, SetOfVec},
};
use pqctsa::{
    oid,
    signer::{Algorithm, DigestAlg},
    verify::{self, VerifyOptions},
};
use x509_cert::attr::Attribute;

/// 試験用の ML-DSA の PKI を信頼点にした検証の設定（`strict` で CMSAlgorithmProtection を必須にする）
fn anchored(strict: bool) -> VerifyOptions {
    let cert =
        |f: &str| x509_cert::Certificate::from_der(&fs::read(common::pki(f)).unwrap()).unwrap();
    VerifyOptions {
        require_cms_algorithm_protection: strict,
        trust_anchors: vec![cert("mldsa/root.der")],
        intermediates: vec![cert("mldsa/inter.der")],
        ..Default::default()
    }
}

fn without(o: ObjectIdentifier) -> impl FnOnce(SetOfVec<Attribute>) -> SetOfVec<Attribute> {
    move |attrs| {
        SetOfVec::try_from(
            attrs
                .iter()
                .filter(|a| a.oid != o)
                .cloned()
                .collect::<Vec<_>>(),
        )
        .unwrap()
    }
}

/// 自 TSA の ML-DSA-65 のトークンと、その鍵
fn own_token(name: &str) -> Vec<u8> {
    let mut tsa = setup(name);
    issue(&mut tsa, POLICIES[0].0)
}

#[test]
fn own_tokens_pass_strict_without_warnings() {
    let resp = own_token("cap-own");
    let v = verify::verify_response_with(&resp, None, &anchored(true)).unwrap();
    assert!(v.warnings.is_empty(), "{:?}", v.warnings);
}

#[test]
fn missing_attribute_is_a_warning_by_default_and_an_error_when_strict() {
    let resp = own_token("cap-missing");
    let bad = resign_with(
        &resp,
        POLICIES[0].2,
        Algorithm::MlDsa65,
        DigestAlg::Sha512,
        without(oid::ATTR_CMS_ALGORITHM_PROTECTION),
    );
    let v = verify::verify_response_with(&bad, None, &anchored(false)).unwrap();
    assert_eq!(v.warnings.len(), 1);
    assert!(
        v.warnings[0].contains("CMSAlgorithmProtection"),
        "{:?}",
        v.warnings
    );
    let e = verify::verify_response_with(&bad, None, &anchored(true)).unwrap_err();
    assert!(
        format!("{e:#}").contains("CMSAlgorithmProtection がありません"),
        "{e:#}"
    );
}

#[test]
fn duplicated_or_mismatched_attribute_is_rejected() {
    let resp = own_token("cap-dup");
    // 同じ属性を 2 つにする
    let dup = resign_with(
        &resp,
        POLICIES[0].2,
        Algorithm::MlDsa65,
        DigestAlg::Sha512,
        |attrs| {
            let mut list: Vec<Attribute> = attrs.iter().cloned().collect();
            let cap = list
                .iter()
                .find(|a| a.oid == oid::ATTR_CMS_ALGORITHM_PROTECTION)
                .unwrap()
                .clone();
            // SET OF の中で区別できるよう、値を 1 つ足した別の要素にする
            let mut values = cap.values.clone();
            values
                .insert(
                    Any::from_der(
                        &Any::encode_from(&der::asn1::Null)
                            .unwrap()
                            .to_der()
                            .unwrap(),
                    )
                    .unwrap(),
                )
                .unwrap();
            list.push(Attribute {
                oid: cap.oid,
                values,
            });
            SetOfVec::try_from(list).unwrap()
        },
    );
    let e = verify::verify_response(&dup, None).unwrap_err();
    assert!(format!("{e:#}").contains("ちょうど 1 つ"), "{e:#}");
    // 値を食い違わせる（digestAlgorithm を SHA3-512 と書く）
    let mismatch = resign_with(
        &resp,
        POLICIES[0].2,
        Algorithm::MlDsa65,
        DigestAlg::Sha512,
        |attrs| {
            common::set_attr(
                &attrs,
                oid::ATTR_CMS_ALGORITHM_PROTECTION,
                &pqctsa::asn1::CmsAlgorithmProtection {
                    digest_algorithm: DigestAlg::Sha3_512.algorithm_identifier(),
                    signature_algorithm: Some(Algorithm::MlDsa65.algorithm_identifier()),
                    mac_algorithm: None,
                },
            )
        },
    );
    let e = verify::verify_response(&mismatch, None).unwrap_err();
    assert!(format!("{e:#}").contains("一致しません"), "{e:#}");
}

#[test]
fn weak_digest_is_rejected_even_without_the_attribute() {
    // ML-DSA-87 のトークンを、属性なし・SHA-256 で署名し直す（RFC 9882 の表 1 では 87 に SHA-256 は使えない）
    let mut tsa = setup("cap-weak");
    let (o, _, k, _) = POLICIES[1];
    let resp = issue(&mut tsa, o);
    let bad = resign_with(
        &resp,
        k,
        Algorithm::MlDsa87,
        DigestAlg::Sha256,
        without(oid::ATTR_CMS_ALGORITHM_PROTECTION),
    );
    let e = verify::verify_response(&bad, None).unwrap_err();
    assert!(format!("{e:#}").contains("弱すぎます"), "{e:#}");
}

fn interop(f: &str) -> Vec<u8> {
    fs::read(
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("testdata/interop")
            .join(f),
    )
    .unwrap()
}

#[test]
fn sigstore_token_without_attribute_passes_with_warning() {
    let resp = interop("sigstore-v2.2.2-mldsa65.tsr");
    let v = verify::verify_response_with(&resp, None, &anchored(false)).unwrap();
    assert!(v.trusted);
    assert_eq!(v.algorithm, Algorithm::MlDsa65);
    assert_eq!(v.warnings.len(), 1, "{:?}", v.warnings);
    verify::check_against_data(&v, &interop("sigstore-data.txt")).unwrap();
    assert!(verify::verify_response_with(&resp, None, &anchored(true)).is_err());
}

#[test]
fn signserver_tokens_pass_strict() {
    for (name, alg) in [
        ("signserver-ce-7.7.1-mldsa65", "ML-DSA-65"),
        (
            "signserver-ce-7.7.1-mldsa87-rsa3072",
            "MLDSA87-RSA3072-PSS-SHA512",
        ),
    ] {
        let resp = interop(&format!("{name}.tsr"));
        let v = verify::verify_response_with(&resp, None, &anchored(true))
            .unwrap_or_else(|e| panic!("{name}: {e:#}"));
        assert_eq!(v.algorithm.name(), alg);
        assert!(v.warnings.is_empty(), "{name}: {:?}", v.warnings);
        verify::check_against_request(&v, &interop(&format!("{name}.tsq"))).unwrap();
        verify::check_against_data(&v, &interop("signserver-data.txt")).unwrap();
    }
}
