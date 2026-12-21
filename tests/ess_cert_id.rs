//! signingCertificateV2（ESSCertIDv2、RFC 5035・RFC 5816）の検証。
//!
//! 発行したトークンの signingCertificateV2 だけを書き換え、同じ鍵で署名し直す（署名としては正しいトークン）。
//! 署名者の証明書と合わない certHash・issuerSerial は拒否し、RFC が認める書き方（SHA-256 の省略、
//! issuerSerial なし）は受け入れる。
mod common;

use std::fs;

use common::{POLICIES, issue, pki, resign, resign_with, set_attr, setup};
use der::{
    Decode,
    asn1::{ObjectIdentifier, OctetString},
};
use pqctsa::{
    asn1::{EssCertIdV2, IssuerSerial, SigningCertificateV2},
    oid,
    signer::{Algorithm, DigestAlg},
    verify,
};
use spki::AlgorithmIdentifierOwned;
use x509_cert::{Certificate, ext::pkix::name::GeneralName, serial_number::SerialNumber};

fn cert(p: &str) -> (Vec<u8>, Certificate) {
    let d = fs::read(pki(p)).unwrap();
    let c = Certificate::from_der(&d).unwrap();
    (d, c)
}

/// ML-DSA-65 のポリシーで発行し、signingCertificateV2 を `ess` にして署名し直して検証する
fn check(ess: &SigningCertificateV2) -> anyhow::Result<()> {
    let mut tsa = setup(&format!("ess-{}", rand_name()));
    let (p, a, k, _) = POLICIES[0];
    let alg = Algorithm::from_name(a).unwrap();
    let resp = issue(&mut tsa, p);
    // 書き換えない場合は通る（土台の確認）
    verify::verify_response(&resign(&resp, k, alg, DigestAlg::Sha512), None).unwrap();
    let bad = resign_with(&resp, k, alg, DigestAlg::Sha512, |attrs| {
        set_attr(&attrs, oid::ATTR_SIGNING_CERTIFICATE_V2, ess)
    });
    verify::verify_response(&bad, None)?;
    Ok(())
}

fn rand_name() -> String {
    use std::sync::atomic::{AtomicU32, Ordering};
    static N: AtomicU32 = AtomicU32::new(0);
    N.fetch_add(1, Ordering::Relaxed).to_string()
}

fn ess_id(
    hash: Option<DigestAlg>,
    cert_der: &[u8],
    issuer_serial: Option<IssuerSerial>,
) -> SigningCertificateV2 {
    let h = hash.unwrap_or(DigestAlg::Sha256);
    SigningCertificateV2 {
        certs: vec![EssCertIdV2 {
            hash_algorithm: hash.map(DigestAlg::algorithm_identifier),
            cert_hash: OctetString::new(h.digest(cert_der)).unwrap(),
            issuer_serial,
        }],
    }
}

fn issuer_serial_of(c: &Certificate) -> IssuerSerial {
    IssuerSerial {
        issuer: vec![GeneralName::DirectoryName(
            c.tbs_certificate().issuer().clone(),
        )],
        serial_number: c.tbs_certificate().serial_number().clone(),
    }
}

fn err(r: anyhow::Result<()>) -> String {
    format!("{:#}", r.expect_err("拒否されるはず"))
}

#[test]
fn accepts_rfc_variants() {
    let (der, c) = cert("mldsa/tsa-65.der");
    // pqctsa の発行と同じ（SHA-512 を明示、issuerSerial あり）
    check(&ess_id(
        Some(DigestAlg::Sha512),
        &der,
        Some(issuer_serial_of(&c)),
    ))
    .unwrap();
    // Bouncy Castle と同じ（SHA-256 は DEFAULT なので省略）
    check(&ess_id(None, &der, Some(issuer_serial_of(&c)))).unwrap();
    // issuerSerial は OPTIONAL
    check(&ess_id(Some(DigestAlg::Sha512), &der, None)).unwrap();
}

#[test]
fn rejects_other_certificate() {
    // 同じ CA が出した別の TSA 証明書（ML-DSA-87）を指す
    let (other, oc) = cert("mldsa/tsa-87.der");
    let e = err(check(&ess_id(
        Some(DigestAlg::Sha512),
        &other,
        Some(issuer_serial_of(&oc)),
    )));
    assert!(e.contains("署名者の証明書と一致しません"), "{e}");
    // 中間 CA の証明書を指す
    let (inter, _) = cert("mldsa/inter.der");
    let e = err(check(&ess_id(Some(DigestAlg::Sha512), &inter, None)));
    assert!(e.contains("署名者の証明書と一致しません"), "{e}");
}

#[test]
fn rejects_mismatched_issuer_serial() {
    let (der, c) = cert("mldsa/tsa-65.der");
    // 通番だけ違う
    let mut is = issuer_serial_of(&c);
    is.serial_number = SerialNumber::new(&[0x7f, 0x01, 0x02]).unwrap();
    let e = err(check(&ess_id(Some(DigestAlg::Sha512), &der, Some(is))));
    assert!(e.contains("issuerSerial"), "{e}");
    // 発行者名だけ違う（ルート CA の名前）
    let (_, root) = cert("mldsa/root.der");
    let mut is = issuer_serial_of(&c);
    is.issuer = vec![GeneralName::DirectoryName(
        root.tbs_certificate().subject().clone(),
    )];
    let e = err(check(&ess_id(Some(DigestAlg::Sha512), &der, Some(is))));
    assert!(e.contains("issuerSerial"), "{e}");
}

#[test]
fn rejects_unsupported_hash() {
    // SHA-1（ESSCertID v1 のハッシュ）を ESSCertIDv2 に入れたもの
    let (der, _) = cert("mldsa/tsa-65.der");
    let mut ess = ess_id(Some(DigestAlg::Sha512), &der, None);
    ess.certs[0].hash_algorithm = Some(AlgorithmIdentifierOwned {
        oid: ObjectIdentifier::new_unwrap("1.3.14.3.2.26"),
        parameters: None,
    });
    let e = err(check(&ess));
    assert!(e.contains("ハッシュに対応していません"), "{e}");
}

#[test]
fn rejects_empty() {
    let e = err(check(&SigningCertificateV2 { certs: vec![] }));
    assert!(e.contains("空です"), "{e}");
}
