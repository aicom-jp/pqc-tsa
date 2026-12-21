//! 検証で、署名者の証明書の拡張鍵用途（EKU）が timeStamping だけでクリティカルであることを確かめる（RFC 3161 §2.3）。
//!
//! 発行したトークンの署名者の証明書を、同じ鍵の不正な TSA 証明書（testdata/pki/negative。
//! EKU が非クリティカル・EKU なし）に差し替え、sid と signingCertificateV2 もその証明書に合わせて
//! 同じ鍵で署名し直す（署名としては正しいトークン）。そのうえで検証が拒否することを確かめる。
mod common;

use std::fs;

use cms::{
    cert::{CertificateChoices, IssuerAndSerialNumber},
    content_info::ContentInfo,
    signed_data::{CertificateSet, SignedData, SignerIdentifier},
};
use der::{
    Any, Decode, Encode,
    asn1::{OctetString, SetOfVec},
};
use pqctsa::{
    asn1::{EssCertIdV2, IssuerSerial, SigningCertificateV2, TimeStampResp},
    oid,
    signer::{Algorithm, DigestAlg},
    verify,
};
use x509_cert::{Certificate, ext::pkix::name::GeneralName};

use common::{POLICIES, issue, pki, resign_with, set_attr, setup};

/// ML-DSA-65 で発行し、署名者の証明書を `cert_file` に差し替えて署名し直した応答
fn token_signed_as(tag: &str, cert_file: &str) -> Vec<u8> {
    let mut tsa = setup(&format!("eku-{tag}"));
    let (p, a, k, _) = POLICIES[0];
    let resp = issue(&mut tsa, p);

    let der = fs::read(pki(cert_file)).unwrap();
    let cert = Certificate::from_der(&der).unwrap();
    let inter = Certificate::from_der(&fs::read(pki("mldsa/inter.der")).unwrap()).unwrap();

    // 証明書の集合と sid を差し替える（署名はこのあと署名し直す）
    let mut r = TimeStampResp::from_der(&resp).unwrap();
    let mut sd: SignedData = r
        .time_stamp_token
        .as_ref()
        .unwrap()
        .content
        .decode_as()
        .unwrap();
    sd.certificates = Some(
        CertificateSet::try_from(vec![
            CertificateChoices::Certificate(cert.clone()),
            CertificateChoices::Certificate(inter),
        ])
        .unwrap(),
    );
    let mut sis = sd.signer_infos.0.clone().into_vec();
    sis[0].sid = SignerIdentifier::IssuerAndSerialNumber(IssuerAndSerialNumber {
        issuer: cert.tbs_certificate().issuer().clone(),
        serial_number: cert.tbs_certificate().serial_number().clone(),
    });
    sd.signer_infos = cms::signed_data::SignerInfos::try_from(sis).unwrap();
    r.time_stamp_token = Some(ContentInfo {
        content_type: oid::ID_SIGNED_DATA,
        content: Any::encode_from(&sd).unwrap(),
    });
    let swapped = r.to_der().unwrap();

    // signingCertificateV2 を差し替えた証明書に合わせ、同じ鍵で署名し直す
    let ess = SigningCertificateV2 {
        certs: vec![EssCertIdV2 {
            hash_algorithm: Some(DigestAlg::Sha512.algorithm_identifier()),
            cert_hash: OctetString::new(DigestAlg::Sha512.digest(&der)).unwrap(),
            issuer_serial: Some(IssuerSerial {
                issuer: vec![GeneralName::DirectoryName(
                    cert.tbs_certificate().issuer().clone(),
                )],
                serial_number: cert.tbs_certificate().serial_number().clone(),
            }),
        }],
    };
    let alg = Algorithm::from_name(a).unwrap();
    resign_with(&swapped, k, alg, DigestAlg::Sha512, |attrs: SetOfVec<_>| {
        set_attr(&attrs, oid::ATTR_SIGNING_CERTIFICATE_V2, &ess)
    })
}

fn err(r: pqctsa::Result<impl Sized>) -> String {
    match r {
        Ok(_) => panic!("拒否されるはず"),
        Err(e) => format!("{e:#}"),
    }
}

/// 土台の確認：正しい TSA 証明書で同じ手順を踏んだトークンは検証に通る
#[test]
fn proper_timestamping_eku_is_accepted() {
    let resp = token_signed_as("ok", "mldsa/tsa-65.der");
    verify::verify_response(&resp, None).unwrap();
}

#[test]
fn non_critical_eku_is_rejected() {
    let resp = token_signed_as("noncrit", "negative/tsa-eku-noncritical.der");
    let e = err(verify::verify_response(&resp, None));
    assert!(e.contains("TSA に使えません"), "{e}");
    assert!(e.contains("クリティカルではありません"), "{e}");
}

#[test]
fn missing_eku_is_rejected() {
    let resp = token_signed_as("noeku", "negative/tsa-no-eku.der");
    let e = err(verify::verify_response(&resp, None));
    assert!(e.contains("TSA に使えません"), "{e}");
    assert!(e.contains("拡張鍵用途（timeStamping）がありません"), "{e}");
}
