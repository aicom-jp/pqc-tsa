//! トークンからの証明書の取り出し（src/certs.rs）の、ほかの試験で通らない経路の試験：
//! SignedData でないトークン、X.509 以外の形式の証明書、sid が subjectKeyIdentifier の署名者。
mod common;

use cms::{
    cert::{CertificateChoices, OtherCertificateFormat},
    signed_data::{CertificateSet, SignerIdentifier},
};
use common::{cert_der, edit_signed_data, edit_signer_info, setup};
use der::{Any, Decode, asn1::OctetString, asn1::SetOfVec};
use pqctsa::{ErrorKind, asn1::TimeStampResp, certs};
use x509_cert::ext::pkix::SubjectKeyIdentifier;

fn issued(name: &str) -> Vec<u8> {
    let mut tsa = setup(name);
    common::issue(&mut tsa, "0.1.2.1.1")
}

/// contentType が SignedData でないトークンからは取り出さない（Format）
#[test]
fn token_that_is_not_signed_data() {
    let mut token = TimeStampResp::from_der(&issued("certs-notsd"))
        .unwrap()
        .time_stamp_token
        .unwrap();
    token.content_type = pqctsa::oid::ID_CT_TST_INFO;
    let e = certs::from_token(&token).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Format, "{e:#}");
    assert!(
        e.to_string()
            .contains("トークンが SignedData ではありません"),
        "{e}"
    );
}

/// X.509 以外の形式（other）の証明書は飛ばし、X.509 の証明書だけを返す
#[test]
fn other_certificate_formats_are_skipped() {
    let resp = issued("certs-other");
    let before = certs::extract(&resp).unwrap().certs.len();
    let resp = edit_signed_data(&resp, |sd| {
        let mut list = sd.certificates.clone().unwrap().0.into_vec();
        list.push(CertificateChoices::Other(OtherCertificateFormat {
            other_cert_format: "1.2.3.4".parse().unwrap(),
            other_cert: Any::from_der(&[0x05, 0x00]).unwrap(),
        }));
        sd.certificates = Some(CertificateSet(SetOfVec::try_from(list).unwrap()));
    });
    let tc = certs::extract(&resp).unwrap();
    assert_eq!(tc.certs.len(), before);
    assert!(tc.signer.is_some());
}

/// sid が subjectKeyIdentifier なら、証明書の SKI 拡張と照らし合わせて署名者を探す
#[test]
fn signer_identified_by_subject_key_identifier() {
    let resp = issued("certs-ski");
    let tsa = cert_der("mldsa/tsa-65.der");
    let (_, ski) = tsa
        .tbs_certificate()
        .get_extension::<SubjectKeyIdentifier>()
        .unwrap()
        .unwrap();
    let by_ski = edit_signer_info(&resp, |si| {
        si.sid = SignerIdentifier::SubjectKeyIdentifier(ski.clone());
    });
    let tc = certs::extract(&by_ski).unwrap();
    assert_eq!(tc.signer_cert().unwrap(), &tsa);

    // どの証明書の SKI とも一致しなければ、署名者は分からない
    let unknown = edit_signer_info(&resp, |si| {
        si.sid = SignerIdentifier::SubjectKeyIdentifier(SubjectKeyIdentifier(
            OctetString::new([0u8; 20]).unwrap(),
        ));
    });
    let tc = certs::extract(&unknown).unwrap();
    assert!(tc.signer.is_none());
    assert!(tc.signer_cert().is_none());
}
