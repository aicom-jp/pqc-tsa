//! 有効期間を GeneralizedTime で書いた証明書（2049 年までの日付。RFC 5280 4.1.2.5 には合わない）を、
//! 元のバイト列のまま扱えることを確かめる。
//!
//! x509-cert は、証明書を符号化し直すとこの日付を UTCTime に直す。そのまま使うと、ESSCertIDv2 の certHash や
//! CA の署名と合わなくなる。
//!
//! 試験用の TSA 証明書（ML-DSA-65）の有効期間だけを GeneralizedTime に書き換え、試験用の中間 CA の鍵で署名し直した
//! 証明書を作り、それで発行・検証・証明書の取り出しをする。
mod common;

use std::fs;

use der::{Decode, Encode, asn1::GeneralizedTime};
use pqctsa::{
    asn1::TimeStampResp, config::Config, serial::SerialAllocator, signer::Algorithm, tsa::Tsa,
    verify,
};
use x509_cert::Certificate;

use common::{cert_der, fresh_dir, issue, pem_signer, pki, tbs_parts};

/// DER の TLV
fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let len = content.len();
    let mut out = vec![tag];
    if len < 0x80 {
        out.push(u8::try_from(len).unwrap());
    } else if len < 0x100 {
        out.extend([0x81, u8::try_from(len).unwrap()]);
    } else {
        out.push(0x82);
        out.extend(u16::try_from(len).unwrap().to_be_bytes());
    }
    out.extend_from_slice(content);
    out
}

/// 先頭の TLV の中身
fn content_of(der: &[u8]) -> &[u8] {
    let hl = match der[1] {
        l if l < 0x80 => 2,
        l => 2 + (l & 0x7f) as usize,
    };
    &der[hl..]
}

/// 有効期間を GeneralizedTime で書いた TSA 証明書（ML-DSA-65、試験用の中間 CA が署名）の DER
fn generalized_time_tsa_cert() -> Vec<u8> {
    let orig = cert_der("mldsa/tsa-65.der");
    let t = tbs_parts(&orig);
    let v = orig.tbs_certificate().validity();
    let utc = v.to_der().unwrap();
    let gt = tlv(
        0x30,
        &[
            GeneralizedTime::from_date_time(v.not_before.to_date_time())
                .to_der()
                .unwrap(),
            GeneralizedTime::from_date_time(v.not_after.to_date_time())
                .to_der()
                .unwrap(),
        ]
        .concat(),
    );
    assert_eq!(utc[2], 0x17, "元の証明書は UTCTime");
    let body = content_of(&t.to_der().unwrap()).to_vec();
    let at = body
        .windows(utc.len())
        .position(|w| w == utc.as_slice())
        .unwrap();
    let tbs = tlv(0x30, &[&body[..at], &gt, &body[at + utc.len()..]].concat());
    let ca = pem_signer(Algorithm::MlDsa87, "mldsa/inter.key");
    let sig = ca.sign(&tbs).unwrap();
    let cert = tlv(
        0x30,
        &[
            tbs,
            orig.signature_algorithm().to_der().unwrap(),
            der::asn1::BitString::from_bytes(&sig)
                .unwrap()
                .to_der()
                .unwrap(),
        ]
        .concat(),
    );
    // 読めて、日付は GeneralizedTime のまま。x509-cert で符号化し直すと別のバイト列になる
    let c = Certificate::from_der(&cert).unwrap();
    assert!(matches!(
        c.tbs_certificate().validity().not_before,
        x509_cert::time::Time::GeneralTime(_)
    ));
    assert_ne!(c.to_der().unwrap(), cert);
    assert_eq!(pqctsa::rawcert::cert_der(&c).unwrap(), cert);
    cert
}

#[test]
fn issue_and_verify_with_generalized_time_cert() {
    let dir = fresh_dir("generalized-time");
    let cert = generalized_time_tsa_cert();
    fs::write(dir.join("tsa.der"), &cert).unwrap();
    // root を書くので、起動時に TSA 証明書から中間 CA・ルートまでの署名を確かめる
    let text = format!(
        "[tsa]\ndefault_policy = \"0.1.2.1.1\"\n[serial]\nstate_file = \"serial.state\"\nregistry_file = \"serial.registry\"\n\
         [[policy]]\noid = \"0.1.2.1.1\"\nalgorithm = \"ml-dsa-65\"\nkey = \"{}\"\ncert = \"tsa.der\"\nchain = [\"{}\"]\nroot = \"{}\"\ninclude_certs = \"root\"\n",
        pki("mldsa/tsa-65.p8"),
        pki("mldsa/inter.der"),
        pki("mldsa/root.der"),
    );
    let path = dir.join("tsa.toml");
    fs::write(&path, text).unwrap();
    let cfg = Config::load(&path).unwrap();
    SerialAllocator::init(&cfg.serial.state_file, &cfg.serial.registry_file, 1, 1).unwrap();
    let mut tsa = Tsa::from_config(&cfg).unwrap();
    let resp = issue(&mut tsa, "0.1.2.1.1");

    // トークンには元のバイト列のまま入っている
    let token = TimeStampResp::from_der(&resp)
        .unwrap()
        .time_stamp_token
        .unwrap();
    let token_der = token.to_der().unwrap();
    assert!(
        token_der.windows(cert.len()).any(|w| w == cert.as_slice()),
        "トークンに元の証明書が入っていない"
    );

    // 信頼点までのチェーン（中間 CA が GeneralizedTime の証明書に署名している）と signingCertificateV2
    let opts = verify::VerifyOptions {
        trust_anchors: vec![cert_der("mldsa/root.der")],
        ..Default::default()
    };
    let v = verify::verify_response_with(&resp, None, &opts).unwrap();
    assert!(v.trusted);
    assert_eq!(v.algorithm, Algorithm::MlDsa65);

    // --cert で同じ証明書を渡しても一致する
    let pin = Certificate::from_der(&cert).unwrap();
    verify::verify_response_with(&resp, Some(&pin), &verify::VerifyOptions::default()).unwrap();

    // 取り出した証明書も元のバイト列
    let tc = pqctsa::certs::extract(&resp).unwrap();
    assert_eq!(
        pqctsa::rawcert::cert_der(tc.signer_cert().unwrap()).unwrap(),
        cert
    );
}
