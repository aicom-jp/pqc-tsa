//! 試験用の TSA 証明書を、公開鍵（SPKI の DER）に発行する（本番には使わない）。scripts/interop-bc-lms.sh から使う。
//!
//! 証明書の組み立ては `pqctsa::certgen`。CA の鍵は鍵ファイル（ML-DSA・SLH-DSA。アルゴリズムは CA 証明書の公開鍵から決める）。
//!
//! 使い方:
//!   tsa_cert <CA 証明書 DER> <CA 秘密鍵 PKCS#8（DER か PEM）> <公開鍵 SPKI DER> <出力の接頭辞>
//!
//! `<接頭辞>.der` と `<接頭辞>.pem` に証明書を書く。
use std::fs;

use der::Decode;
use pqctsa::{
    certgen::issue_tsa_cert,
    signer::{Algorithm, load_signer},
};
use spki::SubjectPublicKeyInfoOwned;
use x509_cert::Certificate;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 5 {
        eprintln!(
            "使い方: tsa_cert <CA 証明書 DER> <CA 秘密鍵 PKCS#8（DER か PEM）> <公開鍵 SPKI DER> <出力の接頭辞>"
        );
        std::process::exit(2);
    }
    let ca =
        Certificate::from_der(&fs::read(&args[1]).expect("CA 証明書")).expect("CA 証明書の形式");
    let raw = fs::read(&args[2]).expect("CA 秘密鍵");
    let p8 = if raw.starts_with(b"-----BEGIN") {
        pem_rfc7468::decode_vec(&raw).expect("CA 秘密鍵の PEM").1
    } else {
        raw
    };
    let ca_alg = Algorithm::from_oid(&ca.tbs_certificate().subject_public_key_info().algorithm.oid)
        .expect("CA の鍵のアルゴリズムに対応していません");
    let ca_key = load_signer(ca_alg, &p8).expect("CA の鍵を読み込めません");
    let spki = SubjectPublicKeyInfoOwned::from_der(&fs::read(&args[3]).expect("公開鍵"))
        .expect("SPKI の形式");
    let alg =
        Algorithm::from_oid(&spki.algorithm.oid).expect("公開鍵のアルゴリズムに対応していません");
    let cert_der = issue_tsa_cert(
        &ca,
        ca_key.as_ref(),
        alg,
        spki.subject_public_key.raw_bytes(),
    )
    .expect("証明書の発行");
    let prefix = &args[4];
    fs::write(format!("{prefix}.der"), &cert_der).unwrap();
    let pem =
        pem_rfc7468::encode_string("CERTIFICATE", pem_rfc7468::LineEnding::LF, &cert_der).unwrap();
    fs::write(format!("{prefix}.pem"), pem).unwrap();
    println!("{}（CA の鍵 {}）: {prefix}.der", alg.name(), ca_alg.name());
}
