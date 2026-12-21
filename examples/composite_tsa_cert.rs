//! 試験用のコンポジット TSA 証明書を発行する（本番には使わない）。scripts/make-test-composite.sh から使う。
//!
//! 証明書の組み立ては `pqctsa::certgen`。署名は試験用の中間 CA（ML-DSA-87）の鍵で行う。
//!
//! 使い方:
//!   composite_tsa_cert <アルゴリズム> <CA 証明書 DER> <CA 秘密鍵 PKCS#8（DER か PEM）> <出力の接頭辞> [<公開鍵 SPKI DER>]
//!
//! - 公開鍵を渡さないとき：コンポジットの鍵を新しく作り、`<接頭辞>.p8`（OneAsymmetricKey）に書く。
//! - 公開鍵を渡すとき（HSM で作った鍵）：その公開鍵で証明書を作る。
//!
//! どちらも `<接頭辞>.der` と `<接頭辞>.pem` に証明書を書く。
use std::fs;

use der::Decode;
use pqctsa::{
    certgen::issue_tsa_cert,
    composite::{CompositePublicKey, CompositeSigningKey},
    signer::{Algorithm, MlDsaSigner},
};
use spki::SubjectPublicKeyInfoOwned;
use x509_cert::Certificate;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 5 {
        eprintln!(
            "使い方: composite_tsa_cert <アルゴリズム> <CA 証明書 DER> <CA 秘密鍵 PKCS#8（DER か PEM）> <出力の接頭辞> [<公開鍵 SPKI DER>]"
        );
        std::process::exit(2);
    }
    let alg = Algorithm::from_name(&args[1])
        .and_then(Algorithm::composite)
        .unwrap_or_else(|| panic!("コンポジットのアルゴリズムではありません: {}", args[1]));
    let ca =
        Certificate::from_der(&fs::read(&args[2]).expect("CA 証明書")).expect("CA 証明書の形式");
    // CA の秘密鍵は PKCS#8 の DER か PEM（make-test-ca.sh の .key）
    let raw = fs::read(&args[3]).expect("CA 秘密鍵");
    let p8 = if raw.starts_with(b"-----BEGIN") {
        pem_rfc7468::decode_vec(&raw).expect("CA 秘密鍵の PEM").1
    } else {
        raw
    };
    let ca_key = MlDsaSigner::from_pkcs8(Algorithm::MlDsa87, &p8).expect("CA の鍵は ML-DSA-87");
    let prefix = &args[4];

    // 公開鍵：渡されたもの（HSM の鍵）か、新しく作ったもの
    let public = if let Some(p) = args.get(5) {
        let spki = SubjectPublicKeyInfoOwned::from_der(&fs::read(p).expect("公開鍵"))
            .expect("SPKI の形式");
        let pk = CompositePublicKey::from_spki(&spki).expect("コンポジットの公開鍵");
        assert_eq!(pk.algorithm(), alg, "公開鍵のアルゴリズムが違います");
        pk
    } else {
        let (key, sk) = CompositeSigningKey::generate(alg).expect("鍵の生成");
        let p8 = CompositeSigningKey::private_key_to_pkcs8_der(alg, &sk).expect("PKCS#8");
        fs::write(format!("{prefix}.p8"), &*p8).expect("秘密鍵を書けません");
        key.public_key().clone()
    };
    let cert_der = issue_tsa_cert(&ca, &ca_key, Algorithm::Composite(alg), public.as_bytes())
        .expect("証明書の発行");
    fs::write(format!("{prefix}.der"), &cert_der).unwrap();
    let pem =
        pem_rfc7468::encode_string("CERTIFICATE", pem_rfc7468::LineEnding::LF, &cert_der).unwrap();
    fs::write(format!("{prefix}.pem"), pem).unwrap();
    println!("{}: {prefix}.der", alg.name());
}
