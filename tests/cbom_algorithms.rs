//! CBOM（src/cbom.rs）の、既存の試験（tests/cbom.rs）にない署名方式・鍵の置き場所・誤りの試験。
//! ML-DSA-44・SLH-DSA・コンポジットの区分、pqctsa の知らない署名方式の証明書、HSM の鍵、
//! 証明書のファイルの誤りを確かめる。
mod common;

use std::{fmt::Write as _, fs};

use common::{alg_id, cert_der, fresh_dir, pki, with_outer_sig_alg};
use der::Encode;
use pqctsa::{ErrorKind, cbom, config::Config};
use serde_json::Value;

fn p(path: &std::path::Path) -> String {
    path.display().to_string().replace('\\', "/")
}

fn components(bom: &Value) -> &Vec<Value> {
    bom["components"].as_array().unwrap()
}

fn find<'a>(bom: &'a Value, name: &str) -> &'a Value {
    components(bom)
        .iter()
        .find(|c| c["name"] == name)
        .unwrap_or_else(|| panic!("{name} がありません"))
}

fn level(bom: &Value, name: &str) -> u64 {
    find(bom, name)["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"]
        .as_u64()
        .unwrap()
}

/// ML-DSA-44・SLH-DSA（3 つの区分）・コンポジットの署名方式の区分と、コンポジットの primitive
#[test]
fn levels_of_other_signature_algorithms() {
    let dir = fresh_dir("cbom-levels");
    let mut text = String::from(
        "[tsa]\ndefault_policy = \"0.1.2.1.3\"\nenable_algorithms = [\"MLDSA65-ECDSA-P256-SHA512\"]\n[serial]\nstate_file = \"s\"\nregistry_file = \"r\"\n",
    );
    let policies = [
        ("0.1.2.1.3", "ml-dsa-44", "mldsa/tsa-44"),
        ("0.1.2.3.1", "slh-dsa-sha2-128s", "slhdsa/tsa-128s"),
        ("0.1.2.3.2", "slh-dsa-shake-192f", "slhdsa/tsa-shake-192f"),
        ("0.1.2.3.3", "slh-dsa-sha2-256s", "slhdsa/tsa-sha2-256s"),
        (
            "0.1.2.2.3",
            "MLDSA87-ECDSA-P384-SHA512",
            "composite/MLDSA87-ECDSA-P384-SHA512",
        ),
        (
            "0.1.2.2.1",
            "MLDSA44-RSA2048-PSS-SHA256",
            "composite/MLDSA44-RSA2048-PSS-SHA256",
        ),
        (
            "0.1.2.2.2",
            "MLDSA65-ECDSA-P256-SHA512",
            "composite/MLDSA65-ECDSA-P256-SHA512",
        ),
    ];
    for (oid, alg, base) in policies {
        write!(
            text,
            "[[policy]]\noid = \"{oid}\"\nalgorithm = \"{alg}\"\nkey = \"{}\"\ncert = \"{}\"\n",
            pki(&format!("{base}.p8")),
            pki(&format!("{base}.der")),
        )
        .unwrap();
    }
    let path = dir.join("tsa.toml");
    fs::write(&path, text).unwrap();
    let cfg = Config::load(&path).unwrap();
    let bom = cbom::build(&cfg, "2026-12-16T00:00:00Z").unwrap();

    assert_eq!(level(&bom, "ML-DSA-44"), 2);
    assert_eq!(level(&bom, "SLH-DSA-SHA2-128s"), 1);
    assert_eq!(level(&bom, "SLH-DSA-SHAKE-192f"), 3);
    assert_eq!(level(&bom, "SLH-DSA-SHA2-256s"), 5);
    assert_eq!(level(&bom, "MLDSA87-ECDSA-P384-SHA512"), 5);
    assert_eq!(level(&bom, "MLDSA44-RSA2048-PSS-SHA256"), 2);
    assert_eq!(level(&bom, "MLDSA65-ECDSA-P256-SHA512"), 3);
    let comp = &find(&bom, "MLDSA87-ECDSA-P384-SHA512")["cryptoProperties"]["algorithmProperties"];
    assert_eq!(comp["primitive"], "combiner");
    // コンポジットは名前全体をパラメータセットにする。単独の方式は最後の部分
    assert_eq!(comp["parameterSetIdentifier"], "MLDSA87-ECDSA-P384-SHA512");
    let slh = &find(&bom, "SLH-DSA-SHA2-128s")["cryptoProperties"]["algorithmProperties"];
    assert_eq!(slh["parameterSetIdentifier"], "128s");
    assert_eq!(slh["primitive"], "signature");
}

/// pqctsa の知らない署名方式の証明書は、耐量子かどうかを判断しない部品（primitive が unknown）にする
#[test]
fn unknown_signature_algorithm_of_a_certificate() {
    let dir = fresh_dir("cbom-unknown");
    let rsa = "1.2.840.113549.1.1.11";
    let inter = with_outer_sig_alg(&cert_der("mldsa/inter.der"), alg_id(rsa));
    let inter_path = dir.join("inter-rsa.der");
    fs::write(&inter_path, inter.to_der().unwrap()).unwrap();
    let text = format!(
        "[tsa]\ndefault_policy = \"0.1.2.1.1\"\n[serial]\nstate_file = \"s\"\nregistry_file = \"r\"\n\
         [[policy]]\noid = \"0.1.2.1.1\"\nalgorithm = \"ml-dsa-65\"\nkey = \"{}\"\ncert = \"{}\"\nchain = [\"{}\"]\n",
        pki("mldsa/tsa-65.p8"),
        pki("mldsa/tsa-65.der"),
        p(&inter_path),
    );
    let path = dir.join("tsa.toml");
    fs::write(&path, text).unwrap();
    let bom = cbom::build(&Config::load(&path).unwrap(), "2026-12-16T00:00:00Z").unwrap();
    let unknown = find(&bom, rsa);
    assert_eq!(unknown["bom-ref"], format!("crypto/algorithm/{rsa}"));
    assert_eq!(
        unknown["cryptoProperties"]["algorithmProperties"]["primitive"],
        "unknown"
    );
    let cp = &find(&bom, "CN=Test Intermediate CA ML-DSA-87,O=PQC TSA Test")["cryptoProperties"]["certificateProperties"];
    assert_eq!(
        cp["signatureAlgorithmRef"],
        format!("crypto/algorithm/{rsa}")
    );
}

/// HSM の鍵は置き場所を PKCS#11 のラベルで書き、鍵の形式を PKCS#11 にする（HSM は開かない）。
/// 鍵の置き場所の書かれていないポリシー（読み込み後に書き換えたもの）は Unknown
#[test]
fn hsm_and_unknown_key_locations() {
    let dir = fresh_dir("cbom-hsm");
    let text = format!(
        "[tsa]\ndefault_policy = \"0.1.2.1.1\"\n[serial]\nstate_file = \"s\"\nregistry_file = \"r\"\n\
         [hsm]\nmodule = \"no-such-module.dll\"\ntoken_label = \"none\"\n\
         [[policy]]\noid = \"0.1.2.1.1\"\nalgorithm = \"ml-dsa-65\"\nhsm_key = \"tsa-65\"\ncert = \"{}\"\n\
         [[policy]]\noid = \"0.1.2.1.2\"\nalgorithm = \"ml-dsa-87\"\nkey = \"{}\"\ncert = \"{}\"\n",
        pki("mldsa/tsa-65.der"),
        pki("mldsa/tsa-87.p8"),
        pki("mldsa/tsa-87.der"),
    );
    let path = dir.join("tsa.toml");
    fs::write(&path, text).unwrap();
    let mut cfg = Config::load(&path).unwrap();
    cfg.policies[1].key = None;
    let bom = cbom::build(&cfg, "2026-12-16T00:00:00Z").unwrap();

    let key = |oid: &str| {
        let k = find(&bom, &format!("ポリシー {oid} の署名鍵"));
        let location = k["properties"]
            .as_array()
            .unwrap()
            .iter()
            .find(|x| x["name"] == "pqctsa:keyLocation")
            .unwrap()["value"]
            .clone();
        (
            k["cryptoProperties"]["relatedCryptoMaterialProperties"].clone(),
            location,
        )
    };
    let (hsm, loc) = key("0.1.2.1.1");
    assert_eq!(hsm["securedBy"]["mechanism"], "HSM");
    assert_eq!(hsm["format"], "PKCS#11");
    assert_eq!(loc, "PKCS#11 のラベル tsa-65");
    let (none, loc) = key("0.1.2.1.2");
    assert_eq!(none["securedBy"]["mechanism"], "Unknown");
    assert_eq!(none["format"], "PKCS#8");
    assert_eq!(loc, "");
}

/// 証明書のファイルがない（Io）、または証明書として読めない（Config）と CBOM を作らない
#[test]
fn unreadable_certificate_files() {
    let dir = fresh_dir("cbom-err");
    let garbage = dir.join("garbage.der");
    fs::write(&garbage, b"not a certificate").unwrap();
    let missing = dir.join("missing.der");
    for (field, file, kind, phrase) in [
        ("cert", &missing, ErrorKind::Io, "証明書を読めません"),
        (
            "cert",
            &garbage,
            ErrorKind::Config,
            "証明書の形式が不正です",
        ),
        ("root", &missing, ErrorKind::Io, "証明書を読めません"),
    ] {
        let cert = if field == "cert" {
            p(file)
        } else {
            pki("mldsa/tsa-65.der")
        };
        let root = if field == "root" {
            format!("root = \"{}\"\n", p(file))
        } else {
            String::new()
        };
        let text = format!(
            "[tsa]\ndefault_policy = \"0.1.2.1.1\"\n[serial]\nstate_file = \"s\"\nregistry_file = \"r\"\n\
             [[policy]]\noid = \"0.1.2.1.1\"\nalgorithm = \"ml-dsa-65\"\nkey = \"{}\"\ncert = \"{cert}\"\n{root}",
            pki("mldsa/tsa-65.p8"),
        );
        let path = dir.join("tsa.toml");
        fs::write(&path, text).unwrap();
        let e = cbom::build(&Config::load(&path).unwrap(), "2026-12-16T00:00:00Z").unwrap_err();
        let text = format!("{e:#}");
        assert_eq!(e.kind(), kind, "{text}");
        assert!(text.contains(phrase), "{text}");
    }
}
