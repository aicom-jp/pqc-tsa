//! SLH-DSA の 2 回署名（同じ乱数で 2 回作って一致を確かめる）のオン・オフ。
//! 一致しないときに署名を捨てることは、src/signer.rs の単体試験（double_sign_tests）で確かめる。
#![cfg(feature = "slh-dsa")]
use std::{fs, path::PathBuf};

use pqctsa::{
    config::Config,
    signer::{Algorithm, load_signer_with, verify_signature},
};

fn pki(p: &str) -> String {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("testdata/pki")
        .join(p)
        .display()
        .to_string()
        .replace('\\', "/")
}

/// オンでもオフでも、署名は公開鍵で検証できる（f 系は速いので SHA2-128f で試す）
#[test]
fn signs_with_and_without_double_signing() {
    let p8 = fs::read(pki("slhdsa/tsa-sha2-128f.p8")).unwrap();
    for twice in [true, false] {
        let s = load_signer_with(Algorithm::SlhDsaSha2_128f, &p8, twice).unwrap();
        let sig = s.sign(b"pqctsa double sign").unwrap();
        verify_signature(
            Algorithm::SlhDsaSha2_128f,
            &s.public_key(),
            b"pqctsa double sign",
            &sig,
        )
        .unwrap();
    }
}

fn config(extra: &str) -> Config {
    static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("pqctsa-cr11-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let text = format!(
        "[tsa]\ndefault_policy = \"0.1.2.4.1\"\n{extra}\n[serial]\nstate_file = \"serial.state\"\n\
         registry_file = \"serial.registry\"\n[[policy]]\noid = \"0.1.2.4.1\"\nalgorithm = \"slh-dsa-sha2-128f\"\n\
         key = \"{}\"\ncert = \"{}\"\nroot = \"{}\"\n",
        pki("slhdsa/tsa-sha2-128f.p8"),
        pki("slhdsa/tsa-sha2-128f.der"),
        pki("slhdsa/root.der"),
    );
    let path = dir.join("tsa.toml");
    fs::write(&path, text).unwrap();
    let cfg = Config::load(&path).unwrap();
    let _ = fs::remove_dir_all(&dir);
    cfg
}

/// 設定の既定はオン。`slh_dsa_double_sign = false` でオフにできる
#[test]
fn config_default_is_on_and_can_be_turned_off() {
    assert!(config("").tsa.slh_dsa_double_sign);
    assert!(config("slh_dsa_double_sign = true").tsa.slh_dsa_double_sign);
    assert!(
        !config("slh_dsa_double_sign = false")
            .tsa
            .slh_dsa_double_sign
    );
}
