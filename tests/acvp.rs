//! NIST の ACVP の試験ベクタ（FIPS 204・205）で、pqctsa が使う暗号の部品を確かめる。
//!
//! ベクタはリポジトリに入れない（約 80 MB）。`scripts/fetch-acvp.sh` で取ってきて、置き場所を
//! 環境変数 `PQCTSA_ACVP_DIR` で渡す（なければ `../acvp-vectors`）。見つからないときは何も確かめずに終わる。
//!
//! 確かめること（pqctsa が実際に使う経路）：
//! - ML-DSA（AWS-LC）：seed からの鍵の生成（公開鍵）、検証（pure。ctx が空なら pqctsa の
//!   `verify_signature`、ctx つきは `mldsa_lc::verify`）、external μ の検証（`mldsa_lc::verify_mu`）、
//!   sigGen のベクタの署名の検証。AWS-LC の署名は hedged で決定的な署名を作れないため、署名の出力の一致は見ない。
//! - SLH-DSA（RustCrypto `slh-dsa`）：鍵の生成、署名（決定的・乱数付き、出力のバイト列の一致）、検証。
//!   ctx が空の検証は pqctsa の `verify_signature` でも確かめる。
//! - pqctsa が使わない HashML-DSA・HashSLH-DSA（preHash）、ML-DSA の internal 署名（μ でないもの）は数えて飛ばす。
#![cfg(feature = "slh-dsa")]

use pqctsa::signer::{Algorithm, verify_signature};
use serde_json::Value;
use std::path::PathBuf;

fn dir() -> Option<PathBuf> {
    let d = std::env::var_os("PQCTSA_ACVP_DIR").map_or_else(
        || PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../acvp-vectors"),
        PathBuf::from,
    );
    if d.join("ML-DSA-keyGen-FIPS204").is_dir() {
        Some(d)
    } else {
        eprintln!(
            "ACVP の試験ベクタが見つかりません（{}）。scripts/fetch-acvp.sh で取ってくると確かめます",
            d.display()
        );
        None
    }
}

fn load(d: &std::path::Path, name: &str) -> Value {
    let p = d.join(name).join("internalProjection.json");
    let s = std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()));
    serde_json::from_str(&s).unwrap()
}

fn groups(v: &Value) -> &Vec<Value> {
    v["testGroups"].as_array().unwrap()
}

fn tests(g: &Value) -> &Vec<Value> {
    g["tests"].as_array().unwrap()
}

fn s<'a>(v: &'a Value, k: &str) -> &'a str {
    v[k].as_str().unwrap_or_else(|| panic!("{k} がありません"))
}

fn h(v: &Value, k: &str) -> Vec<u8> {
    hex::decode(s(v, k)).unwrap()
}

/// 数えた結果。最後に表示し、確かめた件数が 0 でないことを確かめる。
#[derive(Default)]
struct Tally {
    checked: usize,
    skipped: usize,
}

impl Tally {
    fn done(self, what: &str, expected_min: usize) {
        eprintln!(
            "{what}：{} 件を確かめた（対象外 {} 件）",
            self.checked, self.skipped
        );
        assert!(
            self.checked >= expected_min,
            "{what}：確かめた件数が少なすぎます"
        );
    }
}

fn mldsa_level(ps: &str) -> mldsa_lc::Level {
    match ps {
        "ML-DSA-44" => mldsa_lc::Level::MlDsa44,
        "ML-DSA-65" => mldsa_lc::Level::MlDsa65,
        "ML-DSA-87" => mldsa_lc::Level::MlDsa87,
        _ => panic!("知らないパラメーターセット {ps}"),
    }
}

#[test]
fn ml_dsa_keygen() {
    let Some(d) = dir() else { return };
    let v = load(&d, "ML-DSA-keyGen-FIPS204");
    let mut t = Tally::default();
    for g in groups(&v) {
        let level = mldsa_level(s(g, "parameterSet"));
        for c in tests(g) {
            let key = mldsa_lc::SigningKey::from_seed(level, &h(c, "seed")).unwrap();
            assert_eq!(key.public_key(), h(c, "pk"), "tcId {}", c["tcId"]);
            t.checked += 1;
        }
    }
    t.done("ML-DSA keyGen", 75);
}

/// ML-DSA の 1 件を検証する。期待どおりなら true。確かめられない種類なら None。
fn mldsa_check(g: &Value, c: &Value, expected: bool) -> Option<()> {
    let ps = s(g, "parameterSet");
    let level = mldsa_level(ps);
    let pk = h(c, "pk");
    let sig = h(c, "signature");
    let id = &c["tcId"];
    match (
        s(g, "signatureInterface"),
        s(g, "preHash"),
        g["externalMu"].as_bool(),
    ) {
        ("external", "pure", _) => {
            let msg = h(c, "message");
            let ctx = h(c, "context");
            assert_eq!(
                mldsa_lc::verify(level, &pk, &msg, &sig, &ctx),
                expected,
                "{ps} tcId {id}（mldsa_lc::verify）"
            );
            if ctx.is_empty() {
                let alg = Algorithm::from_name(ps).unwrap();
                assert_eq!(
                    verify_signature(alg, &pk, &msg, &sig).is_ok(),
                    expected,
                    "{ps} tcId {id}（verify_signature）"
                );
            }
            Some(())
        }
        ("internal", _, Some(true)) => {
            assert_eq!(
                mldsa_lc::verify_mu(level, &pk, &h(c, "mu"), &sig),
                expected,
                "{ps} tcId {id}（verify_mu）"
            );
            Some(())
        }
        _ => None,
    }
}

#[test]
fn ml_dsa_sigver() {
    let Some(d) = dir() else { return };
    let v = load(&d, "ML-DSA-sigVer-FIPS204");
    let mut t = Tally::default();
    for g in groups(&v) {
        for c in tests(g) {
            let expected = c["testPassed"].as_bool().unwrap();
            match mldsa_check(g, c, expected) {
                Some(()) => t.checked += 1,
                None => t.skipped += 1,
            }
        }
    }
    t.done("ML-DSA sigVer", 90);
}

/// sigGen のベクタの署名（NIST の期待値）を検証できること。
#[test]
fn ml_dsa_siggen_signatures_verify() {
    let Some(d) = dir() else { return };
    let v = load(&d, "ML-DSA-sigGen-FIPS204");
    let mut t = Tally::default();
    for g in groups(&v) {
        for c in tests(g) {
            match mldsa_check(g, c, true) {
                Some(()) => t.checked += 1,
                None => t.skipped += 1,
            }
        }
    }
    t.done("ML-DSA sigGen の署名の検証", 180);
}

/// パラメーターセットの名前から、その型で `$body` を実行する。
macro_rules! with_slh {
    ($ps:expr, $P:ident => $body:expr) => {{
        // SLH-DSA の 12 種のパラメータセットの型をまとめて取り込む
        #[allow(clippy::wildcard_imports)]
        use slh_dsa::*;
        match $ps {
            "SLH-DSA-SHA2-128s" => {
                type $P = Sha2_128s;
                $body
            }
            "SLH-DSA-SHA2-128f" => {
                type $P = Sha2_128f;
                $body
            }
            "SLH-DSA-SHA2-192s" => {
                type $P = Sha2_192s;
                $body
            }
            "SLH-DSA-SHA2-192f" => {
                type $P = Sha2_192f;
                $body
            }
            "SLH-DSA-SHA2-256s" => {
                type $P = Sha2_256s;
                $body
            }
            "SLH-DSA-SHA2-256f" => {
                type $P = Sha2_256f;
                $body
            }
            "SLH-DSA-SHAKE-128s" => {
                type $P = Shake128s;
                $body
            }
            "SLH-DSA-SHAKE-128f" => {
                type $P = Shake128f;
                $body
            }
            "SLH-DSA-SHAKE-192s" => {
                type $P = Shake192s;
                $body
            }
            "SLH-DSA-SHAKE-192f" => {
                type $P = Shake192f;
                $body
            }
            "SLH-DSA-SHAKE-256s" => {
                type $P = Shake256s;
                $body
            }
            "SLH-DSA-SHAKE-256f" => {
                type $P = Shake256f;
                $body
            }
            other => panic!("知らないパラメーターセット {other}"),
        }
    }};
}

#[test]
fn slh_dsa_keygen() {
    let Some(d) = dir() else { return };
    let v = load(&d, "SLH-DSA-keyGen-FIPS205");
    let mut t = Tally::default();
    for g in groups(&v) {
        let ps = s(g, "parameterSet");
        for c in tests(g) {
            with_slh!(ps, P => {
                let sk = SigningKey::<P>::slh_keygen_internal(
                    &h(c, "skSeed"),
                    &h(c, "skPrf"),
                    &h(c, "pkSeed"),
                );
                assert_eq!(sk.to_vec(), h(c, "sk"), "{ps} tcId {}", c["tcId"]);
                assert_eq!(
                    AsRef::<VerifyingKey<P>>::as_ref(&sk).to_vec(),
                    h(c, "pk"),
                    "{ps} tcId {}",
                    c["tcId"]
                );
            });
            t.checked += 1;
        }
    }
    t.done("SLH-DSA keyGen", 40);
}

#[test]
fn slh_dsa_siggen() {
    let Some(d) = dir() else { return };
    let v = load(&d, "SLH-DSA-sigGen-FIPS205");
    let mut t = Tally::default();
    for g in groups(&v) {
        let ps = s(g, "parameterSet");
        let deterministic = g["deterministic"].as_bool().unwrap();
        let interface = s(g, "signatureInterface");
        if s(g, "preHash") == "preHash" {
            t.skipped += tests(g).len();
            continue;
        }
        for c in tests(g) {
            let rand = (!deterministic).then(|| h(c, "additionalRandomness"));
            let msg = h(c, "message");
            with_slh!(ps, P => {
                let sk = SigningKey::<P>::try_from(h(c, "sk").as_slice()).unwrap();
                assert_eq!(AsRef::<VerifyingKey<P>>::as_ref(&sk).to_vec(), h(c, "pk"));
                let sig = if interface == "external" {
                    sk.try_sign_with_context(&msg, &h(c, "context"), rand.as_deref()).unwrap()
                } else {
                    sk.slh_sign_internal(&[&msg], rand.as_deref())
                };
                assert_eq!(sig.to_vec(), h(c, "signature"), "{ps} tcId {}", c["tcId"]);
            });
            t.checked += 1;
        }
    }
    t.done("SLH-DSA sigGen", 300);
}

#[test]
fn slh_dsa_sigver() {
    let Some(d) = dir() else { return };
    let v = load(&d, "SLH-DSA-sigVer-FIPS205");
    let mut t = Tally::default();
    for g in groups(&v) {
        let ps = s(g, "parameterSet");
        let interface = s(g, "signatureInterface");
        if s(g, "preHash") == "preHash" {
            t.skipped += tests(g).len();
            continue;
        }
        for c in tests(g) {
            let expected = c["testPassed"].as_bool().unwrap();
            let id = &c["tcId"];
            let pk = h(c, "pk");
            let msg = h(c, "message");
            let sig = h(c, "signature");
            let ok = with_slh!(ps, P => {
                let vk = VerifyingKey::<P>::try_from(pk.as_slice()).unwrap();
                match Signature::<P>::try_from(sig.as_slice()) {
                    Err(_) => false,
                    Ok(sg) if interface == "external" => {
                        vk.try_verify_with_context(&msg, &h(c, "context"), &sg).is_ok()
                    }
                    Ok(sg) => vk.slh_verify_internal(&[&msg], &sg).is_ok(),
                }
            });
            assert_eq!(ok, expected, "{ps} tcId {id}（{}）", s(c, "reason"));
            if interface == "external" && h(c, "context").is_empty() {
                let alg = Algorithm::from_name(ps).unwrap();
                assert_eq!(
                    verify_signature(alg, &pk, &msg, &sig).is_ok(),
                    expected,
                    "{ps} tcId {id}（verify_signature）"
                );
            }
            t.checked += 1;
        }
    }
    t.done("SLH-DSA sigVer", 200);
}
