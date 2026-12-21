//! Rust で作ったコンポジット署名を、別の実装で検証するための出力（scripts/interop-composite.sh が使う）。
//! scripts/interop-composite.sh から使う。
//!
//! RFC 10073 付録E の鍵で、対応する 15 種それぞれに「ctx 空」「ctx あり」の署名を作り、
//! 付録E と同じ形の JSON（m、ctx、tests[].tcId/pk/s/sWithContext）を標準出力に書く。
use std::fs;

use base64::{Engine, engine::general_purpose::STANDARD as B64};
use pqctsa::composite::{CompositeAlg, CompositeSigningKey};
use serde_json::{Value, json};

fn main() {
    let path = format!(
        "{}/testdata/rfc/rfc10073-testvectors.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let v: Value = serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap();
    // 付録E とは別のメッセージと ctx を使う（付録E の署名を写しただけでないことを確かめるため）
    let m = "PQC タイムスタンプ局：コンポジットの突き合わせ".as_bytes();
    let ctx = b"pqctsa-interop";
    let mut tests = Vec::new();
    for t in v["tests"].as_array().unwrap() {
        let id = t["tcId"].as_str().unwrap();
        let Some(alg) = id
            .strip_prefix("id-")
            .and_then(|n| CompositeAlg::ALL.into_iter().find(|a| a.name() == n))
        else {
            continue;
        };
        if !alg.is_supported() {
            continue;
        }
        let sk_bytes = B64.decode(t["sk"].as_str().unwrap()).unwrap();
        let sk = CompositeSigningKey::from_bytes(alg, &sk_bytes).unwrap();
        tests.push(json!({
            "tcId": id,
            "pk": B64.encode(sk.public_key().as_bytes()),
            "s": B64.encode(sk.sign(m, b"").unwrap()),
            "sWithContext": B64.encode(sk.sign(m, ctx).unwrap()),
        }));
    }
    let out = json!({ "m": B64.encode(m), "ctx": B64.encode(ctx), "tests": tests });
    println!("{}", serde_json::to_string_pretty(&out).unwrap());
}
