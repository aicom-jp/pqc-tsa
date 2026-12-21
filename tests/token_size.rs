//! トークンの大きさ（`examples/token_size.rs` が比べるもの）の性質を確かめる。
//!
//! - certReq=false のときは証明書を入れないので小さくなる
//! - ML-DSA は 44 < 65 < 87 の順に大きい
use std::path::Path;

use pqctsa::{
    config::Config,
    request::{QueryParams, build},
    serial::SerialAllocator,
    signer::DigestAlg,
    tsa::Tsa,
};

fn tsa() -> (Tsa, Config) {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut cfg = Config::load(&root.join("config/tsa.test.toml")).unwrap();
    let dir = std::env::temp_dir().join(format!("pqctsa-test-size-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    cfg.serial.state_file = dir.join("serial.state");
    cfg.serial.registry_file = dir.join("serial.registry");
    SerialAllocator::init(&cfg.serial.state_file, &cfg.serial.registry_file, 1, 1).unwrap();
    (Tsa::from_config(&cfg).unwrap(), cfg)
}

fn size(t: &mut Tsa, oid: &str, cert_req: bool) -> usize {
    let q = build(&QueryParams {
        hash: DigestAlg::Sha512,
        hashed_message: DigestAlg::Sha512.digest(b"token-size"),
        req_policy: Some(oid.parse().unwrap()),
        nonce: true,
        cert_req,
    })
    .unwrap();
    let (der, ok) = t.respond(&q);
    assert!(ok.is_some(), "{oid} で発行できません");
    der.len()
}

#[test]
fn certs_make_token_larger_and_mldsa_grows_with_level() {
    let (mut t, cfg) = tsa();
    let mut by_name = Vec::new();
    for p in &cfg.policies {
        let name = p.algorithm.name();
        if by_name.iter().any(|(n, _)| *n == name) {
            continue;
        }
        let with = size(&mut t, &p.oid, true);
        let without = size(&mut t, &p.oid, false);
        // 証明書（ML-DSA の TSA 証明書と中間 CA）は 1 枚で数 KB ある
        assert!(
            with > without + 4096,
            "{name}：証明書あり {with}、なし {without}"
        );
        by_name.push((name, with));
    }
    let get = |n: &str| {
        by_name
            .iter()
            .find(|(m, _)| *m == n)
            .map(|(_, s)| *s)
            .unwrap()
    };
    assert!(get("ML-DSA-44") < get("ML-DSA-65"));
    assert!(get("ML-DSA-65") < get("ML-DSA-87"));
}
