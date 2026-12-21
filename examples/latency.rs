//! 1 件の発行にかかる時間を測る。
//!
//! 使い方（最適化したビルドで測る）：
//!   cargo run --release --features slh-dsa --example latency
//!
//! 1. 発行の処理（要求の解析・採番・署名・応答の組み立て）だけの時間を、試験用の設定
//!    （config/tsa.test.toml・tsa.test-slhdsa.toml・tsa.test-composite.toml）のポリシーごとに測る。
//!    SLH-DSA の f 系（署名が速く大きい）は testdata/pki/slhdsa の鍵で設定を作って測る
//! 2. HTTP の往復（127.0.0.1 で接続から応答の受信まで）を ML-DSA-65 で測る
//!
//! 採番の状態は一時フォルダに作るので、target/tsa-run などの状態には触れない。
use std::{
    fmt::Write as _,
    io::{Read, Write},
    net::TcpStream,
    path::Path,
    time::{Duration, Instant},
};

use pqctsa::{
    config::Config,
    http::{HttpOptions, serve},
    request::{QueryParams, build},
    serial::SerialAllocator,
    signer::DigestAlg,
    tsa::Tsa,
};

fn tsa(config: &str, tag: &str) -> (Tsa, Config) {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut cfg = Config::load(&root.join(config)).unwrap();
    let dir = std::env::temp_dir().join(format!("pqctsa-latency-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    cfg.serial.state_file = dir.join("serial.state");
    cfg.serial.registry_file = dir.join("serial.registry");
    SerialAllocator::init(&cfg.serial.state_file, &cfg.serial.registry_file, 1, 1).unwrap();
    (Tsa::from_config(&cfg).unwrap(), cfg)
}

/// SLH-DSA の f 系 6 種の設定を一時フォルダに書く
fn f_config() -> String {
    let pki = Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/pki/slhdsa");
    let dir = std::env::temp_dir().join(format!("pqctsa-latency-fcfg-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut text = "[tsa]\ndefault_policy = \"0.1.2.7.1\"\n[serial]\nstate_file = \"s\"\nregistry_file = \"r\"\n".to_string();
    for (i, f) in [
        "sha2-128f",
        "sha2-192f",
        "sha2-256f",
        "shake-128f",
        "shake-192f",
        "shake-256f",
    ]
    .iter()
    .enumerate()
    {
        write!(
            text,
            "[[policy]]\noid = \"0.1.2.7.{}\"\nalgorithm = \"slh-dsa-{f}\"\nkey = \"{}\"\ncert = \"{}\"\n",
            i + 1,
            pki.join(format!("tsa-{f}.p8"))
                .display()
                .to_string()
                .replace('\\', "/"),
            pki.join(format!("tsa-{f}.der"))
                .display()
                .to_string()
                .replace('\\', "/"),
        )
        .unwrap();
    }
    let path = dir.join("tsa.toml");
    std::fs::write(&path, text).unwrap();
    path.display().to_string()
}

fn query(policy: Option<&str>) -> Vec<u8> {
    build(&QueryParams {
        hash: DigestAlg::Sha512,
        hashed_message: DigestAlg::Sha512.digest(b"latency"),
        req_policy: policy.map(|p| p.parse().unwrap()),
        nonce: true,
        cert_req: true,
    })
    .unwrap()
}

/// （中央値、95 パーセンタイル、最大）
fn stats(mut v: Vec<Duration>) -> (Duration, Duration, Duration) {
    v.sort();
    // 測る回数は数百なので、f64 との変換で桁は落ちず、添字は負にならない
    #[allow(
        clippy::cast_precision_loss,
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss
    )]
    let p = |q: f64| v[((v.len() as f64 - 1.0) * q).round() as usize];
    (p(0.5), p(0.95), *v.last().unwrap())
}

fn ms(d: Duration) -> String {
    format!("{:.2}", d.as_secs_f64() * 1000.0)
}

fn main() {
    println!("1 件の発行（処理だけ）。単位はミリ秒");
    println!(
        "{:<32} {:>5} {:>9} {:>9} {:>9}",
        "署名方式", "回数", "中央値", "95%", "最大"
    );
    let fcfg = f_config();
    for (config, tag) in [
        ("config/tsa.test.toml", "mldsa"),
        ("config/tsa.test-composite.toml", "composite"),
        ("config/tsa.test-slhdsa.toml", "slhdsa"),
        (fcfg.as_str(), "slhdsa-f"),
    ] {
        let (mut t, cfg) = tsa(config, tag);
        let mut seen = Vec::new();
        for p in &cfg.policies {
            if seen.contains(&p.algorithm) {
                continue;
            }
            seen.push(p.algorithm);
            let q = query(Some(&p.oid));
            // 1 回目で遅さを見て回数を決める（SLH-DSA の s 系は 1 件に数百ミリ秒かかる）
            let t0 = Instant::now();
            let (_, ok) = t.respond(&q);
            assert!(ok.is_some(), "{} で発行できません", p.oid);
            let first = t0.elapsed();
            let n = if first > Duration::from_millis(200) {
                5
            } else {
                200
            };
            let mut v = Vec::with_capacity(n);
            for _ in 0..n {
                let t0 = Instant::now();
                let (_, ok) = t.respond(&q);
                v.push(t0.elapsed());
                assert!(ok.is_some());
            }
            let (med, p95, max) = stats(v);
            println!(
                "{:<32} {:>5} {:>9} {:>9} {:>9}",
                p.algorithm.name(),
                n,
                ms(med),
                ms(p95),
                ms(max),
            );
        }
    }

    // HTTP の往復（接続ごとに 1 件。Connection: close）
    let (t, _) = tsa("config/tsa.test.toml", "http");
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async move {
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            tx.send(l.local_addr().unwrap()).unwrap();
            let opts = HttpOptions {
                rate_limit_per_sec: 0,
                ..Default::default()
            };
            serve(l, t, opts, std::future::pending()).await.unwrap();
        });
    });
    let addr = rx.recv().unwrap();
    let q = query(None);
    let head = format!(
        "POST / HTTP/1.1\r\nHost: x\r\nContent-Type: application/timestamp-query\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        q.len()
    );
    let mut v = Vec::new();
    for _ in 0..200 {
        let t0 = Instant::now();
        let mut s = TcpStream::connect(addr).unwrap();
        s.write_all(head.as_bytes()).unwrap();
        s.write_all(&q).unwrap();
        let mut buf = Vec::new();
        s.read_to_end(&mut buf).unwrap();
        v.push(t0.elapsed());
        assert!(buf.starts_with(b"HTTP/1.1 200"));
    }
    let (med, p95, max) = stats(v);
    println!();
    println!(
        "HTTP の往復（ML-DSA-65、127.0.0.1、200 回）：中央値 {} ms、95% {} ms、最大 {} ms",
        ms(med),
        ms(p95),
        ms(max),
    );
}
