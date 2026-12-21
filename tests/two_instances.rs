//! 2 台（2 つのプロセス）を起動したときの通番の試験。実際の `pqctsa` の実行ファイルを動かす。
//!
//! - 同じ状態ファイルで 2 つ目を起動しようとすると（serve でも reply でも）、ロックで断られる
//! - 1 つ目を止めれば使えるようになり、通番は 1 つ目より後になる（重ならない）
//! - 別のノード番号の 2 台を同時に動かすと、交互に発行しても通番は重ならず、ノード番号の部分で区別できる
use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::{SocketAddr, TcpStream},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::mpsc,
    time::Duration,
};

use pqctsa::{
    request::{QueryParams, build},
    signer::DigestAlg,
    verify,
};

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_pqctsa"))
}

fn pki(p: &str) -> String {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("testdata/pki")
        .join(p)
        .display()
        .to_string()
        .replace('\\', "/")
}

/// 一時フォルダに設定を書き、ノード番号 `node` で採番を初期化する
fn config(name: &str, node: u16) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("pqctsa-two-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let text = format!(
        "[tsa]\ndefault_policy = \"0.1.2.1.1\"\n[serial]\nstate_file = \"serial.state\"\nregistry_file = \"serial.registry\"\nreserve = 5\n\
         [[policy]]\noid = \"0.1.2.1.1\"\nalgorithm = \"ml-dsa-65\"\nkey = \"{}\"\ncert = \"{}\"\n",
        pki("mldsa/tsa-65.p8"),
        pki("mldsa/tsa-65.der"),
    );
    let path = dir.join("tsa.toml");
    fs::write(&path, text).unwrap();
    let o = bin()
        .args(["serial-init", "-config"])
        .arg(&path)
        .args(["-node-id", &node.to_string(), "-generation", "1"])
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    path
}

/// 試験が失敗しても子プロセスを残さない
struct Server(Child, SocketAddr);

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// `serve` を空いているポートで起動し、待ち受けを始めるまで待つ
fn serve(config: &Path) -> Server {
    let mut child = bin()
        .args(["serve", "-config"])
        .arg(config)
        .args(["-listen", "127.0.0.1:0", "-rate-limit", "0"])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let err = child.stderr.take().unwrap();
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(err).lines().map_while(Result::ok) {
            if let Some(rest) = line.split("http://").nth(1)
                && line.contains("待ち受けています")
            {
                let addr = rest.split('/').next().unwrap().to_string();
                let _ = tx.send(addr);
            }
        }
    });
    let addr = rx
        .recv_timeout(Duration::from_secs(30))
        .expect("serve が起動しません");
    Server(child, addr.parse().unwrap())
}

fn query() -> Vec<u8> {
    build(&QueryParams {
        hash: DigestAlg::Sha256,
        hashed_message: DigestAlg::Sha256.digest(b"two"),
        req_policy: None,
        nonce: true,
        cert_req: true,
    })
    .unwrap()
}

fn serial_of(resp: &[u8]) -> u128 {
    let v = verify::verify_response(resp, None).unwrap();
    let b = v.tst.serial_number.as_bytes();
    b.iter().fold(0u128, |a, x| (a << 8) | u128::from(*x))
}

/// HTTP で 1 件発行し、通番を返す
fn stamp(addr: SocketAddr) -> u128 {
    let q = query();
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    write!(
        s,
        "POST / HTTP/1.1\r\nHost: x\r\nContent-Type: application/timestamp-query\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        q.len()
    )
    .unwrap();
    s.write_all(&q).unwrap();
    let mut buf = Vec::new();
    s.read_to_end(&mut buf).unwrap();
    let split = buf.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    assert!(buf.starts_with(b"HTTP/1.1 200"));
    serial_of(&buf[split + 4..])
}

/// CLI の reply で 1 件発行する（成功すれば通番、失敗すれば標準エラー）
fn reply(config: &Path) -> Result<u128, String> {
    let dir = config.parent().unwrap();
    let q = dir.join("q.tsq");
    let r = dir.join("r.tsr");
    fs::write(&q, query()).unwrap();
    let o = bin()
        .args(["reply", "-config"])
        .arg(config)
        .arg("-queryfile")
        .arg(&q)
        .arg("-out")
        .arg(&r)
        .output()
        .unwrap();
    if o.status.success() {
        Ok(serial_of(&fs::read(&r).unwrap()))
    } else {
        Err(String::from_utf8_lossy(&o.stderr).into_owned())
    }
}

#[test]
fn second_process_on_the_same_state_is_refused() {
    let cfg = config("same", 1);
    let first = serve(&cfg);
    let s1 = stamp(first.1);

    // 同じ状態ファイルで 2 つ目の serve と reply を起動する → ロックで断られる
    let o = bin()
        .args(["serve", "-config"])
        .arg(&cfg)
        .args(["-listen", "127.0.0.1:0"])
        .output()
        .unwrap();
    assert!(!o.status.success());
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(err.contains("ほかのプロセスが使っています"), "{err}");
    let err = reply(&cfg).unwrap_err();
    assert!(err.contains("ほかのプロセスが使っています"), "{err}");

    // 1 つ目が動いている間は発行を続けられる
    let s2 = stamp(first.1);
    assert!(s2 > s1);

    // 1 つ目を止めると使えるようになる。通番は次の予約ブロックからで、重ならない
    drop(first);
    let s3 = reply(&cfg).unwrap();
    assert!(s3 > s2, "{s3:x} は {s2:x} より後のはず");
}

#[test]
fn two_nodes_issue_distinct_serials_concurrently() {
    let a = serve(&config("node1", 1));
    let b = serve(&config("node2", 2));
    let mut all = Vec::new();
    for _ in 0..15 {
        all.push(stamp(a.1));
        all.push(stamp(b.1));
    }
    let mut uniq = all.clone();
    uniq.sort_unstable();
    uniq.dedup();
    assert_eq!(uniq.len(), all.len(), "通番が重なりました");
    // 通番 = 世代（16）‖ ノード番号（16）‖ カウンタ（64）
    let node = |s: u128| ((s >> 64) & 0xffff) as u16;
    for (i, s) in all.iter().enumerate() {
        assert_eq!(node(*s), if i % 2 == 0 { 1 } else { 2 }, "{s:x}");
    }
}
