//! HTTP での受け付けの試験。サーバを 127.0.0.1 の空いているポートで動かし、HTTP/1.1 を直接送る。
use std::{
    fs,
    io::{Read, Write},
    net::{SocketAddr, TcpStream},
    path::PathBuf,
    time::{Duration, Instant},
};

use der::Decode;
use pqctsa::{
    asn1::{FailureInfo, TimeStampResp, status},
    config::Config,
    http::{HttpOptions, serve},
    request::{self, MAX_REQUEST_LEN, QueryParams},
    serial::SerialAllocator,
    signer::DigestAlg,
    tsa::Tsa,
    verify,
};

fn pki(p: &str) -> String {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("testdata/pki")
        .join(p)
        .display()
        .to_string()
        .replace('\\', "/")
}

fn tsa(name: &str) -> Tsa {
    let dir = std::env::temp_dir().join(format!("pqctsa-http-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let text = format!(
        "[tsa]\ndefault_policy = \"0.1.2.1.1\"\n[serial]\nstate_file = \"serial.state\"\nregistry_file = \"serial.registry\"\nreserve = 3\n\
         [[policy]]\noid = \"0.1.2.1.1\"\nalgorithm = \"ml-dsa-65\"\nkey = \"{}\"\ncert = \"{}\"\nchain = [\"{}\"]\ntsa_name = true\n",
        pki("mldsa/tsa-65.p8"),
        pki("mldsa/tsa-65.der"),
        pki("mldsa/inter.der")
    );
    let path = dir.join("tsa.toml");
    fs::write(&path, text).unwrap();
    let cfg = Config::load(&path).unwrap();
    SerialAllocator::init(&cfg.serial.state_file, &cfg.serial.registry_file, 1, 1).unwrap();
    Tsa::from_config(&cfg).unwrap()
}

/// サーバを別のスレッドで動かし、アドレスを返す（試験が終わればプロセスごと止まる）
fn start(name: &str, opts: HttpOptions) -> SocketAddr {
    let t = tsa(name);
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async move {
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            tx.send(l.local_addr().unwrap()).unwrap();
            serve(l, t, opts, std::future::pending()).await.unwrap();
        });
    });
    rx.recv().unwrap()
}

/// 要求を送り、（状態コード、ヘッダー、本文）を返す
fn send(addr: SocketAddr, head: &str, body: &[u8]) -> (u16, String, Vec<u8>) {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    s.write_all(head.as_bytes()).unwrap();
    s.write_all(body).unwrap();
    let mut buf = Vec::new();
    s.read_to_end(&mut buf).unwrap();
    let split = buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("ヘッダーの終わり");
    let headers = String::from_utf8_lossy(&buf[..split]).to_string();
    let code = headers[9..12].parse().unwrap();
    (code, headers, buf[split + 4..].to_vec())
}

fn post(addr: SocketAddr, ct: &str, body: &[u8]) -> (u16, String, Vec<u8>) {
    send(
        addr,
        &format!(
            "POST / HTTP/1.1\r\nHost: t\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        ),
        body,
    )
}

fn query() -> Vec<u8> {
    request::build(&QueryParams {
        hash: DigestAlg::Sha512,
        hashed_message: DigestAlg::Sha512.digest(b"http"),
        req_policy: None,
        nonce: true,
        cert_req: true,
    })
    .unwrap()
}

#[test]
fn issues_over_http() {
    let addr = start("ok", HttpOptions::default());
    let q = query();
    let (code, h, body) = post(addr, "application/timestamp-query", &q);
    assert_eq!(code, 200, "{h}");
    assert!(
        h.to_ascii_lowercase()
            .contains("content-type: application/timestamp-reply"),
        "{h}"
    );
    let v = verify::verify_response_with(
        &body,
        None,
        &verify::VerifyOptions {
            trust_anchors: vec![
                x509_cert::Certificate::from_der(&fs::read(pki("mldsa/root.der")).unwrap())
                    .unwrap(),
            ],
            ..Default::default()
        },
    )
    .unwrap();
    verify::check_against_request(&v, &q).unwrap();
    assert!(v.trusted);
}

#[test]
fn rejections_are_http_200_with_a_tsp_rejection() {
    let addr = start("rej", HttpOptions::default());
    let (code, _, body) = post(addr, "application/timestamp-query", b"\x30\x03\x02\x01\x01");
    assert_eq!(code, 200);
    let r = TimeStampResp::from_der(&body).unwrap();
    assert_eq!(r.status.status, status::REJECTION);
    assert_eq!(
        FailureInfo::from_bit_string(r.status.fail_info.as_ref().unwrap()),
        [FailureInfo::BadDataFormat]
    );
}

#[test]
fn http_level_errors() {
    let addr = start("err", HttpOptions::default());
    // GET → 405
    let (code, h, _) = send(
        addr,
        "GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
        b"",
    );
    assert_eq!(code, 405);
    assert!(h.to_ascii_lowercase().contains("allow: post"), "{h}");
    // Content-Type が違う → 415
    assert_eq!(post(addr, "application/octet-stream", &query()).0, 415);
    // ほかのパス → 404
    let (code, _, _) = send(
        addr,
        "POST /x HTTP/1.1\r\nHost: t\r\nContent-Type: application/timestamp-query\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        b"",
    );
    assert_eq!(code, 404);
    // 大きすぎる → 413（宣言した長さでも、chunked で送った実際の長さでも）
    let big = vec![0u8; MAX_REQUEST_LEN + 1];
    assert_eq!(post(addr, "application/timestamp-query", &big).0, 413);
    let mut chunked = format!("{:x}\r\n", big.len()).into_bytes();
    chunked.extend_from_slice(&big);
    chunked.extend_from_slice(b"\r\n0\r\n\r\n");
    let (code, _, _) = send(
        addr,
        "POST / HTTP/1.1\r\nHost: t\r\nContent-Type: application/timestamp-query\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
        &chunked,
    );
    assert_eq!(code, 413);
}

#[test]
fn rate_limit_returns_429() {
    let addr = start(
        "rate",
        HttpOptions {
            rate_limit_per_sec: 2,
            ..Default::default()
        },
    );
    let codes: Vec<u16> = (0..4)
        .map(|_| post(addr, "application/timestamp-query", &query()).0)
        .collect();
    assert_eq!(codes.iter().filter(|&&c| c == 200).count(), 2, "{codes:?}");
    assert!(codes.contains(&429), "{codes:?}");
}

#[test]
fn slow_headers_are_cut_off() {
    let addr = start(
        "slow",
        HttpOptions {
            read_timeout: Duration::from_secs(1),
            ..Default::default()
        },
    );
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    s.write_all(b"POST / HTTP/1.1\r\nHost: t\r\n").unwrap(); // ヘッダーを終えない
    let t = Instant::now();
    let mut buf = Vec::new();
    let _ = s.read_to_end(&mut buf); // サーバが切れば戻る
    assert!(t.elapsed() < Duration::from_secs(5), "{:?}", t.elapsed());
}

#[test]
fn slow_body_times_out() {
    let addr = start(
        "slowbody",
        HttpOptions {
            read_timeout: Duration::from_secs(1),
            ..Default::default()
        },
    );
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    s.write_all(
        b"POST / HTTP/1.1\r\nHost: t\r\nContent-Type: application/timestamp-query\r\nContent-Length: 100\r\nConnection: close\r\n\r\n\x30",
    )
    .unwrap();
    let t = Instant::now();
    let mut buf = Vec::new();
    let _ = s.read_to_end(&mut buf);
    assert!(t.elapsed() < Duration::from_secs(5), "{:?}", t.elapsed());
    assert!(
        String::from_utf8_lossy(&buf).starts_with("HTTP/1.1 408"),
        "{}",
        String::from_utf8_lossy(&buf)
    );
}
