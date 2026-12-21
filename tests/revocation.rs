//! 失効と期限切れの試験。testdata/pki/revocation（scripts/make-test-revocation.sh）を使う。
//!
//! - 失効していない TSA 証明書は、CRL を渡すと「失効を確かめた」になる
//! - keyCompromise・理由なしの失効は、いつのトークンでも無効（RFC 3161 4 節）
//! - cessationOfOperation の失効は、失効より前のトークンなら有効（警告）、後なら無効
//! - CRL がない・署名が壊れている・古い・別の発行者のものしかない場合は失敗
//! - 有効期間の切れた TSA 証明書では起動しない
//! - HTTP の `GET /pki/<ファイル名>` で証明書と CRL を配る
use std::{
    fs,
    io::{Read, Write},
    net::TcpStream,
    path::PathBuf,
    time::Duration,
};

use der::Decode;
use pqctsa::{
    config::Config,
    crl::parse_crls,
    http::{HttpOptions, serve},
    request::{QueryParams, build},
    serial::SerialAllocator,
    signer::DigestAlg,
    tsa::Tsa,
    verify::{self, VerifyOptions},
};
use x509_cert::{Certificate, crl::CertificateList};

fn pki(p: &str) -> String {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("testdata/pki")
        .join(p)
        .display()
        .to_string()
        .replace('\\', "/")
}

fn cert(p: &str) -> Certificate {
    Certificate::from_der(&fs::read(pki(p)).unwrap()).unwrap()
}

fn crl() -> CertificateList {
    let mut v = parse_crls(&fs::read(pki("revocation/root.crl")).unwrap()).unwrap();
    v.pop().unwrap()
}

/// 試験は並行して動くので、呼ぶたびに別の一時フォルダを使う
fn temp_dir(name: &str) -> PathBuf {
    static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    std::env::temp_dir().join(format!("pqctsa-rev-{name}-{}-{n}", std::process::id()))
}

fn config(name: &str, tsa_cert: &str, extra: &str) -> PathBuf {
    let dir = temp_dir(name);
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let text = format!(
        "[tsa]\ndefault_policy = \"0.1.2.1.1\"\n[serial]\nstate_file = \"serial.state\"\nregistry_file = \"serial.registry\"\nreserve = 3\n\
         [[policy]]\noid = \"0.1.2.1.1\"\nalgorithm = \"ml-dsa-65\"\nkey = \"{}\"\ncert = \"{}\"\nroot = \"{}\"\n{extra}",
        pki("revocation/tsa.p8"),
        pki(&format!("revocation/{tsa_cert}")),
        pki("revocation/root.der"),
    );
    let path = dir.join("tsa.toml");
    fs::write(&path, text).unwrap();
    path
}

fn tsa(name: &str, tsa_cert: &str) -> anyhow::Result<Tsa> {
    let cfg = Config::load(&config(name, tsa_cert, ""))?;
    SerialAllocator::init(&cfg.serial.state_file, &cfg.serial.registry_file, 1, 1)?;
    Ok(Tsa::from_config(&cfg)?)
}

/// `tsa_cert` の証明書でトークンを発行した応答（certReq あり）
fn token(tsa_cert: &str) -> Vec<u8> {
    let mut t = tsa(tsa_cert.trim_end_matches(".der"), tsa_cert).unwrap();
    t.respond(&req_der()).0
}

fn req_der() -> Vec<u8> {
    build(&QueryParams {
        hash: DigestAlg::Sha512,
        hashed_message: DigestAlg::Sha512.digest(b"revocation"),
        req_policy: None,
        nonce: true,
        cert_req: true,
    })
    .unwrap()
}

fn opts(crls: Vec<CertificateList>) -> VerifyOptions {
    VerifyOptions {
        trust_anchors: vec![cert("revocation/root.der")],
        crls,
        ..Default::default()
    }
}

fn verify(tsa_cert: &str, o: &VerifyOptions) -> pqctsa::Result<verify::Verified> {
    verify::verify_response_with(&token(tsa_cert), None, o)
}

#[test]
fn good_certificate_is_checked_against_the_crl() {
    let v = verify("tsa-good.der", &opts(vec![crl()])).unwrap();
    assert!(v.trusted && v.revocation_checked);
    assert!(v.warnings.is_empty(), "{:?}", v.warnings);
    // CRL を渡さなければ、これまでどおり失効は確かめない
    let v = verify("tsa-good.der", &opts(vec![])).unwrap();
    assert!(v.trusted && !v.revocation_checked);
}

#[test]
fn key_compromise_and_no_reason_invalidate_every_token() {
    for (c, why) in [
        ("tsa-revoked-key.der", "keyCompromise"),
        ("tsa-revoked-noreason.der", "理由の記載なし"),
    ] {
        let e = verify(c, &opts(vec![crl()])).unwrap_err();
        let m = format!("{e:#}");
        assert!(m.contains("失効しています") && m.contains(why), "{c}: {m}");
        // CRL を渡さなければ（失効を確かめなければ）署名とチェーンは正しい
        verify(c, &opts(vec![])).unwrap();
    }
}

#[test]
fn cessation_is_judged_by_the_revocation_date() {
    // 2025-01-01 に失効：今日のトークンは失効より後なので無効
    let e = verify("tsa-revoked-ceased.der", &opts(vec![crl()])).unwrap_err();
    assert!(format!("{e:#}").contains("genTime はそれより後"), "{e:#}");
    // 2049-12-31 に失効：今日のトークンは失効より前なので有効（警告）
    let v = verify("tsa-revoked-later.der", &opts(vec![crl()])).unwrap();
    assert!(v.revocation_checked);
    assert!(
        v.warnings
            .iter()
            .any(|w| w.contains("cessationOfOperation")),
        "{:?}",
        v.warnings
    );
}

#[test]
fn unusable_crls_are_refused() {
    // 別の発行者の CRL しかない（ML-DSA のチェーンのトークンに、失効試験用の CA の CRL）
    let mut t = pqctsa_common_mldsa_token();
    let o = VerifyOptions {
        trust_anchors: vec![cert("mldsa/root.der")],
        crls: vec![crl()],
        ..Default::default()
    };
    let e = verify::verify_response_with(&t, None, &o).unwrap_err();
    assert!(format!("{e:#}").contains("CRL がありません"), "{e:#}");

    // 署名を壊した CRL
    let mut bad = crl();
    let mut sig = bad.signature.raw_bytes().to_vec();
    sig[10] ^= 1;
    bad.signature = der::asn1::BitString::from_bytes(&sig).unwrap();
    let e = verify("tsa-good.der", &opts(vec![bad])).unwrap_err();
    assert!(
        format!("{e:#}").contains("CRL の署名を検証できません"),
        "{e:#}"
    );

    // 古い CRL（次回更新日時を過ぎた時刻で確かめる）
    let mut o = opts(vec![crl()]);
    o.at = Some(time::OffsetDateTime::now_utc() + time::Duration::days(365 * 11));
    let e = verify("tsa-good.der", &o).unwrap_err();
    assert!(format!("{e:#}").contains("古くなっています"), "{e:#}");

    // 信頼点なしに CRL だけ渡すのは誤り
    let o = VerifyOptions {
        crls: vec![crl()],
        ..Default::default()
    };
    t = token("tsa-good.der");
    let e = verify::verify_response_with(&t, None, &o).unwrap_err();
    assert!(format!("{e:#}").contains("信頼する CA"), "{e:#}");
}

/// ML-DSA の試験用 PKI（testdata/pki/mldsa）の TSA が発行したトークン
fn pqctsa_common_mldsa_token() -> Vec<u8> {
    let dir = temp_dir("mldsa");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let text = format!(
        "[tsa]\ndefault_policy = \"0.1.2.1.1\"\n[serial]\nstate_file = \"serial.state\"\nregistry_file = \"serial.registry\"\nreserve = 3\n\
         [[policy]]\noid = \"0.1.2.1.1\"\nalgorithm = \"ml-dsa-65\"\nkey = \"{}\"\ncert = \"{}\"\nchain = [\"{}\"]\n",
        pki("mldsa/tsa-65.p8"),
        pki("mldsa/tsa-65.der"),
        pki("mldsa/inter.der"),
    );
    let path = dir.join("tsa.toml");
    fs::write(&path, text).unwrap();
    let cfg = Config::load(&path).unwrap();
    SerialAllocator::init(&cfg.serial.state_file, &cfg.serial.registry_file, 1, 1).unwrap();
    let mut t = Tsa::from_config(&cfg).unwrap();
    t.respond(&req_der()).0
}

#[test]
fn expired_tsa_certificate_refuses_to_start() {
    let e = tsa("expired", "tsa-expired.der")
        .err()
        .expect("起動しないこと");
    assert!(format!("{e:#}").contains("過ぎています"), "{e:#}");
}

fn get(addr: std::net::SocketAddr, path: &str, method: &str) -> (u16, String, Vec<u8>) {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    write!(
        s,
        "{method} {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
    )
    .unwrap();
    let mut buf = Vec::new();
    s.read_to_end(&mut buf).unwrap();
    let split = buf.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let headers = String::from_utf8_lossy(&buf[..split]).to_string();
    (
        headers[9..12].parse().unwrap(),
        headers,
        buf[split + 4..].to_vec(),
    )
}

#[test]
fn http_publishes_certificates_and_crls() {
    let path = config(
        "http",
        "tsa-good.der",
        &format!("[publish]\ndir = \"{}\"\n", pki("revocation")),
    );
    let cfg = Config::load(&path).unwrap();
    SerialAllocator::init(&cfg.serial.state_file, &cfg.serial.registry_file, 1, 1).unwrap();
    let t = Tsa::from_config(&cfg).unwrap();
    let opts = HttpOptions {
        publish_dir: cfg.publish.as_ref().map(|p| p.dir.clone()),
        ..Default::default()
    };
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async move {
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            tx.send(l.local_addr().unwrap()).unwrap();
            serve(l, t, opts, std::future::pending()).await.unwrap();
        });
    });
    let addr = rx.recv().unwrap();

    let (code, h, body) = get(addr, "/pki/root.crl", "GET");
    assert_eq!(code, 200, "{h}");
    assert!(
        h.to_ascii_lowercase()
            .contains("content-type: application/pkix-crl"),
        "{h}"
    );
    assert_eq!(body, fs::read(pki("revocation/root.crl")).unwrap());
    // 配った CRL で検証できる
    let crls = parse_crls(&body).unwrap();
    verify("tsa-good.der", &opts_with(crls)).unwrap();

    let (code, h, body) = get(addr, "/pki/root.der", "GET");
    assert_eq!(code, 200, "{h}");
    assert!(
        h.to_ascii_lowercase()
            .contains("content-type: application/pkix-cert"),
        "{h}"
    );
    assert_eq!(body, fs::read(pki("revocation/root.der")).unwrap());

    // 秘密鍵・知らない拡張子・フォルダをたどる名前・ないファイルは配らない
    for p in [
        "/pki/tsa.p8",
        "/pki/..%2Froot.der",
        "/pki/../mldsa/root.der",
        "/pki/missing.crl",
        "/pki/",
    ] {
        let (code, h, _) = get(addr, p, "GET");
        assert_eq!(code, 404, "{p}: {h}");
    }
    let (code, h, _) = get(addr, "/pki/root.crl", "POST");
    assert_eq!(code, 405, "{h}");
}

fn opts_with(crls: Vec<CertificateList>) -> VerifyOptions {
    opts(crls)
}
