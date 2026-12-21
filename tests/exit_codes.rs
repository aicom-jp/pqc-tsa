//! CLI の終了コード（docs/cli.md）と、ライブラリの誤りの種類（`pqctsa::ErrorKind`）の試験。
mod common;

use std::{fs, path::PathBuf, process::Command};

use common::{POLICIES, pki};
use pqctsa::{ErrorKind, crl, verify};
use x509_cert::Certificate;

fn samples(p: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("samples")
        .join(p)
}

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_pqctsa"))
}

/// コマンドを実行して終了コードを返す
fn code(c: &mut Command) -> i32 {
    let o = c.output().unwrap();
    o.status.code().unwrap_or_else(|| {
        panic!(
            "{c:?} が終了コードなしで終わりました\nstderr: {}",
            String::from_utf8_lossy(&o.stderr)
        )
    })
}

fn tmp(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("pqctsa-exit-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// samples の ML-DSA-65 の応答を検証するコマンド（信頼点は samples/pki）
fn verify_sample(tsr: &std::path::Path, data: &std::path::Path) -> Command {
    let mut c = bin();
    c.arg("verify")
        .arg("-in")
        .arg(tsr)
        .arg("-data")
        .arg(data)
        .arg("-CAfile")
        .arg(samples("pki/mldsa-root.pem"))
        .arg("-untrusted")
        .arg(samples("pki/mldsa-inter.pem"));
    c
}

#[test]
fn verify_success_is_0() {
    let c = code(&mut verify_sample(
        &samples("ml-dsa-65.tsr"),
        &samples("data.txt"),
    ));
    assert_eq!(c, 0);
}

#[test]
fn verify_with_other_data_is_3() {
    let dir = tmp("otherdata");
    let data = dir.join("other.txt");
    fs::write(&data, b"other").unwrap();
    assert_eq!(
        code(&mut verify_sample(&samples("ml-dsa-65.tsr"), &data)),
        3
    );
}

#[test]
fn verify_of_a_broken_response_is_3() {
    let dir = tmp("broken");
    let tsr = dir.join("broken.tsr");
    fs::write(&tsr, b"not a response").unwrap();
    assert_eq!(code(&mut verify_sample(&tsr, &samples("data.txt"))), 3);
}

#[test]
fn verify_of_a_tampered_signature_is_3() {
    let dir = tmp("tampered");
    let mut resp = fs::read(samples("ml-dsa-65.tsr")).unwrap();
    // 末尾は署名の値。1 バイト変える
    let n = resp.len() - 10;
    resp[n] ^= 1;
    let tsr = dir.join("tampered.tsr");
    fs::write(&tsr, &resp).unwrap();
    assert_eq!(code(&mut verify_sample(&tsr, &samples("data.txt"))), 3);
}

#[test]
fn verify_of_a_revoked_certificate_is_3() {
    let c = code(
        bin()
            .arg("verify")
            .arg("-in")
            .arg(samples("revocation-revoked.tsr"))
            .arg("-CAfile")
            .arg(samples("pki/revocation-root.pem"))
            .arg("-CRLfile")
            .arg(samples("pki/revocation-root.crl")),
    );
    assert_eq!(c, 3);
}

#[test]
fn verify_of_a_missing_file_is_1() {
    let dir = tmp("missing");
    assert_eq!(
        code(&mut verify_sample(
            &dir.join("none.tsr"),
            &samples("data.txt")
        )),
        1
    );
}

#[test]
fn verify_with_an_unreadable_ca_is_1() {
    let dir = tmp("badca");
    let ca = dir.join("ca.pem");
    fs::write(&ca, b"not a certificate").unwrap();
    let c = code(
        bin()
            .arg("verify")
            .arg("-in")
            .arg(samples("ml-dsa-65.tsr"))
            .arg("-CAfile")
            .arg(&ca),
    );
    assert_eq!(c, 1);
}

#[test]
fn usage_errors_are_64_and_help_is_0() {
    assert_eq!(code(bin().args(["verify", "--no-such-option"])), 64);
    assert_eq!(code(bin().arg("no-such-command")), 64);
    assert_eq!(code(&mut bin()), 64);
    assert_eq!(code(bin().arg("--help")), 0);
    assert_eq!(code(bin().arg("--version")), 0);
    assert_eq!(code(bin().args(["verify", "--help"])), 0);
    // 一緒に使えないオプションは、黙って片方を無視せず引数の誤りにする
    assert_eq!(
        code(bin().args(["reply", "-config", "x.toml", "-in", "y.tsr"])),
        64
    );
    assert_eq!(
        code(bin().args([
            "verify",
            "-in",
            "x.tsr",
            "--no-trust-anchor",
            "--crl",
            "c.crl"
        ])),
        64
    );
}

/// 設定ファイルを書き、採番を初期化する
fn config(name: &str) -> PathBuf {
    let dir = tmp(name);
    let (oid, alg, key, cert) = POLICIES[0];
    let text = format!(
        "[tsa]\ndefault_policy = \"{oid}\"\n[serial]\nstate_file = \"serial.state\"\nregistry_file = \"serial.registry\"\nreserve = 3\n[[policy]]\noid = \"{oid}\"\nalgorithm = \"{alg}\"\nkey = \"{}\"\ncert = \"{}\"\n",
        pki(key),
        pki(cert)
    );
    let path = dir.join("tsa.toml");
    fs::write(&path, text).unwrap();
    let c = code(bin().args(["serial-init", "--config"]).arg(&path).args([
        "--node-id",
        "1",
        "--generation",
        "1",
    ]));
    assert_eq!(c, 0);
    path
}

#[test]
fn reply_is_0_when_issued_and_2_when_rejected() {
    let cfg = config("reply");
    let dir = cfg.parent().unwrap();
    let data = dir.join("data.txt");
    fs::write(&data, b"hello").unwrap();

    let ok = dir.join("ok.tsq");
    assert_eq!(
        code(
            bin()
                .args(["query", "-data"])
                .arg(&data)
                .arg("-out")
                .arg(&ok)
        ),
        0
    );
    let c = code(
        bin()
            .args(["reply", "-config"])
            .arg(&cfg)
            .arg("-queryfile")
            .arg(&ok)
            .arg("-out")
            .arg(dir.join("ok.tsr")),
    );
    assert_eq!(c, 0);

    // 設定にないポリシーを求める要求は拒否される（拒否の応答は書く）
    let ng = dir.join("ng.tsq");
    assert_eq!(
        code(
            bin()
                .args(["query", "-data"])
                .arg(&data)
                .args(["-tspolicy", "1.2.3.4.5"])
                .arg("-out")
                .arg(&ng)
        ),
        0
    );
    let ng_out = dir.join("ng.tsr");
    let c = code(
        bin()
            .args(["reply", "-config"])
            .arg(&cfg)
            .arg("-queryfile")
            .arg(&ng)
            .arg("-out")
            .arg(&ng_out),
    );
    assert_eq!(c, 2);
    assert!(ng_out.exists(), "拒否の応答が書かれていません");

    // 旧名の stamp も同じ
    let c = code(
        bin()
            .args(["stamp", "--config"])
            .arg(&cfg)
            .arg("--in")
            .arg(&ng)
            .arg("--out")
            .arg(dir.join("ng2.tsr")),
    );
    assert_eq!(c, 2);
}

#[test]
fn reply_with_a_missing_config_is_1() {
    let dir = tmp("noconfig");
    let c = code(
        bin()
            .args(["reply", "-config"])
            .arg(dir.join("none.toml"))
            .arg("-queryfile")
            .arg(samples("ml-dsa-65.tsq"))
            .arg("-out")
            .arg(dir.join("x.tsr")),
    );
    assert_eq!(c, 1);
}

fn cert(p: &str) -> Certificate {
    let pem = fs::read_to_string(samples(p)).unwrap();
    der::DecodePem::from_pem(pem.as_bytes()).unwrap()
}

/// ライブラリの誤りの種類：検証の段階ごとに種類が分かれる
#[test]
fn library_error_kinds() {
    let resp = fs::read(samples("ml-dsa-65.tsr")).unwrap();

    let e = verify::verify_response(b"garbage", None).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Format, "{e:#}");
    assert!(e.kind().is_verification_failure());

    let v = verify::verify_response(&resp, None).unwrap();
    let e = verify::check_against_data(&v, b"other").unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Mismatch, "{e:#}");

    // 信頼点がこのトークンの CA ではない
    let opts = verify::VerifyOptions {
        trust_anchors: vec![cert("pki/slhdsa-root.pem")],
        ..Default::default()
    };
    let e = verify::verify_response_with(&resp, None, &opts).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Untrusted, "{e:#}");

    // 失効
    let revoked = fs::read(samples("revocation-revoked.tsr")).unwrap();
    let opts = verify::VerifyOptions {
        trust_anchors: vec![cert("pki/revocation-root.pem")],
        crls: crl::parse_crls(&fs::read(samples("pki/revocation-root.crl")).unwrap()).unwrap(),
        ..Default::default()
    };
    let e = verify::verify_response_with(&revoked, None, &opts).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Revoked, "{e:#}");

    // CRL だけで信頼点がない（使い方の誤り）は検証の不合格ではない
    let opts = verify::VerifyOptions {
        crls: opts.crls,
        ..Default::default()
    };
    let e = verify::verify_response_with(&revoked, None, &opts).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Config, "{e:#}");
    assert!(!e.kind().is_verification_failure());

    // 設定ファイルがない
    let e = pqctsa::config::Config::load(std::path::Path::new("no/such/tsa.toml")).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Io, "{e:#}");
    // 種類を足しても、文は今までどおり原因の連なりを持つ
    assert!(format!("{e:#}").contains("tsa.toml"), "{e:#}");
}
