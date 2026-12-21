//! TSA の設定と CLI の試験：TSA 名、方式の停止、P-256 などの明示的な有効化、
//! 鍵用途、要求の作成と openssl ts に合わせた CLI。
use std::{fs, path::PathBuf, process::Command};

use der::{
    Decode, Encode,
    asn1::{Int, ObjectIdentifier, OctetString},
};
use pqctsa::{
    asn1::{FailureInfo, MessageImprint, TimeStampReq, TimeStampResp},
    config::Config,
    request::{self, QueryParams},
    serial::SerialAllocator,
    signer::DigestAlg,
    tsa::{Tsa, check_key_usage},
    verify,
};
use x509_cert::{Certificate, ext::pkix::name::GeneralName};

const P65: &str = "0.1.2.1.1";
const P87: &str = "0.1.2.1.2";
const PCOMP: &str = "0.1.2.2.2";

fn pki(p: &str) -> String {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("testdata/pki")
        .join(p)
        .display()
        .to_string()
        .replace('\\', "/")
}

fn policy(oid: &str, alg: &str, key: &str, cert: &str, extra: &str) -> String {
    format!(
        "[[policy]]\noid = \"{oid}\"\nalgorithm = \"{alg}\"\nkey = \"{}\"\ncert = \"{}\"\nchain = [\"{}\"]\n{extra}",
        pki(key),
        pki(cert),
        pki("mldsa/inter.der")
    )
}

fn ml_dsa(extra65: &str) -> String {
    policy(
        P65,
        "ml-dsa-65",
        "mldsa/tsa-65.p8",
        "mldsa/tsa-65.der",
        extra65,
    ) + &policy(P87, "ml-dsa-87", "mldsa/tsa-87.p8", "mldsa/tsa-87.der", "")
}

fn p256() -> String {
    policy(
        PCOMP,
        "MLDSA65-ECDSA-P256-SHA512",
        "composite/MLDSA65-ECDSA-P256-SHA512.p8",
        "composite/MLDSA65-ECDSA-P256-SHA512.der",
        "",
    )
}

/// 設定を一時ディレクトリに書いて、採番を初期化する。戻り値は設定ファイルのパス
fn write_config(name: &str, tsa_extra: &str, policies: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("pqctsa-s1-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let text = format!(
        "[tsa]\ndefault_policy = \"{P65}\"\n{tsa_extra}\n[serial]\nstate_file = \"serial.state\"\nregistry_file = \"serial.registry\"\nreserve = 3\n{policies}"
    );
    let path = dir.join("tsa.toml");
    fs::write(&path, text).unwrap();
    path
}

fn setup(name: &str, tsa_extra: &str, policies: &str) -> anyhow::Result<Tsa> {
    let cfg = Config::load(&write_config(name, tsa_extra, policies))?;
    SerialAllocator::init(&cfg.serial.state_file, &cfg.serial.registry_file, 1, 1)?;
    Ok(Tsa::from_config(&cfg)?)
}

fn req(hash: DigestAlg, policy: &str) -> Vec<u8> {
    TimeStampReq {
        version: Int::new(&[1]).unwrap(),
        message_imprint: MessageImprint {
            hash_algorithm: hash.algorithm_identifier(),
            hashed_message: OctetString::new(hash.digest(b"stage 1")).unwrap(),
        },
        req_policy: Some(policy.parse().unwrap()),
        nonce: None,
        cert_req: Some(true),
        extensions: None,
    }
    .to_der()
    .unwrap()
}

fn status_of(resp: &[u8]) -> (u8, Vec<FailureInfo>) {
    let r = TimeStampResp::from_der(resp).unwrap();
    let f = r
        .status
        .fail_info
        .as_ref()
        .map_or_default(FailureInfo::from_bit_string);
    (r.status.status, f)
}

fn cert(p: &str) -> Certificate {
    Certificate::from_der(&fs::read(pki(p)).unwrap()).unwrap()
}

// ---------------------------------------------------------------- TSA 名

#[test]
fn tsa_name_is_off_by_default_and_matches_the_certificate_when_on() {
    let mut tsa = setup("tsaname", "", &ml_dsa("tsa_name = true\n")).unwrap();
    let anchor = cert("mldsa/root.der");
    let opts = || verify::VerifyOptions {
        trust_anchors: vec![anchor.clone()],
        ..Default::default()
    };
    // ML-DSA-65 は入れる設定：TSA 証明書の subject が directoryName で入る
    let (resp, _) = tsa.respond(&req(DigestAlg::Sha512, P65));
    let v = verify::verify_response_with(&resp, None, &opts()).unwrap();
    assert_eq!(
        v.tst.tsa,
        Some(GeneralName::DirectoryName(
            cert("mldsa/tsa-65.der").tbs_certificate().subject().clone()
        ))
    );
    // ML-DSA-87 は書いていない：入れない（既定）
    let (resp, _) = tsa.respond(&req(DigestAlg::Sha512, P87));
    let v = verify::verify_response_with(&resp, None, &opts()).unwrap();
    assert_eq!(v.tst.tsa, None);
}

#[test]
fn verifier_rejects_a_tsa_name_that_differs_from_the_signer() {
    let mut tsa = setup("tsaname-v", "", &ml_dsa("tsa_name = true\n")).unwrap();
    let (resp, _) = tsa.respond(&req(DigestAlg::Sha512, P65));
    let v = verify::verify_response(&resp, None).unwrap();
    let signer = cert("mldsa/tsa-65.der");
    verify::check_tsa_name(&v.tst, &signer).unwrap();
    // 別の証明書（ML-DSA-87 の TSA）の名前は一致しない
    let other = cert("mldsa/tsa-87.der");
    let err = verify::check_tsa_name(&v.tst, &other).unwrap_err();
    assert!(err.to_string().contains("tsa"), "{err:#}");
    // tsa がなければ確かめない
    let mut none = v.tst.clone();
    none.tsa = None;
    verify::check_tsa_name(&none, &other).unwrap();
}

// ---------------------------------------------------------------- 方式とハッシュの停止

#[test]
fn disabled_algorithms_and_hashes_are_rejected() {
    let mut tsa = setup(
        "disable",
        "disabled_algorithms = [\"ml-dsa-87\"]\ndisabled_hashes = [\"SHA-256\"]",
        &ml_dsa(""),
    )
    .unwrap();
    // 止めた方式のポリシー → unacceptedPolicy
    let (resp, issued) = tsa.respond(&req(DigestAlg::Sha512, P87));
    assert!(issued.is_none());
    assert_eq!(status_of(&resp), (2, vec![FailureInfo::UnacceptedPolicy]));
    // 止めたハッシュ → badAlg
    let (resp, issued) = tsa.respond(&req(DigestAlg::Sha256, P65));
    assert!(issued.is_none());
    assert_eq!(status_of(&resp), (2, vec![FailureInfo::BadAlg]));
    // ほかは発行する
    let (_, issued) = tsa.respond(&req(DigestAlg::Sha512, P65));
    assert!(issued.is_some());
}

#[test]
fn disabling_every_policy_refuses_to_start() {
    let e = setup(
        "disable-all",
        "disabled_algorithms = [\"ml-dsa-65\", \"ml-dsa-87\"]",
        &ml_dsa(""),
    )
    .err()
    .unwrap();
    assert!(e.to_string().contains("disabled_algorithms"), "{e:#}");
}

// ---------------------------------------------------------------- P-256 などの明示的な有効化

#[test]
fn p256_composites_need_explicit_enabling() {
    // 書いていなければ起動しない
    let e = setup("p256-off", "", &(ml_dsa("") + &p256()))
        .err()
        .unwrap();
    assert!(e.to_string().contains("enable_algorithms"), "{e:#}");
    // 明示的に有効にすれば使える
    let mut tsa = setup(
        "p256-on",
        "enable_algorithms = [\"MLDSA65-ECDSA-P256-SHA512\"]",
        &(ml_dsa("") + &p256()),
    )
    .unwrap();
    let (_, issued) = tsa.respond(&req(DigestAlg::Sha512, PCOMP));
    assert!(issued.is_some());
    // 書かなくても使える方式は書けない（書き間違いを見つけるため）
    let e = setup(
        "p256-bad",
        "enable_algorithms = [\"ml-dsa-65\"]",
        &ml_dsa(""),
    )
    .err()
    .unwrap();
    assert!(e.to_string().contains("書かなくても使えます"), "{e:#}");
}

#[test]
fn which_composites_need_enabling() {
    use pqctsa::composite::CompositeAlg::*;
    let need: Vec<_> = pqctsa::composite::CompositeAlg::ALL
        .into_iter()
        .filter(|c| c.needs_explicit_enable())
        .collect();
    assert_eq!(
        need,
        [
            MlDsa44Ed25519Sha512,
            MlDsa44EcdsaP256Sha256,
            MlDsa65EcdsaP256Sha512,
            MlDsa65EcdsaBrainpoolP256r1Sha512,
            MlDsa65Ed25519Sha512,
        ]
    );
}

// ---------------------------------------------------------------- 鍵用途

#[test]
fn key_usage_must_be_digital_signature_only() {
    check_key_usage(&cert("mldsa/tsa-65.der")).unwrap();
    // CA の証明書（keyCertSign・cRLSign）は TSA に使えない
    let e = check_key_usage(&cert("mldsa/inter.der")).unwrap_err();
    assert!(e.to_string().contains("digitalSignature"), "{e:#}");
}

// ---------------------------------------------------------------- 要求の作成と CLI

#[test]
fn built_request_is_answered() {
    let mut tsa = setup("build", "", &ml_dsa("")).unwrap();
    let q = request::build(&QueryParams {
        hash: DigestAlg::Sha3_512,
        hashed_message: DigestAlg::Sha3_512.digest(b"data"),
        req_policy: Some(ObjectIdentifier::new_unwrap(P87)),
        nonce: true,
        cert_req: true,
    })
    .unwrap();
    let (resp, issued) = tsa.respond(&q);
    assert!(issued.is_some());
    let v = verify::verify_response(&resp, None).unwrap();
    verify::check_against_request(&v, &q).unwrap();
    verify::check_against_data(&v, b"data").unwrap();
}

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_pqctsa"))
}

fn run(c: &mut Command) -> std::process::Output {
    let o = c.output().unwrap();
    assert!(
        o.status.success(),
        "{:?}\nstdout: {}\nstderr: {}",
        c,
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    );
    o
}

/// openssl ts と同じ書き方（「-」1 つのオプション）で、要求の作成 → 発行 → 検証ができる
#[test]
fn cli_query_reply_verify_like_openssl_ts() {
    let cfg = write_config("cli", "", &ml_dsa("tsa_name = true\n"));
    let dir = cfg.parent().unwrap().to_path_buf();
    run(bin().args(["serial-init", "--config"]).arg(&cfg).args([
        "--node-id",
        "1",
        "--generation",
        "1",
    ]));
    let data = dir.join("data.txt");
    fs::write(&data, b"hello").unwrap();
    let tsq = dir.join("req.tsq");
    let tsr = dir.join("resp.tsr");

    // openssl ts -query -data data.txt -sha512 -tspolicy ... -cert -out req.tsq
    run(bin()
        .args(["query", "-data"])
        .arg(&data)
        .args(["-sha512", "-tspolicy", P65, "-cert", "-out"])
        .arg(&tsq));
    // openssl ts -query -in req.tsq -text
    let o = run(bin().args(["query", "-in"]).arg(&tsq).arg("-text"));
    let t = String::from_utf8(o.stdout).unwrap();
    assert!(t.contains("Hash Algorithm: SHA-512"), "{t}");
    assert!(t.contains(&format!("Policy OID: {P65}")), "{t}");
    assert!(t.contains("Certificate required: true"), "{t}");
    assert!(t.contains("Nonce: 0x"), "{t}");

    // openssl ts -reply -config ... -queryfile req.tsq -out resp.tsr
    run(bin()
        .args(["reply", "-config"])
        .arg(&cfg)
        .arg("-queryfile")
        .arg(&tsq)
        .arg("-out")
        .arg(&tsr));
    // openssl ts -reply -in resp.tsr -text
    let o = run(bin().args(["reply", "-in"]).arg(&tsr).arg("-text"));
    let t = String::from_utf8(o.stdout).unwrap();
    assert!(t.contains("Status: Granted."), "{t}");
    assert!(t.contains("TSA: DirName:"), "{t}");

    // openssl ts -verify -data data.txt -in resp.tsr -CAfile root.pem
    run(bin()
        .args(["verify", "-data"])
        .arg(&data)
        .arg("-in")
        .arg(&tsr)
        .args(["-CAfile", &pki("mldsa/root.pem")]));
    // openssl ts -verify -queryfile req.tsq -in resp.tsr -CAfile ... -untrusted ...
    run(bin()
        .args(["verify", "-queryfile"])
        .arg(&tsq)
        .arg("-in")
        .arg(&tsr)
        .args(["-CAfile", &pki("mldsa/root.pem")])
        .args(["-untrusted", &pki("mldsa/inter.pem")]));
    // -digest：ハッシュ値で照合する。違う値なら失敗
    let h = hex::encode(DigestAlg::Sha512.digest(b"hello"));
    run(bin()
        .args(["verify", "-digest", &h, "-in"])
        .arg(&tsr)
        .args(["-CAfile", &pki("mldsa/root.pem")]));
    let bad = hex::encode(DigestAlg::Sha512.digest(b"other"));
    let o = bin()
        .args(["verify", "-digest", &bad, "-in"])
        .arg(&tsr)
        .args(["-CAfile", &pki("mldsa/root.pem")])
        .output()
        .unwrap();
    assert!(!o.status.success());
}

#[test]
fn cli_query_without_nonce_and_with_digest() {
    let h = hex::encode(DigestAlg::Sha256.digest(b"x"));
    let o = run(bin().args(["query", "-digest", &h, "-sha256", "-no_nonce", "-text"]));
    let t = String::from_utf8(o.stdout).unwrap();
    assert!(t.contains("Nonce: unspecified"), "{t}");
    assert!(t.contains("Certificate required: false"), "{t}");
    assert!(t.contains(&h), "{t}");
    // 長さの合わないハッシュ値は作らない
    let o = bin()
        .args(["query", "-digest", &h, "-sha512"])
        .output()
        .unwrap();
    assert!(!o.status.success());
}
