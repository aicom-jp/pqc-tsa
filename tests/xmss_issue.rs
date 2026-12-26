//! XMSS・XMSS^MT のタイムスタンプの発行と検証を、設定から TSA を作って通しで確かめる（RFC 8391・RFC 9802）。
//! 鍵ファイルの鍵を試験の中で作り、TSA 証明書は試験用の SLH-DSA のルート（testdata/pki/slhdsa/root.*）で発行する。
//! 鍵と状態ファイルは一時フォルダに置く（状態のある鍵なので、リポジトリには置かない）。
#![cfg(all(feature = "xmss", feature = "slh-dsa"))]
use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};

use cms::signed_data::SignedData;
use der::{
    Decode, Encode,
    asn1::{Int, OctetString},
};
use pqctsa::{
    asn1::{MessageImprint, TimeStampReq, TimeStampResp},
    certgen::issue_tsa_cert,
    config::Config,
    oid,
    serial::SerialAllocator,
    signer::{Algorithm, DigestAlg, load_signer},
    tsa::Tsa,
    verify::{self, VerifyOptions},
    xmss,
};
use spki::AlgorithmIdentifierOwned;
use x509_cert::Certificate;

const POLICY: &str = "0.1.2.10.7";

fn pki(p: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("testdata/pki")
        .join(p)
}

fn slash(p: &Path) -> String {
    p.display().to_string().replace('\\', "/")
}

fn tmpdir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("pqctsa-xmss-it-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}

fn root_cert() -> Certificate {
    Certificate::from_der(&fs::read(pki("slhdsa/root.der")).unwrap()).unwrap()
}

/// 鍵ファイルの XMSS の鍵を作り、TSA 証明書を発行して、そのポリシーの設定を書く。設定のパスを返す
fn setup(dir: &Path, param: &str, reserve: u64) -> PathBuf {
    let p = xmss::XmssParam::from_name(param).unwrap();
    let alg = if p.mt {
        Algorithm::XmssMt
    } else {
        Algorithm::Xmss
    };
    let (key, state, cert) = (
        dir.join("tsa.p8"),
        dir.join("tsa.state"),
        dir.join("tsa.der"),
    );
    let public = xmss::generate_key_file(p, &key, &state).unwrap();
    let raw = fs::read(pki("slhdsa/root.key")).unwrap();
    let p8 = pem_rfc7468::decode_vec(&raw).unwrap().1;
    let ca_key = load_signer(Algorithm::SlhDsaSha2_256s, &p8).unwrap();
    fs::write(
        &cert,
        issue_tsa_cert(&root_cert(), ca_key.as_ref(), alg, &public).unwrap(),
    )
    .unwrap();
    let text = format!(
        "[tsa]\ndefault_policy = \"{POLICY}\"\n[serial]\nstate_file = \"serial.state\"\nregistry_file = \"serial.registry\"\nreserve = 3\n\
         [[policy]]\noid = \"{POLICY}\"\nalgorithm = \"{}\"\nkey = \"{}\"\nxmss_state = \"{}\"\nxmss_reserve = {reserve}\ncert = \"{}\"\nroot = \"{}\"\n",
        if p.mt { "XMSSMT" } else { "XMSS" },
        slash(&key),
        slash(&state),
        slash(&cert),
        slash(&pki("slhdsa/root.der"))
    );
    let path = dir.join("tsa.toml");
    fs::write(&path, text).unwrap();
    let cfg = Config::load(&path).unwrap();
    SerialAllocator::init(&cfg.serial.state_file, &cfg.serial.registry_file, 1, 1).unwrap();
    path
}

fn request(data: &[u8], cert_req: bool) -> Vec<u8> {
    let h = DigestAlg::Sha256;
    TimeStampReq {
        version: Int::new(&[1]).unwrap(),
        message_imprint: MessageImprint {
            hash_algorithm: AlgorithmIdentifierOwned {
                oid: h.oid(),
                parameters: None,
            },
            hashed_message: OctetString::new(h.digest(data)).unwrap(),
        },
        req_policy: Some(POLICY.parse().unwrap()),
        nonce: Some(Int::new(&[0x42]).unwrap()),
        cert_req: cert_req.then_some(true),
        extensions: None,
    }
    .to_der()
    .unwrap()
}

fn signed_data(resp: &[u8]) -> SignedData {
    TimeStampResp::from_der(resp)
        .unwrap()
        .time_stamp_token
        .unwrap()
        .content
        .decode_as()
        .unwrap()
}

/// 設定から TSA を作り、発行したトークンを pqctsa の検証で確かめる。TSA を作り直しても、使った番号は使わない
/// （予約の残りは捨てる）。署名の先頭の番号（XMSS は 4 バイト、XMSS^MT は ⌈h/8⌉ バイト）で確かめる
fn issue_and_verify(param: &str) {
    let p = xmss::XmssParam::from_name(param).unwrap();
    let (alg, alg_oid) = if p.mt {
        (Algorithm::XmssMt, oid::XMSS_MT)
    } else {
        (Algorithm::Xmss, oid::XMSS)
    };
    let dir = tmpdir(&param.replace('/', "-"));
    let cfg_path = setup(&dir, param, 4);
    let cert = Certificate::from_der(&fs::read(dir.join("tsa.der")).unwrap()).unwrap();
    let opts = VerifyOptions {
        require_cms_algorithm_protection: true,
        trust_anchors: vec![root_cert()],
        ..VerifyOptions::default()
    };
    let data = "XMSS のタイムスタンプ".as_bytes();
    let mut seen = vec![];
    for _ in 0..3 {
        let mut tsa = Tsa::from_config(&Config::load(&cfg_path).unwrap()).unwrap();
        for i in 0..3 {
            let cert_req = i != 1;
            let req = request(data, cert_req);
            let (resp, issued) = tsa.respond(&req);
            assert_eq!(issued.unwrap().algorithm, alg);
            let v =
                verify::verify_response_with(&resp, (!cert_req).then_some(&cert), &opts).unwrap();
            assert_eq!(v.algorithm, alg);
            verify::check_against_request(&v, &req).unwrap();
            verify::check_against_data(&v, data).unwrap();

            // RFC 9802：signatureAlgorithm は id-alg-xmss(mt)-hashsig（parameters なし）。digestAlgorithm は木のハッシュ
            let sd = signed_data(&resp);
            let si = &sd.signer_infos.0.as_slice()[0];
            assert_eq!(si.signature_algorithm.oid, alg_oid);
            assert!(si.signature_algorithm.parameters.is_none());
            assert_eq!(si.digest_alg.oid, DigestAlg::Sha256.oid());
            let sig = si.signature.as_bytes();
            assert_eq!(sig.len(), p.signature_len());
            let idx = sig[..p.idx_len()]
                .iter()
                .fold(0u64, |a, b| (a << 8) | u64::from(*b));
            seen.push(idx);
        }
    }
    // 予約は 4 ずつ：3 回使って作り直すと、次は 4 から
    assert_eq!(seen, [0, 1, 2, 4, 5, 6, 8, 9, 10]);
    // 開いている間は、同じ状態ファイルをもう 1 つの TSA で開けない
    let _tsa = Tsa::from_config(&Config::load(&cfg_path).unwrap()).unwrap();
    let e = format!(
        "{:#}",
        Tsa::from_config(&Config::load(&cfg_path).unwrap())
            .err()
            .unwrap()
    );
    assert!(e.contains("ほかのプロセス"), "{e}");
}

#[test]
fn issues_and_verifies_xmss_tokens() {
    issue_and_verify("XMSS-SHA2_10_256");
}

#[test]
fn issues_and_verifies_xmssmt_tokens() {
    issue_and_verify("XMSSMT-SHA2_20/4_256");
}

/// 状態ファイルがない、別の鍵の状態ファイルなら、TSA を作らない
#[test]
fn refuses_missing_or_foreign_state() {
    let dir = tmpdir("state");
    let cfg_path = setup(&dir, "XMSS-SHA2_10_256", 2);
    // 別の鍵の状態ファイルに差し替える
    let other = tmpdir("state-other");
    xmss::generate_key_file(
        xmss::XmssParam::from_name("XMSS-SHA2_10_256").unwrap(),
        &other.join("k.p8"),
        &other.join("k.state"),
    )
    .unwrap();
    fs::copy(other.join("k.state"), dir.join("tsa.state")).unwrap();
    let e = format!(
        "{:#}",
        Tsa::from_config(&Config::load(&cfg_path).unwrap())
            .err()
            .unwrap()
    );
    assert!(e.contains("この鍵のものではありません"), "{e}");
    fs::remove_file(dir.join("tsa.state")).unwrap();
    let e = format!(
        "{:#}",
        Tsa::from_config(&Config::load(&cfg_path).unwrap())
            .err()
            .unwrap()
    );
    assert!(e.contains("状態ファイルがありません"), "{e}");
}

/// `pqctsa xmss-keygen` で鍵・状態ファイル・公開鍵を作る。すでにあるファイルは上書きせず、知らない組は拒否する
#[test]
fn xmss_keygen_command() {
    let dir = tmpdir("keygen");
    let run = |param: &str, name: &str| {
        Command::new(env!("CARGO_BIN_EXE_pqctsa"))
            .args(["xmss-keygen", "--param", param, "--key-out"])
            .arg(dir.join(format!("{name}.p8")))
            .arg("--state-out")
            .arg(dir.join(format!("{name}.state")))
            .arg("--pub-out")
            .arg(dir.join(format!("{name}.pub.der")))
            .output()
            .unwrap()
    };
    let out = run("XMSSMT-SHA2_20/4_256", "k");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("XMSSMT-SHA2_20/4_256") && stdout.contains("2^20 = 1048576"),
        "{stdout}"
    );
    let spki = spki::SubjectPublicKeyInfoOwned::from_der(&fs::read(dir.join("k.pub.der")).unwrap())
        .unwrap();
    assert_eq!(spki.algorithm.oid, oid::XMSS_MT);
    assert!(spki.algorithm.parameters.is_none());
    // subjectPublicKey は公開鍵のバイト列そのもの（RFC 9802 5 章）
    let pk = spki.subject_public_key.raw_bytes();
    assert_eq!(
        xmss::parse_public_key(true, pk).unwrap().name(),
        "XMSSMT-SHA2_20/4_256"
    );
    let s = xmss::XmssSigner::open(
        &fs::read(dir.join("k.p8")).unwrap(),
        &dir.join("k.state"),
        1,
    )
    .unwrap();
    assert_eq!(pqctsa::signer::TokenSigner::public_key(&s), pk);
    drop(s);

    // 2 回目は上書きしないので失敗する（秘密鍵・状態ファイル・公開鍵はそのまま）
    let before = fs::read(dir.join("k.state")).unwrap();
    let out = run("XMSSMT-SHA2_20/4_256", "k");
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("すでにあります"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(fs::read(dir.join("k.state")).unwrap(), before);

    // 状態ファイルだけが残っていても、時間のかかる鍵の生成の前に止める
    fs::write(dir.join("s.state"), b"x").unwrap();
    let out = run("XMSS-SHA2_10_256", "s");
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("状態ファイルがすでにあります"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!dir.join("s.p8").exists());

    // 知らない組
    let out = run("XMSS-SHA2_11_256", "x");
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("知らない XMSS の組です"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!dir.join("x.p8").exists() && !dir.join("x.state").exists());
}

/// 状態のある署名の同じ鍵ファイルを、2 つのポリシーで使う設定は拒否する（別々の状態ファイルでも、書き方が違っても）
#[test]
fn refuses_same_key_file_in_two_policies() {
    let dir = tmpdir("twice");
    let cfg_path = setup(&dir, "XMSS-SHA2_10_256", 2);
    let text = fs::read_to_string(&cfg_path).unwrap();
    let policy = &text[text.find("[[policy]]").unwrap()..];
    // 2 つ目のポリシー：別の OID・別の状態ファイル、鍵ファイルは「./」を付けた同じファイル
    let second = policy
        .replace(POLICY, "0.1.2.10.9")
        .replace("tsa.state", "other.state")
        .replace(
            &slash(&dir.join("tsa.p8")),
            &format!("{}/./tsa.p8", slash(&dir)),
        );
    let twice = dir.join("twice.toml");
    fs::write(&twice, format!("{text}{second}")).unwrap();
    let e = format!("{:#}", Config::load(&twice).unwrap_err());
    assert!(e.contains("同じ鍵ファイルを使っています"), "{e}");
}
