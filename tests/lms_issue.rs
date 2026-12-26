//! HSS/LMS のタイムスタンプの発行と検証（RFC 8554・RFC 9708・RFC 9802）。鍵ファイルの鍵を試験の中で作り、
//! TSA 証明書は試験用の SLH-DSA のルート（testdata/pki/slhdsa/root.*、SLH-DSA-SHA2-256s）で発行する。
//! 鍵と状態ファイルは一時フォルダに置く（状態のある鍵なので、リポジトリには置かない）。
#![cfg(all(feature = "lms", feature = "slh-dsa"))]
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
    lms, oid,
    serial::SerialAllocator,
    signer::{Algorithm, DigestAlg, load_signer},
    tsa::Tsa,
    verify::{self, VerifyOptions},
};
use spki::AlgorithmIdentifierOwned;
use x509_cert::Certificate;

const POLICY: &str = "0.1.2.8.1";

fn pki(p: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("testdata/pki")
        .join(p)
}

fn slash(p: &Path) -> String {
    p.display().to_string().replace('\\', "/")
}

fn tmpdir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("pqctsa-lms-it-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}

fn root_cert() -> Certificate {
    Certificate::from_der(&fs::read(pki("slhdsa/root.der")).unwrap()).unwrap()
}

/// 鍵ファイルの HSS の鍵を作り、試験用の SLH-DSA のルートで TSA 証明書を発行する。(鍵, 状態, 証明書) を返す
fn make_key_and_cert(dir: &Path, levels: &str) -> (PathBuf, PathBuf, PathBuf) {
    let (key, state, cert) = (
        dir.join("tsa.p8"),
        dir.join("tsa.state"),
        dir.join("tsa.der"),
    );
    let public = lms::generate_key_file(&lms::parse_levels(levels).unwrap(), &key, &state).unwrap();
    let raw = fs::read(pki("slhdsa/root.key")).unwrap();
    let p8 = pem_rfc7468::decode_vec(&raw).unwrap().1;
    let ca_key = load_signer(Algorithm::SlhDsaSha2_256s, &p8).unwrap();
    let der = issue_tsa_cert(&root_cert(), ca_key.as_ref(), Algorithm::HssLms, &public).unwrap();
    fs::write(&cert, der).unwrap();
    (key, state, cert)
}

fn write_config(dir: &Path, policy: &str) -> PathBuf {
    let text = format!(
        "[tsa]\ndefault_policy = \"{POLICY}\"\n[serial]\nstate_file = \"serial.state\"\nregistry_file = \"serial.registry\"\nreserve = 3\n{policy}"
    );
    let path = dir.join("tsa.toml");
    fs::write(&path, text).unwrap();
    path
}

fn lms_policy(key: &Path, state: &Path, cert: &Path, reserve: u64) -> String {
    format!(
        "[[policy]]\noid = \"{POLICY}\"\nalgorithm = \"HSS-LMS\"\nkey = \"{}\"\nlms_state = \"{}\"\nlms_reserve = {reserve}\ncert = \"{}\"\nroot = \"{}\"\n",
        slash(key),
        slash(state),
        slash(cert),
        slash(&pki("slhdsa/root.der"))
    )
}

fn setup(dir: &Path, reserve: u64) -> (Tsa, PathBuf) {
    let (key, state, cert) = make_key_and_cert(dir, "H5/W8,H5/W8");
    let cfg = Config::load(&write_config(
        dir,
        &lms_policy(&key, &state, &cert, reserve),
    ))
    .unwrap();
    SerialAllocator::init(&cfg.serial.state_file, &cfg.serial.registry_file, 1, 1).unwrap();
    (Tsa::from_config(&cfg).unwrap(), cert)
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

/// トークンの署名の、いちばん下の層の葉の番号（上の層の q、下の層の q）
fn leaf(sig: &[u8]) -> (u32, u32) {
    let p = lms::LmsParam::parse("H5/W8").unwrap();
    let at = |i: usize| u32::from_be_bytes(sig[i..i + 4].try_into().unwrap());
    (at(4), at(4 + p.sig_len() + lms::LMS_PUBLIC_KEY_LEN))
}

#[test]
fn issues_and_verifies_hss_tokens() {
    let dir = tmpdir("issue");
    let (mut tsa, cert) = setup(&dir, 5);
    let data = "LMS のタイムスタンプ".as_bytes();
    let opts = VerifyOptions {
        require_cms_algorithm_protection: true,
        trust_anchors: vec![root_cert()],
        ..VerifyOptions::default()
    };
    let p = lms::LmsParam::parse("H5/W8").unwrap();
    let mut leaves = std::collections::HashSet::new();
    // 下の層の木（32 回）を使い切って次の木に移るまで発行する
    for i in 0..40 {
        let cert_req = i % 2 == 0;
        let req = request(data, cert_req);
        let (resp, issued) = tsa.respond(&req);
        assert_eq!(issued.unwrap().algorithm, Algorithm::HssLms);
        let extra = (!cert_req).then(|| Certificate::from_der(&fs::read(&cert).unwrap()).unwrap());
        let v = verify::verify_response_with(&resp, extra.as_ref(), &opts).unwrap();
        assert_eq!(v.algorithm, Algorithm::HssLms);
        verify::check_against_request(&v, &req).unwrap();
        verify::check_against_data(&v, data).unwrap();

        // RFC 9708 5 章：signatureAlgorithm は id-alg-hss-lms-hashsig（parameters なし）、digestAlgorithm は木のハッシュ
        let sd = signed_data(&resp);
        let si = &sd.signer_infos.0.as_slice()[0];
        assert_eq!(si.signature_algorithm.oid, oid::HSS_LMS);
        assert!(si.signature_algorithm.parameters.is_none());
        assert_eq!(si.digest_alg.oid, DigestAlg::Sha256.oid());
        // 2 層の HSS の署名：u32 の Nspk ‖ 上の層の署名 ‖ 下の層の公開鍵 ‖ 下の層の署名
        let sig = si.signature.as_bytes();
        assert_eq!(sig.len(), 4 + 2 * p.sig_len() + lms::LMS_PUBLIC_KEY_LEN);
        assert!(leaves.insert(leaf(sig)), "葉を使い回しました");
    }
    assert!(leaves.contains(&(1, 7)), "次の下の層の木に移っていません");
}

/// TSA を作り直しても、使った葉は使わない（予約の残りは捨てる）
#[test]
fn restart_does_not_reuse_leaves() {
    let dir = tmpdir("restart");
    let (key, state, cert) = make_key_and_cert(&dir, "H5/W8,H5/W8");
    let cfg_path = write_config(&dir, &lms_policy(&key, &state, &cert, 4));
    let cfg = Config::load(&cfg_path).unwrap();
    SerialAllocator::init(&cfg.serial.state_file, &cfg.serial.registry_file, 1, 1).unwrap();
    let mut seen = Vec::new();
    for _ in 0..3 {
        let mut tsa = Tsa::from_config(&Config::load(&cfg_path).unwrap()).unwrap();
        for _ in 0..3 {
            let (resp, issued) = tsa.respond(&request(b"x", true));
            assert!(issued.is_some());
            let sd = signed_data(&resp);
            seen.push(leaf(sd.signer_infos.0.as_slice()[0].signature.as_bytes()));
        }
    }
    // 予約は 4 ずつ：3 回使って作り直すと、次は 4 から
    assert_eq!(
        seen,
        vec![
            (0, 0),
            (0, 1),
            (0, 2),
            (0, 4),
            (0, 5),
            (0, 6),
            (0, 8),
            (0, 9),
            (0, 10)
        ]
    );
    // 開いている間は、同じ状態ファイルをもう 1 つの TSA で開けない
    let _tsa = Tsa::from_config(&Config::load(&cfg_path).unwrap()).unwrap();
    let e = Tsa::from_config(&Config::load(&cfg_path).unwrap())
        .err()
        .unwrap()
        .to_string();
    assert!(e.contains("ほかのプロセス"), "{e}");
}

/// 署名を書き換えたトークンは拒否する
#[test]
fn rejects_tampered_signature() {
    let dir = tmpdir("tamper");
    let (mut tsa, _) = setup(&dir, 5);
    let (resp, _) = tsa.respond(&request(b"x", true));
    verify::verify_response(&resp, None).unwrap();
    let mut r = TimeStampResp::from_der(&resp).unwrap();
    let mut sd: SignedData = r
        .time_stamp_token
        .as_ref()
        .unwrap()
        .content
        .decode_as()
        .unwrap();
    let mut infos = sd.signer_infos.0.into_vec();
    let mut sig = infos[0].signature.as_bytes().to_vec();
    let n = sig.len();
    sig[n - 100] ^= 1;
    infos[0].signature = OctetString::new(sig).unwrap();
    sd.signer_infos = cms::signed_data::SignerInfos(infos.try_into().unwrap());
    r.time_stamp_token = Some(cms::content_info::ContentInfo {
        content_type: oid::ID_SIGNED_DATA,
        content: der::Any::encode_from(&sd).unwrap(),
    });
    assert!(verify::verify_response(&r.to_der().unwrap(), None).is_err());
}

/// digestAlgorithm は木のハッシュ（SHA-256）でなければならない（RFC 9708 5 章）。SHA-512 は長さが足りていても拒否する
#[test]
fn rejects_digest_other_than_tree_hash() {
    let dir = tmpdir("digest");
    let (mut tsa, _) = setup(&dir, 5);
    let (resp, _) = tsa.respond(&request(b"x", true));
    verify::verify_response(&resp, None).unwrap();
    let mut r = TimeStampResp::from_der(&resp).unwrap();
    let mut sd = signed_data(&resp);
    let mut infos = sd.signer_infos.0.into_vec();
    infos[0].digest_alg = DigestAlg::Sha512.algorithm_identifier();
    sd.signer_infos = cms::signed_data::SignerInfos(infos.try_into().unwrap());
    r.time_stamp_token = Some(cms::content_info::ContentInfo {
        content_type: oid::ID_SIGNED_DATA,
        content: der::Any::encode_from(&sd).unwrap(),
    });
    let e = verify::verify_response(&r.to_der().unwrap(), None).unwrap_err();
    assert!(format!("{e:#}").contains("木のハッシュ"), "{e:#}");
}

/// 設定の組み合わせの誤り
#[test]
fn refuses_bad_lms_configs() {
    let dir = tmpdir("config");
    let (key, state, cert) = make_key_and_cert(&dir, "H5/W8");
    // 鍵ファイルの HSS-LMS に lms_state がない
    let no_state = format!(
        "[[policy]]\noid = \"{POLICY}\"\nalgorithm = \"HSS-LMS\"\nkey = \"{}\"\ncert = \"{}\"\n",
        slash(&key),
        slash(&cert)
    );
    let e = Config::load(&write_config(&dir, &no_state))
        .unwrap_err()
        .to_string();
    assert!(e.contains("lms_state"), "{e}");
    // HSS-LMS でないポリシーに lms_state
    let other = format!(
        "[[policy]]\noid = \"{POLICY}\"\nalgorithm = \"ml-dsa-65\"\nkey = \"{}\"\nlms_state = \"{}\"\ncert = \"{}\"\n",
        slash(&pki("mldsa/tsa-65.p8")),
        slash(&state),
        slash(&pki("mldsa/tsa-65.der"))
    );
    let e = Config::load(&write_config(&dir, &other))
        .unwrap_err()
        .to_string();
    assert!(e.contains("lms_state"), "{e}");
    // 別の鍵の状態ファイル
    let dir2 = tmpdir("config2");
    let (_, state2, _) = make_key_and_cert(&dir2, "H5/W8");
    let cfg = Config::load(&write_config(&dir, &lms_policy(&key, &state2, &cert, 1))).unwrap();
    SerialAllocator::init(&cfg.serial.state_file, &cfg.serial.registry_file, 1, 1).unwrap();
    let e = format!("{:#}", Tsa::from_config(&cfg).err().unwrap());
    assert!(e.contains("この鍵のものではありません"), "{e}");
}

/// `pqctsa lms-keygen` で鍵・状態ファイル・公開鍵を作る。すでにあるファイルは上書きしない
#[test]
fn lms_keygen_command() {
    let dir = tmpdir("keygen");
    let run = || {
        Command::new(env!("CARGO_BIN_EXE_pqctsa"))
            .args(["lms-keygen", "--levels", "H5/W4,H5/W8", "--key-out"])
            .arg(dir.join("k.p8"))
            .arg("--state-out")
            .arg(dir.join("k.state"))
            .arg("--pub-out")
            .arg(dir.join("k.pub.der"))
            .output()
            .unwrap()
    };
    let out = run();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("2^10 = 1024"));
    let spki = spki::SubjectPublicKeyInfoOwned::from_der(&fs::read(dir.join("k.pub.der")).unwrap())
        .unwrap();
    assert_eq!(spki.algorithm.oid, oid::HSS_LMS);
    assert!(spki.algorithm.parameters.is_none());
    // subjectPublicKey は公開鍵のバイト列そのもの（RFC 9802 5 章）
    let pk = spki.subject_public_key.raw_bytes();
    assert_eq!(pk.len(), lms::HSS_PUBLIC_KEY_LEN);
    assert_eq!(lms::parse_public_key(pk).unwrap().levels, 2);
    let s = lms::HssSigner::open(
        &fs::read(dir.join("k.p8")).unwrap(),
        &dir.join("k.state"),
        1,
    )
    .unwrap();
    assert_eq!(pqctsa::signer::TokenSigner::public_key(&s), pk);
    drop(s);
    // 2 回目は上書きしないので失敗する
    assert!(!run().status.success());
}
