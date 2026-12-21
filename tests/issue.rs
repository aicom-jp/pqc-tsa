//! 発行と検証の結合試験。鍵と証明書は testdata/pki（scripts/make-test-ca.sh で作成）を使う。
use std::{
    fs,
    path::{Path, PathBuf},
};

use der::{
    Decode, Encode,
    asn1::{Int, ObjectIdentifier, OctetString},
};
use pqctsa::{
    asn1::{FailureInfo, MessageImprint, TimeStampReq, TimeStampResp, status},
    config::Config,
    serial::SerialAllocator,
    signer::DigestAlg,
    tsa::Tsa,
    verify,
};
use spki::AlgorithmIdentifierOwned;

const P65: &str = "0.1.2.1.1";
const P87: &str = "0.1.2.1.2";
const P44: &str = "0.1.2.1.3";
#[cfg(feature = "slh-dsa")]
const PSLH: &str = "0.1.2.1.4";

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn pki(p: &str) -> String {
    root()
        .join("testdata/pki")
        .join(p)
        .display()
        .to_string()
        .replace('\\', "/")
}

fn policy(oid: &str, alg: &str, key: &str, cert: &str, chain: &[&str]) -> String {
    let chain: Vec<String> = chain.iter().map(|c| format!("\"{}\"", pki(c))).collect();
    format!(
        "[[policy]]\noid = \"{oid}\"\nalgorithm = \"{alg}\"\nkey = \"{}\"\ncert = \"{}\"\nchain = [{}]\n",
        pki(key),
        pki(cert),
        chain.join(",")
    )
}

/// 一時ディレクトリに設定を書いて TSA を作る。
fn setup(name: &str, policies: &str) -> anyhow::Result<Tsa> {
    let dir = std::env::temp_dir().join(format!("pqctsa-it-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir)?;
    let text = format!(
        "[tsa]\ndefault_policy = \"{P65}\"\naccuracy_ms = 500\n[serial]\nstate_file = \"serial.state\"\nregistry_file = \"serial.registry\"\nreserve = 3\n{policies}"
    );
    let path = dir.join("tsa.toml");
    fs::write(&path, text)?;
    let cfg = Config::load(&path)?;
    SerialAllocator::init(&cfg.serial.state_file, &cfg.serial.registry_file, 1, 1)?;
    Ok(Tsa::from_config(&cfg)?)
}

fn ml_dsa_policies() -> String {
    [
        policy(
            P65,
            "ml-dsa-65",
            "mldsa/tsa-65.p8",
            "mldsa/tsa-65.der",
            &["mldsa/inter.der"],
        ),
        policy(
            P87,
            "ml-dsa-87",
            "mldsa/tsa-87.p8",
            "mldsa/tsa-87.der",
            &["mldsa/inter.der"],
        ),
        policy(
            P44,
            "ml-dsa-44",
            "mldsa/tsa-44.p8",
            "mldsa/tsa-44.der",
            &["mldsa/inter.der"],
        ),
    ]
    .concat()
}

fn request(
    data: &[u8],
    hash: DigestAlg,
    policy: Option<&str>,
    nonce: Option<&[u8]>,
    cert_req: bool,
) -> Vec<u8> {
    TimeStampReq {
        version: Int::new(&[1]).unwrap(),
        message_imprint: MessageImprint {
            hash_algorithm: AlgorithmIdentifierOwned {
                oid: hash.oid(),
                parameters: None,
            },
            hashed_message: OctetString::new(hash.digest(data)).unwrap(),
        },
        req_policy: policy.map(|p| ObjectIdentifier::new(p).unwrap()),
        nonce: nonce.map(|n| Int::new(n).unwrap()),
        cert_req: cert_req.then_some(true),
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

#[test]
fn issues_and_verifies_all_ml_dsa_levels() {
    let mut tsa = setup("levels", &ml_dsa_policies()).unwrap();
    let data = b"hello";
    for (p, name) in [(P65, "ML-DSA-65"), (P87, "ML-DSA-87"), (P44, "ML-DSA-44")] {
        let req = request(data, DigestAlg::Sha512, Some(p), Some(&[0x12, 0x34]), true);
        let (resp, issued) = tsa.respond(&req);
        assert!(issued.is_some(), "{name}");
        let v = verify::verify_response(&resp, None).unwrap();
        assert_eq!(v.algorithm.name(), name);
        verify::check_against_request(&v, &req).unwrap();
        verify::check_against_data(&v, data).unwrap();
        assert!(verify::check_against_data(&v, b"other").is_err());
    }
}

#[test]
fn default_policy_nonce_and_unique_serials() {
    let mut tsa = setup("serials", &ml_dsa_policies()).unwrap();
    let mut serials = std::collections::HashSet::new();
    for i in 0u8..10 {
        // nonce の先頭ビットが 1 の場合も含める（INTEGER は 0x00 を補う）
        let nonce = [0x00, 0x80 | i];
        let req = request(&[i], DigestAlg::Sha256, None, Some(&nonce), false);
        let (resp, issued) = tsa.respond(&req);
        let issued = issued.unwrap();
        assert!(serials.insert(issued.serial));
        assert_eq!(issued.policy.to_string(), P65);
        let v = verify::verify_response(&resp, None).err();
        // certReq がないので証明書は入っていない→ 証明書を渡せば検証できる
        assert!(v.is_some());
        let cert =
            x509_cert::Certificate::from_der(&fs::read(pki("mldsa/tsa-65.der")).unwrap()).unwrap();
        let v = verify::verify_response(&resp, Some(&cert)).unwrap();
        verify::check_against_request(&v, &req).unwrap();
        assert_eq!(v.tst.nonce.as_ref().unwrap().as_bytes(), &nonce);
    }
}

#[test]
fn rejects_unknown_policy_and_bad_requests() {
    let mut tsa = setup("reject", &ml_dsa_policies()).unwrap();
    let (resp, issued) = tsa.respond(&request(
        b"x",
        DigestAlg::Sha256,
        Some("0.1.2.99.9"),
        None,
        true,
    ));
    assert!(issued.is_none());
    assert_eq!(
        status_of(&resp),
        (status::REJECTION, vec![FailureInfo::UnacceptedPolicy])
    );

    let (resp, _) = tsa.respond(b"\x30\x03\x02\x01\x01");
    assert_eq!(
        status_of(&resp),
        (status::REJECTION, vec![FailureInfo::BadDataFormat])
    );
    // statusString に内部情報を含めない
    let r = TimeStampResp::from_der(&resp).unwrap();
    assert_eq!(
        r.status.status_string.unwrap(),
        vec!["malformed request".to_string()]
    );
}

/// 改ざんしたトークン、別の鍵で署名したトークンを拒否する
#[test]
fn detects_tampering_and_wrong_key() {
    let mut tsa = setup("tamper", &ml_dsa_policies()).unwrap();
    let req = request(b"data", DigestAlg::Sha512, None, Some(&[1]), true);
    let (resp, _) = tsa.respond(&req);
    verify::verify_response(&resp, None).unwrap();

    // 署名の末尾付近の 1 ビットを反転（SignerInfo は応答の最後にある）
    let mut bad = resp.clone();
    let n = bad.len();
    bad[n - 5] ^= 1;
    assert!(verify::verify_response(&bad, None).is_err());

    // TSTInfo の genTime の 1 文字を変える（messageDigest で検出）
    let mut bad = resp.clone();
    let pos = bad
        .windows(2)
        .position(|w| {
            w == [0x18, 0x13] || w == [0x18, 0x12] || w == [0x18, 0x11] || w == [0x18, 0x0f]
        })
        .unwrap();
    bad[pos + 3] ^= 1;
    assert!(verify::verify_response(&bad, None).is_err());

    // 信頼する証明書（--cert）に別の TSA の証明書を指定すると、署名者がその証明書ではないので拒否する。
    // 同じアルゴリズムの別の鍵で署名し直したトークンの拒否は tests/trust.rs（other_key_of_same_algorithm_is_rejected）
    let other =
        x509_cert::Certificate::from_der(&fs::read(pki("mldsa/tsa-87.der")).unwrap()).unwrap();
    let req = request(b"data", DigestAlg::Sha512, None, None, false);
    let (resp, _) = tsa.respond(&req);
    let e = verify::verify_response(&resp, Some(&other)).unwrap_err();
    assert!(format!("{e:#}").contains("指定した証明書"), "{e:#}");
}

/// 鍵と証明書が一致しない、EKU が不適切な証明書では起動しない
#[test]
fn refuses_mismatched_or_unsuitable_certs() {
    let mismatch = policy(P65, "ml-dsa-65", "mldsa/tsa-65.p8", "mldsa/tsa-87.der", &[]);
    let e = setup("mismatch", &mismatch).err().unwrap();
    assert!(format!("{e:#}").contains("一致しません"), "{e:#}");

    let noncrit = policy(
        P65,
        "ml-dsa-65",
        "mldsa/tsa-65.p8",
        "negative/tsa-eku-noncritical.der",
        &[],
    );
    let e = setup("noncrit", &noncrit).err().unwrap();
    assert!(format!("{e:#}").contains("クリティカル"), "{e:#}");

    let noeku = policy(
        P65,
        "ml-dsa-65",
        "mldsa/tsa-65.p8",
        "negative/tsa-no-eku.der",
        &[],
    );
    assert!(setup("noeku", &noeku).is_err());

    let wrong_alg = policy(P65, "ml-dsa-87", "mldsa/tsa-65.p8", "mldsa/tsa-65.der", &[]);
    assert!(setup("wrongalg", &wrong_alg).is_err());
}

#[cfg(feature = "slh-dsa")]
#[test]
fn issues_and_verifies_slh_dsa() {
    let pols = [
        ml_dsa_policies(),
        policy(
            PSLH,
            "slh-dsa-sha2-128s",
            "slhdsa/tsa-128s.p8",
            "slhdsa/tsa-128s.der",
            &[],
        ),
    ]
    .concat();
    let mut tsa = setup("slh", &pols).unwrap();
    let req = request(
        b"long-term",
        DigestAlg::Sha256,
        Some(PSLH),
        Some(&[7]),
        true,
    );
    let (resp, issued) = tsa.respond(&req);
    assert!(issued.is_some());
    let v = verify::verify_response(&resp, None).unwrap();
    assert_eq!(v.algorithm.name(), "SLH-DSA-SHA2-128s");
    // SHA2-128s の digestAlgorithm は SHA-256（RFC 9814）
    let r = TimeStampResp::from_der(&resp).unwrap();
    let sd: cms::signed_data::SignedData = r.time_stamp_token.unwrap().content.decode_as().unwrap();
    assert_eq!(
        sd.signer_infos.0.iter().next().unwrap().digest_alg.oid,
        pqctsa::oid::SHA256
    );
    verify::check_against_request(&v, &req).unwrap();
}

#[test]
fn test_pki_exists() {
    assert!(
        Path::new(&pki("mldsa/root.der")).exists(),
        "scripts/make-test-ca.sh を実行してください"
    );
}
