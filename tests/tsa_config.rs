//! TSA の起動（src/tsa.rs の `Tsa::from_config`）の設定の誤りと、TSA 証明書・連なりの検査の試験。
//! 発行の途中の失敗（採番の状態ファイルを書けない）が systemFailure の拒否になることも確かめる。
mod common;

use std::{fs, path::Path};

use common::{alg_id, cert_der, edit_cert, fresh_dir, pki, with_outer_sig_alg};
use der::{Any, Decode, Encode, asn1::ObjectIdentifier};
use pqctsa::{
    ErrorKind,
    asn1::{FailureInfo, TimeStampResp, status},
    config::Config,
    request::{QueryParams, build},
    serial::SerialAllocator,
    signer::{Algorithm, DigestAlg},
    tsa::{Tsa, check_chain, check_key_usage, check_timestamping_eku, check_tsa_cert},
};
use x509_cert::ext::pkix::ExtendedKeyUsage;

/// 設定ファイルを書く。`policies` は [[policy]] の中身（oid・algorithm・key・cert など）の並び
fn write_config(dir: &Path, tsa: &str, policies: &[String]) -> std::path::PathBuf {
    let mut text = format!(
        "[tsa]\n{tsa}\n[serial]\nstate_file = \"serial.state\"\nregistry_file = \"serial.registry\"\nreserve = 1\n"
    );
    for p in policies {
        text.push_str("[[policy]]\n");
        text.push_str(p);
        text.push('\n');
    }
    let path = dir.join("tsa.toml");
    fs::write(&path, text).unwrap();
    path
}

/// ML-DSA-65 の試験用の鍵と証明書のポリシー（`extra` を足す）
fn policy65(oid: &str, extra: &str) -> String {
    format!(
        "oid = \"{oid}\"\nalgorithm = \"ml-dsa-65\"\nkey = \"{}\"\ncert = \"{}\"\n{extra}",
        pki("mldsa/tsa-65.p8"),
        pki("mldsa/tsa-65.der"),
    )
}

/// 設定を読み、採番を初期化して TSA を作る
fn load(dir: &Path, tsa: &str, policies: &[String]) -> pqctsa::Result<Tsa> {
    let cfg = Config::load(&write_config(dir, tsa, policies)).unwrap();
    SerialAllocator::init(&cfg.serial.state_file, &cfg.serial.registry_file, 1, 1).unwrap();
    Tsa::from_config(&cfg)
}

fn assert_err(e: &pqctsa::Error, kind: ErrorKind, phrase: &str) {
    let text = format!("{e:#}");
    assert_eq!(e.kind(), kind, "{text}");
    assert!(text.contains(phrase), "「{phrase}」がありません: {text}");
}

fn load_err(name: &str, tsa: &str, policies: &[String]) -> pqctsa::Error {
    match load(&fresh_dir(name), tsa, policies) {
        Ok(_) => panic!("{name}: 起動できてしまいました"),
        Err(e) => e,
    }
}

const DEFAULT: &str = "default_policy = \"0.1.2.1.1\"";

/// 同じポリシー OID が 2 つあれば起動しない（Config）
#[test]
fn duplicate_policy_oid() {
    let p = policy65("0.1.2.1.1", "");
    let e = load_err("dup", DEFAULT, &[p.clone(), p]);
    assert_err(
        &e,
        ErrorKind::Config,
        "ポリシー OID が重複しています: 0.1.2.1.1",
    );
}

/// 既定のポリシーが policy にない、または OID の形式が不正なら起動しない（Config）
#[test]
fn default_policy_must_exist_and_parse() {
    let e = load_err(
        "nodefault",
        "default_policy = \"0.1.2.9.9\"",
        &[policy65("0.1.2.1.1", "")],
    );
    assert_err(
        &e,
        ErrorKind::Config,
        "既定のポリシー 0.1.2.9.9 が policy にありません",
    );
    let e = load_err(
        "badoid",
        "default_policy = \"not-an-oid\"",
        &[policy65("0.1.2.1.1", "")],
    );
    assert_err(&e, ErrorKind::Config, "OID の形式が不正です: not-an-oid");
}

/// 秘密鍵・証明書・中間 CA のファイルがない（Io）、または形式が不正（Config）なら起動しない
#[test]
fn unreadable_key_and_certificate_files() {
    let dir = fresh_dir("files");
    let garbage = dir
        .join("garbage.der")
        .display()
        .to_string()
        .replace('\\', "/");
    fs::write(&garbage, b"not a certificate").unwrap();
    let missing = dir
        .join("missing.der")
        .display()
        .to_string()
        .replace('\\', "/");

    let key_missing = format!(
        "oid = \"0.1.2.1.1\"\nalgorithm = \"ml-dsa-65\"\nkey = \"{missing}\"\ncert = \"{}\"\n",
        pki("mldsa/tsa-65.der")
    );
    let e = load_err("files-key", DEFAULT, &[key_missing]);
    assert_err(&e, ErrorKind::Io, "秘密鍵を読めません");

    let cert_garbage = format!(
        "oid = \"0.1.2.1.1\"\nalgorithm = \"ml-dsa-65\"\nkey = \"{}\"\ncert = \"{garbage}\"\n",
        pki("mldsa/tsa-65.p8")
    );
    let e = load_err("files-cert", DEFAULT, &[cert_garbage]);
    assert_err(&e, ErrorKind::Config, "証明書の形式が不正です");

    let e = load_err(
        "files-chain",
        DEFAULT,
        &[policy65("0.1.2.1.1", &format!("chain = [\"{garbage}\"]"))],
    );
    assert_err(&e, ErrorKind::Config, "証明書の形式が不正です");

    let e = load_err(
        "files-chain-missing",
        DEFAULT,
        &[policy65("0.1.2.1.1", &format!("chain = [\"{missing}\"]"))],
    );
    assert_err(&e, ErrorKind::Io, "証明書を読めません");
}

/// hsm_key のポリシーは、HSM を開いていなければ鍵の設定の誤り（Config）。
/// `from_config` は HSM を開こうとし、PKCS#11 モジュールがなければ失敗する
#[test]
fn hsm_key_without_an_open_hsm() {
    let dir = fresh_dir("hsm");
    let module = dir
        .join("no-such-pkcs11-module.dll")
        .display()
        .to_string()
        .replace('\\', "/");
    let text = format!(
        "[tsa]\n{DEFAULT}\n[serial]\nstate_file = \"serial.state\"\nregistry_file = \"serial.registry\"\n\
         [hsm]\nmodule = \"{module}\"\ntoken_label = \"none\"\n\
         [[policy]]\noid = \"0.1.2.1.1\"\nalgorithm = \"ml-dsa-65\"\nhsm_key = \"tsa\"\ncert = \"{}\"\n",
        pki("mldsa/tsa-65.der")
    );
    let path = dir.join("tsa.toml");
    fs::write(&path, text).unwrap();
    let cfg = Config::load(&path).unwrap();
    let Err(e) = Tsa::from_config_with_hsm(&cfg, None) else {
        panic!("HSM なしで起動できてしまいました");
    };
    assert_err(
        &e,
        ErrorKind::Config,
        "ポリシー 0.1.2.1.1 の鍵の設定が不正です",
    );
    let Err(e) = Tsa::from_config(&cfg) else {
        panic!("PKCS#11 モジュールなしで起動できてしまいました");
    };
    // 読み込みの失敗が OS の入出力の誤りとして返るか（Windows）、そうでないか（dlopen）で Io か Hsm になる
    let text = format!("{e:#}");
    assert!(
        matches!(e.kind(), ErrorKind::Io | ErrorKind::Hsm),
        "{:?}: {text}",
        e.kind()
    );
    assert!(
        text.contains("PKCS#11 モジュールを読み込めません"),
        "{text}"
    );
}

/// 採番の状態ファイルの 1 つの枠（`src/slot_file.rs` の形：説明の行 ‖ TOML ‖ チェックサム ‖ 空白で 512 バイト）
fn serial_slot(reserved_upto: u64) -> Vec<u8> {
    let body = format!("# 試験\ngeneration = 1\nnode_id = 1\nreserved_upto = {reserved_upto}\n");
    let check = hex::encode(aws_lc_rs::digest::digest(
        &aws_lc_rs::digest::SHA256,
        body.as_bytes(),
    ));
    let mut b = format!("{body}check = \"{check}\"\n").into_bytes();
    b.resize(511, b' ');
    b.push(b'\n');
    b
}

/// 採番に失敗すると（ここではカウンタを使い切った状態ファイル）、要求は systemFailure で拒否する（通番を出さない）
#[test]
fn serial_allocation_failure_is_a_system_failure() {
    let dir = fresh_dir("serialfail");
    let cfg = Config::load(&write_config(&dir, DEFAULT, &[policy65("0.1.2.1.1", "")])).unwrap();
    SerialAllocator::init(&cfg.serial.state_file, &cfg.serial.registry_file, 1, 1).unwrap();
    // 予約の上限が u64 の最大の状態ファイル：次の予約を作れない
    let slot = serial_slot(u64::MAX);
    fs::write(
        &cfg.serial.state_file,
        [slot.as_slice(), slot.as_slice()].concat(),
    )
    .unwrap();
    let mut tsa = Tsa::from_config(&cfg).unwrap();
    let req = build(&QueryParams {
        hash: DigestAlg::Sha512,
        hashed_message: DigestAlg::Sha512.digest(b"serial"),
        req_policy: None,
        nonce: false,
        cert_req: false,
    })
    .unwrap();
    for _ in 0..2 {
        let (resp, issued) = tsa.respond(&req);
        assert!(issued.is_none());
        let r = TimeStampResp::from_der(&resp).unwrap();
        assert_eq!(r.status.status, status::REJECTION);
        assert_eq!(
            FailureInfo::from_bit_string(r.status.fail_info.as_ref().unwrap()),
            vec![FailureInfo::SystemFailure]
        );
        assert_eq!(r.status.status_string.unwrap(), vec!["internal error"]);
    }
    // 予約の上限は使い切った値のまま（起動のときに予約の幅を書き足すことはあるが、上限は進めない）
    let after = fs::read(&cfg.serial.state_file).unwrap();
    assert_eq!(after.len(), 2 * slot.len());
    for half in after.chunks(slot.len()) {
        let text = String::from_utf8_lossy(half);
        assert!(
            text.contains(&format!("reserved_upto = {}\n", u64::MAX)),
            "{text}"
        );
    }
}

/// 連なりの検査：署名を検証できない、署名方式が発行者の鍵と違う、ルートの自己署名が壊れている
#[test]
fn check_chain_signature_errors() {
    let tsa = cert_der("mldsa/tsa-65.der");
    let inter = cert_der("mldsa/inter.der");
    let root = cert_der("mldsa/root.der");
    check_chain(&tsa, std::slice::from_ref(&inter), Some(&root)).unwrap();

    // TSA 証明書の中身を書き換えて、中間 CA の鍵で署名を検証できなくする
    let tampered = edit_cert(&tsa, |t| t.validity.not_before = t.validity.not_after);
    let e = check_chain(&tampered, std::slice::from_ref(&inter), None).unwrap_err();
    let text = format!("{e:#}");
    assert!(e.kind().is_verification_failure(), "{text}");
    assert!(text.contains("の署名を CN=Test Intermediate CA"), "{text}");
    assert!(text.contains("で検証できません"), "{text}");

    // 署名方式（ML-DSA-44）が発行者の鍵（ML-DSA-87）と違う
    let wrong_alg = with_outer_sig_alg(&tsa, Algorithm::MlDsa44.algorithm_identifier());
    let e = check_chain(&wrong_alg, std::slice::from_ref(&inter), None).unwrap_err();
    assert_err(
        &e,
        ErrorKind::Certificate,
        "署名のアルゴリズム（ML-DSA-44）が発行者の鍵と一致しません",
    );

    // ルートの自己署名が壊れている
    let bad_root = edit_cert(&root, |t| t.validity.not_before = t.validity.not_after);
    let e = check_chain(&tsa, std::slice::from_ref(&inter), Some(&bad_root)).unwrap_err();
    let text = format!("{e:#}");
    assert!(text.contains("の自己署名を検証できません"), "{text}");
}

/// pqctsa の知らない署名方式（RSA の CA など）の証明書は、名前の照合だけで通す
#[test]
fn check_chain_skips_unknown_signature_algorithms() {
    let tsa = with_outer_sig_alg(
        &cert_der("mldsa/tsa-65.der"),
        alg_id("1.2.840.113549.1.1.11"),
    );
    check_chain(&tsa, &[cert_der("mldsa/inter.der")], None).unwrap();
}

/// TSA 証明書の検査：公開鍵の parameters、秘密鍵との不一致、keyUsage がない、EKU に他の用途がある
#[test]
fn tsa_certificate_checks() {
    let tsa = cert_der("mldsa/tsa-65.der");
    let pk = tsa
        .tbs_certificate()
        .subject_public_key_info()
        .subject_public_key
        .raw_bytes()
        .to_vec();
    check_tsa_cert(&tsa, Algorithm::MlDsa65, &pk).unwrap();

    let with_params = edit_cert(&tsa, |t| {
        t.subject_public_key_info.algorithm.parameters = Some(Any::from_der(&[5, 0]).unwrap());
    });
    let e = check_tsa_cert(&with_params, Algorithm::MlDsa65, &pk).unwrap_err();
    assert_err(
        &e,
        ErrorKind::Certificate,
        "証明書の公開鍵のアルゴリズムに parameters があります",
    );

    let e = check_tsa_cert(&tsa, Algorithm::MlDsa65, &pk[1..]).unwrap_err();
    assert_err(
        &e,
        ErrorKind::Certificate,
        "秘密鍵と証明書の公開鍵が一致しません",
    );

    let ku_oid: ObjectIdentifier = "2.5.29.15".parse().unwrap();
    let no_ku = edit_cert(&tsa, |t| t.extensions.retain(|e| e.extn_id != ku_oid));
    let e = check_key_usage(&no_ku).unwrap_err();
    assert_err(&e, ErrorKind::Certificate, "鍵用途（keyUsage）がありません");
    let e = check_tsa_cert(&no_ku, Algorithm::MlDsa65, &pk).unwrap_err();
    assert_err(&e, ErrorKind::Certificate, "鍵用途（keyUsage）がありません");

    let eku_oid: ObjectIdentifier = "2.5.29.37".parse().unwrap();
    let two = ExtendedKeyUsage(vec![
        pqctsa::oid::KP_TIME_STAMPING,
        "1.3.6.1.5.5.7.3.1".parse().unwrap(),
    ]);
    let eku_two = edit_cert(&tsa, |t| {
        for e in &mut t.extensions {
            if e.extn_id == eku_oid {
                e.extn_value = der::asn1::OctetString::new(two.to_der().unwrap()).unwrap();
            }
        }
    });
    let e = check_timestamping_eku(&eku_two).unwrap_err();
    assert_err(
        &e,
        ErrorKind::Certificate,
        "拡張鍵用途が timeStamping だけではありません",
    );
}
