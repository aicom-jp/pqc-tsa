//! 設定ファイル（src/config.rs）・採番（src/serial.rs）・genTime の復号（src/gentime.rs）・
//! 要求の検査（src/request.rs）の、ほかの試験で通らない誤りの経路の試験。
mod common;

use std::{fs, path::Path};

use common::{fresh_dir, pki};
use der::{Any, Decode, Encode, asn1::OctetString};
use pqctsa::{
    ErrorKind,
    asn1::{FailureInfo, MessageImprint, TimeStampReq},
    config::Config,
    gentime::GenTime,
    request,
    serial::SerialAllocator,
    signer::DigestAlg,
};

fn assert_err(e: &pqctsa::Error, kind: ErrorKind, phrase: &str) {
    let text = format!("{e:#}");
    assert_eq!(e.kind(), kind, "{text}");
    assert!(text.contains(phrase), "「{phrase}」がありません: {text}");
}

/// `body`（[tsa] と [serial] の後ろ）を足した設定ファイルを読む
fn load(dir: &Path, serial: &str, body: &str) -> pqctsa::Result<Config> {
    let text = format!(
        "[tsa]\ndefault_policy = \"0.1.2.1.1\"\n[serial]\nstate_file = \"s\"\nregistry_file = \"r\"\n{serial}\n{body}"
    );
    let path = dir.join("tsa.toml");
    fs::write(&path, text).unwrap();
    Config::load(&path)
}

fn policy(key_line: &str) -> String {
    format!(
        "[[policy]]\noid = \"0.1.2.1.1\"\nalgorithm = \"ml-dsa-65\"\n{key_line}\ncert = \"{}\"\n",
        pki("mldsa/tsa-65.der")
    )
}

/// 設定の組み合わせの誤り（key と hsm_key・[hsm] がない・ポリシーがない・reserve が 0）は Config
#[test]
fn config_combination_errors() {
    let dir = fresh_dir("cfg");
    let key = format!("key = \"{}\"", pki("mldsa/tsa-65.p8"));
    let hsm = "[hsm]\nmodule = \"pkcs11.dll\"\ntoken_label = \"t\"\n";
    let cases = [
        (
            String::new(),
            format!("{hsm}{}", policy(&format!("{key}\nhsm_key = \"k\""))),
            "key と hsm_key のどちらか一方を書いてください",
        ),
        (
            String::new(),
            policy(""),
            "key と hsm_key のどちらか一方を書いてください",
        ),
        (
            String::new(),
            policy("hsm_key = \"k\""),
            "hsm_key を使っていますが [hsm] がありません",
        ),
        (
            "reserve = 0".to_string(),
            policy(&key),
            "serial.reserve は 1 以上にしてください",
        ),
    ];
    for (serial, body, phrase) in cases {
        let e = load(&dir, &serial, &body).unwrap_err();
        assert_err(&e, ErrorKind::Config, phrase);
    }
    // ポリシーの並びが空（policy は表より前に書く）
    let path = dir.join("empty.toml");
    fs::write(
        &path,
        "policy = []\n[tsa]\ndefault_policy = \"0.1.2.1.1\"\n[serial]\nstate_file = \"s\"\nregistry_file = \"r\"\n",
    )
    .unwrap();
    let e = Config::load(&path).unwrap_err();
    assert_err(&e, ErrorKind::Config, "ポリシーが 1 つもありません");
}

/// [hsm] の module は、区切りを含むときだけ設定ファイルの場所からのパスに直す（名前だけなら検索パスに任せる）
#[test]
fn hsm_module_path_is_fixed_only_with_separators() {
    let dir = fresh_dir("cfg-hsm");
    let body = |module: &str| {
        format!(
            "[hsm]\nmodule = \"{module}\"\ntoken_label = \"t\"\n{}",
            policy("hsm_key = \"k\"")
        )
    };
    let cfg = load(&dir, "", &body("softhsm2.dll")).unwrap();
    assert_eq!(cfg.hsm.unwrap().module, Path::new("softhsm2.dll"));
    let cfg = load(&dir, "", &body("lib/softhsm2.dll")).unwrap();
    assert_eq!(cfg.hsm.unwrap().module, dir.join("lib/softhsm2.dll"));
}

/// 採番の状態ファイルの組が登録ファイルにない、登録ファイルの形式が不正なら開かない（Serial）
#[test]
fn serial_registry_errors() {
    let dir = fresh_dir("serial-reg");
    let (state, reg) = (dir.join("serial.state"), dir.join("serial.registry"));
    SerialAllocator::init(&state, &reg, 1, 1).unwrap();
    let s = SerialAllocator::open(&state, &reg, 5).unwrap();
    assert_eq!((s.state().node_id, s.state().generation), (1, 1));
    drop(s);

    fs::write(&reg, "2 1\n").unwrap();
    let Err(e) = SerialAllocator::open(&state, &reg, 5) else {
        panic!("登録されていない組で開けてしまいました");
    };
    assert_err(
        &e,
        ErrorKind::Serial,
        "ノード番号 1 と世代 1 が登録されていません",
    );

    fs::write(&reg, "1 one\n").unwrap();
    let Err(e) = SerialAllocator::open(&state, &reg, 5) else {
        panic!("壊れた登録ファイルで開けてしまいました");
    };
    assert_err(&e, ErrorKind::Serial, "登録ファイルの形式が不正です: 1 one");
}

/// 初期化の誤り：世代が登録済みの世代以下、フォルダを作れない、ロックファイルを開けない
#[test]
fn serial_init_errors() {
    let dir = fresh_dir("serial-init");
    let reg = dir.join("serial.registry");
    fs::write(&reg, "1 5\n").unwrap();
    let e = SerialAllocator::init(&dir.join("a.state"), &reg, 1, 3).unwrap_err();
    assert_err(
        &e,
        ErrorKind::Serial,
        "ノード番号 1 の世代は 5 より大きくしてください",
    );

    // 状態ファイルのフォルダの場所にファイルがある
    let file = dir.join("plain-file");
    fs::write(&file, b"x").unwrap();
    let e = SerialAllocator::init(&file.join("sub").join("s.state"), &reg, 2, 1).unwrap_err();
    assert_err(&e, ErrorKind::Io, "フォルダを作れません");

    // ロックファイルの場所にフォルダがある
    let state = dir.join("b.state");
    fs::create_dir_all(dir.join("b.state.lock")).unwrap();
    let e = SerialAllocator::init(&state, &reg, 3, 1).unwrap_err();
    assert_err(&e, ErrorKind::Io, "ロックファイルを開けません");
}

/// genTime（GeneralizedTime）として不正なもの：長さ・数字でない・暦にない日付と時刻
#[test]
fn malformed_gen_times() {
    let enc = |s: &str| {
        let mut v = vec![0x18, u8::try_from(s.len()).unwrap()];
        v.extend_from_slice(s.as_bytes());
        v
    };
    assert!(GenTime::from_der(&enc("20261216000000.123Z")).is_ok());
    for bad in [
        "2026121600Z",        // 短すぎる
        "2026121600000aZ",    // 数字でない
        "202612160000001Z",   // 秒の後に余分な桁
        "20261332000000Z",    // 13 月
        "20261231250000Z",    // 25 時
        "20261231000000.Z",   // 小数部が空
        "20261231000000.10Z", // 小数部の末尾が 0
    ] {
        assert!(GenTime::from_der(&enc(bad)).is_err(), "{bad}");
    }
}

/// messageImprint のハッシュの parameters は省略か NULL だけ。それ以外は badAlg で拒否する
#[test]
fn hash_parameters_other_than_null_are_rejected() {
    let req = |params: Option<Any>| {
        let mut alg = DigestAlg::Sha512.algorithm_identifier();
        alg.parameters = params;
        TimeStampReq {
            version: der::asn1::Int::new(&[1]).unwrap(),
            message_imprint: MessageImprint {
                hash_algorithm: alg,
                hashed_message: OctetString::new(DigestAlg::Sha512.digest(b"x")).unwrap(),
            },
            req_policy: None,
            nonce: None,
            cert_req: None,
            extensions: None,
        }
        .to_der()
        .unwrap()
    };
    assert!(request::parse(&req(None)).is_ok());
    assert!(request::parse(&req(Some(Any::from_der(&[5, 0]).unwrap()))).is_ok());
    for bad in [&[0x04, 0x00][..], &[0x05, 0x01, 0x00]] {
        let Err(r) = request::parse(&req(Some(Any::from_der(bad).unwrap()))) else {
            panic!("parameters {bad:?} を受け付けてしまいました");
        };
        assert_eq!(r.fail, FailureInfo::BadAlg);
        assert_eq!(r.message, "hash algorithm not supported");
    }
}
