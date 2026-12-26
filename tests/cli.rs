//! CLI（`pqctsa`）を利用者と同じように動かす試験。サブコマンドごとのオプション、誤りの文、終了コード
//! （0 成功、1 失敗、2 拒否、3 検証の不合格、64 引数の誤り。README の「終了コード」）を確かめる。
mod common;

use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::TcpStream,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    time::Duration,
};

use common::pki;
use der::{Decode, DecodePem};
use pqctsa::{
    request::{self, QueryParams},
    signer::DigestAlg,
    verify,
};
use x509_cert::Certificate;

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_pqctsa"))
}

fn samples(p: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("samples")
        .join(p)
}

fn tmp(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("pqctsa-cli-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// コマンドを実行し、（終了コード、標準出力、標準エラー）を返す
fn run(c: &mut Command) -> (i32, Vec<u8>, String) {
    let Output {
        status,
        stdout,
        stderr,
    } = c.output().unwrap();
    let err = String::from_utf8_lossy(&stderr).into_owned();
    let code = status
        .code()
        .unwrap_or_else(|| panic!("{c:?} が終了コードなしで終わりました\nstderr: {err}"));
    (code, stdout, err)
}

/// 終了コードが `want` であることを確かめ、（標準出力の文、標準エラー）を返す
fn expect(want: i32, c: &mut Command) -> (String, String) {
    let (code, out, err) = run(c);
    let out = String::from_utf8_lossy(&out).into_owned();
    assert_eq!(
        code, want,
        "{c:?} の終了コード\nstdout: {out}\nstderr: {err}"
    );
    (out, err)
}

/// ML-DSA-65 の TSA の設定（中間 CA の証明書と TSA 名を入れる）を書き、採番を初期化する
fn config(name: &str, extra: &str) -> PathBuf {
    config_with(name, true, extra)
}

/// `config` と同じ。TSA 名（tsa_name）を入れるかを選ぶ
fn config_with(name: &str, tsa_name: bool, extra: &str) -> PathBuf {
    let dir = tmp(name);
    let text = format!(
        "[tsa]\ndefault_policy = \"0.1.2.1.1\"\n[serial]\nstate_file = \"serial.state\"\nregistry_file = \"serial.registry\"\nreserve = 3\n\
         [[policy]]\noid = \"0.1.2.1.1\"\nalgorithm = \"ml-dsa-65\"\nkey = \"{}\"\ncert = \"{}\"\nchain = [\"{}\"]\ntsa_name = {tsa_name}\n{extra}",
        pki("mldsa/tsa-65.p8"),
        pki("mldsa/tsa-65.der"),
        pki("mldsa/inter.der")
    );
    let path = dir.join("tsa.toml");
    fs::write(&path, text).unwrap();
    let (out, _) = expect(
        0,
        bin().args(["serial-init", "--config"]).arg(&path).args([
            "--node-id",
            "1",
            "--generation",
            "1",
        ]),
    );
    assert!(
        out.contains("採番を初期化しました（ノード番号 1、世代 1）"),
        "{out}"
    );
    path
}

/// `data` の要求を作り（`opts` は query の追加のオプション）、`reply` で発行して応答のパスを返す
fn issue(cfg: &Path, name: &str, opts: &[&str]) -> PathBuf {
    let dir = cfg.parent().unwrap();
    let data = dir.join("data.txt");
    fs::write(&data, b"hello").unwrap();
    let tsq = dir.join(format!("{name}.tsq"));
    let tsr = dir.join(format!("{name}.tsr"));
    expect(
        0,
        bin()
            .args(["query", "-data"])
            .arg(&data)
            .args(opts)
            .arg("-out")
            .arg(&tsq),
    );
    let (out, err) = expect(
        0,
        bin()
            .args(["reply", "-config"])
            .arg(cfg)
            .arg("-queryfile")
            .arg(&tsq)
            .arg("-out")
            .arg(&tsr),
    );
    assert!(out.is_empty(), "-out のとき標準出力には何も出さない: {out}");
    assert!(err.contains("発行しました: 通番 0x"), "{err}");
    assert!(err.contains("ML-DSA-65"), "{err}");
    tsr
}

/// 採番の状態ファイルの片方の枠が読めないときは、注意を表示し、1 回分の予約を飛ばして発行を続ける
#[test]
fn torn_serial_slot_warns_and_skips() {
    let cfg = config("torn-serial-slot", "");
    let dir = cfg.parent().unwrap();
    let data = dir.join("data.txt");
    fs::write(&data, b"hello").unwrap();
    let tsq = dir.join("q.tsq");
    expect(
        0,
        bin()
            .args(["query", "-data"])
            .arg(&data)
            .arg("-out")
            .arg(&tsq),
    );
    let reply = |name: &str| {
        let (_, err) = expect(
            0,
            bin()
                .args(["reply", "-config"])
                .arg(&cfg)
                .arg("-queryfile")
                .arg(&tsq)
                .arg("-out")
                .arg(dir.join(name)),
        );
        err
    };
    let err = reply("1.tsr");
    assert!(
        !err.contains("注意"),
        "両方の枠が読めるときは注意を出さない: {err}"
    );
    // 1 つ目の枠を壊す（チェックサムが合わなくなる）
    let state = dir.join("serial.state");
    let mut bytes = fs::read(&state).unwrap();
    for b in &mut bytes[..16] {
        *b ^= 0xff;
    }
    fs::write(&state, &bytes).unwrap();
    let err = reply("2.tsr");
    assert!(
        err.contains("注意：採番の状態ファイルの 2 つの枠の片方が読めません")
            && err.contains("1 回分の予約を飛ばして続けます"),
        "{err}"
    );
    // 起動のときに壊れた枠を書き直すので、次は注意が出ない
    let err = reply("3.tsr");
    assert!(
        !err.contains("注意"),
        "書き直した後は両方の枠が読める: {err}"
    );
}

// ---------------------------------------------------------------------------
// query
// ---------------------------------------------------------------------------

/// ハッシュのフラグごとに、要求の messageImprint のハッシュが変わる。2 つ同時は引数の誤り
#[test]
fn query_hash_flags() {
    let data = samples("data.txt");
    for (flag, name) in [
        ("-sha256", "SHA-256"),
        ("-sha384", "SHA-384"),
        ("-sha512", "SHA-512"),
        ("-sha3-256", "SHA3-256"),
        ("-sha3-384", "SHA3-384"),
        ("-sha3-512", "SHA3-512"),
        ("-shake128", "SHAKE128"),
        ("-shake256", "SHAKE256"),
    ] {
        let (out, _) = expect(
            0,
            bin()
                .args(["query", "-data"])
                .arg(&data)
                .args([flag, "-text"]),
        );
        assert!(out.contains(&format!("Hash Algorithm: {name}\n")), "{out}");
    }
    // 既定は SHA-512
    let (out, _) = expect(0, bin().args(["query", "-data"]).arg(&data).arg("-text"));
    assert!(out.contains("Hash Algorithm: SHA-512\n"), "{out}");
    let (_, err) = expect(
        64,
        bin()
            .args(["query", "-data"])
            .arg(&data)
            .args(["-sha256", "-sha384"]),
    );
    assert!(err.contains("cannot be used with"), "{err}");
}

/// 標準出力に出した要求（DER）は、-out に書いたものと同じ形で、-in で読み戻せる
#[test]
fn query_der_to_stdout_and_back() {
    let dir = tmp("query-der");
    let (code, der, _) = run(bin()
        .args(["query", "-data"])
        .arg(samples("data.txt"))
        .args(["-no_nonce", "-tspolicy", "0.1.2.1.2"]));
    assert_eq!(code, 0);
    assert_eq!(der[0], 0x30, "DER の SEQUENCE ではありません");
    let tsq = dir.join("q.tsq");
    fs::write(&tsq, &der).unwrap();
    let (out, _) = expect(0, bin().args(["query", "-in"]).arg(&tsq).arg("-text"));
    assert!(out.contains("Policy OID: 0.1.2.1.2"), "{out}");
    assert!(out.contains("Nonce: unspecified"), "{out}");
    // -text を -out に書く
    let txt = dir.join("q.txt");
    expect(
        0,
        bin()
            .args(["query", "-in"])
            .arg(&tsq)
            .arg("-text")
            .arg("-out")
            .arg(&txt),
    );
    assert_eq!(fs::read_to_string(&txt).unwrap(), out);
}

/// query の誤り：データもハッシュ値もない、OID が不正、ファイルがない、16 進でない、組み合わせの誤り
#[test]
fn query_errors() {
    let dir = tmp("query-errors");
    let (_, err) = expect(1, bin().arg("query"));
    assert!(
        err.contains("--data か --digest のどちらかを指定してください"),
        "{err}"
    );
    let (_, err) = expect(
        1,
        bin()
            .args(["query", "-data"])
            .arg(samples("data.txt"))
            .args(["-tspolicy", "not.an.oid"]),
    );
    assert!(err.contains("OID の形式が不正です: not.an.oid"), "{err}");
    let (_, err) = expect(1, bin().args(["query", "-data"]).arg(dir.join("none.txt")));
    assert!(err.contains("データを読めません"), "{err}");
    let (_, err) = expect(
        1,
        bin()
            .args(["query", "-in"])
            .arg(dir.join("none.tsq"))
            .arg("-text"),
    );
    assert!(err.contains("要求を読めません"), "{err}");
    let (_, err) = expect(1, bin().args(["query", "-digest", "xyz"]));
    assert!(err.contains("ハッシュ値は 16 進で書いてください"), "{err}");
    // -data と -digest は一緒に使えない
    expect(
        64,
        bin()
            .args(["query", "-data"])
            .arg(samples("data.txt"))
            .args(["-digest", "00"]),
    );
    // 書けない出力先
    let (_, err) = expect(
        1,
        bin()
            .args(["query", "-digest", &"00".repeat(64), "-out"])
            .arg(dir.join("no/such/dir/q.tsq")),
    );
    assert!(err.contains("書けません"), "{err}");
}

// ---------------------------------------------------------------------------
// reply・stamp
// ---------------------------------------------------------------------------

/// reply -in：既存の応答をそのまま・文で・トークンだけで出す
#[test]
fn reply_in_prints_text_der_and_token() {
    let dir = tmp("reply-in");
    let tsr = samples("ml-dsa-65.tsr");
    let resp = fs::read(&tsr).unwrap();

    let (code, out, _) = run(bin().args(["reply", "-in"]).arg(&tsr));
    assert_eq!(code, 0);
    assert_eq!(out, resp, "-in だけなら応答をそのまま出す");

    let (text, _) = expect(0, bin().args(["reply", "-in"]).arg(&tsr).arg("-text"));
    assert!(text.contains("Status: Granted."), "{text}");
    assert!(text.contains("Policy OID: 0.1.2.1.1"), "{text}");

    // -token_out：トークン（ContentInfo）だけを出す。certs はトークンだけのファイルも読める
    let tst = dir.join("token.tst");
    expect(
        0,
        bin()
            .args(["reply", "-in"])
            .arg(&tsr)
            .arg("-token_out")
            .arg("-out")
            .arg(&tst),
    );
    let token = fs::read(&tst).unwrap();
    assert!(token.len() < resp.len());
    let r = pqctsa::asn1::TimeStampResp::from_der(&resp).unwrap();
    assert_eq!(
        der::Encode::to_der(&r.time_stamp_token.unwrap()).unwrap(),
        token
    );
    let (_, err) = expect(0, bin().args(["certs", "-in"]).arg(&tst));
    assert!(err.contains("（署名者＝TSA 証明書）"), "{err}");
    // 別名の --token-out も同じ
    let (code, out, _) = run(bin().args(["reply", "-in"]).arg(&tsr).arg("--token-out"));
    assert_eq!(code, 0);
    assert_eq!(out, token);
}

/// トークン（.tst）だけのファイルを読む：形で見分ける。-token_in（openssl と同じ）を付けても同じ。
/// -token_in で応答を渡すと誤り（verify は 3、reply・certs は 1）
#[test]
fn token_only_input() {
    let dir = tmp("token-in");
    let tsr = samples("ml-dsa-65.tsr");
    let tst = dir.join("token.tst");
    expect(
        0,
        bin()
            .args(["reply", "-in"])
            .arg(&tsr)
            .arg("-token_out")
            .arg("-out")
            .arg(&tst),
    );
    let verify = |input: &Path, token_in: bool| {
        let mut c = bin();
        c.args(["verify", "-in"])
            .arg(input)
            .arg("-queryfile")
            .arg(samples("ml-dsa-65.tsq"))
            .arg("-data")
            .arg(samples("data.txt"))
            .arg("-CAfile")
            .arg(samples("pki/mldsa-root.pem"))
            .arg("-untrusted")
            .arg(samples("pki/mldsa-inter.pem"));
        if token_in {
            c.arg("-token_in");
        }
        c
    };
    for token_in in [false, true] {
        let (out, _) = expect(0, &mut verify(&tst, token_in));
        assert!(out.starts_with("検証に成功しました"), "{out}");
        assert!(out.contains("署名アルゴリズム: ML-DSA-65"), "{out}");
    }
    let (_, err) = expect(3, &mut verify(&tsr, true));
    assert!(
        err.contains("トークン（TimeStampToken）の形式が不正です"),
        "{err}"
    );

    // reply -text：トークンには状態（Status）がないので TST info だけ
    let (resp_text, _) = expect(0, bin().args(["reply", "-in"]).arg(&tsr).arg("-text"));
    for extra in [&[][..], &["-token_in"][..]] {
        let (text, _) = expect(
            0,
            bin()
                .args(["reply", "-in"])
                .arg(&tst)
                .arg("-text")
                .args(extra),
        );
        assert!(text.starts_with("TST info:"), "{text}");
        assert!(!text.contains("Status"), "{text}");
        assert!(resp_text.ends_with(&text), "{resp_text}\n---\n{text}");
    }
    // reply -token_out：トークンはそのまま出す
    let (code, out, _) = run(bin()
        .args(["reply", "-in"])
        .arg(&tst)
        .args(["-token_in", "-token_out"]));
    assert_eq!(code, 0);
    assert_eq!(out, fs::read(&tst).unwrap());
    let (_, err) = expect(
        1,
        bin()
            .args(["reply", "-in"])
            .arg(&tsr)
            .args(["-token_in", "-text"]),
    );
    assert!(
        err.contains("トークン（TimeStampToken）の形式が不正です"),
        "{err}"
    );
    // -token_in は -in と一緒に使う
    expect(
        64,
        bin()
            .args(["reply", "-queryfile"])
            .arg(samples("ml-dsa-65.tsq"))
            .args(["-config", "x.toml", "-token_in"]),
    );

    // certs -token_in
    let (_, err) = expect(0, bin().args(["certs", "-in"]).arg(&tst).arg("-token_in"));
    assert!(err.contains("（署名者＝TSA 証明書）"), "{err}");
    expect(1, bin().args(["certs", "-in"]).arg(&tsr).arg("-token_in"));
}

/// reply の誤り：組み合わせの誤りは 64、読めない・トークンのない応答は 1
#[test]
fn reply_errors() {
    let dir = tmp("reply-errors");
    // 何も指定しない、-text と -token_out、-queryfile だけ
    expect(64, bin().arg("reply"));
    expect(
        64,
        bin()
            .args(["reply", "-in"])
            .arg(samples("ml-dsa-65.tsr"))
            .args(["-text", "-token_out"]),
    );
    expect(
        64,
        bin()
            .args(["reply", "-queryfile"])
            .arg(samples("ml-dsa-65.tsq")),
    );
    let (_, err) = expect(1, bin().args(["reply", "-in"]).arg(dir.join("none.tsr")));
    assert!(err.contains("応答を読めません"), "{err}");
    let bad = dir.join("bad.tsr");
    fs::write(&bad, b"not a response").unwrap();
    let (_, err) = expect(1, bin().args(["reply", "-in"]).arg(&bad).arg("-token_out"));
    assert!(
        err.contains("応答（TimeStampResp）でもトークン（TimeStampToken）でもありません"),
        "{err}"
    );
    // 要求のファイルがない
    let cfg = config("reply-noquery", "");
    let (_, err) = expect(
        1,
        bin()
            .args(["reply", "-config"])
            .arg(&cfg)
            .arg("-queryfile")
            .arg(dir.join("none.tsq")),
    );
    assert!(err.contains("要求を読めません"), "{err}");
}

/// 拒否：reply は拒否の応答を書いて 2。拒否の応答からトークンは取り出せない（1）
#[test]
fn reply_rejected_and_token_out_of_rejection() {
    let cfg = config("reply-rejected", "");
    let dir = cfg.parent().unwrap();
    let tsq = dir.join("ng.tsq");
    expect(
        0,
        bin()
            .args(["query", "-data"])
            .arg(samples("data.txt"))
            .args(["-tspolicy", "1.2.3.4.5", "-out"])
            .arg(&tsq),
    );
    // -out を省くと応答は標準出力に出て、拒否したことは標準エラーに出る
    let (code, resp, err) = run(bin()
        .args(["reply", "-config"])
        .arg(&cfg)
        .arg("-queryfile")
        .arg(&tsq));
    assert_eq!(code, 2, "{err}");
    assert!(
        err.contains("要求を拒否しました（応答を書きました）"),
        "{err}"
    );
    let tsr = dir.join("ng.tsr");
    fs::write(&tsr, &resp).unwrap();
    let (text, _) = expect(0, bin().args(["reply", "-in"]).arg(&tsr).arg("-text"));
    assert!(text.contains("Status: Rejected."), "{text}");
    let (_, err) = expect(1, bin().args(["reply", "-in"]).arg(&tsr).arg("-token_out"));
    assert!(err.contains("応答にトークンがありません"), "{err}");
    // certs も拒否の応答は読めない
    let (_, err) = expect(1, bin().args(["certs", "-in"]).arg(&tsr));
    assert!(err.contains("トークンがありません"), "{err}");
}

/// reply -queryfile で発行した応答を、そのまま -text・-token_out で出せる
#[test]
fn reply_issue_with_text_and_token_out() {
    let cfg = config("reply-issue", "");
    let dir = cfg.parent().unwrap();
    let tsq = dir.join("q.tsq");
    expect(
        0,
        bin()
            .args(["query", "-data"])
            .arg(samples("data.txt"))
            .args(["-cert", "-out"])
            .arg(&tsq),
    );
    let (text, err) = expect(
        0,
        bin()
            .args(["reply", "-config"])
            .arg(&cfg)
            .arg("-queryfile")
            .arg(&tsq)
            .arg("-text"),
    );
    assert!(text.contains("Status: Granted."), "{text}");
    assert!(text.contains("TSA: DirName:"), "{text}");
    assert!(err.contains("発行しました"), "{err}");
    let (code, token, _) = run(bin()
        .args(["reply", "-config"])
        .arg(&cfg)
        .arg("-queryfile")
        .arg(&tsq)
        .arg("-token_out"));
    assert_eq!(code, 0);
    assert_eq!(token[0], 0x30);
    assert!(pqctsa::asn1::TimeStampResp::from_der(&token).is_err());
}

/// 旧名の stamp：発行すると標準出力に通番などを出す。誤りは 1
#[test]
fn stamp_issues_and_reports() {
    let cfg = config("stamp", "");
    let dir = cfg.parent().unwrap();
    let tsr = dir.join("s.tsr");
    let (out, _) = expect(
        0,
        bin()
            .args(["stamp", "--config"])
            .arg(&cfg)
            .arg("--in")
            .arg(samples("ml-dsa-65.tsq"))
            .arg("--out")
            .arg(&tsr),
    );
    assert!(out.contains("発行しました: 通番 0x"), "{out}");
    assert!(out.contains("ポリシー 0.1.2.1.1"), "{out}");
    let v = verify::verify_response(&fs::read(&tsr).unwrap(), None).unwrap();
    verify::check_against_data(&v, &fs::read(samples("data.txt")).unwrap()).unwrap();

    let (_, err) = expect(
        1,
        bin()
            .args(["stamp", "--config"])
            .arg(&cfg)
            .arg("--in")
            .arg(dir.join("none.tsq"))
            .arg("--out")
            .arg(&tsr),
    );
    assert!(err.contains("要求を読めません"), "{err}");
    let (_, err) = expect(
        1,
        bin()
            .args(["stamp", "--config"])
            .arg(&cfg)
            .arg("--in")
            .arg(samples("ml-dsa-65.tsq"))
            .arg("--out")
            .arg(dir.join("no/such/dir/s.tsr")),
    );
    assert!(err.contains("応答を書けません"), "{err}");
    // 設定にないポリシー（0.1.2.1.2）を求める要求は拒否して 2。拒否の応答は書く
    let ng = dir.join("ng.tsr");
    let (out, _) = expect(
        2,
        bin()
            .args(["stamp", "--config"])
            .arg(&cfg)
            .arg("--in")
            .arg(samples("ml-dsa-87.tsq"))
            .arg("--out")
            .arg(&ng),
    );
    assert!(
        out.contains("要求を拒否しました（応答を書きました）"),
        "{out}"
    );
    let (text, _) = expect(0, bin().args(["reply", "-in"]).arg(&ng).arg("-text"));
    assert!(text.contains("Status: Rejected."), "{text}");
    // --out は必須
    expect(
        64,
        bin()
            .args(["stamp", "--config"])
            .arg(&cfg)
            .arg("--in")
            .arg(samples("ml-dsa-65.tsq")),
    );
}

// ---------------------------------------------------------------------------
// certs
// ---------------------------------------------------------------------------

/// certs：既定は全部を PEM で、-signer は TSA 証明書だけ、-signer -der は DER で出す
#[test]
fn certs_options() {
    let cfg = config("certs", "");
    let tsr = issue(&cfg, "with-cert", &["-cert"]);
    let dir = cfg.parent().unwrap();
    let tsa_der = fs::read(pki("mldsa/tsa-65.der")).unwrap();
    let inter_der = fs::read(pki("mldsa/inter.der")).unwrap();

    // 既定：TSA 証明書と中間 CA の 2 枚を PEM で
    let (pem, err) = expect(0, bin().args(["certs", "-in"]).arg(&tsr));
    let certs = Certificate::load_pem_chain(pem.as_bytes()).unwrap();
    assert_eq!(certs.len(), 2, "{pem}");
    let ders: Vec<Vec<u8>> = certs
        .iter()
        .map(|c| der::Encode::to_der(c).unwrap())
        .collect();
    assert!(ders.contains(&tsa_der) && ders.contains(&inter_der));
    assert!(err.contains("証明書 2 枚を出しました"), "{err}");
    assert!(
        err.contains("subject: CN=Test TSA ML-DSA-65,O=PQC TSA Test（署名者＝TSA 証明書）"),
        "{err}"
    );
    // 中間 CA には印を付けない
    let marked = err.lines().filter(|l| l.contains("（署名者")).count();
    assert_eq!(marked, 1, "{err}");

    // -signer：TSA 証明書だけ
    let (pem, err) = expect(0, bin().args(["certs", "-in"]).arg(&tsr).arg("-signer"));
    let c = Certificate::from_pem(pem.as_bytes()).unwrap();
    assert_eq!(der::Encode::to_der(&c).unwrap(), tsa_der);
    assert!(err.contains("証明書 1 枚を出しました"), "{err}");

    // -signer -der -out：DER のファイル
    let out = dir.join("tsa.der");
    expect(
        0,
        bin()
            .args(["certs", "-in"])
            .arg(&tsr)
            .args(["-signer", "-der", "-out"])
            .arg(&out),
    );
    assert_eq!(fs::read(&out).unwrap(), tsa_der);

    // -der だけは引数の誤り（DER には 1 枚しか入らない）
    expect(64, bin().args(["certs", "-in"]).arg(&tsr).arg("-der"));
    // -in は必須
    expect(64, bin().arg("certs"));
}

/// certs の誤り：証明書のないトークン、読めないファイル
#[test]
fn certs_errors() {
    let cfg = config("certs-errors", "");
    let dir = cfg.parent().unwrap();
    // certReq なしの要求の応答には証明書が入らない
    let tsr = issue(&cfg, "no-cert", &[]);
    for opts in [&[][..], &["-signer"][..]] {
        let (_, err) = expect(1, bin().args(["certs", "-in"]).arg(&tsr).args(opts));
        assert!(err.contains("トークンに証明書が入っていません"), "{err}");
        assert!(err.contains("query の --cert"), "{err}");
    }
    let (_, err) = expect(1, bin().args(["certs", "-in"]).arg(dir.join("none.tsr")));
    assert!(err.contains("ファイルを読めません"), "{err}");
    let bad = dir.join("bad.tsr");
    fs::write(&bad, b"garbage").unwrap();
    expect(1, bin().args(["certs", "-in"]).arg(&bad));
}

// ---------------------------------------------------------------------------
// serial-init・cbom
// ---------------------------------------------------------------------------

/// serial-init の誤り：設定がない、引数の範囲外
#[test]
fn serial_init_errors() {
    let dir = tmp("serial-errors");
    expect(
        1,
        bin()
            .args(["serial-init", "--config"])
            .arg(dir.join("none.toml"))
            .args(["--node-id", "1", "--generation", "1"]),
    );
    expect(
        64,
        bin()
            .args(["serial-init", "--config"])
            .arg(dir.join("none.toml"))
            .args(["--node-id", "70000", "--generation", "1"]),
    );
    expect(
        64,
        bin()
            .args(["serial-init", "--config"])
            .arg(dir.join("none.toml"))
            .args(["--node-id", "1"]),
    );
}

/// cbom：標準出力にも -out のファイルにも CycloneDX の JSON を出す
#[test]
fn cbom_to_stdout_and_file() {
    let cfg = config("cbom", "");
    let dir = cfg.parent().unwrap();
    let (out, _) = expect(0, bin().args(["cbom", "--config"]).arg(&cfg));
    let j: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(j["bomFormat"], "CycloneDX", "{out}");
    assert_eq!(j["specVersion"], "1.6", "{out}");
    assert!(out.contains("ML-DSA-65"), "{out}");
    assert!(out.ends_with("}\n"));

    let file = dir.join("cbom.json");
    let (stdout, err) = expect(
        0,
        bin()
            .args(["cbom", "--config"])
            .arg(&cfg)
            .arg("-out")
            .arg(&file),
    );
    assert!(stdout.is_empty(), "{stdout}");
    assert!(err.contains("CBOM を書きました"), "{err}");
    let k: serde_json::Value = serde_json::from_str(&fs::read_to_string(&file).unwrap()).unwrap();
    assert_eq!(k["components"], j["components"]);

    let (_, err) = expect(
        1,
        bin()
            .args(["cbom", "--config"])
            .arg(&cfg)
            .arg("-out")
            .arg(dir.join("no/such/dir/cbom.json")),
    );
    assert!(err.contains("書けません"), "{err}");
    expect(
        1,
        bin().args(["cbom", "--config"]).arg(dir.join("none.toml")),
    );
    expect(64, bin().arg("cbom"));
}

// ---------------------------------------------------------------------------
// verify
// ---------------------------------------------------------------------------

/// verify の基本の引数：見本の ML-DSA-65 の応答
fn verify_sample() -> Command {
    let mut c = bin();
    c.args(["verify", "-in"]).arg(samples("ml-dsa-65.tsr"));
    c
}

/// 信頼点がなければ失敗（1）。--no-trust-anchor なら署名だけを確かめて警告を出す
#[test]
fn verify_trust_anchor_required_or_skipped() {
    let (_, err) = expect(1, &mut verify_sample());
    assert!(err.contains("信頼点を指定してください"), "{err}");
    assert!(err.contains("--no-trust-anchor"), "{err}");

    let (out, _) = expect(0, verify_sample().arg("--no-trust-anchor"));
    assert!(
        out.starts_with("署名を検証しました（署名者の証明書は信頼点に結びつけていません）"),
        "{out}"
    );
    assert!(
        out.contains("  警告: 署名者の証明書を信頼点に結びつけていません"),
        "{out}"
    );
    assert!(out.contains("署名アルゴリズム: ML-DSA-65"), "{out}");
    assert!(out.contains("失効（CRL・OCSP）は確かめていません"), "{out}");

    // --no-trust-anchor は --ca・--cert と一緒に使えない
    expect(
        64,
        verify_sample()
            .arg("--no-trust-anchor")
            .arg("-CAfile")
            .arg(samples("pki/mldsa-root.pem")),
    );
    expect(
        64,
        verify_sample()
            .arg("--no-trust-anchor")
            .arg("--cert")
            .arg(pki("mldsa/tsa-65.pem")),
    );
}

/// --cert：信頼する TSA の証明書（PEM・DER）。別の TSA の証明書なら不合格（3）
#[test]
fn verify_with_tsa_cert() {
    for c in ["mldsa/tsa-65.pem", "mldsa/tsa-65.der"] {
        let (out, _) = expect(0, verify_sample().arg("--cert").arg(pki(c)));
        assert!(out.starts_with("検証に成功しました"), "{c}: {out}");
        assert!(!out.contains("警告"), "{c}: {out}");
    }
    let (_, err) = expect(
        3,
        verify_sample().arg("--cert").arg(pki("mldsa/tsa-87.pem")),
    );
    assert!(err.starts_with("Error: "), "{err}");

    let dir = tmp("verify-cert");
    let (_, err) = expect(1, verify_sample().arg("--cert").arg(dir.join("none.pem")));
    assert!(err.contains("証明書を読めません"), "{err}");
    for (name, body) in [
        (
            "bad.pem",
            &b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"[..],
        ),
        ("bad.der", &b"\x30\x03\x02\x01\x01"[..]),
    ] {
        let p = dir.join(name);
        fs::write(&p, body).unwrap();
        let (_, err) = expect(1, verify_sample().arg("--cert").arg(&p));
        assert!(err.contains("証明書の形式が不正です"), "{name}: {err}");
    }
}

/// --ca に DER の証明書・壊れた DER・ないファイル、--untrusted に DER
#[test]
fn verify_ca_files_der_and_errors() {
    let dir = tmp("verify-ca");
    // DER のルートと、DER の中間 CA
    let (out, _) = expect(
        0,
        verify_sample()
            .arg("-CAfile")
            .arg(pki("mldsa/root.der"))
            .arg("-untrusted")
            .arg(pki("mldsa/inter.der")),
    );
    assert!(out.starts_with("検証に成功しました"), "{out}");
    let bad = dir.join("bad.der");
    fs::write(&bad, b"\x30\x00").unwrap();
    let (_, err) = expect(1, verify_sample().arg("-CAfile").arg(&bad));
    assert!(err.contains("証明書の形式が不正です"), "{err}");
    let (_, err) = expect(1, verify_sample().arg("-CAfile").arg(dir.join("none.pem")));
    assert!(err.contains("証明書を読めません"), "{err}");
    // 信頼点がこのトークンの CA ではない
    expect(
        3,
        verify_sample()
            .arg("-CAfile")
            .arg(samples("pki/slhdsa-root.pem")),
    );
}

/// -digest：一致すれば 0、違えば 3、16 進でなければ 1
#[test]
fn verify_with_digest() {
    let data = fs::read(samples("data.txt")).unwrap();
    let h = hex::encode(DigestAlg::Sha512.digest(&data));
    let ca = samples("pki/mldsa-root.pem");
    expect(0, verify_sample().args(["-digest", &h, "-CAfile"]).arg(&ca));
    // 大文字・前後の空白も受け付ける
    expect(
        0,
        verify_sample()
            .args(["-digest", &format!(" {} ", h.to_uppercase()), "-CAfile"])
            .arg(&ca),
    );
    let bad = hex::encode(DigestAlg::Sha512.digest(b"other"));
    let (_, err) = expect(
        3,
        verify_sample().args(["-digest", &bad, "-CAfile"]).arg(&ca),
    );
    assert!(
        err.contains("ハッシュ値が messageImprint と一致しません"),
        "{err}"
    );
    let (_, err) = expect(
        1,
        verify_sample().args(["-digest", "zz", "-CAfile"]).arg(&ca),
    );
    assert!(err.contains("ハッシュ値は 16 進で書いてください"), "{err}");
    // -data と -digest は一緒に使えない
    expect(
        64,
        verify_sample()
            .args(["-digest", &h, "-data"])
            .arg(samples("data.txt"))
            .arg("-CAfile")
            .arg(&ca),
    );
}

/// -queryfile：要求と合えば 0、別の要求なら 3
#[test]
fn verify_against_query() {
    let ca = samples("pki/mldsa-root.pem");
    expect(
        0,
        verify_sample()
            .arg("-queryfile")
            .arg(samples("ml-dsa-65.tsq"))
            .arg("-CAfile")
            .arg(&ca),
    );
    // nonce の違う別の要求
    expect(
        3,
        verify_sample()
            .arg("-queryfile")
            .arg(samples("ml-dsa-87.tsq"))
            .arg("-CAfile")
            .arg(&ca),
    );
    // -data と -queryfile を一緒に照合する
    let (out, _) = expect(
        0,
        verify_sample()
            .arg("-queryfile")
            .arg(samples("ml-dsa-65.tsq"))
            .arg("-data")
            .arg(samples("data.txt"))
            .arg("-CAfile")
            .arg(&ca)
            .arg("-untrusted")
            .arg(samples("pki/mldsa-inter.pem")),
    );
    assert!(out.starts_with("検証に成功しました"), "{out}");
    let (_, err) = expect(
        1,
        verify_sample()
            .arg("-data")
            .arg(samples("no-such-data.txt"))
            .arg("-CAfile")
            .arg(&ca),
    );
    assert!(err.starts_with("Error: "), "{err}");
}

/// TSA 名も nonce もないトークン：verify はその行を「なし」にする（TSA 名の行は出さない）
#[test]
fn verify_token_without_tsa_name_and_nonce() {
    let cfg = config_with("verify-plain", false, "");
    let tsr = issue(&cfg, "plain", &["-cert", "-no_nonce"]);
    let (out, _) = expect(
        0,
        bin()
            .args(["verify", "-in"])
            .arg(&tsr)
            .arg("-data")
            .arg(cfg.parent().unwrap().join("data.txt"))
            .args(["-CAfile", &pki("mldsa/root.pem")]),
    );
    assert!(out.starts_with("検証に成功しました"), "{out}");
    assert!(!out.contains("TSA 名"), "{out}");
    assert!(out.contains("nonce:            なし"), "{out}");
    // reply -text でも TSA 名はない
    let (text, _) = expect(0, bin().args(["reply", "-in"]).arg(&tsr).arg("-text"));
    assert!(text.contains("TSA: unspecified"), "{text}");
}

/// --crl：失効していなければ「CRL で確かめました」。壊れた CRL は 1、--ca なしは引数の誤り
#[test]
fn verify_with_crl() {
    let mut good = bin();
    good.args(["verify", "-in"])
        .arg(samples("revocation-good.tsr"))
        .arg("-queryfile")
        .arg(samples("revocation-good.tsq"))
        .arg("-CAfile")
        .arg(samples("pki/revocation-root.pem"));
    let (out, _) = expect(
        0,
        good.arg("-CRLfile").arg(samples("pki/revocation-root.crl")),
    );
    assert!(
        out.contains("失効:             CRL で確かめました"),
        "{out}"
    );

    let dir = tmp("verify-crl");
    let bad = dir.join("bad.crl");
    fs::write(&bad, b"not a crl").unwrap();
    // 壊れた CRL ファイルは入力の誤り（1）。トークンの不合格（3）ではない
    let (code, _, err) = run(verify_sample()
        .arg("-CAfile")
        .arg(samples("pki/mldsa-root.pem"))
        .arg("-CRLfile")
        .arg(&bad));
    assert_eq!(code, 1, "{err}");
    assert!(
        err.contains("bad.crl") && err.contains("CRL の形式が不正です"),
        "{err}"
    );
    let (_, err) = expect(
        1,
        verify_sample()
            .arg("-CAfile")
            .arg(samples("pki/mldsa-root.pem"))
            .arg("-CRLfile")
            .arg(dir.join("none.crl")),
    );
    assert!(err.contains("CRL を読めません"), "{err}");
    // --crl と --no-trust-anchor は一緒に使えない（引数の誤り）
    let (_, err) = expect(
        64,
        verify_sample()
            .arg("--no-trust-anchor")
            .arg("-CRLfile")
            .arg(samples("pki/revocation-root.crl")),
    );
    assert!(err.contains("--no-trust-anchor"), "{err}");
    // 失効した証明書のトークンは 3
    let (_, err) = expect(
        3,
        bin()
            .args(["verify", "-in"])
            .arg(samples("revocation-revoked.tsr"))
            .arg("-CAfile")
            .arg(samples("pki/revocation-root.pem"))
            .arg("-CRLfile")
            .arg(samples("pki/revocation-root.crl")),
    );
    assert!(err.contains("keyCompromise"), "{err}");
}

// ---------------------------------------------------------------------------
// serve
// ---------------------------------------------------------------------------

/// serve の起動前の誤り：接続数 0、[publish] の dir がない、待ち受けられないアドレス、設定がない
#[test]
fn serve_startup_errors() {
    let dir = tmp("serve-errors");
    let (_, err) = expect(
        1,
        bin()
            .args(["serve", "--config"])
            .arg(dir.join("none.toml"))
            .args(["--max-connections", "0"]),
    );
    assert!(
        err.contains("--max-connections は 1 以上にしてください"),
        "{err}"
    );
    expect(
        1,
        bin().args(["serve", "--config"]).arg(dir.join("none.toml")),
    );

    let cfg = config("serve-publish", "[publish]\ndir = \"no-such-dir\"\n");
    let (_, err) = expect(
        1,
        bin()
            .args(["serve", "--config"])
            .arg(&cfg)
            .args(["--listen", "127.0.0.1:0"]),
    );
    assert!(
        err.contains("[publish] の dir がフォルダではありません"),
        "{err}"
    );

    let cfg = config("serve-listen", "");
    let (_, err) = expect(
        1,
        bin()
            .args(["serve", "--config"])
            .arg(&cfg)
            .args(["--listen", "not-an-address"]),
    );
    assert!(err.contains("not-an-address で待ち受けられません"), "{err}");
    expect(
        64,
        bin()
            .args(["serve", "--config"])
            .arg(&cfg)
            .args(["--rate-limit", "-1"]),
    );
}

/// 子プロセスを止める。Unix では SIGINT（Ctrl+C）で止めて正常に終わることを確かめる。
/// Windows では子プロセスだけに Ctrl+C を送る手段が標準にないので kill する
fn stop(child: &mut std::process::Child, stderr: &mut BufReader<std::process::ChildStderr>) {
    if cfg!(unix) {
        let ok = Command::new("kill")
            .args(["-INT", &child.id().to_string()])
            .status()
            .is_ok_and(|s| s.success());
        if ok {
            let status = child.wait().unwrap();
            let mut rest = String::new();
            stderr.read_to_string(&mut rest).unwrap();
            assert!(status.success(), "{status:?}\n{rest}");
            assert!(rest.contains("止めます"), "{rest}");
            return;
        }
    }
    let _ = child.kill();
    let _ = child.wait();
}

/// serve を空いているポート（:0）で動かし、HTTP で 1 件発行してもらい、検証データも取る
#[test]
fn serve_issues_over_http() {
    let cfg = config("serve", "[publish]\ndir = \"publish\"\n");
    let publish = cfg.parent().unwrap().join("publish");
    fs::create_dir_all(&publish).unwrap();
    fs::copy(pki("mldsa/root.der"), publish.join("root.der")).unwrap();

    let mut child = bin()
        .args(["serve", "--config"])
        .arg(&cfg)
        .args(["--listen", "127.0.0.1:0", "--read-timeout", "5"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stderr = BufReader::new(child.stderr.take().unwrap());
    // 「待ち受けています: http://127.0.0.1:NNNN/（…」の行からアドレスを取る
    let mut addr = None;
    let mut seen = String::new();
    for _ in 0..2 {
        let mut line = String::new();
        if stderr.read_line(&mut line).unwrap() == 0 {
            break;
        }
        seen += &line;
        if let Some(rest) = line.strip_prefix("待ち受けています: http://") {
            addr = Some(rest.split('/').next().unwrap().to_string());
        }
    }
    let Some(addr) = addr else {
        let _ = child.kill();
        let _ = child.wait();
        panic!("待ち受けのアドレスが出ません: {seen}");
    };

    let req = request::build(&QueryParams {
        hash: DigestAlg::Sha512,
        hashed_message: DigestAlg::Sha512.digest(b"serve"),
        req_policy: None,
        nonce: true,
        cert_req: true,
    })
    .unwrap();
    let post = |head: String, body: &[u8]| -> Vec<u8> {
        let mut s = TcpStream::connect(&addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
        s.write_all(head.as_bytes()).unwrap();
        s.write_all(body).unwrap();
        let mut buf = Vec::new();
        s.read_to_end(&mut buf).unwrap();
        buf
    };
    let resp = post(
        format!(
            "POST / HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/timestamp-query\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            req.len()
        ),
        &req,
    );
    let get = post(
        format!("GET /pki/root.der HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"),
        b"",
    );
    stop(&mut child, &mut stderr);

    assert!(seen.contains("検証データを配っています"), "{seen}");
    let split = resp.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let head = String::from_utf8_lossy(&resp[..split]);
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    assert!(
        head.to_ascii_lowercase()
            .contains("content-type: application/timestamp-reply"),
        "{head}"
    );
    let v = verify::verify_response(&resp[split + 4..], None).unwrap();
    verify::check_against_request(&v, &req).unwrap();

    let split = get.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    assert!(get.starts_with(b"HTTP/1.1 200"));
    assert_eq!(&get[split + 4..], fs::read(pki("mldsa/root.der")).unwrap());
}

// ---------------------------------------------------------------------------
// hsm-keygen
// ---------------------------------------------------------------------------

/// hsm-keygen の HSM に触る前の誤り：[hsm] がない、モジュールがない、引数の組み合わせ
#[test]
fn hsm_keygen_errors_without_hsm() {
    let cfg = config("hsm-errors", "");
    let dir = cfg.parent().unwrap();
    let out = dir.join("pub.der");
    let (_, err) = expect(
        1,
        bin()
            .args(["hsm-keygen", "--config"])
            .arg(&cfg)
            .args(["--label", "k", "--algorithm", "ML-DSA-65", "--out"])
            .arg(&out),
    );
    assert!(err.contains("設定ファイルに [hsm] がありません"), "{err}");

    let cfg2 = config(
        "hsm-errors-module",
        "[hsm]\nmodule = \"no-such-pkcs11-module.dll\"\ntoken_label = \"t\"\npin_env = \"PQCTSA_CLI_TEST_NO_PIN\"\n",
    );
    expect(
        1,
        bin()
            .args(["hsm-keygen", "--config"])
            .arg(&cfg2)
            .args(["--label", "k", "--algorithm", "ML-DSA-65", "--out"])
            .arg(&out),
    );
    assert!(!out.exists());

    // --algorithm と --composite はどちらか一方が要る。--native は --composite と使う
    let base = || {
        let mut c = bin();
        c.args(["hsm-keygen", "--config"])
            .arg(&cfg)
            .args(["--label", "k", "--out"])
            .arg(&out);
        c
    };
    expect(64, &mut base());
    expect(
        64,
        base().args([
            "--algorithm",
            "ML-DSA-65",
            "--composite",
            "MLDSA65-ECDSA-P256-SHA512",
        ]),
    );
    expect(64, base().arg("--native"));
    // --native は --algorithm とは使えない（黙って無視しない）
    expect(64, base().args(["--algorithm", "ML-DSA-65", "--native"]));
}

/// 自作の疑似 HSM（pqhsm）のモジュール。環境変数 PQCTSA_TEST_PKCS11_MODULE か target/release にあるもの
fn pqhsm_module() -> Option<PathBuf> {
    if let Some(m) = std::env::var_os("PQCTSA_TEST_PKCS11_MODULE") {
        return Some(m.into());
    }
    let name = if cfg!(windows) {
        "pqhsm.dll"
    } else if cfg!(target_os = "macos") {
        "libpqhsm.dylib"
    } else {
        "libpqhsm.so"
    };
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("target/release")
        .join(name);
    p.exists().then_some(p)
}

/// トークンの初期化だけをする補助（hsm_keygen_with_pqhsm がこの試験の実行ファイルを子プロセスとして呼ぶ）。
/// pqhsm はトークンの置き場所を環境変数 PQHSM_DIR で受け取るので、環境変数を設定した別のプロセスで初期化する
#[test]
#[ignore = "hsm_keygen_with_pqhsm から子プロセスとして呼ぶ補助"]
fn pqhsm_init_token_helper() {
    use cryptoki::{
        context::{CInitializeArgs, CInitializeFlags, Pkcs11},
        session::UserType,
        types::AuthPin,
    };
    let Ok(module) = std::env::var("PQCTSA_CLI_TEST_MODULE") else {
        return;
    };
    let label = std::env::var("PQCTSA_CLI_TEST_TOKEN").unwrap();
    let so_pin = std::env::var("PQCTSA_CLI_TEST_SO_PIN").unwrap();
    let user_pin = std::env::var("PQCTSA_CLI_TEST_PIN").unwrap();
    let ctx = Pkcs11::new(module).unwrap();
    ctx.initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK))
        .unwrap();
    let slot = ctx.get_slots_with_token().unwrap()[0];
    ctx.init_token(slot, &AuthPin::from(so_pin.as_str()), &label)
        .unwrap();
    let s = ctx.open_rw_session(slot).unwrap();
    s.login(UserType::So, Some(&AuthPin::from(so_pin.as_str())))
        .unwrap();
    s.init_pin(&AuthPin::from(user_pin.as_str())).unwrap();
    s.logout().unwrap();
    drop(s);
    ctx.finalize().unwrap();
}

/// 一時フォルダに pqhsm のトークンを作って初期化し、子プロセスに渡す環境変数を返す
fn new_pqhsm_token(module: &str) -> [(&'static str, String); 5] {
    let seed = format!(
        "{:x}{:x}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    // 試験が並んで動いても、トークンの置き場所は別にする
    let token_dir = tmp(&format!("hsm-token-{seed}"));
    let (so_pin, pin) = (format!("so-{seed}"), format!("user-{seed}"));
    let envs = [
        ("PQHSM_DIR", token_dir.display().to_string()),
        ("PQCTSA_CLI_TEST_MODULE", module.to_string()),
        ("PQCTSA_CLI_TEST_TOKEN", "pqctsa-cli".to_string()),
        ("PQCTSA_CLI_TEST_SO_PIN", so_pin),
        ("PQCTSA_CLI_TEST_PIN", pin),
    ];
    let o = Command::new(std::env::current_exe().unwrap())
        .args([
            "pqhsm_init_token_helper",
            "--exact",
            "--ignored",
            "--nocapture",
        ])
        .envs(envs.clone())
        .output()
        .unwrap();
    assert!(
        o.status.success(),
        "トークンを初期化できません\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    );
    envs
}

/// hsm-keygen：疑似 HSM の中で ML-DSA・コンポジット（方式 1・方式 2）の鍵を作り、公開鍵を書く。
/// pqhsm を作っていなければ（cargo build --release -p pqhsm）飛ばす
#[test]
fn hsm_keygen_with_pqhsm() {
    let Some(module) = pqhsm_module() else {
        eprintln!("pqhsm のモジュールがないので hsm-keygen の試験を飛ばします");
        return;
    };
    let module = module.display().to_string().replace('\\', "/");
    let envs = new_pqhsm_token(&module);
    let cfg = config(
        "hsm-keygen",
        &format!(
            "[hsm]\nmodule = \"{module}\"\ntoken_label = \"pqctsa-cli\"\npin_env = \"PQCTSA_CLI_TEST_PIN\"\n"
        ),
    );
    let dir = cfg.parent().unwrap();
    let keygen = |label: &str, opts: &[&str], out: &Path| {
        let mut c = bin();
        c.args(["hsm-keygen", "--config"])
            .arg(&cfg)
            .args(["--label", label])
            .args(opts)
            .arg("--out")
            .arg(out)
            .envs(envs.clone());
        c
    };

    let out = dir.join("mldsa.der");
    let (stdout, _) = expect(
        0,
        &mut keygen("cli-mldsa", &["--algorithm", "ml-dsa-65"], &out),
    );
    assert!(
        stdout.contains("HSM に鍵を作りました: ラベル cli-mldsa、ML-DSA-65"),
        "{stdout}"
    );
    let spki = spki::SubjectPublicKeyInfoOwned::from_der(&fs::read(&out).unwrap()).unwrap();
    assert_eq!(
        spki.algorithm.oid,
        pqctsa::signer::Algorithm::from_name("ML-DSA-65")
            .unwrap()
            .oid()
    );

    for (label, opts) in [
        (
            "cli-comp",
            &["--composite", "mldsa65-ecdsa-p256-sha512"][..],
        ),
        (
            "cli-comp-native",
            &["--composite", "MLDSA65-ECDSA-P256-SHA512", "--native"][..],
        ),
    ] {
        let out = dir.join(format!("{label}.der"));
        let (stdout, _) = expect(0, &mut keygen(label, opts, &out));
        assert!(stdout.contains("MLDSA65-ECDSA-P256-SHA512"), "{stdout}");
        spki::SubjectPublicKeyInfoOwned::from_der(&fs::read(&out).unwrap()).unwrap();
    }

    // 知らないアルゴリズム、知らないコンポジット、書けない出力先
    let out = dir.join("x.der");
    let (_, err) = expect(1, &mut keygen("cli-x", &["--algorithm", "RSA-2048"], &out));
    assert!(err.contains("アルゴリズム RSA-2048 を知りません"), "{err}");
    let (_, err) = expect(1, &mut keygen("cli-y", &["--composite", "NO-SUCH"], &out));
    assert!(err.contains("コンポジット NO-SUCH を知りません"), "{err}");
    let (_, err) = expect(
        1,
        &mut keygen(
            "cli-z",
            &["--algorithm", "ml-dsa-44"],
            &dir.join("no/such/dir/z.der"),
        ),
    );
    assert!(err.contains("公開鍵を書けません"), "{err}");
}

// ---------------------------------------------------------------------------
// 全般
// ---------------------------------------------------------------------------

/// どのサブコマンドも --help は 0。-V は版を出す
#[test]
fn help_for_every_subcommand() {
    for sub in [
        "query",
        "reply",
        "certs",
        "serial-init",
        "serve",
        "cbom",
        "stamp",
        "hsm-keygen",
        "verify",
    ] {
        let (out, _) = expect(0, bin().args([sub, "--help"]));
        assert!(out.contains("Usage:"), "{sub}: {out}");
    }
    let (out, _) = expect(0, bin().arg("-V"));
    assert!(out.starts_with("pqctsa "), "{out}");
}

/// HSS/LMS を疑似 HSM（pqhsm）で：hsm-keygen --lms-levels で鍵を作り、別々のプロセスの stamp で発行する。
/// HSM の残りの回数はトークンのファイルに残るので、プロセスをまたいでも同じ葉を使わない（前から順に使う）。
/// pqhsm を作っていなければ（cargo build --release -p pqhsm）飛ばす
#[cfg(all(feature = "lms", feature = "slh-dsa"))]
#[test]
fn hsm_hss_stamps_across_processes_with_pqhsm() {
    let Some(module) = pqhsm_module() else {
        eprintln!("pqhsm のモジュールがないので HSS の hsm-keygen の試験を飛ばします");
        return;
    };
    let module = module.display().to_string().replace('\\', "/");
    let envs = new_pqhsm_token(&module);
    let slash = |p: &Path| p.display().to_string().replace('\\', "/");
    let dir = tmp("hsm-hss-work");
    let spki_path = dir.join("hss.spki.der");
    let hsm_section = format!(
        "[hsm]\nmodule = \"{module}\"\ntoken_label = \"pqctsa-cli\"\npin_env = \"PQCTSA_CLI_TEST_PIN\"\n"
    );
    let keygen_cfg = config("hsm-hss-keygen", &hsm_section);
    let (stdout, _) = expect(
        0,
        bin()
            .args(["hsm-keygen", "--config"])
            .arg(&keygen_cfg)
            .args(["--label", "cli-hss", "--lms-levels", "H5/W8,H5/W8", "--out"])
            .arg(&spki_path)
            .envs(envs.clone()),
    );
    assert!(
        stdout.contains("ラベル cli-hss、HSS-LMS H5/W8,H5/W8"),
        "{stdout}"
    );
    // --lms-levels は --algorithm と一緒には使えない
    expect(
        64,
        bin()
            .args(["hsm-keygen", "--config"])
            .arg(&keygen_cfg)
            .args([
                "--label",
                "x",
                "--lms-levels",
                "H5/W8",
                "--algorithm",
                "ML-DSA-65",
                "--out",
            ])
            .arg(dir.join("x.der"))
            .envs(envs.clone()),
    );

    let cert = dir.join("hss.der");
    issue_hss_tsa_cert(&spki_path, &cert);
    let cfg = config(
        "hsm-hss",
        &format!(
            "[[policy]]\noid = \"0.1.2.8.7\"\nalgorithm = \"HSS-LMS\"\nhsm_key = \"cli-hss\"\ncert = \"{}\"\nroot = \"{}\"\n{hsm_section}",
            slash(&cert),
            pki("slhdsa/root.der").replace('\\', "/")
        ),
    );
    let dir = cfg.parent().unwrap();
    fs::write(dir.join("data.txt"), "HSS on pqhsm").unwrap();
    let mut leaves = vec![];
    for i in 0..3 {
        let (tsq, tsr) = (dir.join(format!("{i}.tsq")), dir.join(format!("{i}.tsr")));
        expect(
            0,
            bin()
                .args(["query", "--data"])
                .arg(dir.join("data.txt"))
                .args(["--tspolicy", "0.1.2.8.7", "--cert", "--out"])
                .arg(&tsq),
        );
        // 1 回ごとに別のプロセス（HSM に接続し直す）
        let (out, _) = expect(
            0,
            bin()
                .args(["stamp", "--config"])
                .arg(&cfg)
                .arg("--in")
                .arg(&tsq)
                .arg("--out")
                .arg(&tsr)
                .envs(envs.clone()),
        );
        assert!(out.contains("ポリシー 0.1.2.8.7"), "{out}");
        let (out, _) = expect(
            0,
            bin()
                .args(["verify", "--in"])
                .arg(&tsr)
                .arg("--queryfile")
                .arg(&tsq)
                .arg("--CAfile")
                .arg(pki("slhdsa/root.der")),
        );
        assert!(out.contains("HSS-LMS"), "{out}");
        leaves.push(hss_leaf(&tsr));
    }
    assert_eq!(
        leaves,
        [(0, 0), (0, 1), (0, 2)],
        "プロセスをまたいで葉を前から順に使う"
    );
}

/// 公開鍵（SPKI の DER）に、試験用の SLH-DSA のルートで HSS の TSA 証明書を発行する
#[cfg(all(feature = "lms", feature = "slh-dsa"))]
fn issue_hss_tsa_cert(spki_path: &Path, cert: &Path) {
    issue_stateful_tsa_cert(pqctsa::signer::Algorithm::HssLms, spki_path, cert);
}

/// 公開鍵（SPKI の DER）に、試験用の SLH-DSA のルートで状態のある署名（HSS・XMSS）の TSA 証明書を発行する
#[cfg(all(any(feature = "lms", feature = "xmss"), feature = "slh-dsa"))]
fn issue_stateful_tsa_cert(alg: pqctsa::signer::Algorithm, spki_path: &Path, cert: &Path) {
    use pqctsa::{
        certgen::issue_tsa_cert,
        signer::{Algorithm, load_signer},
    };
    let spki = spki::SubjectPublicKeyInfoOwned::from_der(&fs::read(spki_path).unwrap()).unwrap();
    let root = Certificate::from_der(&fs::read(pki("slhdsa/root.der")).unwrap()).unwrap();
    let p8 = pem_rfc7468::decode_vec(&fs::read(pki("slhdsa/root.key")).unwrap())
        .unwrap()
        .1;
    let ca = load_signer(Algorithm::SlhDsaSha2_256s, &p8).unwrap();
    let der = issue_tsa_cert(&root, ca.as_ref(), alg, spki.subject_public_key.raw_bytes()).unwrap();
    fs::write(cert, der).unwrap();
}

/// 応答の HSS の署名（2 層、どちらも H5/W8）の、（上の層の q, 下の層の q）
#[cfg(all(feature = "lms", feature = "slh-dsa"))]
fn hss_leaf(tsr: &Path) -> (u32, u32) {
    use pqctsa::{asn1::TimeStampResp, lms};
    let resp = TimeStampResp::from_der(&fs::read(tsr).unwrap()).unwrap();
    let sd: cms::signed_data::SignedData =
        resp.time_stamp_token.unwrap().content.decode_as().unwrap();
    let sig = sd.signer_infos.0.as_slice()[0]
        .signature
        .as_bytes()
        .to_vec();
    let at = |i: usize| u32::from_be_bytes(sig[i..i + 4].try_into().unwrap());
    let p = lms::LmsParam::parse("H5/W8").unwrap();
    (at(4), at(4 + p.sig_len() + lms::LMS_PUBLIC_KEY_LEN))
}

/// XMSS を疑似 HSM（pqhsm）で：hsm-keygen --xmss-param で鍵を作り、別々のプロセスの stamp で発行する。
/// 次に使う番号はトークンのファイルに残るので、プロセスをまたいでも同じ番号を使わない（前から順に使う）。
/// pqhsm を作っていなければ（cargo build --release -p pqhsm）飛ばす
#[cfg(all(feature = "xmss", feature = "slh-dsa"))]
#[test]
fn hsm_xmss_stamps_across_processes_with_pqhsm() {
    use pqctsa::asn1::TimeStampResp;
    let Some(module) = pqhsm_module() else {
        eprintln!("pqhsm のモジュールがないので XMSS の hsm-keygen の試験を飛ばします");
        return;
    };
    let module = module.display().to_string().replace('\\', "/");
    let envs = new_pqhsm_token(&module);
    let slash = |p: &Path| p.display().to_string().replace('\\', "/");
    let dir = tmp("hsm-xmss-work");
    let spki_path = dir.join("xmss.spki.der");
    let hsm_section = format!(
        "[hsm]\nmodule = \"{module}\"\ntoken_label = \"pqctsa-cli\"\npin_env = \"PQCTSA_CLI_TEST_PIN\"\n"
    );
    let keygen_cfg = config("hsm-xmss-keygen", &hsm_section);
    let keygen = |label: &str, param: &str, out: &Path| {
        let mut c = bin();
        c.args(["hsm-keygen", "--config"])
            .arg(&keygen_cfg)
            .args(["--label", label, "--xmss-param", param, "--out"])
            .arg(out)
            .envs(envs.clone());
        c
    };
    let (stdout, _) = expect(0, &mut keygen("cli-xmss", "XMSS-SHA2_10_256", &spki_path));
    assert!(stdout.contains("ラベル cli-xmss"), "{stdout}");
    assert!(stdout.contains("XMSS-SHA2_10_256"), "{stdout}");
    // 知らない組
    let (_, err) = expect(
        1,
        &mut keygen("cli-x", "XMSS-SHA2_11_256", &dir.join("x.der")),
    );
    assert!(err.contains("XMSS-SHA2_11_256"), "{err}");

    let cert = dir.join("xmss.der");
    issue_stateful_tsa_cert(pqctsa::signer::Algorithm::Xmss, &spki_path, &cert);
    let cfg = config(
        "hsm-xmss",
        &format!(
            "[[policy]]\noid = \"0.1.2.10.8\"\nalgorithm = \"XMSS\"\nhsm_key = \"cli-xmss\"\ncert = \"{}\"\nroot = \"{}\"\n{hsm_section}",
            slash(&cert),
            pki("slhdsa/root.der").replace('\\', "/")
        ),
    );
    let dir = cfg.parent().unwrap();
    fs::write(dir.join("data.txt"), "XMSS on pqhsm").unwrap();
    let mut idx = vec![];
    for i in 0..3 {
        let (tsq, tsr) = (dir.join(format!("{i}.tsq")), dir.join(format!("{i}.tsr")));
        expect(
            0,
            bin()
                .args(["query", "--data"])
                .arg(dir.join("data.txt"))
                .args(["--tspolicy", "0.1.2.10.8", "--cert", "--out"])
                .arg(&tsq),
        );
        // 1 回ごとに別のプロセス（HSM に接続し直す）
        expect(
            0,
            bin()
                .args(["stamp", "--config"])
                .arg(&cfg)
                .arg("--in")
                .arg(&tsq)
                .arg("--out")
                .arg(&tsr)
                .envs(envs.clone()),
        );
        let (out, _) = expect(
            0,
            bin()
                .args(["verify", "--in"])
                .arg(&tsr)
                .arg("--queryfile")
                .arg(&tsq)
                .arg("--CAfile")
                .arg(pki("slhdsa/root.der")),
        );
        assert!(out.contains("XMSS-SHA2_10_256"), "{out}");
        // XMSS の署名の先頭 4 バイトが番号
        let resp = TimeStampResp::from_der(&fs::read(&tsr).unwrap()).unwrap();
        let sd: cms::signed_data::SignedData =
            resp.time_stamp_token.unwrap().content.decode_as().unwrap();
        let sig = sd.signer_infos.0.as_slice()[0].signature.as_bytes();
        idx.push(u32::from_be_bytes(sig[..4].try_into().unwrap()));
    }
    assert_eq!(idx, [0, 1, 2], "プロセスをまたいで番号を前から順に使う");
}
