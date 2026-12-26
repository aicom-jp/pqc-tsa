//! PQC タイムスタンプ局（RFC 3161）の CLI `pqctsa`。処理の本体はライブラリ（`pqctsa` クレート）にある。
//!
//! 使い勝手は openssl ts に合わせている：要求を作る `query`、応答する・応答の中身を表示する `reply`、
//! 検証する `verify`。ほかに、HTTP で受け付ける `serve`、トークンの証明書を取り出す `certs`、
//! 採番の初期化 `serial-init`、CBOM を出す `cbom`、HSM の中で鍵を作る `hsm-keygen`、
//! `reply --queryfile` の旧名 `stamp` がある。
#![forbid(unsafe_code)]
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::ExitCode,
};

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use der::Decode;
use x509_cert::Certificate;

use pqctsa::{
    ErrorKind, config::Config, request, serial::SerialAllocator, signer::DigestAlg, text, tsa::Tsa,
    verify,
};

/// PQC タイムスタンプ局（RFC 3161）の CLI。
///
/// 使い勝手は openssl ts に合わせている：query（-query）、reply（-reply）、verify（-verify）。
/// オプションは openssl と同じく -data のように「-」1 つでも書ける（--data と同じ）。
#[derive(Parser)]
#[command(version)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

/// 要求のハッシュ（openssl ts -query の -sha256 などに当たる。既定は SHA-512）
#[derive(clap::Args)]
#[group(multiple = false)]
// clap の排他のフラグ（--sha256 など）は bool で受けるのが決まった形なので、bool の多さの規則を外す
#[allow(clippy::struct_excessive_bools)]
struct HashFlags {
    #[arg(long)]
    sha256: bool,
    #[arg(long)]
    sha384: bool,
    #[arg(long)]
    sha512: bool,
    #[arg(long = "sha3-256")]
    sha3_256: bool,
    #[arg(long = "sha3-384")]
    sha3_384: bool,
    #[arg(long = "sha3-512")]
    sha3_512: bool,
    #[arg(long)]
    shake128: bool,
    #[arg(long)]
    shake256: bool,
}

impl HashFlags {
    fn get(&self) -> DigestAlg {
        use DigestAlg::*;
        [
            (self.sha256, Sha256),
            (self.sha384, Sha384),
            (self.sha512, Sha512),
            (self.sha3_256, Sha3_256),
            (self.sha3_384, Sha3_384),
            (self.sha3_512, Sha3_512),
            (self.shake128, Shake128),
            (self.shake256, Shake256),
        ]
        .into_iter()
        .find_map(|(on, d)| on.then_some(d))
        .unwrap_or(Sha512)
    }
}

#[derive(Subcommand)]
enum Cmd {
    /// 要求（TimeStampReq）を作る（openssl ts -query に当たる）。
    /// 出力は DER（.tsq）。--text なら中身を文で表示する
    Query(QueryArgs),
    /// 要求に応答する、または応答の中身を表示する（openssl ts -reply に当たる）
    Reply(ReplyArgs),
    /// トークンに入っている証明書（TSA 証明書など）を取り出す（openssl ts -reply -token_out と
    /// pkcs7 -print_certs に当たる）。署名は検証しない。既定は全部を PEM で出す
    Certs(CertsArgs),
    /// 採番の状態を新しいノード番号と世代で初期化する
    SerialInit(SerialInitArgs),
    /// HTTP で要求を受け付ける（POST / に application/timestamp-query）。Ctrl+C で止まる
    Serve(ServeArgs),
    /// 暗号の構成の一覧（CBOM、CycloneDX 1.6 の JSON）を出す。設定と証明書を読む（鍵は読まない）
    Cbom(CbomArgs),
    /// 要求（DER）からトークンを発行し、応答（DER）を書く（reply --queryfile の旧名）
    Stamp(StampArgs),
    /// HSM（PKCS#11）の中で鍵を作り、公開鍵（SubjectPublicKeyInfo の DER）を書く。
    /// 秘密鍵は HSM の外に出ない。証明書は試験用 CA などでこの公開鍵に発行する
    HsmKeygen(HsmKeygenArgs),
    /// HSS/LMS の鍵を鍵ファイルに作る（試験と評価のため。本番の鍵は HSM に作る）。秘密鍵（PKCS#8 DER）、
    /// 状態ファイル、公開鍵（SubjectPublicKeyInfo の DER）を書く。どれもすでにあれば上書きしない
    LmsKeygen(LmsKeygenArgs),
    /// XMSS・XMSS^MT の鍵を鍵ファイルに作る（`xmss` feature。試験と評価のため。本番の鍵は HSM に作る）。
    /// 秘密鍵（PKCS#8 DER）、状態ファイル、公開鍵（SubjectPublicKeyInfo の DER）を書く。どれもすでにあれば上書きしない
    XmssKeygen(XmssKeygenArgs),
    /// 応答（DER）を検証する（openssl ts -verify に当たる）
    Verify(VerifyArgs),
}

#[derive(clap::Args)]
struct QueryArgs {
    /// 元のデータ（ハッシュを計算する）
    #[arg(long, conflicts_with_all = ["digest", "input"])]
    data: Option<PathBuf>,
    /// ハッシュ値（16 進）。データの代わりに渡す
    #[arg(long, conflicts_with = "input")]
    digest: Option<String>,
    #[command(flatten)]
    hash: HashFlags,
    /// 求めるポリシーの OID（reqPolicy）
    #[arg(long)]
    tspolicy: Option<String>,
    /// nonce を入れない（既定は 64 ビットの乱数を入れる）
    #[arg(long = "no_nonce", alias = "no-nonce")]
    no_nonce: bool,
    /// TSA の証明書をトークンに入れるよう求める（certReq）
    #[arg(long)]
    cert: bool,
    /// 作った要求の代わりに、既存の要求（DER）を読む（--text と一緒に使う）
    #[arg(long = "in")]
    input: Option<PathBuf>,
    /// 出力先（省略すると標準出力）
    #[arg(long)]
    out: Option<PathBuf>,
    /// DER の代わりに中身を文で出す
    #[arg(long)]
    text: bool,
}

#[derive(clap::Args)]
struct ReplyArgs {
    /// 設定ファイル（--queryfile のときに要る）
    #[arg(long, requires = "queryfile", conflicts_with = "input")]
    config: Option<PathBuf>,
    /// 要求ファイル（DER）
    #[arg(long, conflicts_with = "input", requires = "config")]
    queryfile: Option<PathBuf>,
    /// 既存の応答（DER）を読む（--text と一緒に使う）。トークン（.tst）だけのファイルも、形で見分けて読む
    #[arg(long = "in", required_unless_present = "queryfile")]
    input: Option<PathBuf>,
    /// --in をトークン（TimeStampToken、.tst）として読む（openssl の -token_in。付けなくても形で見分ける）
    #[arg(long = "token_in", alias = "token-in", conflicts_with = "queryfile")]
    token_in: bool,
    /// 応答の出力先（省略すると標準出力）
    #[arg(long)]
    out: Option<PathBuf>,
    /// DER の代わりに中身を文で出す（署名は検証しない）
    #[arg(long)]
    text: bool,
    /// 応答（.tsr）の代わりに、中のトークン（TimeStampToken、.tst）だけを DER で出す（openssl の -token_out）
    #[arg(long = "token_out", alias = "token-out", conflicts_with = "text")]
    token_out: bool,
}

#[derive(clap::Args)]
struct CertsArgs {
    /// 応答（DER）か、トークン（DER）だけのファイル（形で見分ける）
    #[arg(long = "in")]
    input: PathBuf,
    /// --in をトークンとして読む（openssl の -token_in。付けなくても形で見分ける）
    #[arg(long = "token_in", alias = "token-in")]
    token_in: bool,
    /// 出力先（省略すると標準出力）
    #[arg(long)]
    out: Option<PathBuf>,
    /// 署名者の証明書（TSA 証明書）だけを出す
    #[arg(long)]
    signer: bool,
    /// PEM の代わりに DER で出す（--signer と一緒に使う。DER は 1 枚しか入らないため）
    #[arg(long, requires = "signer")]
    der: bool,
}

#[derive(clap::Args)]
struct SerialInitArgs {
    #[arg(long)]
    config: PathBuf,
    #[arg(long)]
    node_id: u16,
    #[arg(long)]
    generation: u16,
}

#[derive(clap::Args)]
struct ServeArgs {
    #[arg(long)]
    config: PathBuf,
    /// 待ち受けるアドレスとポート。外に開くときは前に TLS のリバースプロキシを置く
    #[arg(long, default_value = "127.0.0.1:3180")]
    listen: String,
    /// 1 秒あたりに受け付ける要求の数（全体で。0 なら制限しない）
    #[arg(long, default_value_t = 50)]
    rate_limit: u32,
    /// ヘッダー・本文の受信のタイムアウト（秒）
    #[arg(long, default_value_t = 10)]
    read_timeout: u64,
    /// 1 つの接続を保つ長さの上限（秒。keep-alive を含む）
    #[arg(long, default_value_t = 60)]
    connection_timeout: u64,
    /// 同時接続数の上限
    #[arg(long, default_value_t = 256)]
    max_connections: usize,
}

#[derive(clap::Args)]
struct CbomArgs {
    #[arg(long)]
    config: PathBuf,
    /// 出力先（省略すると標準出力）
    #[arg(long)]
    out: Option<PathBuf>,
}

#[derive(clap::Args)]
struct StampArgs {
    #[arg(long)]
    config: PathBuf,
    /// 要求ファイル（openssl ts -query の出力など）
    #[arg(long = "in")]
    input: PathBuf,
    /// 応答ファイル
    #[arg(long)]
    out: PathBuf,
}

#[derive(clap::Args)]
struct XmssKeygenArgs {
    /// パラメータの組（RFC 8391・SP 800-208 の名前。例：XMSS-SHA2_10_256、XMSSMT-SHA2_20/2_256）
    #[arg(long)]
    param: String,
    /// 秘密鍵（PKCS#8 DER）を書くファイル
    #[arg(long)]
    key_out: PathBuf,
    /// 状態ファイルを書くファイル（設定のポリシーの xmss_state に書く）
    #[arg(long)]
    state_out: PathBuf,
    /// 公開鍵（SubjectPublicKeyInfo の DER）を書くファイル
    #[arg(long)]
    pub_out: PathBuf,
}

#[derive(clap::Args)]
struct LmsKeygenArgs {
    /// 層の型（上の層から、カンマ区切り。例：H10/W8,H10/W8）。1 層の高さは 5 か 10
    #[arg(long)]
    levels: String,
    /// 秘密鍵（PKCS#8 DER）を書くファイル
    #[arg(long)]
    key_out: PathBuf,
    /// 状態ファイルを書くファイル（設定のポリシーの lms_state に書く）
    #[arg(long)]
    state_out: PathBuf,
    /// 公開鍵（SubjectPublicKeyInfo の DER）を書くファイル
    #[arg(long)]
    pub_out: PathBuf,
}

#[derive(clap::Args)]
struct HsmKeygenArgs {
    /// [hsm] を含む設定ファイル
    #[arg(long)]
    config: PathBuf,
    /// 鍵のラベル（CKA_LABEL。設定の hsm_key に書く名前）
    #[arg(long)]
    label: String,
    /// ML-DSA・SLH-DSA のアルゴリズム（ML-DSA-65 など）
    #[arg(
        long,
        conflicts_with_all = ["composite", "lms_levels", "xmss_param"],
        required_unless_present_any = ["composite", "lms_levels", "xmss_param"]
    )]
    algorithm: Option<String>,
    /// コンポジットのアルゴリズム（MLDSA65-ECDSA-P256-SHA512 など。既定は2つの鍵を作る方式1）
    #[arg(long, conflicts_with = "lms_levels")]
    composite: Option<String>,
    /// HSS/LMS の鍵を作る。層の型を上の層から（H20/W8,H10/W8 など。CKM_HSS_KEY_PAIR_GEN）
    #[arg(long, conflicts_with = "xmss_param")]
    lms_levels: Option<String>,
    /// XMSS・XMSS^MT の鍵を作る。組の名前（XMSS-SHA2_10_256、XMSSMT-SHA2_20/2_256 など。
    /// CKM_XMSS_KEY_PAIR_GEN・CKM_XMSSMT_KEY_PAIR_GEN。`xmss` feature）
    #[arg(long, conflicts_with = "composite")]
    xmss_param: Option<String>,
    /// コンポジットを CKM_COMP_SIG の1つの鍵として作る（方式2。自作の疑似 HSM だけ）
    #[arg(long, requires = "composite", conflicts_with = "algorithm")]
    native: bool,
    /// 公開鍵の出力先（DER）
    #[arg(long)]
    out: PathBuf,
}

#[derive(clap::Args)]
struct VerifyArgs {
    /// 応答ファイル（.tsr）。トークン（.tst）だけのファイルも、形で見分けて読む
    #[arg(long = "in")]
    input: PathBuf,
    /// --in をトークン（TimeStampToken、.tst）として読む（openssl の -token_in。付けなくても形で見分ける）
    #[arg(long = "token_in", alias = "token-in")]
    token_in: bool,
    /// 要求ファイル（messageImprint・nonce・ポリシーを照合する。openssl の -queryfile）
    #[arg(long, visible_alias = "queryfile")]
    query: Option<PathBuf>,
    /// 元のデータ（ハッシュを照合する）
    #[arg(long, conflicts_with = "digest")]
    data: Option<PathBuf>,
    /// ハッシュ値（16 進。messageImprint と照合する）
    #[arg(long)]
    digest: Option<String>,
    /// 信頼する TSA の証明書（DER か PEM）。署名者はこの証明書でなければならない。
    /// トークンに証明書が入っていない場合にも使う
    #[arg(long)]
    cert: Option<PathBuf>,
    /// 信頼する CA の証明書（DER か PEM。PEM は 1 つのファイルに複数入れられる。何度も指定できる）。
    /// 署名者の証明書からここまでのチェーンを確かめる（openssl の -CAfile）
    #[arg(long = "ca", visible_alias = "CAfile")]
    ca: Vec<PathBuf>,
    /// チェーンを作るのに使う中間 CA の証明書（トークンに入っていない場合。形式は --ca と同じ。openssl の -untrusted）
    #[arg(long = "intermediate", visible_alias = "untrusted")]
    intermediates: Vec<PathBuf>,
    /// 失効を確かめる CRL（DER か PEM。何度も指定できる。openssl の -CRLfile）。
    /// 指定すると、チェーンの各証明書について発行者の CRL が要る（--ca が要る）
    #[arg(long = "crl", visible_alias = "CRLfile", requires = "ca")]
    crls: Vec<PathBuf>,
    /// 信頼点を指定せずに、署名だけを確かめる（署名者が誰でも成功する。試験用）
    #[arg(long, conflicts_with_all = ["cert", "ca", "crls"])]
    no_trust_anchor: bool,
    /// CMSAlgorithmProtection がないトークンを拒否する（自 TSA のトークンを確かめるとき。既定は警告）
    #[arg(long)]
    require_cms_algorithm_protection: bool,
}

/// openssl と同じく「-」1 つの長いオプション（-data など）も受け付ける：「--」に直す。
/// 1 文字のもの（-h、-V）と、「-」だけ（標準入出力）はそのまま。
fn normalize_args() -> Vec<String> {
    std::env::args()
        .enumerate()
        .map(|(i, a)| {
            let b = a.as_bytes();
            if i > 0 && b.len() > 2 && b[0] == b'-' && b[1].is_ascii_alphabetic() {
                format!("-{a}")
            } else {
                a
            }
        })
        .collect()
}

/// 応答（TimeStampResp の DER）から、中のトークン（TimeStampToken）の DER を取り出す
fn token_of(resp: &[u8]) -> Result<Vec<u8>> {
    use der::Encode;
    let r = pqctsa::asn1::TimeStampResp::from_der(resp).context("応答の形式が不正です")?;
    let token = r
        .time_stamp_token
        .context("応答にトークンがありません（発行が拒否された応答です）")?;
    Ok(token.to_der()?)
}

/// 出力先に書く。省略なら標準出力
fn write_out(out: Option<&Path>, bytes: &[u8]) -> Result<()> {
    match out {
        Some(p) => fs::write(p, bytes).with_context(|| format!("書けません: {}", p.display())),
        None => Ok(std::io::stdout().write_all(bytes)?),
    }
}

fn parse_hex(s: &str) -> Result<Vec<u8>> {
    hex::decode(s.trim()).context("ハッシュ値は 16 進で書いてください")
}

/// CLI の終了コード。README の「終了コード」と同じ。
mod exit_code {
    /// 成功した
    pub const OK: u8 = 0;
    /// 失敗した（下のどれにも当たらないもの。ファイルを読めない、設定の誤り、HSM の誤りなど）
    pub const FAILURE: u8 = 1;
    /// 要求を拒否した（reply・stamp。拒否の応答は書いた）
    pub const REJECTED: u8 = 2;
    /// 検証で不合格になった（verify。トークンそのものに問題がある）
    pub const VERIFY_FAILED: u8 = 3;
    /// コマンドの引数が誤っている
    pub const USAGE: u8 = 64;
}

/// サブコマンドの結果（成功のうち、終了コードを分けるもの）
enum Outcome {
    /// 終わった
    Done,
    /// 要求を拒否した（拒否の応答は書いた）
    Rejected,
}

fn main() -> ExitCode {
    let cli = match Cli::try_parse_from(normalize_args()) {
        Ok(c) => c,
        Err(e) => {
            // --help・--version は標準出力に書いて 0、引数の誤りは標準エラーに書いて USAGE
            let _ = e.print();
            return ExitCode::from(if e.use_stderr() {
                exit_code::USAGE
            } else {
                exit_code::OK
            });
        }
    };
    let is_verify = matches!(cli.cmd, Cmd::Verify(_));
    let done = |r: Result<()>| r.map(|()| Outcome::Done);
    let result = match cli.cmd {
        Cmd::Query(a) => done(run_query(a)),
        Cmd::Reply(a) => run_reply(a),
        Cmd::Certs(a) => done(run_certs(a)),
        Cmd::SerialInit(a) => done(run_serial_init(a)),
        Cmd::Serve(a) => done(run_serve(a)),
        Cmd::Cbom(a) => done(run_cbom(a)),
        Cmd::Stamp(a) => run_stamp(a),
        Cmd::HsmKeygen(a) => done(run_hsm_keygen(a)),
        Cmd::LmsKeygen(a) => done(run_lms_keygen(a)),
        Cmd::XmssKeygen(a) => done(run_xmss_keygen(a)),
        Cmd::Verify(a) => done(run_verify(a)),
    };
    ExitCode::from(match result {
        Ok(Outcome::Done) => exit_code::OK,
        Ok(Outcome::Rejected) => exit_code::REJECTED,
        Err(e) => {
            eprintln!("Error: {e:?}");
            failure_code(is_verify, &e)
        }
    })
}

/// 失敗の終了コード。verify で、ライブラリの誤りの種類が検証の不合格なら VERIFY_FAILED。
fn failure_code(is_verify: bool, e: &anyhow::Error) -> u8 {
    let kind = e
        .chain()
        .find_map(|c| c.downcast_ref::<pqctsa::Error>().map(pqctsa::Error::kind));
    if is_verify && kind.is_some_and(ErrorKind::is_verification_failure) {
        exit_code::VERIFY_FAILED
    } else {
        exit_code::FAILURE
    }
}

fn run_query(
    QueryArgs {
        data,
        digest,
        hash,
        tspolicy,
        no_nonce,
        cert,
        input,
        out,
        text,
    }: QueryArgs,
) -> Result<()> {
    let der = if let Some(p) = input {
        fs::read(&p).with_context(|| format!("要求を読めません: {}", p.display()))?
    } else {
        let hash = hash.get();
        let hashed_message = match (data, digest) {
            (Some(d), None) => hash.digest(
                &fs::read(&d).with_context(|| format!("データを読めません: {}", d.display()))?,
            ),
            (None, Some(h)) => parse_hex(&h)?,
            _ => bail!("--data か --digest のどちらかを指定してください"),
        };
        let req_policy = tspolicy
            .map(|o| {
                der::asn1::ObjectIdentifier::new(&o)
                    .with_context(|| format!("OID の形式が不正です: {o}"))
            })
            .transpose()?;
        request::build(&request::QueryParams {
            hash,
            hashed_message,
            req_policy,
            nonce: !no_nonce,
            cert_req: cert,
        })?
    };
    if text {
        write_out(out.as_deref(), text::request_text(&der)?.as_bytes())?;
    } else {
        write_out(out.as_deref(), &der)?;
    }
    Ok(())
}

fn run_reply(
    ReplyArgs {
        config,
        queryfile,
        input,
        token_in,
        out,
        text,
        token_out,
    }: ReplyArgs,
) -> Result<Outcome> {
    let (resp, issued) = match (input, queryfile, config) {
        (Some(p), _, _) => (
            fs::read(&p).with_context(|| format!("応答を読めません: {}", p.display()))?,
            None,
        ),
        (None, Some(q), Some(c)) => {
            let cfg = Config::load(&c)?;
            let mut tsa = Tsa::from_config(&cfg)?;
            let req = fs::read(&q).with_context(|| format!("要求を読めません: {}", q.display()))?;
            let (resp, issued) = tsa.respond(&req);
            (resp, Some(issued))
        }
        _ => bail!("--queryfile と --config、または --in を指定してください"),
    };
    // --in のときは、応答かトークンかを決める（発行したときは応答）
    let is_token = issued.is_none() && verify::input_is_token(&resp, token_in)?;
    if text {
        let s = if is_token {
            text::token_text(&resp)?
        } else {
            text::response_text(&resp)?
        };
        write_out(out.as_deref(), s.as_bytes())?;
    } else if token_out {
        let t = if is_token {
            resp.clone()
        } else {
            token_of(&resp)?
        };
        write_out(out.as_deref(), &t)?;
    } else {
        write_out(out.as_deref(), &resp)?;
    }
    // 発行の結果は標準エラーに出す（標準出力は応答のため）
    match issued {
        Some(Some(i)) => eprintln!(
            "発行しました: 通番 0x{:x}、genTime {}、ポリシー {}、{}、{} バイト",
            i.serial,
            i.gen_time,
            i.policy,
            i.algorithm.name(),
            resp.len()
        ),
        Some(None) => {
            eprintln!("要求を拒否しました（応答を書きました）");
            return Ok(Outcome::Rejected);
        }
        None => {}
    }
    Ok(Outcome::Done)
}

fn run_certs(
    CertsArgs {
        input,
        token_in,
        out,
        signer,
        der,
    }: CertsArgs,
) -> Result<()> {
    let b =
        fs::read(&input).with_context(|| format!("ファイルを読めません: {}", input.display()))?;
    let tc = if token_in {
        verify::input_is_token(&b, true)?;
        pqctsa::certs::from_token(&cms::content_info::ContentInfo::from_der(&b)?)?
    } else {
        pqctsa::certs::extract(&b)?
    };
    let chosen: Vec<&Certificate> = if signer {
        vec![tc.signer_cert().context(
            "署名者の証明書（TSA 証明書）がトークンに入っていません（SignerInfo の sid と合う証明書がない）",
        )?]
    } else {
        tc.certs.iter().collect()
    };
    let bytes = if der {
        pqctsa::rawcert::cert_der(chosen[0])?
    } else {
        let mut s = String::new();
        for c in &chosen {
            s += &pqctsa::rawcert::cert_pem(c)?;
        }
        s.into_bytes()
    };
    write_out(out.as_deref(), &bytes)?;
    // 何を出したかは標準エラーに出す（標準出力は証明書のため）
    eprintln!("証明書 {} 枚を出しました：", chosen.len());
    for c in &chosen {
        let mark = if tc.signer_cert() == Some(*c) {
            "（署名者＝TSA 証明書）"
        } else {
            ""
        };
        eprintln!("  subject: {}{mark}", c.tbs_certificate().subject());
    }
    Ok(())
}

fn run_serial_init(
    SerialInitArgs {
        config,
        node_id,
        generation,
    }: SerialInitArgs,
) -> Result<()> {
    let cfg = Config::load(&config)?;
    SerialAllocator::init(
        &cfg.serial.state_file,
        &cfg.serial.registry_file,
        node_id,
        generation,
    )?;
    println!("採番を初期化しました（ノード番号 {node_id}、世代 {generation}）");
    Ok(())
}

fn run_serve(
    ServeArgs {
        config,
        listen,
        rate_limit,
        read_timeout,
        connection_timeout,
        max_connections,
    }: ServeArgs,
) -> Result<()> {
    anyhow::ensure!(
        max_connections > 0,
        "--max-connections は 1 以上にしてください"
    );
    let cfg = Config::load(&config)?;
    let tsa = Tsa::from_config(&cfg)?;
    let opts = pqctsa::http::HttpOptions {
        rate_limit_per_sec: rate_limit,
        read_timeout: std::time::Duration::from_secs(read_timeout),
        connection_timeout: std::time::Duration::from_secs(connection_timeout),
        max_connections,
        publish_dir: cfg.publish.as_ref().map(|p| p.dir.clone()),
    };
    if let Some(d) = &opts.publish_dir {
        anyhow::ensure!(
            d.is_dir(),
            "[publish] の dir がフォルダではありません: {}",
            d.display()
        );
    }
    let rt = tokio::runtime::Runtime::new()?;
    rt.block_on(async move {
        let listener = tokio::net::TcpListener::bind(&listen)
            .await
            .with_context(|| format!("{listen} で待ち受けられません"))?;
        eprintln!(
            "待ち受けています: http://{}/（POST、application/timestamp-query）。Ctrl+C で止まります",
            listener.local_addr()?
        );
        if let Some(d) = &opts.publish_dir {
            eprintln!(
                "検証データを配っています: http://{}/pki/<ファイル名>（{}）",
                listener.local_addr()?,
                d.display()
            );
        }
        pqctsa::http::serve(listener, tsa, opts, async {
            let _ = tokio::signal::ctrl_c().await;
            eprintln!("止めます");
        })
        .await
    })?;
    Ok(())
}

fn run_cbom(CbomArgs { config, out }: CbomArgs) -> Result<()> {
    let cfg = Config::load(&config)?;
    let now = time::OffsetDateTime::now_utc()
        .replace_nanosecond(0)?
        .format(&time::format_description::well_known::Rfc3339)?;
    let bom = pqctsa::cbom::build(&cfg, &now)?;
    let mut text = serde_json::to_string_pretty(&bom)?;
    text.push('\n');
    match out {
        Some(p) => {
            fs::write(&p, text).with_context(|| format!("書けません: {}", p.display()))?;
            eprintln!("CBOM を書きました: {}", p.display());
        }
        None => print!("{text}"),
    }
    Ok(())
}

fn run_stamp(StampArgs { config, input, out }: StampArgs) -> Result<Outcome> {
    let cfg = Config::load(&config)?;
    let mut tsa = Tsa::from_config(&cfg)?;
    let req = fs::read(&input).with_context(|| format!("要求を読めません: {}", input.display()))?;
    let (resp, issued) = tsa.respond(&req);
    fs::write(&out, &resp).with_context(|| format!("応答を書けません: {}", out.display()))?;
    if let Some(i) = issued {
        println!(
            "発行しました: 通番 0x{:x}、genTime {}、ポリシー {}、{}、{} バイト",
            i.serial,
            i.gen_time,
            i.policy,
            i.algorithm.name(),
            resp.len()
        );
    } else {
        println!("要求を拒否しました（応答を書きました）");
        return Ok(Outcome::Rejected);
    }
    Ok(Outcome::Done)
}

fn run_hsm_keygen(
    HsmKeygenArgs {
        config,
        label,
        algorithm,
        composite,
        native,
        lms_levels,
        xmss_param,
        out,
    }: HsmKeygenArgs,
) -> Result<()> {
    let cfg = Config::load(&config)?;
    let hcfg = cfg
        .hsm
        .as_ref()
        .context("設定ファイルに [hsm] がありません")?;
    let hsm = pqctsa::hsm::Hsm::open(hcfg)?;
    let (spki, name) = match (algorithm, composite) {
        #[cfg(feature = "lms")]
        (None, None) if lms_levels.is_some() => {
            let levels = pqctsa::lms::parse_levels(lms_levels.as_deref().unwrap_or_default())?;
            (
                pqctsa::hsm::hss::generate_hss(&hsm, &levels, &label)?,
                format!("HSS-LMS {}", pqctsa::lms::levels_name(&levels)),
            )
        }
        #[cfg(not(feature = "lms"))]
        (None, None) if lms_levels.is_some() => {
            anyhow::bail!("HSS/LMS には lms 機能を付けてビルドしたときだけ対応します")
        }
        #[cfg(feature = "xmss")]
        (None, None) if xmss_param.is_some() => {
            let name = xmss_param.unwrap_or_default();
            let p = pqctsa::xmss::XmssParam::from_name(&name)
                .with_context(|| format!("知らない XMSS の組です: {name}"))?;
            (pqctsa::hsm::xmss::generate_xmss(&hsm, p, &label)?, p.name())
        }
        #[cfg(not(feature = "xmss"))]
        (None, None) if xmss_param.is_some() => {
            anyhow::bail!("XMSS には xmss 機能を付けてビルドしたときだけ対応します")
        }
        (Some(a), None) => {
            let alg = pqctsa::signer::Algorithm::from_name(&a)
                .with_context(|| format!("アルゴリズム {a} を知りません"))?;
            (
                pqctsa::hsm::generate_pq(&hsm, alg, &label)?,
                alg.name().to_string(),
            )
        }
        (None, Some(c)) => {
            let alg = pqctsa::composite::CompositeAlg::ALL
                .into_iter()
                .find(|x| x.name().eq_ignore_ascii_case(&c))
                .with_context(|| format!("コンポジット {c} を知りません"))?;
            let spki = if native {
                pqctsa::hsm::generate_composite_native(&hsm, alg, &label)?
            } else {
                pqctsa::hsm::generate_composite(&hsm, alg, &label)?
            };
            (spki, alg.name().to_string())
        }
        _ => {
            anyhow::bail!(
                "--algorithm、--composite、--lms-levels、--xmss-param のどれか 1 つを指定してください"
            )
        }
    };
    fs::write(&out, &spki).with_context(|| format!("公開鍵を書けません: {}", out.display()))?;
    println!(
        "HSM に鍵を作りました: ラベル {label}、{name}、公開鍵 {}",
        out.display()
    );
    Ok(())
}

#[cfg(feature = "lms")]
fn run_lms_keygen(
    LmsKeygenArgs {
        levels,
        key_out,
        state_out,
        pub_out,
    }: LmsKeygenArgs,
) -> Result<()> {
    let levels = pqctsa::lms::parse_levels(&levels)?;
    anyhow::ensure!(
        !pub_out.exists(),
        "公開鍵のファイルがすでにあります: {}（上書きしません）",
        pub_out.display()
    );
    let public = pqctsa::lms::generate_key_file(&levels, &key_out, &state_out)?;
    fs::write(&pub_out, pqctsa::lms::spki_der(&public)?)
        .with_context(|| format!("公開鍵を書けません: {}", pub_out.display()))?;
    let total: u32 = levels.iter().map(|p| p.height()).sum();
    println!(
        "HSS/LMS の鍵を作りました: {}（{} 層、署名できる回数 2^{total} = {}）、秘密鍵 {}、状態ファイル {}、公開鍵 {}",
        pqctsa::lms::levels_name(&levels),
        levels.len(),
        1u64 << total,
        key_out.display(),
        state_out.display(),
        pub_out.display()
    );
    Ok(())
}

#[cfg(not(feature = "lms"))]
fn run_lms_keygen(_: LmsKeygenArgs) -> Result<()> {
    anyhow::bail!("lms-keygen を使うには `lms` feature を有効にしてビルドしてください")
}

#[cfg(feature = "xmss")]
fn run_xmss_keygen(
    XmssKeygenArgs {
        param,
        key_out,
        state_out,
        pub_out,
    }: XmssKeygenArgs,
) -> Result<()> {
    use pqctsa::xmss;
    let p = xmss::XmssParam::from_name(&param).with_context(|| {
        format!("知らない XMSS の組です: {param}（例：XMSS-SHA2_10_256、XMSSMT-SHA2_20/2_256）")
    })?;
    anyhow::ensure!(
        !pub_out.exists(),
        "公開鍵のファイルがすでにあります: {}（上書きしません）",
        pub_out.display()
    );
    let t = std::time::Instant::now();
    let public = xmss::generate_key_file(p, &key_out, &state_out)?;
    fs::write(&pub_out, xmss::spki_der(p.mt, &public)?)
        .with_context(|| format!("公開鍵を書けません: {}", pub_out.display()))?;
    println!(
        "XMSS の鍵を作りました: {}（署名できる回数 2^{} = {}、{:.1} 秒）、秘密鍵 {}、状態ファイル {}、公開鍵 {}",
        p.name(),
        p.h,
        p.capacity_u64(),
        t.elapsed().as_secs_f64(),
        key_out.display(),
        state_out.display(),
        pub_out.display()
    );
    if !p.sp800_208_approved() {
        println!(
            "注意: {} は SP 800-208 が承認していない組です（RFC 8391 だけのもの）",
            p.name()
        );
    }
    Ok(())
}

#[cfg(not(feature = "xmss"))]
fn run_xmss_keygen(_: XmssKeygenArgs) -> Result<()> {
    anyhow::bail!("xmss-keygen を使うには `xmss` feature を有効にしてビルドしてください")
}

/// XMSS・XMSS^MT の検証の表示に添える組の名前と回数（ほかの方式では空）
fn xmss_detail(alg: pqctsa::signer::Algorithm, cert: &Certificate) -> String {
    use pqctsa::signer::Algorithm;
    if !matches!(alg, Algorithm::Xmss | Algorithm::XmssMt) {
        return String::new();
    }
    let pk = cert
        .tbs_certificate()
        .subject_public_key_info()
        .subject_public_key
        .raw_bytes();
    pqctsa::xmss::describe_public_key(alg == Algorithm::XmssMt, pk)
        .map_or_else(|_| String::new(), |d| format!("（{d}）"))
}

fn run_verify(
    VerifyArgs {
        input,
        token_in,
        query,
        data,
        digest,
        cert,
        ca,
        intermediates,
        crls,
        no_trust_anchor,
        require_cms_algorithm_protection,
    }: VerifyArgs,
) -> Result<()> {
    if cert.is_none() && ca.is_empty() && !no_trust_anchor {
        bail!(
            "信頼点を指定してください：--ca（信頼する CA の証明書）か --cert（信頼する TSA の証明書）。\
             署名だけを確かめる場合は --no-trust-anchor"
        );
    }
    let resp =
        fs::read(&input).with_context(|| format!("応答を読めません: {}", input.display()))?;
    let extra = cert.as_deref().map(read_cert).transpose()?;
    let opts = verify::VerifyOptions {
        require_cms_algorithm_protection,
        trust_anchors: read_cert_files(&ca)?,
        intermediates: read_cert_files(&intermediates)?,
        crls: crls
            .iter()
            .map(|p| {
                let b =
                    fs::read(p).with_context(|| format!("CRL を読めません: {}", p.display()))?;
                // 壊れた CRL ファイルは、トークンの不合格（終了コード 3）ではなく入力の誤り（1）。
                // ライブラリの誤りの種類（Format）を外すため、文だけを持つ誤りにする
                pqctsa::crl::parse_crls(&b)
                    .map_err(|e| anyhow::anyhow!("{e:#}"))
                    .with_context(|| format!("CRL を読めません: {}", p.display()))
            })
            .collect::<Result<Vec<_>>>()?
            .concat(),
        at: None,
    };
    let v = if verify::input_is_token(&resp, token_in)? {
        let token = cms::content_info::ContentInfo::from_der(&resp)?;
        verify::verify_token_with(&token, extra.as_ref(), &opts)?
    } else {
        verify::verify_response_with(&resp, extra.as_ref(), &opts)?
    };
    if let Some(q) = query {
        verify::check_against_request(&v, &fs::read(&q)?)?;
    }
    if let Some(d) = data {
        verify::check_against_data(&v, &fs::read(&d)?)?;
    }
    if let Some(h) = digest
        && v.tst.message_imprint.hashed_message.as_bytes() != parse_hex(&h)?
    {
        return Err(pqctsa::Error::new(
            ErrorKind::Mismatch,
            "ハッシュ値が messageImprint と一致しません",
        )
        .into());
    }
    let t = &v.tst;
    if v.trusted {
        println!("検証に成功しました");
    } else {
        println!("署名を検証しました（署名者の証明書は信頼点に結びつけていません）");
    }
    for w in &v.warnings {
        println!("  警告: {w}");
    }
    // XMSS・XMSS^MT は、ハッシュと木の高さを公開鍵から読んで添える
    println!(
        "  署名アルゴリズム: {}{}",
        v.algorithm.name(),
        xmss_detail(v.algorithm, &v.signer_cert)
    );
    println!("  ポリシー:         {}", t.policy);
    println!(
        "  通番:             0x{}",
        hex::encode(t.serial_number.as_bytes())
    );
    println!("  genTime:          {}", t.gen_time);
    if let Some(x509_cert::ext::pkix::name::GeneralName::DirectoryName(n)) = &t.tsa {
        println!("  TSA 名:           {n}（署名者の証明書と一致）");
    }
    println!(
        "  nonce:            {}",
        t.nonce.as_ref().map_or("なし".into(), |n| format!(
            "0x{}",
            hex::encode(n.as_bytes())
        ))
    );
    println!(
        "  署名者:           {}",
        v.signer_cert.tbs_certificate().subject()
    );
    println!("  トークンの大きさ: {} バイト", v.token_len);
    if v.revocation_checked {
        println!("  失効:             CRL で確かめました");
    } else {
        println!("  （失効（CRL・OCSP）は確かめていません。--crl で CRL を指定できます）");
    }
    Ok(())
}

/// 証明書のファイルを読む（DER は 1 つ、PEM は 1 つのファイルに複数入れられる）
fn read_cert_files(paths: &[PathBuf]) -> Result<Vec<Certificate>> {
    let mut out = Vec::new();
    for p in paths {
        let b = fs::read(p).with_context(|| format!("証明書を読めません: {}", p.display()))?;
        if b.starts_with(b"-----BEGIN") {
            out.extend(
                Certificate::load_pem_chain(&b)
                    .with_context(|| format!("証明書の形式が不正です: {}", p.display()))?,
            );
        } else {
            out.push(
                Certificate::from_der(&b)
                    .with_context(|| format!("証明書の形式が不正です: {}", p.display()))?,
            );
        }
    }
    Ok(out)
}

/// 証明書を読む（DER か PEM）
fn read_cert(p: &Path) -> Result<Certificate> {
    use der::DecodePem;
    let b = fs::read(p).with_context(|| format!("証明書を読めません: {}", p.display()))?;
    let c = if b.starts_with(b"-----BEGIN") {
        Certificate::from_pem(&b)
    } else {
        Certificate::from_der(&b)
    };
    c.with_context(|| format!("証明書の形式が不正です: {}", p.display()))
}
