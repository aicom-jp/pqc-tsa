//! トークンの大きさの影響を署名方式ごとに比べる。
//!
//! 使い方（最適化したビルドで測る）：
//!   cargo run --release --features slh-dsa --example token_size
//!   cargo run --release --features slh-dsa,lms,xmss --example token_size   # HSS/LMS・XMSS も測る
//!   cargo run --release --features slh-dsa --example token_size -- --rate 50 --bandwidth 10 --limits 16384,65536
//!
//! 試験用の設定（config/tsa.test.toml・tsa.test-composite.toml・tsa.test-slhdsa.toml と、
//! testdata/pki/slhdsa の鍵で作る SLH-DSA の f 系）のポリシーごとに、1 件ずつ発行して次を出す。
//! `slh-dsa,lms,xmss` の機能で動かすと、状態のある署名（HSS/LMS の `H10/W8` と `H10/W8,H10/W8`、
//! `XMSS-SHA2_10_256`、`XMSSMT-SHA2_20/2_256`）も測る。鍵は一時フォルダに作り、TSA 証明書は
//! SLH-DSA と同じく試験用の SLH-DSA のルート（testdata/pki/slhdsa/root.*）で発行する（証明書は TSA 証明書の 1 枚）。
//!
//! - 大きさ：応答（TimeStampResp）のバイト数。証明書を入れたとき（certReq=true）と入れないとき
//! - 応答時間：発行の処理の中央値と、回線の速さ（`--bandwidth`、Mbps）で送るのにかかる時間
//! - 帯域：1 秒に `--rate` 件を返すのに要る回線の速さ（Mbps）
//! - 保存容量：100 万件を保存するのに要る容量（GB。証明書あり）
//! - クライアントの受信上限：`--limits`（バイト、コンマ区切り）に収まるか（証明書あり）
//!
//! 受信上限の既定値（16・32・64 KiB）は、よくある受信バッファの大きさを目安に置いたもので、
//! 特定のクライアントの上限ではない。実際に使うクライアントの上限を `--limits` で渡す。
//! `slh-dsa` の機能を付けずに動かすと、SLH-DSA は飛ばす。
//!
//! 採番の状態は一時フォルダに作るので、target/tsa-run などの状態には触れない。
use std::{
    fmt::Write as _,
    path::Path,
    time::{Duration, Instant},
};

use pqctsa::{
    config::Config,
    request::{QueryParams, build},
    serial::SerialAllocator,
    signer::DigestAlg,
    tsa::Tsa,
};

/// 引数で変えられる前提
struct Opts {
    /// 1 秒あたりの発行件数（帯域の計算に使う）
    rate: f64,
    /// 回線の速さ（Mbps。転送時間の計算に使う）
    bandwidth_mbps: f64,
    /// クライアントの受信上限（バイト）
    limits: Vec<usize>,
}

fn parse_args() -> Opts {
    let mut o = Opts {
        rate: 10.0,
        bandwidth_mbps: 10.0,
        limits: vec![16 * 1024, 32 * 1024, 64 * 1024],
    };
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        let mut val = || {
            args.next()
                .unwrap_or_else(|| panic!("{a} に値がありません"))
        };
        match a.as_str() {
            "--rate" => o.rate = val().parse().expect("--rate は数で指定します"),
            "--bandwidth" => {
                o.bandwidth_mbps = val().parse().expect("--bandwidth は数（Mbps）で指定します");
            }
            "--limits" => {
                o.limits = val()
                    .split(',')
                    .map(|s| {
                        s.trim()
                            .parse()
                            .expect("--limits はバイト数をコンマで区切ります")
                    })
                    .collect();
            }
            _ => panic!("知らない引数です：{a}（--rate・--bandwidth・--limits）"),
        }
    }
    assert!(
        o.rate > 0.0 && o.bandwidth_mbps > 0.0,
        "--rate と --bandwidth は 0 より大きくします"
    );
    o
}

fn tsa(config: &str, tag: &str) -> (Tsa, Config) {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut cfg = Config::load(&root.join(config)).unwrap();
    let dir = std::env::temp_dir().join(format!("pqctsa-size-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    cfg.serial.state_file = dir.join("serial.state");
    cfg.serial.registry_file = dir.join("serial.registry");
    SerialAllocator::init(&cfg.serial.state_file, &cfg.serial.registry_file, 1, 1).unwrap();
    (Tsa::from_config(&cfg).unwrap(), cfg)
}

/// SLH-DSA の f 系 6 種の設定を一時フォルダに書く（証明書はルート直下の TSA 証明書だけ）
fn f_config() -> String {
    let pki = Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/pki/slhdsa");
    let dir = std::env::temp_dir().join(format!("pqctsa-size-fcfg-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut text = "[tsa]\ndefault_policy = \"0.1.2.7.1\"\n[serial]\nstate_file = \"s\"\nregistry_file = \"r\"\n".to_string();
    let path = |name: String| pki.join(name).display().to_string().replace('\\', "/");
    for (i, f) in [
        "sha2-128f",
        "sha2-192f",
        "sha2-256f",
        "shake-128f",
        "shake-192f",
        "shake-256f",
    ]
    .iter()
    .enumerate()
    {
        write!(
            text,
            "[[policy]]\noid = \"0.1.2.7.{}\"\nalgorithm = \"slh-dsa-{f}\"\nkey = \"{}\"\ncert = \"{}\"\n",
            i + 1,
            path(format!("tsa-{f}.p8")),
            path(format!("tsa-{f}.der")),
        )
        .unwrap();
    }
    let p = dir.join("tsa.toml");
    std::fs::write(&p, text).unwrap();
    p.display().to_string()
}

fn query(policy: &str, cert_req: bool) -> Vec<u8> {
    build(&QueryParams {
        hash: DigestAlg::Sha512,
        hashed_message: DigestAlg::Sha512.digest(b"token-size"),
        req_policy: Some(policy.parse().unwrap()),
        nonce: true,
        cert_req,
    })
    .unwrap()
}

/// 1 つの署名方式の測定結果
struct Row {
    name: String,
    with_certs: usize,
    without_certs: usize,
    issue_median: Duration,
}

fn measure(t: &mut Tsa, oid: &str, name: String) -> Row {
    let q_with = query(oid, true);
    let q_without = query(oid, false);
    let (with, ok) = t.respond(&q_with);
    assert!(ok.is_some(), "{oid} で発行できません");
    let (without, ok) = t.respond(&q_without);
    assert!(ok.is_some(), "{oid} で発行できません");
    // 1 回目で遅さを見て回数を決める（SLH-DSA の s 系は 1 件に数百ミリ秒かかる）
    let t0 = Instant::now();
    t.respond(&q_with);
    let first = t0.elapsed();
    let n = if first > Duration::from_millis(200) {
        3
    } else {
        50
    };
    let mut v: Vec<Duration> = (0..n)
        .map(|_| {
            let t0 = Instant::now();
            t.respond(&q_with);
            t0.elapsed()
        })
        .collect();
    v.sort();
    Row {
        name,
        with_certs: with.len(),
        without_certs: without.len(),
        issue_median: v[v.len() / 2],
    }
}

// 大きさはせいぜい数十万バイトなので、f64 にしても桁は落ちない
#[allow(clippy::cast_precision_loss)]
fn kib(n: usize) -> String {
    format!("{:.1}", n as f64 / 1024.0)
}

fn main() {
    let o = parse_args();
    let mut sets = vec![
        ("config/tsa.test.toml".to_string(), "mldsa"),
        ("config/tsa.test-composite.toml".to_string(), "composite"),
    ];
    if cfg!(feature = "slh-dsa") {
        sets.push(("config/tsa.test-slhdsa.toml".to_string(), "slhdsa"));
        sets.push((f_config(), "slhdsa-f"));
    } else {
        eprintln!("slh-dsa の機能なしでビルドしたので、SLH-DSA は飛ばします");
    }

    let mut rows = Vec::new();
    for (config, tag) in &sets {
        let (mut t, cfg) = tsa(config, tag);
        let mut seen = Vec::new();
        for p in &cfg.policies {
            if seen.contains(&p.algorithm) {
                continue;
            }
            seen.push(p.algorithm);
            rows.push(measure(&mut t, &p.oid, p.algorithm.name().to_string()));
        }
    }
    hbs::measure_all(&mut rows);

    print_tables(&o, &rows);
}

/// 状態のある署名（HSS/LMS・XMSS）。組ごとに鍵と TSA 証明書を一時フォルダに作って測る
#[cfg(all(feature = "lms", feature = "xmss", feature = "slh-dsa"))]
mod hbs {
    use std::{fs, path::Path};

    use der::Decode;
    use pqctsa::{
        certgen::issue_tsa_cert,
        lms,
        signer::{Algorithm, load_signer},
        xmss,
    };
    use x509_cert::Certificate;

    use super::{Row, measure, tsa};

    const POLICY: &str = "0.1.2.11.1";
    const SETS: [&str; 4] = [
        "HSS:H10/W8",
        "HSS:H10/W8,H10/W8",
        "XMSS-SHA2_10_256",
        "XMSSMT-SHA2_20/2_256",
    ];

    fn slash(p: &Path) -> String {
        p.display().to_string().replace('\\', "/")
    }

    /// 鍵を作り、TSA 証明書を発行して、設定を書く。設定のパスを返す
    fn setup(dir: &Path, name: &str) -> String {
        let pki = Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/pki/slhdsa");
        let (key, state, cert) = (
            dir.join("tsa.p8"),
            dir.join("tsa.state"),
            dir.join("tsa.der"),
        );
        let (alg, algorithm, state_key, public) = if let Some(levels) = name.strip_prefix("HSS:") {
            let public =
                lms::generate_key_file(&lms::parse_levels(levels).unwrap(), &key, &state).unwrap();
            (Algorithm::HssLms, "HSS-LMS", "lms", public)
        } else {
            let p = xmss::XmssParam::from_name(name).unwrap();
            let public = xmss::generate_key_file(p, &key, &state).unwrap();
            if p.mt {
                (Algorithm::XmssMt, "XMSSMT", "xmss", public)
            } else {
                (Algorithm::Xmss, "XMSS", "xmss", public)
            }
        };
        let raw = fs::read(pki.join("root.key")).unwrap();
        let p8 = pem_rfc7468::decode_vec(&raw).unwrap().1;
        let ca_key = load_signer(Algorithm::SlhDsaSha2_256s, &p8).unwrap();
        let root = Certificate::from_der(&fs::read(pki.join("root.der")).unwrap()).unwrap();
        fs::write(
            &cert,
            issue_tsa_cert(&root, ca_key.as_ref(), alg, &public).unwrap(),
        )
        .unwrap();
        // 採番の状態は super::tsa が一時フォルダに作り直す
        let text = format!(
            "[tsa]\ndefault_policy = \"{POLICY}\"\n[serial]\nstate_file = \"s\"\nregistry_file = \"r\"\n\
             [[policy]]\noid = \"{POLICY}\"\nalgorithm = \"{algorithm}\"\nkey = \"{}\"\n{state_key}_state = \"{}\"\n\
             cert = \"{}\"\nroot = \"{}\"\n",
            slash(&key),
            slash(&state),
            slash(&cert),
            slash(&pki.join("root.der"))
        );
        let path = dir.join("tsa.toml");
        fs::write(&path, text).unwrap();
        slash(&path)
    }

    pub(super) fn measure_all(rows: &mut Vec<Row>) {
        for (i, name) in SETS.iter().enumerate() {
            let dir =
                std::env::temp_dir().join(format!("pqctsa-size-hbskey{i}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            let config = setup(&dir, name);
            let (mut t, _) = tsa(&config, &format!("hbs{i}"));
            let label = match name.strip_prefix("HSS:") {
                Some(levels) => format!("HSS-LMS {levels}"),
                None => (*name).to_string(),
            };
            rows.push(measure(&mut t, POLICY, label));
            drop(t);
            let _ = fs::remove_dir_all(&dir);
        }
    }
}

#[cfg(not(all(feature = "lms", feature = "xmss", feature = "slh-dsa")))]
mod hbs {
    pub(super) fn measure_all(_rows: &mut Vec<super::Row>) {
        eprintln!("slh-dsa,lms,xmss の機能なしでビルドしたので、HSS/LMS・XMSS は飛ばします");
    }
}

#[allow(clippy::cast_precision_loss)]
fn print_tables(o: &Opts, rows: &[Row]) {
    println!("## 大きさと保存容量");
    println!();
    println!(
        "| 署名方式 | 証明書あり（KiB） | 証明書なし（KiB） | 100 万件の保存（GB、証明書あり） |"
    );
    println!("| --- | ---: | ---: | ---: |");
    for r in rows {
        println!(
            "| {} | {} | {} | {:.1} |",
            r.name,
            kib(r.with_certs),
            kib(r.without_certs),
            r.with_certs as f64 * 1e6 / 1e9
        );
    }

    println!();
    println!(
        "## 応答時間と帯域（回線 {} Mbps、1 秒に {} 件、証明書あり）",
        o.bandwidth_mbps, o.rate
    );
    println!();
    println!(
        "| 署名方式 | 発行の処理（ms、中央値） | 転送（ms） | 合計（ms） | 要る帯域（Mbps） |"
    );
    println!("| --- | ---: | ---: | ---: | ---: |");
    for r in rows {
        let bits = r.with_certs as f64 * 8.0;
        let issue = r.issue_median.as_secs_f64() * 1000.0;
        let transfer = bits / (o.bandwidth_mbps * 1e6) * 1000.0;
        println!(
            "| {} | {:.2} | {:.2} | {:.2} | {:.2} |",
            r.name,
            issue,
            transfer,
            issue + transfer,
            bits * o.rate / 1e6
        );
    }

    println!();
    println!("## クライアントの受信上限（証明書あり / なし）");
    println!();
    let heads: Vec<String> = o
        .limits
        .iter()
        .map(|l| format!("{} KiB", kib(*l)))
        .collect();
    println!("| 署名方式 | {} |", heads.join(" | "));
    println!("| --- |{}", " :---: |".repeat(o.limits.len()));
    for r in rows {
        let marks: Vec<String> = o
            .limits
            .iter()
            .map(|&l| {
                let m = |n: usize| if n <= l { "○" } else { "×" };
                format!("{} / {}", m(r.with_certs), m(r.without_certs))
            })
            .collect();
        println!("| {} | {} |", r.name, marks.join(" | "));
    }
}
