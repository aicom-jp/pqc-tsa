//! 状態のある署名（HSS/LMS・XMSS）の、1 件の発行にかかる時間と、起動の時間を測る。
//!
//! 使い方（最適化したビルドで測る）：
//!   cargo run --release --features slh-dsa,lms,xmss --example latency_hbs [組,...]
//!
//! 組を省くと、HSS/LMS の `H10/W8` と `H10/W8,H10/W8`、XMSS の `XMSS-SHA2_10_256`、XMSS^MT の
//! `XMSSMT-SHA2_20/2_256` を測る。
//! 組は `HSS:H10/W8,H10/W8` のように `HSS:` を付けるか、`XMSS-SHA2_10_256`・`XMSSMT-SHA2_20/2_256` の名前で書く
//! （区切りは `;`）。
//!
//! 組ごとに、鍵ファイルの鍵を一時フォルダに作り、試験用の SLH-DSA のルート（testdata/pki/slhdsa/root.*）で
//! TSA 証明書を発行して、次を測る。予約の数は既定（100）。
//! 1. 鍵の生成の時間
//! 2. 起動の時間（設定を読んで TSA を作るまで。鍵の読み込み、木の計算、状態ファイルを開いて予約するまで）
//! 3. 1 件の発行の時間（要求の解析・採番・署名・応答の組み立て）を 200 回。予約が尽きて状態ファイルを
//!    書き直す回（署名の状態は 1 件目と 101 件目、通番は設定の予約ごと）を含む。遅かった 3 回を、
//!    何件目かと一緒に出す
//!
//! 鍵と状態は一時フォルダに作り、最後に消す。リポジトリの状態には触れない。
#[cfg(all(feature = "lms", feature = "xmss", feature = "slh-dsa"))]
fn main() {
    run::main();
}

#[cfg(not(all(feature = "lms", feature = "xmss", feature = "slh-dsa")))]
fn main() {
    eprintln!("--features slh-dsa,lms,xmss でビルドしてください");
}

#[cfg(all(feature = "lms", feature = "xmss", feature = "slh-dsa"))]
mod run {
    use std::{
        fs,
        path::{Path, PathBuf},
        time::{Duration, Instant},
    };

    use der::Decode;
    use pqctsa::{
        certgen::issue_tsa_cert,
        config::Config,
        lms,
        request::{QueryParams, build},
        serial::SerialAllocator,
        signer::{Algorithm, DigestAlg, load_signer},
        tsa::Tsa,
        xmss,
    };
    use x509_cert::Certificate;

    const POLICY: &str = "0.1.2.11.1";
    const RESERVE: u64 = 100;
    const N: usize = 200;

    fn pki(p: &str) -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("testdata/pki/slhdsa")
            .join(p)
    }

    fn slash(p: &Path) -> String {
        p.display().to_string().replace('\\', "/")
    }

    /// 鍵を作り、TSA 証明書を発行して、設定を書く。(設定のパス, 鍵の生成の時間) を返す
    fn setup(dir: &Path, name: &str) -> (PathBuf, Duration) {
        let (key, state, cert) = (
            dir.join("tsa.p8"),
            dir.join("tsa.state"),
            dir.join("tsa.der"),
        );
        let t0 = Instant::now();
        let (alg, algorithm, state_key, public) = if let Some(levels) = name.strip_prefix("HSS:") {
            let public =
                lms::generate_key_file(&lms::parse_levels(levels).unwrap(), &key, &state).unwrap();
            (Algorithm::HssLms, "HSS-LMS", "lms", public)
        } else {
            let p = xmss::XmssParam::from_name(name)
                .unwrap_or_else(|| panic!("知らない組です: {name}"));
            let public = xmss::generate_key_file(p, &key, &state).unwrap();
            if p.mt {
                (Algorithm::XmssMt, "XMSSMT", "xmss", public)
            } else {
                (Algorithm::Xmss, "XMSS", "xmss", public)
            }
        };
        let keygen = t0.elapsed();
        let raw = fs::read(pki("root.key")).unwrap();
        let p8 = pem_rfc7468::decode_vec(&raw).unwrap().1;
        let ca_key = load_signer(Algorithm::SlhDsaSha2_256s, &p8).unwrap();
        let root = Certificate::from_der(&fs::read(pki("root.der")).unwrap()).unwrap();
        fs::write(
            &cert,
            issue_tsa_cert(&root, ca_key.as_ref(), alg, &public).unwrap(),
        )
        .unwrap();
        let text = format!(
            "[tsa]\ndefault_policy = \"{POLICY}\"\n[serial]\nstate_file = \"{}\"\nregistry_file = \"{}\"\n\
             [[policy]]\noid = \"{POLICY}\"\nalgorithm = \"{algorithm}\"\nkey = \"{}\"\n{state_key}_state = \"{}\"\n\
             {state_key}_reserve = {RESERVE}\ncert = \"{}\"\nroot = \"{}\"\n",
            slash(&dir.join("serial.state")),
            slash(&dir.join("serial.registry")),
            slash(&key),
            slash(&state),
            slash(&cert),
            slash(&pki("root.der"))
        );
        let path = dir.join("tsa.toml");
        fs::write(&path, text).unwrap();
        (path, keygen)
    }

    fn query() -> Vec<u8> {
        build(&QueryParams {
            hash: DigestAlg::Sha256,
            hashed_message: DigestAlg::Sha256.digest(b"latency"),
            req_policy: Some(POLICY.parse().unwrap()),
            nonce: true,
            cert_req: true,
        })
        .unwrap()
    }

    /// （中央値、95 パーセンタイル、最大）
    fn stats(mut v: Vec<Duration>) -> (Duration, Duration, Duration) {
        v.sort();
        // 測る回数は数百なので、f64 との変換で桁は落ちず、添字は負にならない
        #[allow(
            clippy::cast_precision_loss,
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss
        )]
        let p = |q: f64| v[((v.len() as f64 - 1.0) * q).round() as usize];
        (p(0.5), p(0.95), *v.last().unwrap())
    }

    fn ms(d: Duration) -> String {
        format!("{:.2}", d.as_secs_f64() * 1000.0)
    }

    pub fn main() {
        let arg = std::env::args().nth(1);
        let names: Vec<&str> = match &arg {
            Some(a) => a.split(';').collect(),
            None => vec![
                "HSS:H10/W8",
                "HSS:H10/W8,H10/W8",
                "XMSS-SHA2_10_256",
                "XMSSMT-SHA2_20/2_256",
            ],
        };
        println!("状態のある署名の時間。単位はミリ秒。予約の数は {RESERVE}、発行は {N} 回");
        println!(
            "{:<28} {:>10} {:>10} {:>9} {:>9} {:>9}  遅かった 3 回（何件目:時間）",
            "組", "鍵の生成", "起動", "中央値", "95%", "最大"
        );
        for name in names {
            let dir = std::env::temp_dir().join(format!(
                "pqctsa-latency-hbs-{}-{}",
                name.replace([':', '/', ','], "_"),
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            let (path, keygen) = setup(&dir, name);
            let cfg = Config::load(&path).unwrap();
            SerialAllocator::init(&cfg.serial.state_file, &cfg.serial.registry_file, 1, 1).unwrap();
            let t0 = Instant::now();
            let mut t = Tsa::from_config(&cfg).unwrap();
            let startup = t0.elapsed();
            let q = query();
            let mut v = Vec::with_capacity(N);
            for _ in 0..N {
                let t0 = Instant::now();
                let (_, ok) = t.respond(&q);
                let d = t0.elapsed();
                assert!(ok.is_some(), "{name} で発行できません");
                v.push(d);
            }
            drop(t);
            let mut slow: Vec<(usize, Duration)> = v.iter().copied().enumerate().collect();
            slow.sort_by_key(|a| std::cmp::Reverse(a.1));
            let turns = slow[..3]
                .iter()
                .map(|(i, d)| format!("#{}:{}", i + 1, ms(*d)))
                .collect::<Vec<_>>()
                .join(" ");
            let (med, p95, max) = stats(v);
            println!(
                "{:<28} {:>10} {:>10} {:>9} {:>9} {:>9}  {}",
                name.strip_prefix("HSS:").unwrap_or(name),
                ms(keygen),
                ms(startup),
                ms(med),
                ms(p95),
                ms(max),
                turns
            );
            let _ = fs::remove_dir_all(&dir);
        }
    }
}
