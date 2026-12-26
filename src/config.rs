//! 設定ファイル（TOML）。アルゴリズムと鍵はポリシーごとに設定で切り替える。
use std::path::{Path, PathBuf};

use anyhow::{Context, bail};
use serde::Deserialize;

use crate::signer::{Algorithm, DigestAlg};

/// 設定ファイル全体。[`Config::load`] で読み、パスの補正と組み合わせの検査をしてから使う。
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// TSA 全体の動作（\[tsa\]）
    pub tsa: TsaConfig,
    /// シリアル番号の採番（\[serial\]）
    pub serial: SerialConfig,
    /// HSM（PKCS#11）。ポリシーで hsm_key を使うときに要る（docs/hsm-design.md）
    #[serde(default)]
    pub hsm: Option<HsmConfig>,
    /// ポリシーごとのアルゴリズム・鍵・証明書（\[\[policy\]\] の並び。1 つ以上要る）
    #[serde(rename = "policy")]
    pub policies: Vec<PolicyConfig>,
    /// 検証に要るデータ（CA・TSA の証明書、CRL）を HTTP で配る（serve だけが使う）
    #[serde(default)]
    pub publish: Option<PublishConfig>,
}

/// 検証データの公開。`dir` に置いたファイルを `GET /pki/<ファイル名>` で配る。
/// ファイルは要求のたびに読むので、CRL を置き換えれば次の要求から新しいものを返す。
/// 配るのは拡張子が .crl・.der・.cer・.crt・.pem・.p7c のファイルだけ（サブフォルダは配らない）。
/// 古い TSA 証明書や CRL も消さずに置いておけば、過去のトークンの検証に使える（保管）
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublishConfig {
    /// 配るファイルを置くフォルダ（相対パスは設定ファイルの置き場所から）
    pub dir: PathBuf,
}

/// TSA 全体の動作（\[tsa\]）
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TsaConfig {
    /// reqPolicy がない要求に使うポリシー OID
    pub default_policy: String,
    /// 宣言する精度（ミリ秒）。1000 以上なら秒で表す
    #[serde(default = "default_accuracy")]
    pub accuracy_ms: u32,
    /// 止める署名方式。この方式のポリシーを求める要求は unacceptedPolicy で拒否する。
    /// 設定は起動時（CLI では 1 回ごと）に読むので、書き換えれば次の要求から効く
    #[serde(default)]
    pub disabled_algorithms: Vec<Algorithm>,
    /// 止める要求のハッシュ（messageImprint）。このハッシュの要求は badAlg で拒否する
    #[serde(default)]
    pub disabled_hashes: Vec<DigestAlg>,
    /// 既定では使えない方式を、明示的に使えるようにする。対象は P-256・brainpoolP256r1・
    /// Ed25519 を含むコンポジット 5 種。相互運用試験などのときだけ書く
    #[serde(default)]
    pub enable_algorithms: Vec<Algorithm>,
    /// SLH-DSA の署名を同じ乱数で 2 回作り、一致を確かめてから使う（故障注入への対策）。
    /// 鍵ファイルの SLH-DSA だけに効く。HSM の鍵は HSM の対策に任せる。既定はオン。
    /// オフにすると、SLH-DSA の署名の時間がほぼ半分になる（署名後の自己検証はオン・オフによらず行う）
    #[serde(default = "default_true")]
    pub slh_dsa_double_sign: bool,
}

fn default_accuracy() -> u32 {
    1000
}

fn default_true() -> bool {
    true
}

/// シリアル番号の採番（\[serial\]）
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SerialConfig {
    /// 採番の状態ファイル
    pub state_file: PathBuf,
    /// 使ったノード番号と世代の記録
    pub registry_file: PathBuf,
    /// 1 回に予約するカウンタの数（既定 1 万件）
    #[serde(default = "default_reserve")]
    pub reserve: u64,
}

fn default_reserve() -> u64 {
    10_000
}

/// PKCS#11 モジュールとトークン。疑似 HSM（Kryoptic、自作）と本物の HSM は `module` で切り替える。
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HsmConfig {
    /// PKCS#11 モジュール（共有ライブラリ）
    pub module: PathBuf,
    /// トークンのラベル
    pub token_label: String,
    /// 利用者の PIN を入れた環境変数の名前（PIN は設定ファイルに書かない）
    #[serde(default = "default_pin_env")]
    pub pin_env: String,
}

fn default_pin_env() -> String {
    "PQCTSA_HSM_PIN".into()
}

/// 1 つのポリシー（\[\[policy\]\]）。ポリシー OID ごとに署名方式・鍵・証明書を決める
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyConfig {
    /// ポリシー OID（ドット区切りの文字列）。TSTInfo の policy に入れ、要求の reqPolicy と照らし合わせる
    pub oid: String,
    /// このポリシーの署名方式
    pub algorithm: Algorithm,
    /// 秘密鍵（PKCS#8 DER）のファイル。`hsm_key` とどちらか一方
    #[serde(default)]
    pub key: Option<PathBuf>,
    /// HSM の鍵のラベル（CKA_LABEL）。`key` とどちらか一方
    #[serde(default)]
    pub hsm_key: Option<String>,
    /// HSM でのコンポジットの鍵の持ち方（`pair`：方式1、`native`：方式2）。コンポジットで hsm_key のときだけ
    #[serde(default)]
    pub hsm_composite: Option<CompositeKeyMode>,
    /// HSS/LMS の鍵ファイル（`key`）の状態ファイル（次に使う葉の番号）。HSS-LMS を key で使うときに要る。
    /// 鍵を作ったとき（`pqctsa lms-keygen`）の状態ファイルを指定する。**バックアップから戻してはならない**
    #[serde(default)]
    pub lms_state: Option<PathBuf>,
    /// HSS/LMS の鍵ファイルで、一度に予約する葉の数（既定 100）。状態ファイルへの書き込みはこの数ごとに 1 回で、
    /// 再起動のたびに最大でこの数の葉を捨てる
    #[serde(default)]
    pub lms_reserve: Option<u64>,
    /// XMSS・XMSS^MT の鍵ファイル（`key`）の状態ファイル（次に使う番号）。XMSS・XMSSMT を key で使うときに要る。
    /// 鍵を作ったとき（`pqctsa xmss-keygen`）の状態ファイルを指定する。**バックアップから戻してはならない**
    #[serde(default)]
    pub xmss_state: Option<PathBuf>,
    /// XMSS の鍵ファイルで、一度に予約する番号の数（既定 100）
    #[serde(default)]
    pub xmss_reserve: Option<u64>,
    /// TSA 証明書（DER）
    pub cert: PathBuf,
    /// 中間 CA 証明書（DER）。TSA 証明書の発行元から順に、ルートの直下まで
    #[serde(default)]
    pub chain: Vec<PathBuf>,
    /// ルート CA 証明書（DER、自己署名）。`include_certs = "root"` のときに要る。書けば起動時に連なりも確かめる
    #[serde(default)]
    pub root: Option<PathBuf>,
    /// SignerInfo の digestAlgorithm（ML-DSA だけ。既定 SHA-512）。RFC 9882 3.3 節の表 1 の強さを満たすもの：
    /// ML-DSA-44 は SHA-256 以上・SHAKE128 以上、65 は SHA-384・SHA3-384 以上・SHAKE256、87 は SHA-512・SHA3-512・SHAKE256。
    /// SLH-DSA は RFC 9814、コンポジットは PH で決まるので書けない
    #[serde(default)]
    pub digest: Option<DigestAlg>,
    /// certReq=true の要求に、トークンへ入れる証明書の範囲（既定 `chain`）
    #[serde(default)]
    pub include_certs: IncludeCerts,
    /// TSTInfo の tsa（TSA 名）を入れるか（既定は入れない）。入れるときは TSA 証明書の subject を
    /// directoryName としてそのまま入れる（RFC 3161 §2.4.2：証明書の名前と一致しなければならない）
    #[serde(default)]
    pub tsa_name: bool,
}

/// certReq=true のときにトークンへ入れる証明書の範囲（ポリシーごと）。
/// どれを選んでも signingCertificateV2 が指すのは TSA 証明書だけ（中間 CA・ルートは署名の対象外）。
/// RFC 5035 では中間 CA・ルートの ESSCertIDv2 を 2 件目以降に入れることも任意で認められるが、未対応。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum IncludeCerts {
    /// TSA 証明書だけ（最も小さい。検証者が中間 CA を別に持つ場合）
    Tsa,
    /// TSA 証明書と中間 CA（`chain`）。ルートは検証者の信頼の起点として別に持つ前提（RFC 5280 の一般的な運用）
    #[default]
    Chain,
    /// TSA 証明書、中間 CA、ルート CA（`root`）。保管用など、トークンだけで経路を再現したいとき。
    /// ルートを入れても信頼の根拠にはならない（検証者は自分の信頼の起点と照合する）
    Root,
}

/// HSM でのコンポジットの鍵の持ち方。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CompositeKeyMode {
    /// 方式1：ML-DSA と古典成分の2つの標準の鍵（同じラベル、同じ CKA_ID）
    #[default]
    Pair,
    /// 方式2：CKM_COMP_SIG の1つの鍵（自作の疑似 HSM だけ）
    Native,
}

/// XMSS の設定：`xmss` 機能がなければ発行に使えない。鍵ファイルで使うなら xmss_state が要り、
/// ほかでは xmss_state・xmss_reserve を書けない
fn check_xmss(pol: &PolicyConfig) -> anyhow::Result<()> {
    let is_xmss = matches!(pol.algorithm, Algorithm::Xmss | Algorithm::XmssMt);
    if pol.algorithm.verify_only() {
        bail!(
            "ポリシー {} の {} は検証だけに対応しています（発行するには xmss 機能を付けてビルドしてください）",
            pol.oid,
            pol.algorithm.name()
        );
    }
    if is_xmss && pol.key.is_some() && pol.xmss_state.is_none() {
        bail!(
            "ポリシー {} は XMSS の鍵ファイルを使うので xmss_state（状態ファイル）を書いてください",
            pol.oid
        );
    }
    if (pol.xmss_state.is_some() || pol.xmss_reserve.is_some()) && (!is_xmss || pol.key.is_none()) {
        bail!(
            "ポリシー {} の xmss_state・xmss_reserve は、XMSS・XMSSMT を key（鍵ファイル）で使うときだけ書けます",
            pol.oid
        );
    }
    Ok(())
}

/// 状態のある署名（HSS-LMS・XMSS・XMSSMT）の同じ鍵ファイルを、2 つのポリシーで使わない。
/// ポリシーごとに別の状態ファイルを書くと、それぞれが同じ番号から使い、ワンタイムの鍵を 2 回使うため。
/// パスは、ファイルがあれば実際の場所（`canonicalize`）で比べる（書き方の違う同じファイルも見つける）
fn check_stateful_key_files(policies: &[PolicyConfig]) -> anyhow::Result<()> {
    let mut seen: Vec<(PathBuf, &str)> = vec![];
    for pol in policies {
        let stateful = matches!(
            pol.algorithm,
            Algorithm::HssLms | Algorithm::Xmss | Algorithm::XmssMt
        );
        let Some(key) = pol.key.as_ref().filter(|_| stateful) else {
            continue;
        };
        let real = std::fs::canonicalize(key).unwrap_or_else(|_| key.clone());
        if let Some((_, other)) = seen.iter().find(|(p, _)| *p == real) {
            bail!(
                "ポリシー {other} と {} が同じ鍵ファイルを使っています: {}（状態のある署名の鍵は 1 つのポリシーだけで使ってください。同じ番号を 2 回使うおそれがあります）",
                pol.oid,
                key.display()
            );
        }
        seen.push((real, &pol.oid));
    }
    Ok(())
}

/// HSS-LMS の状態ファイルの設定：鍵ファイルで使うなら lms_state が要り、ほかでは lms_state・lms_reserve を書けない
fn check_lms(pol: &PolicyConfig) -> anyhow::Result<()> {
    if pol.algorithm == Algorithm::HssLms && pol.key.is_some() && pol.lms_state.is_none() {
        bail!(
            "ポリシー {} は HSS-LMS の鍵ファイルを使うので lms_state（状態ファイル）を書いてください",
            pol.oid
        );
    }
    if (pol.lms_state.is_some() || pol.lms_reserve.is_some())
        && (pol.algorithm != Algorithm::HssLms || pol.key.is_none())
    {
        bail!(
            "ポリシー {} の lms_state・lms_reserve は、HSS-LMS を key（鍵ファイル）で使うときだけ書けます",
            pol.oid
        );
    }
    Ok(())
}

impl Config {
    /// 読み込んで、相対パスを設定ファイルの置き場所からのパスに直す。
    ///
    /// # Errors
    ///
    /// - ファイルを読めない、または TOML として不正（知らない項目を含む）なとき
    /// - ポリシーに key と hsm_key の両方がある、またはどちらもないとき
    /// - hsm_key を使うのに \[hsm\] がないとき
    /// - hsm_composite を、コンポジットを hsm_key で使う以外のポリシーに書いたとき
    /// - HSS-LMS を鍵ファイルで使うのに lms_state がないとき、またはそれ以外のポリシーに lms_state・lms_reserve を書いたとき
    /// - XMSS・XMSSMT を鍵ファイルで使うのに xmss_state がないとき、またはそれ以外のポリシーに xmss_state・xmss_reserve を書いたとき
    /// - 状態のある署名（HSS-LMS・XMSS・XMSSMT）の同じ鍵ファイルを、2 つのポリシーで使ったとき
    /// - include_certs = "root" なのに root がないとき
    /// - ポリシーが 1 つもないとき
    /// - tsa.enable_algorithms に、明示しなくても使える方式を書いたとき
    /// - 明示が要る方式のポリシーがあるのに tsa.enable_algorithms に書いていないとき
    /// - serial.reserve が 0 のとき
    pub fn load(path: &Path) -> crate::Result<Self> {
        crate::error::with(crate::ErrorKind::Config, || {
            let text = std::fs::read_to_string(path)
                .with_context(|| format!("設定ファイルを読めません: {}", path.display()))?;
            let mut cfg: Config = toml::from_str(&text).context("設定ファイルの形式が不正です")?;
            let base = path.parent().unwrap_or(Path::new("."));
            let fix = |p: &mut PathBuf| {
                if p.is_relative() {
                    *p = base.join(&*p);
                }
            };
            fix(&mut cfg.serial.state_file);
            fix(&mut cfg.serial.registry_file);
            if let Some(p) = &mut cfg.publish {
                fix(&mut p.dir);
            }
            if let Some(h) = &mut cfg.hsm {
                // モジュールは名前だけ（システムの検索パスに任せる）の場合もあるので、区切りを含むときだけ直す
                if h.module.components().count() > 1 {
                    fix(&mut h.module);
                }
            }
            for pol in &mut cfg.policies {
                if pol.key.is_some() == pol.hsm_key.is_some() {
                    bail!(
                        "ポリシー {} には key と hsm_key のどちらか一方を書いてください",
                        pol.oid
                    );
                }
                if pol.hsm_key.is_some() && cfg.hsm.is_none() {
                    bail!(
                        "ポリシー {} が hsm_key を使っていますが [hsm] がありません",
                        pol.oid
                    );
                }
                if pol.hsm_composite.is_some()
                    && (pol.hsm_key.is_none() || pol.algorithm.composite().is_none())
                {
                    bail!(
                        "ポリシー {} の hsm_composite は、コンポジットを hsm_key で使うときだけ書けます",
                        pol.oid
                    );
                }
                check_lms(pol)?;
                check_xmss(pol)?;
                if let Some(k) = &mut pol.key {
                    fix(k);
                }
                if let Some(s) = &mut pol.lms_state {
                    fix(s);
                }
                if let Some(s) = &mut pol.xmss_state {
                    fix(s);
                }
                fix(&mut pol.cert);
                pol.chain.iter_mut().for_each(fix);
                if let Some(r) = &mut pol.root {
                    fix(r);
                }
                if pol.include_certs == IncludeCerts::Root && pol.root.is_none() {
                    bail!(
                        "ポリシー {} は include_certs = \"root\" ですが root（ルート CA 証明書）がありません",
                        pol.oid
                    );
                }
            }
            if cfg.policies.is_empty() {
                bail!("ポリシーが 1 つもありません");
            }
            check_stateful_key_files(&cfg.policies)?;
            for a in &cfg.tsa.enable_algorithms {
                if !a.needs_explicit_enable() {
                    bail!(
                        "tsa.enable_algorithms の {} は、書かなくても使えます（書けるのは P-256・brainpoolP256r1・Ed25519 を含むコンポジットだけ）",
                        a.name()
                    );
                }
            }
            for pol in &cfg.policies {
                if pol.algorithm.needs_explicit_enable()
                    && !cfg.tsa.enable_algorithms.contains(&pol.algorithm)
                {
                    bail!(
                        "ポリシー {} の {} は既定では使えません（P-256 などの 128 ビット級の曲線を含むため）。\
                     相互運用試験などで使うときは [tsa] の enable_algorithms に書いてください",
                        pol.oid,
                        pol.algorithm.name()
                    );
                }
            }
            if cfg.serial.reserve == 0 {
                bail!("serial.reserve は 1 以上にしてください");
            }
            Ok(cfg)
        })
    }
}
