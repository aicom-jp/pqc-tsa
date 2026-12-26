//! pqctsa の XMSS・XMSS^MT の署名（鍵ファイルの署名の部分）の試験データを書く（`xmss` 機能）。
//! scripts/interop-bc-xmss.sh から使い、Bouncy Castle で検証する。
//!
//! 使い方:
//!   xmss_vectors <出力> <組の名前,...> <番号>
//!
//! 組ごとに鍵を作り、指定の番号で署名して、1 行に「組 公開鍵 メッセージ 署名」（16 進）を書く。
//! 組の名前は `XMSS-SHA2_10_256`・`XMSSMT-SHA2_20/2_256` の形。番号が容量を超える組は最後の番号を使う。
#[cfg(feature = "xmss")]
fn main() {
    use pqctsa::xmss::{XmssParam, XmssPrivateKey, XmssTrees};
    let args: Vec<String> = std::env::args().collect();
    assert!(
        args.len() == 4,
        "使い方: xmss_vectors <出力> <組の名前,...> <番号>"
    );
    let idx: u64 = args[3].parse().expect("番号");
    let mut out = String::new();
    for name in args[2].split(',') {
        let p = XmssParam::from_name(name).unwrap_or_else(|| panic!("知らない組です: {name}"));
        let t = std::time::Instant::now();
        let mut trees = XmssTrees::new(XmssPrivateKey::generate(p).expect("鍵"));
        let i = idx.min(p.capacity_u64() - 1);
        let msg = format!("pqctsa XMSS test vector {name} {i}");
        let sig = trees.sign_at(i, msg.as_bytes()).expect("署名");
        out.push_str(
            &[
                name,
                &hex::encode(trees.public_key()),
                &hex::encode(msg),
                &hex::encode(&sig),
            ]
            .join(" "),
        );
        out.push('\n');
        eprintln!(
            "  {name}：番号 {i}、署名 {} バイト（{:.1} 秒）",
            sig.len(),
            t.elapsed().as_secs_f64()
        );
    }
    std::fs::write(&args[1], out).expect("書けません");
}

#[cfg(not(feature = "xmss"))]
fn main() {
    eprintln!("xmss 機能を付けてビルドしてください（--features xmss）");
    std::process::exit(2);
}
