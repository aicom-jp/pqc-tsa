//! 停電に強い状態ファイル（2 つの枠）。通番の採番（[`crate::serial`]）と、状態のある署名（HSS/LMS・XMSS）の
//! 鍵ファイルの状態ファイルで使う。
//!
//! 一時ファイルに書いて名前を付け替える方法は、Windows では名前の付け替えをディスクまで書き切ったことを
//! 確かめる手段が標準のライブラリにない（Linux などはフォルダを fsync できる）。停電で付け替えが失われると
//! 予約の上限が前の値に戻り、同じ番号（通番・ワンタイムの鍵）を二度使うおそれがある。そこで、名前の付け替えを
//! しない形にした。
//!
//! - ファイルは大きさが決まった 2 つの枠（各 [`SLOT`] バイト）からなる。それぞれの枠に、中身（TOML）と、
//!   そのチェックサム（SHA-256）を書く。
//! - 値を進めるときは、古いほうの枠だけをその場で書き換え、`sync_all`（Windows の FlushFileBuffers、
//!   ほかの OS の fsync）が返ってから新しい値を使う。ファイルの大きさも名前も変わらない。
//! - 読むときは、チェックサムの合う枠のうち値（予約の上限）が大きいほうを使う。
//! - **片方の枠しか読めないとき**は、2 つの場合を見分けられない。
//!   1. 書いている途中で電源が落ちて、新しい枠が壊れた（新しい予約はまだ 1 つも使っていない）。
//!   2. 書き終えて予約を使ったあとで、新しい枠がディスクの劣化などで読めなくなった（新しい予約を使った）。
//!
//!   2 のときに前の値から続けると、同じ番号を二度使う。そこで、どちらの場合でも、読める枠の値に
//!   1 回分の予約の幅（枠に `step` として書いておく）を足した値から続ける（[`resume`]）。1 のときは
//!   1 回分の番号を捨てるだけで済む。このときは注意を表示する。
//! - 幅を書いていない以前の形の枠しか読めないときは、どこまで使ったか分からないので使わない。
//! - 枠に書く `step` は、次にその枠から予約を進めるときの幅以上でなければならない。予約数の設定を大きくした
//!   ときは、予約を進める前に、今の上限と新しい幅を書き直す（[`resume`]）。
//! - 両方の枠が壊れていれば使わない。
//! - ファイルを作ったことが停電で失われた場合は、状態ファイルがないので起動しない（同じ番号を使うことはない）。
use std::{
    fs::File,
    io::{Read, Seek, SeekFrom, Write},
    path::Path,
};

use anyhow::{Result, bail, ensure};
use aws_lc_rs::digest;
use serde::{Serialize, de::DeserializeOwned};

/// 1 つの枠の大きさ（バイト）。ファイルは 2 つの枠で `2 * SLOT` バイト
pub(crate) const SLOT: usize = 512;

const CHECK: &str = "check = \"";

/// 枠のバイト列を作る（説明の行 ‖ 中身の TOML ‖ チェックサムの行 ‖ 空白で埋める ‖ 最後に改行）
pub(crate) fn encode<T: Serialize>(header: &str, value: &T) -> Result<Vec<u8>> {
    let body = format!("# {header}\n{}", toml::to_string(value)?);
    let check = hex::encode(digest::digest(&digest::SHA256, body.as_bytes()));
    let mut out = format!("{body}{CHECK}{check}\"\n").into_bytes();
    ensure!(out.len() < SLOT, "状態ファイルの枠に収まりません");
    out.resize(SLOT - 1, b' ');
    out.push(b'\n');
    Ok(out)
}

/// 枠を読む。チェックサムが合わない・形が違うときは None（書いている途中で壊れた枠）
pub(crate) fn decode<T: DeserializeOwned>(b: &[u8]) -> Option<T> {
    let text = std::str::from_utf8(b).ok()?.trim_end();
    let at = text.rfind(CHECK)?;
    let (body, check) = text.split_at(at);
    let check = check.strip_prefix(CHECK)?.strip_suffix('"')?;
    if hex::encode(digest::digest(&digest::SHA256, body.as_bytes())) != check {
        return None;
    }
    toml::from_str(body).ok()
}

/// 新しく作ったファイルの名前を、できるだけディスクに書き切る（フォルダの同期）。
/// 失敗しても安全には響かない（状態ファイルがなければ起動しない）ので、誤りは無視する。
fn sync_dir(path: &Path) {
    let dir = match path.parent() {
        Some(d) if !d.as_os_str().is_empty() => d,
        _ => Path::new("."),
    };
    let mut o = std::fs::OpenOptions::new();
    o.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // フォルダを開くには FILE_FLAG_BACKUP_SEMANTICS が要る。FlushFileBuffers には書き込みの権利が要る
        o.write(true).custom_flags(0x0200_0000);
    }
    if let Ok(d) = o.open(dir) {
        let _ = d.sync_all();
    }
}

/// 開いている 2 つの枠の状態ファイル。
pub(crate) struct SlotFile {
    file: File,
    /// いちばん新しい値を持つ枠（0 か 1）。次はもう片方に書く
    latest: usize,
}

impl SlotFile {
    /// 新しく作った空のファイル `file`（`path`）の 2 つの枠に同じ値を書き、ディスクまで書き切る。
    pub fn create<T: Serialize>(
        mut file: File,
        path: &Path,
        header: &str,
        value: &T,
    ) -> Result<()> {
        let slot = encode(header, value)?;
        file.write_all(&[slot.as_slice(), slot.as_slice()].concat())?;
        file.sync_all()?;
        sync_dir(path);
        Ok(())
    }

    /// 読み書きで開いたファイル `file`（`what` は誤りの文に使う名前）を読み、チェックサムの合う枠のうち
    /// `key`（予約の上限と幅）の大きいほうの値と、チェックサムの合うほかの枠の値（呼ぶ側が中身の食い違いを
    /// 確かめる。空なら片方の枠しか読めない）を返す。
    pub fn open<T: DeserializeOwned>(
        mut file: File,
        path: &Path,
        what: &str,
        key: impl Fn(&T) -> (u64, u64),
    ) -> Result<(Self, T, Vec<T>)> {
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)?;
        ensure!(
            bytes.len() == 2 * SLOT,
            "{what}の形が違います（大きさ {} バイト）: {}",
            bytes.len(),
            path.display()
        );
        let mut valid: Vec<(usize, T)> = bytes
            .as_chunks::<SLOT>()
            .0
            .iter()
            .enumerate()
            .filter_map(|(i, b)| decode(b).map(|v| (i, v)))
            .collect();
        // 新しいほうを先に
        valid.sort_by_key(|(_, v)| std::cmp::Reverse(key(v)));
        let mut it = valid.into_iter();
        let Some((latest, best)) = it.next() else {
            bail!("{what}が壊れています: {}", path.display());
        };
        let older: Vec<T> = it.map(|(_, v)| v).collect();
        Ok((Self { file, latest }, best, older))
    }

    /// 古いほうの枠に `value` を書き、ディスクまで書き切る（`sync_all`）。返ってから新しい値を使う。
    pub fn write<T: Serialize>(&mut self, header: &str, value: &T) -> Result<()> {
        let other = 1 - self.latest;
        let bytes = encode(header, value)?;
        self.file
            .seek(SeekFrom::Start(u64::try_from(other * SLOT)?))?;
        self.file.write_all(&bytes)?;
        self.file.sync_all()?;
        self.latest = other;
        Ok(())
    }
}

/// 開いた状態ファイル `path`（`what` は文に使う名前）の値（予約の上限 `upto` と、それを書いたときの幅
/// `step`）から、続ける値を決める。書き直しが要るときは、書き直す（上限, 幅）を返す。
///
/// - 片方の枠しか読めない（`only_one`）ときは、上限に幅を足す（新しい枠の予約を使ったかもしれないので、
///   1 回分を捨てる）。黙って続けるとディスクの故障などに気づけないので、注意を表示する。
/// - ただし、幅を書いていない枠（`step` が 0）しか読めないときは、読めなくなった枠でどれだけ予約を進めたかが
///   分からない（今の予約数より大きかったかもしれない）。番号を二度使わないよう、使わない。幅が 0 の枠は、
///   以前の版で書いた枠と、作ってから一度も開いていない状態ファイル（`SlotFile::create` は幅 0 で書く）の枠。
///   後者はまだ番号を使っていないが、前者と見分けられないので同じに扱う（止めるほうが安全）。
/// - 書いてある幅が `reserve` より小さいときは、同じ上限と新しい幅を先に書く（このあと予約を進めた枠が
///   読めなくなっても、残った枠の幅で 1 回分を飛ばせるように）。
pub(crate) fn resume(
    path: &Path,
    what: &str,
    upto: u64,
    step: u64,
    only_one: bool,
    reserve: u64,
) -> Result<Option<(u64, u64)>> {
    if only_one {
        ensure!(
            step != 0,
            "{what}の 2 つの枠の片方が読めず、読める枠に予約の幅が書かれていない（以前の版で書いた枠か、\
             作ってから一度も使っていない状態ファイル）ため、予約の幅を確かめられません: {}。番号を二度使わないよう、この状態ファイルは使いません。\
             通番なら `pqctsa serial-init` で世代を進めて初期化し、HSS/LMS・XMSS なら新しい鍵と証明書に切り替えてください",
            path.display()
        );
        let Some(next) = upto.checked_add(step) else {
            bail!("予約の上限が数の範囲を超えます");
        };
        eprintln!(
            "注意：{what}の 2 つの枠の片方が読めません: {}。番号を二度使わないよう、1 回分の予約を飛ばして続けます。\
             ディスクの故障や手での書き換えがないか確かめてください",
            path.display()
        );
        return Ok(Some((next, reserve)));
    }
    Ok((step < reserve).then_some((upto, reserve)))
}

/// 試験のため：枠 `i` の値を読む（壊れていれば None）
#[cfg(test)]
pub(crate) fn read_slot<T: DeserializeOwned>(path: &Path, i: usize) -> Option<T> {
    let b = std::fs::read(path).unwrap();
    decode(&b[i * SLOT..(i + 1) * SLOT])
}

/// 試験のため：枠 `i` の `field` の値の 1 文字目を書き換えて壊す（書いている途中で電源が落ちた枠をまねる）
#[cfg(test)]
pub(crate) fn tear_slot(path: &Path, i: usize, field: &str) {
    let mut b = std::fs::read(path).unwrap();
    let pat = format!("{field} = ");
    let at = i * SLOT
        + b[i * SLOT..(i + 1) * SLOT]
            .windows(pat.len())
            .position(|w| w == pat.as_bytes())
            .unwrap()
        + pat.len();
    b[at] = if b[at] == b'9' { b'8' } else { b'9' };
    std::fs::write(path, b).unwrap();
}

#[cfg(test)]
mod tests {
    use serde::Deserialize;

    use super::*;

    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    struct V {
        n: u64,
    }

    /// 書いた値を読める。チェックサムが合わない枠・形の違う枠・入りきらない値は使わない
    #[test]
    fn encode_and_decode() {
        let b = encode("見出し", &V { n: 7 }).unwrap();
        assert_eq!(b.len(), SLOT);
        assert_eq!(decode::<V>(&b), Some(V { n: 7 }));
        let mut bad = b.clone();
        let at = bad.windows(4).position(|w| w == b"n = ").unwrap() + 4;
        bad[at] = b'8';
        assert_eq!(decode::<V>(&bad), None);
        assert_eq!(decode::<V>(&[0xff; SLOT]), None);
        assert_eq!(decode::<V>(&[b' '; SLOT]), None);
        assert!(encode("x".repeat(SLOT).as_str(), &V { n: 1 }).is_err());
    }
}
