//! 状態のある署名（HSS/LMS・XMSS）の鍵ファイルの状態ファイル。
//!
//! - 状態（次に使う番号）は、秘密鍵と別の状態ファイルに持つ。番号は先に予約の上限をディスクに確実に書いてから使う
//!   （再起動したら次の予約ブロックから始める。使わなかった番号は捨てる。通番の採番と同じ守り方）。
//! - 状態ファイルは、どの公開鍵のものかを持ち、別の鍵の状態ファイルは使わない。
//! - 1 つの状態ファイルを同時に使えるのは 1 つのプロセスだけ（`<状態ファイル>.lock` を排他ロックする）。
//! - **状態ファイルをバックアップから戻してはならない**（使った番号を再び使う）。
//!
//! 状態ファイルは、停電に強い 2 つの枠の形（[`crate::slot_file`]）で持つ。それぞれの枠に、方式・公開鍵のハッシュ・
//! 予約の上限を書く。
use std::{fs, io::Write, path::Path};

use anyhow::{Context, Result, bail, ensure};
use aws_lc_rs::digest;
use serde::{Deserialize, Serialize};

use crate::slot_file::SlotFile;

/// 枠の中身
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SlotBody {
    /// 方式（`LMS`・`XMSS`）
    kind: String,
    /// どの鍵の状態か（公開鍵の SHA-256、16 進）
    public_key_sha256: String,
    /// 予約済みの上限（この値未満の番号は使ったか予約済み）
    reserved_upto: u64,
    /// この枠を書いたときの予約の幅。片方の枠しか読めないときは、この幅を飛ばして続ける
    /// （[`crate::slot_file::resume`]）。以前の形の枠にはなく、0 として読む
    #[serde(default)]
    step: u64,
}

/// 状態ファイルを使う方式の名前（表示と枠の中身に使う）と、設定の予約数の項目の名前
#[derive(Clone, Copy, Debug)]
pub(crate) struct StateKind {
    pub name: &'static str,
    pub reserve_key: &'static str,
}

fn busy(kind: StateKind) -> String {
    format!(
        "{} の状態ファイルをほかのプロセスが使っています（同じ鍵で同時に署名すると、ワンタイムの鍵を 2 回使います）",
        kind.name
    )
}

fn public_key_hash(pk: &[u8]) -> String {
    hex::encode(digest::digest(&digest::SHA256, pk))
}

/// 枠の先頭の説明の行
fn header(kind: StateKind) -> String {
    format!(
        "pqctsa の {} の状態ファイル（手で書き換えない。バックアップから戻さない）",
        kind.name
    )
}

fn body(kind: StateKind, hash: &str, reserved_upto: u64, step: u64) -> SlotBody {
    SlotBody {
        kind: kind.name.to_string(),
        public_key_sha256: hash.to_string(),
        reserved_upto,
        step,
    }
}

/// 状態のある署名（HSS/LMS・XMSS）の状態（次に使う番号）。予約の上限を先にディスクに書いてから番号を使う。
pub(crate) struct State {
    _lock: fs::File,
    file: SlotFile,
    kind: StateKind,
    hash: String,
    reserved_upto: u64,
    pub next: u64,
    reserve: u64,
    pub capacity: u64,
}

impl State {
    /// 新しい状態ファイルを作る（予約の上限 0 を 2 つの枠に書く）。すでにあれば上書きしない。
    pub fn init(path: &Path, public_key: &[u8], kind: StateKind) -> Result<()> {
        if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
            fs::create_dir_all(dir)
                .with_context(|| format!("フォルダを作れません: {}", dir.display()))?;
        }
        let _lock = crate::serial::lock(path, &busy(kind))?;
        let f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .with_context(|| {
                format!(
                    "{} の状態ファイルを作れません（すでにあるときは上書きしません）: {}",
                    kind.name,
                    path.display()
                )
            })?;
        SlotFile::create(
            f,
            path,
            &header(kind),
            &body(kind, &public_key_hash(public_key), 0, 0),
        )
    }

    /// 状態ファイルを開く（排他ロックを取る）。
    pub fn open(
        path: &Path,
        public_key: &[u8],
        reserve: u64,
        capacity: u64,
        kind: StateKind,
    ) -> Result<Self> {
        let name = kind.name;
        ensure!(
            reserve >= 1,
            "{name} の予約数（{}）は 1 以上にしてください",
            kind.reserve_key
        );
        let lock = crate::serial::lock(path, &busy(kind))?;
        let file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .with_context(|| {
                format!(
                    "{name} の状態ファイルがありません: {}（鍵を作ったときの状態ファイルを指定してください。作り直してはいけません）",
                    path.display()
                )
            })?;
        let (mut file, st, older) = SlotFile::open(
            file,
            path,
            &format!("{name} の状態ファイル"),
            |s: &SlotBody| (s.reserved_upto, s.step),
        )?;
        let hash = public_key_hash(public_key);
        for s in std::iter::once(&st).chain(&older) {
            ensure!(
                s.public_key_sha256 == hash && s.kind == name,
                "{name} の状態ファイルが、この鍵のものではありません: {}",
                path.display()
            );
        }
        let mut reserved_upto = st.reserved_upto;
        // 片方の枠しか読めない（新しい枠の予約を使ったかもしれない）ときは 1 回分を飛ばす。
        // 幅を広げたときは、予約を進める前に新しい幅を書く
        if let Some((upto, step)) = crate::slot_file::resume(
            path,
            &format!("{name} の状態ファイル"),
            st.reserved_upto,
            st.step,
            older.is_empty(),
            reserve,
        )? {
            let upto = upto.min(capacity);
            file.write(&header(kind), &body(kind, &hash, upto, step))
                .with_context(|| format!("{name} の状態ファイルに書けません"))?;
            reserved_upto = upto;
        }
        Ok(Self {
            _lock: lock,
            file,
            kind,
            hash,
            reserved_upto,
            next: reserved_upto,
            reserve,
            capacity,
        })
    }

    /// 次の番号を返す。予約ブロックを使い切ったら、次のブロックを確実に保存してから使う。
    pub fn allocate(&mut self) -> Result<u64> {
        if self.next >= self.capacity {
            bail!(
                "{} の鍵を使い切りました（{} 回）。新しい鍵と証明書に切り替えてください",
                self.kind.name,
                self.capacity
            );
        }
        if self.next >= self.reserved_upto {
            let upto = self
                .reserved_upto
                .saturating_add(self.reserve)
                .min(self.capacity);
            self.file
                .write(
                    &header(self.kind),
                    &body(self.kind, &self.hash, upto, self.reserve),
                )
                .with_context(|| {
                    format!(
                        "{} の状態ファイルに書けません（署名しません）",
                        self.kind.name
                    )
                })?;
            self.reserved_upto = upto;
        }
        let c = self.next;
        self.next += 1;
        Ok(c)
    }
}

/// 鍵を作る前に、秘密鍵と状態ファイルのどちらもまだないことを確かめる（時間のかかる鍵の生成の前に呼ぶ）
pub(crate) fn ensure_new_files(key_out: &Path, state_out: &Path) -> Result<()> {
    for (p, what) in [(key_out, "秘密鍵のファイル"), (state_out, "状態ファイル")] {
        ensure!(
            !p.exists(),
            "{what}がすでにあります: {}（上書きしません）",
            p.display()
        );
    }
    Ok(())
}

/// 状態ファイルを作ってから、秘密鍵（PKCS#8 DER）を書く。秘密鍵を書けなかったときは、作った状態ファイルを消す
/// （まだ 1 度も署名していないので消してよい。残すとやり直しの妨げになる）。
pub(crate) fn write_key_and_state(
    key_out: &Path,
    state_out: &Path,
    der: &[u8],
    public_key: &[u8],
    kind: StateKind,
) -> Result<()> {
    State::init(state_out, public_key, kind)?;
    let written = (|| -> Result<()> {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(key_out)
            .with_context(|| format!("秘密鍵を書けません: {}", key_out.display()))?;
        f.write_all(der)?;
        f.sync_all()?;
        Ok(())
    })();
    if written.is_err() {
        let _ = fs::remove_file(state_out);
    }
    written
}

/// 試験のため：状態ファイルの予約の上限を書き換える（2 つの枠とも）
#[cfg(all(test, feature = "xmss"))]
pub(crate) fn set_reserved_for_test(path: &Path, public_key: &[u8], kind: StateKind, upto: u64) {
    let slot = crate::slot_file::encode(
        &header(kind),
        &body(kind, &public_key_hash(public_key), upto, 0),
    )
    .unwrap();
    fs::write(path, [slot.as_slice(), slot.as_slice()].concat()).unwrap();
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;
    use crate::slot_file::{SLOT, read_slot, tear_slot};

    const KIND: StateKind = StateKind {
        name: "XMSS",
        reserve_key: "xmss_reserve",
    };

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("pqctsa-hbs-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d.join("k.state")
    }

    /// 2 つの枠の値（小さい順）
    fn slots(path: &Path) -> [u64; 2] {
        let mut v = [slot_upto(path, 0).unwrap(), slot_upto(path, 1).unwrap()];
        v.sort_unstable();
        v
    }

    fn slot_upto(path: &Path, i: usize) -> Option<u64> {
        read_slot::<SlotBody>(path, i).map(|s| s.reserved_upto)
    }

    /// 2 つの枠に交互に書き、読むときは新しいほうを使う。ファイルの大きさは変わらない
    #[test]
    fn writes_alternate_between_slots() {
        let p = tmp("alt");
        State::init(&p, b"pk", KIND).unwrap();
        assert_eq!(fs::metadata(&p).unwrap().len(), 2 * SLOT as u64);
        assert!(State::init(&p, b"pk", KIND).is_err(), "上書きしない");
        let mut s = State::open(&p, b"pk", 10, 100, KIND).unwrap();
        assert_eq!(s.allocate().unwrap(), 0);
        let first = slot_upto(&p, 0).unwrap().max(slot_upto(&p, 1).unwrap());
        assert_eq!(slots(&p), [0, 10]);
        for _ in 0..10 {
            s.allocate().unwrap();
        }
        assert_eq!(slots(&p), [10, 20]);
        // 20 は、10 を書いた枠とは別の枠に書かれている（古いほうの 0 を上書き）
        let at10 = usize::from(slot_upto(&p, 1) == Some(first));
        assert_eq!(slot_upto(&p, 1 - at10), Some(20));
        assert_eq!(fs::metadata(&p).unwrap().len(), 2 * SLOT as u64);
        drop(s);
        let s = State::open(&p, b"pk", 10, 100, KIND).unwrap();
        assert_eq!(s.next, 20);
    }

    /// 新しいほうの枠が読めなくなった（書いている途中で壊れた、または書き終えて番号を使ったあとで壊れた）ときは、
    /// もう片方の値に 1 回分の幅を足した値から続ける。どちらの場合でも、使った番号を二度使わない
    #[test]
    fn lost_newest_slot_skips_one_reservation() {
        let p = tmp("torn");
        State::init(&p, b"pk", KIND).unwrap();
        let mut s = State::open(&p, b"pk", 10, 100, KIND).unwrap();
        let mut used = Vec::new();
        for _ in 0..15 {
            used.push(s.allocate().unwrap()); // 0〜14 を使う。枠には 10 と 20
        }
        drop(s);
        // 番号を使ったあとで、新しいほう（20）の枠が読めなくなった状態をまねる
        let new = usize::from(slot_upto(&p, 1) == Some(20));
        tear_slot(&p, new, "reserved_upto");
        let mut s = State::open(&p, b"pk", 10, 100, KIND).unwrap();
        assert_eq!(s.next, 20, "残った枠の値（10）に 1 回分（10）を足す");
        for _ in 0..25 {
            let n = s.allocate().unwrap();
            assert!(!used.contains(&n), "{n} を二度使った");
            used.push(n);
        }
        drop(s);
        // 両方が壊れていれば起動しない
        tear_slot(&p, 0, "reserved_upto");
        tear_slot(&p, 1, "reserved_upto");
        let e = State::open(&p, b"pk", 10, 100, KIND).err().unwrap();
        assert!(format!("{e:#}").contains("壊れています"), "{e:#}");
    }

    /// 形の違うファイル、別の鍵・別の方式の状態ファイル、予約数 0 は使わない
    #[test]
    fn wrong_files_are_refused() {
        let p = tmp("wrong");
        State::init(&p, b"pk", KIND).unwrap();
        assert!(State::open(&p, b"other", 10, 100, KIND).is_err());
        let lms = StateKind {
            name: "LMS",
            reserve_key: "lms_reserve",
        };
        assert!(State::open(&p, b"pk", 10, 100, lms).is_err());
        assert!(State::open(&p, b"pk", 0, 100, KIND).is_err());
        // 以前の形（TOML だけ）は使わない
        fs::write(&p, "public_key_sha256 = \"00\"\nreserved_upto = 0\n").unwrap();
        let e = State::open(&p, b"pk", 10, 100, KIND).err().unwrap();
        assert!(format!("{e:#}").contains("形が違います"), "{e:#}");
    }
}
