//! 通番の採番。
//!
//! 通番 = 世代（16 ビット）‖ ノード番号（16 ビット）‖ カウンタ（64 ビット）。最大 96 ビット。
//! - カウンタは上限をディスクに確実に書いてから使う。再起動したら次の予約ブロックから始める
//!   （使わなかった番号の抜けは許す）。
//! - 状態ファイルがないときは起動しない。`serial-init` で世代を進めて初期化する。
//! - 一度使ったノード番号と世代の組は使い回さない（登録ファイルで確かめる）。
//! - 起動できるのは、そのノード番号の最新の世代の状態ファイルだけ（古い世代の状態ファイルが戻っても使わない）。
//! - 1 つの状態ファイルを同時に使えるのは 1 つのプロセスだけ（`<状態ファイル>.lock` を排他ロックする）。
//! - 状態ファイルをバックアップから戻してはならない（同じ世代のまま戻すと、使った番号を再び出しうるが、
//!   それは検出できない）。失ったときは `serial-init` で世代を進める。
//! - 状態ファイルは、停電に強い 2 つの枠の形（`src/slot_file.rs`）で持つ。予約を進めるときは古いほうの枠だけを
//!   その場で書き換えて、ディスクまで書き切ってから通番を出す（名前の付け替えをしないので、Windows でも停電で
//!   予約の上限が前の値に戻らない）。
use std::{
    fs::{self, File, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use crate::slot_file::SlotFile;

/// 状態ファイルの中身（2 つの枠のそれぞれに書く）。
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SerialState {
    /// 世代（通番の上位 16 ビット）
    pub generation: u16,
    /// ノード番号（世代の次の 16 ビット）
    pub node_id: u16,
    /// 予約済みの上限（この値未満のカウンタは使ったか予約済み）
    pub reserved_upto: u64,
    /// この枠を書いたときの予約の幅（次にこの枠から予約を進めるときの幅以上）。片方の枠しか読めないときは、
    /// この幅を飛ばして続ける（[`crate::slot_file::resume`]）。以前の形の枠にはなく、0 として読む
    #[serde(default)]
    pub step: u64,
}

/// 通番を払い出す。状態ファイルの排他ロックを持ち、予約ブロックの中から順に出す。
pub struct SerialAllocator {
    /// 排他ロック（このプロセスが使っている間、持ち続ける）
    _lock: File,
    file: SlotFile,
    state: SerialState,
    next: u64,
    reserve: u64,
}

impl SerialAllocator {
    /// 状態ファイルを読み、次の予約ブロックから始める。
    ///
    /// # Errors
    ///
    /// - ロックファイルを開けない、またはほかのプロセスが状態ファイルを使っているとき
    /// - 状態ファイルがない、または壊れているとき
    /// - 登録ファイルを読めない、または形式が不正なとき
    /// - ノード番号と世代の組が登録されていない、またはそのノード番号の最新の世代でないとき
    /// - `reserve` が 0 のとき（予約しないと、再起動の後に同じ通番を出しうる）
    pub fn open(state_file: &Path, registry_file: &Path, reserve: u64) -> crate::Result<Self> {
        crate::error::with(crate::ErrorKind::Serial, || {
            if reserve == 0 {
                return Err(crate::error::fail(
                    crate::ErrorKind::Config,
                    "採番の予約数（reserve）は 1 以上にしてください",
                ));
            }
            let lock = lock(state_file, SERIAL_BUSY)?;
            let f = OpenOptions::new()
                .read(true)
                .write(true)
                .open(state_file)
                .with_context(|| {
                    format!(
                        "採番の状態ファイルがありません: {}。`pqctsa serial-init` で世代を進めて初期化してください",
                        state_file.display()
                    )
                })?;
            let (file, state, older) = SlotFile::open(
                f,
                state_file,
                "採番の状態ファイル",
                |s: &SerialState| (s.reserved_upto, s.step),
            )?;
            let only_one = older.is_empty();
            // 2 つの枠は、予約の上限のほかは同じはず（違えば別の状態ファイルを継ぎ合わせたもの）
            if older
                .iter()
                .any(|o| (o.node_id, o.generation) != (state.node_id, state.generation))
            {
                bail!(
                    "採番の状態ファイルが壊れています（2 つの枠のノード番号・世代が違います）: {}",
                    state_file.display()
                );
            }
            // 起動時の確認：この組が登録されていること（別の場所で作られた状態ファイルの流用を防ぐ）
            let reg = read_registry(registry_file)?;
            if !reg.contains(&(state.node_id, state.generation)) {
                bail!(
                    "ノード番号 {} と世代 {} が登録されていません。状態ファイルを確かめてください",
                    state.node_id,
                    state.generation
                );
            }
            let newest = reg
                .iter()
                .filter(|(n, _)| *n == state.node_id)
                .map(|(_, g)| *g)
                .max()
                .unwrap_or(state.generation);
            if state.generation != newest {
                bail!(
                    "状態ファイルの世代 {} は、ノード番号 {} の最新の世代 {newest} ではありません（古い状態ファイルは使えません）",
                    state.generation,
                    state.node_id
                );
            }
            let mut file = file;
            let mut state = state;
            // 片方の枠しか読めない（新しい枠の予約を使ったかもしれない）ときは 1 回分を飛ばす。
            // 幅を広げたときは、予約を進める前に新しい幅を書く
            if let Some((upto, step)) = crate::slot_file::resume(
                state_file,
                "採番の状態ファイル",
                state.reserved_upto,
                state.step,
                only_one,
                reserve,
            )? {
                let new_state = SerialState {
                    reserved_upto: upto,
                    step,
                    ..state
                };
                file.write(HEADER, &new_state)
                    .context("採番の状態ファイルに書けません")?;
                state = new_state;
            }
            let next = state.reserved_upto;
            Ok(Self {
                _lock: lock,
                file,
                state,
                next,
                reserve,
            })
        })
    }

    /// 新しいノード番号と世代で初期化する。使ったことのある組は拒否する。
    ///
    /// # Errors
    ///
    /// - フォルダを作れない、ロックできない、またはほかのプロセスが状態ファイルを使っているとき
    /// - 状態ファイルがすでにあるとき
    /// - 登録ファイルを読めない、または形式が不正なとき
    /// - 組が使用済み、または世代がそのノード番号の登録済みの世代以下のとき
    /// - 登録ファイルへの追記か、状態ファイルの書き込みに失敗したとき
    pub fn init(
        state_file: &Path,
        registry_file: &Path,
        node_id: u16,
        generation: u16,
    ) -> crate::Result<()> {
        crate::error::with(crate::ErrorKind::Serial, || {
            for p in [state_file, registry_file] {
                if let Some(dir) = p.parent().filter(|d| !d.as_os_str().is_empty()) {
                    fs::create_dir_all(dir)
                        .with_context(|| format!("フォルダを作れません: {}", dir.display()))?;
                }
            }
            let _lock = lock(state_file, SERIAL_BUSY)?;
            if state_file.exists() {
                bail!(
                    "採番の状態ファイルがすでにあります: {}。作り直す場合は、ファイルを退避してから新しい世代で初期化してください",
                    state_file.display()
                );
            }
            let reg = read_registry(registry_file)?;
            if reg.contains(&(node_id, generation)) {
                bail!(
                    "ノード番号 {node_id} と世代 {generation} は使用済みです。世代を進めてください"
                );
            }
            if let Some(max) = reg
                .iter()
                .filter(|(n, _)| *n == node_id)
                .map(|(_, g)| *g)
                .max()
                && generation <= max
            {
                bail!("ノード番号 {node_id} の世代は {max} より大きくしてください");
            }
            // 先に登録してから状態ファイルを作る（逆順だと、登録前に落ちた場合に組が再利用されうる）
            let mut f = OpenOptions::new()
                .create(true)
                .append(true)
                .open(registry_file)
                .with_context(|| {
                    format!("登録ファイルを開けません: {}", registry_file.display())
                })?;
            writeln!(f, "{node_id} {generation}")?;
            f.sync_all()?;
            let sf = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(state_file)
                .with_context(|| {
                    format!("採番の状態ファイルを作れません: {}", state_file.display())
                })?;
            SlotFile::create(
                sf,
                state_file,
                HEADER,
                &SerialState {
                    generation,
                    node_id,
                    reserved_upto: 0,
                    step: 0,
                },
            )
        })
    }

    /// 次の通番を返す。予約ブロックを使い切ったら、次のブロックを確実に保存してから使う。
    ///
    /// # Errors
    ///
    /// - カウンタを使い切った（次の予約の上限が u64 を超える）とき
    /// - 次の予約ブロックを状態ファイルに書けないとき（この場合は通番を出さない）
    pub fn allocate(&mut self) -> crate::Result<u128> {
        crate::error::with(crate::ErrorKind::Serial, || {
            if self.next >= self.state.reserved_upto {
                let upto = self
                    .state
                    .reserved_upto
                    .checked_add(self.reserve)
                    .context("カウンタを使い切りました")?;
                let new_state = SerialState {
                    reserved_upto: upto,
                    step: self.reserve,
                    ..self.state
                };
                self.file
                    .write(HEADER, &new_state)
                    .context("採番の状態ファイルに書けません（通番を出しません）")?;
                self.state = new_state;
            }
            let c = self.next;
            self.next += 1;
            Ok(compose(self.state.generation, self.state.node_id, c))
        })
    }

    /// いまの状態（`reserved_upto` は保存済みの予約の上限）。
    pub fn state(&self) -> SerialState {
        self.state
    }
}

/// 世代・ノード番号・カウンタを並べて通番（最大 96 ビット）にする。
pub fn compose(generation: u16, node_id: u16, counter: u64) -> u128 {
    (u128::from(generation) << 80) | (u128::from(node_id) << 64) | u128::from(counter)
}

/// 正の整数としての DER の中身（先頭の余分な 0 を除く。先頭ビットの扱いは der::Uint が行う）
pub fn to_be_bytes_trimmed(v: u128) -> Vec<u8> {
    let b = v.to_be_bytes();
    let i = b.iter().position(|&x| x != 0).unwrap_or(b.len() - 1);
    b[i..].to_vec()
}

/// 状態ファイルの枠の先頭の説明の行
const HEADER: &str = "pqctsa の採番の状態ファイル（手で書き換えない。バックアップから戻さない）";

/// 採番の状態ファイルをほかのプロセスが使っているときの文
const SERIAL_BUSY: &str = "採番の状態ファイルをほかのプロセスが使っています（同じ状態ファイルで同時に発行すると通番が重なります）";

/// `<状態ファイル>.lock` を排他ロックする（ほかのプロセスが使っていれば、`busy` の文に状態ファイルの名前を付けて失敗する）。
/// 状態のある署名の状態ファイル（`crate::hbs_state`）でも使う
pub(crate) fn lock(state_file: &Path, busy: &str) -> Result<File> {
    let mut name = state_file.as_os_str().to_owned();
    name.push(".lock");
    let path = PathBuf::from(name);
    let f = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(&path)
        .with_context(|| format!("ロックファイルを開けません: {}", path.display()))?;
    match f.try_lock() {
        Ok(()) => Ok(f),
        Err(fs::TryLockError::WouldBlock) => bail!("{busy}: {}", state_file.display()),
        Err(fs::TryLockError::Error(e)) => {
            Err(e).with_context(|| format!("ロックできません: {}", path.display()))
        }
    }
}

fn read_registry(path: &Path) -> Result<Vec<(u16, u16)>> {
    if !path.exists() {
        return Ok(vec![]);
    }
    let text = fs::read_to_string(path)?;
    text.lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| {
            let mut it = l.split_whitespace();
            let n = it.next().and_then(|x| x.parse().ok());
            let g = it.next().and_then(|x| x.parse().ok());
            match (n, g) {
                (Some(n), Some(g)) => Ok((n, g)),
                _ => bail!("登録ファイルの形式が不正です: {l}"),
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmpdir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("pqctsa-serial-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn compose_layout() {
        assert_eq!(compose(1, 2, 3), (1u128 << 80) | (2u128 << 64) | 3);
        assert_eq!(
            to_be_bytes_trimmed(compose(1, 0, 0)),
            vec![1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
        );
        assert_eq!(to_be_bytes_trimmed(0), vec![0]);
    }

    /// 再起動しても重複しない（強制終了の代わりに、保存せずに捨てて開き直す）
    #[test]
    fn no_duplicates_across_restart() {
        let d = tmpdir("restart");
        let (s, r) = (d.join("state"), d.join("reg"));
        SerialAllocator::init(&s, &r, 1, 1).unwrap();
        let mut seen = std::collections::HashSet::new();
        for _ in 0..3 {
            let mut a = SerialAllocator::open(&s, &r, 5).unwrap();
            for _ in 0..7 {
                assert!(seen.insert(a.allocate().unwrap()));
            }
            drop(a); // 予約の残りは抜けになる
        }
    }

    /// 状態を消したら、世代を進めないと初期化できない。状態がなければ起動しない
    #[test]
    fn state_loss_requires_new_generation() {
        let d = tmpdir("loss");
        let (s, r) = (d.join("state"), d.join("reg"));
        SerialAllocator::init(&s, &r, 7, 1).unwrap();
        fs::remove_file(&s).unwrap();
        assert!(SerialAllocator::open(&s, &r, 10).is_err());
        assert!(SerialAllocator::init(&s, &r, 7, 1).is_err());
        SerialAllocator::init(&s, &r, 7, 2).unwrap();
        let mut a = SerialAllocator::open(&s, &r, 10).unwrap();
        assert_eq!(a.allocate().unwrap() >> 80, 2);
    }

    /// 同じ状態ファイルは同時に 1 つのプロセス（ここでは 1 つの割り当て器）しか使えない
    #[test]
    fn refuses_concurrent_use() {
        let d = tmpdir("lock");
        let (s, r) = (d.join("state"), d.join("reg"));
        SerialAllocator::init(&s, &r, 1, 1).unwrap();
        let a = SerialAllocator::open(&s, &r, 5).unwrap();
        let e = SerialAllocator::open(&s, &r, 5).err().unwrap();
        assert!(format!("{e:#}").contains("ほかのプロセス"), "{e:#}");
        drop(a);
        SerialAllocator::open(&s, &r, 5).unwrap();
    }

    /// 予約数 0 は受け付けない（予約しないと、再起動の後に同じ通番を出しうる）
    #[test]
    fn refuses_zero_reserve() {
        let d = tmpdir("zero");
        let (s, r) = (d.join("state"), d.join("reg"));
        SerialAllocator::init(&s, &r, 1, 1).unwrap();
        let e = SerialAllocator::open(&s, &r, 0).err().unwrap();
        assert_eq!(e.kind(), crate::ErrorKind::Config, "{e:#}");
        assert!(format!("{e:#}").contains("reserve"), "{e:#}");
        SerialAllocator::open(&s, &r, 1).unwrap();
    }

    /// 世代を進めた後で古い世代の状態ファイルが戻っても使わない
    #[test]
    fn refuses_old_generation_state() {
        let d = tmpdir("oldgen");
        let (s, r) = (d.join("state"), d.join("reg"));
        SerialAllocator::init(&s, &r, 7, 1).unwrap();
        let old = fs::read(&s).unwrap();
        fs::remove_file(&s).unwrap();
        SerialAllocator::init(&s, &r, 7, 2).unwrap();
        fs::write(&s, old).unwrap();
        let e = SerialAllocator::open(&s, &r, 10).err().unwrap();
        assert!(format!("{e:#}").contains("最新の世代"), "{e:#}");
    }

    /// 置き場所のフォルダがなければ作る
    #[test]
    fn init_creates_directories() {
        let d = tmpdir("mkdir");
        let (s, r) = (d.join("a/b/state"), d.join("c/reg"));
        SerialAllocator::init(&s, &r, 1, 1).unwrap();
        SerialAllocator::open(&s, &r, 5).unwrap();
    }

    /// 予約を進めるときは古いほうの枠だけを書く。新しいほうの枠が読めなくなったら（書いている途中で壊れた、
    /// または通番を出したあとで壊れた）、もう片方の値に 1 回分の幅を足して続ける。両方が壊れていれば起動しない
    #[test]
    fn lost_newest_slot_skips_one_reservation() {
        use crate::slot_file::{SLOT, read_slot, tear_slot};
        let d = tmpdir("torn");
        let (s, r) = (d.join("state"), d.join("reg"));
        SerialAllocator::init(&s, &r, 1, 1).unwrap();
        assert_eq!(fs::metadata(&s).unwrap().len(), 2 * SLOT as u64);
        let mut a = SerialAllocator::open(&s, &r, 5).unwrap();
        let mut used = Vec::new();
        for _ in 0..6 {
            used.push(a.allocate().unwrap()); // 0〜5 を出す。片方の枠に 5、もう片方に 10
        }
        drop(a);
        let upto = |i| read_slot::<SerialState>(&s, i).map(|x| x.reserved_upto);
        let mut both = [upto(0).unwrap(), upto(1).unwrap()];
        both.sort_unstable();
        assert_eq!(both, [5, 10]);
        let new = usize::from(upto(1) == Some(10));
        tear_slot(&s, new, "reserved_upto");
        let mut a = SerialAllocator::open(&s, &r, 5).unwrap();
        assert_eq!(
            a.state().reserved_upto,
            10,
            "残った枠の値（5）に 1 回分（5）を足す"
        );
        // 出した通番（0〜5）とは重ならない
        for _ in 0..12 {
            let n = a.allocate().unwrap();
            assert!(!used.contains(&n), "{n:#x} を二度出した");
            used.push(n);
        }
        drop(a);
        // 両方を壊すと起動しない
        tear_slot(&s, 0, "reserved_upto");
        tear_slot(&s, 1, "reserved_upto");
        let e = SerialAllocator::open(&s, &r, 5).err().unwrap();
        assert_eq!(e.kind(), crate::ErrorKind::Serial, "{e:#}");
        assert!(format!("{e:#}").contains("壊れています"), "{e:#}");
    }

    /// 予約数の設定を大きくしたあとで新しいほうの枠が読めなくなっても、出した通番と重ならない
    /// （予約を進める前に新しい幅を書いておくので、残った枠の幅で飛ばせる）
    #[test]
    fn widened_reserve_still_skips_enough() {
        use crate::slot_file::{read_slot, tear_slot};
        let d = tmpdir("widen");
        let (s, r) = (d.join("state"), d.join("reg"));
        SerialAllocator::init(&s, &r, 1, 1).unwrap();
        let mut used = Vec::new();
        let mut a = SerialAllocator::open(&s, &r, 5).unwrap();
        for _ in 0..3 {
            used.push(a.allocate().unwrap());
        }
        drop(a);
        let mut a = SerialAllocator::open(&s, &r, 50).unwrap();
        for _ in 0..30 {
            used.push(a.allocate().unwrap());
        }
        drop(a);
        let upto = |i| read_slot::<SerialState>(&s, i).map(|x| x.reserved_upto);
        let new = usize::from(upto(1) > upto(0));
        tear_slot(&s, new, "reserved_upto");
        let mut a = SerialAllocator::open(&s, &r, 5).unwrap();
        for _ in 0..20 {
            let n = a.allocate().unwrap();
            assert!(!used.contains(&n), "{n:#x} を二度出した");
            used.push(n);
        }
    }

    /// 予約の幅を書いていない以前の形の枠は、両方読めれば幅を書き足して使う。片方しか読めなければ、
    /// 読めない枠でどこまで予約を進めたか分からないので使わない（予約数の設定を小さくしていると、
    /// 今の予約数を足しても使った通番に戻ることがある）
    #[test]
    fn legacy_slot_without_step() {
        use crate::slot_file::{SLOT, encode, read_slot};
        let d = tmpdir("legacy");
        let (s, r) = (d.join("state"), d.join("reg"));
        SerialAllocator::init(&s, &r, 1, 1).unwrap();
        // 作ってから一度も開いていない状態ファイルも、枠の幅は 0。片方が読めなければ同じく使わない
        let mut fresh = fs::read(&s).unwrap();
        fresh[..16].fill(0xff);
        fs::write(&s, &fresh).unwrap();
        let e = SerialAllocator::open(&s, &r, 5).err().unwrap();
        assert!(
            format!("{e:#}").contains("予約の幅を確かめられません"),
            "{e:#}"
        );
        let slot = |reserved_upto| {
            encode(
                HEADER,
                &SerialState {
                    generation: 1,
                    node_id: 1,
                    reserved_upto,
                    step: 0,
                },
            )
            .unwrap()
        };
        // 両方読める：以前の予約数 50 で 55 まで進めた状態から、予約数 5 で続けても 55 から
        fs::write(&s, [slot(5), slot(55)].concat()).unwrap();
        let a = SerialAllocator::open(&s, &r, 5).unwrap();
        assert_eq!(a.state().reserved_upto, 55);
        drop(a);
        let steps: Vec<u64> = (0..2)
            .map(|i| read_slot::<SerialState>(&s, i).unwrap().step)
            .collect();
        assert!(steps.contains(&5), "幅を書き足す: {steps:?}");
        // 片方（55）が読めない：5 に今の予約数を足した 10 は、使ったかもしれない 5〜54 に入るので使わない
        let mut torn = [slot(5), slot(55)].concat();
        torn[SLOT..SLOT + 16].fill(0xff);
        fs::write(&s, torn).unwrap();
        let e = SerialAllocator::open(&s, &r, 5).err().unwrap();
        assert_eq!(e.kind(), crate::ErrorKind::Serial, "{e:#}");
        assert!(
            format!("{e:#}").contains("予約の幅を確かめられません"),
            "{e:#}"
        );
    }

    /// 以前の形（TOML だけのファイル）や、2 つの枠のノード番号・世代が違うファイルは使わない
    #[test]
    fn refuses_old_format_and_mixed_slots() {
        use crate::slot_file::{SLOT, encode};
        let d = tmpdir("format");
        let (s, r) = (d.join("state"), d.join("reg"));
        SerialAllocator::init(&s, &r, 1, 1).unwrap();
        fs::write(&s, "generation = 1\nnode_id = 1\nreserved_upto = 0\n").unwrap();
        let e = SerialAllocator::open(&s, &r, 5).err().unwrap();
        assert!(format!("{e:#}").contains("形が違います"), "{e:#}");
        let slot = |generation, reserved_upto| {
            encode(
                HEADER,
                &SerialState {
                    generation,
                    node_id: 1,
                    reserved_upto,
                    step: 0,
                },
            )
            .unwrap()
        };
        let mixed = [slot(1, 5), slot(2, 0)].concat();
        assert_eq!(mixed.len(), 2 * SLOT);
        fs::write(&s, mixed).unwrap();
        let e = SerialAllocator::open(&s, &r, 5).err().unwrap();
        assert!(format!("{e:#}").contains("世代が違います"), "{e:#}");
    }

    #[test]
    fn refuses_existing_state() {
        let d = tmpdir("exists");
        let (s, r) = (d.join("state"), d.join("reg"));
        SerialAllocator::init(&s, &r, 1, 1).unwrap();
        assert!(SerialAllocator::init(&s, &r, 1, 2).is_err());
    }
}
