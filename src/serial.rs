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
use std::{
    fs::{self, File, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

/// 状態ファイル（TOML）の中身。
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SerialState {
    /// 世代（通番の上位 16 ビット）
    pub generation: u16,
    /// ノード番号（世代の次の 16 ビット）
    pub node_id: u16,
    /// 予約済みの上限（この値未満のカウンタは使ったか予約済み）
    pub reserved_upto: u64,
}

/// 通番を払い出す。状態ファイルの排他ロックを持ち、予約ブロックの中から順に出す。
pub struct SerialAllocator {
    /// 排他ロック（このプロセスが使っている間、持ち続ける）
    _lock: File,
    state_file: PathBuf,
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
            let lock = lock(state_file)?;
            let text = fs::read_to_string(state_file).with_context(|| {
            format!(
                "採番の状態ファイルがありません: {}。`pqctsa serial-init` で世代を進めて初期化してください",
                state_file.display()
            )
        })?;
            let state: SerialState =
                toml::from_str(&text).context("採番の状態ファイルが壊れています")?;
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
            let next = state.reserved_upto;
            Ok(Self {
                _lock: lock,
                state_file: state_file.to_path_buf(),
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
            let _lock = lock(state_file)?;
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
            write_state(
                state_file,
                &SerialState {
                    generation,
                    node_id,
                    reserved_upto: 0,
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
                    ..self.state
                };
                write_state(&self.state_file, &new_state)?;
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

/// `<状態ファイル>.lock` を排他ロックする（ほかのプロセスが使っていれば失敗する）
fn lock(state_file: &Path) -> Result<File> {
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
        Err(fs::TryLockError::WouldBlock) => bail!(
            "採番の状態ファイルをほかのプロセスが使っています: {}（同じ状態ファイルで同時に発行すると通番が重なります）",
            state_file.display()
        ),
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

/// 一時ファイルに書いて fsync してから置き換える。
fn write_state(path: &Path, st: &SerialState) -> Result<()> {
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    {
        let mut f = File::create(&tmp)
            .with_context(|| format!("状態ファイルを書けません: {}", tmp.display()))?;
        f.write_all(toml::to_string(st)?.as_bytes())?;
        f.sync_all()?;
    }
    fs::rename(&tmp, path)?;
    #[cfg(unix)]
    if let Some(dir) = path.parent() {
        File::open(dir)?.sync_all()?;
    }
    Ok(())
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

    #[test]
    fn refuses_existing_state() {
        let d = tmpdir("exists");
        let (s, r) = (d.join("state"), d.join("reg"));
        SerialAllocator::init(&s, &r, 1, 1).unwrap();
        assert!(SerialAllocator::init(&s, &r, 1, 2).is_err());
    }
}
