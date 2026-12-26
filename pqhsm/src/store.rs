//! トークンの保存（設計 3 章）。PIN の検証、トークン鍵の包み、秘密鍵の暗号化。
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};

use aws_lc_rs::{
    aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey},
    constant_time, pbkdf2, rand,
};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// PBKDF2 の回数（設計 3 章）
pub const PBKDF2_ITERATIONS: u32 = 200_000;
/// PIN を続けて間違えられる回数
pub const MAX_PIN_FAILURES: u32 = 5;

/// 中身はログ（Debug 表示）だけに使う
#[allow(dead_code)]
#[derive(Debug)]
pub enum StoreError {
    Io(std::io::Error),
    Format,
    Crypto,
    /// ほかのプロセスがトークンを使っている（`token.lock` をロックしている）
    Busy,
}

impl From<std::io::Error> for StoreError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

pub type TokenKey = Zeroizing<[u8; 32]>;

/// AES-256-GCM で暗号化したデータ（hex）。
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Sealed {
    nonce: String,
    ct: String,
}

/// PIN の検証値と、その PIN の KEK で包んだトークン鍵。
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PinRecord {
    salt: String,
    verifier: String,
    wrapped_token_key: Sealed,
    pub failures: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StoredObject {
    pub handle: u64,
    /// 属性（型 → 値の hex。CK_ULONG・CK_BBOOL はこのプラットフォームの表現のまま）
    pub attrs: BTreeMap<u64, String>,
    /// 秘密鍵の中身（トークン鍵で暗号化。付加データはハンドル）
    pub secret: Option<Sealed>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct TokenFile {
    pub label: String,
    pub so: Option<PinRecord>,
    pub user: Option<PinRecord>,
    pub next_handle: u64,
    pub objects: Vec<StoredObject>,
}

fn seal(key: &[u8; 32], aad: &[u8], plain: &[u8]) -> Result<Sealed, StoreError> {
    let k = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, key).map_err(|_| StoreError::Crypto)?);
    let mut nonce = [0u8; NONCE_LEN];
    rand::fill(&mut nonce).map_err(|_| StoreError::Crypto)?;
    let mut buf = plain.to_vec();
    k.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(nonce),
        Aad::from(aad),
        &mut buf,
    )
    .map_err(|_| StoreError::Crypto)?;
    Ok(Sealed {
        nonce: hex::encode(nonce),
        ct: hex::encode(buf),
    })
}

fn open(key: &[u8; 32], aad: &[u8], s: &Sealed) -> Result<Zeroizing<Vec<u8>>, StoreError> {
    let k = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, key).map_err(|_| StoreError::Crypto)?);
    let nonce: [u8; NONCE_LEN] = hex::decode(&s.nonce)
        .map_err(|_| StoreError::Format)?
        .try_into()
        .map_err(|_| StoreError::Format)?;
    let mut buf = Zeroizing::new(hex::decode(&s.ct).map_err(|_| StoreError::Format)?);
    let n = k
        .open_in_place(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(aad),
            &mut buf,
        )
        .map_err(|_| StoreError::Crypto)?
        .len();
    buf.truncate(n);
    Ok(buf)
}

/// PIN から (検証値, KEK) を作る。
fn derive(pin: &[u8], salt: &[u8]) -> Zeroizing<[u8; 64]> {
    let mut out = Zeroizing::new([0u8; 64]);
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        std::num::NonZeroU32::new(PBKDF2_ITERATIONS).expect("0 でない"),
        salt,
        pin,
        &mut out[..],
    );
    out
}

const AAD_TOKEN_KEY: &[u8] = b"pqhsm token key";

impl PinRecord {
    pub fn new(pin: &[u8], token_key: &TokenKey) -> Result<Self, StoreError> {
        let mut salt = [0u8; 16];
        rand::fill(&mut salt).map_err(|_| StoreError::Crypto)?;
        let d = derive(pin, &salt);
        let kek: [u8; 32] = d[32..].try_into().expect("32 バイト");
        let kek = Zeroizing::new(kek);
        Ok(Self {
            salt: hex::encode(salt),
            verifier: hex::encode(&d[..32]),
            wrapped_token_key: seal(&kek, AAD_TOKEN_KEY, &token_key[..])?,
            failures: 0,
        })
    }

    pub fn locked(&self) -> bool {
        self.failures >= MAX_PIN_FAILURES
    }

    /// PIN が正しければトークン鍵を返す。間違いなら None（失敗の回数は呼び出し側で数える）。
    pub fn unlock(&self, pin: &[u8]) -> Result<Option<TokenKey>, StoreError> {
        let salt = hex::decode(&self.salt).map_err(|_| StoreError::Format)?;
        let verifier = hex::decode(&self.verifier).map_err(|_| StoreError::Format)?;
        let d = derive(pin, &salt);
        if constant_time::verify_slices_are_equal(&d[..32], &verifier).is_err() {
            return Ok(None);
        }
        let kek: [u8; 32] = d[32..].try_into().expect("32 バイト");
        let kek = Zeroizing::new(kek);
        let tk = open(&kek, AAD_TOKEN_KEY, &self.wrapped_token_key)?;
        let mut out = Zeroizing::new([0u8; 32]);
        if tk.len() != 32 {
            return Err(StoreError::Format);
        }
        out.copy_from_slice(&tk);
        Ok(Some(out))
    }
}

pub fn new_token_key() -> Result<TokenKey, StoreError> {
    let mut k = Zeroizing::new([0u8; 32]);
    rand::fill(&mut k[..]).map_err(|_| StoreError::Crypto)?;
    Ok(k)
}

fn object_aad(handle: u64) -> Vec<u8> {
    let mut v = b"pqhsm object ".to_vec();
    v.extend_from_slice(&handle.to_be_bytes());
    v
}

/// 秘密鍵の中身を暗号化する。
pub fn seal_secret(tk: &TokenKey, handle: u64, secret: &[u8]) -> Result<Sealed, StoreError> {
    seal(tk, &object_aad(handle), secret)
}

/// 秘密鍵の中身を復号する（改ざん・入れ替えは失敗する）。
pub fn open_secret(
    tk: &TokenKey,
    handle: u64,
    s: &Sealed,
) -> Result<Zeroizing<Vec<u8>>, StoreError> {
    open(tk, &object_aad(handle), s)
}

/// トークンの保存先（`PQHSM_DIR/token.json`）。
pub struct Store {
    path: PathBuf,
}

impl Store {
    pub fn new(dir: &Path) -> Self {
        Self {
            path: dir.join("token.json"),
        }
    }

    /// トークンを排他でロックする（`PQHSM_DIR/token.lock`）。ロックはファイルを閉じるまで（C_Finalize まで）続く。
    ///
    /// pqhsm はトークンを C_Initialize で読み込み、保存のたびにファイル全体を書き直す。2 つのプロセスが
    /// 同じトークンを使うと、片方の保存がもう片方の HSS・XMSS の番号を古い値に戻し、同じ番号を二度使いうる。
    /// それを防ぐため、1 つのトークンを使えるのは 1 つのプロセスだけにする。
    pub fn lock(&self) -> Result<fs::File, StoreError> {
        let f = fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(self.path.with_file_name("token.lock"))?;
        match f.try_lock() {
            Ok(()) => Ok(f),
            Err(fs::TryLockError::WouldBlock) => Err(StoreError::Busy),
            Err(fs::TryLockError::Error(e)) => Err(e.into()),
        }
    }

    pub fn load(&self) -> Result<Option<TokenFile>, StoreError> {
        match fs::read(&self.path) {
            Ok(b) => Ok(Some(
                serde_json::from_slice(&b).map_err(|_| StoreError::Format)?,
            )),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    /// 一時ファイルに書いてから置き換える。
    pub fn save(&self, t: &TokenFile) -> Result<(), StoreError> {
        use std::io::Write;
        let tmp = self.path.with_extension("json.tmp");
        // HSS の鍵の残りの回数もここに入るので、書いたことをディスクまで確かめてから置き換える
        // （電源が落ちても、使った番号が戻らない）
        let mut f = fs::File::create(&tmp)?;
        f.write_all(&serde_json::to_vec_pretty(t).map_err(|_| StoreError::Format)?)?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, &self.path)?;
        if let Some(dir) = self.path.parent()
            && let Ok(d) = fs::File::open(if dir.as_os_str().is_empty() {
                Path::new(".")
            } else {
                dir
            })
        {
            // ディレクトリの同期（Windows では開けない・できないことがあるので、失敗は無視する）
            let _ = d.sync_all();
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pin_record_unlocks_only_with_right_pin() {
        let tk = new_token_key().unwrap();
        let r = PinRecord::new(b"1234-5678", &tk).unwrap();
        assert_eq!(r.unlock(b"1234-5678").unwrap().unwrap()[..], tk[..]);
        assert!(r.unlock(b"1234-5679").unwrap().is_none());
        assert!(r.unlock(b"").unwrap().is_none());
        // 保存した形に PIN もトークン鍵も平文で入っていない
        let json = serde_json::to_string(&r).unwrap();
        assert!(!json.contains(&hex::encode(&tk[..])));
        assert!(!json.contains("1234-5678"));
    }

    #[test]
    fn sealed_secret_detects_tampering_and_swapping() {
        let tk = new_token_key().unwrap();
        let secret = b"secret key material 0123456789";
        let s = seal_secret(&tk, 7, secret).unwrap();
        assert_eq!(&open_secret(&tk, 7, &s).unwrap()[..], secret);
        assert!(!s.ct.contains(&hex::encode(secret)));
        // 別のオブジェクトへの入れ替え
        assert!(open_secret(&tk, 8, &s).is_err());
        // 改ざん
        let mut bad = s.clone();
        let mut ct = hex::decode(&bad.ct).unwrap();
        ct[0] ^= 1;
        bad.ct = hex::encode(ct);
        assert!(open_secret(&tk, 7, &bad).is_err());
        // 別のトークン鍵
        let other = new_token_key().unwrap();
        assert!(open_secret(&other, 7, &s).is_err());
    }

    #[test]
    fn store_roundtrip() {
        let dir = std::env::temp_dir().join(format!("pqhsm-store-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let st = Store::new(&dir);
        let _ = fs::remove_file(dir.join("token.json"));
        assert!(st.load().unwrap().is_none());
        let t = TokenFile {
            label: "t".into(),
            next_handle: 3,
            ..Default::default()
        };
        st.save(&t).unwrap();
        assert_eq!(st.load().unwrap().unwrap().next_handle, 3);
        fs::remove_dir_all(&dir).unwrap();
    }

    /// 1 つのトークンをロックできるのは 1 つだけ（別のプロセスの代わりに、別のファイルの開き方で確かめる）
    #[test]
    fn token_lock_is_exclusive() {
        let dir = std::env::temp_dir().join(format!("pqhsm-lock-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let st = Store::new(&dir);
        let first = st.lock().unwrap();
        assert!(matches!(st.lock(), Err(StoreError::Busy)));
        drop(first);
        drop(st.lock().unwrap());
        fs::remove_dir_all(&dir).unwrap();
    }
}
