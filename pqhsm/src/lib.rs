//! pqhsm：PQC TSA の試験用の疑似 HSM（PKCS#11 3.2 モジュール）。設計：`docs/pqhsm-design.md`。
//!
//! **本番には使わない。** 鍵はファイル（`PQHSM_DIR/token.json`）に暗号化して置くだけで、耐タンパ性はない。
//!
//! # Safety
//!
//! 公開している `C_*` 関数は、PKCS#11 の利用者（アプリケーション）が関数表（`C_GetFunctionList`）から呼ぶ。
//! どの関数も、呼び出し側が PKCS#11 3.2 の約束を守ることを前提にする。この文書の各関数の `# Safety` は、
//! ここに書く共通の約束を指す。
//!
//! - null でないポインタ引数は、その型の値 1 つを読み書きできる有効な領域を指す。
//! - データとその長さの組（`pData` と `ulDataLen` など）は、長さのバイト数だけ読める領域を指す。
//!   長さが 0 のときはポインタを読まない。
//! - 出力のバッファとその長さへのポインタの組（`pSignature` と `pulSignatureLen` など）は、
//!   `*pulLen` に書いた容量だけ書ける領域を指す（「2 回呼び出し」の形。バッファが null なら長さだけを返す）。
//! - テンプレート（`CK_ATTRIBUTE` の配列）は、個数の分だけ要素を読めて、各要素の `pValue` は
//!   `ulValueLen` バイトだけ読める（`C_GetAttributeValue` では書ける）領域を指す。
//! - 機構（`CK_MECHANISM`）の `pParameter` は `ulParameterLen` バイトの、その機構の引数の構造体を指し、
//!   その中のポインタ（ctx など）も書かれた長さだけ読める。
//! - 呼び出しの間、これらの領域を別のスレッドが書き換えない。
//!
//! null のポインタは、受け付けない引数なら `CKR_ARGUMENTS_BAD` にする（ポインタを読む前に確かめる）。
//! 領域の大きさは確かめられないので、長さが実際より大きいときの振る舞いは未定義になる。
#![allow(non_snake_case)]

mod keys;
mod store;
mod stubs;

use std::{
    collections::HashMap,
    panic::{AssertUnwindSafe, catch_unwind},
    path::Path,
    ptr,
    sync::{
        Mutex, OnceLock,
        atomic::{AtomicPtr, Ordering},
    },
};

// PKCS#11 の定数・型は数百あり、名前の頭（CKA_・CKM_・CKR_ など）で区別できるので、まとめて取り込む
#[allow(clippy::wildcard_imports)]
use cryptoki_sys::*;
use keys::{KeyKind, Rv, SignMech, ulong_bytes};
use pqctsa::hsm::comp_sig;
use store::{PinRecord, Store, StoredObject, TokenFile, TokenKey};
use zeroize::Zeroizing;

const SLOT_ID: CK_SLOT_ID = 0;
const UNAVAILABLE: CK_ULONG = !0;
const MIN_PIN: usize = 4;
const MAX_PIN: usize = 255;

// ---------------------------------------------------------------------------
// 状態
// ---------------------------------------------------------------------------

struct SignOp {
    key: u64,
    kind: KeyKind,
    mech: SignMech,
    /// C_SignUpdate でためたデータ
    data: Vec<u8>,
    /// C_SignUpdate を一度でも呼んだか（分割の操作が始まったか。長さ 0 のデータでも始まる）
    multipart: bool,
    /// 長さの問い合わせで作った署名（データ, 署名）
    cached: Option<(Vec<u8>, Vec<u8>)>,
}

struct Session {
    rw: bool,
    find: Option<Vec<CK_OBJECT_HANDLE>>,
    sign: Option<SignOp>,
}

struct State {
    /// トークンの排他ロック（C_Finalize で State ごと捨てて外す）
    _lock: std::fs::File,
    store: Store,
    token: Option<TokenFile>,
    sessions: HashMap<CK_SESSION_HANDLE, Session>,
    next_session: CK_SESSION_HANDLE,
    login: Option<CK_USER_TYPE>,
    token_key: Option<TokenKey>,
    /// HSS の鍵の木（秘密鍵のハンドルごと。木を作るのに時間がかかるので覚えておく。ログアウトで消す）
    hss: HashMap<u64, pqctsa::lms::HssTrees>,
    /// XMSS の鍵の木（HSS と同じく、秘密鍵のハンドルごとに覚えておき、ログアウトで消す）
    xmss: HashMap<u64, pqctsa::xmss::XmssTrees>,
}

static STATE: Mutex<Option<State>> = Mutex::new(None);

/// panic を CKR_GENERAL_ERROR にする（呼び出し側のプロセスを落とさない）。
fn entry(f: impl FnOnce() -> Rv<()>) -> CK_RV {
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(Ok(())) => CKR_OK,
        Ok(Err(rv)) => rv,
        Err(_) => CKR_GENERAL_ERROR,
    }
}

fn with_state(f: impl FnOnce(&mut State) -> Rv<()>) -> CK_RV {
    entry(|| {
        let mut g = STATE.lock().map_err(|_| CKR_GENERAL_ERROR)?;
        let st = g.as_mut().ok_or(CKR_CRYPTOKI_NOT_INITIALIZED)?;
        f(st)
    })
}

impl State {
    fn token(&self) -> Rv<&TokenFile> {
        self.token.as_ref().ok_or(CKR_TOKEN_NOT_RECOGNIZED)
    }

    fn token_mut(&mut self) -> Rv<&mut TokenFile> {
        self.token.as_mut().ok_or(CKR_TOKEN_NOT_RECOGNIZED)
    }

    fn save(&self) -> Rv<()> {
        self.store.save(self.token()?).map_err(|_| CKR_DEVICE_ERROR)
    }

    fn session(&mut self, h: CK_SESSION_HANDLE) -> Rv<&mut Session> {
        self.sessions.get_mut(&h).ok_or(CKR_SESSION_HANDLE_INVALID)
    }

    fn user(&self) -> bool {
        self.login == Some(CKU_USER)
    }

    fn logout(&mut self) {
        self.login = None;
        self.token_key = None;
        self.hss.clear();
        self.xmss.clear();
        for s in self.sessions.values_mut() {
            s.sign = None;
            s.find = None;
        }
    }

    fn object(&self, h: CK_OBJECT_HANDLE) -> Rv<&StoredObject> {
        let o = self
            .token()?
            .objects
            .iter()
            .find(|o| o.handle == wide(h))
            .ok_or(CKR_OBJECT_HANDLE_INVALID)?;
        if attr_bool(o, CKA_PRIVATE) && !self.user() {
            return Err(CKR_OBJECT_HANDLE_INVALID);
        }
        Ok(o)
    }
}

// ---------------------------------------------------------------------------
// 属性
// ---------------------------------------------------------------------------

fn attr(o: &StoredObject, t: CK_ATTRIBUTE_TYPE) -> Option<Vec<u8>> {
    o.attrs.get(&wide(t)).and_then(|h| hex::decode(h).ok())
}

fn attr_bool(o: &StoredObject, t: CK_ATTRIBUTE_TYPE) -> bool {
    attr(o, t).is_some_and(|v| v.first().is_some_and(|b| *b != 0))
}

fn read_ulong(v: &[u8]) -> Option<CK_ULONG> {
    Some(CK_ULONG::from_ne_bytes(v.try_into().ok()?))
}

fn attr_ulong(o: &StoredObject, t: CK_ATTRIBUTE_TYPE) -> Option<CK_ULONG> {
    read_ulong(&attr(o, t)?)
}

fn ulongs(v: &[u8]) -> Option<Vec<CK_ULONG>> {
    let n = size_of::<CK_ULONG>();
    if !v.len().is_multiple_of(n) {
        return None;
    }
    v.chunks(n).map(read_ulong).collect()
}

fn bool_bytes(b: bool) -> Vec<u8> {
    vec![u8::from(b)]
}

fn kind_of(o: &StoredObject) -> Rv<KeyKind> {
    keys::key_kind(
        attr_ulong(o, CKA_KEY_TYPE).ok_or(CKR_GENERAL_ERROR)?,
        attr_ulong(o, CKA_PARAMETER_SET),
        attr(o, CKA_EC_PARAMS).as_deref(),
        attr_ulong(o, CKA_MODULUS_BITS),
    )
}

/// 秘密の値の属性（秘密鍵では返さない）
const SECRET_ATTRS: [CK_ATTRIBUTE_TYPE; 8] = [
    CKA_VALUE,
    CKA_PRIVATE_EXPONENT,
    CKA_PRIME_1,
    CKA_PRIME_2,
    CKA_EXPONENT_1,
    CKA_EXPONENT_2,
    CKA_COEFFICIENT,
    CKA_SEED,
];

// ---------------------------------------------------------------------------
// ポインタ
// ---------------------------------------------------------------------------

/// usize の長さ・個数を CK_ULONG にする。Windows では CK_ULONG が 32 ビットなので、収まらなければ誤りにする（切り詰めない）
fn ulong(n: usize) -> Rv<CK_ULONG> {
    CK_ULONG::try_from(n).map_err(|_| CKR_GENERAL_ERROR)
}

/// PKCS#11 の CK_ULONG（Windows では u32、Linux では u64）を、保存に使う u64 にする（どちらでも損なわない）
#[allow(clippy::useless_conversion)] // Linux では同じ型の変換になる
fn wide(x: CK_ULONG) -> u64 {
    u64::from(x)
}

/// CK_ULONG の長さ・数・容量を usize にする。32 ビットの環境で収まらないときは usize::MAX にする
/// （容量・数の上限はそれで足りる。読める長さとしては、呼び出し側の約束によりそもそも起こらない）
fn usz(x: CK_ULONG) -> usize {
    usize::try_from(x).unwrap_or(usize::MAX)
}

/// 保存している通番（u64）を PKCS#11 のハンドルにする。収まらなければ誤りにする
fn handle(h: u64) -> Rv<CK_OBJECT_HANDLE> {
    CK_OBJECT_HANDLE::try_from(h).map_err(|_| CKR_GENERAL_ERROR)
}

/// 呼び出し側が渡したデータと長さの組をスライスとして読む。長さが 0 なら空、null なら `CKR_ARGUMENTS_BAD`。
///
/// # Safety
///
/// p が null でなければ、len バイトを読めて、返したスライスを使い終わるまで書き換えられない領域を指すこと。
unsafe fn bytes<'a>(p: *const u8, len: CK_ULONG) -> Rv<&'a [u8]> {
    if len == 0 {
        Ok(&[])
    } else if p.is_null() {
        Err(CKR_ARGUMENTS_BAD)
    } else {
        // SAFETY: p は null でないことを上で確かめた。len バイトを読めることは関数の約束による
        Ok(unsafe { std::slice::from_raw_parts(p, usz(len)) })
    }
}

/// 出力の引数 p に値 1 つを書く。null なら `CKR_ARGUMENTS_BAD`。
///
/// # Safety
///
/// p が null でなければ、T を 1 つ書ける領域を指すこと（境界はそろっていなくてよい）。
unsafe fn out<T>(p: *mut T, v: T) -> Rv<()> {
    if p.is_null() {
        return Err(CKR_ARGUMENTS_BAD);
    }
    // SAFETY: p は null でないことを上で確かめた。書ける領域であることは関数の約束による。write_unaligned なので境界はそろっていなくてよい
    unsafe { p.write_unaligned(v) };
    Ok(())
}

/// 2回呼び出し（長さの問い合わせ）の形でバイト列を返す。
///
/// # Safety
///
/// plen が null でなければ CK_ULONG を読み書きできること。p が null でなければ `*plen` バイトを書けること。
unsafe fn write_buf(data: &[u8], p: *mut u8, plen: *mut CK_ULONG) -> Rv<()> {
    if plen.is_null() {
        return Err(CKR_ARGUMENTS_BAD);
    }
    let len = ulong(data.len())?;
    // SAFETY: plen は null でないことを上で確かめた。p は null でないときだけ使い、書くのは data.len() バイトで、
    // それが呼び出し側の示した容量 cap 以下であることを確かめてから写す。data は Rust のスライスなので p と重ならない
    unsafe {
        if p.is_null() {
            plen.write_unaligned(len);
            return Ok(());
        }
        let cap = usz(plen.read_unaligned());
        plen.write_unaligned(len);
        if cap < data.len() {
            return Err(CKR_BUFFER_TOO_SMALL);
        }
        ptr::copy_nonoverlapping(data.as_ptr(), p, data.len());
    }
    Ok(())
}

/// 2回呼び出しの形で CK_ULONG の列を返す。
///
/// # Safety
///
/// pcount が null でなければ CK_ULONG を読み書きできること。p が null でなければ CK_ULONG を `*pcount` 個書けること。
unsafe fn write_ulongs(data: &[CK_ULONG], p: *mut CK_ULONG, pcount: *mut CK_ULONG) -> Rv<()> {
    if pcount.is_null() {
        return Err(CKR_ARGUMENTS_BAD);
    }
    let len = ulong(data.len())?;
    // SAFETY: pcount は null でないことを上で確かめた。p は null でないときだけ使い、書くのは data.len() 個で、
    // それが呼び出し側の示した個数 cap 以下であることを確かめてから書く
    unsafe {
        if p.is_null() {
            pcount.write_unaligned(len);
            return Ok(());
        }
        let cap = usz(pcount.read_unaligned());
        pcount.write_unaligned(len);
        if cap < data.len() {
            return Err(CKR_BUFFER_TOO_SMALL);
        }
        for (i, v) in data.iter().enumerate() {
            p.add(i).write_unaligned(*v);
        }
    }
    Ok(())
}

type Template = Vec<(CK_ATTRIBUTE_TYPE, Vec<u8>)>;

/// 呼び出し側のテンプレート（CK_ATTRIBUTE の配列）を読み、型と値の組の写しにする。
///
/// # Safety
///
/// p が null でなければ CK_ATTRIBUTE を n 個読めること。各要素の pValue は ulValueLen バイトを読めること。
unsafe fn template(p: *const CK_ATTRIBUTE, n: CK_ULONG) -> Rv<Template> {
    if n == 0 {
        return Ok(vec![]);
    }
    if p.is_null() {
        return Err(CKR_ARGUMENTS_BAD);
    }
    (0..usz(n))
        .map(|i| {
            // SAFETY: p は null でないことを上で確かめた。i < n で、n 個読めることは関数の約束による
            let a = unsafe { p.add(i).read_unaligned() };
            // SAFETY: pValue が ulValueLen バイト読めることは関数の約束による（null と長さ 0 は bytes が扱う）
            Ok((a.type_, unsafe {
                bytes(a.pValue as *const u8, a.ulValueLen)?.to_vec()
            }))
        })
        .collect()
}

/// 呼び出し側の CK_MECHANISM を写す（pParameter の指す先はまだ読まない）。
///
/// # Safety
///
/// p が null でなければ CK_MECHANISM を 1 つ読めること。
unsafe fn mechanism(p: *const CK_MECHANISM) -> Rv<CK_MECHANISM> {
    if p.is_null() {
        return Err(CKR_ARGUMENTS_BAD);
    }
    // SAFETY: p は null でないことを上で確かめた。読めることは関数の約束による
    Ok(unsafe { p.read_unaligned() })
}

/// 機構の引数を T として読む。引数がなければ `None`、長さが T と違えば `CKR_MECHANISM_PARAM_INVALID`。
///
/// # Safety
///
/// m.pParameter が null でなければ m.ulParameterLen バイトを読めて、その中身が T として正しい値であること
/// （T は機構に対応する PKCS#11 の引数の構造体にする）。
unsafe fn mech_param<T>(m: &CK_MECHANISM) -> Rv<Option<T>> {
    let len = usz(m.ulParameterLen);
    if len == 0 {
        return Ok(None);
    }
    if len != size_of::<T>() || m.pParameter.is_null() {
        return Err(CKR_MECHANISM_PARAM_INVALID);
    }
    // SAFETY: pParameter は null でなく、長さが size_of::<T>() に等しいことを上で確かめた。
    // 中身が T として読めることは関数の約束による。read_unaligned なので境界はそろっていなくてよい
    Ok(Some(unsafe { (m.pParameter as *const T).read_unaligned() }))
}

fn pad<const N: usize>(s: &str) -> [u8; N] {
    let mut b = [b' '; N];
    let s = s.as_bytes();
    let n = s.len().min(N);
    b[..n].copy_from_slice(&s[..n]);
    b
}

fn pin_len_ok(pin: &[u8]) -> Rv<()> {
    if (MIN_PIN..=MAX_PIN).contains(&pin.len()) {
        Ok(())
    } else {
        Err(CKR_PIN_LEN_RANGE)
    }
}

// ---------------------------------------------------------------------------
// 全般
// ---------------------------------------------------------------------------

/// モジュールを使い始める。`PQHSM_DIR` のトークンを読み込む。呼び出し側の排他の関数は使わず、OS の排他を使う。
///
/// # Safety
///
/// pInitArgs は null か、CK_C_INITIALIZE_ARGS を指すこと（クレートの説明の共通の約束）。
pub unsafe extern "C" fn C_Initialize(pInitArgs: *mut std::os::raw::c_void) -> CK_RV {
    entry(|| {
        let mut g = STATE.lock().map_err(|_| CKR_GENERAL_ERROR)?;
        if g.is_some() {
            return Err(CKR_CRYPTOKI_ALREADY_INITIALIZED);
        }
        if !pInitArgs.is_null() {
            // SAFETY: pInitArgs は null でないことを上で確かめた。CK_C_INITIALIZE_ARGS を指すことは
            // PKCS#11 の呼び出し側の約束による。read_unaligned なので境界はそろっていなくてよい
            let a = unsafe { (pInitArgs as *const CK_C_INITIALIZE_ARGS).read_unaligned() };
            if !a.pReserved.is_null() {
                return Err(CKR_ARGUMENTS_BAD);
            }
            let fns = [
                { a.CreateMutex }.is_some(),
                { a.DestroyMutex }.is_some(),
                { a.LockMutex }.is_some(),
                { a.UnlockMutex }.is_some(),
            ];
            if fns.iter().any(|x| *x) && !fns.iter().all(|x| *x) {
                return Err(CKR_ARGUMENTS_BAD);
            }
            // 呼び出し側の排他の関数は使えない（OS の排他を使う）
            if fns[0] && a.flags & CKF_OS_LOCKING_OK == 0 {
                return Err(CKR_CANT_LOCK);
            }
        }
        let Some(dir) = std::env::var_os("PQHSM_DIR") else {
            eprintln!("pqhsm: 環境変数 PQHSM_DIR（トークンを置くフォルダ）がありません");
            return Err(CKR_GENERAL_ERROR);
        };
        let store = Store::new(Path::new(&dir));
        let lock = store.lock().map_err(|e| {
            eprintln!("pqhsm: トークンをロックできません（ほかのプロセスが使っていないか確かめてください）: {e:?}");
            CKR_DEVICE_ERROR
        })?;
        let token = store.load().map_err(|e| {
            eprintln!("pqhsm: トークンを読めません: {e:?}");
            CKR_DEVICE_ERROR
        })?;
        *g = Some(State {
            _lock: lock,
            store,
            token,
            sessions: HashMap::new(),
            next_session: 1,
            login: None,
            token_key: None,
            hss: HashMap::new(),
            xmss: HashMap::new(),
        });
        Ok(())
    })
}

/// モジュールを使い終える。セッションとログインの状態をすべて捨てる。
///
/// # Safety
///
/// pReserved は null であること（null でなければ `CKR_ARGUMENTS_BAD` にし、指す先は読まない）。
pub unsafe extern "C" fn C_Finalize(pReserved: *mut std::os::raw::c_void) -> CK_RV {
    entry(|| {
        if !pReserved.is_null() {
            return Err(CKR_ARGUMENTS_BAD);
        }
        // 処理の途中で panic して状態のロックが壊れて（poison して）いても、終わらせることはできる。
        // 状態を捨ててロックを直すので、続けて C_Initialize すればトークンをファイルから読み直して使える
        // （壊れている間のほかの呼び出しは、途中の状態を信じずに CKR_GENERAL_ERROR を返す）
        let mut g = STATE.lock().unwrap_or_else(|e| {
            STATE.clear_poison();
            e.into_inner()
        });
        g.take().ok_or(CKR_CRYPTOKI_NOT_INITIALIZED)?;
        Ok(())
    })
}

/// モジュールの情報（版・製造者・説明）を返す。
///
/// # Safety
///
/// pInfo は null か、CK_INFO を 1 つ書ける領域を指すこと（クレートの説明の共通の約束）。
pub unsafe extern "C" fn C_GetInfo(pInfo: *mut CK_INFO) -> CK_RV {
    // SAFETY: out が pInfo の null を確かめる。書ける領域であることは PKCS#11 の呼び出し側の約束による
    with_state(|_| unsafe {
        out(
            pInfo,
            CK_INFO {
                cryptokiVersion: CK_VERSION { major: 3, minor: 2 },
                manufacturerID: pad("pqctsa"),
                flags: 0,
                libraryDescription: pad("pqhsm (test only)"),
                libraryVersion: CK_VERSION { major: 0, minor: 2 },
            },
        )
    })
}

/// 関数表の中身（v2.40 の形。設計 2 章）。呼び出し側へは function_list のヒープの写しを渡す
const FUNCTION_LIST: CK_FUNCTION_LIST = CK_FUNCTION_LIST {
    version: CK_VERSION {
        major: 2,
        minor: 40,
    },
    C_Initialize: Some(C_Initialize),
    C_Finalize: Some(C_Finalize),
    C_GetInfo: Some(C_GetInfo),
    C_GetFunctionList: Some(C_GetFunctionList),
    C_GetSlotList: Some(C_GetSlotList),
    C_GetSlotInfo: Some(C_GetSlotInfo),
    C_GetTokenInfo: Some(C_GetTokenInfo),
    C_GetMechanismList: Some(C_GetMechanismList),
    C_GetMechanismInfo: Some(C_GetMechanismInfo),
    C_InitToken: Some(C_InitToken),
    C_InitPIN: Some(C_InitPIN),
    C_SetPIN: Some(C_SetPIN),
    C_OpenSession: Some(C_OpenSession),
    C_CloseSession: Some(C_CloseSession),
    C_CloseAllSessions: Some(C_CloseAllSessions),
    C_GetSessionInfo: Some(C_GetSessionInfo),
    C_GetOperationState: Some(stubs::C_GetOperationState),
    C_SetOperationState: Some(stubs::C_SetOperationState),
    C_Login: Some(C_Login),
    C_Logout: Some(C_Logout),
    C_CreateObject: Some(stubs::C_CreateObject),
    C_CopyObject: Some(stubs::C_CopyObject),
    C_DestroyObject: Some(C_DestroyObject),
    C_GetObjectSize: Some(stubs::C_GetObjectSize),
    C_GetAttributeValue: Some(C_GetAttributeValue),
    C_SetAttributeValue: Some(stubs::C_SetAttributeValue),
    C_FindObjectsInit: Some(C_FindObjectsInit),
    C_FindObjects: Some(C_FindObjects),
    C_FindObjectsFinal: Some(C_FindObjectsFinal),
    C_EncryptInit: Some(stubs::C_EncryptInit),
    C_Encrypt: Some(stubs::C_Encrypt),
    C_EncryptUpdate: Some(stubs::C_EncryptUpdate),
    C_EncryptFinal: Some(stubs::C_EncryptFinal),
    C_DecryptInit: Some(stubs::C_DecryptInit),
    C_Decrypt: Some(stubs::C_Decrypt),
    C_DecryptUpdate: Some(stubs::C_DecryptUpdate),
    C_DecryptFinal: Some(stubs::C_DecryptFinal),
    C_DigestInit: Some(stubs::C_DigestInit),
    C_Digest: Some(stubs::C_Digest),
    C_DigestUpdate: Some(stubs::C_DigestUpdate),
    C_DigestKey: Some(stubs::C_DigestKey),
    C_DigestFinal: Some(stubs::C_DigestFinal),
    C_SignInit: Some(C_SignInit),
    C_Sign: Some(C_Sign),
    C_SignUpdate: Some(C_SignUpdate),
    C_SignFinal: Some(C_SignFinal),
    C_SignRecoverInit: Some(stubs::C_SignRecoverInit),
    C_SignRecover: Some(stubs::C_SignRecover),
    C_VerifyInit: Some(stubs::C_VerifyInit),
    C_Verify: Some(stubs::C_Verify),
    C_VerifyUpdate: Some(stubs::C_VerifyUpdate),
    C_VerifyFinal: Some(stubs::C_VerifyFinal),
    C_VerifyRecoverInit: Some(stubs::C_VerifyRecoverInit),
    C_VerifyRecover: Some(stubs::C_VerifyRecover),
    C_DigestEncryptUpdate: Some(stubs::C_DigestEncryptUpdate),
    C_DecryptDigestUpdate: Some(stubs::C_DecryptDigestUpdate),
    C_SignEncryptUpdate: Some(stubs::C_SignEncryptUpdate),
    C_DecryptVerifyUpdate: Some(stubs::C_DecryptVerifyUpdate),
    C_GenerateKey: Some(stubs::C_GenerateKey),
    C_GenerateKeyPair: Some(C_GenerateKeyPair),
    C_WrapKey: Some(stubs::C_WrapKey),
    C_UnwrapKey: Some(stubs::C_UnwrapKey),
    C_DeriveKey: Some(stubs::C_DeriveKey),
    C_SeedRandom: Some(stubs::C_SeedRandom),
    C_GenerateRandom: Some(C_GenerateRandom),
    C_GetFunctionStatus: Some(stubs::C_GetFunctionStatus),
    C_CancelFunction: Some(stubs::C_CancelFunction),
    C_WaitForSlotEvent: Some(stubs::C_WaitForSlotEvent),
};

/// 呼び出し側に渡す関数表。初めて求められたときにヒープに 1 つだけ作り、プロセスの終わりまで置いておく。
///
/// C の宣言では関数表を `*mut` で渡すので、変更できない static を指すと、呼び出し側が書き換えたときに
/// 未定義の動作になる。ヒープに置けば、書き換えられても（PKCS#11 の約束に反するが）安全に済む。
fn function_list() -> *mut CK_FUNCTION_LIST {
    static LIST: OnceLock<AtomicPtr<CK_FUNCTION_LIST>> = OnceLock::new();
    LIST.get_or_init(|| AtomicPtr::new(Box::into_raw(Box::new(FUNCTION_LIST))))
        .load(Ordering::Acquire)
}

/// モジュールの入り口。関数表へのポインタを返す（C_Initialize の前に呼べる）。
///
/// # Safety
///
/// ppFunctionList は null か、ポインタを 1 つ書ける領域を指すこと（クレートの説明の共通の約束）。
/// 返す関数表は呼び出し側で書き換えないこと（PKCS#11 の約束）。関数表はヒープに置いているので、書き換えられても未定義の動作にはならない。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_GetFunctionList(ppFunctionList: *mut *mut CK_FUNCTION_LIST) -> CK_RV {
    // SAFETY: out が ppFunctionList の null を確かめる。書ける領域であることは PKCS#11 の呼び出し側の約束による
    entry(|| unsafe { out(ppFunctionList, function_list()) })
}

// ---------------------------------------------------------------------------
// スロットとトークン
// ---------------------------------------------------------------------------

fn check_slot(slot: CK_SLOT_ID) -> Rv<()> {
    if slot == SLOT_ID {
        Ok(())
    } else {
        Err(CKR_SLOT_ID_INVALID)
    }
}

/// スロットの一覧を返す（スロットは 0 番の 1 つだけ）。2 回呼び出しの形。
///
/// # Safety
///
/// pulCount は null か CK_ULONG を読み書きできる領域、pSlotList は null か `*pulCount` 個の
/// CK_SLOT_ID を書ける領域を指すこと（クレートの説明の共通の約束）。
pub unsafe extern "C" fn C_GetSlotList(
    _tokenPresent: CK_BBOOL,
    pSlotList: *mut CK_SLOT_ID,
    pulCount: *mut CK_ULONG,
) -> CK_RV {
    // SAFETY: write_ulongs が null と容量を確かめる。領域の有効さは PKCS#11 の呼び出し側の約束による
    with_state(|_| unsafe { write_ulongs(&[SLOT_ID], pSlotList, pulCount) })
}

/// スロットの情報を返す。
///
/// # Safety
///
/// pInfo は null か、CK_SLOT_INFO を 1 つ書ける領域を指すこと（クレートの説明の共通の約束）。
pub unsafe extern "C" fn C_GetSlotInfo(slotID: CK_SLOT_ID, pInfo: *mut CK_SLOT_INFO) -> CK_RV {
    with_state(|_| {
        check_slot(slotID)?;
        // SAFETY: out が pInfo の null を確かめる。書ける領域であることは PKCS#11 の呼び出し側の約束による
        unsafe {
            out(
                pInfo,
                CK_SLOT_INFO {
                    slotDescription: pad("pqhsm slot (test only)"),
                    manufacturerID: pad("pqctsa"),
                    flags: CKF_TOKEN_PRESENT,
                    hardwareVersion: CK_VERSION { major: 0, minor: 1 },
                    firmwareVersion: CK_VERSION { major: 0, minor: 1 },
                },
            )
        }
    })
}

/// トークンの情報（ラベル・PIN の状態・セッション数など）を返す。
///
/// # Safety
///
/// pInfo は null か、CK_TOKEN_INFO を 1 つ書ける領域を指すこと（クレートの説明の共通の約束）。
pub unsafe extern "C" fn C_GetTokenInfo(slotID: CK_SLOT_ID, pInfo: *mut CK_TOKEN_INFO) -> CK_RV {
    with_state(|st| {
        check_slot(slotID)?;
        let mut flags = CKF_RNG | CKF_LOGIN_REQUIRED;
        let mut label = String::new();
        if let Some(t) = &st.token {
            flags |= CKF_TOKEN_INITIALIZED;
            label.clone_from(&t.label);
            if let Some(u) = &t.user {
                flags |= CKF_USER_PIN_INITIALIZED;
                if u.locked() {
                    flags |= CKF_USER_PIN_LOCKED;
                } else if u.failures > 0 {
                    flags |= CKF_USER_PIN_COUNT_LOW;
                }
            }
            if t.so.as_ref().is_some_and(PinRecord::locked) {
                flags |= CKF_SO_PIN_LOCKED;
            }
        }
        let rw = st.sessions.values().filter(|s| s.rw).count();
        // SAFETY: out が pInfo の null を確かめる。書ける領域であることは PKCS#11 の呼び出し側の約束による
        unsafe {
            out(
                pInfo,
                CK_TOKEN_INFO {
                    label: pad(&label),
                    manufacturerID: pad("pqctsa"),
                    model: pad("pqhsm"),
                    serialNumber: pad("0000000000000001"),
                    flags,
                    ulMaxSessionCount: CK_EFFECTIVELY_INFINITE,
                    ulSessionCount: ulong(st.sessions.len())?,
                    ulMaxRwSessionCount: CK_EFFECTIVELY_INFINITE,
                    ulRwSessionCount: ulong(rw)?,
                    ulMaxPinLen: ulong(MAX_PIN)?,
                    ulMinPinLen: ulong(MIN_PIN)?,
                    ulTotalPublicMemory: UNAVAILABLE,
                    ulFreePublicMemory: UNAVAILABLE,
                    ulTotalPrivateMemory: UNAVAILABLE,
                    ulFreePrivateMemory: UNAVAILABLE,
                    hardwareVersion: CK_VERSION { major: 0, minor: 1 },
                    firmwareVersion: CK_VERSION { major: 0, minor: 1 },
                    utcTime: [b' '; 16],
                },
            )
        }
    })
}

fn all_mechanisms() -> Vec<CK_MECHANISM_TYPE> {
    keys::KEYGEN_MECHANISMS
        .iter()
        .map(|(m, _)| *m)
        .chain(keys::SIGN_MECHANISMS)
        .collect()
}

/// 使える機構（鍵の生成と署名）の一覧を返す。2 回呼び出しの形。
///
/// # Safety
///
/// pulCount は null か CK_ULONG を読み書きできる領域、pMechanismList は null か `*pulCount` 個の
/// CK_MECHANISM_TYPE を書ける領域を指すこと（クレートの説明の共通の約束）。
pub unsafe extern "C" fn C_GetMechanismList(
    slotID: CK_SLOT_ID,
    pMechanismList: *mut CK_MECHANISM_TYPE,
    pulCount: *mut CK_ULONG,
) -> CK_RV {
    with_state(|_| {
        check_slot(slotID)?;
        // SAFETY: write_ulongs が null と容量を確かめる。領域の有効さは PKCS#11 の呼び出し側の約束による
        unsafe { write_ulongs(&all_mechanisms(), pMechanismList, pulCount) }
    })
}

/// 機構の情報（鍵の長さの範囲と用途）を返す。
///
/// # Safety
///
/// pInfo は null か、CK_MECHANISM_INFO を 1 つ書ける領域を指すこと（クレートの説明の共通の約束）。
pub unsafe extern "C" fn C_GetMechanismInfo(
    slotID: CK_SLOT_ID,
    type_: CK_MECHANISM_TYPE,
    pInfo: *mut CK_MECHANISM_INFO,
) -> CK_RV {
    with_state(|_| {
        check_slot(slotID)?;
        let ec = CKF_EC_F_P | CKF_EC_NAMEDCURVE | CKF_EC_UNCOMPRESS;
        let (min, max, flags) = match type_ {
            CKM_ML_DSA_KEY_PAIR_GEN | CKM_SLH_DSA_KEY_PAIR_GEN => (0, 0, CKF_GENERATE_KEY_PAIR),
            CKM_EC_KEY_PAIR_GEN => (256, 521, CKF_GENERATE_KEY_PAIR | ec),
            CKM_EC_EDWARDS_KEY_PAIR_GEN => (255, 255, CKF_GENERATE_KEY_PAIR),
            CKM_RSA_PKCS_KEY_PAIR_GEN => (2048, 4096, CKF_GENERATE_KEY_PAIR),
            comp_sig::CKM_COMP_SIG_KEY_PAIR_GEN
            | CKM_HSS_KEY_PAIR_GEN
            | CKM_XMSS_KEY_PAIR_GEN
            | CKM_XMSSMT_KEY_PAIR_GEN => (0, 0, CKF_GENERATE_KEY_PAIR),
            CKM_ECDSA_SHA256 | CKM_ECDSA_SHA384 | CKM_ECDSA_SHA512 => (256, 521, CKF_SIGN | ec),
            CKM_EDDSA => (255, 255, CKF_SIGN),
            CKM_SHA256_RSA_PKCS
            | CKM_SHA384_RSA_PKCS
            | CKM_SHA256_RSA_PKCS_PSS
            | CKM_SHA384_RSA_PKCS_PSS => (2048, 4096, CKF_SIGN),
            CKM_ML_DSA | CKM_SLH_DSA | comp_sig::CKM_COMP_SIG | CKM_HSS | CKM_XMSS | CKM_XMSSMT => {
                (0, 0, CKF_SIGN)
            }
            _ => return Err(CKR_MECHANISM_INVALID),
        };
        // SAFETY: out が pInfo の null を確かめる。書ける領域であることは PKCS#11 の呼び出し側の約束による
        unsafe {
            out(
                pInfo,
                CK_MECHANISM_INFO {
                    ulMinKeySize: min,
                    ulMaxKeySize: max,
                    flags,
                },
            )
        }
    })
}

/// トークンを作り直す（既存の鍵はすべて消える。設計 3 章）。
///
/// # Safety
///
/// pPin は ulPinLen バイトを読める領域、pLabel は 32 バイト（空白で埋めたラベル）を読める領域を
/// 指すこと（クレートの説明の共通の約束）。
pub unsafe extern "C" fn C_InitToken(
    slotID: CK_SLOT_ID,
    pPin: *mut CK_UTF8CHAR,
    ulPinLen: CK_ULONG,
    pLabel: *mut CK_UTF8CHAR,
) -> CK_RV {
    with_state(|st| {
        check_slot(slotID)?;
        // SAFETY: bytes が null を確かめる。pPin が ulPinLen バイト読めることは PKCS#11 の呼び出し側の約束による
        let pin = unsafe { bytes(pPin, ulPinLen)? };
        // SAFETY: bytes が null を確かめる。ラベルが 32 バイトの固定長であることは PKCS#11 の C_InitToken の約束による
        let label = unsafe { bytes(pLabel, 32)? };
        pin_len_ok(pin)?;
        if !st.sessions.is_empty() {
            return Err(CKR_SESSION_EXISTS);
        }
        if let Some(t) = &mut st.token
            && let Some(so) = &mut t.so
        {
            if so.locked() {
                return Err(CKR_PIN_LOCKED);
            }
            if so.unlock(pin).map_err(|_| CKR_DEVICE_ERROR)?.is_none() {
                so.failures += 1;
                st.save()?;
                return Err(CKR_PIN_INCORRECT);
            }
        }
        let tk = store::new_token_key().map_err(|_| CKR_FUNCTION_FAILED)?;
        st.token = Some(TokenFile {
            label: String::from_utf8_lossy(label).trim_end().to_string(),
            so: Some(PinRecord::new(pin, &tk).map_err(|_| CKR_FUNCTION_FAILED)?),
            user: None,
            next_handle: 1,
            objects: vec![],
        });
        st.save()
    })
}

// ---------------------------------------------------------------------------
// セッションとログイン
// ---------------------------------------------------------------------------

/// セッションを開く（直列のセッションだけ。通知の関数は使わない）。
///
/// # Safety
///
/// phSession は null か、CK_SESSION_HANDLE を 1 つ書ける領域を指すこと（クレートの説明の共通の約束）。
/// pApplication と Notify は使わない。
pub unsafe extern "C" fn C_OpenSession(
    slotID: CK_SLOT_ID,
    flags: CK_FLAGS,
    _pApplication: *mut std::os::raw::c_void,
    _Notify: CK_NOTIFY,
    phSession: *mut CK_SESSION_HANDLE,
) -> CK_RV {
    with_state(|st| {
        check_slot(slotID)?;
        if flags & CKF_SERIAL_SESSION == 0 {
            return Err(CKR_SESSION_PARALLEL_NOT_SUPPORTED);
        }
        st.token()?;
        let rw = flags & CKF_RW_SESSION != 0;
        if !rw && st.login == Some(CKU_SO) {
            return Err(CKR_SESSION_READ_WRITE_SO_EXISTS);
        }
        let h = st.next_session;
        // SAFETY: out が phSession の null を確かめる。書ける領域であることは PKCS#11 の呼び出し側の約束による
        unsafe { out(phSession, h)? };
        st.next_session += 1;
        st.sessions.insert(
            h,
            Session {
                rw,
                find: None,
                sign: None,
            },
        );
        Ok(())
    })
}

/// セッションを閉じる。最後のセッションを閉じるとログアウトする。
///
/// # Safety
///
/// ポインタ引数はない。`unsafe` なのは PKCS#11 の関数表の型に合わせるため。
pub unsafe extern "C" fn C_CloseSession(hSession: CK_SESSION_HANDLE) -> CK_RV {
    with_state(|st| {
        st.sessions
            .remove(&hSession)
            .ok_or(CKR_SESSION_HANDLE_INVALID)?;
        if st.sessions.is_empty() {
            st.logout();
        }
        Ok(())
    })
}

/// スロットのセッションをすべて閉じ、ログアウトする。
///
/// # Safety
///
/// ポインタ引数はない。`unsafe` なのは PKCS#11 の関数表の型に合わせるため。
pub unsafe extern "C" fn C_CloseAllSessions(slotID: CK_SLOT_ID) -> CK_RV {
    with_state(|st| {
        check_slot(slotID)?;
        st.sessions.clear();
        st.logout();
        Ok(())
    })
}

/// セッションの状態（ログインと読み書きの別）を返す。
///
/// # Safety
///
/// pInfo は null か、CK_SESSION_INFO を 1 つ書ける領域を指すこと（クレートの説明の共通の約束）。
pub unsafe extern "C" fn C_GetSessionInfo(
    hSession: CK_SESSION_HANDLE,
    pInfo: *mut CK_SESSION_INFO,
) -> CK_RV {
    with_state(|st| {
        let login = st.login;
        let s = st.session(hSession)?;
        let state = match (login, s.rw) {
            (Some(CKU_SO), _) => CKS_RW_SO_FUNCTIONS,
            (Some(_), true) => CKS_RW_USER_FUNCTIONS,
            (Some(_), false) => CKS_RO_USER_FUNCTIONS,
            (None, true) => CKS_RW_PUBLIC_SESSION,
            (None, false) => CKS_RO_PUBLIC_SESSION,
        };
        let flags = CKF_SERIAL_SESSION | if s.rw { CKF_RW_SESSION } else { 0 };
        // SAFETY: out が pInfo の null を確かめる。書ける領域であることは PKCS#11 の呼び出し側の約束による
        unsafe {
            out(
                pInfo,
                CK_SESSION_INFO {
                    slotID: SLOT_ID,
                    state,
                    flags,
                    ulDeviceError: 0,
                },
            )
        }
    })
}

/// PIN を確かめ、正しければトークン鍵を返す。間違いは回数を数えて保存する。
fn check_pin(st: &mut State, user_type: CK_USER_TYPE, pin: &[u8]) -> Rv<TokenKey> {
    let t = st.token_mut()?;
    let rec = match user_type {
        CKU_SO => t.so.as_mut(),
        _ => t.user.as_mut(),
    }
    .ok_or(CKR_USER_PIN_NOT_INITIALIZED)?;
    if rec.locked() {
        return Err(CKR_PIN_LOCKED);
    }
    match rec.unlock(pin).map_err(|_| CKR_DEVICE_ERROR)? {
        None => {
            rec.failures += 1;
            st.save()?;
            Err(CKR_PIN_INCORRECT)
        }
        Some(tk) => {
            if rec.failures != 0 {
                rec.failures = 0;
                st.save()?;
            }
            Ok(tk)
        }
    }
}

/// 利用者または SO としてログインする。PIN の間違いは回数を数え、上限でロックする。
///
/// # Safety
///
/// pPin は ulPinLen バイトを読める領域を指すこと（クレートの説明の共通の約束）。
pub unsafe extern "C" fn C_Login(
    hSession: CK_SESSION_HANDLE,
    userType: CK_USER_TYPE,
    pPin: *mut CK_UTF8CHAR,
    ulPinLen: CK_ULONG,
) -> CK_RV {
    with_state(|st| {
        st.session(hSession)?;
        // SAFETY: bytes が null を確かめる。pPin が ulPinLen バイト読めることは PKCS#11 の呼び出し側の約束による
        let pin = unsafe { bytes(pPin, ulPinLen)? };
        match userType {
            CKU_SO => {
                if st.sessions.values().any(|s| !s.rw) {
                    return Err(CKR_SESSION_READ_ONLY_EXISTS);
                }
            }
            CKU_USER => {}
            _ => return Err(CKR_USER_TYPE_INVALID),
        }
        match st.login {
            Some(t) if t == userType => return Err(CKR_USER_ALREADY_LOGGED_IN),
            Some(_) => return Err(CKR_USER_ANOTHER_ALREADY_LOGGED_IN),
            None => {}
        }
        let tk = check_pin(st, userType, pin)?;
        st.login = Some(userType);
        st.token_key = Some(tk);
        Ok(())
    })
}

/// ログアウトする。すべてのセッションの署名と検索の操作も終える。
///
/// # Safety
///
/// ポインタ引数はない。`unsafe` なのは PKCS#11 の関数表の型に合わせるため。
pub unsafe extern "C" fn C_Logout(hSession: CK_SESSION_HANDLE) -> CK_RV {
    with_state(|st| {
        st.session(hSession)?;
        if st.login.is_none() {
            return Err(CKR_USER_NOT_LOGGED_IN);
        }
        st.logout();
        Ok(())
    })
}

/// SO が利用者 PIN を設定する（ロックも解く）。
///
/// # Safety
///
/// pPin は ulPinLen バイトを読める領域を指すこと（クレートの説明の共通の約束）。
pub unsafe extern "C" fn C_InitPIN(
    hSession: CK_SESSION_HANDLE,
    pPin: *mut CK_UTF8CHAR,
    ulPinLen: CK_ULONG,
) -> CK_RV {
    with_state(|st| {
        // SAFETY: bytes が null を確かめる。pPin が ulPinLen バイト読めることは PKCS#11 の呼び出し側の約束による
        let pin = unsafe { bytes(pPin, ulPinLen)? };
        if !st.session(hSession)?.rw {
            return Err(CKR_SESSION_READ_ONLY);
        }
        if st.login != Some(CKU_SO) {
            return Err(CKR_USER_NOT_LOGGED_IN);
        }
        pin_len_ok(pin)?;
        let tk = st.token_key.as_ref().ok_or(CKR_USER_NOT_LOGGED_IN)?;
        let rec = PinRecord::new(pin, tk).map_err(|_| CKR_FUNCTION_FAILED)?;
        st.token_mut()?.user = Some(rec);
        st.save()
    })
}

/// ログイン中の利用者または SO の PIN を変える。
///
/// # Safety
///
/// pOldPin は ulOldLen バイト、pNewPin は ulNewLen バイトを読める領域を指すこと（クレートの説明の共通の約束）。
pub unsafe extern "C" fn C_SetPIN(
    hSession: CK_SESSION_HANDLE,
    pOldPin: *mut CK_UTF8CHAR,
    ulOldLen: CK_ULONG,
    pNewPin: *mut CK_UTF8CHAR,
    ulNewLen: CK_ULONG,
) -> CK_RV {
    with_state(|st| {
        // SAFETY: bytes が null を確かめる。pOldPin が ulOldLen バイト読めることは PKCS#11 の呼び出し側の約束による
        let old = unsafe { bytes(pOldPin, ulOldLen)? };
        // SAFETY: bytes が null を確かめる。pNewPin が ulNewLen バイト読めることは PKCS#11 の呼び出し側の約束による
        let new = unsafe { bytes(pNewPin, ulNewLen)? };
        if !st.session(hSession)?.rw {
            return Err(CKR_SESSION_READ_ONLY);
        }
        let who = st.login.ok_or(CKR_USER_NOT_LOGGED_IN)?;
        pin_len_ok(new)?;
        let tk = check_pin(st, who, old)?;
        let rec = PinRecord::new(new, &tk).map_err(|_| CKR_FUNCTION_FAILED)?;
        let t = st.token_mut()?;
        if who == CKU_SO {
            t.so = Some(rec);
        } else {
            t.user = Some(rec);
        }
        st.save()
    })
}

// ---------------------------------------------------------------------------
// オブジェクト
// ---------------------------------------------------------------------------

/// テンプレートと属性の値がすべて一致するオブジェクトの検索を始める。ログインしていなければ非公開のオブジェクトは除く。
///
/// # Safety
///
/// pTemplate は CK_ATTRIBUTE を ulCount 個読める領域を指し、各要素の pValue は ulValueLen バイトを
/// 読めること（クレートの説明の共通の約束）。
pub unsafe extern "C" fn C_FindObjectsInit(
    hSession: CK_SESSION_HANDLE,
    pTemplate: *mut CK_ATTRIBUTE,
    ulCount: CK_ULONG,
) -> CK_RV {
    with_state(|st| {
        // SAFETY: template が null を確かめる。配列と各値の長さが正しいことは PKCS#11 の呼び出し側の約束による
        let tpl = unsafe { template(pTemplate, ulCount)? };
        if st.session(hSession)?.find.is_some() {
            return Err(CKR_OPERATION_ACTIVE);
        }
        let user = st.user();
        let found: Vec<CK_OBJECT_HANDLE> = st
            .token()?
            .objects
            .iter()
            .filter(|o| user || !attr_bool(o, CKA_PRIVATE))
            .filter(|o| {
                tpl.iter()
                    .all(|(t, v)| attr(o, *t).as_deref() == Some(&v[..]))
            })
            .map(|o| handle(o.handle))
            .rev()
            .collect::<Rv<_>>()?;
        st.session(hSession)?.find = Some(found);
        Ok(())
    })
}

/// 検索の結果を ulMaxObjectCount 個まで返す。
///
/// # Safety
///
/// pulObjectCount は CK_ULONG を 1 つ書ける領域、phObject は CK_OBJECT_HANDLE を ulMaxObjectCount 個
/// 書ける領域を指すこと（クレートの説明の共通の約束）。
pub unsafe extern "C" fn C_FindObjects(
    hSession: CK_SESSION_HANDLE,
    phObject: *mut CK_OBJECT_HANDLE,
    ulMaxObjectCount: CK_ULONG,
    pulObjectCount: *mut CK_ULONG,
) -> CK_RV {
    with_state(|st| {
        let f = st
            .session(hSession)?
            .find
            .as_mut()
            .ok_or(CKR_OPERATION_NOT_INITIALIZED)?;
        if pulObjectCount.is_null() || (phObject.is_null() && ulMaxObjectCount > 0) {
            return Err(CKR_ARGUMENTS_BAD);
        }
        let mut n = 0usize;
        while n < usz(ulMaxObjectCount) {
            let Some(h) = f.pop() else { break };
            // SAFETY: n < ulMaxObjectCount なので phObject は null でない（上で確かめた）。
            // ulMaxObjectCount 個書けることは PKCS#11 の呼び出し側の約束による
            unsafe { phObject.add(n).write_unaligned(h) };
            n += 1;
        }
        // SAFETY: pulObjectCount は null でないことを上で確かめた。書ける領域であることは PKCS#11 の呼び出し側の約束による
        unsafe { pulObjectCount.write_unaligned(ulong(n)?) };
        Ok(())
    })
}

/// 検索を終える。
///
/// # Safety
///
/// ポインタ引数はない。`unsafe` なのは PKCS#11 の関数表の型に合わせるため。
pub unsafe extern "C" fn C_FindObjectsFinal(hSession: CK_SESSION_HANDLE) -> CK_RV {
    with_state(|st| {
        st.session(hSession)?
            .find
            .take()
            .ok_or(CKR_OPERATION_NOT_INITIALIZED)?;
        Ok(())
    })
}

/// オブジェクトの属性の値を返す。秘密鍵の秘密の値は返さない（`CKR_ATTRIBUTE_SENSITIVE`）。
///
/// # Safety
///
/// pTemplate は CK_ATTRIBUTE を ulCount 個読み書きできる領域を指すこと。各要素の pValue は null か、
/// ulValueLen バイトを書ける領域を指すこと（クレートの説明の共通の約束）。
pub unsafe extern "C" fn C_GetAttributeValue(
    hSession: CK_SESSION_HANDLE,
    hObject: CK_OBJECT_HANDLE,
    pTemplate: *mut CK_ATTRIBUTE,
    ulCount: CK_ULONG,
) -> CK_RV {
    with_state(|st| {
        st.session(hSession)?;
        let o = st.object(hObject)?;
        if ulCount > 0 && pTemplate.is_null() {
            return Err(CKR_ARGUMENTS_BAD);
        }
        let is_private = attr_ulong(o, CKA_CLASS) == Some(CKO_PRIVATE_KEY);
        let mut rv = CKR_OK;
        for i in 0..usz(ulCount) {
            // SAFETY: ulCount > 0 なので pTemplate は null でない（上で確かめた）。i < ulCount で、
            // ulCount 個の配列であることは PKCS#11 の呼び出し側の約束による
            let p = unsafe { pTemplate.add(i) };
            // SAFETY: p は配列の i 番目の要素を指す。read_unaligned なので境界はそろっていなくてよい
            let a = unsafe { p.read_unaligned() };
            // SAFETY: p は配列の要素を指す。addr_of_mut! は参照を作らずに欄のアドレスだけを得る
            let len_ptr = unsafe { ptr::addr_of_mut!((*p).ulValueLen) };
            // SAFETY: len_ptr は要素の ulValueLen の欄を指し、書けることは PKCS#11 の呼び出し側の約束による。
            // write_unaligned なので境界はそろっていなくてよい
            let set_len = |v: CK_ULONG| unsafe { len_ptr.write_unaligned(v) };
            let ty = a.type_;
            if is_private && SECRET_ATTRS.contains(&ty) {
                set_len(UNAVAILABLE);
                rv = CKR_ATTRIBUTE_SENSITIVE;
                continue;
            }
            let Some(v) = attr(o, a.type_) else {
                set_len(UNAVAILABLE);
                if rv == CKR_OK || rv == CKR_BUFFER_TOO_SMALL {
                    rv = CKR_ATTRIBUTE_TYPE_INVALID;
                }
                continue;
            };
            if a.pValue.is_null() {
                set_len(ulong(v.len())?);
            } else if usz(a.ulValueLen) < v.len() {
                set_len(UNAVAILABLE);
                if rv == CKR_OK {
                    rv = CKR_BUFFER_TOO_SMALL;
                }
            } else {
                // SAFETY: pValue は null でなく、v.len() <= ulValueLen であることを上で確かめた。
                // ulValueLen バイト書けることは PKCS#11 の呼び出し側の約束による。v は Rust の Vec なので重ならない
                unsafe { ptr::copy_nonoverlapping(v.as_ptr(), a.pValue.cast::<u8>(), v.len()) };
                set_len(ulong(v.len())?);
            }
        }
        if rv == CKR_OK { Ok(()) } else { Err(rv) }
    })
}

/// オブジェクトを消してトークンを保存する（読み書きのセッションが要る）。
///
/// # Safety
///
/// ポインタ引数はない。`unsafe` なのは PKCS#11 の関数表の型に合わせるため。
pub unsafe extern "C" fn C_DestroyObject(
    hSession: CK_SESSION_HANDLE,
    hObject: CK_OBJECT_HANDLE,
) -> CK_RV {
    with_state(|st| {
        if !st.session(hSession)?.rw {
            return Err(CKR_SESSION_READ_ONLY);
        }
        st.object(hObject)?;
        st.token_mut()?
            .objects
            .retain(|o| o.handle != wide(hObject));
        st.save()
    })
}

// ---------------------------------------------------------------------------
// 鍵の生成
// ---------------------------------------------------------------------------

/// テンプレートの検査（設計 4 章）。秘密鍵は取り出せない設定だけを受け付ける。
fn check_template(tpl: &Template, class: CK_OBJECT_CLASS, key_type: CK_KEY_TYPE) -> Rv<()> {
    let is_bool_true = |v: &[u8]| v.first().is_some_and(|b| *b != 0);
    let private = class == CKO_PRIVATE_KEY;
    for (t, v) in tpl {
        match *t {
            CKA_CLASS => {
                if read_ulong(v) != Some(class) {
                    return Err(CKR_TEMPLATE_INCONSISTENT);
                }
            }
            CKA_KEY_TYPE => {
                if read_ulong(v) != Some(key_type) {
                    return Err(CKR_TEMPLATE_INCONSISTENT);
                }
            }
            CKA_TOKEN => {
                if !is_bool_true(v) {
                    // セッションオブジェクトは扱わない
                    return Err(CKR_ATTRIBUTE_VALUE_INVALID);
                }
            }
            CKA_PRIVATE => {
                if private && !is_bool_true(v) {
                    return Err(CKR_ATTRIBUTE_VALUE_INVALID);
                }
            }
            CKA_SENSITIVE if private => {
                if !is_bool_true(v) {
                    return Err(CKR_ATTRIBUTE_VALUE_INVALID);
                }
            }
            CKA_EXTRACTABLE if private => {
                if is_bool_true(v) {
                    return Err(CKR_ATTRIBUTE_VALUE_INVALID);
                }
            }
            CKA_SIGN if private => {}
            CKA_VERIFY if !private => {}
            // 署名以外の用途は持たせない
            CKA_ENCRYPT | CKA_DECRYPT | CKA_WRAP | CKA_UNWRAP | CKA_DERIVE | CKA_SIGN_RECOVER
            | CKA_VERIFY_RECOVER => {
                if is_bool_true(v) {
                    return Err(CKR_ATTRIBUTE_VALUE_INVALID);
                }
            }
            CKA_ALLOWED_MECHANISMS => {
                if ulongs(v).is_none() {
                    return Err(CKR_ATTRIBUTE_VALUE_INVALID);
                }
            }
            CKA_LABEL | CKA_ID | CKA_PARAMETER_SET | CKA_EC_PARAMS | CKA_MODULUS_BITS => {}
            // HSS の層の型（PKCS#11 3.1 の CKM_HSS_KEY_PAIR_GEN は公開鍵のテンプレートに書く）
            CKA_HSS_LEVELS | CKA_HSS_LMS_TYPES | CKA_HSS_LMOTS_TYPES
                if !private && key_type == CKK_HSS => {}
            CKA_PUBLIC_EXPONENT => {
                let e: Vec<u8> = v.iter().skip_while(|b| **b == 0).copied().collect();
                if e != [1, 0, 1] {
                    return Err(CKR_ATTRIBUTE_VALUE_INVALID);
                }
            }
            CKA_VALUE
            | CKA_EC_POINT
            | CKA_MODULUS
            | CKA_LOCAL
            | CKA_KEY_GEN_MECHANISM
            | CKA_ALWAYS_SENSITIVE
            | CKA_NEVER_EXTRACTABLE
            | CKA_HSS_KEYS_REMAINING
            | CKA_HSS_LMS_TYPE
            | CKA_HSS_LMOTS_TYPE
            | keys::CKA_PQHSM_XMSS_NEXT => return Err(CKR_ATTRIBUTE_READ_ONLY),
            _ => return Err(CKR_ATTRIBUTE_TYPE_INVALID),
        }
    }
    Ok(())
}

fn find_attr<'a>(tpls: &[&'a Template], t: CK_ATTRIBUTE_TYPE) -> Option<&'a [u8]> {
    tpls.iter()
        .find_map(|tpl| tpl.iter().find(|(x, _)| *x == t).map(|(_, v)| &v[..]))
}

/// 作った鍵の公開鍵・秘密鍵のオブジェクトに共通の属性（テンプレートのラベル・ID などと、鍵の公開の属性）
fn key_attrs(
    tpl: &Template,
    class: CK_OBJECT_CLASS,
    g: &keys::Generated,
    mechanism: CK_MECHANISM_TYPE,
) -> Vec<(CK_ATTRIBUTE_TYPE, Vec<u8>)> {
    let mut a: Vec<(CK_ATTRIBUTE_TYPE, Vec<u8>)> = vec![
        (CKA_CLASS, ulong_bytes(class)),
        (CKA_KEY_TYPE, ulong_bytes(g.key_type)),
        (CKA_TOKEN, bool_bytes(true)),
        (CKA_LOCAL, bool_bytes(true)),
        (CKA_MODIFIABLE, bool_bytes(false)),
        (CKA_KEY_GEN_MECHANISM, ulong_bytes(mechanism)),
        (
            CKA_LABEL,
            find_attr(&[tpl], CKA_LABEL).unwrap_or_default().to_vec(),
        ),
        (
            CKA_ID,
            find_attr(&[tpl], CKA_ID).unwrap_or_default().to_vec(),
        ),
    ];
    // 署名以外の用途は持たない（問い合わせに答えられるよう false として持つ）
    for t in [
        CKA_ENCRYPT,
        CKA_DECRYPT,
        CKA_WRAP,
        CKA_UNWRAP,
        CKA_DERIVE,
        CKA_SIGN_RECOVER,
        CKA_VERIFY_RECOVER,
    ] {
        a.push((t, bool_bytes(false)));
    }
    if let Some(v) = find_attr(&[tpl], CKA_ALLOWED_MECHANISMS) {
        a.push((CKA_ALLOWED_MECHANISMS, v.to_vec()));
    }
    a.extend(g.public_attrs.iter().cloned());
    a
}

/// HSS の層の型をテンプレートから読む（CKA_HSS_LEVELS・CKA_HSS_LMS_TYPES・CKA_HSS_LMOTS_TYPES）
fn hss_levels(pub_t: &Template) -> Rv<Vec<(CK_ULONG, CK_ULONG)>> {
    let t = [pub_t];
    let n = find_attr(&t, CKA_HSS_LEVELS)
        .and_then(read_ulong)
        .ok_or(CKR_TEMPLATE_INCOMPLETE)?;
    let lms = find_attr(&t, CKA_HSS_LMS_TYPES)
        .ok_or(CKR_TEMPLATE_INCOMPLETE)
        .map(|v| ulongs(v).ok_or(CKR_ATTRIBUTE_VALUE_INVALID))??;
    let ots = find_attr(&t, CKA_HSS_LMOTS_TYPES)
        .ok_or(CKR_TEMPLATE_INCOMPLETE)
        .map(|v| ulongs(v).ok_or(CKR_ATTRIBUTE_VALUE_INVALID))??;
    if usize::try_from(n).ok() != Some(lms.len()) || lms.len() != ots.len() {
        return Err(CKR_TEMPLATE_INCONSISTENT);
    }
    Ok(lms.into_iter().zip(ots).collect())
}

/// CKA_HSS_KEYS_REMAINING の値（CK_ULONG に収まらないときは最大値。PKCS#11 3.1 の約束）
fn remaining_bytes(n: u64) -> Vec<u8> {
    ulong_bytes(CK_ULONG::try_from(n).unwrap_or(CK_ULONG::MAX))
}

/// 鍵の組を作り、公開鍵と秘密鍵のオブジェクトとしてトークンに保存する。秘密の値は暗号化して置く（設計 4 章）。
///
/// # Safety
///
/// pMechanism は CK_MECHANISM を 1 つ読める領域、2 つのテンプレートはそれぞれ個数の分の CK_ATTRIBUTE と
/// その値を読める領域、phPublicKey と phPrivateKey は CK_OBJECT_HANDLE を 1 つ書ける領域を指すこと
/// （クレートの説明の共通の約束）。
pub unsafe extern "C" fn C_GenerateKeyPair(
    hSession: CK_SESSION_HANDLE,
    pMechanism: *mut CK_MECHANISM,
    pPublicKeyTemplate: *mut CK_ATTRIBUTE,
    ulPublicKeyAttributeCount: CK_ULONG,
    pPrivateKeyTemplate: *mut CK_ATTRIBUTE,
    ulPrivateKeyAttributeCount: CK_ULONG,
    phPublicKey: *mut CK_OBJECT_HANDLE,
    phPrivateKey: *mut CK_OBJECT_HANDLE,
) -> CK_RV {
    with_state(|st| {
        // SAFETY: mechanism が null を確かめる。読める領域であることは PKCS#11 の呼び出し側の約束による
        let m = unsafe { mechanism(pMechanism)? };
        // SAFETY: template が null を確かめる。配列と各値の長さが正しいことは PKCS#11 の呼び出し側の約束による
        let pub_t = unsafe { template(pPublicKeyTemplate, ulPublicKeyAttributeCount)? };
        // SAFETY: template が null を確かめる。配列と各値の長さが正しいことは PKCS#11 の呼び出し側の約束による
        let priv_t = unsafe { template(pPrivateKeyTemplate, ulPrivateKeyAttributeCount)? };
        if phPublicKey.is_null() || phPrivateKey.is_null() {
            return Err(CKR_ARGUMENTS_BAD);
        }
        if !st.session(hSession)?.rw {
            return Err(CKR_SESSION_READ_ONLY);
        }
        if !st.user() {
            return Err(CKR_USER_NOT_LOGGED_IN);
        }
        let key_type = keys::KEYGEN_MECHANISMS
            .iter()
            .find(|(x, _)| *x == m.mechanism)
            .map(|(_, k)| *k)
            .ok_or(CKR_MECHANISM_INVALID)?;
        if m.ulParameterLen != 0 {
            return Err(CKR_MECHANISM_PARAM_INVALID);
        }
        check_template(&pub_t, CKO_PUBLIC_KEY, key_type)?;
        check_template(&priv_t, CKO_PRIVATE_KEY, key_type)?;
        let both = [&pub_t, &priv_t];
        let mut xmss = false;
        let (g, hss_capacity) = if key_type == CKK_HSS {
            let (g, cap) = keys::generate_hss(&hss_levels(&pub_t)?)?;
            (g, Some(cap))
        } else if key_type == CKK_XMSS || key_type == CKK_XMSSMT {
            // 組は公開鍵のテンプレートの CKA_PARAMETER_SET（ML-DSA と同じ置き場所）
            let set = find_attr(&[&pub_t], CKA_PARAMETER_SET)
                .and_then(read_ulong)
                .ok_or(CKR_TEMPLATE_INCOMPLETE)?;
            let (g, _) = keys::generate_xmss(key_type == CKK_XMSSMT, set)?;
            xmss = true;
            (g, None)
        } else {
            let kind = keys::key_kind(
                key_type,
                find_attr(&both, CKA_PARAMETER_SET).and_then(read_ulong),
                find_attr(&both, CKA_EC_PARAMS),
                find_attr(&both, CKA_MODULUS_BITS).and_then(read_ulong),
            )?;
            (keys::generate(kind)?, None)
        };

        let tk = st.token_key.as_ref().ok_or(CKR_USER_NOT_LOGGED_IN)?;
        let t = st.token.as_mut().ok_or(CKR_TOKEN_NOT_RECOGNIZED)?;
        let h_pub = t.next_handle;
        let h_priv = t.next_handle + 1;
        t.next_handle += 2;

        let common =
            |tpl: &Template, class: CK_OBJECT_CLASS| key_attrs(tpl, class, &g, m.mechanism);
        let flag = |tpl: &Template, t: CK_ATTRIBUTE_TYPE, default: bool| {
            find_attr(&[tpl], t).map_or(default, |v| v.first().is_some_and(|b| *b != 0))
        };
        let mut pub_attrs = common(&pub_t, CKO_PUBLIC_KEY);
        pub_attrs.extend([
            (CKA_PRIVATE, bool_bytes(flag(&pub_t, CKA_PRIVATE, false))),
            (CKA_VERIFY, bool_bytes(flag(&pub_t, CKA_VERIFY, true))),
        ]);
        pub_attrs.extend(g.public_only.iter().cloned());
        let mut priv_attrs = common(&priv_t, CKO_PRIVATE_KEY);
        priv_attrs.extend([
            (CKA_PRIVATE, bool_bytes(true)),
            (CKA_SIGN, bool_bytes(flag(&priv_t, CKA_SIGN, true))),
            (CKA_SENSITIVE, bool_bytes(true)),
            (CKA_EXTRACTABLE, bool_bytes(false)),
            (CKA_ALWAYS_SENSITIVE, bool_bytes(true)),
            (CKA_NEVER_EXTRACTABLE, bool_bytes(true)),
            (CKA_ALWAYS_AUTHENTICATE, bool_bytes(false)),
        ]);
        if let Some(cap) = hss_capacity {
            priv_attrs.push((CKA_HSS_KEYS_REMAINING, remaining_bytes(cap)));
        }
        if xmss {
            priv_attrs.push((keys::CKA_PQHSM_XMSS_NEXT, 0u64.to_le_bytes().to_vec()));
        }
        let to_map = |v: Vec<(CK_ATTRIBUTE_TYPE, Vec<u8>)>| {
            v.into_iter()
                .map(|(t, b)| (wide(t), hex::encode(b)))
                .collect()
        };
        let secret = store::seal_secret(tk, h_priv, &g.secret).map_err(|_| CKR_FUNCTION_FAILED)?;
        t.objects.push(StoredObject {
            handle: h_pub,
            attrs: to_map(pub_attrs),
            secret: None,
        });
        t.objects.push(StoredObject {
            handle: h_priv,
            attrs: to_map(priv_attrs),
            secret: Some(secret),
        });
        st.save()?;
        // SAFETY: 2 つのポインタが null でないことは上で確かめた（out も確かめる）。
        // 書ける領域であることは PKCS#11 の呼び出し側の約束による
        unsafe {
            out(phPublicKey, handle(h_pub)?)?;
            out(phPrivateKey, handle(h_priv)?)?;
        }
        Ok(())
    })
}

// ---------------------------------------------------------------------------
// 署名
// ---------------------------------------------------------------------------

/// 署名の機構と、その引数（hedge・ctx など）を読む。
///
/// # Safety
///
/// `m.pParameter` は、null か、`m.ulParameterLen` バイトを読める領域を指していること
/// （C_SignInit の呼び出し側から受け取った機構をそのまま渡す）。
unsafe fn parse_sign_mech(kind: KeyKind, m: &CK_MECHANISM) -> Rv<SignMech> {
    match m.mechanism {
        CKM_ML_DSA | CKM_SLH_DSA | comp_sig::CKM_COMP_SIG => {
            // SAFETY: m は C_SignInit が呼び出し側から写した機構で、これらの機構の引数が
            // CK_SIGN_ADDITIONAL_CONTEXT であることは PKCS#11 の約束による（長さは mech_param が確かめる）
            let (deterministic, ctx) = match unsafe { mech_param::<CK_SIGN_ADDITIONAL_CONTEXT>(m)? }
            {
                None => (false, vec![]),
                Some(p) => {
                    let det = match p.hedgeVariant {
                        CKH_HEDGE_PREFERRED | CKH_HEDGE_REQUIRED => false,
                        CKH_DETERMINISTIC_REQUIRED => true,
                        _ => return Err(CKR_MECHANISM_PARAM_INVALID),
                    };
                    if p.ulContextLen > 255 {
                        return Err(CKR_MECHANISM_PARAM_INVALID);
                    }
                    // SAFETY: bytes が null を確かめる。pContext が ulContextLen バイト読めることは
                    // PKCS#11 の呼び出し側の約束による
                    let ctx = unsafe { bytes(p.pContext, p.ulContextLen) }
                        .map_err(|_| CKR_MECHANISM_PARAM_INVALID)?
                        .to_vec();
                    (det, ctx)
                }
            };
            // コンポジットはヘッジ付きだけ（設計 6 章）
            if deterministic && matches!(kind, KeyKind::Composite(_)) {
                return Err(CKR_MECHANISM_PARAM_INVALID);
            }
            Ok(SignMech::Pq { deterministic, ctx })
        }
        CKM_ECDSA_SHA256 | CKM_ECDSA_SHA384 | CKM_ECDSA_SHA512 => {
            if m.ulParameterLen != 0 {
                return Err(CKR_MECHANISM_PARAM_INVALID);
            }
            Ok(SignMech::Ecdsa)
        }
        CKM_HSS => {
            if m.ulParameterLen != 0 {
                return Err(CKR_MECHANISM_PARAM_INVALID);
            }
            Ok(SignMech::Hss)
        }
        CKM_XMSS | CKM_XMSSMT => {
            if m.ulParameterLen != 0 {
                return Err(CKR_MECHANISM_PARAM_INVALID);
            }
            Ok(SignMech::Xmss)
        }
        CKM_EDDSA => {
            // SAFETY: CKM_EDDSA の引数が CK_EDDSA_PARAMS であることは PKCS#11 の約束による（長さは mech_param が確かめる）
            if let Some(p) = unsafe { mech_param::<CK_EDDSA_PARAMS>(m)? }
                && (p.phFlag != 0 || p.ulContextDataLen != 0)
            {
                return Err(CKR_MECHANISM_PARAM_INVALID);
            }
            Ok(SignMech::Eddsa)
        }
        CKM_SHA256_RSA_PKCS | CKM_SHA384_RSA_PKCS => {
            if m.ulParameterLen != 0 {
                return Err(CKR_MECHANISM_PARAM_INVALID);
            }
            Ok(SignMech::Rsa(keys::rsa_encoding(m.mechanism)?))
        }
        CKM_SHA256_RSA_PKCS_PSS | CKM_SHA384_RSA_PKCS_PSS => {
            // SAFETY: PSS の機構の引数が CK_RSA_PKCS_PSS_PARAMS であることは PKCS#11 の約束による
            // （長さは mech_param が確かめる）
            let p = unsafe { mech_param::<CK_RSA_PKCS_PSS_PARAMS>(m)? }
                .ok_or(CKR_MECHANISM_PARAM_INVALID)?;
            keys::check_pss(m.mechanism, p.hashAlg, p.mgf, p.sLen)?;
            Ok(SignMech::Rsa(keys::rsa_encoding(m.mechanism)?))
        }
        _ => Err(CKR_MECHANISM_INVALID),
    }
}

/// 署名の操作を始める。鍵の用途・CKA_ALLOWED_MECHANISMS・鍵の種類と機構の組み合わせを確かめる。
///
/// # Safety
///
/// pMechanism は CK_MECHANISM を 1 つ読める領域を指し、その pParameter は機構に合う引数の構造体
/// （中の ctx なども含めて）を読める領域を指すこと（クレートの説明の共通の約束）。
pub unsafe extern "C" fn C_SignInit(
    hSession: CK_SESSION_HANDLE,
    pMechanism: *mut CK_MECHANISM,
    hKey: CK_OBJECT_HANDLE,
) -> CK_RV {
    with_state(|st| {
        // SAFETY: mechanism が null を確かめる。読める領域であることは PKCS#11 の呼び出し側の約束による
        let m = unsafe { mechanism(pMechanism)? };
        if st.session(hSession)?.sign.is_some() {
            return Err(CKR_OPERATION_ACTIVE);
        }
        if !st.user() {
            return Err(CKR_USER_NOT_LOGGED_IN);
        }
        let o = st.object(hKey).map_err(|_| CKR_KEY_HANDLE_INVALID)?;
        if attr_ulong(o, CKA_CLASS) != Some(CKO_PRIVATE_KEY) {
            return Err(CKR_KEY_TYPE_INCONSISTENT);
        }
        if !attr_bool(o, CKA_SIGN) {
            return Err(CKR_KEY_FUNCTION_NOT_PERMITTED);
        }
        let mt = m.mechanism;
        if !keys::SIGN_MECHANISMS.contains(&mt) {
            return Err(CKR_MECHANISM_INVALID);
        }
        // CKA_ALLOWED_MECHANISMS を守る（設計 4 章）
        if let Some(allowed) = attr(o, CKA_ALLOWED_MECHANISMS).and_then(|v| ulongs(&v))
            && !allowed.contains(&mt)
        {
            return Err(CKR_MECHANISM_INVALID);
        }
        let kind = kind_of(o)?;
        keys::check_mechanism(kind, m.mechanism)?;
        // SAFETY: m は C_SignInit の呼び出し側から受け取った機構を写したもので、引数の領域は
        // C_SignInit の約束（crate の Safety）により読める
        let mech = unsafe { parse_sign_mech(kind, &m)? };
        st.session(hSession)?.sign = Some(SignOp {
            key: wide(hKey),
            kind,
            mech,
            data: vec![],
            multipart: false,
            cached: None,
        });
        Ok(())
    })
}

/// HSS で署名する。使う番号は CKA_HSS_KEYS_REMAINING から決め、残りの回数を 1 減らしてトークンのファイルに
/// 書いて（fsync）から署名する（署名に失敗しても番号は戻さない：同じ番号を二度使わないことを優先する）。
// CK_ULONG は Windows では u32、Linux などでは u64。下の u64::from はどちらでも u64 にするための変換で、
// Linux では同じ型の変換になる
#[allow(clippy::useless_conversion)]
fn hss_sign(st: &mut State, key: u64, data: &[u8]) -> Rv<Vec<u8>> {
    let h = handle(key)?;
    if !st.hss.contains_key(&key) {
        let tk = st.token_key.as_ref().ok_or(CKR_USER_NOT_LOGGED_IN)?;
        let o = st.object(h)?;
        let sealed = o.secret.as_ref().ok_or(CKR_KEY_HANDLE_INVALID)?;
        let secret: Zeroizing<Vec<u8>> =
            store::open_secret(tk, key, sealed).map_err(|_| CKR_FUNCTION_FAILED)?;
        let k =
            pqctsa::lms::HssPrivateKey::from_pkcs8_der(&secret).map_err(|_| CKR_FUNCTION_FAILED)?;
        st.hss.insert(key, pqctsa::lms::HssTrees::new(k));
    }
    let capacity = st.hss[&key].key().capacity();
    let remaining = attr_ulong(st.object(h)?, CKA_HSS_KEYS_REMAINING).ok_or(CKR_GENERAL_ERROR)?;
    let remaining = u64::from(remaining).min(capacity);
    if remaining == 0 {
        return Err(CKR_KEY_EXHAUSTED);
    }
    let index = capacity - remaining;
    let o = st
        .token_mut()?
        .objects
        .iter_mut()
        .find(|o| o.handle == key)
        .ok_or(CKR_KEY_HANDLE_INVALID)?;
    o.attrs.insert(
        wide(CKA_HSS_KEYS_REMAINING),
        hex::encode(remaining_bytes(remaining - 1)),
    );
    st.save()?;
    let trees = st.hss.get_mut(&key).ok_or(CKR_GENERAL_ERROR)?;
    if let Ok(s) = trees.sign_at(index, data) {
        return Ok(s);
    }
    // 覚えている木が番号より先に進んでいるとき（トークンは 1 つのプロセスだけが使うので、ふつうは起きない）：
    // 木を作り直して一度だけやり直す。番号はすでに保存済みで、同じ番号を二度使うことにはならない
    let k = pqctsa::lms::HssPrivateKey::from_pkcs8_der(
        &trees
            .key()
            .to_pkcs8_der()
            .map_err(|_| CKR_FUNCTION_FAILED)?,
    )
    .map_err(|_| CKR_FUNCTION_FAILED)?;
    *trees = pqctsa::lms::HssTrees::new(k);
    trees.sign_at(index, data).map_err(|_| CKR_FUNCTION_FAILED)
}

/// XMSS・XMSS^MT で署名する。使う番号は CKA_PQHSM_XMSS_NEXT から決め、1 進めてトークンのファイルに書いて
/// （fsync）から署名する（HSS と同じく、署名に失敗しても番号は戻さない）。
fn xmss_sign(st: &mut State, key: u64, data: &[u8]) -> Rv<Vec<u8>> {
    let h = handle(key)?;
    if !st.xmss.contains_key(&key) {
        let tk = st.token_key.as_ref().ok_or(CKR_USER_NOT_LOGGED_IN)?;
        let o = st.object(h)?;
        let sealed = o.secret.as_ref().ok_or(CKR_KEY_HANDLE_INVALID)?;
        let secret: Zeroizing<Vec<u8>> =
            store::open_secret(tk, key, sealed).map_err(|_| CKR_FUNCTION_FAILED)?;
        let k = pqctsa::xmss::XmssPrivateKey::from_pkcs8_der(&secret)
            .map_err(|_| CKR_FUNCTION_FAILED)?;
        st.xmss.insert(key, pqctsa::xmss::XmssTrees::new(k));
    }
    let capacity = st.xmss[&key].key().param().capacity_u64();
    let next = attr(st.object(h)?, keys::CKA_PQHSM_XMSS_NEXT)
        .and_then(|v| Some(u64::from_le_bytes(v.try_into().ok()?)))
        .ok_or(CKR_GENERAL_ERROR)?;
    if next >= capacity {
        return Err(CKR_KEY_EXHAUSTED);
    }
    let o = st
        .token_mut()?
        .objects
        .iter_mut()
        .find(|o| o.handle == key)
        .ok_or(CKR_KEY_HANDLE_INVALID)?;
    o.attrs.insert(
        wide(keys::CKA_PQHSM_XMSS_NEXT),
        hex::encode((next + 1).to_le_bytes()),
    );
    st.save()?;
    let trees = st.xmss.get_mut(&key).ok_or(CKR_GENERAL_ERROR)?;
    trees.sign_at(next, data).map_err(|_| CKR_FUNCTION_FAILED)
}

/// 署名を作って返す。長さの問い合わせとバッファ不足のときは、作った署名をとっておき操作を続ける。
///
/// # Safety
///
/// `pulSignatureLen` は null か、読み書きできる `CK_ULONG` を指していること。`pSignature` は null か、
/// `*pulSignatureLen` バイトを書ける領域を指していること（C_Sign・C_SignFinal の呼び出し側から受け取ったまま渡す）。
unsafe fn finish_sign(
    st: &mut State,
    h: CK_SESSION_HANDLE,
    data: Vec<u8>,
    pSignature: *mut u8,
    pulSignatureLen: *mut CK_ULONG,
) -> Rv<()> {
    if pulSignatureLen.is_null() {
        return Err(CKR_ARGUMENTS_BAD);
    }
    let op = st
        .session(h)?
        .sign
        .take()
        .ok_or(CKR_OPERATION_NOT_INITIALIZED)?;
    let sig = match &op.cached {
        Some((d, s)) if *d == data => s.clone(),
        _ if op.kind == KeyKind::Hss => hss_sign(st, op.key, &data)?,
        _ if matches!(op.kind, KeyKind::Xmss(_)) => xmss_sign(st, op.key, &data)?,
        _ => {
            let tk = st.token_key.as_ref().ok_or(CKR_USER_NOT_LOGGED_IN)?;
            let o = st.object(handle(op.key)?)?;
            let sealed = o.secret.as_ref().ok_or(CKR_KEY_HANDLE_INVALID)?;
            let secret: Zeroizing<Vec<u8>> =
                store::open_secret(tk, op.key, sealed).map_err(|_| CKR_FUNCTION_FAILED)?;
            keys::sign(op.kind, &op.mech, &secret, &data)?
        }
    };
    // SAFETY: write_buf が null と容量を確かめる。書ける領域であることはこの関数の Safety による
    let rv = unsafe { write_buf(&sig, pSignature, pulSignatureLen) };
    if pSignature.is_null() || rv == Err(CKR_BUFFER_TOO_SMALL) {
        st.session(h)?.sign = Some(SignOp {
            cached: Some((data, sig)),
            ..op
        });
    }
    rv
}

/// 1 回でデータに署名する。2 回呼び出しの形で署名を返す。
///
/// # Safety
///
/// pData は ulDataLen バイトを読める領域、pulSignatureLen は CK_ULONG を読み書きできる領域、
/// pSignature は null か `*pulSignatureLen` バイトを書ける領域を指すこと（クレートの説明の共通の約束）。
pub unsafe extern "C" fn C_Sign(
    hSession: CK_SESSION_HANDLE,
    pData: *mut CK_BYTE,
    ulDataLen: CK_ULONG,
    pSignature: *mut CK_BYTE,
    pulSignatureLen: *mut CK_ULONG,
) -> CK_RV {
    with_state(|st| {
        // SAFETY: bytes が null を確かめる。pData が ulDataLen バイト読めることは PKCS#11 の呼び出し側の約束による
        let data = unsafe { bytes(pData, ulDataLen)? }.to_vec();
        let op = st
            .session(hSession)?
            .sign
            .as_ref()
            .ok_or(CKR_OPERATION_NOT_INITIALIZED)?;
        // 分割の操作（C_SignUpdate）を始めた後は、C_Sign では終えられない（PKCS#11 3.2 5.13）
        if op.multipart {
            return Err(CKR_OPERATION_ACTIVE);
        }
        // SAFETY: pSignature と pulSignatureLen は呼び出し側から受け取ったままで、約束は crate の Safety による
        unsafe { finish_sign(st, hSession, data, pSignature, pulSignatureLen) }
    })
}

/// 署名するデータの一部を受け取り、ためる。
///
/// # Safety
///
/// pPart は ulPartLen バイトを読める領域を指すこと（クレートの説明の共通の約束）。
pub unsafe extern "C" fn C_SignUpdate(
    hSession: CK_SESSION_HANDLE,
    pPart: *mut CK_BYTE,
    ulPartLen: CK_ULONG,
) -> CK_RV {
    with_state(|st| {
        // SAFETY: bytes が null を確かめる。pPart が ulPartLen バイト読めることは PKCS#11 の呼び出し側の約束による
        let part = unsafe { bytes(pPart, ulPartLen)? };
        let op = st
            .session(hSession)?
            .sign
            .as_mut()
            .ok_or(CKR_OPERATION_NOT_INITIALIZED)?;
        op.data.extend_from_slice(part);
        op.multipart = true;
        Ok(())
    })
}

/// C_SignUpdate でためたデータに署名する。2 回呼び出しの形で署名を返す。
///
/// # Safety
///
/// pulSignatureLen は CK_ULONG を読み書きできる領域、pSignature は null か `*pulSignatureLen` バイトを
/// 書ける領域を指すこと（クレートの説明の共通の約束）。
pub unsafe extern "C" fn C_SignFinal(
    hSession: CK_SESSION_HANDLE,
    pSignature: *mut CK_BYTE,
    pulSignatureLen: *mut CK_ULONG,
) -> CK_RV {
    with_state(|st| {
        let data = st
            .session(hSession)?
            .sign
            .as_ref()
            .ok_or(CKR_OPERATION_NOT_INITIALIZED)?
            .data
            .clone();
        // SAFETY: pSignature と pulSignatureLen は呼び出し側から受け取ったままで、約束は crate の Safety による
        unsafe { finish_sign(st, hSession, data, pSignature, pulSignatureLen) }
    })
}

/// 乱数を ulRandomLen バイト作る（AWS-LC の乱数）。
///
/// # Safety
///
/// RandomData は ulRandomLen バイトを書ける領域を指すこと（クレートの説明の共通の約束）。
pub unsafe extern "C" fn C_GenerateRandom(
    hSession: CK_SESSION_HANDLE,
    RandomData: *mut CK_BYTE,
    ulRandomLen: CK_ULONG,
) -> CK_RV {
    with_state(|st| {
        st.session(hSession)?;
        if ulRandomLen == 0 {
            return Ok(());
        }
        if RandomData.is_null() {
            return Err(CKR_ARGUMENTS_BAD);
        }
        // SAFETY: RandomData は null でなく、ulRandomLen は 0 でないことを上で確かめた。ulRandomLen バイト書けて、
        // 呼び出しの間ほかから触られないことは PKCS#11 の呼び出し側の約束による
        let buf = unsafe { std::slice::from_raw_parts_mut(RandomData, usz(ulRandomLen)) };
        aws_lc_rs::rand::fill(buf).map_err(|_| CKR_FUNCTION_FAILED)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 処理の途中の panic で状態のロックが壊れても、C_Finalize と C_Initialize で立ち直る
    #[test]
    fn recovers_from_a_poisoned_state_by_finalize_and_initialize() {
        let dir = std::env::temp_dir().join(format!("pqhsm-poison-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // SAFETY: このクレートの単体試験で環境変数を使うのはこの試験だけで、ほかのスレッドは読まない
        unsafe { std::env::set_var("PQHSM_DIR", &dir) };
        // SAFETY: 引数は null（既定の初期化）
        assert_eq!(unsafe { C_Initialize(ptr::null_mut()) }, CKR_OK);

        // 状態を持ったまま panic するスレッドで、ロックを壊す
        let _ = std::thread::spawn(|| {
            let _g = STATE.lock().unwrap();
            panic!("試験のための panic");
        })
        .join();
        assert!(STATE.is_poisoned());

        // 壊れている間は、途中の状態を信じずに CKR_GENERAL_ERROR
        let mut n: CK_ULONG = 0;
        // SAFETY: pSlotList は null（数の問い合わせ）、n は書ける
        let rv = unsafe { C_GetSlotList(CK_FALSE, ptr::null_mut(), &raw mut n) };
        assert_eq!(rv, CKR_GENERAL_ERROR);

        // 終わらせて始め直すと使える
        // SAFETY: 引数は null
        assert_eq!(unsafe { C_Finalize(ptr::null_mut()) }, CKR_OK);
        assert!(!STATE.is_poisoned());
        // SAFETY: 引数は null（既定の初期化）
        assert_eq!(unsafe { C_Initialize(ptr::null_mut()) }, CKR_OK);
        // SAFETY: pSlotList は null（数の問い合わせ）、n は書ける
        let rv = unsafe { C_GetSlotList(CK_FALSE, ptr::null_mut(), &raw mut n) };
        assert_eq!(rv, CKR_OK);
        assert_eq!(n, 1);
        // SAFETY: 引数は null
        assert_eq!(unsafe { C_Finalize(ptr::null_mut()) }, CKR_OK);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
