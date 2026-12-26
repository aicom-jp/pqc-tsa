//! pqhsm の誤りの扱いの試験。モジュールの関数を（cryptoki を通さず）直接呼び、引数の誤り・状態の誤り・
//! 対応しない関数・保存の失敗などで PKCS#11 3.2 の戻り値を返すことを確かめる。
//! トークンは一時フォルダに作る。モジュールの状態はプロセスで共有なので、試験は排他で動かす。
use std::{
    ffi::c_void,
    path::{Path, PathBuf},
    ptr::null_mut,
    sync::{Mutex, MutexGuard, OnceLock, PoisonError},
};

// PKCS#11 の定数・型は数百あり、名前の頭（CKA_・CKM_・CKR_ など）で区別できるので、まとめて取り込む
#[allow(clippy::wildcard_imports)]
use cryptoki_sys::*;
use pqctsa::{composite::CompositeAlg, hsm::comp_sig};
use pqhsm as hsm;

const SLOT: CK_SLOT_ID = 0;
const SO_PIN: &[u8] = b"so-pin-0000";
const USER_PIN: &[u8] = b"user-pin-0000";
const UNAVAILABLE: CK_ULONG = !0;

type Tpl = Vec<(CK_ATTRIBUTE_TYPE, Vec<u8>)>;

fn ul(n: usize) -> CK_ULONG {
    CK_ULONG::try_from(n).unwrap()
}

fn ub(v: CK_ULONG) -> Vec<u8> {
    v.to_ne_bytes().to_vec()
}

fn bb(v: bool) -> Vec<u8> {
    vec![u8::from(v)]
}

/// PKCS#11 の出力の構造体を 0 で埋めて作る
fn zeroed<T: Copy>() -> T {
    // SAFETY: ここで使う型（CK_INFO など）は整数・整数の配列・ポインタだけからなり、すべて 0 のビット列は正しい値
    unsafe { std::mem::zeroed() }
}

fn rnd_hex() -> String {
    let mut r = [0u8; 12];
    aws_lc_rs::rand::fill(&mut r).unwrap();
    hex::encode(r)
}

/// 試験のトークンを置く一時フォルダ
fn dir() -> &'static PathBuf {
    static D: OnceLock<PathBuf> = OnceLock::new();
    D.get_or_init(|| {
        let d = std::env::temp_dir().join(format!("pqhsm-errors-{}", rnd_hex()));
        std::fs::create_dir_all(&d).unwrap();
        d
    })
}

fn set_dir(d: &Path) {
    // SAFETY: この試験のプロセスで環境変数を読むのは C_Initialize だけで、試験は setup の排他の中で動かす
    unsafe { std::env::set_var("PQHSM_DIR", d) };
}

fn init() -> CK_RV {
    // SAFETY: null は「引数なし」の意味
    unsafe { hsm::C_Initialize(null_mut()) }
}

fn finalize() -> CK_RV {
    // SAFETY: pReserved は null
    unsafe { hsm::C_Finalize(null_mut()) }
}

fn token_flags() -> CK_FLAGS {
    let mut i: CK_TOKEN_INFO = zeroed();
    // SAFETY: i は CK_TOKEN_INFO を 1 つ書ける
    assert_eq!(unsafe { hsm::C_GetTokenInfo(SLOT, &raw mut i) }, CKR_OK);
    i.flags
}

/// トークンを作り直し、SO と利用者の PIN を設定する
fn reset_token() {
    let _ = finalize();
    let _ = std::fs::remove_file(dir().join("token.json"));
    set_dir(dir());
    assert_eq!(init(), CKR_OK);
    let mut label = [b' '; 32];
    label[..6].copy_from_slice(b"errors");
    // SAFETY: PIN は長さの分、ラベルは 32 バイト読める
    let rv = unsafe {
        hsm::C_InitToken(
            SLOT,
            SO_PIN.as_ptr().cast_mut(),
            ul(SO_PIN.len()),
            label.as_mut_ptr(),
        )
    };
    assert_eq!(rv, CKR_OK);
    let h = open(true);
    assert_eq!(login(h, CKU_SO, SO_PIN), CKR_OK);
    assert_eq!(init_pin(h, USER_PIN), CKR_OK);
    close(h);
}

/// 排他を取り、モジュールを初期化してセッションをすべて閉じる。トークンが使えない状態なら作り直す
fn setup() -> MutexGuard<'static, ()> {
    static L: Mutex<()> = Mutex::new(());
    let g = L.lock().unwrap_or_else(PoisonError::into_inner);
    set_dir(dir());
    let rv = init();
    assert!(
        rv == CKR_OK || rv == CKR_CRYPTOKI_ALREADY_INITIALIZED,
        "C_Initialize: {rv:#x}"
    );
    // SAFETY: ポインタ引数はない
    assert_eq!(unsafe { hsm::C_CloseAllSessions(SLOT) }, CKR_OK);
    let f = token_flags();
    let bad = CKF_SO_PIN_LOCKED | CKF_USER_PIN_LOCKED;
    if f & CKF_TOKEN_INITIALIZED == 0 || f & CKF_USER_PIN_INITIALIZED == 0 || f & bad != 0 {
        reset_token();
    }
    g
}

fn try_open(flags: CK_FLAGS) -> Result<CK_SESSION_HANDLE, CK_RV> {
    let mut h = 0;
    // SAFETY: h は CK_SESSION_HANDLE を 1 つ書ける。通知の関数は渡さない
    let rv = unsafe { hsm::C_OpenSession(SLOT, flags, null_mut(), None, &raw mut h) };
    if rv == CKR_OK { Ok(h) } else { Err(rv) }
}

fn open(rw: bool) -> CK_SESSION_HANDLE {
    try_open(CKF_SERIAL_SESSION | if rw { CKF_RW_SESSION } else { 0 }).unwrap()
}

fn close(h: CK_SESSION_HANDLE) {
    // SAFETY: ポインタ引数はない
    assert_eq!(unsafe { hsm::C_CloseSession(h) }, CKR_OK);
}

fn login(h: CK_SESSION_HANDLE, who: CK_USER_TYPE, pin: &[u8]) -> CK_RV {
    // SAFETY: pin は長さの分読める（モジュールは書き換えない）
    unsafe { hsm::C_Login(h, who, pin.as_ptr().cast_mut(), ul(pin.len())) }
}

fn logout(h: CK_SESSION_HANDLE) -> CK_RV {
    // SAFETY: ポインタ引数はない
    unsafe { hsm::C_Logout(h) }
}

fn init_pin(h: CK_SESSION_HANDLE, pin: &[u8]) -> CK_RV {
    // SAFETY: pin は長さの分読める
    unsafe { hsm::C_InitPIN(h, pin.as_ptr().cast_mut(), ul(pin.len())) }
}

fn set_pin(h: CK_SESSION_HANDLE, old: &[u8], new: &[u8]) -> CK_RV {
    // SAFETY: 2 つの PIN はそれぞれ長さの分読める
    unsafe {
        hsm::C_SetPIN(
            h,
            old.as_ptr().cast_mut(),
            ul(old.len()),
            new.as_ptr().cast_mut(),
            ul(new.len()),
        )
    }
}

/// 利用者でログインした読み書きのセッション
fn user_session() -> CK_SESSION_HANDLE {
    let h = open(true);
    assert_eq!(login(h, CKU_USER, USER_PIN), CKR_OK);
    h
}

fn session_info(h: CK_SESSION_HANDLE) -> (CK_STATE, CK_FLAGS) {
    let mut i: CK_SESSION_INFO = zeroed();
    // SAFETY: i は CK_SESSION_INFO を 1 つ書ける
    assert_eq!(unsafe { hsm::C_GetSessionInfo(h, &raw mut i) }, CKR_OK);
    (i.state, i.flags)
}

/// 型と値の組を CK_ATTRIBUTE の配列にする（値は t が持ち続ける）
fn raw(t: &mut Tpl) -> Vec<CK_ATTRIBUTE> {
    t.iter_mut()
        .map(|(ty, v)| CK_ATTRIBUTE {
            type_: *ty,
            pValue: v.as_mut_ptr().cast(),
            ulValueLen: ul(v.len()),
        })
        .collect()
}

fn pub_tpl(extra: Tpl) -> Tpl {
    let mut t = vec![
        (CKA_TOKEN, bb(true)),
        (CKA_VERIFY, bb(true)),
        (CKA_LABEL, b"errors".to_vec()),
    ];
    t.extend(extra);
    t
}

fn priv_tpl(extra: Tpl) -> Tpl {
    let mut t = vec![
        (CKA_TOKEN, bb(true)),
        (CKA_PRIVATE, bb(true)),
        (CKA_SIGN, bb(true)),
        (CKA_LABEL, b"errors".to_vec()),
    ];
    t.extend(extra);
    t
}

fn gen_raw(
    h: CK_SESSION_HANDLE,
    mech: CK_MECHANISM_TYPE,
    mut pub_t: Tpl,
    mut priv_t: Tpl,
) -> Result<(CK_OBJECT_HANDLE, CK_OBJECT_HANDLE), CK_RV> {
    let mut m = CK_MECHANISM {
        mechanism: mech,
        pParameter: null_mut(),
        ulParameterLen: 0,
    };
    let mut p = raw(&mut pub_t);
    let mut q = raw(&mut priv_t);
    let (mut hp, mut hq) = (0, 0);
    // SAFETY: 機構・2 つのテンプレート（値は pub_t・priv_t が持つ）・2 つの出力はどれも有効な領域を指す
    let rv = unsafe {
        hsm::C_GenerateKeyPair(
            h,
            &raw mut m,
            p.as_mut_ptr(),
            ul(p.len()),
            q.as_mut_ptr(),
            ul(q.len()),
            &raw mut hp,
            &raw mut hq,
        )
    };
    if rv == CKR_OK { Ok((hp, hq)) } else { Err(rv) }
}

/// 鍵の種類を決める属性（パラメータセットなど）を公開鍵のテンプレートに足して作る
fn generate(
    h: CK_SESSION_HANDLE,
    mech: CK_MECHANISM_TYPE,
    kind_attrs: Tpl,
) -> Result<(CK_OBJECT_HANDLE, CK_OBJECT_HANDLE), CK_RV> {
    gen_raw(h, mech, pub_tpl(kind_attrs), priv_tpl(vec![]))
}

fn gen_mldsa(h: CK_SESSION_HANDLE, set: CK_ULONG) -> (CK_OBJECT_HANDLE, CK_OBJECT_HANDLE) {
    generate(
        h,
        CKM_ML_DSA_KEY_PAIR_GEN,
        vec![(CKA_PARAMETER_SET, ub(set))],
    )
    .unwrap()
}

/// 機構の引数を T として渡して C_SignInit を呼ぶ（None なら引数なし）
fn sign_init_with<T>(
    h: CK_SESSION_HANDLE,
    mech: CK_MECHANISM_TYPE,
    param: Option<&mut T>,
    key: CK_OBJECT_HANDLE,
) -> CK_RV {
    let (p, len) = match param {
        Some(p) => (std::ptr::from_mut(p).cast::<c_void>(), ul(size_of::<T>())),
        None => (null_mut(), 0),
    };
    let mut m = CK_MECHANISM {
        mechanism: mech,
        pParameter: p,
        ulParameterLen: len,
    };
    // SAFETY: m とその引数（param）は呼び出しの間有効
    unsafe { hsm::C_SignInit(h, &raw mut m, key) }
}

fn sign_init(h: CK_SESSION_HANDLE, mech: CK_MECHANISM_TYPE, key: CK_OBJECT_HANDLE) -> CK_RV {
    sign_init_with::<u8>(h, mech, None, key)
}

fn sign_raw(h: CK_SESSION_HANDLE, data: &[u8], sig: *mut u8, len: &mut CK_ULONG) -> CK_RV {
    // SAFETY: data は長さの分読める。sig は null か *len バイト書ける領域（呼び出し側が用意する）
    unsafe { hsm::C_Sign(h, data.as_ptr().cast_mut(), ul(data.len()), sig, len) }
}

/// 長さを問い合わせてから署名する
fn sign(h: CK_SESSION_HANDLE, data: &[u8]) -> Result<Vec<u8>, CK_RV> {
    let mut len = 0;
    let rv = sign_raw(h, data, null_mut(), &mut len);
    if rv != CKR_OK {
        return Err(rv);
    }
    let mut sig = vec![0u8; usize::try_from(len).unwrap()];
    let rv = sign_raw(h, data, sig.as_mut_ptr(), &mut len);
    if rv != CKR_OK {
        return Err(rv);
    }
    sig.truncate(usize::try_from(len).unwrap());
    Ok(sig)
}

fn pq_param(hedge: CK_HEDGE_TYPE, ctx: &mut [u8]) -> CK_SIGN_ADDITIONAL_CONTEXT {
    CK_SIGN_ADDITIONAL_CONTEXT {
        hedgeVariant: hedge,
        pContext: ctx.as_mut_ptr(),
        ulContextLen: ul(ctx.len()),
    }
}

/// 属性の値を 2 回呼び出しで読む
fn get_attr(
    h: CK_SESSION_HANDLE,
    o: CK_OBJECT_HANDLE,
    t: CK_ATTRIBUTE_TYPE,
) -> Result<Vec<u8>, CK_RV> {
    let mut a = CK_ATTRIBUTE {
        type_: t,
        pValue: null_mut(),
        ulValueLen: 0,
    };
    // SAFETY: a は CK_ATTRIBUTE を 1 つ読み書きでき、pValue は null（長さだけを問い合わせる）
    let rv = unsafe { hsm::C_GetAttributeValue(h, o, &raw mut a, 1) };
    if rv != CKR_OK {
        return Err(rv);
    }
    let mut v = vec![0u8; usize::try_from(a.ulValueLen).unwrap()];
    a.pValue = v.as_mut_ptr().cast();
    // SAFETY: pValue は ulValueLen バイト書ける v を指す
    let rv = unsafe { hsm::C_GetAttributeValue(h, o, &raw mut a, 1) };
    if rv == CKR_OK { Ok(v) } else { Err(rv) }
}

// ---------------------------------------------------------------------------
// 関数表と全般
// ---------------------------------------------------------------------------

/// 関数表 f の関数 name を呼び、(名前, 戻り値) にする
macro_rules! call {
    ($f:ident, $name:ident ( $($a:expr),* )) => {
        (stringify!($name), ($f.$name.expect(stringify!($name)))($($a),*))
    };
}

/// 関数表の、対応しない関数（stubs）はどれも CKR_FUNCTION_NOT_SUPPORTED を返す
#[test]
fn stub_functions_return_not_supported() {
    let _g = setup();
    // SAFETY: 出力が null なら書かずに CKR_ARGUMENTS_BAD を返す
    let rv = unsafe { hsm::C_GetFunctionList(null_mut()) };
    assert_eq!(rv, CKR_ARGUMENTS_BAD);
    let mut fl: *mut CK_FUNCTION_LIST = null_mut();
    // SAFETY: fl はポインタを 1 つ書ける
    assert_eq!(unsafe { hsm::C_GetFunctionList(&raw mut fl) }, CKR_OK);
    assert!(!fl.is_null());
    // SAFETY: 関数表は静的で、試験の間ずっと有効。書き換えない
    let f = unsafe { *fl };
    let v = f.version;
    assert_eq!((v.major, v.minor), (2, 40));
    // SAFETY: 対応しない関数は引数を読まずに戻る
    let rvs = unsafe {
        [
            call!(f, C_GetOperationState(1, null_mut(), null_mut())),
            call!(f, C_SetOperationState(1, null_mut(), 0, 0, 0)),
            call!(f, C_CreateObject(1, null_mut(), 0, null_mut())),
            call!(f, C_CopyObject(1, 1, null_mut(), 0, null_mut())),
            call!(f, C_GetObjectSize(1, 1, null_mut())),
            call!(f, C_SetAttributeValue(1, 1, null_mut(), 0)),
            call!(f, C_EncryptInit(1, null_mut(), 1)),
            call!(f, C_Encrypt(1, null_mut(), 0, null_mut(), null_mut())),
            call!(f, C_EncryptUpdate(1, null_mut(), 0, null_mut(), null_mut())),
            call!(f, C_EncryptFinal(1, null_mut(), null_mut())),
            call!(f, C_DecryptInit(1, null_mut(), 1)),
            call!(f, C_Decrypt(1, null_mut(), 0, null_mut(), null_mut())),
            call!(f, C_DecryptUpdate(1, null_mut(), 0, null_mut(), null_mut())),
            call!(f, C_DecryptFinal(1, null_mut(), null_mut())),
            call!(f, C_DigestInit(1, null_mut())),
            call!(f, C_Digest(1, null_mut(), 0, null_mut(), null_mut())),
            call!(f, C_DigestUpdate(1, null_mut(), 0)),
            call!(f, C_DigestKey(1, 1)),
            call!(f, C_DigestFinal(1, null_mut(), null_mut())),
            call!(f, C_SignRecoverInit(1, null_mut(), 1)),
            call!(f, C_SignRecover(1, null_mut(), 0, null_mut(), null_mut())),
            call!(f, C_VerifyInit(1, null_mut(), 1)),
            call!(f, C_Verify(1, null_mut(), 0, null_mut(), 0)),
            call!(f, C_VerifyUpdate(1, null_mut(), 0)),
            call!(f, C_VerifyFinal(1, null_mut(), 0)),
            call!(f, C_VerifyRecoverInit(1, null_mut(), 1)),
            call!(f, C_VerifyRecover(1, null_mut(), 0, null_mut(), null_mut())),
            call!(
                f,
                C_DigestEncryptUpdate(1, null_mut(), 0, null_mut(), null_mut())
            ),
            call!(
                f,
                C_DecryptDigestUpdate(1, null_mut(), 0, null_mut(), null_mut())
            ),
            call!(
                f,
                C_SignEncryptUpdate(1, null_mut(), 0, null_mut(), null_mut())
            ),
            call!(
                f,
                C_DecryptVerifyUpdate(1, null_mut(), 0, null_mut(), null_mut())
            ),
            call!(f, C_GenerateKey(1, null_mut(), null_mut(), 0, null_mut())),
            call!(f, C_WrapKey(1, null_mut(), 1, 1, null_mut(), null_mut())),
            call!(
                f,
                C_UnwrapKey(1, null_mut(), 1, null_mut(), 0, null_mut(), 0, null_mut())
            ),
            call!(f, C_DeriveKey(1, null_mut(), 1, null_mut(), 0, null_mut())),
            call!(f, C_SeedRandom(1, null_mut(), 0)),
            call!(f, C_GetFunctionStatus(1)),
            call!(f, C_CancelFunction(1)),
            call!(f, C_WaitForSlotEvent(0, null_mut(), null_mut())),
        ]
    };
    assert_eq!(rvs.len(), 39);
    for (name, rv) in rvs {
        assert_eq!(rv, CKR_FUNCTION_NOT_SUPPORTED, "{name}");
    }
    // 関数表の実装した関数は stubs ではない
    // SAFETY: C_Initialize の引数は null（引数なし）、C_GetInfo の出力は null（書かずに誤りを返す）
    let (init_rv, info_rv) = unsafe {
        (
            (f.C_Initialize.unwrap())(null_mut()),
            (f.C_GetInfo.unwrap())(null_mut()),
        )
    };
    assert_eq!(init_rv, CKR_CRYPTOKI_ALREADY_INITIALIZED);
    assert_eq!(info_rv, CKR_ARGUMENTS_BAD);
}

/// 二重の初期化、C_Finalize の引数、初期化していないときの呼び出し
#[test]
fn initialize_and_finalize_states() {
    let _g = setup();
    assert_eq!(init(), CKR_CRYPTOKI_ALREADY_INITIALIZED);
    let mut x = 0u8;
    // SAFETY: pReserved が null でなければ、指す先を読まずに誤りを返す
    let rv = unsafe { hsm::C_Finalize(std::ptr::from_mut(&mut x).cast()) };
    assert_eq!(rv, CKR_ARGUMENTS_BAD);
    assert_eq!(finalize(), CKR_OK);
    assert_eq!(finalize(), CKR_CRYPTOKI_NOT_INITIALIZED);
    let mut info: CK_INFO = zeroed();
    // SAFETY: info は CK_INFO を 1 つ書ける
    let rv = unsafe { hsm::C_GetInfo(&raw mut info) };
    assert_eq!(rv, CKR_CRYPTOKI_NOT_INITIALIZED);
    assert_eq!(
        try_open(CKF_SERIAL_SESSION),
        Err(CKR_CRYPTOKI_NOT_INITIALIZED)
    );
    assert_eq!(init(), CKR_OK);
}

unsafe extern "C" fn mutex_create(_: *mut *mut c_void) -> CK_RV {
    CKR_OK
}

unsafe extern "C" fn mutex_op(_: *mut c_void) -> CK_RV {
    CKR_OK
}

fn init_with(mut a: CK_C_INITIALIZE_ARGS) -> CK_RV {
    // SAFETY: a は CK_C_INITIALIZE_ARGS を指す
    unsafe { hsm::C_Initialize(std::ptr::from_mut(&mut a).cast()) }
}

/// C_Initialize の引数（pReserved・排他の関数・CKF_OS_LOCKING_OK）の検査
#[test]
fn initialize_arguments() {
    let _g = setup();
    assert_eq!(finalize(), CKR_OK);
    let none = CK_C_INITIALIZE_ARGS {
        CreateMutex: None,
        DestroyMutex: None,
        LockMutex: None,
        UnlockMutex: None,
        flags: 0,
        pReserved: null_mut(),
    };
    let all = CK_C_INITIALIZE_ARGS {
        CreateMutex: Some(mutex_create),
        DestroyMutex: Some(mutex_op),
        LockMutex: Some(mutex_op),
        UnlockMutex: Some(mutex_op),
        ..none
    };
    let mut x = 0u8;
    let reserved = CK_C_INITIALIZE_ARGS {
        pReserved: std::ptr::from_mut(&mut x).cast(),
        ..none
    };
    assert_eq!(init_with(reserved), CKR_ARGUMENTS_BAD);
    // 排他の関数は全部か、どれもないか
    let partial = CK_C_INITIALIZE_ARGS {
        LockMutex: None,
        ..all
    };
    assert_eq!(init_with(partial), CKR_ARGUMENTS_BAD);
    // 呼び出し側の排他の関数しか使えない、という指定には応えられない
    assert_eq!(init_with(all), CKR_CANT_LOCK);
    // OS の排他を使ってよいなら、排他の関数が渡されても受け付ける
    let os = CK_C_INITIALIZE_ARGS {
        flags: CKF_OS_LOCKING_OK,
        ..all
    };
    assert_eq!(init_with(os), CKR_OK);
    assert_eq!(finalize(), CKR_OK);
    assert_eq!(init_with(none), CKR_OK);
}

/// PQHSM_DIR がない・トークンのファイルが読めないときの C_Initialize と、トークンのないフォルダ
#[test]
fn initialize_storage_errors() {
    let _g = setup();
    assert_eq!(finalize(), CKR_OK);
    // SAFETY: 環境変数を読むのは C_Initialize だけで、試験は排他の中で動かす
    unsafe { std::env::remove_var("PQHSM_DIR") };
    assert_eq!(init(), CKR_GENERAL_ERROR);

    let other = std::env::temp_dir().join(format!("pqhsm-errors-other-{}", rnd_hex()));
    std::fs::create_dir_all(&other).unwrap();
    set_dir(&other);
    // トークンのないフォルダ：初期化はできるが、トークンは未初期化でセッションは開けない
    assert_eq!(init(), CKR_OK);
    assert_eq!(token_flags() & CKF_TOKEN_INITIALIZED, 0);
    assert_eq!(try_open(CKF_SERIAL_SESSION), Err(CKR_TOKEN_NOT_RECOGNIZED));
    assert_eq!(finalize(), CKR_OK);
    // 壊れたファイル
    std::fs::write(other.join("token.json"), b"{ not json").unwrap();
    assert_eq!(init(), CKR_DEVICE_ERROR);
    // 読めないファイル（token.json がフォルダ）
    std::fs::remove_file(other.join("token.json")).unwrap();
    std::fs::create_dir(other.join("token.json")).unwrap();
    assert_eq!(init(), CKR_DEVICE_ERROR);
    std::fs::remove_dir_all(&other).unwrap();

    set_dir(dir());
    assert_eq!(init(), CKR_OK);
}

/// C_GetInfo・C_GetSlotList・C_GetSlotInfo・C_GetTokenInfo の引数の検査と 2 回呼び出し
#[test]
fn info_and_slot_arguments() {
    let _g = setup();
    let mut info: CK_INFO = zeroed();
    // SAFETY: info は CK_INFO を 1 つ書ける。null は書かずに誤りを返す
    let (rv, rv_null) = unsafe { (hsm::C_GetInfo(&raw mut info), hsm::C_GetInfo(null_mut())) };
    assert_eq!((rv, rv_null), (CKR_OK, CKR_ARGUMENTS_BAD));
    let v = info.cryptokiVersion;
    assert_eq!((v.major, v.minor), (3, 2));

    let mut slots = [CK_SLOT_ID::MAX; 2];
    let mut n: CK_ULONG = 0;
    // SAFETY: 個数が null なら書かずに誤りを返す。slots は n 個（0 個・2 個）書ける
    unsafe {
        assert_eq!(
            hsm::C_GetSlotList(CK_TRUE, slots.as_mut_ptr(), null_mut()),
            CKR_ARGUMENTS_BAD
        );
        assert_eq!(hsm::C_GetSlotList(CK_TRUE, null_mut(), &raw mut n), CKR_OK);
        assert_eq!(n, 1);
        n = 0;
        assert_eq!(
            hsm::C_GetSlotList(CK_TRUE, slots.as_mut_ptr(), &raw mut n),
            CKR_BUFFER_TOO_SMALL
        );
        assert_eq!(n, 1, "必要な個数を返す");
        n = 2;
        assert_eq!(
            hsm::C_GetSlotList(CK_TRUE, slots.as_mut_ptr(), &raw mut n),
            CKR_OK
        );
    }
    assert_eq!((n, slots[0]), (1, SLOT));

    let mut si: CK_SLOT_INFO = zeroed();
    let mut ti: CK_TOKEN_INFO = zeroed();
    // SAFETY: si・ti はそれぞれ 1 つ書ける。null は書かずに誤りを返す
    unsafe {
        assert_eq!(hsm::C_GetSlotInfo(1, &raw mut si), CKR_SLOT_ID_INVALID);
        assert_eq!(hsm::C_GetSlotInfo(SLOT, null_mut()), CKR_ARGUMENTS_BAD);
        assert_eq!(hsm::C_GetSlotInfo(SLOT, &raw mut si), CKR_OK);
        assert_eq!(hsm::C_GetTokenInfo(1, &raw mut ti), CKR_SLOT_ID_INVALID);
        assert_eq!(hsm::C_GetTokenInfo(SLOT, null_mut()), CKR_ARGUMENTS_BAD);
    }
    assert_ne!(si.flags & CKF_TOKEN_PRESENT, 0);
}

/// C_GetMechanismList の 2 回呼び出しと、各機構の C_GetMechanismInfo
#[test]
fn mechanism_list_and_info() {
    let _g = setup();
    let mut n: CK_ULONG = 0;
    let mut list: Vec<CK_MECHANISM_TYPE> = vec![0; 32];
    // SAFETY: 個数が null なら書かずに誤りを返す。list は n 個書ける
    unsafe {
        assert_eq!(
            hsm::C_GetMechanismList(1, null_mut(), &raw mut n),
            CKR_SLOT_ID_INVALID
        );
        assert_eq!(
            hsm::C_GetMechanismList(SLOT, list.as_mut_ptr(), null_mut()),
            CKR_ARGUMENTS_BAD
        );
        assert_eq!(
            hsm::C_GetMechanismList(SLOT, null_mut(), &raw mut n),
            CKR_OK
        );
        assert_eq!(
            n, 23,
            "鍵の生成 9 種と署名 14 種（HSS・XMSS・XMSS^MT を含む）"
        );
        n = 3;
        assert_eq!(
            hsm::C_GetMechanismList(SLOT, list.as_mut_ptr(), &raw mut n),
            CKR_BUFFER_TOO_SMALL
        );
        assert_eq!(n, 23);
        n = ul(list.len());
        assert_eq!(
            hsm::C_GetMechanismList(SLOT, list.as_mut_ptr(), &raw mut n),
            CKR_OK
        );
    }
    list.truncate(usize::try_from(n).unwrap());
    let keygen = [
        CKM_ML_DSA_KEY_PAIR_GEN,
        CKM_SLH_DSA_KEY_PAIR_GEN,
        CKM_EC_KEY_PAIR_GEN,
        CKM_EC_EDWARDS_KEY_PAIR_GEN,
        CKM_RSA_PKCS_KEY_PAIR_GEN,
        comp_sig::CKM_COMP_SIG_KEY_PAIR_GEN,
        CKM_HSS_KEY_PAIR_GEN,
        CKM_XMSS_KEY_PAIR_GEN,
        CKM_XMSSMT_KEY_PAIR_GEN,
    ];
    for m in &list {
        let mut mi: CK_MECHANISM_INFO = zeroed();
        // SAFETY: mi は CK_MECHANISM_INFO を 1 つ書ける
        let rv = unsafe { hsm::C_GetMechanismInfo(SLOT, *m, &raw mut mi) };
        assert_eq!(rv, CKR_OK);
        let want = if keygen.contains(m) {
            CKF_GENERATE_KEY_PAIR
        } else {
            CKF_SIGN
        };
        assert_ne!(mi.flags & want, 0, "{m:#x}");
        assert!({ mi.ulMinKeySize } <= { mi.ulMaxKeySize }, "{m:#x}");
    }
    let mut mi: CK_MECHANISM_INFO = zeroed();
    // SAFETY: mi は 1 つ書ける。null は書かずに誤りを返す
    unsafe {
        assert_eq!(
            hsm::C_GetMechanismInfo(SLOT, CKM_SHA256, &raw mut mi),
            CKR_MECHANISM_INVALID
        );
        assert_eq!(
            hsm::C_GetMechanismInfo(1, CKM_ML_DSA, &raw mut mi),
            CKR_SLOT_ID_INVALID
        );
        assert_eq!(
            hsm::C_GetMechanismInfo(SLOT, CKM_ML_DSA, null_mut()),
            CKR_ARGUMENTS_BAD
        );
    }
}

// ---------------------------------------------------------------------------
// トークン・セッション・ログイン
// ---------------------------------------------------------------------------

fn init_token(slot: CK_SLOT_ID, pin: *const u8, len: usize, label: *mut u8) -> CK_RV {
    // SAFETY: pin は null か len バイト、label は null か 32 バイト読める（呼び出し側が用意する）
    unsafe { hsm::C_InitToken(slot, pin.cast_mut(), ul(len), label) }
}

/// C_InitToken の引数・セッションの有無・SO の PIN の誤りとロック
#[test]
fn init_token_errors() {
    let _g = setup();
    let mut label = [b' '; 32];
    let lp = label.as_mut_ptr();
    let so = SO_PIN.as_ptr();
    assert_eq!(init_token(1, so, SO_PIN.len(), lp), CKR_SLOT_ID_INVALID);
    assert_eq!(init_token(SLOT, std::ptr::null(), 4, lp), CKR_ARGUMENTS_BAD);
    assert_eq!(
        init_token(SLOT, so, SO_PIN.len(), null_mut()),
        CKR_ARGUMENTS_BAD
    );
    assert_eq!(init_token(SLOT, so, 3, lp), CKR_PIN_LEN_RANGE);
    let long = [b'1'; 256];
    assert_eq!(
        init_token(SLOT, long.as_ptr(), long.len(), lp),
        CKR_PIN_LEN_RANGE
    );
    let h = open(true);
    assert_eq!(init_token(SLOT, so, SO_PIN.len(), lp), CKR_SESSION_EXISTS);
    close(h);
    // 正しい SO の PIN なら作り直せる。利用者の PIN はなくなる
    assert_eq!(init_token(SLOT, so, SO_PIN.len(), lp), CKR_OK);
    assert_eq!(token_flags() & CKF_USER_PIN_INITIALIZED, 0);
    let h = open(true);
    assert_eq!(login(h, CKU_USER, USER_PIN), CKR_USER_PIN_NOT_INITIALIZED);
    close(h);
    // SO の PIN を 5 回間違えるとロックされ、正しい PIN でも作り直せない
    let wrong = b"wrong-so-pin";
    for _ in 0..5 {
        assert_eq!(
            init_token(SLOT, wrong.as_ptr(), wrong.len(), lp),
            CKR_PIN_INCORRECT
        );
    }
    assert_ne!(token_flags() & CKF_SO_PIN_LOCKED, 0);
    assert_eq!(init_token(SLOT, so, SO_PIN.len(), lp), CKR_PIN_LOCKED);
    let h = open(true);
    assert_eq!(login(h, CKU_SO, SO_PIN), CKR_PIN_LOCKED);
    close(h);
    reset_token();
}

/// C_OpenSession・C_CloseSession・C_CloseAllSessions・C_GetSessionInfo の誤りと、セッションの状態
#[test]
fn session_states_and_errors() {
    let _g = setup();
    assert_eq!(
        try_open(CKF_RW_SESSION),
        Err(CKR_SESSION_PARALLEL_NOT_SUPPORTED)
    );
    let mut h = 0;
    let mut si: CK_SESSION_INFO = zeroed();
    // SAFETY: h は 1 つ書ける。null は書かずに誤りを返す
    unsafe {
        assert_eq!(
            hsm::C_OpenSession(1, CKF_SERIAL_SESSION, null_mut(), None, &raw mut h),
            CKR_SLOT_ID_INVALID
        );
        assert_eq!(
            hsm::C_OpenSession(SLOT, CKF_SERIAL_SESSION, null_mut(), None, null_mut()),
            CKR_ARGUMENTS_BAD
        );
        assert_eq!(hsm::C_CloseSession(9999), CKR_SESSION_HANDLE_INVALID);
        assert_eq!(hsm::C_CloseAllSessions(1), CKR_SLOT_ID_INVALID);
        assert_eq!(
            hsm::C_GetSessionInfo(9999, &raw mut si),
            CKR_SESSION_HANDLE_INVALID
        );
    }
    let ro = open(false);
    let rw = open(true);
    // SAFETY: null は書かずに誤りを返す
    let rv = unsafe { hsm::C_GetSessionInfo(rw, null_mut()) };
    assert_eq!(rv, CKR_ARGUMENTS_BAD);
    assert_eq!(
        session_info(ro),
        (CKS_RO_PUBLIC_SESSION, CKF_SERIAL_SESSION)
    );
    assert_eq!(
        session_info(rw),
        (CKS_RW_PUBLIC_SESSION, CKF_SERIAL_SESSION | CKF_RW_SESSION)
    );
    assert_eq!(login(rw, CKU_USER, USER_PIN), CKR_OK);
    assert_eq!(session_info(ro).0, CKS_RO_USER_FUNCTIONS);
    assert_eq!(session_info(rw).0, CKS_RW_USER_FUNCTIONS);
    assert_eq!(logout(rw), CKR_OK);
    close(ro);
    assert_eq!(login(rw, CKU_SO, SO_PIN), CKR_OK);
    assert_eq!(session_info(rw).0, CKS_RW_SO_FUNCTIONS);
    // SO のログイン中は読み出し専用のセッションを開けない
    assert_eq!(
        try_open(CKF_SERIAL_SESSION),
        Err(CKR_SESSION_READ_WRITE_SO_EXISTS)
    );
    // 全部閉じるとログアウトする
    // SAFETY: ポインタ引数はない
    assert_eq!(unsafe { hsm::C_CloseAllSessions(SLOT) }, CKR_OK);
    assert_eq!(session_info(open(true)).0, CKS_RW_PUBLIC_SESSION);
}

/// C_Login・C_Logout の誤り（利用者の型、二重のログイン、読み出し専用のセッション、PIN の誤りの数え直し）
#[test]
fn login_errors() {
    let _g = setup();
    let ro = open(false);
    let rw = open(true);
    assert_eq!(login(9999, CKU_USER, USER_PIN), CKR_SESSION_HANDLE_INVALID);
    // SAFETY: null の PIN は読まずに誤りを返す
    let rv = unsafe { hsm::C_Login(rw, CKU_USER, null_mut(), 4) };
    assert_eq!(rv, CKR_ARGUMENTS_BAD);
    assert_eq!(login(rw, 7, USER_PIN), CKR_USER_TYPE_INVALID);
    assert_eq!(login(rw, CKU_SO, SO_PIN), CKR_SESSION_READ_ONLY_EXISTS);
    assert_eq!(logout(rw), CKR_USER_NOT_LOGGED_IN);
    assert_eq!(logout(9999), CKR_SESSION_HANDLE_INVALID);
    close(ro);

    // 1 回の誤りで「残りが少ない」になり、正しい PIN でログインすると数え直す
    assert_eq!(login(rw, CKU_USER, b"wrong-pin"), CKR_PIN_INCORRECT);
    assert_ne!(token_flags() & CKF_USER_PIN_COUNT_LOW, 0);
    assert_eq!(login(rw, CKU_USER, USER_PIN), CKR_OK);
    assert_eq!(token_flags() & CKF_USER_PIN_COUNT_LOW, 0);
    assert_eq!(login(rw, CKU_USER, USER_PIN), CKR_USER_ALREADY_LOGGED_IN);
    assert_eq!(
        login(rw, CKU_SO, SO_PIN),
        CKR_USER_ANOTHER_ALREADY_LOGGED_IN
    );
    assert_eq!(logout(rw), CKR_OK);
}

/// C_InitPIN・C_SetPIN の誤りと、利用者・SO の PIN の変更
#[test]
fn pin_management() {
    let _g = setup();
    let ro = open(false);
    let rw = open(true);
    // SAFETY: null の PIN は読まずに誤りを返す
    unsafe {
        assert_eq!(hsm::C_InitPIN(rw, null_mut(), 4), CKR_ARGUMENTS_BAD);
        let p = USER_PIN.as_ptr().cast_mut();
        assert_eq!(hsm::C_SetPIN(rw, null_mut(), 4, p, 4), CKR_ARGUMENTS_BAD);
        assert_eq!(hsm::C_SetPIN(rw, p, 4, null_mut(), 4), CKR_ARGUMENTS_BAD);
    }
    assert_eq!(init_pin(9999, USER_PIN), CKR_SESSION_HANDLE_INVALID);
    assert_eq!(init_pin(ro, USER_PIN), CKR_SESSION_READ_ONLY);
    assert_eq!(init_pin(rw, USER_PIN), CKR_USER_NOT_LOGGED_IN);
    assert_eq!(set_pin(ro, USER_PIN, b"new-pin"), CKR_SESSION_READ_ONLY);
    assert_eq!(set_pin(rw, USER_PIN, b"new-pin"), CKR_USER_NOT_LOGGED_IN);
    close(ro);

    // 利用者：SO でないと C_InitPIN はできない。PIN の長さ・古い PIN の誤り
    assert_eq!(login(rw, CKU_USER, USER_PIN), CKR_OK);
    assert_eq!(init_pin(rw, USER_PIN), CKR_USER_NOT_LOGGED_IN);
    assert_eq!(set_pin(rw, USER_PIN, b"123"), CKR_PIN_LEN_RANGE);
    assert_eq!(set_pin(rw, b"wrong-pin", b"new-pin"), CKR_PIN_INCORRECT);
    assert_eq!(set_pin(rw, USER_PIN, b"new-user-pin"), CKR_OK);
    assert_eq!(logout(rw), CKR_OK);
    assert_eq!(login(rw, CKU_USER, USER_PIN), CKR_PIN_INCORRECT);
    assert_eq!(login(rw, CKU_USER, b"new-user-pin"), CKR_OK);
    assert_eq!(set_pin(rw, b"new-user-pin", USER_PIN), CKR_OK);
    assert_eq!(logout(rw), CKR_OK);

    // SO：PIN の長さの検査と、SO の PIN の変更
    assert_eq!(login(rw, CKU_SO, SO_PIN), CKR_OK);
    assert_eq!(init_pin(rw, b"123"), CKR_PIN_LEN_RANGE);
    assert_eq!(set_pin(rw, SO_PIN, b"new-so-pin"), CKR_OK);
    assert_eq!(logout(rw), CKR_OK);
    assert_eq!(login(rw, CKU_SO, b"new-so-pin"), CKR_OK);
    assert_eq!(set_pin(rw, b"new-so-pin", SO_PIN), CKR_OK);
    assert_eq!(logout(rw), CKR_OK);
}

// ---------------------------------------------------------------------------
// オブジェクト
// ---------------------------------------------------------------------------

/// C_FindObjectsInit・C_FindObjects・C_FindObjectsFinal の引数と状態の検査
#[test]
fn find_objects_errors() {
    let _g = setup();
    let h = open(false);
    let mut out: [CK_OBJECT_HANDLE; 4] = [0; 4];
    let mut n: CK_ULONG = 0;
    // SAFETY: テンプレートは null（個数 0 なら読まない、1 なら誤り）。out は 4 個、n は 1 つ書ける
    unsafe {
        assert_eq!(hsm::C_FindObjectsInit(h, null_mut(), 1), CKR_ARGUMENTS_BAD);
        assert_eq!(
            hsm::C_FindObjectsInit(9999, null_mut(), 0),
            CKR_SESSION_HANDLE_INVALID
        );
        assert_eq!(
            hsm::C_FindObjects(h, out.as_mut_ptr(), 4, &raw mut n),
            CKR_OPERATION_NOT_INITIALIZED
        );
        assert_eq!(hsm::C_FindObjectsFinal(h), CKR_OPERATION_NOT_INITIALIZED);
        assert_eq!(hsm::C_FindObjectsInit(h, null_mut(), 0), CKR_OK);
        assert_eq!(
            hsm::C_FindObjectsInit(h, null_mut(), 0),
            CKR_OPERATION_ACTIVE
        );
        assert_eq!(
            hsm::C_FindObjects(h, out.as_mut_ptr(), 4, null_mut()),
            CKR_ARGUMENTS_BAD
        );
        assert_eq!(
            hsm::C_FindObjects(h, null_mut(), 4, &raw mut n),
            CKR_ARGUMENTS_BAD
        );
        // 0 個なら出力の配列は null でよい
        n = 99;
        assert_eq!(hsm::C_FindObjects(h, null_mut(), 0, &raw mut n), CKR_OK);
        assert_eq!(n, 0);
        assert_eq!(hsm::C_FindObjectsFinal(h), CKR_OK);
        assert_eq!(hsm::C_FindObjectsFinal(9999), CKR_SESSION_HANDLE_INVALID);
    }
}

/// C_GetAttributeValue の誤り（ハンドル、null、不明な属性、バッファ不足、秘密の値）と、各属性の長さ
#[test]
fn get_attribute_value_errors() {
    let _g = setup();
    let h = user_session();
    let (pubk, privk) = gen_mldsa(h, CKP_ML_DSA_44);
    // SAFETY: テンプレートが null で個数 0 なら読まない、1 なら誤り
    unsafe {
        assert_eq!(
            hsm::C_GetAttributeValue(9999, pubk, null_mut(), 0),
            CKR_SESSION_HANDLE_INVALID
        );
        assert_eq!(
            hsm::C_GetAttributeValue(h, 9999, null_mut(), 0),
            CKR_OBJECT_HANDLE_INVALID
        );
        assert_eq!(
            hsm::C_GetAttributeValue(h, pubk, null_mut(), 1),
            CKR_ARGUMENTS_BAD
        );
        assert_eq!(hsm::C_GetAttributeValue(h, pubk, null_mut(), 0), CKR_OK);
    }
    assert_eq!(get_attr(h, pubk, CKA_VALUE).unwrap().len(), 1312);
    assert_eq!(get_attr(h, privk, CKA_VALUE), Err(CKR_ATTRIBUTE_SENSITIVE));
    assert_eq!(
        get_attr(h, pubk, CKA_START_DATE),
        Err(CKR_ATTRIBUTE_TYPE_INVALID)
    );

    // 小さいバッファ・不明な属性・正しい属性を 1 回で問い合わせる
    let mut small = [0u8; 4];
    let mut label = [0u8; 16];
    let mut t = [
        CK_ATTRIBUTE {
            type_: CKA_VALUE,
            pValue: small.as_mut_ptr().cast(),
            ulValueLen: 4,
        },
        CK_ATTRIBUTE {
            type_: CKA_START_DATE,
            pValue: null_mut(),
            ulValueLen: 0,
        },
        CK_ATTRIBUTE {
            type_: CKA_LABEL,
            pValue: label.as_mut_ptr().cast(),
            ulValueLen: 16,
        },
    ];
    // SAFETY: t は 3 個の CK_ATTRIBUTE で、各 pValue は ulValueLen バイト書ける（または null）
    let rv = unsafe { hsm::C_GetAttributeValue(h, pubk, t.as_mut_ptr(), 3) };
    assert_eq!(rv, CKR_ATTRIBUTE_TYPE_INVALID);
    let lens = t.map(|a| a.ulValueLen);
    assert_eq!(lens, [UNAVAILABLE, UNAVAILABLE, 6]);
    assert_eq!(&label[..6], b"errors");

    // 小さいバッファだけなら CKR_BUFFER_TOO_SMALL
    t[0].ulValueLen = 4;
    // SAFETY: t[0] の pValue は 4 バイト書ける
    let rv = unsafe { hsm::C_GetAttributeValue(h, pubk, t.as_mut_ptr(), 1) };
    assert_eq!(rv, CKR_BUFFER_TOO_SMALL);

    // 秘密鍵：秘密の値・不明な属性・小さいバッファが混ざると、先の CKR_ATTRIBUTE_SENSITIVE を返す
    t[0].ulValueLen = 4;
    t[2].ulValueLen = 2;
    // SAFETY: t は 3 個の CK_ATTRIBUTE で、各 pValue は ulValueLen バイト書ける（または null）
    let rv = unsafe { hsm::C_GetAttributeValue(h, privk, t.as_mut_ptr(), 3) };
    assert_eq!(rv, CKR_ATTRIBUTE_SENSITIVE);
    assert_eq!(t.map(|a| a.ulValueLen), [UNAVAILABLE; 3]);
    assert_eq!(logout(h), CKR_OK);
}

/// C_DestroyObject の誤り（読み出し専用、ハンドル、ログインなしの秘密鍵）と、消したあとの扱い
#[test]
fn destroy_object_errors() {
    let _g = setup();
    let h = user_session();
    let (pubk, privk) = gen_mldsa(h, CKP_ML_DSA_44);
    let ro = open(false);
    // SAFETY: ポインタ引数はない
    unsafe {
        assert_eq!(hsm::C_DestroyObject(ro, pubk), CKR_SESSION_READ_ONLY);
        assert_eq!(hsm::C_DestroyObject(9999, pubk), CKR_SESSION_HANDLE_INVALID);
        assert_eq!(hsm::C_DestroyObject(h, 9999), CKR_OBJECT_HANDLE_INVALID);
        assert_eq!(logout(h), CKR_OK);
        assert_eq!(hsm::C_DestroyObject(h, privk), CKR_OBJECT_HANDLE_INVALID);
        assert_eq!(hsm::C_DestroyObject(h, pubk), CKR_OK);
        assert_eq!(hsm::C_DestroyObject(h, pubk), CKR_OBJECT_HANDLE_INVALID);
        assert_eq!(login(h, CKU_USER, USER_PIN), CKR_OK);
        assert_eq!(hsm::C_DestroyObject(h, privk), CKR_OK);
    }
    assert_eq!(
        get_attr(h, privk, CKA_LABEL),
        Err(CKR_OBJECT_HANDLE_INVALID)
    );
    assert_eq!(logout(h), CKR_OK);
}

// ---------------------------------------------------------------------------
// 鍵の生成
// ---------------------------------------------------------------------------

/// C_GenerateKeyPair の引数・セッション・ログイン・機構の検査
#[test]
fn generate_key_pair_arguments() {
    let _g = setup();
    let h = open(true);
    let ro = open(false);
    let mldsa = || pub_tpl(vec![(CKA_PARAMETER_SET, ub(CKP_ML_DSA_44))]);
    let mut m = CK_MECHANISM {
        mechanism: CKM_ML_DSA_KEY_PAIR_GEN,
        pParameter: null_mut(),
        ulParameterLen: 0,
    };
    let (mut hp, mut hq) = (0, 0);
    let mut pt = mldsa();
    let mut p = raw(&mut pt);
    let np = ul(p.len());
    let pp = p.as_mut_ptr();
    let mp = &raw mut m;
    let (hpp, hqp) = (&raw mut hp, &raw mut hq);
    let g = hsm::C_GenerateKeyPair;
    // SAFETY: 機構・テンプレート（値は pt が持つ）・出力は有効か null。null は読み書きせずに誤りを返す
    unsafe {
        assert_eq!(g(h, null_mut(), pp, np, pp, 0, hpp, hqp), CKR_ARGUMENTS_BAD);
        assert_eq!(g(h, mp, null_mut(), 1, pp, 0, hpp, hqp), CKR_ARGUMENTS_BAD);
        assert_eq!(g(h, mp, pp, np, null_mut(), 1, hpp, hqp), CKR_ARGUMENTS_BAD);
        assert_eq!(g(h, mp, pp, np, pp, 0, null_mut(), hqp), CKR_ARGUMENTS_BAD);
        assert_eq!(g(h, mp, pp, np, pp, 0, hpp, null_mut()), CKR_ARGUMENTS_BAD);
        assert_eq!(
            g(9999, mp, pp, np, pp, 0, hpp, hqp),
            CKR_SESSION_HANDLE_INVALID
        );
    }
    let priv_t = || priv_tpl(vec![]);
    assert_eq!(
        gen_raw(ro, CKM_ML_DSA_KEY_PAIR_GEN, mldsa(), priv_t()),
        Err(CKR_SESSION_READ_ONLY)
    );
    assert_eq!(
        gen_raw(h, CKM_ML_DSA_KEY_PAIR_GEN, mldsa(), priv_t()),
        Err(CKR_USER_NOT_LOGGED_IN)
    );
    assert_eq!(login(h, CKU_USER, USER_PIN), CKR_OK);
    assert_eq!(
        gen_raw(h, CKM_AES_KEY_GEN, mldsa(), priv_t()),
        Err(CKR_MECHANISM_INVALID)
    );
    // 鍵の生成の機構は引数をとらない
    let mut param = [0u8; 8];
    // SAFETY: mp は m を指し、m は生きている。引数の領域 param は 8 バイト
    unsafe {
        (*mp).pParameter = param.as_mut_ptr().cast();
        (*mp).ulParameterLen = 8;
    }
    // SAFETY: 機構の引数は 8 バイト読める。テンプレート（値は pt が持つ）と出力は有効
    let rv = unsafe { g(h, mp, pp, np, pp, 0, hpp, hqp) };
    assert_eq!(rv, CKR_MECHANISM_PARAM_INVALID);
    assert_eq!(logout(h), CKR_OK);
}

/// テンプレートの検査：矛盾する型・読み出し専用・不明な属性・不正な値
#[test]
fn generate_key_pair_template_errors() {
    let _g = setup();
    let h = user_session();
    let ml = |extra: Tpl| {
        let mut t = vec![(CKA_PARAMETER_SET, ub(CKP_ML_DSA_44))];
        t.extend(extra);
        pub_tpl(t)
    };
    let gen_pub = |extra| gen_raw(h, CKM_ML_DSA_KEY_PAIR_GEN, ml(extra), priv_tpl(vec![]));
    let gen_priv = |extra| gen_raw(h, CKM_ML_DSA_KEY_PAIR_GEN, ml(vec![]), priv_tpl(extra));
    for (extra, want) in [
        (
            vec![(CKA_CLASS, ub(CKO_PRIVATE_KEY))],
            CKR_TEMPLATE_INCONSISTENT,
        ),
        (vec![(CKA_KEY_TYPE, ub(CKK_EC))], CKR_TEMPLATE_INCONSISTENT),
        (vec![(CKA_VALUE, vec![1])], CKR_ATTRIBUTE_READ_ONLY),
        (vec![(CKA_START_DATE, vec![])], CKR_ATTRIBUTE_TYPE_INVALID),
        (vec![(CKA_WRAP, bb(true))], CKR_ATTRIBUTE_VALUE_INVALID),
        (
            vec![(CKA_PUBLIC_EXPONENT, vec![3])],
            CKR_ATTRIBUTE_VALUE_INVALID,
        ),
        (
            vec![(CKA_ALLOWED_MECHANISMS, vec![1, 2, 3])],
            CKR_ATTRIBUTE_VALUE_INVALID,
        ),
    ] {
        assert_eq!(gen_pub(extra.clone()), Err(want), "{extra:?}");
    }
    for (extra, want) in [
        (
            vec![(CKA_CLASS, ub(CKO_PUBLIC_KEY))],
            CKR_TEMPLATE_INCONSISTENT,
        ),
        (vec![(CKA_PRIVATE, bb(false))], CKR_ATTRIBUTE_VALUE_INVALID),
        (
            vec![(CKA_ALWAYS_SENSITIVE, bb(true))],
            CKR_ATTRIBUTE_READ_ONLY,
        ),
    ] {
        assert_eq!(gen_priv(extra.clone()), Err(want), "{extra:?}");
    }
    // 正しい値の CKA_CLASS・CKA_KEY_TYPE・CKA_PUBLIC_EXPONENT（65537）は受け付ける
    let ok = vec![
        (CKA_CLASS, ub(CKO_PUBLIC_KEY)),
        (CKA_KEY_TYPE, ub(CKK_ML_DSA)),
        (CKA_PUBLIC_EXPONENT, vec![0, 1, 0, 1]),
    ];
    assert!(gen_pub(ok).is_ok());
    // 秘密鍵の取り出せない設定・署名以外の用途の false は、明示しても受け付ける
    let explicit = vec![
        (CKA_SENSITIVE, bb(true)),
        (CKA_EXTRACTABLE, bb(false)),
        (CKA_DECRYPT, bb(false)),
    ];
    assert!(gen_priv(explicit).is_ok());
    assert_eq!(logout(h), CKR_OK);
}

/// 鍵の種類を決める属性がない・対応しない値（パラメータセット・曲線・鍵長）
#[test]
fn generate_key_pair_unsupported_kinds() {
    let _g = setup();
    let h = user_session();
    let unsupported_comp = CompositeAlg::ALL
        .into_iter()
        .find(|a| !a.is_supported())
        .expect("対応しないコンポジットがある");
    let secp256k1 = vec![0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x0a];
    let ed448 = vec![0x06, 0x03, 0x2b, 0x65, 0x71];
    let comp = comp_sig::CKM_COMP_SIG_KEY_PAIR_GEN;
    for (mech, attrs, want) in [
        (
            CKM_ML_DSA_KEY_PAIR_GEN,
            vec![(CKA_PARAMETER_SET, ub(99))],
            CKR_PARAMETER_SET_NOT_SUPPORTED,
        ),
        (CKM_SLH_DSA_KEY_PAIR_GEN, vec![], CKR_TEMPLATE_INCOMPLETE),
        (
            CKM_SLH_DSA_KEY_PAIR_GEN,
            vec![(CKA_PARAMETER_SET, ub(99))],
            CKR_PARAMETER_SET_NOT_SUPPORTED,
        ),
        (CKM_EC_KEY_PAIR_GEN, vec![], CKR_TEMPLATE_INCOMPLETE),
        (
            CKM_EC_KEY_PAIR_GEN,
            vec![(CKA_EC_PARAMS, secp256k1)],
            CKR_CURVE_NOT_SUPPORTED,
        ),
        (CKM_EC_EDWARDS_KEY_PAIR_GEN, vec![], CKR_TEMPLATE_INCOMPLETE),
        (
            CKM_EC_EDWARDS_KEY_PAIR_GEN,
            vec![(CKA_EC_PARAMS, ed448)],
            CKR_CURVE_NOT_SUPPORTED,
        ),
        (CKM_RSA_PKCS_KEY_PAIR_GEN, vec![], CKR_TEMPLATE_INCOMPLETE),
        (
            CKM_RSA_PKCS_KEY_PAIR_GEN,
            vec![(CKA_MODULUS_BITS, ub(1024))],
            CKR_KEY_SIZE_RANGE,
        ),
        (comp, vec![], CKR_TEMPLATE_INCOMPLETE),
        (
            comp,
            vec![(CKA_PARAMETER_SET, ub(0))],
            CKR_PARAMETER_SET_NOT_SUPPORTED,
        ),
        (
            comp,
            vec![(
                CKA_PARAMETER_SET,
                ub(comp_sig::parameter_set(unsupported_comp)),
            )],
            CKR_PARAMETER_SET_NOT_SUPPORTED,
        ),
    ] {
        assert_eq!(
            generate(h, mech, attrs.clone()),
            Err(want),
            "{mech:#x} {attrs:?}"
        );
    }
    assert_eq!(logout(h), CKR_OK);
}

// ---------------------------------------------------------------------------
// 署名
// ---------------------------------------------------------------------------

/// C_SignInit の状態・鍵・機構の検査と、CKA_SIGN・CKA_ALLOWED_MECHANISMS
#[test]
fn sign_init_errors() {
    let _g = setup();
    let h = user_session();
    let (pubk, privk) = gen_mldsa(h, CKP_ML_DSA_44);
    // SAFETY: 機構が null なら読まずに誤りを返す
    let rv = unsafe { hsm::C_SignInit(h, null_mut(), privk) };
    assert_eq!(rv, CKR_ARGUMENTS_BAD);
    assert_eq!(
        sign_init(9999, CKM_ML_DSA, privk),
        CKR_SESSION_HANDLE_INVALID
    );
    assert_eq!(sign_init(h, CKM_ML_DSA, 9999), CKR_KEY_HANDLE_INVALID);
    assert_eq!(sign_init(h, CKM_ML_DSA, pubk), CKR_KEY_TYPE_INCONSISTENT);
    assert_eq!(sign_init(h, CKM_SHA256, privk), CKR_MECHANISM_INVALID);
    assert_eq!(sign_init(h, CKM_ML_DSA, privk), CKR_OK);
    assert_eq!(sign_init(h, CKM_ML_DSA, privk), CKR_OPERATION_ACTIVE);
    assert_eq!(logout(h), CKR_OK);
    assert_eq!(sign_init(h, CKM_ML_DSA, privk), CKR_USER_NOT_LOGGED_IN);
    assert_eq!(login(h, CKU_USER, USER_PIN), CKR_OK);

    // CKA_SIGN=false の鍵は署名に使えない
    let ml = || pub_tpl(vec![(CKA_PARAMETER_SET, ub(CKP_ML_DSA_44))]);
    let mut nosign_t = priv_tpl(vec![]);
    nosign_t.retain(|(t, _)| *t != CKA_SIGN);
    nosign_t.push((CKA_SIGN, bb(false)));
    let (_, nosign) = gen_raw(h, CKM_ML_DSA_KEY_PAIR_GEN, ml(), nosign_t).unwrap();
    assert_eq!(
        sign_init(h, CKM_ML_DSA, nosign),
        CKR_KEY_FUNCTION_NOT_PERMITTED
    );
    // CKA_ALLOWED_MECHANISMS にない機構は使えない（あるものは使える）
    let allowed = ub(CKM_ML_DSA);
    let (_, limited) = gen_raw(
        h,
        CKM_ML_DSA_KEY_PAIR_GEN,
        ml(),
        priv_tpl(vec![(CKA_ALLOWED_MECHANISMS, allowed)]),
    )
    .unwrap();
    assert_eq!(sign_init(h, CKM_SLH_DSA, limited), CKR_MECHANISM_INVALID);
    assert_eq!(sign_init(h, CKM_ML_DSA, limited), CKR_OK);
    assert_eq!(sign(h, b"limited").unwrap().len(), 2420);
    assert_eq!(logout(h), CKR_OK);
}

/// ML-DSA の機構の引数（長さ・null・hedge・ctx の長さ・ctx の null）の検査
#[test]
fn pq_mechanism_parameter_errors() {
    let _g = setup();
    let h = user_session();
    let (_, k) = gen_mldsa(h, CKP_ML_DSA_44);
    let mut ctx = [7u8; 256];
    let mut wrong_len = [0u8; 3];
    assert_eq!(
        sign_init_with(h, CKM_ML_DSA, Some(&mut wrong_len), k),
        CKR_MECHANISM_PARAM_INVALID
    );
    // 長さはあるのに引数が null
    let mut m = CK_MECHANISM {
        mechanism: CKM_ML_DSA,
        pParameter: null_mut(),
        ulParameterLen: ul(size_of::<CK_SIGN_ADDITIONAL_CONTEXT>()),
    };
    // SAFETY: pParameter が null なら読まずに誤りを返す
    let rv = unsafe { hsm::C_SignInit(h, &raw mut m, k) };
    assert_eq!(rv, CKR_MECHANISM_PARAM_INVALID);
    let mut bad_hedge = pq_param(9, &mut ctx[..1]);
    assert_eq!(
        sign_init_with(h, CKM_ML_DSA, Some(&mut bad_hedge), k),
        CKR_MECHANISM_PARAM_INVALID
    );
    let mut long_ctx = pq_param(CKH_HEDGE_PREFERRED, &mut ctx);
    assert_eq!(
        sign_init_with(h, CKM_ML_DSA, Some(&mut long_ctx), k),
        CKR_MECHANISM_PARAM_INVALID
    );
    let mut null_ctx = CK_SIGN_ADDITIONAL_CONTEXT {
        hedgeVariant: CKH_HEDGE_PREFERRED,
        pContext: null_mut(),
        ulContextLen: 4,
    };
    assert_eq!(
        sign_init_with(h, CKM_ML_DSA, Some(&mut null_ctx), k),
        CKR_MECHANISM_PARAM_INVALID
    );
    // 255 バイトの ctx と CKH_HEDGE_REQUIRED は受け付ける
    let mut ok = pq_param(CKH_HEDGE_REQUIRED, &mut ctx[..255]);
    assert_eq!(sign_init_with(h, CKM_ML_DSA, Some(&mut ok), k), CKR_OK);
    assert_eq!(sign(h, b"m").unwrap().len(), 2420);
    assert_eq!(logout(h), CKR_OK);
}

/// C_Sign・C_SignUpdate・C_SignFinal の状態と引数、バッファ不足のあとの再試行
#[test]
fn sign_operation_errors() {
    let _g = setup();
    let h = user_session();
    let (_, k) = gen_mldsa(h, CKP_ML_DSA_44);
    let mut len: CK_ULONG = 0;
    assert_eq!(
        sign_raw(h, b"m", null_mut(), &mut len),
        CKR_OPERATION_NOT_INITIALIZED
    );
    // SAFETY: null のデータ・長さは読み書きせずに誤りを返す
    unsafe {
        assert_eq!(
            hsm::C_SignUpdate(h, b"m".as_ptr().cast_mut(), 1),
            CKR_OPERATION_NOT_INITIALIZED
        );
        assert_eq!(
            hsm::C_SignFinal(h, null_mut(), &raw mut len),
            CKR_OPERATION_NOT_INITIALIZED
        );
        assert_eq!(sign_init(h, CKM_ML_DSA, k), CKR_OK);
        assert_eq!(
            hsm::C_Sign(h, null_mut(), 1, null_mut(), &raw mut len),
            CKR_ARGUMENTS_BAD
        );
        assert_eq!(
            hsm::C_Sign(h, b"m".as_ptr().cast_mut(), 1, null_mut(), null_mut()),
            CKR_ARGUMENTS_BAD
        );
        assert_eq!(hsm::C_SignUpdate(h, null_mut(), 1), CKR_ARGUMENTS_BAD);
        assert_eq!(
            hsm::C_SignUpdate(9999, null_mut(), 0),
            CKR_SESSION_HANDLE_INVALID
        );
        assert_eq!(
            hsm::C_SignFinal(h, null_mut(), null_mut()),
            CKR_ARGUMENTS_BAD
        );
    }
    // バッファ不足では必要な長さを返し、操作は続く
    let mut small = [0u8; 16];
    len = 16;
    assert_eq!(
        sign_raw(h, b"m", small.as_mut_ptr(), &mut len),
        CKR_BUFFER_TOO_SMALL
    );
    assert_eq!(len, 2420);
    let sig = sign(h, b"m").unwrap();
    assert_eq!(sig.len(), 2420);
    // 署名が済むと操作は終わる
    assert_eq!(
        sign_raw(h, b"m", null_mut(), &mut len),
        CKR_OPERATION_NOT_INITIALIZED
    );
    // C_SignUpdate のあとの C_Sign は拒否し、C_SignFinal で終える（長さ 0 の C_SignUpdate も受け付ける）
    assert_eq!(sign_init(h, CKM_ML_DSA, k), CKR_OK);
    // SAFETY: 長さ 0 のデータは読まない。len は 1 つ読み書きできる
    unsafe {
        assert_eq!(hsm::C_SignUpdate(h, b"x".as_ptr().cast_mut(), 1), CKR_OK);
        assert_eq!(hsm::C_SignUpdate(h, null_mut(), 0), CKR_OK);
        assert_eq!(
            sign_raw(h, b"m", null_mut(), &mut len),
            CKR_OPERATION_ACTIVE
        );
        let mut buf = vec![0u8; 4096];
        len = ul(buf.len());
        assert_eq!(hsm::C_SignFinal(h, buf.as_mut_ptr(), &raw mut len), CKR_OK);
    }
    assert_eq!(len, 2420);
    // 長さ 0 の C_SignUpdate だけでも分割の操作は始まっていて、C_Sign では終えられない
    assert_eq!(sign_init(h, CKM_ML_DSA, k), CKR_OK);
    // SAFETY: 長さ 0 のデータは読まない。len は 1 つ読み書きできる
    unsafe {
        assert_eq!(hsm::C_SignUpdate(h, null_mut(), 0), CKR_OK);
        assert_eq!(
            sign_raw(h, b"m", null_mut(), &mut len),
            CKR_OPERATION_ACTIVE
        );
        let mut buf = vec![0u8; 4096];
        len = ul(buf.len());
        assert_eq!(hsm::C_SignFinal(h, buf.as_mut_ptr(), &raw mut len), CKR_OK);
    }
    assert_eq!(len, 2420);
    // ログアウトすると署名の操作も終わる
    assert_eq!(sign_init(h, CKM_ML_DSA, k), CKR_OK);
    assert_eq!(logout(h), CKR_OK);
    assert_eq!(login(h, CKU_USER, USER_PIN), CKR_OK);
    assert_eq!(sign(h, b"m"), Err(CKR_OPERATION_NOT_INITIALIZED));
    assert_eq!(logout(h), CKR_OK);
}

/// ML-DSA-87 の署名と、SLH-DSA の決定的署名・機構の不一致
#[test]
fn pq_key_kinds_sign() {
    let _g = setup();
    let h = user_session();
    let (_, k87) = gen_mldsa(h, CKP_ML_DSA_87);
    assert_eq!(sign_init(h, CKM_ML_DSA, k87), CKR_OK);
    assert_eq!(sign(h, b"m").unwrap().len(), 4627);
    let (_, k) = generate(
        h,
        CKM_SLH_DSA_KEY_PAIR_GEN,
        vec![(CKA_PARAMETER_SET, ub(CKP_SLH_DSA_SHAKE_128F))],
    )
    .unwrap();
    let mut det = pq_param(CKH_DETERMINISTIC_REQUIRED, &mut []);
    assert_eq!(sign_init_with(h, CKM_SLH_DSA, Some(&mut det), k), CKR_OK);
    let s1 = sign(h, b"m").unwrap();
    assert_eq!(sign_init_with(h, CKM_SLH_DSA, Some(&mut det), k), CKR_OK);
    assert_eq!(sign(h, b"m").unwrap(), s1, "決定的署名は毎回同じ");
    // SLH-DSA の鍵に ML-DSA の機構は使えない
    assert_eq!(sign_init(h, CKM_ML_DSA, k), CKR_KEY_TYPE_INCONSISTENT);
    assert_eq!(logout(h), CKR_OK);
}

/// SLH-DSA の 12 のパラメータセットすべてで、鍵を作って署名でき、公開鍵と署名の長さが FIPS 205 のとおり
#[test]
fn slh_dsa_all_parameter_sets() {
    let _g = setup();
    let h = user_session();
    for (set, n, sig_len) in [
        (CKP_SLH_DSA_SHA2_128S, 16, 7856),
        (CKP_SLH_DSA_SHA2_128F, 16, 17088),
        (CKP_SLH_DSA_SHA2_192S, 24, 16224),
        (CKP_SLH_DSA_SHA2_192F, 24, 35664),
        (CKP_SLH_DSA_SHA2_256S, 32, 29792),
        (CKP_SLH_DSA_SHA2_256F, 32, 49856),
        (CKP_SLH_DSA_SHAKE_128S, 16, 7856),
        (CKP_SLH_DSA_SHAKE_128F, 16, 17088),
        (CKP_SLH_DSA_SHAKE_192S, 24, 16224),
        (CKP_SLH_DSA_SHAKE_192F, 24, 35664),
        (CKP_SLH_DSA_SHAKE_256S, 32, 29792),
        (CKP_SLH_DSA_SHAKE_256F, 32, 49856),
    ] {
        let (pubk, k) = generate(
            h,
            CKM_SLH_DSA_KEY_PAIR_GEN,
            vec![(CKA_PARAMETER_SET, ub(set))],
        )
        .unwrap();
        assert_eq!(get_attr(h, pubk, CKA_VALUE).unwrap().len(), 2 * n, "{set}");
        assert_eq!(sign_init(h, CKM_SLH_DSA, k), CKR_OK);
        assert_eq!(sign(h, b"m").unwrap().len(), sig_len, "{set}");
    }
    assert_eq!(logout(h), CKR_OK);
}

/// コンポジットの鍵は決定的署名を拒否し、ヘッジ付きで署名できる
#[test]
fn composite_key_sign() {
    let _g = setup();
    let h = user_session();
    let set = comp_sig::parameter_set(CompositeAlg::MlDsa65EcdsaP256Sha512);
    let (_, k) = generate(
        h,
        comp_sig::CKM_COMP_SIG_KEY_PAIR_GEN,
        vec![(CKA_PARAMETER_SET, ub(set))],
    )
    .unwrap();
    let mut det = pq_param(CKH_DETERMINISTIC_REQUIRED, &mut []);
    assert_eq!(
        sign_init_with(h, comp_sig::CKM_COMP_SIG, Some(&mut det), k),
        CKR_MECHANISM_PARAM_INVALID
    );
    assert_eq!(sign_init(h, comp_sig::CKM_COMP_SIG, k), CKR_OK);
    assert!(sign(h, b"m").unwrap().len() > 2 * 1024);
    assert_eq!(logout(h), CKR_OK);
}

/// ECDSA（3 曲線）と EdDSA（OID と名前の 2 つの書き方）の鍵と、機構の引数の検査
#[test]
fn ec_and_eddsa_keys() {
    let _g = setup();
    let h = user_session();
    let p256 = vec![0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
    let p384 = vec![0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22];
    let p521 = vec![0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x23];
    for (params, mech, sig_len) in [
        (p256, CKM_ECDSA_SHA256, 64),
        (p384, CKM_ECDSA_SHA384, 96),
        (p521, CKM_ECDSA_SHA512, 132),
    ] {
        let (_, k) = generate(h, CKM_EC_KEY_PAIR_GEN, vec![(CKA_EC_PARAMS, params)]).unwrap();
        // 曲線とハッシュの組が違う機構は使えない
        let other = if mech == CKM_ECDSA_SHA256 {
            CKM_ECDSA_SHA384
        } else {
            CKM_ECDSA_SHA256
        };
        assert_eq!(sign_init(h, other, k), CKR_KEY_TYPE_INCONSISTENT);
        let mut junk = 0u64;
        assert_eq!(
            sign_init_with(h, mech, Some(&mut junk), k),
            CKR_MECHANISM_PARAM_INVALID
        );
        assert_eq!(sign_init(h, mech, k), CKR_OK);
        assert_eq!(sign(h, b"m").unwrap().len(), sig_len, "{mech:#x}");
    }
    let oid = vec![0x06, 0x03, 0x2b, 0x65, 0x70];
    let name = b"\x13\x0cedwards25519".to_vec();
    for params in [oid, name] {
        let (_, k) = generate(
            h,
            CKM_EC_EDWARDS_KEY_PAIR_GEN,
            vec![(CKA_EC_PARAMS, params)],
        )
        .unwrap();
        let mut ctx = [1u8; 4];
        let mut eddsa = |ph, len| CK_EDDSA_PARAMS {
            phFlag: ph,
            ulContextDataLen: len,
            pContextData: ctx.as_mut_ptr(),
        };
        // 事前ハッシュ（Ed25519ph）と context（Ed25519ctx）には対応しない
        for (ph, len) in [(CK_TRUE, 0), (0, 4)] {
            let mut p = eddsa(ph, len);
            assert_eq!(
                sign_init_with(h, CKM_EDDSA, Some(&mut p), k),
                CKR_MECHANISM_PARAM_INVALID
            );
        }
        let mut plain = eddsa(0, 0);
        assert_eq!(sign_init_with(h, CKM_EDDSA, Some(&mut plain), k), CKR_OK);
        assert_eq!(sign(h, b"m").unwrap().len(), 64);
        assert_eq!(sign_init(h, CKM_EDDSA, k), CKR_OK);
        assert_eq!(sign(h, b"m").unwrap().len(), 64);
    }
    assert_eq!(logout(h), CKR_OK);
}

/// RSA（3072・4096 ビット）の PKCS#1 v1.5 と PSS、PSS の引数の検査
#[test]
fn rsa_keys() {
    let _g = setup();
    let h = user_session();
    let pss = |hash, mgf, slen| CK_RSA_PKCS_PSS_PARAMS {
        hashAlg: hash,
        mgf,
        sLen: slen,
    };
    for (bits, pkcs, pss_mech, good) in [
        (
            3072,
            CKM_SHA256_RSA_PKCS,
            CKM_SHA256_RSA_PKCS_PSS,
            pss(CKM_SHA256, CKG_MGF1_SHA256, 32),
        ),
        (
            4096,
            CKM_SHA384_RSA_PKCS,
            CKM_SHA384_RSA_PKCS_PSS,
            pss(CKM_SHA384, CKG_MGF1_SHA384, 48),
        ),
    ] {
        let (pubk, k) = generate(
            h,
            CKM_RSA_PKCS_KEY_PAIR_GEN,
            vec![(CKA_MODULUS_BITS, ub(bits))],
        )
        .unwrap();
        assert_eq!(get_attr(h, pubk, CKA_PUBLIC_EXPONENT).unwrap(), [1, 0, 1]);
        let n = usize::try_from(bits / 8).unwrap();
        assert_eq!(get_attr(h, pubk, CKA_MODULUS).unwrap().len(), n);

        let mut junk = 0u64;
        assert_eq!(
            sign_init_with(h, pkcs, Some(&mut junk), k),
            CKR_MECHANISM_PARAM_INVALID
        );
        assert_eq!(sign_init(h, pkcs, k), CKR_OK);
        assert_eq!(sign(h, b"m").unwrap().len(), n);

        // PSS は引数が必須で、ハッシュ・MGF・塩の長さは機構に合うものだけ
        assert_eq!(sign_init(h, pss_mech, k), CKR_MECHANISM_PARAM_INVALID);
        let g = good;
        for mut bad in [
            pss(CKM_SHA512, g.mgf, g.sLen),
            pss(g.hashAlg, CKG_MGF1_SHA512, g.sLen),
            pss(g.hashAlg, g.mgf, 20),
        ] {
            assert_eq!(
                sign_init_with(h, pss_mech, Some(&mut bad), k),
                CKR_MECHANISM_PARAM_INVALID
            );
        }
        let mut ok = good;
        assert_eq!(sign_init_with(h, pss_mech, Some(&mut ok), k), CKR_OK);
        assert_eq!(sign(h, b"m").unwrap().len(), n);
    }
    assert_eq!(logout(h), CKR_OK);
}

/// C_GenerateRandom の誤り（セッション、null）と長さ 0
#[test]
fn generate_random_errors() {
    let _g = setup();
    let h = open(false);
    let mut buf = [0u8; 32];
    // SAFETY: buf は 32 バイト書ける。null は書かずに誤りを返し、長さ 0 なら書かない
    unsafe {
        assert_eq!(
            hsm::C_GenerateRandom(9999, buf.as_mut_ptr(), 32),
            CKR_SESSION_HANDLE_INVALID
        );
        assert_eq!(hsm::C_GenerateRandom(h, null_mut(), 32), CKR_ARGUMENTS_BAD);
        assert_eq!(hsm::C_GenerateRandom(h, null_mut(), 0), CKR_OK);
        assert_eq!(hsm::C_GenerateRandom(h, buf.as_mut_ptr(), 32), CKR_OK);
    }
    assert_ne!(buf, [0u8; 32]);
}

// ---------------------------------------------------------------------------
// 保存の失敗と改ざん
// ---------------------------------------------------------------------------

/// トークンを保存できないとき（一時ファイルの場所がフォルダ）は CKR_DEVICE_ERROR
#[test]
fn save_failure_is_device_error() {
    let _g = setup();
    let h = open(true);
    let tmp = dir().join("token.json.tmp");
    std::fs::create_dir(&tmp).unwrap();
    // PIN の誤りの回数を保存しようとして失敗する
    let rv = login(h, CKU_USER, b"wrong-pin");
    std::fs::remove_dir(&tmp).unwrap();
    assert_eq!(rv, CKR_DEVICE_ERROR);
    // 保存できるようになれば、正しい PIN でログインでき、回数も数え直す
    assert_eq!(login(h, CKU_USER, USER_PIN), CKR_OK);
    assert_eq!(token_flags() & CKF_USER_PIN_COUNT_LOW, 0);
    assert_eq!(logout(h), CKR_OK);
}

/// 保存ファイルの秘密鍵の暗号文（nonce・ct）が壊れていると、署名は CKR_FUNCTION_FAILED になる
#[test]
fn tampered_secret_fails_to_sign() {
    let _g = setup();
    let h = user_session();
    let (_, k) = gen_mldsa(h, CKP_ML_DSA_44);
    // SAFETY: ポインタ引数はない
    assert_eq!(unsafe { hsm::C_CloseAllSessions(SLOT) }, CKR_OK);
    let path = dir().join("token.json");
    let original = std::fs::read(&path).unwrap();
    let tamper = |field: &str, value: &str| {
        let mut v: serde_json::Value = serde_json::from_slice(&original).unwrap();
        let o = v["objects"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|o| o["handle"] == serde_json::json!(k))
            .unwrap();
        o["secret"][field] = serde_json::json!(value);
        assert_eq!(finalize(), CKR_OK);
        std::fs::write(&path, serde_json::to_vec(&v).unwrap()).unwrap();
        assert_eq!(init(), CKR_OK);
        let h = user_session();
        assert_eq!(sign_init(h, CKM_ML_DSA, k), CKR_OK, "{field}={value}");
        let rv = sign(h, b"m");
        assert_eq!(logout(h), CKR_OK);
        rv
    };
    for (field, value) in [("nonce", "zz"), ("nonce", "00"), ("ct", "zz"), ("ct", "00")] {
        assert_eq!(
            tamper(field, value),
            Err(CKR_FUNCTION_FAILED),
            "{field}={value}"
        );
    }
    assert_eq!(finalize(), CKR_OK);
    std::fs::write(&path, &original).unwrap();
    assert_eq!(init(), CKR_OK);
}
