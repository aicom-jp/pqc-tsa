//! PKCS#11 の状態のある署名の機構（HSS の CKM_HSS_KEY_PAIR_GEN・CKM_HSS、XMSS の CKM_XMSS_KEY_PAIR_GEN・CKM_XMSS・
//! CKM_XMSSMT_KEY_PAIR_GEN・CKM_XMSSMT。PKCS#11 3.1 以降）を呼ぶ、pqctsa のための小さなクレート。
//!
//! cryptoki 0.12 は HSS・XMSS の機構を持たず、ベンダー定義の範囲より小さい機構の番号も作らせない。そこで、
//! cryptoki と同じ PKCS#11 モジュールをもう一度読み込み（OS は同じモジュールを返すので、セッションは共有される）、
//! 関数表（C_GetFunctionList）から C_GenerateKeyPair・C_SignInit・C_Sign を直接呼ぶ。
//! セッションの開始・ログイン・オブジェクトの検索・属性の取得は cryptoki で行い、ここでは扱わない。
//!
//! pqctsa の本体は `forbid(unsafe_code)` なので、PKCS#11 を直接呼ぶ `unsafe` をここに閉じ込める。

use std::{ffi::c_void, path::Path, ptr};

use cryptoki_sys::{
    CK_ATTRIBUTE, CK_ATTRIBUTE_TYPE, CK_C_GetFunctionList, CK_FUNCTION_LIST, CK_FUNCTION_LIST_PTR,
    CK_MECHANISM, CK_MECHANISM_TYPE, CK_OBJECT_HANDLE, CK_RV, CK_SESSION_HANDLE, CK_ULONG,
    CK_UNAVAILABLE_INFORMATION, CKM_HSS, CKM_HSS_KEY_PAIR_GEN, CKR_OK,
};

/// PKCS#11 の呼び出しの失敗
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// モジュールを読み込めない、または関数表を取得できない
    Load(String),
    /// 関数が CKR_OK 以外を返した（値は CK_RV）
    Rv(&'static str, CK_RV),
    /// 引数が大きすぎる（CK_ULONG に収まらない）
    TooLarge,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Load(m) => write!(f, "{m}"),
            Self::Rv(func, rv) => write!(f, "{func} が 0x{rv:08x} を返しました"),
            Self::TooLarge => write!(f, "引数が大きすぎます"),
        }
    }
}

impl std::error::Error for Error {}

/// 読み込んだ PKCS#11 モジュールの関数表。
pub struct Module {
    // 関数表はモジュールの中にあるので、モジュールを閉じない（`list` より長く持つ）
    _lib: libloading::Library,
    list: CK_FUNCTION_LIST_PTR,
}

// SAFETY: 関数表は C_GetFunctionList が返す読み取り専用の表で、モジュールを読み込んでいる間有効。
// PKCS#11 の関数は、C_Initialize に CKF_OS_LOCKING_OK を渡したモジュールでは複数のスレッドから呼べる
// （pqctsa は cryptoki でそう初期化し、セッションの使用は Mutex で排他にする）
unsafe impl Send for Module {}
// SAFETY: 上と同じ（表は書き換えない）
unsafe impl Sync for Module {}

impl std::fmt::Debug for Module {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Module").finish_non_exhaustive()
    }
}

fn ulong(n: usize) -> Result<CK_ULONG, Error> {
    CK_ULONG::try_from(n).map_err(|_| Error::TooLarge)
}

/// テンプレート（属性の型と値のバイト列）。値は呼び出しの間 `t` が持つ
fn raw_template(t: &[(CK_ATTRIBUTE_TYPE, Vec<u8>)]) -> Result<Vec<CK_ATTRIBUTE>, Error> {
    t.iter()
        .map(|(ty, v)| {
            Ok(CK_ATTRIBUTE {
                type_: *ty,
                // PKCS#11 は C_GenerateKeyPair のテンプレートを読むだけ（書き換えない）
                pValue: v.as_ptr().cast::<c_void>().cast_mut(),
                ulValueLen: ulong(v.len())?,
            })
        })
        .collect()
}

impl Module {
    /// モジュールを読み込み、関数表を取得する。C_Initialize は呼ばない（cryptoki で初期化済みのこと）。
    ///
    /// 読み込むとモジュールの初期化のコードが動く点は、cryptoki の `Pkcs11::new` と同じ
    /// （`path` は設定に書いた PKCS#11 モジュールで、cryptoki がすでに読み込んだもの）。
    ///
    /// # Errors
    ///
    /// モジュールを読み込めない、C_GetFunctionList がない、またはそれが失敗したとき
    pub fn open(path: &Path) -> Result<Self, Error> {
        // SAFETY: path は cryptoki が読み込んだのと同じ PKCS#11 モジュール（OS は同じものを返し、
        // 初期化のコードは cryptoki の読み込みのときに動いている）
        let lib = unsafe { libloading::Library::new(path) }
            .map_err(|e| Error::Load(format!("PKCS#11 モジュールを読み込めません: {e}")))?;
        // SAFETY: C_GetFunctionList の型は PKCS#11 の定めるもの（CK_C_GetFunctionList）
        let get: libloading::Symbol<'_, CK_C_GetFunctionList> =
            unsafe { lib.get(b"C_GetFunctionList\0") }
                .map_err(|e| Error::Load(format!("C_GetFunctionList がありません: {e}")))?;
        let get = (*get).ok_or_else(|| Error::Load("C_GetFunctionList がありません".into()))?;
        let mut list: CK_FUNCTION_LIST_PTR = ptr::null_mut();
        // SAFETY: list は書ける CK_FUNCTION_LIST_PTR を指す
        let rv = unsafe { get(&raw mut list) };
        if rv != CKR_OK || list.is_null() {
            return Err(Error::Rv("C_GetFunctionList", rv));
        }
        Ok(Self { _lib: lib, list })
    }

    fn functions(&self) -> &CK_FUNCTION_LIST {
        // SAFETY: list は open で null でないことを確かめた、モジュールの中の表を指す（モジュールは self が持つ）
        unsafe { &*self.list }
    }

    /// HSS の鍵の組を作る（CKM_HSS_KEY_PAIR_GEN、引数なし）。テンプレートは呼び出し側が作る
    /// （CKA_HSS_LEVELS・CKA_HSS_LMS_TYPES・CKA_HSS_LMOTS_TYPES を公開鍵のテンプレートに入れる）。
    /// 返すのは（公開鍵, 秘密鍵）のハンドル。
    ///
    /// # Errors
    ///
    /// C_GenerateKeyPair がない、または失敗したとき
    pub fn generate_hss(
        &self,
        session: CK_SESSION_HANDLE,
        public_template: &[(CK_ATTRIBUTE_TYPE, Vec<u8>)],
        private_template: &[(CK_ATTRIBUTE_TYPE, Vec<u8>)],
    ) -> Result<(CK_OBJECT_HANDLE, CK_OBJECT_HANDLE), Error> {
        self.generate_key_pair(
            session,
            CKM_HSS_KEY_PAIR_GEN,
            public_template,
            private_template,
        )
    }

    /// 引数のない機構（CKM_HSS_KEY_PAIR_GEN・CKM_XMSS_KEY_PAIR_GEN・CKM_XMSSMT_KEY_PAIR_GEN など）で鍵の組を作る。
    /// XMSS の組は、公開鍵のテンプレートの CKA_PARAMETER_SET（CK_XMSS_PARAMETER_SET_TYPE）で指定する。
    /// 返すのは（公開鍵, 秘密鍵）のハンドル。
    ///
    /// # Errors
    ///
    /// C_GenerateKeyPair がない、または失敗したとき
    pub fn generate_key_pair(
        &self,
        session: CK_SESSION_HANDLE,
        mechanism_type: CK_MECHANISM_TYPE,
        public_template: &[(CK_ATTRIBUTE_TYPE, Vec<u8>)],
        private_template: &[(CK_ATTRIBUTE_TYPE, Vec<u8>)],
    ) -> Result<(CK_OBJECT_HANDLE, CK_OBJECT_HANDLE), Error> {
        let f = self.functions().C_GenerateKeyPair.ok_or(Error::Rv(
            "C_GenerateKeyPair",
            cryptoki_sys::CKR_FUNCTION_NOT_SUPPORTED,
        ))?;
        let mut pub_t = raw_template(public_template)?;
        let mut priv_t = raw_template(private_template)?;
        let mut mech = mechanism(mechanism_type);
        let (mut h_pub, mut h_priv) = (0, 0);
        // SAFETY: 機構・2 つのテンプレート（値は public_template・private_template が持つ）・2 つの出力は、
        // 呼び出しの間有効な領域を指す
        let rv = unsafe {
            f(
                session,
                &raw mut mech,
                pub_t.as_mut_ptr(),
                ulong(pub_t.len())?,
                priv_t.as_mut_ptr(),
                ulong(priv_t.len())?,
                &raw mut h_pub,
                &raw mut h_priv,
            )
        };
        if rv != CKR_OK {
            return Err(Error::Rv("C_GenerateKeyPair", rv));
        }
        Ok((h_pub, h_priv))
    }

    /// HSS で署名する（CKM_HSS、引数なし。データそのものに署名する）。HSM は署名のたびに鍵の状態を進める。
    /// 長さの問い合わせ（2 回呼び出し）は 1 つの操作の中で行うので、状態は 1 回だけ進む。
    ///
    /// # Errors
    ///
    /// C_SignInit・C_Sign がない、または失敗したとき（使い切った鍵は CKR_KEY_EXHAUSTED）
    pub fn sign_hss(
        &self,
        session: CK_SESSION_HANDLE,
        key: CK_OBJECT_HANDLE,
        data: &[u8],
    ) -> Result<Vec<u8>, Error> {
        self.sign(session, CKM_HSS, key, data)
    }

    /// 引数のない署名の機構（CKM_HSS・CKM_XMSS・CKM_XMSSMT など）で、データそのものに署名する。
    /// 状態のある署名では、HSM は署名のたびに鍵の状態を進める。長さの問い合わせ（2 回呼び出し）は
    /// 1 つの操作の中で行うので、状態は 1 回だけ進む。
    ///
    /// # Errors
    ///
    /// C_SignInit・C_Sign がない、または失敗したとき（使い切った鍵は CKR_KEY_EXHAUSTED）
    pub fn sign(
        &self,
        session: CK_SESSION_HANDLE,
        mechanism_type: CK_MECHANISM_TYPE,
        key: CK_OBJECT_HANDLE,
        data: &[u8],
    ) -> Result<Vec<u8>, Error> {
        let fl = self.functions();
        let init = fl.C_SignInit.ok_or(Error::Rv(
            "C_SignInit",
            cryptoki_sys::CKR_FUNCTION_NOT_SUPPORTED,
        ))?;
        let sign = fl.C_Sign.ok_or(Error::Rv(
            "C_Sign",
            cryptoki_sys::CKR_FUNCTION_NOT_SUPPORTED,
        ))?;
        let mut mech = mechanism(mechanism_type);
        // SAFETY: mech は呼び出しの間有効な CK_MECHANISM（引数なし）
        let rv = unsafe { init(session, &raw mut mech, key) };
        if rv != CKR_OK {
            return Err(Error::Rv("C_SignInit", rv));
        }
        let len = ulong(data.len())?;
        // PKCS#11 は C_Sign のデータを読むだけ（書き換えない）
        let p_data = data.as_ptr().cast_mut();
        let mut sig_len: CK_ULONG = 0;
        // SAFETY: データは len バイト読める。署名のバッファが null なので長さだけを sig_len に書く
        let rv = unsafe { sign(session, p_data, len, ptr::null_mut(), &raw mut sig_len) };
        if rv != CKR_OK {
            return Err(Error::Rv("C_Sign", rv));
        }
        let mut sig = vec![0u8; usize::try_from(sig_len).map_err(|_| Error::TooLarge)?];
        // SAFETY: データは len バイト読め、sig は sig_len バイト書ける
        let rv = unsafe { sign(session, p_data, len, sig.as_mut_ptr(), &raw mut sig_len) };
        if rv != CKR_OK {
            return Err(Error::Rv("C_Sign", rv));
        }
        sig.truncate(usize::try_from(sig_len).map_err(|_| Error::TooLarge)?);
        Ok(sig)
    }
}

impl Module {
    /// 属性の値を 1 つ取得する（C_GetAttributeValue。2 回呼び出し）。cryptoki は知らない番号の属性
    /// （CKA_HSS_* など）を返せないので、ここで読む。
    ///
    /// # Errors
    ///
    /// C_GetAttributeValue がない、または失敗したとき（ない属性は CKR_ATTRIBUTE_TYPE_INVALID）
    pub fn attribute(
        &self,
        session: CK_SESSION_HANDLE,
        object: CK_OBJECT_HANDLE,
        attr: CK_ATTRIBUTE_TYPE,
    ) -> Result<Vec<u8>, Error> {
        let f = self.functions().C_GetAttributeValue.ok_or(Error::Rv(
            "C_GetAttributeValue",
            cryptoki_sys::CKR_FUNCTION_NOT_SUPPORTED,
        ))?;
        let mut t = CK_ATTRIBUTE {
            type_: attr,
            pValue: ptr::null_mut(),
            ulValueLen: 0,
        };
        // SAFETY: t は呼び出しの間有効な CK_ATTRIBUTE 1 つ（値のバッファが null なので長さだけを書く）
        let rv = unsafe { f(session, object, &raw mut t, 1) };
        if rv != CKR_OK {
            return Err(Error::Rv("C_GetAttributeValue", rv));
        }
        if t.ulValueLen == CK_UNAVAILABLE_INFORMATION {
            return Err(Error::Rv(
                "C_GetAttributeValue",
                cryptoki_sys::CKR_ATTRIBUTE_TYPE_INVALID,
            ));
        }
        let mut v = vec![0u8; usize::try_from(t.ulValueLen).map_err(|_| Error::TooLarge)?];
        t.pValue = v.as_mut_ptr().cast::<c_void>();
        // SAFETY: t.pValue は t.ulValueLen バイト書ける v を指す
        let rv = unsafe { f(session, object, &raw mut t, 1) };
        if rv != CKR_OK {
            return Err(Error::Rv("C_GetAttributeValue", rv));
        }
        v.truncate(usize::try_from(t.ulValueLen).map_err(|_| Error::TooLarge)?);
        Ok(v)
    }
}

fn mechanism(m: CK_MECHANISM_TYPE) -> CK_MECHANISM {
    CK_MECHANISM {
        mechanism: m,
        pParameter: ptr::null_mut(),
        ulParameterLen: 0,
    }
}
