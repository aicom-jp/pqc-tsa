//! ML-DSA（FIPS 204）を ctx つきで AWS-LC に署名・検証させる、pqctsa のための小さなクレート。
//!
//! aws-lc-rs の ML-DSA は ctx（コンテキスト文字列）を受け付けず、AWS-LC の FIPS 版 4.x の EVP も ctx を無視する。
//! そこで FIPS 204 の external μ を使う：μ = SHAKE256(tr ‖ 0 ‖ |ctx| ‖ ctx ‖ M, 64)、tr = SHAKE256(pk, 64) を
//! AWS-LC の SHAKE256 で作り、AWS-LC に μ を署名・検証させる（EVP_PKEY_sign・EVP_PKEY_verify）。
//! 鍵は seed から AWS-LC が作る（FIPS 204 Algorithm 6）。署名は AWS-LC の hedged 署名。
//!
//! `fips` 機能で AWS-LC の FIPS 版（aws-lc-fips-sys）を使う。aws-lc-rs と同じ版の sys クレートを使うこと。
//! pqctsa の本体は `forbid(unsafe_code)` なので、AWS-LC を呼ぶ `unsafe` をここに閉じ込める。

#[cfg(feature = "fips")]
use aws_lc_fips_sys as lc;
#[cfg(not(feature = "fips"))]
use aws_lc_sys as lc;
use core::ptr::{NonNull, null_mut};

const TR_LEN: usize = 64;
const MU_LEN: usize = 64;

/// ML-DSA のパラメーターセット。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Level {
    /// ML-DSA-44（NIST のセキュリティ強度 2）。
    MlDsa44,
    /// ML-DSA-65（NIST のセキュリティ強度 3）。
    MlDsa65,
    /// ML-DSA-87（NIST のセキュリティ強度 5）。
    MlDsa87,
}

impl Level {
    /// 公開鍵の長さ（FIPS 204 表2）。
    pub const fn public_key_len(self) -> usize {
        match self {
            Self::MlDsa44 => 1312,
            Self::MlDsa65 => 1952,
            Self::MlDsa87 => 2592,
        }
    }
    /// 署名の長さ（FIPS 204 表2）。
    pub const fn signature_len(self) -> usize {
        match self {
            Self::MlDsa44 => 2420,
            Self::MlDsa65 => 3309,
            Self::MlDsa87 => 4627,
        }
    }
    fn nid(self) -> core::ffi::c_int {
        match self {
            Self::MlDsa44 => lc::NID_MLDSA44,
            Self::MlDsa65 => lc::NID_MLDSA65,
            Self::MlDsa87 => lc::NID_MLDSA87,
        }
    }
}

/// seed の長さ（FIPS 204 の ξ）。
pub const SEED_LEN: usize = 32;

/// AWS-LC の EVP_PKEY。AWS-LC の鍵は、別々の EVP_PKEY_CTX からなら同時に使える。
struct Pkey(NonNull<lc::EVP_PKEY>);
// SAFETY: EVP_PKEY の参照数は不可分に数えられ、署名・検証は呼び出しごとに作る EVP_PKEY_CTX で行う
unsafe impl Send for Pkey {}
// SAFETY: 共有した &Pkey は EVP_PKEY_CTX_new（参照数を不可分に増やす）にしか渡さず、鍵そのものを
// 書き換える操作はしない。署名・検証の状態は呼び出しごとの EVP_PKEY_CTX が持つ
unsafe impl Sync for Pkey {}
impl Drop for Pkey {
    fn drop(&mut self) {
        // SAFETY: new で得た所有権のあるポインタ。EVP_PKEY_free は秘密鍵を消してから解放する
        unsafe { lc::EVP_PKEY_free(self.0.as_ptr()) }
    }
}

struct PkeyCtx(NonNull<lc::EVP_PKEY_CTX>);
impl PkeyCtx {
    fn new(pkey: &Pkey) -> Option<Self> {
        // SAFETY: pkey は生きている EVP_PKEY。CTX は参照数を増やして持つ
        NonNull::new(unsafe { lc::EVP_PKEY_CTX_new(pkey.0.as_ptr(), null_mut()) }).map(Self)
    }
}
impl Drop for PkeyCtx {
    fn drop(&mut self) {
        // SAFETY: new で得た所有権のあるポインタ
        unsafe { lc::EVP_PKEY_CTX_free(self.0.as_ptr()) }
    }
}

/// SHAKE256 で `parts` をつないだものから `N` バイトを取り出す（AWS-LC）。
fn shake256<const N: usize>(parts: &[&[u8]]) -> Option<[u8; N]> {
    struct MdCtx(NonNull<lc::EVP_MD_CTX>);
    impl Drop for MdCtx {
        fn drop(&mut self) {
            // SAFETY: EVP_MD_CTX_new で得たポインタ
            unsafe { lc::EVP_MD_CTX_free(self.0.as_ptr()) }
        }
    }
    // SAFETY: 戻り値は null を確かめてから使う
    let md = MdCtx(NonNull::new(unsafe { lc::EVP_MD_CTX_new() })?);
    let mut out = [0u8; N];
    // SAFETY: md は有効。入出力のポインタと長さはスライスから取る
    unsafe {
        if lc::EVP_DigestInit_ex(md.0.as_ptr(), lc::EVP_shake256(), null_mut()) != 1 {
            return None;
        }
        for p in parts {
            if lc::EVP_DigestUpdate(md.0.as_ptr(), p.as_ptr().cast(), p.len()) != 1 {
                return None;
            }
        }
        if lc::EVP_DigestFinalXOF(md.0.as_ptr(), out.as_mut_ptr(), out.len()) != 1 {
            return None;
        }
    }
    Some(out)
}

/// μ = SHAKE256(SHAKE256(pk, 64) ‖ 0 ‖ |ctx| ‖ ctx ‖ M′, 64)（FIPS 204 Algorithm 2・3 の 1〜6 行と Algorithm 7 の 6 行）。
fn mu(pk: &[u8], mp: &[u8], ctx: &[u8]) -> Option<[u8; MU_LEN]> {
    let ctx_len = u8::try_from(ctx.len()).ok()?;
    let tr = shake256::<TR_LEN>(&[pk])?;
    shake256::<MU_LEN>(&[&tr, &[0, ctx_len], ctx, mp])
}

/// seed から作った ML-DSA の署名鍵（AWS-LC の EVP_PKEY）。落とすと AWS-LC が秘密鍵を消して解放する。
pub struct SigningKey {
    level: Level,
    pkey: Pkey,
    pk: Vec<u8>,
}

impl core::fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SigningKey")
            .field("level", &self.level)
            .finish_non_exhaustive()
    }
}

impl SigningKey {
    /// seed（32 バイト）から鍵を作る。seed は AWS-LC に直接渡し、写しは作らない。
    /// 長さが違うときや AWS-LC が失敗したときは `None`。
    pub fn from_seed(level: Level, seed: &[u8]) -> Option<Self> {
        if seed.len() != SEED_LEN {
            return None;
        }
        // SAFETY: seed の長さは 32 で、AWS-LC はそこから鍵を作る（seed は読むだけ）
        let pkey = NonNull::new(unsafe {
            lc::EVP_PKEY_pqdsa_new_raw_private_key(level.nid(), seed.as_ptr(), seed.len())
        })
        .map(Pkey)?;
        let mut len = level.public_key_len();
        let mut pk = vec![0u8; len];
        // SAFETY: pk は len バイト。AWS-LC は書いた長さを len に返す
        let ok = unsafe {
            lc::EVP_PKEY_get_raw_public_key(pkey.0.as_ptr(), pk.as_mut_ptr(), &raw mut len)
        };
        if ok != 1 || len != level.public_key_len() {
            return None;
        }
        Some(Self { level, pkey, pk })
    }

    /// パラメーターセット。
    pub fn level(&self) -> Level {
        self.level
    }

    /// 公開鍵（FIPS 204 の pkEncode）。
    pub fn public_key(&self) -> &[u8] {
        &self.pk
    }

    /// ML-DSA.Sign(sk, M, ctx)（FIPS 204 Algorithm 2、hedged）。ctx が 255 バイトを超えるときや
    /// AWS-LC が失敗したときは `None`。
    pub fn sign(&self, msg: &[u8], ctx: &[u8]) -> Option<Vec<u8>> {
        let mu = mu(&self.pk, msg, ctx)?;
        let pctx = PkeyCtx::new(&self.pkey)?;
        let mut len = 0usize;
        // SAFETY: pctx は有効。1 回目は署名の長さだけを得る（sig が null）
        let ok = unsafe {
            lc::EVP_PKEY_sign_init(pctx.0.as_ptr()) == 1
                && lc::EVP_PKEY_sign(
                    pctx.0.as_ptr(),
                    null_mut(),
                    &raw mut len,
                    mu.as_ptr(),
                    mu.len(),
                ) == 1
        };
        if !ok || len != self.level.signature_len() {
            return None;
        }
        let mut sig = vec![0u8; len];
        // SAFETY: sig は len バイト
        let ok = unsafe {
            lc::EVP_PKEY_sign(
                pctx.0.as_ptr(),
                sig.as_mut_ptr(),
                &raw mut len,
                mu.as_ptr(),
                mu.len(),
            )
        };
        (ok == 1 && len == sig.len()).then_some(sig)
    }
}

/// ML-DSA.Verify(pk, M, sig, ctx)（FIPS 204 Algorithm 3）。長さの違い、255 バイトを超える ctx も `false`。
pub fn verify(level: Level, pk: &[u8], msg: &[u8], sig: &[u8], ctx: &[u8]) -> bool {
    match mu(pk, msg, ctx) {
        Some(mu) => verify_mu(level, pk, &mu, sig),
        None => false,
    }
}

/// μ（64 バイト）に対する署名を AWS-LC で検証する（FIPS 204 Algorithm 8 の external μ。`verify` が内部で使う）。
/// NIST の ACVP の試験ベクタ（externalMu）で、AWS-LC の external μ の検証を確かめるために公開している。
pub fn verify_mu(level: Level, pk: &[u8], mu: &[u8], sig: &[u8]) -> bool {
    if pk.len() != level.public_key_len()
        || sig.len() != level.signature_len()
        || mu.len() != MU_LEN
    {
        return false;
    }
    // SAFETY: pk は公開鍵の長さ。AWS-LC は読むだけ
    let Some(pkey) = NonNull::new(unsafe {
        lc::EVP_PKEY_pqdsa_new_raw_public_key(level.nid(), pk.as_ptr(), pk.len())
    })
    .map(Pkey) else {
        return false;
    };
    let Some(pctx) = PkeyCtx::new(&pkey) else {
        return false;
    };
    // SAFETY: pctx は有効。sig と mu はスライス
    unsafe {
        lc::EVP_PKEY_verify_init(pctx.0.as_ptr()) == 1
            && lc::EVP_PKEY_verify(
                pctx.0.as_ptr(),
                sig.as_ptr(),
                sig.len(),
                mu.as_ptr(),
                mu.len(),
            ) == 1
    }
}

/// AWS-LC が FIPS のモードで動いているか。
pub fn fips_mode() -> bool {
    // SAFETY: 引数のない問い合わせ
    unsafe { lc::FIPS_mode() == 1 }
}
