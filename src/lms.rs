//! HSS/LMS（RFC 8554・NIST SP 800-208。CMS は RFC 9708、X.509 は RFC 9802）の検証と、鍵ファイルでの署名。
//!
//! - 方式は 1 つの OID（id-alg-hss-lms-hashsig）で、木の高さ（H）と LM-OTS の W は公開鍵と署名の中に書かれる。
//! - 対応するのは SHA-256（n = m = 32）の LMS（H = 5・10・15・20・25）と LM-OTS（W = 1・2・4・8）。
//! - 検証（RFC 8554 の算法 4b・6a、HSS は 6.3 節）は、この中で書いた。層の数 1〜8、どの組み合わせも扱う。
//! - 鍵ファイルでの署名の LMS の部分は RustCrypto の `lms-signature`（1 層だけ）を使い、HSS の層（RFC 8554 6 章）は
//!   ここで組む。`lms-signature` 0.1.0-rc.2 の秘密鍵が扱える木の高さは 5 と 10 だけ（配列の大きさの制約）なので、
//!   鍵ファイルの 1 層の高さは 10 まで。数が要るときは層を重ねる（例：H10/W8 を 3 層で約 10 億回）。
//!
//! # 鍵ファイルでの署名（試験と評価のため）
//!
//! LMS は状態のある署名で、同じ葉（ワンタイムの鍵）を 2 回使うと偽造ができるようになる。
//! 本番の鍵は、状態を厳しく管理できる環境（HSM など）に置く（ETSI TS 119 312、SP 800-208）。
//! 鍵ファイルでの署名は、状態を次のように守るが、バックアップから戻した状態ファイルは見分けられない。
//!
//! - 状態（次に使う葉の番号）は、秘密鍵と別の状態ファイルに持つ。番号は先に予約の上限をディスクに確実に書いてから使う
//!   （再起動したら次の予約ブロックから始める。使わなかった番号は捨てる。通番の採番と同じ守り方）。
//! - 状態ファイルは、どの公開鍵のものかを持ち、別の鍵の状態ファイルは使わない。
//! - 1 つの状態ファイルを同時に使えるのは 1 つのプロセスだけ（`<状態ファイル>.lock` を排他ロックする）。
//! - **状態ファイルをバックアップから戻してはならない**（使った葉を再び使う）。失ったときは、その鍵を使うのをやめる。
//!
//! 下の層の鍵は、上の層の秘密の種と葉の番号から擬似乱数で作る（RFC 8554 付録 A の作り方に、
//! 別の区切りの値を使う）。上の層が下の層の公開鍵に付ける署名の乱数 C も同じように決めるので、
//! 再起動して作り直しても、同じ葉で同じ公開鍵に同じ署名を作るだけで、葉を別の内容に使うことはない。
//! トークンへの署名（いちばん下の層）の C は、OS の乱数から取る。
//!
//! `lms-signature` の鍵は、作るときと読み込むときに木全体を計算してメモリに持つ。起動と、下の層の木を
//! 使い切って次の木に移るときに、その木の計算の時間がかかる。
use std::{fmt::Write as _, path::Path, sync::Mutex};

use anyhow::{Context, Result, anyhow, bail, ensure};
use aws_lc_rs::digest;
use lms_signature::{
    lms::{LmsMode, LmsSha256M32H5, LmsSha256M32H10, SigningKey},
    ots::{LmsOtsSha256N32W1, LmsOtsSha256N32W2, LmsOtsSha256N32W4, LmsOtsSha256N32W8},
};
use signature::RandomizedSignerMut;
use zeroize::Zeroizing;

use crate::{
    hbs_state::{State, StateKind},
    signer::{Algorithm, TokenSigner},
};

/// 状態ファイルの表示に使う名前
const KIND: StateKind = StateKind {
    name: "LMS",
    reserve_key: "lms_reserve",
};

/// ハッシュの出力の長さ（SHA-256。n = m = 32）
const N: usize = 32;
/// 鍵の識別子 I の長さ
const ID_LEN: usize = 16;
/// LMS の公開鍵の長さ（u32 の LMS の型 ‖ u32 の LM-OTS の型 ‖ I ‖ T\[1\]）
pub const LMS_PUBLIC_KEY_LEN: usize = 8 + ID_LEN + N;
/// HSS の公開鍵の長さ（u32 の層の数 L ‖ いちばん上の LMS の公開鍵）
pub const HSS_PUBLIC_KEY_LEN: usize = 4 + LMS_PUBLIC_KEY_LEN;
/// HSS の層の数の上限（RFC 8554 6 章）
pub const MAX_LEVELS: usize = 8;
/// 鍵ファイルで使える 1 層の高さの上限（上の説明を参照）
pub const MAX_KEY_FILE_HEIGHT: u32 = 10;
/// 鍵ファイルで使える葉の総数の上限（2 の何乗か。状態の番号は u64 で持つ）
const MAX_TOTAL_HEIGHT: u32 = 60;

/// RFC 8554 の区切りの値
const D_PBLC: [u8; 2] = [0x80, 0x80];
const D_MESG: [u8; 2] = [0x81, 0x81];
const D_LEAF: [u8; 2] = [0x82, 0x82];
const D_INTR: [u8; 2] = [0x83, 0x83];

/// 下の層の鍵を作るときの区切りの値（RFC 8554 付録 A の i。LM-OTS の鍵の i は p 未満（最大 265）なので重ならない）
const TAG_CHILD_ID: u16 = 0xfffd;
const TAG_CHILD_SEED: u16 = 0xfffe;
/// 上の層が下の層の公開鍵に署名するときの乱数 C を決める区切りの値
const TAG_CHILD_C: u16 = 0xfffc;

/// 1 つの層の LMS と LM-OTS の型（RFC 8554 の型の番号）。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LmsParam {
    /// LMS の型（5〜9：LMS_SHA256_M32_H5〜H25）
    pub lms_type: u32,
    /// LM-OTS の型（1〜4：LMOTS_SHA256_N32_W1〜W8）
    pub ots_type: u32,
}

impl LmsParam {
    /// 型の番号から作る。
    ///
    /// # Errors
    ///
    /// 対応しない型の番号のとき
    pub fn new(lms_type: u32, ots_type: u32) -> crate::Result<Self> {
        crate::error::with(crate::ErrorKind::Algorithm, || {
            ensure!(
                (5..=9).contains(&lms_type),
                "LMS の型 {lms_type} には対応していません（SHA-256 の H5〜H25 の 5〜9 だけ）"
            );
            ensure!(
                (1..=4).contains(&ots_type),
                "LM-OTS の型 {ots_type} には対応していません（SHA-256 の W1〜W8 の 1〜4 だけ）"
            );
            Ok(Self { lms_type, ots_type })
        })
    }

    /// 木の高さ H
    pub fn height(self) -> u32 {
        5 * (self.lms_type - 4)
    }

    /// LM-OTS の W
    pub fn w(self) -> u32 {
        1 << (self.ots_type - 1)
    }

    /// LM-OTS の p（ハッシュの鎖の数）
    fn p(self) -> usize {
        [265, 133, 67, 34][(self.ots_type - 1) as usize]
    }

    /// LM-OTS の署名の長さ
    fn ots_sig_len(self) -> usize {
        4 + N * (self.p() + 1)
    }

    /// この層の LMS の署名の長さ（u32 の q ‖ LM-OTS の署名 ‖ u32 の LMS の型 ‖ 認証の経路）
    pub fn sig_len(self) -> usize {
        4 + self.ots_sig_len() + 4 + self.height() as usize * N
    }

    /// `H15/W8` の形の名前
    pub fn name(self) -> String {
        format!("H{}/W{}", self.height(), self.w())
    }

    /// `H15/W8` の形（大文字小文字は区別しない）から作る。
    ///
    /// # Errors
    ///
    /// 形が違う、または対応しない H・W のとき
    pub fn parse(s: &str) -> crate::Result<Self> {
        crate::error::with(crate::ErrorKind::Config, || {
            let bad = || anyhow!("LMS のパラメータは H15/W8 の形で書いてください: {s}");
            let s = s.trim().to_ascii_uppercase();
            let (h, w) = s.split_once('/').ok_or_else(bad)?;
            let h: u32 = h
                .strip_prefix('H')
                .ok_or_else(bad)?
                .parse()
                .map_err(|_| bad())?;
            let w: u32 = w
                .strip_prefix('W')
                .ok_or_else(bad)?
                .parse()
                .map_err(|_| bad())?;
            let lms = match h {
                5 => 5,
                10 => 6,
                15 => 7,
                20 => 8,
                25 => 9,
                _ => bail!("LMS の木の高さ H は 5・10・15・20・25 のどれかです: {s}"),
            };
            let ots = match w {
                1 => 1,
                2 => 2,
                4 => 3,
                8 => 4,
                _ => bail!("LM-OTS の W は 1・2・4・8 のどれかです: {s}"),
            };
            Ok(Self::new(lms, ots)?)
        })
    }
}

/// `H15/W8,H15/W8` の形（上の層から順に、カンマ区切り）を読む。
///
/// # Errors
///
/// 層の数が 1〜8 でない、またはどれかの層が [`LmsParam::parse`] で読めないとき
pub fn parse_levels(s: &str) -> crate::Result<Vec<LmsParam>> {
    crate::error::with(crate::ErrorKind::Config, || {
        let levels = s
            .split(',')
            .map(LmsParam::parse)
            .collect::<crate::Result<Vec<_>>>()?;
        ensure!(
            (1..=MAX_LEVELS).contains(&levels.len()),
            "HSS の層の数は 1〜{MAX_LEVELS} です"
        );
        Ok(levels)
    })
}

/// 層の並びを `H15/W8,H15/W8` の形の文にする
pub fn levels_name(levels: &[LmsParam]) -> String {
    levels
        .iter()
        .map(|p| p.name())
        .collect::<Vec<_>>()
        .join(",")
}

/// HSS の公開鍵の中身。
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HssPublicKey {
    /// 層の数 L
    pub levels: u32,
    /// いちばん上の層の型
    pub top: LmsParam,
}

fn u32_at(b: &[u8], at: usize) -> Result<u32> {
    let s = b
        .get(at..at + 4)
        .ok_or_else(|| anyhow!("HSS/LMS のデータが短すぎます"))?;
    Ok(u32::from_be_bytes(s.try_into()?))
}

fn parse_lms_public_key(b: &[u8]) -> Result<LmsParam> {
    ensure!(
        b.len() == LMS_PUBLIC_KEY_LEN,
        "LMS の公開鍵の長さが不正です"
    );
    Ok(LmsParam::new(u32_at(b, 0)?, u32_at(b, 4)?)?)
}

/// HSS の公開鍵（RFC 8554 6.1 節。証明書の subjectPublicKey の中身そのもの。RFC 9802 5 章）を読む。
///
/// # Errors
///
/// 長さ・層の数・型の番号が不正なとき
pub fn parse_public_key(pk: &[u8]) -> crate::Result<HssPublicKey> {
    crate::error::with(crate::ErrorKind::Format, || {
        ensure!(
            pk.len() == HSS_PUBLIC_KEY_LEN,
            "HSS の公開鍵の長さが不正です（{} バイト。{HSS_PUBLIC_KEY_LEN} バイトのはず）",
            pk.len()
        );
        let levels = u32_at(pk, 0)?;
        ensure!(
            usize::try_from(levels).is_ok_and(|l| (1..=MAX_LEVELS).contains(&l)),
            "HSS の層の数 {levels} が不正です"
        );
        Ok(HssPublicKey {
            levels,
            top: parse_lms_public_key(&pk[4..])?,
        })
    })
}

// ---------------------------------------------------------------------------
// 型の番号から、型付きの関数を選ぶ
// ---------------------------------------------------------------------------

macro_rules! by_ots {
    ($L:ident, $ots:expr, $f:ident, ($($a:expr),*)) => {
        match $ots {
            1 => $f::<$L<LmsOtsSha256N32W1>>($($a),*),
            2 => $f::<$L<LmsOtsSha256N32W2>>($($a),*),
            3 => $f::<$L<LmsOtsSha256N32W4>>($($a),*),
            4 => $f::<$L<LmsOtsSha256N32W8>>($($a),*),
            t => Err(anyhow!("LM-OTS の型 {t} には対応していません")),
        }
    };
}

macro_rules! by_param {
    ($p:expr, $f:ident, ($($a:expr),*)) => {
        match $p.lms_type {
            5 => by_ots!(LmsSha256M32H5, $p.ots_type, $f, ($($a),*)),
            6 => by_ots!(LmsSha256M32H10, $p.ots_type, $f, ($($a),*)),
            t => Err(anyhow!("LMS の型 {t} には対応していません")),
        }
    };
}

// ---------------------------------------------------------------------------
// 検証
// ---------------------------------------------------------------------------

/// 1 つの LMS の署名を検証する（RFC 8554 の算法 6a と 4b）。`pk` は LMS の公開鍵、`sig` は
/// [`split_lms_sig`] で切り出して型と q を確かめた署名。
fn lms_verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<()> {
    let p = parse_lms_public_key(pk)?;
    let id = &pk[8..8 + ID_LEN];
    let root = &pk[8 + ID_LEN..];
    let q = u32_at(sig, 0)?;
    let ots = &sig[4..4 + p.ots_sig_len()];
    let path = &sig[8 + p.ots_sig_len()..];
    let w = p.w();
    let c = &ots[4..4 + N];
    let y = &ots[4 + N..];
    // 算法 4b：Q = H(I ‖ u32str(q) ‖ D_MESG ‖ C ‖ message)、Q ‖ Cksm(Q) の係数から鎖を最後まで進める
    let mut ctx = digest::Context::new(&digest::SHA256);
    ctx.update(id);
    ctx.update(&q.to_be_bytes());
    ctx.update(&D_MESG);
    ctx.update(c);
    ctx.update(msg);
    let mut qc = ctx.finish().as_ref().to_vec();
    let max = (1u32 << w) - 1;
    let u = 8 * N / w as usize;
    let coef = |s: &[u8], i: usize| -> u32 {
        let per = 8 / w as usize;
        let byte = u32::from(s[i * w as usize / 8]);
        (byte >> (8 - (w as usize * (i % per) + w as usize))) & max
    };
    let sum: u32 = (0..u).map(|i| max - coef(&qc, i)).sum();
    let ls = [7u32, 6, 4, 0][(p.ots_type - 1) as usize];
    // チェックサムは 16 ビットに収まる（W1 で最大 256）
    qc.extend_from_slice(&u16::try_from(sum << ls)?.to_be_bytes());
    let mut kc = digest::Context::new(&digest::SHA256);
    kc.update(id);
    kc.update(&q.to_be_bytes());
    kc.update(&D_PBLC);
    for i in 0..p.p() {
        let mut tmp = y[i * N..(i + 1) * N].to_vec();
        // 鎖の番号 i は p 未満（最大 265）なので u16 に収まる
        let i16 = u16::try_from(i)?.to_be_bytes();
        for j in coef(&qc, i)..max {
            let mut h = digest::Context::new(&digest::SHA256);
            h.update(id);
            h.update(&q.to_be_bytes());
            h.update(&i16);
            // j は 2^W − 1 未満（最大 254）なので u8 に収まる
            h.update(&[u8::try_from(j)?]);
            h.update(&tmp);
            tmp = h.finish().as_ref().to_vec();
        }
        kc.update(&tmp);
    }
    let kc = kc.finish();
    // 算法 6a：葉から根まで認証の経路をたどる
    let mut node = (1u32 << p.height()) + q;
    let mut h = digest::Context::new(&digest::SHA256);
    h.update(id);
    h.update(&node.to_be_bytes());
    h.update(&D_LEAF);
    h.update(kc.as_ref());
    let mut tmp = h.finish().as_ref().to_vec();
    for sib in path.as_chunks::<N>().0 {
        let mut h = digest::Context::new(&digest::SHA256);
        h.update(id);
        h.update(&(node / 2).to_be_bytes());
        h.update(&D_INTR);
        if node % 2 == 1 {
            h.update(sib);
            h.update(&tmp);
        } else {
            h.update(&tmp);
            h.update(sib);
        }
        tmp = h.finish().as_ref().to_vec();
        node /= 2;
    }
    if tmp.as_slice() == root {
        Ok(())
    } else {
        bail!("署名の検証に失敗しました")
    }
}
/// 先頭の 1 つの LMS の署名を切り出す。型の番号が公開鍵（`p`）と合い、q が木の葉の数より小さいことを確かめる。
fn split_lms_sig(b: &[u8], p: LmsParam) -> Result<(&[u8], &[u8])> {
    let len = p.sig_len();
    ensure!(b.len() >= len, "HSS の署名が短すぎます");
    let q = u32_at(b, 0)?;
    ensure!(
        u64::from(q) < 1u64 << p.height(),
        "LMS の署名の葉の番号 q が木の大きさを超えています"
    );
    ensure!(
        u32_at(b, 4)? == p.ots_type,
        "LMS の署名の LM-OTS の型が公開鍵と違います"
    );
    ensure!(
        u32_at(b, 4 + p.ots_sig_len())? == p.lms_type,
        "LMS の署名の LMS の型が公開鍵と違います"
    );
    Ok(b.split_at(len))
}

/// HSS の署名を検証する（RFC 8554 6.3 節）。`pk` は HSS の公開鍵、`msg` は署名の対象の全体
/// （CMS では DER の署名属性。RFC 9708 5 章。前もってハッシュしない）。
///
/// # Errors
///
/// 公開鍵・署名の形式が不正なとき、層の数が公開鍵と署名で違うとき、または署名が合わないとき
pub fn verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> crate::Result<()> {
    crate::error::with(crate::ErrorKind::Signature, || {
        let hss = parse_public_key(pk)?;
        let nspk = u32_at(sig, 0)?;
        ensure!(
            nspk.checked_add(1) == Some(hss.levels),
            "HSS の署名の層の数が公開鍵と違います"
        );
        let mut key: &[u8] = &pk[4..];
        let mut rest = &sig[4..];
        for i in 0..=nspk {
            let p = parse_lms_public_key(key)?;
            let (s, r) = split_lms_sig(rest, p)?;
            if i == nspk {
                ensure!(r.is_empty(), "HSS の署名の後ろに余分なデータがあります");
                return lms_verify(key, msg, s);
            }
            ensure!(r.len() >= LMS_PUBLIC_KEY_LEN, "HSS の署名が短すぎます");
            let (next, r) = r.split_at(LMS_PUBLIC_KEY_LEN);
            // 下の層の公開鍵への上の層の署名
            lms_verify(key, next, s)?;
            key = next;
            rest = r;
        }
        unreachable!("層の最後で返している")
    })
}

// ---------------------------------------------------------------------------
// 鍵ファイル
// ---------------------------------------------------------------------------

/// HSS の秘密鍵（鍵ファイル）。いちばん上の層の I と種と、すべての層の型を持つ。
/// 状態（次に使う葉の番号）は持たない（[`HssSigner`] が別の状態ファイルに持つ）。
///
/// 鍵ファイルの形は pqctsa だけのもの（HSS の秘密鍵の標準の形はない）：PKCS#8（OneAsymmetricKey）の
/// algorithm は id-alg-hss-lms-hashsig、privateKey の中身は
/// u32 の層の数 L ‖ 層ごとに（u32 の LMS の型 ‖ u32 の LM-OTS の型） ‖ I（16 バイト） ‖ 種（32 バイト）。
pub struct HssPrivateKey {
    levels: Vec<LmsParam>,
    id: [u8; ID_LEN],
    seed: Zeroizing<[u8; N]>,
}

impl HssPrivateKey {
    /// 新しい鍵を作る（I と種は OS の乱数から取る）。
    ///
    /// # Errors
    ///
    /// - 層の数が 1〜8 でないとき、高さが鍵ファイルの上限を超えるとき
    /// - 乱数を取れないとき
    pub fn generate(levels: &[LmsParam]) -> crate::Result<Self> {
        crate::error::with(crate::ErrorKind::Config, || {
            check_key_file_levels(levels)?;
            let mut id = [0u8; ID_LEN];
            let mut seed = Zeroizing::new([0u8; N]);
            aws_lc_rs::rand::fill(&mut id).map_err(|_| anyhow!("乱数を取得できません"))?;
            aws_lc_rs::rand::fill(&mut *seed).map_err(|_| anyhow!("乱数を取得できません"))?;
            Ok(Self {
                levels: levels.to_vec(),
                id,
                seed,
            })
        })
    }

    /// 層の型（上の層から順に）
    pub fn levels(&self) -> &[LmsParam] {
        &self.levels
    }

    /// 署名できる回数の合計（2 の（高さの合計）乗）
    pub fn capacity(&self) -> u64 {
        1u64 << self.levels.iter().map(|p| p.height()).sum::<u32>()
    }

    /// HSS の公開鍵（いちばん上の層の木を計算するので、木の大きさに応じて時間がかかる）。
    ///
    /// # Errors
    ///
    /// 木を作れないとき
    pub fn public_key(&self) -> crate::Result<Vec<u8>> {
        crate::error::with(crate::ErrorKind::Config, || {
            let top = new_tree(self.levels[0], 0, &self.id, &self.seed)?;
            hss_public_key(self.levels.len(), &top.public())
        })
    }

    /// PKCS#8（DER）にする。
    ///
    /// # Errors
    ///
    /// DER に符号化できないとき
    pub fn to_pkcs8_der(&self) -> crate::Result<Zeroizing<Vec<u8>>> {
        crate::error::with(crate::ErrorKind::Config, || {
            use der::Encode;
            let mut raw =
                Zeroizing::new(Vec::with_capacity(4 + 8 * self.levels.len() + ID_LEN + N));
            raw.extend_from_slice(&u32::try_from(self.levels.len())?.to_be_bytes());
            for p in &self.levels {
                raw.extend_from_slice(&p.lms_type.to_be_bytes());
                raw.extend_from_slice(&p.ots_type.to_be_bytes());
            }
            raw.extend_from_slice(&self.id);
            raw.extend_from_slice(&*self.seed);
            let info = OneAsymmetricKey {
                version: 0,
                algorithm: Algorithm::HssLms.algorithm_identifier(),
                private_key: der::asn1::OctetString::new(raw.as_slice())?,
            };
            Ok(Zeroizing::new(info.to_der()?))
        })
    }

    /// PKCS#8（DER）から読む。
    ///
    /// # Errors
    ///
    /// PKCS#8 として読めない、HSS の鍵でない、または中身の形が不正なとき
    pub fn from_pkcs8_der(der_bytes: &[u8]) -> crate::Result<Self> {
        crate::error::with(crate::ErrorKind::Config, || {
            let (alg, raw) = crate::signer::pkcs8_private_key(der_bytes)?;
            ensure!(
                alg == Algorithm::HssLms.oid(),
                "秘密鍵のアルゴリズムが HSS/LMS ではありません"
            );
            let l = u32_at(&raw, 0)? as usize;
            ensure!(
                (1..=MAX_LEVELS).contains(&l),
                "HSS の秘密鍵の層の数が不正です"
            );
            ensure!(
                raw.len() == 4 + 8 * l + ID_LEN + N,
                "HSS の秘密鍵の長さが不正です"
            );
            let levels = (0..l)
                .map(|i| -> Result<LmsParam> {
                    Ok(LmsParam::new(
                        u32_at(&raw, 4 + 8 * i)?,
                        u32_at(&raw, 8 + 8 * i)?,
                    )?)
                })
                .collect::<Result<Vec<_>>>()?;
            check_key_file_levels(&levels)?;
            let at = 4 + 8 * l;
            let id: [u8; ID_LEN] = raw[at..at + ID_LEN].try_into()?;
            let mut seed = Zeroizing::new([0u8; N]);
            seed.copy_from_slice(&raw[at + ID_LEN..]);
            Ok(Self { levels, id, seed })
        })
    }
}

fn check_key_file_levels(levels: &[LmsParam]) -> Result<()> {
    ensure!(
        (1..=MAX_LEVELS).contains(&levels.len()),
        "HSS の層の数は 1〜{MAX_LEVELS} です"
    );
    if let Some(p) = levels.iter().find(|p| p.height() > MAX_KEY_FILE_HEIGHT) {
        bail!(
            "鍵ファイルでは 1 層の高さを {MAX_KEY_FILE_HEIGHT} までにしてください（{}。lms-signature が扱える木の高さは 5 と 10 だけ）。\
             大きな数が要るときは層を増やしてください（例：H10/W8,H10/W8,H10/W8）",
            p.name()
        );
    }
    ensure!(
        levels.iter().map(|p| p.height()).sum::<u32>() <= MAX_TOTAL_HEIGHT,
        "高さの合計は {MAX_TOTAL_HEIGHT} までです"
    );
    Ok(())
}

#[derive(der::Sequence)]
struct OneAsymmetricKey {
    version: u8,
    algorithm: spki::AlgorithmIdentifierOwned,
    private_key: der::asn1::OctetString,
}

fn hss_public_key(levels: usize, top: &[u8]) -> Result<Vec<u8>> {
    let mut pk = Vec::with_capacity(HSS_PUBLIC_KEY_LEN);
    // 層の数は 1〜8（読み込みで確かめている）
    pk.extend_from_slice(&u32::try_from(levels)?.to_be_bytes());
    pk.extend_from_slice(top);
    Ok(pk)
}

// ---------------------------------------------------------------------------
// 1 本の木（型を隠す）
// ---------------------------------------------------------------------------

/// 1 本の LMS の木の秘密鍵。葉は前から順にだけ使う。
trait Tree: Send {
    /// LMS の公開鍵（56 バイト）
    fn public(&self) -> Vec<u8>;
    /// 次に使う葉の番号
    fn q(&self) -> u32;
    /// 次の葉で署名する。`c` があればそれを乱数 C に使い、なければ OS の乱数を使う。
    fn sign(&mut self, c: Option<&[u8; N]>, msg: &[u8]) -> Result<Vec<u8>>;
}

struct Typed<M: LmsMode> {
    key: SigningKey<M>,
    param: LmsParam,
}

impl<M: LmsMode> Tree for Typed<M>
where
    SigningKey<M>: Send,
    Vec<u8>: From<lms_signature::lms::Signature<M>>,
{
    fn public(&self) -> Vec<u8> {
        let vk = self.key.public();
        let mut b = Vec::with_capacity(LMS_PUBLIC_KEY_LEN);
        b.extend_from_slice(&self.param.lms_type.to_be_bytes());
        b.extend_from_slice(&self.param.ots_type.to_be_bytes());
        b.extend_from_slice(vk.id());
        b.extend_from_slice(vk.k());
        b
    }
    fn q(&self) -> u32 {
        self.key.q()
    }
    fn sign(&mut self, c: Option<&[u8; N]>, msg: &[u8]) -> Result<Vec<u8>> {
        let sig = match c {
            Some(c) => self.key.try_sign_with_rng(&mut FixedRng(*c), msg),
            None => self.key.try_sign_with_rng(&mut OsRng, msg),
        }
        .map_err(|e| anyhow!("LMS の署名に失敗しました: {e}"))?;
        Ok(sig.into())
    }
}

fn new_typed<M: LmsMode + 'static>(
    param: LmsParam,
    q: u32,
    id: &[u8; ID_LEN],
    seed: &[u8; N],
) -> Result<Box<dyn Tree>>
where
    SigningKey<M>: Send,
    Vec<u8>: From<lms_signature::lms::Signature<M>>,
{
    // lms-signature の秘密鍵の形：u32 の型 ‖ u32 の LM-OTS の型 ‖ u32 の q ‖ I ‖ 種（読み込むと木全体を計算する）
    let mut b = Zeroizing::new(Vec::with_capacity(12 + ID_LEN + N));
    b.extend_from_slice(&param.lms_type.to_be_bytes());
    b.extend_from_slice(&param.ots_type.to_be_bytes());
    b.extend_from_slice(&q.to_be_bytes());
    b.extend_from_slice(id);
    b.extend_from_slice(seed);
    let key = SigningKey::<M>::try_from(b.as_slice())
        .map_err(|e| anyhow!("LMS の鍵を作れません: {e:?}"))?;
    Ok(Box::new(Typed { key, param }))
}

fn new_tree(param: LmsParam, q: u32, id: &[u8; ID_LEN], seed: &[u8; N]) -> Result<Box<dyn Tree>> {
    by_param!(param, new_typed, (param, q, id, seed))
}

/// H(I ‖ u32str(q) ‖ u16str(tag) ‖ u8str(0xff) ‖ SEED)（RFC 8554 付録 A と同じ形。tag で用途を分ける）
fn derive(id: &[u8; ID_LEN], seed: &[u8; N], q: u32, tag: u16) -> Zeroizing<[u8; N]> {
    let mut ctx = digest::Context::new(&digest::SHA256);
    ctx.update(id);
    ctx.update(&q.to_be_bytes());
    ctx.update(&tag.to_be_bytes());
    ctx.update(&[0xff]);
    ctx.update(seed);
    let mut out = Zeroizing::new([0u8; N]);
    out.copy_from_slice(ctx.finish().as_ref());
    out
}

/// 決めた値を 1 回だけ返す乱数（上の層の、下の層の公開鍵への署名の C に使う）
struct FixedRng([u8; N]);

impl rand_core::TryRng for FixedRng {
    type Error = RngError;
    fn try_next_u32(&mut self) -> Result<u32, RngError> {
        Err(RngError)
    }
    fn try_next_u64(&mut self) -> Result<u64, RngError> {
        Err(RngError)
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), RngError> {
        if dst.len() != N {
            return Err(RngError);
        }
        dst.copy_from_slice(&self.0);
        Ok(())
    }
}
impl rand_core::TryCryptoRng for FixedRng {}

/// OS の CSPRNG（aws-lc-rs 経由）
struct OsRng;

impl rand_core::TryRng for OsRng {
    type Error = RngError;
    fn try_next_u32(&mut self) -> Result<u32, RngError> {
        let mut b = [0u8; 4];
        self.try_fill_bytes(&mut b)?;
        Ok(u32::from_le_bytes(b))
    }
    fn try_next_u64(&mut self) -> Result<u64, RngError> {
        let mut b = [0u8; 8];
        self.try_fill_bytes(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), RngError> {
        aws_lc_rs::rand::fill(dst).map_err(|_| RngError)
    }
}
impl rand_core::TryCryptoRng for OsRng {}

/// 乱数を取れないとき
#[derive(Debug)]
struct RngError;

impl std::fmt::Display for RngError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("乱数を取得できません")
    }
}

impl std::error::Error for RngError {}

/// 鍵ファイルの HSS の鍵を作り、秘密鍵（PKCS#8 DER）を `key_out` に、状態ファイルを `state_out` に書き、
/// HSS の公開鍵を返す。どちらのファイルもすでにあれば上書きしない。
///
/// # Errors
///
/// - 層の指定が鍵ファイルで使えないとき
/// - 乱数を取れない、または木を作れないとき
/// - ファイルがすでにある、または書けないとき
pub fn generate_key_file(
    levels: &[LmsParam],
    key_out: &Path,
    state_out: &Path,
) -> crate::Result<Vec<u8>> {
    crate::error::with(crate::ErrorKind::Config, || {
        crate::hbs_state::ensure_new_files(key_out, state_out)?;
        let key = HssPrivateKey::generate(levels)?;
        let public = key.public_key()?;
        let der = key.to_pkcs8_der()?;
        crate::hbs_state::write_key_and_state(key_out, state_out, &der, &public, KIND)?;
        Ok(public)
    })
}

// ---------------------------------------------------------------------------
// 署名器
// ---------------------------------------------------------------------------

/// 1 つの層。いちばん上は鍵ファイルの I と種、下の層は上の層から作る。
struct Level {
    id: [u8; ID_LEN],
    seed: Zeroizing<[u8; N]>,
    tree: Box<dyn Tree>,
    /// 上の層での葉の番号（いちばん上は 0）
    index: u32,
    /// 上の層がこの層の公開鍵に付けた署名 ‖ この層の公開鍵（いちばん上は空）
    signed_public_key: Vec<u8>,
}

/// HSS の木の組（層ごとの木と、下の層の公開鍵への署名を覚えておく）。**低い水準の部品で、番号の管理はしない。**
///
/// # 呼び出し側の責任
///
/// - 同じ番号を二度渡さないこと。プロセスをまたいでも、番号を使う前に、使う番号の上限を停電に強い形で
///   保存しておくこと（鍵ファイルでは [`HssSigner`] の状態ファイル、疑似 HSM ではトークンのファイルが
///   これを行う）。この型が拒否するのは、同じ値の中で前に使った番号より小さい番号だけで、
///   作り直した値や別のプロセスで同じ番号を使うことは防げない。
/// - タイムスタンプの発行には、状態を保存する [`HssSigner`] を使う。この型を直接使うのは、
///   疑似 HSM のように自分で状態を保存する部品だけにする。
/// - 上の層が下の層の公開鍵に付ける署名は、この値の中でだけ覚えている。作り直すと、同じ下の層への署名を
///   もう一度計算する（C を決定的に作るので同じ署名になるが、SP 800-208 8.1 節の脚注 9 は、
///   同じ結果でも 1 回だけ計算するよう求めている。docs/lms-design.md 2 章）。
pub struct HssTrees {
    key: HssPrivateKey,
    levels: Vec<Level>,
}

struct Inner {
    trees: HssTrees,
    state: State,
}

/// 鍵ファイルの HSS の鍵で署名する部品。状態ファイルを開いている間、排他ロックを持つ。
pub struct HssSigner {
    public: Vec<u8>,
    inner: Mutex<Inner>,
}

impl HssSigner {
    /// 秘密鍵（PKCS#8 DER）と状態ファイルから作る。`reserve` は一度に予約する番号の数。
    /// 起動の時点で使う層の木をすべて計算するので、木の大きさに応じて時間がかかる。
    ///
    /// # Errors
    ///
    /// - 秘密鍵を読めないとき（[`HssPrivateKey::from_pkcs8_der`]）
    /// - 状態ファイルがない、壊れている、ほかのプロセスが使っている、またはこの鍵のものでないとき
    /// - 鍵を使い切っているとき
    pub fn open(pkcs8_der: &[u8], state_file: &Path, reserve: u64) -> crate::Result<Self> {
        crate::error::with(crate::ErrorKind::Config, || {
            let key = HssPrivateKey::from_pkcs8_der(pkcs8_der)?;
            let top = new_tree(key.levels[0], 0, &key.id, &key.seed)?;
            let public = hss_public_key(key.levels.len(), &top.public())?;
            let state = {
                use crate::error::KindExt;
                State::open(state_file, &public, reserve, key.capacity(), KIND)
                    .set_kind(crate::ErrorKind::Serial)?
            };
            ensure!(
                state.next < state.capacity,
                "LMS の鍵を使い切りました（{} 回）。新しい鍵と証明書に切り替えてください",
                state.capacity
            );
            Ok(Self {
                public,
                inner: Mutex::new(Inner {
                    trees: HssTrees::new(key),
                    state,
                }),
            })
        })
    }

    /// まだ使える回数
    pub fn remaining(&self) -> u64 {
        let g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        g.state.capacity - g.state.next
    }

    /// 層の型
    pub fn levels(&self) -> Vec<LmsParam> {
        let g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        g.trees.key.levels.clone()
    }
}

/// 番号 `c` を層ごとの葉の番号に分ける（上の層から）
fn split_index(levels: &[LmsParam], c: u64) -> Vec<u32> {
    let mut digits = vec![0u32; levels.len()];
    let mut rest = c;
    for (i, p) in levels.iter().enumerate().rev() {
        let h = p.height();
        // 1 層の高さは 25 以下なので u32 に収まる
        digits[i] = u32::try_from(rest & ((1u64 << h) - 1)).expect("1 層の高さは 25 以下");
        rest >>= h;
    }
    digits
}

impl HssTrees {
    /// 秘密鍵から作る（木は最初の署名のときに作る）
    pub fn new(key: HssPrivateKey) -> Self {
        Self {
            key,
            levels: Vec::new(),
        }
    }

    /// 秘密鍵
    pub fn key(&self) -> &HssPrivateKey {
        &self.key
    }

    /// 番号 `c`（0 から）の葉で署名する。署名の C（いちばん下の層）は OS の乱数から取る。
    ///
    /// # Errors
    ///
    /// - 番号が鍵の回数を超える、または前に使った番号より小さいとき
    /// - 木を作れない、または乱数を取れないとき
    pub fn sign_at(&mut self, c: u64, msg: &[u8]) -> crate::Result<Vec<u8>> {
        crate::error::with(crate::ErrorKind::Sign, || {
            ensure!(
                c < self.key.capacity(),
                "LMS の鍵を使い切りました（{} 回）",
                self.key.capacity()
            );
            let digits = split_index(&self.key.levels, c);
            self.prepare(&digits)?;
            let l = self.levels.len();
            let mut sig = Vec::new();
            sig.extend_from_slice(&u32::try_from(l - 1)?.to_be_bytes());
            for lv in &self.levels[1..] {
                sig.extend_from_slice(&lv.signed_public_key);
            }
            let bottom = self.levels[l - 1].tree.sign(None, msg)?;
            sig.extend_from_slice(&bottom);
            Ok(sig)
        })
    }

    /// 番号の層ごとの葉 `digits` に合わせて、層の木と、下の層の公開鍵への署名をそろえる。
    fn prepare(&mut self, digits: &[u32]) -> Result<()> {
        let l = self.key.levels.len();
        // 何層目から作り直すか：上の層の葉が変わった層から下
        let first = (1..l)
            .find(|&i| {
                self.levels
                    .get(i)
                    .is_none_or(|lv| lv.index != digits[i - 1])
            })
            .unwrap_or(l);
        if self.levels.is_empty() {
            let tree = new_tree(self.key.levels[0], digits[0], &self.key.id, &self.key.seed)?;
            self.levels.push(Level {
                id: self.key.id,
                seed: self.key.seed.clone(),
                tree,
                index: 0,
                signed_public_key: Vec::new(),
            });
        }
        self.levels.truncate(first);
        for i in first..l {
            let parent = &mut self.levels[i - 1];
            let q = digits[i - 1];
            // 葉は前から順にだけ使う（後ろに戻ることはない。飛んだときは木を作り直す）
            if parent.tree.q() != q {
                ensure!(
                    parent.tree.q() < q,
                    "LMS の葉の番号が戻りました（内部の誤り）"
                );
                parent.tree = new_tree(self.key.levels[i - 1], q, &parent.id, &parent.seed)?;
            }
            let id_full = derive(&parent.id, &parent.seed, q, TAG_CHILD_ID);
            let mut id = [0u8; ID_LEN];
            id.copy_from_slice(&id_full[..ID_LEN]);
            let seed = derive(&parent.id, &parent.seed, q, TAG_CHILD_SEED);
            let c = derive(&parent.id, &parent.seed, q, TAG_CHILD_C);
            let tree = new_tree(self.key.levels[i], digits[i], &id, &seed)?;
            let public = tree.public();
            let mut signed = parent.tree.sign(Some(&c), &public)?;
            signed.extend_from_slice(&public);
            self.levels.push(Level {
                id,
                seed,
                tree,
                index: q,
                signed_public_key: signed,
            });
        }
        let bottom = &mut self.levels[l - 1];
        let q = digits[l - 1];
        if bottom.tree.q() != q {
            ensure!(
                bottom.tree.q() < q,
                "LMS の葉の番号が戻りました（内部の誤り）"
            );
            bottom.tree = new_tree(self.key.levels[l - 1], q, &bottom.id, &bottom.seed)?;
        }
        Ok(())
    }
}

impl Inner {
    fn sign(&mut self, msg: &[u8]) -> Result<Vec<u8>> {
        let c = self.state.allocate()?;
        Ok(self.trees.sign_at(c, msg)?)
    }
}

impl TokenSigner for HssSigner {
    fn algorithm(&self) -> Algorithm {
        Algorithm::HssLms
    }
    fn public_key(&self) -> Vec<u8> {
        self.public.clone()
    }
    fn sign(&self, msg: &[u8]) -> crate::Result<Vec<u8>> {
        crate::error::with(crate::ErrorKind::Sign, || {
            let sig = self
                .inner
                .lock()
                .map_err(|_| anyhow!("LMS の署名器が前の失敗で使えなくなっています"))?
                .sign(msg)?;
            // 公開鍵で検証してから使う
            verify(&self.public, msg, &sig)
                .context("自己検証に失敗しました（署名を破棄します）")?;
            Ok(sig)
        })
    }
}

/// HSS の公開鍵の SubjectPublicKeyInfo（DER）。subjectPublicKey は公開鍵のバイト列そのもの
/// （OCTET STRING で包まない。RFC 9802 5 章）、parameters は省く。
///
/// # Errors
///
/// 公開鍵の形が不正、または DER に符号化できないとき
pub fn spki_der(public_key: &[u8]) -> crate::Result<Vec<u8>> {
    crate::error::with(crate::ErrorKind::Config, || {
        use der::Encode;
        parse_public_key(public_key)?;
        Ok(spki::SubjectPublicKeyInfoOwned {
            algorithm: Algorithm::HssLms.algorithm_identifier(),
            subject_public_key: der::asn1::BitString::from_bytes(public_key)?,
        }
        .to_der()?)
    })
}

/// 公開鍵の説明（`H15/W8 を 2 層` など、表示に使う）
///
/// # Errors
///
/// 公開鍵の形が不正なとき
pub fn describe_public_key(pk: &[u8]) -> crate::Result<String> {
    crate::error::with(crate::ErrorKind::Format, || {
        let k = parse_public_key(pk)?;
        let mut s = String::new();
        write!(s, "HSS {} 層、いちばん上 {}", k.levels, k.top.name())?;
        Ok(s)
    })
}

#[cfg(test)]
mod tests {
    use std::{fs, path::PathBuf};

    use super::*;

    fn tmpdir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("pqctsa-lms-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    /// RFC 8554 付録 F の試験ベクタ（testdata/rfc/rfc8554-test-cases.txt）
    fn rfc8554(name: &str) -> Vec<u8> {
        let text = include_str!("../testdata/rfc/rfc8554-test-cases.txt");
        let line = text
            .lines()
            .find_map(|l| l.strip_prefix(name)?.strip_prefix(' '))
            .unwrap_or_else(|| panic!("{name} がありません"));
        hex::decode(line.replace('|', "")).unwrap()
    }

    /// 付録 F の 2 つの試験ケースの署名を検証できる。1 ビット変えたもの、別のメッセージは拒否する
    #[test]
    fn rfc8554_test_cases_verify() {
        for tc in ["tc1", "tc2"] {
            let pk = rfc8554(&format!("{tc}_public_key"));
            let msg = rfc8554(&format!("{tc}_message"));
            let sig = rfc8554(&format!("{tc}_signature"));
            verify(&pk, &msg, &sig).unwrap_or_else(|e| panic!("{tc}: {e:#}"));
            for at in [0, 8, 50, sig.len() / 2, sig.len() - 1] {
                let mut bad = sig.clone();
                bad[at] ^= 1;
                assert!(
                    verify(&pk, &msg, &bad).is_err(),
                    "{tc}: {at} バイト目を変えた署名"
                );
            }
            let mut other = msg.clone();
            other[0] ^= 1;
            assert!(verify(&pk, &other, &sig).is_err(), "{tc}: 別のメッセージ");
            let mut long = sig.clone();
            long.push(0);
            assert!(
                verify(&pk, &msg, &long).is_err(),
                "{tc}: 末尾に余分なバイト"
            );
        }
    }

    /// 付録 F の試験ケース 2 は秘密鍵（層ごとの SEED と I、付録 A の手順）も載せている。
    /// その SEED と I から、鍵の生成（木の計算）と署名（C は試験ベクタの値）で、公開鍵と署名がそのまま再現できる
    #[test]
    fn rfc8554_test_case_2_is_reproduced() {
        let sk = rfc8554("tc2_private_key");
        let (top, second) = sk.split_at(N + ID_LEN);
        let key = |b: &[u8]| -> ([u8; ID_LEN], [u8; N]) {
            (b[N..].try_into().unwrap(), b[..N].try_into().unwrap())
        };
        let (id0, seed0) = key(top);
        let (id1, seed1) = key(second);
        let pk = rfc8554("tc2_public_key");
        let msg = rfc8554("tc2_message");
        let sig = rfc8554("tc2_signature");
        let p0 = LmsParam::parse("H10/W4").unwrap();
        let p1 = LmsParam::parse("H5/W8").unwrap();
        // 署名の並び：Nspk ‖ 上の層の署名 ‖ 2 層目の公開鍵 ‖ 2 層目の署名
        let (sig0, rest) = sig[4..].split_at(p0.sig_len());
        let (pub1, sig1) = rest.split_at(LMS_PUBLIC_KEY_LEN);
        let q_c = |s: &[u8]| -> (u32, [u8; N]) {
            (u32_at(s, 0).unwrap(), s[8..8 + N].try_into().unwrap())
        };

        // 上の層：公開鍵（HSS の公開鍵の L の後ろ）と、2 層目の公開鍵への署名
        let (q0, c0) = q_c(sig0);
        let mut t0 = new_tree(p0, q0, &id0, &seed0).unwrap();
        assert_eq!(t0.public(), pk[4..], "上の層の公開鍵");
        assert_eq!(hss_public_key(2, &t0.public()).unwrap(), pk, "HSS の公開鍵");
        assert_eq!(t0.sign(Some(&c0), pub1).unwrap(), sig0, "上の層の署名");

        // 2 層目：公開鍵と、メッセージへの署名
        let (q1, c1) = q_c(sig1);
        let mut t1 = new_tree(p1, q1, &id1, &seed1).unwrap();
        assert_eq!(t1.public(), pub1, "2 層目の公開鍵");
        assert_eq!(t1.sign(Some(&c1), &msg).unwrap(), sig1, "2 層目の署名");
    }

    #[test]
    fn param_names_and_sizes() {
        let p = LmsParam::parse("h25/w8").unwrap();
        assert_eq!((p.lms_type, p.ots_type, p.height(), p.w()), (9, 4, 25, 8));
        // RFC 8554：W8 の LM-OTS の署名は 1124 バイト、H25 の LMS の署名は 1124 + 8 + 25 × 32 = 1932
        assert_eq!(p.ots_sig_len(), 1124);
        assert_eq!(p.sig_len(), 1932);
        assert_eq!(LmsParam::parse("H5/W1").unwrap().ots_sig_len(), 8516);
        assert!(LmsParam::parse("H12/W8").is_err());
        assert!(LmsParam::parse("H15/W3").is_err());
        assert!(LmsParam::parse("15/8").is_err());
        let ls = parse_levels("H15/W8,H10/W4").unwrap();
        assert_eq!(levels_name(&ls), "H15/W8,H10/W4");
        assert!(parse_levels("").is_err());
    }

    #[test]
    fn index_split() {
        let ls = parse_levels("H5/W8,H10/W8").unwrap();
        assert_eq!(split_index(&ls, 0), vec![0, 0]);
        assert_eq!(split_index(&ls, 1023), vec![0, 1023]);
        assert_eq!(split_index(&ls, 1024), vec![1, 0]);
        assert_eq!(split_index(&ls, 3 * 1024 + 7), vec![3, 7]);
    }

    /// 鍵ファイルの形の往復と、高さの上限
    #[test]
    fn key_file_roundtrip_and_limits() {
        let ls = parse_levels("H5/W8,H5/W4").unwrap();
        let k = HssPrivateKey::generate(&ls).unwrap();
        let der = k.to_pkcs8_der().unwrap();
        let k2 = HssPrivateKey::from_pkcs8_der(&der).unwrap();
        assert_eq!(k2.levels(), ls.as_slice());
        assert_eq!(k.public_key().unwrap(), k2.public_key().unwrap());
        assert_eq!(k.capacity(), 1024);
        assert!(HssPrivateKey::generate(&parse_levels("H25/W8").unwrap()).is_err());
    }

    /// 2 層で層の境目を越えて署名し、すべて検証できる。再起動しても葉を使い回さない（予約の分は飛ばす）
    #[test]
    fn sign_verify_across_levels_and_restart() {
        let d = tmpdir("sign");
        let (key, state) = (d.join("k.p8"), d.join("state.toml"));
        let ls = parse_levels("H5/W8,H5/W8").unwrap();
        let public = generate_key_file(&ls, &key, &state).unwrap();
        let der = fs::read(&key).unwrap();
        let mut used = std::collections::HashSet::new();
        {
            let s = HssSigner::open(&der, &state, 3).unwrap();
            assert_eq!(s.public_key(), public);
            // 1 本の下の木は 32 回。40 回署名して層の境目を越える
            for i in 0..40u32 {
                let msg = i.to_be_bytes();
                let sig = s.sign(&msg).unwrap();
                verify(&public, &msg, &sig).unwrap();
                assert!(verify(&public, b"other", &sig).is_err());
                // 層ごとの葉の番号（上の層の q と下の層の q）の組は、使い回さない
                let top_q = u32_at(&sig, 4).unwrap();
                let bottom_q = u32_at(&sig, 4 + ls[0].sig_len() + LMS_PUBLIC_KEY_LEN).unwrap();
                assert!(used.insert((top_q, bottom_q)), "葉を使い回しました");
            }
            assert_eq!(s.remaining(), 1024 - 40);
        }
        // 開き直すと、予約の次から使う（40 回使い、予約は 3 ずつなので 42 から）
        let s = HssSigner::open(&der, &state, 3).unwrap();
        assert_eq!(s.remaining(), 1024 - 42);
        let sig = s.sign(b"after restart").unwrap();
        verify(&public, b"after restart", &sig).unwrap();
        let top_q = u32_at(&sig, 4).unwrap();
        let bottom_q = u32_at(&sig, 4 + ls[0].sig_len() + LMS_PUBLIC_KEY_LEN).unwrap();
        assert_eq!((top_q, bottom_q), (1, 10));
        // 同時に 2 つは開けない
        let e = HssSigner::open(&der, &state, 3).err().unwrap();
        assert!(e.to_string().contains("ほかのプロセス"), "{e}");
        drop(s);
        // 別の鍵の状態ファイルは使えない
        let (key2, state2) = (d.join("k2.p8"), d.join("state2.toml"));
        generate_key_file(&ls, &key2, &state2).unwrap();
        let e = HssSigner::open(&fs::read(&key2).unwrap(), &state, 3)
            .err()
            .unwrap();
        assert!(
            format!("{e:#}").contains("この鍵のものではありません"),
            "{e:#}"
        );
        // 上書きしない
        assert!(generate_key_file(&ls, &key, &d.join("s3.toml")).is_err());
        assert!(generate_key_file(&ls, &d.join("k3.p8"), &state).is_err());
    }

    /// 使い切ったら署名しない
    #[test]
    fn exhausted_key_is_refused() {
        let d = tmpdir("exhaust");
        let (key, state) = (d.join("k.p8"), d.join("state.toml"));
        let ls = parse_levels("H5/W8").unwrap();
        let public = generate_key_file(&ls, &key, &state).unwrap();
        let der = fs::read(&key).unwrap();
        let s = HssSigner::open(&der, &state, 10).unwrap();
        for i in 0..32u32 {
            let sig = s.sign(&i.to_be_bytes()).unwrap();
            verify(&public, &i.to_be_bytes(), &sig).unwrap();
        }
        let e = s.sign(b"one more").unwrap_err();
        assert!(e.to_string().contains("使い切りました"), "{e}");
        drop(s);
        assert!(HssSigner::open(&der, &state, 10).is_err());
    }

    /// 鍵ファイルで使える 8 種（H5・H10 × W1・W2・W4・W8）で署名し、この中の検証で確かめる。
    /// 署名の長さは RFC 8554 の式（[`LmsParam::sig_len`]）どおり
    #[test]
    fn every_key_file_parameter_signs_and_verifies() {
        let d = tmpdir("every");
        for (i, name) in [
            "H5/W1", "H5/W2", "H5/W4", "H5/W8", "H10/W1", "H10/W2", "H10/W4", "H10/W8",
        ]
        .iter()
        .enumerate()
        {
            let ls = parse_levels(name).unwrap();
            let (key, state) = (d.join(format!("k{i}.p8")), d.join(format!("s{i}.toml")));
            let public = generate_key_file(&ls, &key, &state).unwrap();
            let s = HssSigner::open(&fs::read(&key).unwrap(), &state, 1).unwrap();
            let sig = s.sign(b"message").unwrap();
            assert_eq!(sig.len(), 4 + ls[0].sig_len(), "{name}");
            verify(&public, b"message", &sig).unwrap();
            let mut bad = sig.clone();
            bad[40] ^= 1;
            assert!(verify(&public, b"message", &bad).is_err(), "{name}");
        }
    }

    /// 型の番号・名前・層の数の誤りを拒否する
    #[test]
    fn bad_params_are_refused() {
        assert!(LmsParam::new(4, 4).is_err());
        assert!(LmsParam::new(10, 4).is_err());
        assert!(LmsParam::new(5, 0).is_err());
        assert!(LmsParam::new(5, 5).is_err());
        for bad in ["Hx/W8", "H5/Wx", "5/W8", "H5/8", "H5", "H30/W8"] {
            assert!(LmsParam::parse(bad).is_err(), "{bad}");
        }
        assert_eq!(LmsParam::parse(" h20/w2 ").unwrap().name(), "H20/W2");
        assert!(parse_levels(&["H5/W8"; MAX_LEVELS].join(",")).is_ok());
        let e = parse_levels(&["H5/W8"; MAX_LEVELS + 1].join(",")).unwrap_err();
        assert!(e.to_string().contains("層の数"), "{e}");
    }

    /// 公開鍵の長さ・層の数の誤りを拒否する。説明の文を作る
    #[test]
    fn public_key_checks_and_description() {
        let pk = rfc8554("tc1_public_key");
        let k = parse_public_key(&pk).unwrap();
        assert_eq!(
            describe_public_key(&pk).unwrap(),
            format!("HSS {} 層、いちばん上 {}", k.levels, k.top.name())
        );
        assert!(parse_public_key(&pk[..pk.len() - 1]).is_err());
        assert!(describe_public_key(&[]).is_err());
        for levels in [0u32, 9] {
            let mut bad = pk.clone();
            bad[..4].copy_from_slice(&levels.to_be_bytes());
            let e = parse_public_key(&bad).unwrap_err();
            assert!(e.to_string().contains("層の数"), "{e}");
        }
        // 型の番号が対応しない公開鍵
        let mut bad = pk.clone();
        bad[4..8].copy_from_slice(&3u32.to_be_bytes());
        assert!(parse_public_key(&bad).is_err());
        assert!(spki_der(&bad).is_err());
    }

    /// 署名の短さ、葉の番号 q、型の番号の食い違いを拒否する
    #[test]
    fn malformed_signatures_are_refused() {
        let pk = rfc8554("tc1_public_key");
        let msg = rfc8554("tc1_message");
        let sig = rfc8554("tc1_signature");
        let top = parse_public_key(&pk).unwrap().top;
        let check = |bad: &[u8], want: &str| {
            let e = verify(&pk, &msg, bad).unwrap_err();
            assert!(format!("{e:#}").contains(want), "{want}: {e:#}");
        };
        check(&sig[..3], "短すぎます");
        check(&sig[..100], "短すぎます");
        // いちばん上の層の q を木の大きさにする
        let mut bad = sig.clone();
        bad[4..8].copy_from_slice(&(1u32 << top.height()).to_be_bytes());
        check(&bad, "葉の番号 q");
        // いちばん上の層の署名の LMS の型を変える
        let at = 4 + top.ots_sig_len() + 4;
        let mut bad = sig.clone();
        bad[at..at + 4].copy_from_slice(
            &(if top.lms_type == 9 {
                5u32
            } else {
                top.lms_type + 1
            })
            .to_be_bytes(),
        );
        check(&bad, "LMS の型が公開鍵と違います");
        // 上の層の署名の後ろが、下の層の公開鍵に足りない
        check(&sig[..4 + top.sig_len() + 10], "短すぎます");
        // 後ろに余分なデータ
        let mut long = sig.clone();
        long.push(0);
        check(&long, "余分なデータ");
    }

    /// 鍵ファイルの中身（PKCS#8）の誤りを拒否する
    #[test]
    fn malformed_key_files_are_refused() {
        use der::Encode;
        let pkcs8 = |raw: &[u8]| {
            OneAsymmetricKey {
                version: 0,
                algorithm: Algorithm::HssLms.algorithm_identifier(),
                private_key: der::asn1::OctetString::new(raw).unwrap(),
            }
            .to_der()
            .unwrap()
        };
        let raw = |levels: &[(u32, u32)], extra: usize| {
            let mut b = u32::try_from(levels.len()).unwrap().to_be_bytes().to_vec();
            for (l, o) in levels {
                b.extend_from_slice(&l.to_be_bytes());
                b.extend_from_slice(&o.to_be_bytes());
            }
            b.resize(b.len() + ID_LEN + N + extra, 7);
            b
        };
        let check = |der: &[u8], want: &str| {
            let e = HssPrivateKey::from_pkcs8_der(der).err().unwrap();
            assert!(format!("{e:#}").contains(want), "{want}: {e:#}");
        };
        // 正しい形なら読める
        let k = HssPrivateKey::from_pkcs8_der(&pkcs8(&raw(&[(5, 4)], 0))).unwrap();
        assert_eq!(k.capacity(), 32);
        check(&pkcs8(&raw(&[], 0)), "層の数");
        let mut nine = raw(&[(5, 4); 8], 0);
        nine[..4].copy_from_slice(&9u32.to_be_bytes());
        check(&pkcs8(&nine), "層の数");
        check(&pkcs8(&raw(&[(5, 4)], 1)), "長さが不正");
        check(&pkcs8(&raw(&[(4, 4)], 0)), "LMS の型 4");
        check(&pkcs8(&raw(&[(7, 4)], 0)), "1 層の高さ");
        check(&pkcs8(&[0, 0]), "短すぎます");
        // 別の方式の鍵
        let mldsa = fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/testdata/pki/mldsa/tsa-44.p8"
        ))
        .unwrap();
        check(&mldsa, "HSS/LMS ではありません");
        // 鍵を作るときの層の数と高さの合計
        let h5 = LmsParam::parse("H5/W8").unwrap();
        assert!(HssPrivateKey::generate(&[h5; MAX_LEVELS + 1]).is_err());
        let h10 = LmsParam::parse("H10/W8").unwrap();
        let e = HssPrivateKey::generate(&[h10; 7]).err().unwrap();
        assert!(format!("{e:#}").contains("高さの合計"), "{e:#}");
    }

    /// 回数を超える番号、前に使った番号より小さい番号では署名しない
    #[test]
    fn sign_at_refuses_overflow_and_going_back() {
        let ls = parse_levels("H5/W8,H5/W8").unwrap();
        let key = HssPrivateKey::generate(&ls).unwrap();
        let public = key.public_key().unwrap();
        let mut t = HssTrees::new(key);
        assert_eq!(t.key().levels(), ls.as_slice());
        let e = t.sign_at(1024, b"m").unwrap_err();
        assert!(e.to_string().contains("使い切りました"), "{e}");
        // 下の層の中で戻る
        verify(&public, b"m", &t.sign_at(5, b"m").unwrap()).unwrap();
        let e = t.sign_at(3, b"m").unwrap_err();
        assert!(format!("{e:#}").contains("戻りました"), "{e:#}");
        // 上の層で戻る（上の層の葉 2 を使った後に 1 へ）
        let mut t = HssTrees::new(HssPrivateKey::generate(&ls).unwrap());
        t.sign_at(2 * 32, b"m").unwrap();
        let e = t.sign_at(32, b"m").unwrap_err();
        assert!(format!("{e:#}").contains("戻りました"), "{e:#}");
        // 先へ飛ぶのはよい（下の木を作り直す）
        let mut t = HssTrees::new(HssPrivateKey::generate(&ls).unwrap());
        t.sign_at(1, b"m").unwrap();
        t.sign_at(20, b"m").unwrap();
        t.sign_at(100, b"m").unwrap();
    }

    /// 署名器の層の型
    #[test]
    fn signer_reports_levels() {
        let d = tmpdir("levels");
        let (key, state) = (d.join("k.p8"), d.join("state.toml"));
        let ls = parse_levels("H5/W4").unwrap();
        generate_key_file(&ls, &key, &state).unwrap();
        let s = HssSigner::open(&fs::read(&key).unwrap(), &state, 1).unwrap();
        assert_eq!(s.levels(), ls);
        assert_eq!(s.algorithm(), Algorithm::HssLms);
    }

    /// 乱数の部品：決めた値は 32 バイトの要求にだけ返す。OS の乱数は u32・u64 も返す
    #[test]
    fn rng_helpers() {
        use rand_core::TryRng;
        let mut f = FixedRng([9; N]);
        assert!(f.try_next_u32().is_err());
        assert!(f.try_next_u64().is_err());
        assert!(f.try_fill_bytes(&mut [0u8; 16]).is_err());
        let mut b = [0u8; N];
        f.try_fill_bytes(&mut b).unwrap();
        assert_eq!(b, [9; N]);
        let mut o = OsRng;
        let (a, b) = (o.try_next_u64().unwrap(), o.try_next_u64().unwrap());
        assert_ne!(a, b);
        o.try_next_u32().unwrap();
        assert_eq!(RngError.to_string(), "乱数を取得できません");
    }
}
