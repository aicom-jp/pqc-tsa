//! XMSS・XMSS^MT の鍵の生成と署名（`xmss` 機能）。鍵ファイルと、疑似 HSM（pqhsm）で使う。
//!
//! - WOTS+ の秘密鍵は SP 800-208 の算法 10'（7.2.1 節）のとおり、sk[j] = PRFkeygen(S_XMSS, SEED ‖ ADRS) で作る。
//! - 署名の r は SP 800-208 の算法 12' のとおり PRF(SK_PRF, toByte(idx, 32))、上の層は r を使わず下の木の根に直接署名する。
//! - **SP 800-208 6.2 節との違い**：SP 800-208 は、XMSS^MT のそれぞれの木（XMSS の鍵の組）ごとに別の乱数の S_XMSS を
//!   作るよう求めている。鍵ファイルでは 1 つの S_XMSS からすべての木の鍵を作る（ADRS の層と木の番号で分かれる。
//!   RFC 8391 の算法 15 と同じ形）。鍵ファイルの鍵は試験と評価のためのもので、本番の鍵は HSM で作る前提とする。
//! - 鍵ファイルの形は pqctsa だけのもの（XMSS の秘密鍵の標準の形はない）：PKCS#8 の algorithm は
//!   id-alg-xmss-hashsig か id-alg-xmssmt-hashsig、privateKey の中身は u32 の番号 ‖ S_XMSS ‖ SK_PRF ‖ SEED（各 n バイト）。
//! - 木は、使う層ごとに丸ごと計算してメモリに持つ（BDS などの省メモリの方法は使わない）。
//!   1 層の木の高さが 20 だと、計算に時間がかかり（測った値は docs/xmss-design.md）、メモリも 2^21 × n バイト要る。
//! - 署名したら、公開鍵で検証してから使う（自分で書いた署名の処理の誤りを、外に出さない）。
use std::{path::Path, sync::Mutex};

use anyhow::{Context, anyhow, ensure};
use zeroize::Zeroizing;

use super::{Adrs, MAX_N, Node, W, XmssParam, verify};
use crate::{
    hbs_state::{State, StateKind},
    signer::{Algorithm, TokenSigner},
};

const KIND: StateKind = StateKind {
    name: "XMSS",
    reserve_key: "xmss_reserve",
};

impl XmssParam {
    /// XMSS の鍵の `Algorithm`
    pub fn algorithm(&self) -> Algorithm {
        if self.mt {
            Algorithm::XmssMt
        } else {
            Algorithm::Xmss
        }
    }

    /// PRFkeygen(KEY, M)（SP 800-208 5 章。前に付ける値は 4）
    fn prf_keygen(&self, s: &[u8], seed: &[u8], adrs: &Adrs) -> Node {
        self.hash(4, s, &[seed, &adrs.0])
    }

    /// WOTS+ の秘密鍵の 1 つ（adrs は OTS の種類で、層・木・OTS の番号を決めたもの）
    fn wots_sk(&self, s: &[u8], seed: &[u8], adrs: &mut Adrs, j: u32) -> Node {
        adrs.set(5, j);
        adrs.set(6, 0);
        adrs.set(7, 0);
        self.prf_keygen(s, seed, adrs)
    }

    /// 葉（WOTS+ の公開鍵を L-tree で 1 つにしたもの）
    fn leaf(&self, s: &[u8], seed: &[u8], layer: u32, tree: u64, i: u32) -> Node {
        let mut adrs = Adrs::new(layer, tree);
        adrs.set_type(0);
        adrs.set(4, i);
        let pk = (0..u32::try_from(self.len()).unwrap_or(u32::MAX))
            .map(|j| {
                let mut x = self.wots_sk(s, seed, &mut adrs, j);
                self.chain(&mut x, 0, W - 1, seed, &mut adrs);
                x
            })
            .collect();
        let mut adrs = Adrs::new(layer, tree);
        adrs.set_type(1);
        adrs.set(4, i);
        self.ltree(pk, seed, &mut adrs)
    }

    /// WOTS+ で n バイトの値 m に署名する
    fn wots_sign(&self, s: &[u8], seed: &[u8], layer: u32, tree: u64, i: u32, m: &[u8]) -> Vec<u8> {
        let mut adrs = Adrs::new(layer, tree);
        adrs.set_type(0);
        adrs.set(4, i);
        let mut out = Vec::with_capacity(self.len() * self.n);
        for (j, d) in (0u32..).zip(self.digits(m)) {
            let mut x = self.wots_sk(s, seed, &mut adrs, j);
            self.chain(&mut x, 0, d, seed, &mut adrs);
            out.extend_from_slice(&x[..self.n]);
        }
        out
    }
}

/// 1 本の木の、すべての節（nodes[k] は高さ k の節。nodes[0] が葉、nodes[h'] が根）
struct Tree {
    index: u64,
    nodes: Vec<Vec<Node>>,
}

impl Tree {
    /// 層 `layer` の木 `tree` を計算する（葉はスレッドに分けて計算する）
    fn build(p: &XmssParam, s: &[u8], seed: &[u8], layer: u32, tree: u64) -> Self {
        let th = p.tree_height();
        let count = 1usize << th;
        let threads = std::thread::available_parallelism()
            .map_or(1, std::num::NonZero::get)
            .min(count);
        let chunk = count.div_ceil(threads);
        let mut leaves = vec![[0u8; MAX_N]; count];
        std::thread::scope(|sc| {
            for (c, part) in leaves.chunks_mut(chunk).enumerate() {
                sc.spawn(move || {
                    for (k, out) in part.iter_mut().enumerate() {
                        let i = u32::try_from(c * chunk + k).unwrap_or(u32::MAX);
                        *out = p.leaf(s, seed, layer, tree, i);
                    }
                });
            }
        });
        let mut nodes = vec![leaves];
        let mut adrs = Adrs::new(layer, tree);
        adrs.set_type(2);
        for k in 0..th {
            adrs.set(5, k);
            let below = &nodes[k as usize];
            let up: Vec<Node> = (0u32..)
                .zip(below.as_chunks::<2>().0)
                .map(|(i, pair)| {
                    adrs.set(6, i);
                    p.rand_hash(&pair[0][..p.n], &pair[1][..p.n], seed, &mut adrs)
                })
                .collect();
            nodes.push(up);
        }
        Self { index: tree, nodes }
    }

    fn root(&self) -> &Node {
        &self.nodes[self.nodes.len() - 1][0]
    }

    /// 葉 `leaf` の認証パス
    fn auth(&self, n: usize, leaf: u32) -> Vec<u8> {
        let mut out = Vec::with_capacity((self.nodes.len() - 1) * n);
        for (k, level) in self.nodes[..self.nodes.len() - 1].iter().enumerate() {
            out.extend_from_slice(&level[((leaf >> k) ^ 1) as usize][..n]);
        }
        out
    }
}

/// XMSS・XMSS^MT の秘密鍵（鍵ファイル）。状態（次に使う番号）は持たない。
pub struct XmssPrivateKey {
    param: XmssParam,
    s_xmss: Zeroizing<Node>,
    sk_prf: Zeroizing<Node>,
    seed: Node,
}

impl XmssPrivateKey {
    /// 新しい鍵を作る（S_XMSS・SK_PRF・SEED は OS の乱数から取る）
    ///
    /// # Errors
    ///
    /// 乱数を取れないとき
    pub fn generate(param: XmssParam) -> crate::Result<Self> {
        crate::error::with(crate::ErrorKind::Config, || {
            let mut k = Self {
                param,
                s_xmss: Zeroizing::new([0u8; MAX_N]),
                sk_prf: Zeroizing::new([0u8; MAX_N]),
                seed: [0u8; MAX_N],
            };
            let n = param.n;
            for b in [&mut k.s_xmss[..n], &mut k.sk_prf[..n], &mut k.seed[..n]] {
                aws_lc_rs::rand::fill(b).map_err(|_| anyhow!("乱数を取得できません"))?;
            }
            Ok(k)
        })
    }

    /// パラメータの組
    pub fn param(&self) -> XmssParam {
        self.param
    }

    /// PKCS#8（DER）にする
    ///
    /// # Errors
    ///
    /// DER に符号化できないとき
    pub fn to_pkcs8_der(&self) -> crate::Result<Zeroizing<Vec<u8>>> {
        crate::error::with(crate::ErrorKind::Config, || {
            use der::Encode;
            let n = self.param.n;
            let mut raw = Zeroizing::new(Vec::with_capacity(4 + 3 * n));
            raw.extend_from_slice(&self.param.oid.to_be_bytes());
            raw.extend_from_slice(&self.s_xmss[..n]);
            raw.extend_from_slice(&self.sk_prf[..n]);
            raw.extend_from_slice(&self.seed[..n]);
            let info = OneAsymmetricKey {
                version: 0,
                algorithm: self.param.algorithm().algorithm_identifier(),
                private_key: der::asn1::OctetString::new(raw.as_slice())?,
            };
            Ok(Zeroizing::new(info.to_der()?))
        })
    }

    /// PKCS#8（DER）から読む
    ///
    /// # Errors
    ///
    /// PKCS#8 として読めない、XMSS の鍵でない、または中身の形が不正なとき
    pub fn from_pkcs8_der(der_bytes: &[u8]) -> crate::Result<Self> {
        crate::error::with(crate::ErrorKind::Config, || {
            let (alg, raw) = crate::signer::pkcs8_private_key(der_bytes)?;
            let mt = if alg == Algorithm::Xmss.oid() {
                false
            } else if alg == Algorithm::XmssMt.oid() {
                true
            } else {
                anyhow::bail!("秘密鍵のアルゴリズムが XMSS・XMSS^MT ではありません");
            };
            let oid = u32::from_be_bytes(
                raw.get(..4)
                    .ok_or_else(|| anyhow!("XMSS の秘密鍵が短すぎます"))?
                    .try_into()?,
            );
            let param = XmssParam::from_oid(mt, oid)
                .ok_or_else(|| anyhow!("知らない XMSS の型です: 0x{oid:08x}"))?;
            let n = param.n;
            ensure!(raw.len() == 4 + 3 * n, "XMSS の秘密鍵の長さが不正です");
            let mut k = Self {
                param,
                s_xmss: Zeroizing::new([0u8; MAX_N]),
                sk_prf: Zeroizing::new([0u8; MAX_N]),
                seed: [0u8; MAX_N],
            };
            k.s_xmss[..n].copy_from_slice(&raw[4..4 + n]);
            k.sk_prf[..n].copy_from_slice(&raw[4 + n..4 + 2 * n]);
            k.seed[..n].copy_from_slice(&raw[4 + 2 * n..]);
            Ok(k)
        })
    }
}

#[derive(der::Sequence)]
struct OneAsymmetricKey {
    version: u8,
    algorithm: spki::AlgorithmIdentifierOwned,
    private_key: der::asn1::OctetString,
}

/// XMSS の木の組（層ごとの今の木と、下の層の根への署名を覚えておく）。**低い水準の部品で、番号の管理はしない。**
///
/// # 呼び出し側の責任
///
/// - 同じ番号を二度渡さないこと。プロセスをまたいでも、番号を使う前に、使う番号の上限を停電に強い形で
///   保存しておくこと（鍵ファイルでは [`XmssSigner`] の状態ファイル、疑似 HSM ではトークンのファイルが
///   これを行う）。[`XmssTrees::sign_at`] は番号が範囲の中にあることしか確かめない。
/// - タイムスタンプの発行には、状態を保存する [`XmssSigner`] を使う。この型を直接使うのは、
///   疑似 HSM のように自分で状態を保存する部品だけにする。
/// - XMSS^MT の上の層が下の層の根に付ける署名は、この値の中でだけ覚えている。作り直すと、同じ根への署名を
///   もう一度計算する（決定的なので同じ署名になるが、SP 800-208 8.1 節の脚注 9 は、同じ結果でも
///   1 回だけ計算するよう求めている。docs/xmss-design.md 7.3 節）。
pub struct XmssTrees {
    key: XmssPrivateKey,
    /// 層ごとの今の木（いちばん上は最初に計算する）
    trees: Vec<Option<Tree>>,
    /// 層 j（1 以上）が、層 j - 1 の木の根に付けた署名（WOTS+ の署名 ‖ 認証パス）と、その下の木の番号
    signed_roots: Vec<Option<(u64, Vec<u8>)>>,
    public: Vec<u8>,
}

impl XmssTrees {
    /// いちばん上の木を計算して作る（木の大きさに応じて時間がかかる）
    pub fn new(key: XmssPrivateKey) -> Self {
        let p = key.param;
        let d = p.d as usize;
        let top = Tree::build(&p, &key.s_xmss[..p.n], &key.seed[..p.n], p.d - 1, 0);
        let mut public = Vec::with_capacity(p.public_key_len());
        public.extend_from_slice(&p.oid.to_be_bytes());
        public.extend_from_slice(&top.root()[..p.n]);
        public.extend_from_slice(&key.seed[..p.n]);
        let mut trees: Vec<Option<Tree>> = (0..d).map(|_| None).collect();
        trees[d - 1] = Some(top);
        Self {
            key,
            trees,
            signed_roots: (0..d).map(|_| None).collect(),
            public,
        }
    }

    /// 公開鍵（RFC 8391 のバイト列：番号 ‖ root ‖ SEED）
    pub fn public_key(&self) -> &[u8] {
        &self.public
    }

    /// 秘密鍵
    pub fn key(&self) -> &XmssPrivateKey {
        &self.key
    }

    /// 番号 `idx` で署名する（RFC 8391 算法 16、XMSS^MT は 4.2.4 節。SP 800-208 算法 12'）
    ///
    /// # Errors
    ///
    /// 番号が範囲の外のとき
    pub fn sign_at(&mut self, idx: u64, msg: &[u8]) -> crate::Result<Vec<u8>> {
        crate::error::with(crate::ErrorKind::Sign, || {
            let p = self.key.param;
            let n = p.n;
            ensure!(idx < p.capacity_u64(), "XMSS の番号が範囲の外です");
            let th = p.tree_height();
            let mask = (1u64 << th) - 1;
            self.prepare(idx);
            let (s, seed) = (&self.key.s_xmss[..n], &self.key.seed[..n]);
            let root = &self.public[4..4 + n];

            // r = PRF(SK_PRF, toByte(idx, 32))、M' = H_msg(r ‖ root ‖ toByte(idx, n), M)
            let mut idx32 = [0u8; 32];
            idx32[24..].copy_from_slice(&idx.to_be_bytes());
            let r = p.hash(3, &self.key.sk_prf[..n], &[&idx32]);
            let mut idx_n = vec![0u8; n];
            idx_n[n - 8..].copy_from_slice(&idx.to_be_bytes());
            let m = p.hash(2, &[&r[..n], root, &idx_n].concat(), &[msg]);

            let mut sig = Vec::with_capacity(p.signature_len());
            sig.extend_from_slice(&idx.to_be_bytes()[8 - p.idx_len()..]);
            sig.extend_from_slice(&r[..n]);
            let leaf = u32::try_from(idx & mask)?;
            let bottom = self.trees[0].as_ref().context("木がありません")?;
            sig.extend(p.wots_sign(s, seed, 0, bottom.index, leaf, &m[..n]));
            sig.extend(bottom.auth(n, leaf));
            for signed in &self.signed_roots[1..] {
                sig.extend_from_slice(&signed.as_ref().context("署名がありません")?.1);
            }
            ensure!(
                sig.len() == p.signature_len(),
                "XMSS の署名の長さが合いません"
            );
            Ok(sig)
        })
    }

    /// 番号 `idx` に要る木と、下の層の根への署名を用意する
    fn prepare(&mut self, idx: u64) {
        let p = self.key.param;
        let n = p.n;
        let th = p.tree_height();
        let mask = (1u64 << th) - 1;
        let (s, seed) = (&self.key.s_xmss[..n], &self.key.seed[..n]);
        for (layer, slot) in (0u32..).zip(self.trees.iter_mut()) {
            let t = idx >> (th * (layer + 1));
            if slot.as_ref().is_none_or(|tr| tr.index != t) {
                *slot = Some(Tree::build(&p, s, seed, layer, t));
            }
        }
        for j in 1..p.d as usize {
            let lower = self.trees[j - 1].as_ref().map_or(0, |t| t.index);
            if self.signed_roots[j]
                .as_ref()
                .is_some_and(|(t, _)| *t == lower)
            {
                continue;
            }
            let (Some(below), Some(tree)) = (&self.trees[j - 1], &self.trees[j]) else {
                continue;
            };
            let leaf = u32::try_from(lower & mask).unwrap_or(0);
            let layer = u32::try_from(j).unwrap_or(0);
            let mut out = p.wots_sign(s, seed, layer, tree.index, leaf, &below.root()[..n]);
            out.extend(tree.auth(n, leaf));
            self.signed_roots[j] = Some((lower, out));
        }
    }
}

struct Inner {
    trees: XmssTrees,
    state: State,
}

/// 鍵ファイルの XMSS の鍵で署名する部品。状態ファイルを開いている間、排他ロックを持つ。
pub struct XmssSigner {
    algorithm: Algorithm,
    public: Vec<u8>,
    inner: Mutex<Inner>,
}

impl XmssSigner {
    /// 秘密鍵（PKCS#8 DER）と状態ファイルから作る。`reserve` は一度に予約する番号の数。
    /// 起動の時点でいちばん上の木を計算するので、木の大きさに応じて時間がかかる。
    ///
    /// # Errors
    ///
    /// - 秘密鍵を読めないとき
    /// - 状態ファイルがない、壊れている、ほかのプロセスが使っている、またはこの鍵のものでないとき
    /// - 鍵を使い切っているとき
    pub fn open(pkcs8_der: &[u8], state_file: &Path, reserve: u64) -> crate::Result<Self> {
        crate::error::with(crate::ErrorKind::Config, || {
            let key = XmssPrivateKey::from_pkcs8_der(pkcs8_der)?;
            let p = key.param;
            let trees = XmssTrees::new(key);
            let public = trees.public_key().to_vec();
            let state = {
                use crate::error::KindExt;
                State::open(state_file, &public, reserve, p.capacity_u64(), KIND)
                    .set_kind(crate::ErrorKind::Serial)?
            };
            ensure!(
                state.next < state.capacity,
                "XMSS の鍵を使い切りました（{} 回）。新しい鍵と証明書に切り替えてください",
                state.capacity
            );
            Ok(Self {
                algorithm: p.algorithm(),
                public,
                inner: Mutex::new(Inner { trees, state }),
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
}

impl TokenSigner for XmssSigner {
    fn algorithm(&self) -> Algorithm {
        self.algorithm
    }
    fn public_key(&self) -> Vec<u8> {
        self.public.clone()
    }
    fn sign(&self, msg: &[u8]) -> crate::Result<Vec<u8>> {
        crate::error::with(crate::ErrorKind::Sign, || {
            let sig = {
                let mut g = self
                    .inner
                    .lock()
                    .map_err(|_| anyhow!("XMSS の署名器が前の失敗で使えなくなっています"))?;
                let idx = g.state.allocate()?;
                g.trees.sign_at(idx, msg)?
            };
            // 公開鍵で検証してから使う
            verify(self.algorithm == Algorithm::XmssMt, &self.public, msg, &sig)
                .context("自己検証に失敗しました（署名を破棄します）")?;
            Ok(sig)
        })
    }
}

/// 鍵ファイルの XMSS の鍵を作り、秘密鍵（PKCS#8 DER）を `key_out` に、状態ファイルを `state_out` に書き、
/// 公開鍵を返す。どちらのファイルもすでにあれば上書きしない。
///
/// # Errors
///
/// - 乱数を取れないとき
/// - ファイルがすでにある、または書けないとき
pub fn generate_key_file(
    param: XmssParam,
    key_out: &Path,
    state_out: &Path,
) -> crate::Result<Vec<u8>> {
    crate::error::with(crate::ErrorKind::Config, || {
        crate::hbs_state::ensure_new_files(key_out, state_out)?;
        let key = XmssPrivateKey::generate(param)?;
        let der = key.to_pkcs8_der()?;
        let public = XmssTrees::new(key).public_key().to_vec();
        crate::hbs_state::write_key_and_state(key_out, state_out, &der, &public, KIND)?;
        Ok(public)
    })
}

/// XMSS・XMSS^MT の公開鍵の SubjectPublicKeyInfo（DER）。subjectPublicKey は公開鍵のバイト列そのもの
/// （RFC 9802 5 章）、parameters は省く。
///
/// # Errors
///
/// 公開鍵の形が不正、または DER に符号化できないとき
pub fn spki_der(mt: bool, public_key: &[u8]) -> crate::Result<Vec<u8>> {
    crate::error::with(crate::ErrorKind::Config, || {
        use der::Encode;
        let p = super::parse_public_key(mt, public_key)?;
        Ok(spki::SubjectPublicKeyInfoOwned {
            algorithm: p.algorithm().algorithm_identifier(),
            subject_public_key: der::asn1::BitString::from_bytes(public_key)?,
        }
        .to_der()?)
    })
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

    fn tmpdir(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("pqctsa-xmss-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    /// 7 つのハッシュの組それぞれで（XMSS は高さ 10、XMSS^MT は 1 層の高さ 5）、鍵を作って署名し、
    /// 検証できる。木をまたぐ番号（XMSS^MT の 31・32・33）と、最後の番号も確かめる
    #[test]
    fn sign_and_verify_every_hash_family() {
        let names = [
            "XMSS-SHA2_10_256",
            "XMSS-SHA2_10_512",
            "XMSS-SHAKE_10_256",
            "XMSS-SHAKE_10_512",
            "XMSS-SHA2_10_192",
            "XMSS-SHAKE256_10_256",
            "XMSS-SHAKE256_10_192",
            "XMSSMT-SHA2_20/4_256",
            "XMSSMT-SHAKE256_40/8_192",
        ];
        for name in names {
            let p = XmssParam::from_name(name).unwrap();
            let mut trees = XmssTrees::new(XmssPrivateKey::generate(p).unwrap());
            let pk = trees.public_key().to_vec();
            assert_eq!(pk.len(), p.public_key_len(), "{name}");
            let last = if p.mt { 40 } else { p.capacity_u64() - 1 };
            for idx in [0, 1, 31, 32, 33, last] {
                let msg = format!("{name} {idx}");
                let sig = trees.sign_at(idx, msg.as_bytes()).unwrap();
                verify(p.mt, &pk, msg.as_bytes(), &sig)
                    .unwrap_or_else(|e| panic!("{name} {idx}: {e:#}"));
                assert!(verify(p.mt, &pk, b"other", &sig).is_err(), "{name} {idx}");
            }
            assert!(trees.sign_at(p.capacity_u64(), b"x").is_err(), "{name}");
        }
    }

    /// 秘密鍵の PKCS#8 の往復、状態ファイルでの署名と再起動、使い切り、別の鍵の状態ファイルの拒否
    #[test]
    fn key_file_state_and_restart() {
        let d = tmpdir("state");
        let p = XmssParam::from_name("XMSSMT-SHA2_20/4_256").unwrap();
        let (key, state) = (d.join("k.p8"), d.join("k.state"));
        let public = generate_key_file(p, &key, &state).unwrap();
        assert!(generate_key_file(p, &key, &state).is_err(), "上書きしない");
        let der = fs::read(&key).unwrap();
        let k2 = XmssPrivateKey::from_pkcs8_der(&der).unwrap();
        assert_eq!(k2.to_pkcs8_der().unwrap().as_slice(), der.as_slice());

        let idx = |sig: &[u8]| sig[..3].iter().fold(0u64, |a, &b| (a << 8) | u64::from(b));
        let s = XmssSigner::open(&der, &state, 2).unwrap();
        assert_eq!(s.public_key(), public);
        let a = s.sign(b"one").unwrap();
        let b = s.sign(b"two").unwrap();
        assert_eq!((idx(&a), idx(&b)), (0, 1));
        // 同時に 2 つは開けない
        assert!(XmssSigner::open(&der, &state, 2).is_err());
        drop(s);
        // 再起動したら、予約した番号の次から（2 は予約済みで使ったとみなす）
        let s = XmssSigner::open(&der, &state, 2).unwrap();
        let c = s.sign(b"three").unwrap();
        assert_eq!(idx(&c), 2);
        drop(s);
        let s = XmssSigner::open(&der, &state, 2).unwrap();
        assert_eq!(idx(&s.sign(b"four").unwrap()), 4);
        assert_eq!(s.remaining(), (1 << 20) - 5);
        drop(s);

        // 別の鍵の状態ファイルは使わない
        let (key2, state2) = (d.join("k2.p8"), d.join("k2.state"));
        generate_key_file(p, &key2, &state2).unwrap();
        assert!(XmssSigner::open(&der, &state2, 2).is_err());
        // 状態ファイルがなければ開かない
        assert!(XmssSigner::open(&der, &d.join("none.state"), 2).is_err());
    }

    /// 使い切った鍵では署名しない（XMSS^MT-SHA2_20/2 の容量は大きいので、状態ファイルを直接進めて確かめる）
    #[test]
    fn exhausted_key_is_refused() {
        let d = tmpdir("exhausted");
        let p = XmssParam::from_name("XMSS-SHA2_10_256").unwrap();
        let (key, state) = (d.join("k.p8"), d.join("k.state"));
        generate_key_file(p, &key, &state).unwrap();
        let der = fs::read(&key).unwrap();
        let public = XmssPrivateKey::from_pkcs8_der(&der)
            .map(XmssTrees::new)
            .unwrap();
        crate::hbs_state::set_reserved_for_test(&state, public.public_key(), KIND, 1023);
        let s = XmssSigner::open(&der, &state, 10).unwrap();
        assert_eq!(s.remaining(), 1);
        s.sign(b"last").unwrap();
        assert!(s.sign(b"more").is_err());
        drop(s);
        assert!(XmssSigner::open(&der, &state, 10).is_err());
    }
}
