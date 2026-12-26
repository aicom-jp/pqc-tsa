//! XMSS・XMSS^MT（RFC 8391・NIST SP 800-208。X.509 は RFC 9802）の署名の検証。鍵の生成と署名は `sign`（`xmss` 機能）。
//!
//! - OID は 2 つ（id-alg-xmss-hashsig と id-alg-xmssmt-hashsig。parameters なし）で、ハッシュ、n、
//!   木の高さ h、層の数 d は公開鍵の先頭の 4 バイト（RFC 8391 と SP 800-208 の番号）で決まる。
//! - 公開鍵と署名は RFC 8391 のバイト列のまま（RFC 9802 5 章）。メッセージは前もってハッシュせずに渡す（RFC 9802 7 章）。
//! - 対応するのは RFC 8391 と SP 800-208 のすべての組（XMSS 21 種、XMSS^MT 56 種。W = 16）。
//!   SP 800-208 が承認するのは、SHA-256（n = 32・24）と SHAKE256（n = 32・24）の組だけで、
//!   SHA-512 と SHAKE128 の組（RFC 8391 だけのもの）は承認していない。
//! - 検証（RFC 8391 の算法 6・8・13・14、XMSS^MT は 4.2.5 節）は、この中で書いた（外部のクレートは使わない）。
//!
//! CMS（タイムスタンプのトークン）での XMSS の使い方を決めた RFC はない。pqctsa は、RFC 9708（HSS/LMS）と同じく、
//! 署名属性をそのまま署名したものとして検証する。digestAlgorithm は決めない（出力が 32 バイト以上のものを受け入れる）。
//! 発行するときの digestAlgorithm は木のハッシュ（[`cms_digest`]）。決まっていないことの一覧は docs/xmss-design.md 7 章。
use anyhow::{Result, anyhow, bail, ensure};
use aws_lc_rs::digest;

#[cfg(feature = "xmss")]
mod sign;
#[cfg(feature = "xmss")]
pub use sign::{XmssPrivateKey, XmssSigner, XmssTrees, generate_key_file, spki_der};

/// W（Winternitz のパラメータ）。RFC 8391 と SP 800-208 の組はすべて 16
const W: u32 = 16;
/// len_2（チェックサムの桁の数）。W = 16 では n = 24・32・64 のどれでも 3
const LEN2: usize = 3;

/// 木のハッシュの関数
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TreeHash {
    /// SHA-256（n = 32 はそのまま、n = 24 は先頭の 24 バイト）
    Sha256,
    /// SHA-512（n = 64）
    Sha512,
    /// SHAKE128（n = 32）
    Shake128,
    /// SHAKE256（n = 24・32・64）
    Shake256,
}

/// ハッシュの組の並び（番号の割り当ての順。RFC 8391 の 4 つの後に SP 800-208 の 3 つ）
/// （ハッシュ、n、前に付ける値の長さ、名前のハッシュの部分、名前の末尾）
const FAMILIES: [(TreeHash, usize, usize, &str, &str); 7] = [
    (TreeHash::Sha256, 32, 32, "SHA2", "256"),
    (TreeHash::Sha512, 64, 64, "SHA2", "512"),
    (TreeHash::Shake128, 32, 32, "SHAKE", "256"),
    (TreeHash::Shake256, 64, 64, "SHAKE", "512"),
    // SP 800-208 5 章：n = 24 は前に付ける値を 4 バイトにする
    (TreeHash::Sha256, 24, 4, "SHA2", "192"),
    (TreeHash::Shake256, 32, 32, "SHAKE256", "256"),
    (TreeHash::Shake256, 24, 4, "SHAKE256", "192"),
];

/// XMSS の木の高さ（番号の割り当ての順）
const XMSS_HEIGHTS: [u32; 3] = [10, 16, 20];
/// XMSS^MT の（全体の高さ、層の数）（番号の割り当ての順）
const XMSSMT_SHAPES: [(u32, u32); 8] = [
    (20, 2),
    (20, 4),
    (40, 2),
    (40, 4),
    (40, 8),
    (60, 3),
    (60, 6),
    (60, 12),
];

/// XMSS・XMSS^MT のパラメータの組
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct XmssParam {
    /// 公開鍵の先頭の番号（XMSS と XMSS^MT で別の表）
    pub oid: u32,
    /// XMSS^MT か
    pub mt: bool,
    /// 木のハッシュ
    pub hash: TreeHash,
    /// ハッシュの出力の長さ（バイト）
    pub n: usize,
    /// 全体の木の高さ
    pub h: u32,
    /// 層の数（XMSS は 1）
    pub d: u32,
    pad: usize,
    family: usize,
}

impl XmssParam {
    /// 公開鍵の先頭の番号から求める。知らない番号は None
    pub fn from_oid(mt: bool, oid: u32) -> Option<Self> {
        let i = usize::try_from(oid.checked_sub(1)?).ok()?;
        let per = if mt {
            XMSSMT_SHAPES.len()
        } else {
            XMSS_HEIGHTS.len()
        };
        let (hash, n, pad, _, _) = *FAMILIES.get(i / per)?;
        let (h, d) = if mt {
            XMSSMT_SHAPES[i % per]
        } else {
            (XMSS_HEIGHTS[i % per], 1)
        };
        Some(Self {
            oid,
            mt,
            hash,
            n,
            h,
            d,
            pad,
            family: i / per,
        })
    }

    /// すべての組（XMSS の 21 種、XMSS^MT の 56 種）
    pub fn all(mt: bool) -> impl Iterator<Item = Self> {
        (1u32..).map_while(move |o| Self::from_oid(mt, o))
    }

    /// 名前（`XMSS-SHA2_10_256`、`XMSSMT-SHAKE256_40/8_192` など。RFC 8391 と SP 800-208 の書き方）
    pub fn name(&self) -> String {
        let (_, _, _, hash, bits) = FAMILIES[self.family];
        if self.mt {
            format!("XMSSMT-{hash}_{}/{}_{bits}", self.h, self.d)
        } else {
            format!("XMSS-{hash}_{}_{bits}", self.h)
        }
    }

    /// SP 800-208 が承認する組か（SHA-256 と SHAKE256 の n = 24・32）
    pub fn sp800_208_approved(&self) -> bool {
        self.family >= 4 || self.family == 0
    }

    fn len1(&self) -> usize {
        // 8n / log2(W)
        2 * self.n
    }

    fn len(&self) -> usize {
        self.len1() + LEN2
    }

    /// 1 層の木の高さ
    fn tree_height(&self) -> u32 {
        self.h / self.d
    }

    /// 署名の先頭の、葉の番号の長さ（XMSS は 4、XMSS^MT は ceil(h / 8)）
    pub fn idx_len(&self) -> usize {
        if self.mt {
            self.h.div_ceil(8) as usize
        } else {
            4
        }
    }

    /// 1 層分（WOTS+ の署名と認証パス）の長さ
    fn reduced_len(&self) -> usize {
        (self.len() + self.tree_height() as usize) * self.n
    }

    /// 公開鍵の長さ（番号 4 バイト ‖ root ‖ SEED）
    pub fn public_key_len(&self) -> usize {
        4 + 2 * self.n
    }

    /// 署名の長さ
    pub fn signature_len(&self) -> usize {
        self.idx_len() + self.n + self.d as usize * self.reduced_len()
    }

    /// 署名できる回数（2^h）
    pub fn capacity(&self) -> u128 {
        1u128 << self.h
    }

    /// 署名できる回数（2^h。h は 60 まで）
    pub fn capacity_u64(&self) -> u64 {
        1u64 << self.h
    }

    /// 名前（`XMSS-SHA2_10_256`、`XMSSMT-SHA2_20/2_256`。大文字小文字は区別しない）から求める
    pub fn from_name(name: &str) -> Option<Self> {
        Self::all(false)
            .chain(Self::all(true))
            .find(|p| p.name().eq_ignore_ascii_case(name))
    }

    /// toByte(x, pad) ‖ KEY ‖ M のハッシュの先頭 n バイト（RFC 8391 5.1 節、SP 800-208 5 章）
    fn hash(&self, x: u8, key: &[u8], m: &[&[u8]]) -> Node {
        let mut prefix = [0u8; MAX_N];
        prefix[self.pad - 1] = x;
        let prefix = &prefix[..self.pad];
        let mut out = [0u8; MAX_N];
        match self.hash {
            TreeHash::Sha256 | TreeHash::Sha512 => {
                let alg = if self.hash == TreeHash::Sha256 {
                    &digest::SHA256
                } else {
                    &digest::SHA512
                };
                let mut c = digest::Context::new(alg);
                c.update(prefix);
                c.update(key);
                for p in m {
                    c.update(p);
                }
                out[..self.n].copy_from_slice(&c.finish().as_ref()[..self.n]);
            }
            TreeHash::Shake128 => xof::<shake::Shake128>(prefix, key, m, &mut out[..self.n]),
            TreeHash::Shake256 => xof::<shake::Shake256>(prefix, key, m, &mut out[..self.n]),
        }
        out
    }

    fn prf(&self, seed: &[u8], adrs: &Adrs) -> Node {
        self.hash(3, seed, &[&adrs.0])
    }

    fn xor(&self, a: &[u8], b: &[u8]) -> Node {
        let mut out = [0u8; MAX_N];
        for (o, (x, y)) in out.iter_mut().zip(a.iter().zip(b)).take(self.n) {
            *o = x ^ y;
        }
        out
    }

    /// RAND_HASH（RFC 8391 算法 7）
    fn rand_hash(&self, left: &[u8], right: &[u8], seed: &[u8], adrs: &mut Adrs) -> Node {
        let n = self.n;
        adrs.set(7, 0);
        let key = self.prf(seed, adrs);
        adrs.set(7, 1);
        let bm0 = self.prf(seed, adrs);
        adrs.set(7, 2);
        let bm1 = self.prf(seed, adrs);
        self.hash(
            1,
            &key[..n],
            &[&self.xor(left, &bm0)[..n], &self.xor(right, &bm1)[..n]],
        )
    }

    /// chain（RFC 8391 算法 2）：x に F を steps 回かける（ハッシュの番号は start から）
    fn chain(&self, x: &mut Node, start: u32, steps: u32, seed: &[u8], adrs: &mut Adrs) {
        let n = self.n;
        for j in start..start + steps {
            adrs.set(6, j);
            adrs.set(7, 0);
            let key = self.prf(seed, adrs);
            adrs.set(7, 1);
            let bm = self.prf(seed, adrs);
            *x = self.hash(0, &key[..n], &[&self.xor(&x[..n], &bm)[..n]]);
        }
    }

    /// base_w（W = 16 は 4 ビットずつ、上位から）と、チェックサム（左に 4 ビットずらした 2 バイトの上位 3 桁）
    fn digits(&self, m: &[u8]) -> Vec<u32> {
        let mut digits: Vec<u32> = m[..self.n]
            .iter()
            .flat_map(|b| [u32::from(b >> 4), u32::from(b & 0x0f)])
            .collect();
        let csum: u32 = digits.iter().map(|d| W - 1 - d).sum::<u32>() << 4;
        digits.extend((0..LEN2).map(|i| (csum >> (12 - 4 * i)) & 0x0f));
        digits
    }

    /// WOTS+ の署名から公開鍵を求める（RFC 8391 算法 6）
    fn wots_pk_from_sig(&self, sig: &[u8], m: &[u8], seed: &[u8], adrs: &mut Adrs) -> Vec<Node> {
        sig.chunks_exact(self.n)
            .zip(self.digits(m))
            .zip(0u32..)
            .map(|((s, start), i)| {
                adrs.set(5, i);
                let mut tmp = [0u8; MAX_N];
                tmp[..self.n].copy_from_slice(s);
                self.chain(&mut tmp, start, W - 1 - start, seed, adrs);
                tmp
            })
            .collect()
    }

    /// L-tree（RFC 8391 算法 8）
    fn ltree(&self, mut pk: Vec<Node>, seed: &[u8], adrs: &mut Adrs) -> Node {
        let mut height = 0;
        adrs.set(5, height);
        while pk.len() > 1 {
            let half = pk.len() / 2;
            for (i, at) in (0u32..).zip(0..half) {
                adrs.set(6, i);
                pk[at] = self.rand_hash(&pk[2 * at], &pk[2 * at + 1], seed, adrs);
            }
            if pk.len() % 2 == 1 {
                pk[half] = pk[pk.len() - 1];
                pk.truncate(half + 1);
            } else {
                pk.truncate(half);
            }
            height += 1;
            adrs.set(5, height);
        }
        pk[0]
    }

    /// 1 層の署名から木の根を求める（RFC 8391 算法 13。adrs の層と木の番号は呼ぶ側が決める）
    fn root_from_sig(
        &self,
        idx: u32,
        reduced: &[u8],
        m: &[u8],
        seed: &[u8],
        adrs: &mut Adrs,
    ) -> Node {
        let (sig_ots, auth) = reduced.split_at(self.len() * self.n);
        adrs.set_type(0);
        adrs.set(4, idx);
        let pk_ots = self.wots_pk_from_sig(sig_ots, m, seed, adrs);
        adrs.set_type(1);
        adrs.set(4, idx);
        let mut node = self.ltree(pk_ots, seed, adrs);
        adrs.set_type(2);
        adrs.set(6, idx);
        for (k, a) in (0u32..).zip(auth.chunks_exact(self.n)) {
            adrs.set(5, k);
            let index = adrs.get(6);
            if (idx >> k) & 1 == 0 {
                adrs.set(6, index / 2);
                node = self.rand_hash(&node[..self.n], a, seed, adrs);
            } else {
                adrs.set(6, (index - 1) / 2);
                node = self.rand_hash(a, &node[..self.n], seed, adrs);
            }
        }
        node
    }
}

/// ハッシュの値。先頭の n バイト（24・32・64）を使う
type Node = [u8; MAX_N];
/// n のいちばん大きな値
const MAX_N: usize = 64;

/// ハッシュの中で使うアドレス（32 バイト、8 語。RFC 8391 2.5 節）
///
/// 語 0：層、語 1〜2：木の番号、語 3：種類（0 = OTS、1 = L-tree、2 = 木）、語 4〜7：種類ごとの値
#[derive(Clone, Copy)]
struct Adrs([u8; 32]);

impl Adrs {
    fn new(layer: u32, tree: u64) -> Self {
        let mut a = Self([0; 32]);
        a.set(0, layer);
        a.0[4..12].copy_from_slice(&tree.to_be_bytes());
        a
    }

    fn set(&mut self, word: usize, v: u32) {
        self.0[4 * word..4 * word + 4].copy_from_slice(&v.to_be_bytes());
    }

    fn get(&self, word: usize) -> u32 {
        u32::from_be_bytes(
            self.0[4 * word..4 * word + 4]
                .try_into()
                .unwrap_or_default(),
        )
    }

    /// 種類を変えたら、後ろの語は 0 にする（RFC 8391 2.5 節）
    fn set_type(&mut self, t: u32) {
        self.set(3, t);
        self.0[16..].fill(0);
    }
}

fn xof<H: Default + shake::Update + shake::ExtendableOutput>(
    prefix: &[u8],
    key: &[u8],
    m: &[&[u8]],
    out: &mut [u8],
) {
    let mut h = H::default();
    h.update(prefix);
    h.update(key);
    for p in m {
        h.update(p);
    }
    h.finalize_xof_into(out);
}

/// 公開鍵（RFC 8391 のバイト列）の組を求める
///
/// # Errors
///
/// 長さが足りないとき、知らない番号のとき、番号に対して長さが合わないとき
pub fn parse_public_key(mt: bool, pk: &[u8]) -> crate::Result<XmssParam> {
    crate::error::with(crate::ErrorKind::Format, || {
        let oid = u32::from_be_bytes(
            pk.get(..4)
                .ok_or_else(|| anyhow!("XMSS の公開鍵が短すぎます"))?
                .try_into()?,
        );
        let p = XmssParam::from_oid(mt, oid).ok_or_else(|| {
            anyhow!(
                "知らない {} の型です: 0x{oid:08x}",
                if mt { "XMSS^MT" } else { "XMSS" }
            )
        })?;
        ensure!(
            pk.len() == p.public_key_len(),
            "{} の公開鍵の長さが合いません（{} バイト、正しくは {}）",
            p.name(),
            pk.len(),
            p.public_key_len()
        );
        Ok(p)
    })
}

/// XMSS（`mt` が false）または XMSS^MT（true）の署名を検証する（RFC 8391 算法 14、4.2.5 節）
///
/// # Errors
///
/// 公開鍵や署名の形式が不正なとき、署名が合わないとき
pub fn verify(mt: bool, pk: &[u8], msg: &[u8], sig: &[u8]) -> crate::Result<()> {
    crate::error::with(crate::ErrorKind::Signature, || {
        verify_with(parse_public_key(mt, pk)?, pk, msg, sig)
    })
}

fn verify_with(p: XmssParam, pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<()> {
    let n = p.n;
    let (root, seed) = pk[4..].split_at(n);
    ensure!(
        sig.len() == p.signature_len(),
        "{} の署名の長さが合いません（{} バイト、正しくは {}）",
        p.name(),
        sig.len(),
        p.signature_len()
    );
    let (idx_bytes, rest) = sig.split_at(p.idx_len());
    let (r, mut rest) = rest.split_at(n);
    let idx = idx_bytes.iter().fold(0u64, |a, &b| (a << 8) | u64::from(b));
    ensure!(
        u128::from(idx) < p.capacity(),
        "{} の署名の番号が範囲の外です",
        p.name()
    );
    // H_msg(r ‖ root ‖ toByte(idx, n), M)
    let mut idx_n = vec![0u8; n];
    idx_n[n - 8..].copy_from_slice(&idx.to_be_bytes());
    let mut node = p.hash(2, &[r, root, &idx_n].concat(), &[msg]);

    let th = p.tree_height();
    let mask = (1u64 << th) - 1;
    let mut tree = idx;
    for layer in 0..p.d {
        let leaf = u32::try_from(tree & mask)?;
        tree >>= th;
        let (reduced, next) = rest.split_at(p.reduced_len());
        rest = next;
        let mut adrs = Adrs::new(layer, tree);
        node = p.root_from_sig(leaf, reduced, &node[..n], seed, &mut adrs);
    }
    if node[..n] != *root {
        bail!("署名の検証に失敗しました");
    }
    Ok(())
}

/// トークンの digestAlgorithm に使う、鍵の木のハッシュ（SHA-256・SHA-512・SHAKE128・SHAKE256）。
/// CMS での XMSS の使い方の規格はないので、RFC 9708（HSS/LMS）と同じく木のハッシュにする。
/// n = 24 の組（SHA-256 の先頭 24 バイト）も SHA-256 にする。SHAKE の出力の長さは CMS での長さ（256・512 ビット）
///
/// # Errors
///
/// 公開鍵の形式が不正なとき
pub fn cms_digest(mt: bool, pk: &[u8]) -> crate::Result<crate::signer::DigestAlg> {
    crate::error::with(crate::ErrorKind::Format, || {
        use crate::signer::DigestAlg;
        Ok(match parse_public_key(mt, pk)?.hash {
            TreeHash::Sha256 => DigestAlg::Sha256,
            TreeHash::Sha512 => DigestAlg::Sha512,
            TreeHash::Shake128 => DigestAlg::Shake128,
            TreeHash::Shake256 => DigestAlg::Shake256,
        })
    })
}

/// 公開鍵の説明（`XMSS-SHA2_10_256、2^10 回` など）
///
/// # Errors
///
/// 公開鍵の形式が不正なとき
pub fn describe_public_key(mt: bool, pk: &[u8]) -> crate::Result<String> {
    crate::error::with(crate::ErrorKind::Format, || {
        let p = parse_public_key(mt, pk)?;
        Ok(format!("{}、2^{} 回", p.name(), p.h))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Bouncy Castle 1.87 が作った鍵と署名（testdata/interop/bc-1.87-xmss-vectors.txt）を検証できる。
    /// 1 ビット変えた署名、別のメッセージ、長さの違う署名、XMSS と XMSS^MT の取り違えは拒否する
    #[test]
    fn bouncy_castle_vectors_verify() {
        let text = include_str!("../testdata/interop/bc-1.87-xmss-vectors.txt");
        let mut names = Vec::new();
        for line in text
            .lines()
            .filter(|l| !l.starts_with('#') && !l.is_empty())
        {
            let f: Vec<&str> = line.split(' ').collect();
            let (set, pk, msg, sig) = (
                f[0],
                hex::decode(f[1]).unwrap(),
                hex::decode(f[2]).unwrap(),
                hex::decode(f[3]).unwrap(),
            );
            let mt = set.starts_with("XMSSMT:");
            let p = parse_public_key(mt, &pk).unwrap();
            // BC の名前（XMSS:SHA2_10_256、XMSSMT:SHA2_20d2_256）と、公開鍵の番号から求めた名前が同じ
            let bc_name = set.replacen(':', "-", 1).replace('d', "/");
            assert_eq!(p.name(), bc_name, "{set}");
            if p.n == 24 {
                // BC 1.87 は n = 24 の組で、ハッシュの前に付ける値を n バイト（toByte(x, 24)）にしている。
                // SP 800-208 5 章は toByte(x, 4) と決めているので、pqctsa は BC の署名を拒否する。
                // 前に付ける値だけを 24 バイトにすれば検証できる（違いがそこだけであることの確かめ）
                assert!(
                    verify(mt, &pk, &msg, &sig).is_err(),
                    "{set}: SP 800-208 と違う"
                );
                verify_with(XmssParam { pad: 24, ..p }, &pk, &msg, &sig)
                    .unwrap_or_else(|e| panic!("{set}（前に 24 バイト）: {e:#}"));
                names.push(p.name());
                continue;
            }
            verify(mt, &pk, &msg, &sig).unwrap_or_else(|e| panic!("{set}: {e:#}"));
            for at in [0, 3, 40, sig.len() / 2, sig.len() - 1] {
                let mut bad = sig.clone();
                bad[at] ^= 1;
                assert!(verify(mt, &pk, &msg, &bad).is_err(), "{set}: {at} バイト目");
            }
            let mut other = msg.clone();
            other[0] ^= 1;
            assert!(
                verify(mt, &pk, &other, &sig).is_err(),
                "{set}: 別のメッセージ"
            );
            let mut long = sig.clone();
            long.push(0);
            assert!(verify(mt, &pk, &msg, &long).is_err(), "{set}: 長さ");
            assert!(verify(!mt, &pk, &msg, &sig).is_err(), "{set}: 取り違え");
            names.push(p.name());
        }
        // XMSS 8 つ、XMSS^MT 6 つ（testdata/interop/README.md）
        assert_eq!(names.len(), 14, "{names:?}");
    }

    #[test]
    fn param_names_and_sizes() {
        assert_eq!(XmssParam::all(false).count(), 21);
        assert_eq!(XmssParam::all(true).count(), 56);
        let p = XmssParam::from_oid(false, 1).unwrap();
        assert_eq!(p.name(), "XMSS-SHA2_10_256");
        // RFC 8391 の表：XMSS-SHA2_10_256 の署名は 2500 バイト、公開鍵は 68 バイト
        assert_eq!(p.signature_len(), 2500);
        assert_eq!(p.public_key_len(), 68);
        assert_eq!(
            XmssParam::from_oid(false, 0x15).unwrap().name(),
            "XMSS-SHAKE256_20_192"
        );
        let mt = XmssParam::from_oid(true, 1).unwrap();
        assert_eq!(mt.name(), "XMSSMT-SHA2_20/2_256");
        // RFC 8391 の表：XMSSMT-SHA2_20/2_256 の署名は 4963 バイト
        assert_eq!(mt.signature_len(), 4963);
        assert_eq!(
            XmssParam::from_oid(true, 0x38).unwrap().name(),
            "XMSSMT-SHAKE256_60/12_192"
        );
        assert!(XmssParam::from_oid(false, 0).is_none());
        assert!(XmssParam::from_oid(false, 0x16).is_none());
        assert!(XmssParam::from_oid(true, 0x39).is_none());
        let approved: Vec<_> = XmssParam::all(false)
            .filter(XmssParam::sp800_208_approved)
            .map(|p| p.name())
            .collect();
        assert_eq!(approved.len(), 12, "{approved:?}");
    }
}
