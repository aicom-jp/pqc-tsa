//! 検証で署名者の証明書を信頼点に結びつける。
//!
//! - 信頼点を指定しなければ、署名が正しくても `trusted` は false で警告を出す
//! - `trust_anchors`：チェーンを作って確かめる。別の信頼点では拒否する。中間 CA がトークンにも指定にもなければ拒否する
//! - `extra_cert`（`--cert`）：署名者がその証明書でなければ拒否する。トークンの中の証明書が違っていても拒否する
//! - 同じアルゴリズムの別の鍵で署名し直したトークン、署名属性が DER の順に並んでいないトークンを拒否する
//! - 証明書の有効期間と EKU の確認
mod common;

use std::fs;

use common::{POLICIES, issue, pki, resplice, setup, signed_attrs_and_signature};
use der::Decode;
use pqctsa::{
    signer::load_signer,
    tsa::{check_timestamping_eku, check_validity},
    verify::{self, VerifyOptions},
};
use x509_cert::Certificate;

fn cert(f: &str) -> Certificate {
    Certificate::from_der(&fs::read(pki(f)).unwrap()).unwrap()
}

fn anchors(root: &str) -> VerifyOptions {
    VerifyOptions {
        trust_anchors: vec![cert(root)],
        ..Default::default()
    }
}

/// ML-DSA-65 のトークン（certReq あり。トークンに TSA 証明書と中間 CA が入る）
fn token(name: &str) -> Vec<u8> {
    let mut tsa = setup(name);
    issue(&mut tsa, POLICIES[0].0)
}

#[test]
fn without_anchor_is_not_trusted() {
    let v = verify::verify_response(&token("tr-none"), None).unwrap();
    assert!(!v.trusted);
    assert!(
        v.warnings.iter().any(|w| w.contains("信頼点")),
        "{:?}",
        v.warnings
    );
}

#[test]
fn chain_to_anchor() {
    let resp = token("tr-anchor");
    // この設定のトークンには TSA 証明書だけが入るので、中間 CA がなければチェーンを作れない
    let e = verify::verify_response_with(&resp, None, &anchors("mldsa/root.der")).unwrap_err();
    assert!(format!("{e:#}").contains("見つかりません"), "{e:#}");
    let opts = VerifyOptions {
        intermediates: vec![cert("mldsa/inter.der")],
        ..anchors("mldsa/root.der")
    };
    let v = verify::verify_response_with(&resp, None, &opts).unwrap();
    assert!(v.trusted);
    assert!(v.warnings.is_empty(), "{:?}", v.warnings);
    // 中間 CA を信頼点にしてもよい
    let v = verify::verify_response_with(&resp, None, &anchors("mldsa/inter.der")).unwrap();
    assert!(v.trusted);
    // 別の信頼点では拒否する
    let e = verify::verify_response_with(&resp, None, &anchors("slhdsa/root.der")).unwrap_err();
    assert!(format!("{e:#}").contains("信頼点まで"), "{e:#}");
}

#[test]
fn pinned_certificate() {
    let resp = token("tr-pin");
    let v = verify::verify_response(&resp, Some(&cert("mldsa/tsa-65.der"))).unwrap();
    assert!(v.trusted);
    let e = verify::verify_response(&resp, Some(&cert("mldsa/tsa-87.der"))).unwrap_err();
    assert!(format!("{e:#}").contains("指定した証明書"), "{e:#}");
    // トークンの中の TSA 証明書を（発行者名と通番はそのままに）別のものにすると、--cert より優先しない
    let real = fs::read(pki("mldsa/tsa-65.der")).unwrap();
    let mut fake = real.clone();
    let n = fake.len();
    fake[n - 1] ^= 1;
    let bad = common::replace_once(&resp, &real, &fake);
    let e = verify::verify_response(&bad, Some(&cert("mldsa/tsa-65.der"))).unwrap_err();
    assert!(format!("{e:#}").contains("異なります"), "{e:#}");
}

/// 同じアルゴリズム（ML-DSA-65）の別の鍵で署名し直したトークンは、署名の検証で拒否する
#[test]
fn other_key_of_same_algorithm_is_rejected() {
    use aws_lc_rs::signature::{ML_DSA_65_SIGNING, PqdsaKeyPair};
    let resp = token("tr-otherkey");
    let other = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).unwrap();
    let (attrs, _) = signed_attrs_and_signature(&resp);
    let bad = resplice(&resp, &attrs, |m| {
        let mut s = vec![0u8; ML_DSA_65_SIGNING.signature_len()];
        let n = other.sign(m, &mut s).unwrap();
        s.truncate(n);
        s
    });
    let e = verify::verify_response(&bad, None).unwrap_err();
    assert!(format!("{e:#}").contains("署名の検証に失敗"), "{e:#}");
    // 元の鍵で同じように署名し直したものは通る（差し替えの手順が正しいことの確認）
    let key = load_signer(
        pqctsa::signer::Algorithm::MlDsa65,
        &fs::read(pki(POLICIES[0].2)).unwrap(),
    )
    .unwrap();
    let good = resplice(&resp, &attrs, |m| key.sign(m).unwrap());
    verify::verify_response(&good, None).unwrap();
}

/// 署名属性を DER の順でなく並べ、その並びのまま署名したトークンは拒否する（RFC 5652 §5.3）
#[test]
fn unsorted_signed_attributes_are_rejected() {
    let resp = token("tr-unsorted");
    let (attrs, _) = signed_attrs_and_signature(&resp);
    // [0] の中の属性（それぞれ SEQUENCE、短い長さか 0x81/0x82 の長さ）を逆順に並べ直す
    let hl = if attrs[1] < 0x80 {
        2
    } else {
        2 + (attrs[1] & 0x7f) as usize
    };
    let mut items = vec![];
    let mut rest = &attrs[hl..];
    while !rest.is_empty() {
        let (len, h) = match rest[1] {
            l if l < 0x80 => (l as usize, 2),
            0x81 => (rest[2] as usize, 3),
            0x82 => (((rest[2] as usize) << 8) | rest[3] as usize, 4),
            _ => unreachable!(),
        };
        items.push(&rest[..h + len]);
        rest = &rest[h + len..];
    }
    assert!(items.len() >= 3);
    let mut unsorted = attrs[..hl].to_vec();
    for it in items.iter().rev() {
        unsorted.extend_from_slice(it);
    }
    let key = load_signer(
        pqctsa::signer::Algorithm::MlDsa65,
        &fs::read(pki(POLICIES[0].2)).unwrap(),
    )
    .unwrap();
    let bad = resplice(&resp, &unsorted, |m| key.sign(m).unwrap());
    let e = verify::verify_response(&bad, None).unwrap_err();
    assert!(format!("{e:#}").contains("DER の順"), "{e:#}");
}

#[test]
fn validity_and_eku_checks() {
    let root = cert("mldsa/root.der");
    check_validity(&root, time::OffsetDateTime::now_utc()).unwrap();
    let e = check_validity(&root, time::OffsetDateTime::UNIX_EPOCH).unwrap_err();
    assert!(format!("{e:#}").contains("より前"), "{e:#}");
    let far = time::OffsetDateTime::UNIX_EPOCH + time::Duration::days(365 * 200);
    let e = check_validity(&root, far).unwrap_err();
    assert!(format!("{e:#}").contains("過ぎて"), "{e:#}");
    check_timestamping_eku(&cert("mldsa/tsa-65.der")).unwrap();
    assert!(check_timestamping_eku(&cert("mldsa/inter.der")).is_err());
}

/// 鍵ファイルの公開鍵（PK.root）が秘密の部分と合っていない SLH-DSA の鍵では、署名を出さない
#[cfg(feature = "slh-dsa")]
#[test]
fn slh_dsa_key_with_wrong_public_root_is_refused() {
    let mut p8 = fs::read(pki("slhdsa/tsa-128s.p8")).unwrap();
    let n = p8.len();
    p8[n - 1] ^= 1; // 秘密鍵の最後のバイト＝PK.root の最後のバイト
    let s = load_signer(pqctsa::signer::Algorithm::SlhDsaSha2_128s, &p8).unwrap();
    let e = s.sign(b"x").unwrap_err();
    assert!(format!("{e:#}").contains("自己検査"), "{e:#}");
}
