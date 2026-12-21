//! AWS-LC（external μ）と RustCrypto ml-dsa を突き合わせる：同じ seed から同じ公開鍵になり、
//! ctx つきの署名がお互いに検証できる。ctx や文が違えば検証に失敗する。

use ml_dsa::{Keypair, MlDsa44, MlDsa65, MlDsa87, MlDsaParams, Seed, Signature};
use mldsa_lc::{Level, SigningKey, verify};

fn check<P: MlDsaParams>(level: Level) {
    let seed = [0x42u8; 32];
    let msg = b"pqctsa composite message representative";
    let ctx = b"COMPSIG-MLDSA65-ECDSA-P256-SHA512";

    let lc = SigningKey::from_seed(level, &seed).unwrap();
    let rc = ml_dsa::SigningKey::<P>::from_seed(&Seed::from(seed));
    let rc_vk = rc.verifying_key();
    assert_eq!(
        lc.public_key(),
        rc_vk.encode().as_slice(),
        "{level:?} の公開鍵"
    );

    // AWS-LC の署名を RustCrypto で検証する
    let sig = lc.sign(msg, ctx).unwrap();
    assert_eq!(sig.len(), level.signature_len());
    let s = Signature::<P>::try_from(sig.as_slice()).unwrap();
    assert!(
        rc_vk.verify_with_context(msg, ctx, &s),
        "{level:?}：AWS-LC → RustCrypto"
    );
    assert!(
        !rc_vk.verify_with_context(msg, b"other", &s),
        "{level:?}：ctx 違い"
    );
    assert!(
        !rc_vk.verify_with_context(msg, b"", &s),
        "{level:?}：ctx なし"
    );

    // RustCrypto の署名を AWS-LC で検証する
    let rs = rc
        .expanded_key()
        .sign_deterministic(msg, ctx)
        .unwrap()
        .encode();
    assert!(
        verify(level, lc.public_key(), msg, rs.as_slice(), ctx),
        "{level:?}：RustCrypto → AWS-LC"
    );
    assert!(!verify(
        level,
        lc.public_key(),
        msg,
        rs.as_slice(),
        b"other"
    ));
    assert!(!verify(
        level,
        lc.public_key(),
        b"other message",
        rs.as_slice(),
        ctx
    ));

    // 空の ctx も通る。255 バイトを超える ctx は断る
    let sig = lc.sign(msg, b"").unwrap();
    assert!(verify(level, lc.public_key(), msg, &sig, b""));
    assert!(lc.sign(msg, &[0u8; 256]).is_none());
    assert!(!verify(level, lc.public_key(), msg, &sig, &[0u8; 256]));
}

#[test]
fn mldsa44() {
    check::<MlDsa44>(Level::MlDsa44);
}
#[test]
fn mldsa65() {
    check::<MlDsa65>(Level::MlDsa65);
}
#[test]
fn mldsa87() {
    check::<MlDsa87>(Level::MlDsa87);
}
