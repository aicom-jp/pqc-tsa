//! FIPS 版の aws-lc-rs で動いているかと、ML-DSA を使えるかを確かめる（試し）。
//!
//! `cargo run --example fips_check --features fips`

use aws_lc_rs::signature::{
    KeyPair, ML_DSA_44, ML_DSA_44_SIGNING, ML_DSA_65, ML_DSA_65_SIGNING, ML_DSA_87,
    ML_DSA_87_SIGNING, PqdsaKeyPair, UnparsedPublicKey,
};

fn main() {
    println!("AWS-LC の版: {}", aws_lc_rs::awslc_version());
    match aws_lc_rs::try_fips_mode() {
        Ok(()) => println!("FIPS のモード: 有効"),
        Err(e) => println!("FIPS のモード: 無効（{e}）"),
    }
    match aws_lc_rs::try_fips_cpu_jitter_entropy() {
        Ok(()) => println!("CPU Jitter の乱数源: 使っている"),
        Err(_) => println!("CPU Jitter の乱数源: 使っていない"),
    }

    let msg = b"pqctsa fips check";
    let cases = [
        ("ML-DSA-44", &ML_DSA_44_SIGNING, &ML_DSA_44),
        ("ML-DSA-65", &ML_DSA_65_SIGNING, &ML_DSA_65),
        ("ML-DSA-87", &ML_DSA_87_SIGNING, &ML_DSA_87),
    ];
    for (name, signing, verifying) in cases {
        let kp = PqdsaKeyPair::generate(signing).expect("鍵を作れない");
        let mut sig = vec![0u8; signing.signature_len()];
        let n = kp.sign(msg, &mut sig).expect("署名できない");
        let ok = UnparsedPublicKey::new(verifying, kp.public_key().as_ref())
            .verify(msg, &sig[..n])
            .is_ok();
        let seed_ok = PqdsaKeyPair::from_seed(signing, &[7u8; 32]).is_ok();
        println!(
            "{name}: 署名 {n} バイト、検証 {}、seed からの鍵 {}",
            if ok { "成功" } else { "失敗" },
            if seed_ok { "可" } else { "不可" }
        );
    }
}
