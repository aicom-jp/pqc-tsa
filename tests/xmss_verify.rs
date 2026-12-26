//! XMSS・XMSS^MT（RFC 8391・SP 800-208・RFC 9802）の検証の試験（発行の試験は src/xmss/sign.rs と tests/hsm_pkcs11.rs、BC との確認は scripts/interop-bc-xmss.sh）。
//!
//! - Bouncy Castle 1.87 が TSA になって XMSS の鍵で発行したトークン（testdata/interop、scripts/interop-bc-xmss.sh で作ったもの）
//!   1. 試験用の SLH-DSA のルートが発行した TSA 証明書（XMSS-SHA2_10_256）
//!   2. BC の XMSS^MT のルート CA（XMSSMT-SHA2_20/4_256）が発行した TSA 証明書（XMSS-SHAKE256_10_256）。
//!      証明書の XMSS^MT の署名も pqctsa が検証する（すべてハッシュベースの系統）
//! - 設定で XMSS を発行に使おうとすると、起動の前に拒否する
mod common;

use std::fs;

use der::{Decode, DecodePem};
use pqctsa::{
    config::Config,
    signer::Algorithm,
    verify::{self, VerifyOptions},
};
use x509_cert::Certificate;

fn interop(name: &str) -> Vec<u8> {
    fs::read(format!(
        "{}/testdata/interop/{name}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap()
}

fn options(anchor: Certificate) -> VerifyOptions {
    VerifyOptions {
        require_cms_algorithm_protection: true,
        trust_anchors: vec![anchor],
        ..Default::default()
    }
}

#[test]
fn bouncy_castle_xmss_tokens_verify() {
    let slh_root =
        Certificate::from_der(&fs::read(common::pki("slhdsa/root.der")).unwrap()).unwrap();
    let mt_root = Certificate::from_pem(interop("bc-1.87-xmssmt-root.pem")).unwrap();
    // （トークン、信頼点、別の信頼点）
    let mut cases = vec![("bc-1.87-xmss-under-xmssmt-root", &mt_root, &slh_root)];
    // SLH-DSA のルートの証明書の署名を確かめるには slh-dsa 機能が要る
    if cfg!(feature = "slh-dsa") {
        cases.push(("bc-1.87-xmss-sha2_10_256", &slh_root, &mt_root));
    }
    for (name, anchor, other) in cases {
        let resp = interop(&format!("{name}.tsr"));
        let v = verify::verify_response_with(&resp, None, &options(anchor.clone()))
            .unwrap_or_else(|e| panic!("{name}: {e:#}"));
        assert_eq!(v.algorithm, Algorithm::Xmss, "{name}");
        assert!(v.trusted, "{name}");
        assert!(v.warnings.is_empty(), "{name}: {:?}", v.warnings);
        verify::check_against_request(&v, &interop(&format!("{name}.tsq"))).unwrap();
        verify::check_against_data(&v, &interop("bc-xmss-data.txt")).unwrap();

        // 署名の末尾の 1 バイトを変えたもの（トークンの最後は署名値）
        let mut bad = resp.clone();
        *bad.last_mut().unwrap() ^= 1;
        assert!(
            verify::verify_response_with(&bad, None, &options(anchor.clone())).is_err(),
            "{name}: 署名を変えたもの"
        );
        // 別の信頼点では、証明書の連なりがつながらない
        assert!(
            verify::verify_response_with(&resp, None, &options(other.clone())).is_err(),
            "{name}: 別の信頼点"
        );
    }
}

#[test]
fn xmss_issuing_config_is_checked() {
    let dir = common::fresh_dir("xmss-config");
    let write = |name: &str, alg: &str, extra: &str| {
        let path = dir.join(format!("{name}.toml"));
        fs::write(
            &path,
            format!(
                "[tsa]\ndefault_policy = \"0.1.2.10.1\"\n[serial]\nstate_file = \"s.state\"\nregistry_file = \"s.registry\"\n\
                 [[policy]]\noid = \"0.1.2.10.1\"\nalgorithm = \"{alg}\"\nkey = \"k.p8\"\ncert = \"c.der\"\n{extra}"
            ),
        )
        .unwrap();
        path
    };
    for alg in ["XMSS", "XMSSMT"] {
        let e = Config::load(&write(alg, alg, "")).expect_err(alg);
        let text = format!("{e:#}");
        if cfg!(feature = "xmss") {
            // 鍵ファイルには状態ファイルが要る
            assert!(text.contains("xmss_state"), "{alg}: {text}");
            Config::load(&write(
                &format!("{alg}-ok"),
                alg,
                "xmss_state = \"k.state\"\n",
            ))
            .unwrap();
        } else {
            assert!(text.contains("検証だけ"), "{alg}: {text}");
        }
    }
    // XMSS でないポリシーには xmss_state・xmss_reserve を書けない
    let e = Config::load(&write("mldsa", "ML-DSA-65", "xmss_state = \"k.state\"\n")).unwrap_err();
    let text = format!("{e:#}");
    assert!(
        text.contains("xmss_state") || text.contains("検証だけ"),
        "{text}"
    );
}
