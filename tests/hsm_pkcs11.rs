//! HSM（PKCS#11 3.2）の試験。設計：docs/hsm-design.md 6 章。
//!
//! 疑似 HSM（Kryoptic など）に対して動かす。次の環境変数がないときは何もせずに通す
//! （Windows での `cargo test` など）。scripts/hsm-test.sh が一時的なトークンを作って渡す。
//! - `PQCTSA_TEST_PKCS11_MODULE`：PKCS#11 モジュールのパス
//! - `PQCTSA_TEST_PKCS11_TOKEN`：トークンのラベル
//! - `PQCTSA_HSM_PIN`：利用者の PIN
//! - `PQCTSA_TEST_PKCS11_SO_PIN`（任意）：あれば、試験の初めにトークンを初期化し、利用者の PIN を設定する
//!   （pkcs11-tool のない Windows で、自作の疑似 HSM の試験を流すため。scripts/hsm-test-pqhsm.sh）
use std::{
    fmt::Write as _,
    sync::{Arc, OnceLock},
};

use der::Decode;
use pqctsa::{
    composite::{CompositeAlg, CompositePublicKey},
    config::HsmConfig,
    hsm::{self, Hsm},
    signer::{Algorithm, TokenSigner, verify_signature},
};
use spki::SubjectPublicKeyInfoOwned;

/// C_Initialize はプロセスで1回だけなので、試験の間で1つの接続を共有する。
fn hsm() -> Option<&'static Arc<Hsm>> {
    static HSM: OnceLock<Option<Arc<Hsm>>> = OnceLock::new();
    HSM.get_or_init(|| {
        let module = std::env::var("PQCTSA_TEST_PKCS11_MODULE").ok()?;
        let token = std::env::var("PQCTSA_TEST_PKCS11_TOKEN").ok()?;
        if let Ok(so_pin) = std::env::var("PQCTSA_TEST_PKCS11_SO_PIN") {
            init_token(
                &module,
                &token,
                &so_pin,
                &std::env::var("PQCTSA_HSM_PIN").unwrap(),
            );
        }
        let cfg = HsmConfig {
            module: module.into(),
            token_label: token,
            pin_env: "PQCTSA_HSM_PIN".into(),
        };
        Some(Hsm::open(&cfg).expect("HSM に接続できません"))
    })
    .as_ref()
}

/// トークンを初期化し、利用者の PIN を設定する（C_InitToken、C_InitPIN）。
fn init_token(module: &str, label: &str, so_pin: &str, user_pin: &str) {
    use cryptoki::{
        context::{CInitializeArgs, CInitializeFlags, Pkcs11},
        session::UserType,
        types::AuthPin,
    };
    let ctx = Pkcs11::new(module).unwrap();
    ctx.initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK))
        .unwrap();
    let slot = ctx.get_slots_with_token().unwrap()[0];
    ctx.init_token(slot, &AuthPin::from(so_pin), label).unwrap();
    let s = ctx.open_rw_session(slot).unwrap();
    s.login(UserType::So, Some(&AuthPin::from(so_pin))).unwrap();
    s.init_pin(&AuthPin::from(user_pin)).unwrap();
    s.logout().unwrap();
    drop(s);
    ctx.finalize().unwrap();
}

macro_rules! hsm_or_skip {
    () => {
        match hsm() {
            Some(h) => h,
            None => {
                eprintln!("PQCTSA_TEST_PKCS11_MODULE がないので HSM の試験を飛ばします");
                return;
            }
        }
    };
}

/// 試験ごとに重ならないラベル
fn label(prefix: &str) -> String {
    let mut r = [0u8; 6];
    aws_lc_rs::rand::fill(&mut r).unwrap();
    format!("{prefix}-{}", hex::encode(r))
}

fn spki(der: &[u8]) -> SubjectPublicKeyInfoOwned {
    SubjectPublicKeyInfoOwned::from_der(der).unwrap()
}

/// ML-DSA-44/65/87 と SLH-DSA-SHA2-128f・SHAKE-128f・SHAKE-192s：HSM で鍵を作り、署名を HSM の外で検証できる
#[test]
fn pq_keys_sign_and_verify_outside() {
    let hsm = hsm_or_skip!();
    let mut algs = vec![Algorithm::MlDsa44, Algorithm::MlDsa65, Algorithm::MlDsa87];
    if cfg!(feature = "slh-dsa") {
        algs.extend([
            Algorithm::SlhDsaSha2_128f,
            Algorithm::SlhDsaShake128f,
            Algorithm::SlhDsaShake192s,
        ]);
    }
    for alg in algs {
        let l = label("pq");
        let spki_der = hsm::generate_pq(hsm, alg, &l).unwrap();
        let s = spki(&spki_der);
        assert_eq!(s.algorithm.oid, alg.oid());
        assert!(s.algorithm.parameters.is_none());

        let signer = hsm::load_signer(hsm, alg, &l).unwrap();
        assert_eq!(signer.public_key(), s.subject_public_key.raw_bytes());
        let msg = b"PQC TSA: HSM signature";
        let sig1 = signer.sign(msg).unwrap();
        let sig2 = signer.sign(msg).unwrap();
        verify_signature(alg, &signer.public_key(), msg, &sig1).unwrap();
        verify_signature(alg, &signer.public_key(), msg, &sig2).unwrap();
        if matches!(
            alg,
            Algorithm::MlDsa44 | Algorithm::MlDsa65 | Algorithm::MlDsa87
        ) {
            assert_ne!(sig1, sig2, "{}: ヘッジ付き署名は毎回違うはず", alg.name());
        }
        assert!(verify_signature(alg, &signer.public_key(), b"other", &sig1).is_err());
        eprintln!(
            "  {}: HSM で署名し、外で検証できた（{} バイト）",
            alg.name(),
            sig1.len()
        );
    }
}

/// 同じラベルでは鍵を作れない。アルゴリズムの違う鍵は読み込めない
#[test]
fn label_reuse_and_type_mismatch_are_rejected() {
    let hsm = hsm_or_skip!();
    let l = label("dup");
    hsm::generate_pq(hsm, Algorithm::MlDsa65, &l).unwrap();
    assert!(hsm::generate_pq(hsm, Algorithm::MlDsa65, &l).is_err());
    assert!(hsm::generate_composite(hsm, CompositeAlg::MlDsa65EcdsaP256Sha512, &l).is_err());
    // パラメータセット違い
    assert!(hsm::load_signer(hsm, Algorithm::MlDsa87, &l).is_err());
    assert!(hsm::load_signer(hsm, Algorithm::MlDsa44, &l).is_err());
    // ML-DSA だけの鍵はコンポジットとして読み込めない（古典成分がない）
    assert!(hsm::load_composite(hsm, CompositeAlg::MlDsa65EcdsaP256Sha512, &l).is_err());
    // ない鍵
    assert!(hsm::load_signer(hsm, Algorithm::MlDsa65, &label("none")).is_err());
}

/// 対応する 15 種のコンポジット：HSM の2つの鍵で署名し、HSM の外（composite.rs）で検証できる
#[test]
fn composite_keys_sign_and_verify_outside() {
    let hsm = hsm_or_skip!();
    for alg in CompositeAlg::ALL.into_iter().filter(|a| a.is_supported()) {
        let l = label("comp");
        let spki_der = hsm::generate_composite(hsm, alg, &l)
            .unwrap_or_else(|e| panic!("{}: {e:#}", alg.name()));
        let pk = CompositePublicKey::from_spki(&spki(&spki_der)).unwrap();
        assert_eq!(pk.algorithm(), alg);

        let key = hsm::load_composite(hsm, alg, &l).unwrap();
        assert_eq!(key.public_key(), &pk);
        let m = b"PQC TSA: composite via PKCS#11";
        for ctx in [&b""[..], &b"pqctsa"[..]] {
            let sig = key.sign(m, ctx).unwrap();
            assert_eq!(pk.verify(m, &sig, ctx), Ok(()), "{}", alg.name());
            assert!(pk.verify(b"other", &sig, ctx).is_err());
        }
        // 成分の鍵は、許可した機構（上の署名で使えた）以外では使えない
        hsm::check_composite_restrictions(hsm, alg, &l)
            .unwrap_or_else(|e| panic!("{}: {e:#}", alg.name()));
        eprintln!(
            "  {}: HSM の2つの鍵で署名し、外で検証できた。許可していない機構は拒否された",
            alg.name()
        );
        // 別のコンポジットのアルゴリズムとしては読み込めない
        let other = CompositeAlg::ALL
            .into_iter()
            .find(|a| a.is_supported() && *a != alg && a.mldsa() != alg.mldsa())
            .unwrap();
        assert!(
            hsm::load_composite(hsm, other, &l).is_err(),
            "{}",
            alg.name()
        );
    }
}

/// CKA_ALLOWED_MECHANISMS で許可していない機構では、鍵を使えない（モジュールによらず確かめる）
#[test]
fn allowed_mechanisms_are_enforced() {
    use cryptoki::{
        mechanism::{
            Mechanism, MechanismType,
            dsa::{HedgeType, SignAdditionalContext},
        },
        object::{Attribute, MlDsaParameterSetType},
    };
    let hsm = hsm_or_skip!();
    let l = label("allowed");
    let id = b"allowed-mechanisms".to_vec();
    let pub_t = vec![
        Attribute::Token(true),
        Attribute::Verify(true),
        Attribute::Label(l.as_bytes().to_vec()),
        Attribute::Id(id.clone()),
        Attribute::ParameterSet(MlDsaParameterSetType::ML_DSA_65.into()),
    ];
    let priv_t = vec![
        Attribute::Token(true),
        Attribute::Private(true),
        Attribute::Sensitive(true),
        Attribute::Extractable(false),
        Attribute::Sign(true),
        Attribute::Label(l.as_bytes().to_vec()),
        Attribute::Id(id),
        // ML-DSA の鍵に、SLH-DSA だけを許可する
        Attribute::AllowedMechanisms(vec![MechanismType::SLH_DSA]),
    ];
    hsm.with(|s| {
        let (_, k) = s
            .generate_key_pair(&Mechanism::MlDsaKeyPairGen, &pub_t, &priv_t)
            .unwrap();
        let mech = Mechanism::MlDsa(SignAdditionalContext::new(HedgeType::Preferred, None));
        assert!(
            s.sign(&mech, k, b"pqctsa").is_err(),
            "許可していない CKM_ML_DSA で署名できてしまう"
        );
        Ok(())
    })
    .unwrap();
}

/// コンポジットを1つの鍵として扱う方式2（CKM_COMP_SIG。対応するモジュールだけ。自作の疑似 HSM）
#[test]
fn composite_native_keys_sign_and_verify_outside() {
    use cryptoki::mechanism::MechanismType;
    let hsm = hsm_or_skip!();
    let mech = MechanismType::new_vendor_defined(hsm::comp_sig::CKM_COMP_SIG).unwrap();
    if !hsm.supports(mech) {
        eprintln!("このモジュールは CKM_COMP_SIG（方式2）に対応していないので飛ばします");
        return;
    }
    for alg in CompositeAlg::ALL.into_iter().filter(|a| a.is_supported()) {
        let l = label("native");
        let spki_der = hsm::generate_composite_native(hsm, alg, &l)
            .unwrap_or_else(|e| panic!("{}: {e:#}", alg.name()));
        let pk = CompositePublicKey::from_spki(&spki(&spki_der)).unwrap();
        let key = hsm::load_composite_native(hsm, alg, &l).unwrap();
        assert_eq!(key.public_key(), &pk);
        let m = b"PQC TSA: composite in one PKCS#11 key";
        for ctx in [&b""[..], &b"pqctsa"[..], &[0x5a; 255][..]] {
            let sig = key.sign(m, ctx).unwrap();
            assert_eq!(pk.verify(m, &sig, ctx), Ok(()), "{}", alg.name());
            assert!(pk.verify(m, &sig, b"other").is_err());
            let mut bad = sig.clone();
            let last = bad.len() - 1;
            bad[last] ^= 1;
            assert!(pk.verify(m, &bad, ctx).is_err());
        }
        assert!(key.sign(m, &[0u8; 256]).is_err(), "ctx は 255 バイトまで");
        // 別のアルゴリズムとしては読み込めない
        let other = CompositeAlg::ALL
            .into_iter()
            .find(|a| a.is_supported() && *a != alg)
            .unwrap();
        assert!(hsm::load_composite_native(hsm, other, &l).is_err());
        // 方式1の読み込み（2つの標準の鍵）とは取り違えない
        assert!(hsm::load_composite(hsm, alg, &l).is_err());
        eprintln!("  {}: HSM の1つの鍵で署名し、外で検証できた", alg.name());
    }
}

/// `data` の SHA-512 で、ポリシー `oid` を求める要求（nonce・certReq つき）の DER を作る
fn sha512_request(data: &[u8], oid: &str) -> Vec<u8> {
    use pqctsa::{
        asn1::{MessageImprint, TimeStampReq},
        signer::DigestAlg,
    };
    let h = DigestAlg::Sha512;
    let req = TimeStampReq {
        version: der::asn1::Int::new(&[1]).unwrap(),
        message_imprint: MessageImprint {
            hash_algorithm: h.algorithm_identifier(),
            hashed_message: der::asn1::OctetString::new(h.digest(data)).unwrap(),
        },
        req_policy: Some(oid.parse().unwrap()),
        nonce: Some(der::asn1::Int::new(&[7]).unwrap()),
        cert_req: Some(true),
        extensions: None,
    };
    der::Encode::to_der(&req).unwrap()
}

/// HSM のコンポジットの鍵（方式1・方式2）でタイムスタンプを発行し、検証する。
/// 証明書は試験用の中間 CA（testdata/pki/mldsa）で発行する（pqctsa::certgen）。
#[test]
fn composite_tokens_from_hsm_keys() {
    use cryptoki::mechanism::MechanismType;
    use pqctsa::{config::Config, serial::SerialAllocator, signer::MlDsaSigner, tsa::Tsa, verify};
    let hsm = hsm_or_skip!();
    let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let pki = |p: &str| root.join("testdata/pki").join(p);
    let fwd = |p: &std::path::Path| p.display().to_string().replace('\\', "/");
    let ca =
        x509_cert::Certificate::from_der(&std::fs::read(pki("mldsa/inter.der")).unwrap()).unwrap();
    let (_, ca_p8) =
        pem_rfc7468::decode_vec(&std::fs::read(pki("mldsa/inter.key")).unwrap()).unwrap();
    let ca_key = MlDsaSigner::from_pkcs8(Algorithm::MlDsa87, &ca_p8).unwrap();

    let native =
        hsm.supports(MechanismType::new_vendor_defined(hsm::comp_sig::CKM_COMP_SIG).unwrap());
    let mut cases = vec![
        ("pair", CompositeAlg::MlDsa44Rsa2048PssSha256),
        ("pair", CompositeAlg::MlDsa65EcdsaP256Sha512),
    ];
    if native {
        cases.push(("native", CompositeAlg::MlDsa44Rsa2048PssSha256));
        cases.push(("native", CompositeAlg::MlDsa87EcdsaP384Sha512));
    } else {
        eprintln!(
            "このモジュールは CKM_COMP_SIG（方式2）に対応していないので、方式2の発行は飛ばします"
        );
    }

    let dir = std::env::temp_dir().join(format!("pqctsa-hsm-m3-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let mut policies = format!(
        "[[policy]]\noid = \"0.1.2.1.1\"\nalgorithm = \"ml-dsa-65\"\nkey = \"{}\"\ncert = \"{}\"\n",
        fwd(&pki("mldsa/tsa-65.p8")),
        fwd(&pki("mldsa/tsa-65.der"))
    );
    let mut expected = Vec::new();
    for (i, (mode, alg)) in cases.iter().enumerate() {
        let l = label(&format!("m3-{mode}"));
        let spki_der = match *mode {
            "pair" => hsm::generate_composite(hsm, *alg, &l),
            _ => hsm::generate_composite_native(hsm, *alg, &l),
        }
        .unwrap_or_else(|e| panic!("{mode} {}: {e:#}", alg.name()));
        let pk = CompositePublicKey::from_spki(&spki(&spki_der)).unwrap();
        let cert = pqctsa::certgen::issue_tsa_cert(
            &ca,
            &ca_key,
            Algorithm::Composite(*alg),
            pk.as_bytes(),
        )
        .unwrap();
        let cert_path = dir.join(format!("{l}.der"));
        std::fs::write(&cert_path, cert).unwrap();
        let oid = format!("0.1.2.3.{}", i + 1);
        write!(
            policies,
            "[[policy]]\noid = \"{oid}\"\nalgorithm = \"{}\"\nhsm_key = \"{l}\"\nhsm_composite = \"{mode}\"\ncert = \"{}\"\n",
            alg.name(),
            fwd(&cert_path)
        )
        .unwrap();
        expected.push((oid, *mode, *alg));
    }
    let text = format!(
        "[tsa]\ndefault_policy = \"0.1.2.1.1\"\naccuracy_ms = 500\nenable_algorithms = [\"MLDSA65-ECDSA-P256-SHA512\"]\n[serial]\nstate_file = \"serial.state\"\nregistry_file = \"serial.registry\"\nreserve = 3\n[hsm]\nmodule = \"unused\"\ntoken_label = \"unused\"\n{policies}"
    );
    let path = dir.join("tsa.toml");
    std::fs::write(&path, text).unwrap();
    let cfg = Config::load(&path).unwrap();
    SerialAllocator::init(&cfg.serial.state_file, &cfg.serial.registry_file, 1, 1).unwrap();
    let mut tsa = Tsa::from_config_with_hsm(&cfg, Some(hsm)).unwrap();

    let data = b"PQC TSA: composite token signed in the HSM";
    for (oid, mode, alg) in expected {
        let req = sha512_request(data, &oid);
        let (resp, issued) = tsa.respond(&req);
        assert!(issued.is_some(), "{mode} {}", alg.name());
        let v = verify::verify_response(&resp, None)
            .unwrap_or_else(|e| panic!("{mode} {}: {e:#}", alg.name()));
        assert_eq!(v.algorithm, Algorithm::Composite(alg));
        verify::check_against_request(&v, &req).unwrap();
        verify::check_against_data(&v, data).unwrap();
    }

    // 方式を取り違えた設定（方式1の鍵を native で読む）は起動しない
    let wrong = std::fs::read_to_string(&path).unwrap().replacen(
        "hsm_composite = \"pair\"",
        "hsm_composite = \"native\"",
        1,
    );
    std::fs::write(&path, wrong).unwrap();
    let cfg = Config::load(&path).unwrap();
    assert!(Tsa::from_config_with_hsm(&cfg, Some(hsm)).is_err());
}

/// HSS/LMS：HSM で鍵を作り（CKM_HSS_KEY_PAIR_GEN）、署名（CKM_HSS）を HSM の外で検証できる。
/// 署名のたびに HSM の残りの回数（CKA_HSS_KEYS_REMAINING）が 1 つ減り、同じ葉を二度使わない
#[cfg(feature = "lms")]
#[test]
fn hss_keys_sign_verify_and_count_down() {
    use pqctsa::{config::CompositeKeyMode, lms};
    let hsm = hsm_or_skip!();
    let levels = lms::parse_levels("H5/W8,H5/W4").unwrap();
    let l = label("hss");
    let spki_der = hsm::hss::generate_hss(hsm, &levels, &l).unwrap();
    let s = spki(&spki_der);
    assert_eq!(s.algorithm.oid, Algorithm::HssLms.oid());
    assert!(
        s.algorithm.parameters.is_none(),
        "RFC 9802：parameters は省く"
    );
    let pk = s.subject_public_key.raw_bytes().to_vec();
    assert_eq!(pk.len(), 60, "HSS の公開鍵（L ‖ LMS の公開鍵）");

    let signer = hsm::hss::load_hss(hsm, &l).unwrap();
    assert_eq!(signer.levels(), levels.as_slice());
    assert_eq!(signer.public_key(), pk);
    assert_eq!(signer.remaining(), Some(1024));
    // TSA と同じ読み込みの経路（試しの署名をしないので、残りの回数は減らない）
    let ts =
        hsm::load_token_signer(hsm, Algorithm::HssLms, &l, CompositeKeyMode::default()).unwrap();
    assert_eq!(ts.algorithm(), Algorithm::HssLms);
    assert_eq!(signer.remaining(), Some(1024));

    let mut leaves = std::collections::HashSet::new();
    for i in 0..40u32 {
        let msg = format!("PQC TSA: HSS {i}");
        let sig = ts.sign(msg.as_bytes()).unwrap();
        lms::verify(&pk, msg.as_bytes(), &sig).unwrap();
        assert!(lms::verify(&pk, b"other", &sig).is_err());
        // いちばん下の層の q（署名の末尾の LMS の署名の先頭）。Nspk ‖ (下の層の署名 ‖ 公開鍵) ‖ 最後の署名
        let bottom = &sig[sig.len() - lms::LmsParam::parse("H5/W4").unwrap().sig_len()..];
        let q = u32::from_be_bytes(bottom[..4].try_into().unwrap());
        // 上の層の署名の q（Nspk の直後）
        let upper = &sig[4..8];
        assert!(
            leaves.insert((upper.to_vec(), q)),
            "葉を二度使いました（{i}）"
        );
        assert_eq!(q, i % 32, "下の層の葉は前から順に使う");
    }
    assert_eq!(signer.remaining(), Some(1024 - 40));
    eprintln!(
        "  HSS-LMS {}：HSM で 40 回署名し、外で検証できた（{} バイト、残り {:?} 回）",
        lms::levels_name(&levels),
        ts.sign(b"size").unwrap().len(),
        signer.remaining()
    );
}

/// HSS/LMS：使い切った鍵では署名できない（CKR_KEY_EXHAUSTED）。HSS の鍵をほかの経路では作れず、読み込めない
#[cfg(feature = "lms")]
#[test]
fn hss_exhaustion_and_misuse_are_rejected() {
    use pqctsa::lms;
    let hsm = hsm_or_skip!();
    let l = label("hss1");
    hsm::hss::generate_hss(hsm, &lms::parse_levels("H5/W8").unwrap(), &l).unwrap();
    let signer = hsm::hss::load_hss(hsm, &l).unwrap();
    for _ in 0..32 {
        signer.sign(b"x").unwrap();
    }
    assert_eq!(signer.remaining(), Some(0));
    let e = format!("{:#}", signer.sign(b"x").unwrap_err());
    assert!(e.contains("0x00000203"), "CKR_KEY_EXHAUSTED のはず: {e}");

    // 同じラベルでは作れない。ML-DSA・SLH-DSA の経路では作れず、読み込めない
    assert!(hsm::hss::generate_hss(hsm, &lms::parse_levels("H5/W8").unwrap(), &l).is_err());
    assert!(hsm::generate_pq(hsm, Algorithm::HssLms, &label("hss2")).is_err());
    assert!(hsm::load_signer(hsm, Algorithm::HssLms, &l).is_err());
    // ML-DSA の鍵を HSS として読み込めない
    let m = label("hss3");
    hsm::generate_pq(hsm, Algorithm::MlDsa65, &m).unwrap();
    assert!(hsm::hss::load_hss(hsm, &m).is_err());
    // 層の数の範囲外
    assert!(hsm::hss::generate_hss(hsm, &[], &label("hss4")).is_err());
}

/// XMSS・XMSS^MT：HSM で鍵を作り（CKM_XMSS_KEY_PAIR_GEN・CKM_XMSSMT_KEY_PAIR_GEN、組は CKA_PARAMETER_SET）、
/// 署名（CKM_XMSS・CKM_XMSSMT）を HSM の外で検証できる。番号は前から順に使い、同じ番号を二度使わない。
/// PKCS#11 には XMSS の残りの回数の属性がないので、番号は署名の先頭から読んで確かめる
#[cfg(feature = "xmss")]
#[test]
fn xmss_keys_sign_verify_in_order() {
    use pqctsa::{config::CompositeKeyMode, xmss};
    let hsm = hsm_or_skip!();
    for (name, alg) in [
        ("XMSS-SHA2_10_256", Algorithm::Xmss),
        ("XMSSMT-SHA2_20/4_256", Algorithm::XmssMt),
        ("XMSS-SHAKE256_10_192", Algorithm::Xmss),
    ] {
        let p = xmss::XmssParam::from_name(name).unwrap();
        let l = label("xmss");
        let spki_der = hsm::xmss::generate_xmss(hsm, p, &l).unwrap();
        let s = spki(&spki_der);
        assert_eq!(s.algorithm.oid, alg.oid());
        assert!(
            s.algorithm.parameters.is_none(),
            "RFC 9802：parameters は省く"
        );
        let pk = s.subject_public_key.raw_bytes().to_vec();
        assert_eq!(pk.len(), p.public_key_len());

        let signer = hsm::xmss::load_xmss(hsm, p.mt, &l).unwrap();
        assert_eq!(signer.param(), p);
        let ts = hsm::load_token_signer(hsm, alg, &l, CompositeKeyMode::default()).unwrap();
        assert_eq!(ts.algorithm(), alg);
        assert_eq!(ts.public_key(), pk);
        for i in 0..40u64 {
            let msg = format!("PQC TSA: {name} {i}");
            let sig = ts.sign(msg.as_bytes()).unwrap();
            assert_eq!(sig.len(), p.signature_len());
            xmss::verify(p.mt, &pk, msg.as_bytes(), &sig).unwrap();
            assert!(xmss::verify(p.mt, &pk, b"other", &sig).is_err());
            let idx = sig[..p.idx_len()]
                .iter()
                .fold(0u64, |a, &b| (a << 8) | u64::from(b));
            assert_eq!(idx, i, "番号は前から順に使う");
        }
        // 読み込み直しても、番号は戻らない（HSM が持つ）
        let again = hsm::xmss::load_xmss(hsm, p.mt, &l).unwrap();
        let sig = again.sign(b"after reload").unwrap();
        assert_eq!(sig[..p.idx_len()].last(), Some(&40));
        eprintln!(
            "  {name}：HSM で 41 回署名し、外で検証できた（{} バイト）",
            sig.len()
        );
    }
}

/// XMSS：XMSS の鍵を XMSS^MT・HSS・ML-DSA として読み込めず、ほかの経路でも作れない。同じラベルでは作れない
#[cfg(feature = "xmss")]
#[test]
fn xmss_misuse_is_rejected() {
    use pqctsa::xmss;
    let hsm = hsm_or_skip!();
    let p = xmss::XmssParam::from_name("XMSS-SHA2_10_256").unwrap();
    let l = label("xmss1");
    hsm::xmss::generate_xmss(hsm, p, &l).unwrap();
    assert!(hsm::xmss::generate_xmss(hsm, p, &l).is_err());
    assert!(hsm::xmss::load_xmss(hsm, true, &l).is_err());
    assert!(hsm::load_signer(hsm, Algorithm::Xmss, &l).is_err());
    assert!(hsm::generate_pq(hsm, Algorithm::Xmss, &label("xmss2")).is_err());
    let m = label("xmss3");
    hsm::generate_pq(hsm, Algorithm::MlDsa65, &m).unwrap();
    assert!(hsm::xmss::load_xmss(hsm, false, &m).is_err());
}
