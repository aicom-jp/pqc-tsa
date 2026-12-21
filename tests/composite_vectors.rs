//! RFC 10073（コンポジット ML-DSA）の部品の試験。設計：docs/composite-design.md 7 章。
//!
//! 試験データは RFC 10073 付録E（testdata/rfc/rfc10073-testvectors.json）。
use std::fs;

use base64::{Engine, engine::general_purpose::STANDARD as B64};
use der::Decode;
use pqctsa::composite::{
    CompositeAlg, CompositeError, CompositePublicKey, CompositeSigningKey, MlDsaLevel, PREFIX,
    Trad, message_representative, verify_certificate_signature,
};
use serde_json::Value;
use x509_cert::Certificate;

struct Vector {
    tc_id: String,
    pk: Vec<u8>,
    sk: Vec<u8>,
    sk_pkcs8: Vec<u8>,
    x5c: Vec<u8>,
    s: Vec<u8>,
    s_ctx: Vec<u8>,
}

struct Vectors {
    m: Vec<u8>,
    ctx: Vec<u8>,
    tests: Vec<Vector>,
}

fn load() -> Vectors {
    let path = format!(
        "{}/testdata/rfc/rfc10073-testvectors.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let v: Value = serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap();
    let b = |x: &Value| B64.decode(x.as_str().unwrap()).unwrap();
    Vectors {
        m: b(&v["m"]),
        ctx: b(&v["ctx"]),
        tests: v["tests"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| Vector {
                tc_id: t["tcId"].as_str().unwrap().to_string(),
                pk: b(&t["pk"]),
                sk: b(&t["sk"]),
                sk_pkcs8: b(&t["sk_pkcs8"]),
                x5c: b(&t["x5c"]),
                s: b(&t["s"]),
                s_ctx: b(&t["sWithContext"]),
            })
            .collect(),
    }
}

fn alg_of(tc_id: &str) -> Option<CompositeAlg> {
    let name = tc_id.strip_prefix("id-")?;
    CompositeAlg::ALL.into_iter().find(|a| a.name() == name)
}

/// 付録E のコンポジットの組（対応・未対応を含む 18 件）
fn composite_vectors(v: &Vectors) -> Vec<(CompositeAlg, &Vector)> {
    let out: Vec<_> = v
        .tests
        .iter()
        .filter_map(|t| alg_of(&t.tc_id).map(|a| (a, t)))
        .collect();
    assert_eq!(out.len(), 18, "付録E のコンポジットは 18 件");
    out
}

fn supported(v: &Vectors) -> Vec<(CompositeAlg, &Vector)> {
    let out: Vec<_> = composite_vectors(v)
        .into_iter()
        .filter(|(a, _)| a.is_supported())
        .collect();
    assert_eq!(out.len(), 15);
    out
}

fn flip(b: &[u8], i: usize) -> Vec<u8> {
    let mut x = b.to_vec();
    x[i] ^= 0x01;
    x
}

// ---------------- 既知解 ----------------

/// 付録D：MLDSA65-ECDSA-P256-SHA512 の M′（ctx なし・あり）
#[test]
fn appendix_d_message_representative() {
    let alg = CompositeAlg::MlDsa65EcdsaP256Sha512;
    let m: Vec<u8> = (0u8..10).collect();
    let ph = hex::decode(
        "0f89ee1fcb7b0a4f7809d1267a029719004c5a5e5ec323a7c3523a20974f9a3f\
         202f56fadba4cd9e8d654ab9f2e96dc5c795ea176fa20ede8d854c342f903533",
    )
    .unwrap();
    let mut head = PREFIX.to_vec();
    head.extend_from_slice(b"COMPSIG-MLDSA65-ECDSA-P256-SHA512");

    let mut expected = head.clone();
    expected.push(0);
    expected.extend_from_slice(&ph);
    assert_eq!(message_representative(alg, &m, b"").unwrap(), expected);

    let ctx = hex::decode("0813061205162623").unwrap();
    let mut expected = head;
    expected.push(8);
    expected.extend_from_slice(&ctx);
    expected.extend_from_slice(&ph);
    assert_eq!(message_representative(alg, &m, &ctx).unwrap(), expected);
}

/// 付録E：`s`（ctx 空）と `sWithContext` が検証でき、ctx 違い・メッセージ改変は拒否される
#[test]
fn appendix_e_signatures_verify() {
    let v = load();
    for (alg, t) in supported(&v) {
        let pk = CompositePublicKey::from_bytes(alg, &t.pk).unwrap();
        assert_eq!(pk.verify(&v.m, &t.s, b""), Ok(()), "{}", t.tc_id);
        assert_eq!(pk.verify(&v.m, &t.s_ctx, &v.ctx), Ok(()), "{}", t.tc_id);
        assert_eq!(
            pk.verify(&v.m, &t.s_ctx, b""),
            Err(CompositeError::InvalidSignature),
            "{}",
            t.tc_id
        );
        assert_eq!(
            pk.verify(&v.m, &t.s, &v.ctx),
            Err(CompositeError::InvalidSignature),
            "{}",
            t.tc_id
        );
        let mut m2 = v.m.clone();
        m2.push(b'!');
        assert_eq!(
            pk.verify(&m2, &t.s, b""),
            Err(CompositeError::InvalidSignature),
            "{}",
            t.tc_id
        );
    }
}

/// 付録E：`sk` と `sk_pkcs8` から作った公開鍵が `pk` と一致し、署名して検証できる
#[test]
fn appendix_e_private_keys() {
    let v = load();
    for (alg, t) in supported(&v) {
        let pk = CompositePublicKey::from_bytes(alg, &t.pk).unwrap();

        let sk = CompositeSigningKey::from_bytes(alg, &t.sk).unwrap();
        assert_eq!(sk.public_key().as_bytes(), &t.pk[..], "{}", t.tc_id);
        sk.check_matches(&pk).unwrap();

        let sk8 = CompositeSigningKey::from_pkcs8_der(&t.sk_pkcs8).unwrap();
        assert_eq!(sk8.algorithm(), alg, "{}", t.tc_id);
        assert_eq!(sk8.public_key(), &pk, "{}", t.tc_id);

        for ctx in [&b""[..], &v.ctx[..]] {
            let sig = sk.sign(&v.m, ctx).unwrap();
            assert!(sig.len() > alg.mldsa().signature_len());
            assert_eq!(pk.verify(&v.m, &sig, ctx), Ok(()), "{}", t.tc_id);
        }
    }
}

/// 付録E：自己署名証明書 `x5c` の公開鍵が `pk` と一致し、署名が検証できる（M は TBSCertificate、ctx 空）
#[test]
fn appendix_e_certificates() {
    let v = load();
    for (alg, t) in supported(&v) {
        let cert = Certificate::from_der(&t.x5c).unwrap();
        let spki = cert.tbs_certificate().subject_public_key_info();
        let pk = CompositePublicKey::from_spki(spki).unwrap();
        assert_eq!(pk.algorithm(), alg, "{}", t.tc_id);
        assert_eq!(pk.as_bytes(), &t.pk[..], "{}", t.tc_id);
        assert_eq!(
            verify_certificate_signature(&t.x5c, &pk),
            Ok(()),
            "{}",
            t.tc_id
        );

        // TBSCertificate の中（発行者名のあたり）を1ビット変えると拒否される
        let bad = flip(&t.x5c, 40);
        assert!(
            verify_certificate_signature(&bad, &pk).is_err(),
            "{}",
            t.tc_id
        );
    }
}

/// 付録E の素の ML-DSA：RustCrypto ml-dsa で検証でき、seed から作った公開鍵が一致する（ML-DSA 部の土台）
#[test]
fn appendix_e_plain_mldsa() {
    use ml_dsa::{EncodedVerifyingKey, Keypair, MlDsa44, MlDsa65, MlDsa87, MlDsaParams};
    fn check<P: MlDsaParams>(t: &Vector, m: &[u8], ctx: &[u8]) {
        let seed = ml_dsa::Seed::try_from(&t.sk[..]).unwrap();
        let sk = ml_dsa::SigningKey::<P>::from_seed(&seed);
        assert_eq!(
            sk.verifying_key().encode().as_slice(),
            &t.pk[..],
            "{}",
            t.tc_id
        );
        let vk = ml_dsa::VerifyingKey::<P>::decode(
            &EncodedVerifyingKey::<P>::try_from(&t.pk[..]).unwrap(),
        );
        let s = ml_dsa::Signature::<P>::try_from(&t.s[..]).unwrap();
        let s_ctx = ml_dsa::Signature::<P>::try_from(&t.s_ctx[..]).unwrap();
        assert!(vk.verify_with_context(m, b"", &s), "{}", t.tc_id);
        assert!(vk.verify_with_context(m, ctx, &s_ctx), "{}", t.tc_id);
        assert!(!vk.verify_with_context(m, b"", &s_ctx), "{}", t.tc_id);
    }
    let v = load();
    let mut n = 0;
    for t in &v.tests {
        match t.tc_id.as_str() {
            "id-ML-DSA-44" => check::<MlDsa44>(t, &v.m, &v.ctx),
            "id-ML-DSA-65" => check::<MlDsa65>(t, &v.m, &v.ctx),
            "id-ML-DSA-87" => check::<MlDsa87>(t, &v.m, &v.ctx),
            _ => continue,
        }
        n += 1;
    }
    assert_eq!(n, 3);
}

/// brainpool・Ed448 の 3 種は「未対応」になり、「有効」にも「不正」にもならない
#[test]
fn unsupported_algorithms() {
    let v = load();
    let mut n = 0;
    for (alg, t) in composite_vectors(&v) {
        if alg.is_supported() {
            continue;
        }
        n += 1;
        assert_eq!(
            CompositePublicKey::from_bytes(alg, &t.pk),
            Err(CompositeError::Unsupported(alg))
        );
        assert_eq!(
            CompositeSigningKey::from_bytes(alg, &t.sk).unwrap_err(),
            CompositeError::Unsupported(alg)
        );
        assert_eq!(
            CompositeSigningKey::from_pkcs8_der(&t.sk_pkcs8).unwrap_err(),
            CompositeError::Unsupported(alg)
        );
        let cert = Certificate::from_der(&t.x5c).unwrap();
        assert_eq!(
            CompositePublicKey::from_spki(cert.tbs_certificate().subject_public_key_info()),
            Err(CompositeError::Unsupported(alg))
        );
    }
    assert_eq!(n, 3);
}

// ---------------- 負の試験（署名） ----------------

#[test]
fn tampered_signatures_are_rejected() {
    let v = load();
    let vectors = supported(&v);
    for &(alg, t) in &vectors {
        let pk = CompositePublicKey::from_bytes(alg, &t.pk).unwrap();
        let n = alg.mldsa().signature_len();
        let bad = |sig: &[u8]| {
            assert_eq!(
                pk.verify(&v.m, sig, b""),
                Err(CompositeError::InvalidSignature),
                "{}",
                t.tc_id
            );
        };
        bad(&flip(&t.s, 0)); // ML-DSA 部だけ改変
        bad(&flip(&t.s, n - 1)); // ML-DSA 部の末尾
        bad(&flip(&t.s, t.s.len() - 1)); // 古典成分だけ改変
        bad(&flip(&t.s, n)); // 古典成分の先頭
        bad(&t.s[..n]); // 古典成分が空
        bad(&t.s[..n - 1]);
        bad(&t.s[..t.s.len() - 1]); // 切り詰め
        bad(&[]);
        let mut longer = t.s.clone();
        longer.push(0);
        bad(&longer); // 末尾に1バイト追加

        // ML-DSA 部と古典成分を入れ替えた並び
        let mut swapped = t.s[n..].to_vec();
        swapped.extend_from_slice(&t.s[..n]);
        bad(&swapped);
    }

    // 同じ ML-DSA の水準の別アルゴリズムの署名（Label が違うので通らない）
    for &(a1, t1) in &vectors {
        for &(a2, t2) in &vectors {
            if a1 == a2 || a1.mldsa() != a2.mldsa() {
                continue;
            }
            let pk1 = CompositePublicKey::from_bytes(a1, &t1.pk).unwrap();
            assert!(
                pk1.verify(&v.m, &t2.s, b"").is_err(),
                "{} / {}",
                t1.tc_id,
                t2.tc_id
            );
            // 鍵の ML-DSA 部が同じでも、別アルゴリズムとして組んだ鍵では通らない
            let mut mixed = t1.pk[..a1.mldsa().public_key_len()].to_vec();
            mixed.extend_from_slice(&t2.pk[a2.mldsa().public_key_len()..]);
            if let Ok(pk_mixed) = CompositePublicKey::from_bytes(a2, &mixed) {
                assert!(pk_mixed.verify(&v.m, &t2.s, b"").is_err());
            }
        }
    }
}

#[test]
fn context_length_limit() {
    let v = load();
    let (alg, t) = supported(&v)[0];
    let pk = CompositePublicKey::from_bytes(alg, &t.pk).unwrap();
    let sk = CompositeSigningKey::from_bytes(alg, &t.sk).unwrap();
    let ctx255 = [7u8; 255];
    let sig = sk.sign(&v.m, &ctx255).unwrap();
    assert_eq!(pk.verify(&v.m, &sig, &ctx255), Ok(()));
    assert_eq!(
        sk.sign(&v.m, &[0u8; 256]).unwrap_err(),
        CompositeError::ContextTooLong
    );
    assert_eq!(
        pk.verify(&v.m, &sig, &[0u8; 256]),
        Err(CompositeError::ContextTooLong)
    );
}

// ---------------- 負の試験（公開鍵） ----------------

#[test]
fn malformed_public_keys_are_rejected() {
    let v = load();
    for (alg, t) in supported(&v) {
        let n = alg.mldsa().public_key_len();
        let bad = |pk: &[u8]| {
            assert_eq!(
                CompositePublicKey::from_bytes(alg, pk),
                Err(CompositeError::InvalidPublicKey),
                "{}",
                t.tc_id
            );
        };
        bad(&t.pk[..n]); // 古典成分なし
        bad(&t.pk[..n - 1]);
        bad(&t.pk[..t.pk.len() - 1]);
        let mut longer = t.pk.clone();
        longer.push(0);
        bad(&longer);
        if let Trad::Ecdsa(_) = alg.trad() {
            bad(&flip(&t.pk, n)); // 0x04 以外（圧縮点など）
        }
    }
    // RSA2048 の鍵を RSA3072 のアルゴリズムで読む（鍵長が違う）
    let t44 = v
        .tests
        .iter()
        .find(|t| t.tc_id == "id-MLDSA44-RSA2048-PSS-SHA256")
        .unwrap();
    let t65 = v
        .tests
        .iter()
        .find(|t| t.tc_id == "id-MLDSA65-RSA3072-PSS-SHA512")
        .unwrap();
    let mut pk = t65.pk[..MlDsaLevel::L65.public_key_len()].to_vec();
    pk.extend_from_slice(&t44.pk[MlDsaLevel::L44.public_key_len()..]);
    assert_eq!(
        CompositePublicKey::from_bytes(CompositeAlg::MlDsa65Rsa3072PssSha512, &pk),
        Err(CompositeError::InvalidPublicKey)
    );
}

// ---------------- 負の試験（秘密鍵） ----------------

fn der_len(n: usize) -> Vec<u8> {
    let [hi, lo] = u16::try_from(n)
        .expect("試験のデータは 64 KiB 未満")
        .to_be_bytes();
    if n < 0x80 {
        vec![lo]
    } else if n < 0x100 {
        vec![0x81, lo]
    } else {
        vec![0x82, hi, lo]
    }
}

fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    out.extend(der_len(content.len()));
    out.extend_from_slice(content);
    out
}

/// 外側の SEQUENCE の中身（短い長さ形式と 0x81 形式だけ扱う）
fn seq_content(b: &[u8]) -> &[u8] {
    assert_eq!(b[0], 0x30);
    match b[1] {
        n if n < 0x80 => &b[2..2 + n as usize],
        0x81 => &b[3..3 + b[2] as usize],
        0x82 => &b[4..4 + (((b[2] as usize) << 8) | b[3] as usize)],
        _ => unreachable!(),
    }
}

fn is_invalid_private_key<T: std::fmt::Debug>(r: &Result<T, CompositeError>) -> bool {
    matches!(r, Err(CompositeError::InvalidPrivateKey(_)))
}

#[test]
fn malformed_private_keys_are_rejected() {
    let v = load();
    let find = |id: &str| v.tests.iter().find(|t| t.tc_id == id).unwrap();

    for (alg, t) in supported(&v) {
        // seed だけ、seed が足りない
        assert!(is_invalid_private_key(&CompositeSigningKey::from_bytes(
            alg,
            &t.sk[..32]
        )));
        assert!(is_invalid_private_key(&CompositeSigningKey::from_bytes(
            alg,
            &t.sk[..31]
        )));
        // 古典成分を1バイト削る・足す
        assert!(is_invalid_private_key(&CompositeSigningKey::from_bytes(
            alg,
            &t.sk[..t.sk.len() - 1]
        )));
        let mut longer = t.sk.clone();
        longer.push(0);
        assert!(is_invalid_private_key(&CompositeSigningKey::from_bytes(
            alg, &longer
        )));
    }

    // ECDSA：曲線違い（P-256 の鍵を P-384 のアルゴリズムで読む）
    let p256 = find("id-MLDSA65-ECDSA-P256-SHA512");
    assert!(is_invalid_private_key(&CompositeSigningKey::from_bytes(
        CompositeAlg::MlDsa65EcdsaP384Sha512,
        &p256.sk
    )));

    // ECDSA：publicKey を付けた ECPrivateKey は受け付けない
    let ec = &p256.sk[32..];
    let ec_pub = &p256.pk[MlDsaLevel::L65.public_key_len()..];
    let mut bitstr = vec![0u8];
    bitstr.extend_from_slice(ec_pub);
    let mut content = seq_content(ec).to_vec();
    content.extend(tlv(0xA1, &tlv(0x03, &bitstr)));
    let mut sk = p256.sk[..32].to_vec();
    sk.extend(tlv(0x30, &content));
    assert!(is_invalid_private_key(&CompositeSigningKey::from_bytes(
        CompositeAlg::MlDsa65EcdsaP256Sha512,
        &sk
    )));

    // RSA：鍵長違い（2048 の鍵を 3072 のアルゴリズムで読む）
    let rsa2048 = find("id-MLDSA44-RSA2048-PSS-SHA256");
    assert!(is_invalid_private_key(&CompositeSigningKey::from_bytes(
        CompositeAlg::MlDsa65Rsa3072PssSha512,
        &rsa2048.sk
    )));

    // Ed25519：長さ違い
    let ed = find("id-MLDSA44-Ed25519-SHA512");
    assert!(is_invalid_private_key(&CompositeSigningKey::from_bytes(
        CompositeAlg::MlDsa44Ed25519Sha512,
        &ed.sk[..63]
    )));

    // 公開鍵と一致しない秘密鍵
    let sk = CompositeSigningKey::from_bytes(CompositeAlg::MlDsa44Ed25519Sha512, &ed.sk).unwrap();
    let mut other_seed = ed.sk.clone();
    other_seed[0] ^= 1;
    let other =
        CompositeSigningKey::from_bytes(CompositeAlg::MlDsa44Ed25519Sha512, &other_seed).unwrap();
    assert!(sk.check_matches(other.public_key()).is_err());
    let pk = CompositePublicKey::from_bytes(CompositeAlg::MlDsa44Ed25519Sha512, &ed.pk).unwrap();
    assert!(other.check_matches(&pk).is_err());
}

#[test]
fn malformed_pkcs8_is_rejected() {
    let v = load();
    let t = v
        .tests
        .iter()
        .find(|t| t.tc_id == "id-MLDSA65-ECDSA-P256-SHA512")
        .unwrap();
    let alg = CompositeAlg::MlDsa65EcdsaP256Sha512;
    let oid_der = der::Encode::to_der(&alg.oid()).unwrap();
    let build = |version: u8, algid_content: &[u8], extra: &[u8]| {
        let mut c = tlv(0x02, &[version]);
        c.extend(tlv(0x30, algid_content));
        c.extend(tlv(0x04, &t.sk));
        c.extend_from_slice(extra);
        tlv(0x30, &c)
    };
    // 自分で組んだものが付録E の sk_pkcs8 と一致する（組み立て方の確認）
    assert_eq!(build(0, &oid_der, &[]), t.sk_pkcs8);
    assert!(CompositeSigningKey::from_pkcs8_der(&build(0, &oid_der, &[])).is_ok());

    // parameters に NULL がある
    let mut with_null = oid_der.clone();
    with_null.extend_from_slice(&[0x05, 0x00]);
    assert!(is_invalid_private_key(
        &CompositeSigningKey::from_pkcs8_der(&build(0, &with_null, &[]))
    ));
    // version 1
    assert!(is_invalid_private_key(
        &CompositeSigningKey::from_pkcs8_der(&build(1, &oid_der, &[]))
    ));
    // publicKey つき
    let mut bitstr = vec![0u8];
    bitstr.extend_from_slice(&t.pk);
    assert!(is_invalid_private_key(
        &CompositeSigningKey::from_pkcs8_der(&build(0, &oid_der, &tlv(0x81, &bitstr)))
    ));
    // コンポジットでない OID（ML-DSA-65）
    let mldsa65 = der::Encode::to_der(&pqctsa::oid::ML_DSA_65).unwrap();
    assert!(is_invalid_private_key(
        &CompositeSigningKey::from_pkcs8_der(&build(0, &mldsa65, &[]))
    ));
    // 末尾にゴミ
    let mut trailing = t.sk_pkcs8.clone();
    trailing.push(0);
    assert!(is_invalid_private_key(
        &CompositeSigningKey::from_pkcs8_der(&trailing)
    ));
}

// ---------------- 性質 ----------------

/// 9.2.3 節の非分離性：ML-DSA 部は ctx = Label でだけ通り、素の ML-DSA（ctx 空）としては通らない。
/// ML-DSA 部は乱数つきで、同じ入力でも毎回違う。
#[test]
fn mldsa_component_is_bound_to_label() {
    use aws_lc_rs::signature::{ML_DSA_65, UnparsedPublicKey};
    use ml_dsa::{EncodedVerifyingKey, MlDsa65};

    let v = load();
    let alg = CompositeAlg::MlDsa65EcdsaP256Sha512;
    let t = v
        .tests
        .iter()
        .find(|t| t.tc_id == "id-MLDSA65-ECDSA-P256-SHA512")
        .unwrap();
    let sk = CompositeSigningKey::from_bytes(alg, &t.sk).unwrap();
    let s1 = sk.sign(&v.m, b"").unwrap();
    let s2 = sk.sign(&v.m, b"").unwrap();
    let n = alg.mldsa().signature_len();
    assert_ne!(s1[..n], s2[..n], "ML-DSA 部は hedged なので毎回違う");

    let mp = message_representative(alg, &v.m, b"").unwrap();
    let mldsa_pk = &t.pk[..alg.mldsa().public_key_len()];
    let vk = ml_dsa::VerifyingKey::<MlDsa65>::decode(
        &EncodedVerifyingKey::<MlDsa65>::try_from(mldsa_pk).unwrap(),
    );
    let sig = ml_dsa::Signature::<MlDsa65>::try_from(&s1[..n]).unwrap();
    assert!(vk.verify_with_context(&mp, alg.label().as_bytes(), &sig));
    assert!(!vk.verify_with_context(&mp, b"", &sig));
    // 別実装（aws-lc-rs、ctx 空の素の ML-DSA）でも通らない
    assert!(
        UnparsedPublicKey::new(&ML_DSA_65, mldsa_pk)
            .verify(&mp, &s1[..n])
            .is_err()
    );
}
