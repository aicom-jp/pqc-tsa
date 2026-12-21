//! RFC の試験データによる確認。
//! - RFC 9881 付録C の鍵・証明書（ML-DSA-87 の公開鍵 2592 バイト、付録C.4 の不整合な鍵）
//! - RFC 9882 付録B の署名済みデータを、RFC 9881 付録C の証明書で検証する
use std::fs;

use cms::{content_info::ContentInfo, signed_data::SignedData};
use der::{Decode, Encode};
use pqctsa::signer::{Algorithm, DigestAlg, MlDsaSigner, TokenSigner, verify_signature};
use x509_cert::Certificate;

fn pem(name: &str) -> Vec<u8> {
    let path = format!("{}/testdata/rfc/{name}", env!("CARGO_MANIFEST_DIR"));
    let text = fs::read_to_string(&path).unwrap();
    pem_rfc7468::decode_vec(text.as_bytes()).unwrap().1
}

const LEVELS: [(u32, Algorithm, usize); 3] = [
    (44, Algorithm::MlDsa44, 1312),
    (65, Algorithm::MlDsa65, 1952),
    (87, Algorithm::MlDsa87, 2592),
];

/// 3 つの形式の秘密鍵が同じ公開鍵になり、付録C.2 の公開鍵・付録C.3 の証明書と一致する
#[test]
fn rfc9881_private_key_formats_agree() {
    for (lv, alg, pk_len) in LEVELS {
        let spki =
            spki::SubjectPublicKeyInfoOwned::from_der(&pem(&format!("rfc9881-mldsa{lv}-pub.pem")))
                .unwrap();
        assert_eq!(spki.algorithm.oid, alg.oid());
        assert!(spki.algorithm.parameters.is_none());
        let pk = spki.subject_public_key.raw_bytes();
        assert_eq!(pk.len(), pk_len, "ML-DSA-{lv} の公開鍵の長さ");
        for fmt in ["seed", "expanded", "both"] {
            // FIPS 版では expandedKey だけの形式を受け付けない（src/signer.rs の MlDsaSigner::from_pkcs8）
            if cfg!(feature = "fips") && fmt == "expanded" {
                let r = MlDsaSigner::from_pkcs8(
                    alg,
                    &pem(&format!("rfc9881-mldsa{lv}-priv-{fmt}.pem")),
                );
                assert!(r.is_err(), "FIPS 版で ML-DSA-{lv} expanded を受け付けた");
                continue;
            }
            let s =
                MlDsaSigner::from_pkcs8(alg, &pem(&format!("rfc9881-mldsa{lv}-priv-{fmt}.pem")))
                    .unwrap_or_else(|e| panic!("ML-DSA-{lv} {fmt}: {e:#}"));
            assert_eq!(s.public_key(), pk, "ML-DSA-{lv} {fmt}");
            // 署名して検証できる
            let sig = s.sign(b"test").unwrap();
            verify_signature(alg, pk, b"test", &sig).unwrap();
        }
    }
}

/// 付録C.3 の自己署名証明書を解析でき、署名を検証できる。ML-DSA-87 の公開鍵は 2592 バイト（正誤表 8699）
#[test]
fn rfc9881_certificates() {
    for (lv, alg, pk_len) in LEVELS {
        let der = pem(&format!("rfc9881-mldsa{lv}-cert.pem"));
        let cert = Certificate::from_der(&der).unwrap();
        assert_eq!(cert.to_der().unwrap(), der, "再符号化で一致する");
        let spki = cert.tbs_certificate().subject_public_key_info();
        assert_eq!(spki.subject_public_key.raw_bytes().len(), pk_len);
        assert_eq!(cert.signature_algorithm().oid, alg.oid());
        verify_signature(
            alg,
            spki.subject_public_key.raw_bytes(),
            &cert.tbs_certificate().to_der().unwrap(),
            cert.signature().raw_bytes(),
        )
        .unwrap_or_else(|e| panic!("ML-DSA-{lv} の証明書の署名: {e:#}"));
    }
}

/// 付録C.4：seed と expandedKey が一致しない鍵を拒否する
#[test]
fn rfc9881_inconsistent_both_rejected() {
    assert!(
        MlDsaSigner::from_pkcs8(
            Algorithm::MlDsa44,
            &pem("rfc9881-mldsa44-inconsistent-both.pem")
        )
        .is_err()
    );
}

/// 付録C.4 の 2 つ目・3 つ目（expandedKey だけで、tr・t0 が公開鍵と不整合）も拒否する
#[test]
fn rfc9881_inconsistent_expanded_keys_rejected() {
    for name in ["tr", "t0"] {
        let r = MlDsaSigner::from_pkcs8(
            Algorithm::MlDsa44,
            &pem(&format!("rfc9881-mldsa44-inconsistent-{name}.pem")),
        );
        assert!(r.is_err(), "inconsistent-{name} を受け付けてしまった");
    }
}

/// RFC 9882 付録B の署名済みデータ（ML-DSA-44 / 65 / 87、署名属性あり）を検証する
#[test]
fn rfc9882_signed_data_examples() {
    for (i, (lv, alg, _)) in LEVELS.into_iter().enumerate() {
        let ci = ContentInfo::from_der(&pem(&format!("rfc9882-example{}.pem", i + 1))).unwrap();
        let sd: SignedData = ci.content.decode_as().unwrap();
        let si = sd.signer_infos.0.iter().next().unwrap();
        assert_eq!(
            si.signature_algorithm.oid,
            alg.oid(),
            "例{} のアルゴリズム",
            i + 1
        );
        assert!(si.signature_algorithm.parameters.is_none());
        let digest = DigestAlg::from_oid(&si.digest_alg.oid).unwrap();
        assert_eq!(digest, DigestAlg::Sha512, "RFC 9882 の例は SHA-512");

        let cert = Certificate::from_der(&pem(&format!("rfc9881-mldsa{lv}-cert.pem"))).unwrap();
        let pk = cert
            .tbs_certificate()
            .subject_public_key_info()
            .subject_public_key
            .raw_bytes()
            .to_vec();

        // messageDigest 属性と eContent のハッシュ
        let content: der::asn1::OctetString = sd
            .encap_content_info
            .econtent
            .as_ref()
            .unwrap()
            .decode_as()
            .unwrap();
        let attrs = si.signed_attrs.as_ref().unwrap();
        let md = attrs
            .iter()
            .find(|a| a.oid == pqctsa::oid::ATTR_MESSAGE_DIGEST)
            .unwrap();
        let md: der::asn1::OctetString = md.values.iter().next().unwrap().decode_as().unwrap();
        assert_eq!(md.as_bytes(), digest.digest(content.as_bytes()));

        verify_signature(alg, &pk, &attrs.to_der().unwrap(), si.signature.as_bytes())
            .unwrap_or_else(|e| panic!("RFC 9882 例{}: {e:#}", i + 1));

        // 署名を 1 ビット変えると失敗する
        let mut bad = si.signature.as_bytes().to_vec();
        bad[0] ^= 1;
        assert!(verify_signature(alg, &pk, &attrs.to_der().unwrap(), &bad).is_err());
    }
}
