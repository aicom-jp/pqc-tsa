//! コンポジットのタイムスタンプの発行と検証（RFC 10073 / RFC 10082）。
//! 鍵と証明書は testdata/pki/composite（scripts/make-test-composite.sh で作成）を使う。
use std::{fs, path::PathBuf};

use base64::{Engine, engine::general_purpose::STANDARD as B64};
use cms::{content_info::ContentInfo, signed_data::SignedData};
use der::{
    Any, Decode, Encode,
    asn1::{Int, OctetString, SetOfVec},
};
use pqctsa::{
    asn1::{CmsAlgorithmProtection, MessageImprint, TimeStampReq, TimeStampResp},
    composite::{CompositeAlg, CompositeSigningKey},
    config::Config,
    oid,
    serial::SerialAllocator,
    signer::{Algorithm, DigestAlg, verify_signature},
    tsa::Tsa,
    verify,
};
use spki::AlgorithmIdentifierOwned;
use x509_cert::attr::Attribute;

const P65: &str = "0.1.2.1.1";
/// (ポリシー OID, アルゴリズム, digestAlgorithm)
const COMPOSITES: [(&str, &str, DigestAlg); 3] = [
    ("0.1.2.2.1", "MLDSA44-RSA2048-PSS-SHA256", DigestAlg::Sha256),
    ("0.1.2.2.2", "MLDSA65-ECDSA-P256-SHA512", DigestAlg::Sha512),
    ("0.1.2.2.3", "MLDSA87-ECDSA-P384-SHA512", DigestAlg::Sha512),
];

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn pki(p: &str) -> String {
    root()
        .join("testdata/pki")
        .join(p)
        .display()
        .to_string()
        .replace('\\', "/")
}

fn policy(oid: &str, alg: &str, key: &str, cert: &str) -> String {
    format!(
        "[[policy]]\noid = \"{oid}\"\nalgorithm = \"{alg}\"\nkey = \"{}\"\ncert = \"{}\"\nchain = [\"{}\"]\n",
        pki(key),
        pki(cert),
        pki("mldsa/inter.der")
    )
}

fn policies() -> String {
    let mut s = policy(P65, "ml-dsa-65", "mldsa/tsa-65.p8", "mldsa/tsa-65.der");
    for (oid, alg, _) in COMPOSITES {
        s += &policy(
            oid,
            alg,
            &format!("composite/{alg}.p8"),
            &format!("composite/{alg}.der"),
        );
    }
    s
}

fn write_config(name: &str, policies: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("pqctsa-ct-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let text = format!(
        "[tsa]\ndefault_policy = \"{P65}\"\naccuracy_ms = 500\nenable_algorithms = [\"MLDSA65-ECDSA-P256-SHA512\"]\n[serial]\nstate_file = \"serial.state\"\nregistry_file = \"serial.registry\"\nreserve = 3\n{policies}"
    );
    let path = dir.join("tsa.toml");
    fs::write(&path, text).unwrap();
    path
}

fn setup(name: &str, policies: &str) -> anyhow::Result<Tsa> {
    let cfg = Config::load(&write_config(name, policies))?;
    SerialAllocator::init(&cfg.serial.state_file, &cfg.serial.registry_file, 1, 1)?;
    Ok(Tsa::from_config(&cfg)?)
}

fn request(data: &[u8], policy: &str, cert_req: bool) -> Vec<u8> {
    let h = DigestAlg::Sha512;
    TimeStampReq {
        version: Int::new(&[1]).unwrap(),
        message_imprint: MessageImprint {
            hash_algorithm: AlgorithmIdentifierOwned {
                oid: h.oid(),
                parameters: None,
            },
            hashed_message: OctetString::new(h.digest(data)).unwrap(),
        },
        req_policy: Some(policy.parse().unwrap()),
        nonce: Some(Int::new(&[0x42]).unwrap()),
        cert_req: cert_req.then_some(true),
        extensions: None,
    }
    .to_der()
    .unwrap()
}

fn signed_data(resp: &[u8]) -> (TimeStampResp, SignedData) {
    let r = TimeStampResp::from_der(resp).unwrap();
    let sd: SignedData = r
        .time_stamp_token
        .as_ref()
        .unwrap()
        .content
        .decode_as()
        .unwrap();
    (r, sd)
}

fn with_signed_data(mut r: TimeStampResp, sd: &SignedData) -> Vec<u8> {
    r.time_stamp_token = Some(ContentInfo {
        content_type: oid::ID_SIGNED_DATA,
        content: Any::encode_from(sd).unwrap(),
    });
    r.to_der().unwrap()
}

fn set_attr<T: Encode>(
    attrs: &SetOfVec<Attribute>,
    o: der::asn1::ObjectIdentifier,
    v: &T,
) -> SetOfVec<Attribute> {
    let list: Vec<Attribute> = attrs
        .iter()
        .map(|a| {
            if a.oid == o {
                let mut values = SetOfVec::new();
                values
                    .insert(Any::from_der(&v.to_der().unwrap()).unwrap())
                    .unwrap();
                Attribute { oid: o, values }
            } else {
                a.clone()
            }
        })
        .collect();
    SetOfVec::try_from(list).unwrap()
}

fn load_key(alg: &str) -> CompositeSigningKey {
    CompositeSigningKey::from_pkcs8_der(&fs::read(pki(&format!("composite/{alg}.p8"))).unwrap())
        .unwrap()
}

#[test]
fn issues_and_verifies_composites() {
    let mut tsa = setup("issue", &policies()).unwrap();
    let data = "コンポジットのタイムスタンプ".as_bytes();
    for (p, name, digest) in COMPOSITES {
        for cert_req in [true, false] {
            let req = request(data, p, cert_req);
            let (resp, issued) = tsa.respond(&req);
            let issued = issued.unwrap_or_else(|| panic!("{name}"));
            assert_eq!(issued.algorithm.name(), name);
            let extra = (!cert_req).then(|| {
                x509_cert::Certificate::from_der(
                    &fs::read(pki(&format!("composite/{name}.der"))).unwrap(),
                )
                .unwrap()
            });
            let v = verify::verify_response(&resp, extra.as_ref()).unwrap();
            assert_eq!(v.algorithm.name(), name);
            verify::check_against_request(&v, &req).unwrap();
            verify::check_against_data(&v, data).unwrap();

            // RFC 10082：signatureAlgorithm はコンポジットの OID（parameters なし）、digestAlgorithm は PH
            let (_, sd) = signed_data(&resp);
            let si = &sd.signer_infos.0.as_slice()[0];
            let alg = Algorithm::from_name(name).unwrap();
            assert_eq!(si.signature_algorithm.oid, alg.oid());
            assert!(si.signature_algorithm.parameters.is_none());
            assert_eq!(si.digest_alg.oid, digest.oid());
            assert!(sd.digest_algorithms.iter().any(|d| d.oid == digest.oid()));
            // 署名の長さ：ML-DSA 部 + 古典成分（ECDSA は DER なので可変）
            let c = alg.composite().unwrap();
            assert!(si.signature.as_bytes().len() > c.mldsa().signature_len());
        }
    }
}

/// 成分の署名の改ざん、アルゴリズムの取り違えは拒否する
#[test]
fn rejects_tampering_and_algorithm_confusion() {
    let mut tsa = setup("tamper", &policies()).unwrap();
    let (p, name, _) = COMPOSITES[1];
    let (resp, _) = tsa.respond(&request(b"x", p, true));
    verify::verify_response(&resp, None).unwrap();
    let c = Algorithm::from_name(name).unwrap().composite().unwrap();
    let ml_len = c.mldsa().signature_len();

    // ML-DSA 部・古典成分の署名をそれぞれ 1 ビット変える
    for pos in [10, ml_len + 10] {
        let (r, mut sd) = signed_data(&resp);
        let mut sis = sd.signer_infos.0.clone().into_vec();
        let mut sig = sis[0].signature.as_bytes().to_vec();
        sig[pos] ^= 1;
        sis[0].signature = OctetString::new(sig).unwrap();
        sd.signer_infos = cms::signed_data::SignerInfos::try_from(sis).unwrap();
        let e = verify::verify_response(&with_signed_data(r, &sd), None).unwrap_err();
        assert!(format!("{e:#}").contains("署名の検証に失敗"), "{e:#}");
    }

    // ML-DSA 部だけ、古典成分だけを取り出した署名も拒否する（RFC 10073 の分離への耐性）
    for keep in [0..ml_len, ml_len..usize::MAX] {
        let (r, mut sd) = signed_data(&resp);
        let mut sis = sd.signer_infos.0.clone().into_vec();
        let sig = sis[0].signature.as_bytes();
        let part = sig[keep.start..keep.end.min(sig.len())].to_vec();
        sis[0].signature = OctetString::new(part).unwrap();
        sd.signer_infos = cms::signed_data::SignerInfos::try_from(sis).unwrap();
        assert!(verify::verify_response(&with_signed_data(r, &sd), None).is_err());
    }

    // SignerInfo の signatureAlgorithm だけを別のコンポジットにする（CMSAlgorithmProtection で検出）
    let (r, mut sd) = signed_data(&resp);
    let mut sis = sd.signer_infos.0.clone().into_vec();
    sis[0].signature_algorithm = CompositeAlg::MlDsa65EcdsaP384Sha512.algorithm_identifier();
    sd.signer_infos = cms::signed_data::SignerInfos::try_from(sis).unwrap();
    let e = verify::verify_response(&with_signed_data(r, &sd), None).unwrap_err();
    assert!(format!("{e:#}").contains("CMSAlgorithmProtection"), "{e:#}");
}

/// RFC 10082 の MUST：digestAlgorithm が PH と違えば、署名が正しくても拒否する
#[test]
fn rejects_digest_algorithm_other_than_ph() {
    let mut tsa = setup("digest", &policies()).unwrap();
    // PH が SHA-256 の組で、digestAlgorithm を SHA-512 にして署名し直す
    let (p, name, _) = COMPOSITES[0];
    let (resp, _) = tsa.respond(&request(b"x", p, true));
    let (r, mut sd) = signed_data(&resp);
    let key = load_key(name);
    let wrong = DigestAlg::Sha512;
    let econtent: OctetString = sd
        .encap_content_info
        .econtent
        .as_ref()
        .unwrap()
        .decode_as()
        .unwrap();
    let mut sis = sd.signer_infos.0.clone().into_vec();
    let si = &mut sis[0];
    si.digest_alg = wrong.algorithm_identifier();
    let attrs = si.signed_attrs.clone().unwrap();
    let attrs = set_attr(
        &attrs,
        oid::ATTR_MESSAGE_DIGEST,
        &OctetString::new(wrong.digest(econtent.as_bytes())).unwrap(),
    );
    let attrs = set_attr(
        &attrs,
        oid::ATTR_CMS_ALGORITHM_PROTECTION,
        &CmsAlgorithmProtection {
            digest_algorithm: wrong.algorithm_identifier(),
            signature_algorithm: Some(si.signature_algorithm.clone()),
            mac_algorithm: None,
        },
    );
    si.signature = OctetString::new(key.sign(&attrs.to_der().unwrap(), b"").unwrap()).unwrap();
    si.signed_attrs = Some(attrs);
    sd.digest_algorithms = SetOfVec::try_from(vec![wrong.algorithm_identifier()]).unwrap();
    sd.signer_infos = cms::signed_data::SignerInfos::try_from(sis).unwrap();
    let e = verify::verify_response(&with_signed_data(r, &sd), None).unwrap_err();
    assert!(format!("{e:#}").contains("PH と一致しません"), "{e:#}");
}

/// 設定の検査：鍵と証明書の不一致、別のアルゴリズムの鍵、未対応のコンポジット、hsm_composite の誤用
#[test]
fn refuses_bad_composite_configs() {
    let (_, a65, _) = COMPOSITES[1];
    let (_, a87, _) = COMPOSITES[2];
    let p = "0.1.2.2.9";
    let base = policy(P65, "ml-dsa-65", "mldsa/tsa-65.p8", "mldsa/tsa-65.der");
    // 証明書が別の鍵
    let bad = policy(
        p,
        a65,
        &format!("composite/{a65}.p8"),
        &format!("composite/{a87}.der"),
    );
    let e = setup("cfg1", &(base.clone() + &bad)).err().unwrap();
    assert!(format!("{e:#}").contains("TSA 証明書を使えません"), "{e:#}");
    // 鍵ファイルのアルゴリズムが設定と違う
    let bad = policy(
        p,
        a65,
        &format!("composite/{a87}.p8"),
        &format!("composite/{a65}.der"),
    );
    let e = setup("cfg2", &(base.clone() + &bad)).err().unwrap();
    assert!(format!("{e:#}").contains("一致しません"), "{e:#}");
    // aws-lc-rs で扱えない組は名前で受け付けない
    let bad = policy(p, "MLDSA87-Ed448-SHAKE256", "x.p8", "x.der");
    assert!(Config::load(&write_config("cfg3", &(base.clone() + &bad))).is_err());
    // hsm_composite は、コンポジットを hsm_key で使うときだけ
    let bad = format!(
        "{}hsm_composite = \"native\"\n",
        policy(
            p,
            a65,
            &format!("composite/{a65}.p8"),
            &format!("composite/{a65}.der")
        )
    );
    let e = Config::load(&write_config("cfg4", &(base + &bad)))
        .err()
        .unwrap();
    assert!(format!("{e:#}").contains("hsm_composite"), "{e:#}");
}

/// RFC 10082 付録B の例を、RFC 10073 付録E の公開鍵で検証する（署名属性の取り出し方と M が RFC と同じこと）
#[test]
fn verifies_rfc10082_example() {
    let pem = fs::read_to_string(root().join("testdata/rfc/rfc10082-example.cms.pem")).unwrap();
    let (_, der_bytes) = pem_rfc7468::decode_vec(pem.as_bytes()).unwrap();
    let ci = ContentInfo::from_der(&der_bytes).unwrap();
    let sd: SignedData = ci.content.decode_as().unwrap();
    let si = &sd.signer_infos.0.as_slice()[0];
    let alg = Algorithm::from_oid(&si.signature_algorithm.oid).unwrap();
    assert_eq!(alg.name(), "MLDSA65-ECDSA-P256-SHA512");
    assert_eq!(si.digest_alg.oid, alg.digest_algorithm().oid());

    let tv: serde_json::Value = serde_json::from_str(
        &fs::read_to_string(root().join("testdata/rfc/rfc10073-testvectors.json")).unwrap(),
    )
    .unwrap();
    let t = tv["tests"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["tcId"] == "id-MLDSA65-ECDSA-P256-SHA512")
        .unwrap();
    let pk = B64.decode(t["pk"].as_str().unwrap()).unwrap();

    // messageDigest = PH(eContent)
    let econtent: OctetString = sd
        .encap_content_info
        .econtent
        .as_ref()
        .unwrap()
        .decode_as()
        .unwrap();
    let attrs = si.signed_attrs.as_ref().unwrap();
    let md: OctetString = attrs
        .iter()
        .find(|a| a.oid == oid::ATTR_MESSAGE_DIGEST)
        .unwrap()
        .values
        .iter()
        .next()
        .unwrap()
        .decode_as()
        .unwrap();
    assert_eq!(
        md.as_bytes(),
        alg.digest_algorithm().digest(econtent.as_bytes())
    );
    // 署名対象は SET（0x31）の DER
    let m = attrs.to_der().unwrap();
    assert_eq!(m[0], 0x31);
    verify_signature(alg, &pk, &m, si.signature.as_bytes()).unwrap();
    // eContent に直接署名したものではない
    assert!(verify_signature(alg, &pk, econtent.as_bytes(), si.signature.as_bytes()).is_err());
}

#[test]
fn test_pki_exists() {
    for (_, a, _) in COMPOSITES {
        for ext in ["p8", "der"] {
            let p = pki(&format!("composite/{a}.{ext}"));
            assert!(
                fs::metadata(&p).is_ok(),
                "{p} がありません（scripts/make-test-composite.sh を実行してください）"
            );
        }
    }
}
