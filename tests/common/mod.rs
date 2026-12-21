//! 試験の共通部品：試験用 PKI の TSA を作り、発行したトークンの署名属性を書き換えて同じ鍵で署名し直す。
#![allow(dead_code)]
use std::{fmt::Write as _, fs, path::PathBuf};

use cms::{content_info::ContentInfo, signed_data::SignedData};
use der::{
    Any, Decode, Encode,
    asn1::{Int, ObjectIdentifier, OctetString, SetOfVec},
};
use pqctsa::{
    asn1::{CmsAlgorithmProtection, MessageImprint, TimeStampReq, TimeStampResp},
    config::Config,
    oid,
    serial::SerialAllocator,
    signer::{Algorithm, DigestAlg, load_signer},
    tsa::Tsa,
};
use x509_cert::attr::Attribute;

pub fn pki(p: &str) -> String {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("testdata/pki")
        .join(p)
        .display()
        .to_string()
        .replace('\\', "/")
}

/// (ポリシー OID, 設定のアルゴリズム, 鍵, 証明書)
pub const POLICIES: [(&str, &str, &str, &str); 4] = [
    (
        "0.1.2.1.1",
        "ml-dsa-65",
        "mldsa/tsa-65.p8",
        "mldsa/tsa-65.der",
    ),
    (
        "0.1.2.1.2",
        "ml-dsa-87",
        "mldsa/tsa-87.p8",
        "mldsa/tsa-87.der",
    ),
    (
        "0.1.2.1.3",
        "ml-dsa-44",
        "mldsa/tsa-44.p8",
        "mldsa/tsa-44.der",
    ),
    (
        "0.1.2.2.2",
        "MLDSA65-ECDSA-P256-SHA512",
        "composite/MLDSA65-ECDSA-P256-SHA512.p8",
        "composite/MLDSA65-ECDSA-P256-SHA512.der",
    ),
];

pub fn setup(name: &str) -> Tsa {
    let dir = std::env::temp_dir().join(format!("pqctsa-ds-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let mut text = format!(
        "[tsa]\ndefault_policy = \"{}\"\nenable_algorithms = [\"MLDSA65-ECDSA-P256-SHA512\"]\n[serial]\nstate_file = \"serial.state\"\nregistry_file = \"serial.registry\"\nreserve = 3\n",
        POLICIES[0].0
    );
    for (o, a, k, c) in POLICIES {
        write!(
            text,
            "[[policy]]\noid = \"{o}\"\nalgorithm = \"{a}\"\nkey = \"{}\"\ncert = \"{}\"\n",
            pki(k),
            pki(c)
        )
        .unwrap();
    }
    let path = dir.join("tsa.toml");
    fs::write(&path, text).unwrap();
    let cfg = Config::load(&path).unwrap();
    SerialAllocator::init(&cfg.serial.state_file, &cfg.serial.registry_file, 1, 1).unwrap();
    Tsa::from_config(&cfg).unwrap()
}

pub fn issue(tsa: &mut Tsa, policy: &str) -> Vec<u8> {
    issue_with(tsa, policy, DigestAlg::Sha512)
}

/// messageImprint のハッシュを選んで発行する
#[allow(dead_code)]
pub fn issue_with(tsa: &mut Tsa, policy: &str, h: DigestAlg) -> Vec<u8> {
    let req = TimeStampReq {
        version: Int::new(&[1]).unwrap(),
        message_imprint: MessageImprint {
            hash_algorithm: h.algorithm_identifier(),
            hashed_message: OctetString::new(h.digest(b"digest strength")).unwrap(),
        },
        req_policy: Some(policy.parse().unwrap()),
        nonce: None,
        cert_req: Some(true),
        extensions: None,
    }
    .to_der()
    .unwrap();
    let (resp, issued) = tsa.respond(&req);
    assert!(issued.is_some());
    resp
}

pub fn set_attr<T: Encode>(
    attrs: &SetOfVec<Attribute>,
    o: ObjectIdentifier,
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

/// digestAlgorithm を `d` にして、messageDigest・CMSAlgorithmProtection も揃えて署名し直した応答
pub fn resign(resp: &[u8], key_file: &str, alg: Algorithm, d: DigestAlg) -> Vec<u8> {
    resign_with(resp, key_file, alg, d, |a| a)
}

/// `resign` に加えて、署名し直す前の署名属性を `edit` で書き換える
pub fn resign_with(
    resp: &[u8],
    key_file: &str,
    alg: Algorithm,
    d: DigestAlg,
    edit: impl FnOnce(SetOfVec<Attribute>) -> SetOfVec<Attribute>,
) -> Vec<u8> {
    let mut r = TimeStampResp::from_der(resp).unwrap();
    let mut sd: SignedData = r
        .time_stamp_token
        .as_ref()
        .unwrap()
        .content
        .decode_as()
        .unwrap();
    let econtent: OctetString = sd
        .encap_content_info
        .econtent
        .as_ref()
        .unwrap()
        .decode_as()
        .unwrap();
    let signer = load_signer(alg, &fs::read(pki(key_file)).unwrap()).unwrap();
    let mut sis = sd.signer_infos.0.clone().into_vec();
    let si = &mut sis[0];
    si.digest_alg = d.algorithm_identifier();
    let attrs = si.signed_attrs.clone().unwrap();
    let attrs = set_attr(
        &attrs,
        oid::ATTR_MESSAGE_DIGEST,
        &OctetString::new(d.digest(econtent.as_bytes())).unwrap(),
    );
    let attrs = set_attr(
        &attrs,
        oid::ATTR_CMS_ALGORITHM_PROTECTION,
        &CmsAlgorithmProtection {
            digest_algorithm: d.algorithm_identifier(),
            signature_algorithm: Some(si.signature_algorithm.clone()),
            mac_algorithm: None,
        },
    );
    let attrs = edit(attrs);
    si.signature = OctetString::new(signer.sign(&attrs.to_der().unwrap()).unwrap()).unwrap();
    si.signed_attrs = Some(attrs);
    sd.digest_algorithms = SetOfVec::try_from(vec![d.algorithm_identifier()]).unwrap();
    sd.signer_infos = cms::signed_data::SignerInfos::try_from(sis).unwrap();
    r.time_stamp_token = Some(ContentInfo {
        content_type: oid::ID_SIGNED_DATA,
        content: Any::encode_from(&sd).unwrap(),
    });
    r.to_der().unwrap()
}

/// 応答の中の SignerInfo の signedAttrs（[0] のタグのままの DER）と署名
pub fn signed_attrs_and_signature(resp: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let r = TimeStampResp::from_der(resp).unwrap();
    let sd: SignedData = r
        .time_stamp_token
        .as_ref()
        .unwrap()
        .content
        .decode_as()
        .unwrap();
    let si = sd.signer_infos.0.iter().next().unwrap();
    let mut a = si.signed_attrs.as_ref().unwrap().to_der().unwrap();
    a[0] = 0xa0;
    (a, si.signature.as_bytes().to_vec())
}

/// `hay` の中にちょうど 1 回ある `old` を、同じ長さの `new` に置き換える
pub fn replace_once(hay: &[u8], old: &[u8], new: &[u8]) -> Vec<u8> {
    assert_eq!(old.len(), new.len());
    let pos: Vec<usize> = hay
        .windows(old.len())
        .enumerate()
        .filter(|(_, w)| *w == old)
        .map(|(i, _)| i)
        .collect();
    assert_eq!(pos.len(), 1, "置き換える場所がちょうど 1 つではありません");
    let mut out = hay.to_vec();
    out[pos[0]..pos[0] + old.len()].copy_from_slice(new);
    out
}

/// 署名属性を `attrs_a0`（[0] のタグの DER）に替え、そのタグを SET にしたものを `sign` で署名し直した応答
pub fn resplice(resp: &[u8], attrs_a0: &[u8], sign: impl Fn(&[u8]) -> Vec<u8>) -> Vec<u8> {
    let (old_attrs, old_sig) = signed_attrs_and_signature(resp);
    let mut msg = attrs_a0.to_vec();
    msg[0] = 0x31;
    let sig = sign(&msg);
    let out = replace_once(resp, &old_attrs, attrs_a0);
    replace_once(&out, &old_sig, &sig)
}

// ---- ここから：エラーの経路の試験（verify_errors・crl_check・tsa_config など）で使う部品 ----

/// 試験は並行して動くので、呼ぶたびに別の一時フォルダを作る（プロセス番号と通し番号を名前に入れる）
pub fn fresh_dir(name: &str) -> PathBuf {
    static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("pqctsa-cov-{name}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// testdata/pki の DER の証明書
pub fn cert_der(p: &str) -> x509_cert::Certificate {
    x509_cert::Certificate::from_der(&fs::read(pki(p)).unwrap()).unwrap()
}

/// testdata/pki の PEM の秘密鍵（PKCS#8。CA の鍵 *.key）を読み込む
pub fn pem_signer(alg: Algorithm, p: &str) -> Box<dyn pqctsa::signer::TokenSigner> {
    let text = fs::read_to_string(pki(p)).unwrap();
    let (_, der) = pem_rfc7468::decode_vec(text.as_bytes()).unwrap();
    load_signer(alg, &der).unwrap()
}

/// TBSCertificate（RFC 5280）。x509-cert の型は外からフィールドを組めないので、同じ形を定義して書き換える
#[derive(der::Sequence, Clone)]
pub struct TbsParts {
    #[asn1(context_specific = "0", tag_mode = "EXPLICIT")]
    pub version: u8,
    pub serial_number: x509_cert::serial_number::SerialNumber,
    pub signature: spki::AlgorithmIdentifierOwned,
    pub issuer: x509_cert::name::Name,
    pub validity: x509_cert::time::Validity,
    pub subject: x509_cert::name::Name,
    pub subject_public_key_info: spki::SubjectPublicKeyInfoOwned,
    #[asn1(context_specific = "3", tag_mode = "EXPLICIT")]
    pub extensions: x509_cert::ext::Extensions,
}

#[derive(der::Sequence)]
struct CertParts {
    tbs: Any,
    signature_algorithm: spki::AlgorithmIdentifierOwned,
    signature: der::asn1::BitString,
}

/// 証明書の TBSCertificate を書き換えられる形で取り出す（v3 の証明書に限る）
pub fn tbs_parts(c: &x509_cert::Certificate) -> TbsParts {
    let t = c.tbs_certificate();
    TbsParts {
        version: 2,
        serial_number: t.serial_number().clone(),
        signature: t.signature().clone(),
        issuer: t.issuer().clone(),
        validity: *t.validity(),
        subject: t.subject().clone(),
        subject_public_key_info: t.subject_public_key_info().clone(),
        extensions: t.extensions().cloned().unwrap_or_default(),
    }
}

/// TBSCertificate と外側の署名アルゴリズム・署名の値から証明書を組み立てる（署名は確かめない）
pub fn assemble_cert(
    tbs: &TbsParts,
    sig_alg: spki::AlgorithmIdentifierOwned,
    signature: &[u8],
) -> x509_cert::Certificate {
    let der = CertParts {
        tbs: Any::from_der(&tbs.to_der().unwrap()).unwrap(),
        signature_algorithm: sig_alg,
        signature: der::asn1::BitString::from_bytes(signature).unwrap(),
    }
    .to_der()
    .unwrap();
    x509_cert::Certificate::from_der(&der).unwrap()
}

/// 証明書の中身を `edit` で書き換え、署名の値はそのままにした証明書（署名は合わなくなる）
pub fn edit_cert(
    c: &x509_cert::Certificate,
    edit: impl FnOnce(&mut TbsParts),
) -> x509_cert::Certificate {
    let mut t = tbs_parts(c);
    edit(&mut t);
    assemble_cert(
        &t,
        c.signature_algorithm().clone(),
        c.signature().raw_bytes(),
    )
}

/// 証明書の外側の署名アルゴリズムだけを `alg` に替えた証明書（TBSCertificate と署名の値はそのまま）
pub fn with_outer_sig_alg(
    c: &x509_cert::Certificate,
    alg: spki::AlgorithmIdentifierOwned,
) -> x509_cert::Certificate {
    assemble_cert(&tbs_parts(c), alg, c.signature().raw_bytes())
}

/// OID だけの AlgorithmIdentifier（parameters なし）
pub fn alg_id(o: &str) -> spki::AlgorithmIdentifierOwned {
    spki::AlgorithmIdentifierOwned {
        oid: o.parse().unwrap(),
        parameters: None,
    }
}

/// 応答の中の SignedData を `edit` で書き換えて符号化し直す（署名し直さない）
pub fn edit_signed_data(resp: &[u8], edit: impl FnOnce(&mut SignedData)) -> Vec<u8> {
    let mut r = TimeStampResp::from_der(resp).unwrap();
    let token = r.time_stamp_token.as_mut().unwrap();
    let mut sd: SignedData = token.content.decode_as().unwrap();
    edit(&mut sd);
    token.content = Any::encode_from(&sd).unwrap();
    r.to_der().unwrap()
}

/// 応答の中の SignerInfo（1 つ目）を `edit` で書き換えて符号化し直す（署名し直さない）
pub fn edit_signer_info(
    resp: &[u8],
    edit: impl FnOnce(&mut cms::signed_data::SignerInfo),
) -> Vec<u8> {
    edit_signed_data(resp, |sd| {
        let mut sis = sd.signer_infos.0.clone().into_vec();
        edit(&mut sis[0]);
        sd.signer_infos = cms::signed_data::SignerInfos::try_from(sis).unwrap();
    })
}
