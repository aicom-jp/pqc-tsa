//! 見本（samples/）の「失敗すべきもの」を作る道具（試験用。本番には使わない）。`scripts/make-samples.sh` から使う。
//!
//! 発行済みの応答（.tsr）を改変する。署名属性を変えるものは、同じ鍵で署名し直す（署名としては正しいので、
//! 検証ソフトが署名以外の検査で拒否できるかを試せる）。
//!
//! 使い方:
//!   sample_tamper flip-sig     <入力 .tsr> <出力 .tsr>
//!   sample_tamper swap-cert    <入力 .tsr> <出力 .tsr> <方式> <鍵 PKCS#8 DER> <署名者の証明書 DER> [<中間 CA の証明書 DER> ...]
//!   sample_tamper ess-mismatch <入力 .tsr> <出力 .tsr> <方式> <鍵 PKCS#8 DER> <別の証明書 DER>
//!   sample_tamper tsa-name     <入力 .tsr> <出力 .tsr> <方式> <鍵 PKCS#8 DER> <TSA 名の CN>
//!
//! - flip-sig：署名の値を 1 バイト変える（署名し直さない）
//! - swap-cert：署名者の証明書（と sid、signingCertificateV2）を差し替えて署名し直す
//! - ess-mismatch：signingCertificateV2 の証明書のハッシュを別の証明書のものにして署名し直す
//! - tsa-name：TSTInfo の tsa（TSA 名）を、署名者の証明書と違う名前にして署名し直す
use std::{fs, str::FromStr};

use cms::{
    cert::{CertificateChoices, IssuerAndSerialNumber},
    content_info::ContentInfo,
    signed_data::{CertificateSet, EncapsulatedContentInfo, SignedData, SignerIdentifier},
};
use der::{
    Any, Decode, Encode,
    asn1::{ObjectIdentifier, OctetString, SetOfVec},
};
use pqctsa::{
    asn1::{
        CmsAlgorithmProtection, EssCertIdV2, IssuerSerial, SigningCertificateV2, TimeStampResp,
        TstInfo,
    },
    oid,
    signer::{Algorithm, DigestAlg, load_signer},
};
use x509_cert::{Certificate, attr::Attribute, ext::pkix::name::GeneralName, name::Name};

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let usage = || -> ! {
        eprintln!("使い方は examples/sample_tamper.rs の冒頭を見てください");
        std::process::exit(2);
    };
    if a.len() < 4 {
        usage();
    }
    let input = fs::read(&a[2]).expect("入力の応答");
    let out = match a[1].as_str() {
        "flip-sig" => flip_sig(&input),
        "swap-cert" if a.len() >= 7 => {
            let chain: Vec<Vec<u8>> = a[7..]
                .iter()
                .map(|p| fs::read(p).expect("中間 CA"))
                .collect();
            swap_cert(
                &input,
                &a[4],
                &a[5],
                &fs::read(&a[6]).expect("証明書"),
                &chain,
            )
        }
        "ess-mismatch" if a.len() == 7 => {
            let other = fs::read(&a[6]).expect("別の証明書");
            let ess = ess_for(&other);
            resign(&input, &a[4], &a[5], None, |attrs| {
                set_attr(&attrs, oid::ATTR_SIGNING_CERTIFICATE_V2, &ess)
            })
        }
        "tsa-name" if a.len() == 7 => {
            let name = Name::from_str(&format!("CN={}", a[6])).expect("TSA 名");
            let mut tst = tst_info(&input);
            tst.tsa = Some(GeneralName::DirectoryName(name));
            resign(&input, &a[4], &a[5], Some(tst.to_der().unwrap()), |attrs| {
                attrs
            })
        }
        _ => usage(),
    };
    fs::write(&a[3], out).expect("出力");
}

fn signed_data(resp: &[u8]) -> (TimeStampResp, SignedData) {
    let r = TimeStampResp::from_der(resp).expect("応答の形式");
    let sd = r
        .time_stamp_token
        .as_ref()
        .expect("トークンがありません")
        .content
        .decode_as()
        .unwrap();
    (r, sd)
}

fn put(mut r: TimeStampResp, sd: &SignedData) -> Vec<u8> {
    r.time_stamp_token = Some(ContentInfo {
        content_type: oid::ID_SIGNED_DATA,
        content: Any::encode_from(sd).unwrap(),
    });
    r.to_der().unwrap()
}

fn tst_info(resp: &[u8]) -> TstInfo {
    let (_, sd) = signed_data(resp);
    let e: OctetString = sd
        .encap_content_info
        .econtent
        .as_ref()
        .unwrap()
        .decode_as()
        .unwrap();
    TstInfo::from_der(e.as_bytes()).unwrap()
}

fn flip_sig(resp: &[u8]) -> Vec<u8> {
    let (r, mut sd) = signed_data(resp);
    let mut sis = sd.signer_infos.0.clone().into_vec();
    let mut sig = sis[0].signature.as_bytes().to_vec();
    let at = sig.len() / 2;
    sig[at] ^= 0x01;
    sis[0].signature = OctetString::new(sig).unwrap();
    sd.signer_infos = cms::signed_data::SignerInfos::try_from(sis).unwrap();
    put(r, &sd)
}

fn set_attr<T: Encode>(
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

/// 証明書 `der` を指す signingCertificateV2（SHA-512）
fn ess_for(der: &[u8]) -> SigningCertificateV2 {
    let cert = Certificate::from_der(der).unwrap();
    SigningCertificateV2 {
        certs: vec![EssCertIdV2 {
            hash_algorithm: Some(DigestAlg::Sha512.algorithm_identifier()),
            cert_hash: OctetString::new(DigestAlg::Sha512.digest(der)).unwrap(),
            issuer_serial: Some(IssuerSerial {
                issuer: vec![GeneralName::DirectoryName(
                    cert.tbs_certificate().issuer().clone(),
                )],
                serial_number: cert.tbs_certificate().serial_number().clone(),
            }),
        }],
    }
}

/// 署名属性を `edit` で書き換え、同じ方式・同じダイジェストで署名し直す。`econtent` があれば TSTInfo を差し替える
fn resign(
    resp: &[u8],
    alg: &str,
    key: &str,
    econtent: Option<Vec<u8>>,
    edit: impl FnOnce(SetOfVec<Attribute>) -> SetOfVec<Attribute>,
) -> Vec<u8> {
    let (r, mut sd) = signed_data(resp);
    if let Some(e) = econtent {
        sd.encap_content_info = EncapsulatedContentInfo {
            econtent_type: sd.encap_content_info.econtent_type,
            econtent: Some(Any::encode_from(&OctetString::new(e).unwrap()).unwrap()),
        };
    }
    let e: OctetString = sd
        .encap_content_info
        .econtent
        .as_ref()
        .unwrap()
        .decode_as()
        .unwrap();
    let alg = Algorithm::from_name(alg).expect("方式の名前");
    let signer = load_signer(alg, &fs::read(key).expect("鍵")).expect("鍵の読み込み");
    let mut sis = sd.signer_infos.0.clone().into_vec();
    let si = &mut sis[0];
    let d = DigestAlg::from_oid(&si.digest_alg.oid).expect("ダイジェストの方式");
    let attrs = si.signed_attrs.clone().unwrap();
    let attrs = set_attr(
        &attrs,
        oid::ATTR_MESSAGE_DIGEST,
        &OctetString::new(d.digest(e.as_bytes())).unwrap(),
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
    sd.signer_infos = cms::signed_data::SignerInfos::try_from(sis).unwrap();
    put(r, &sd)
}

/// 署名者の証明書を差し替え、sid と signingCertificateV2 を合わせて署名し直す
fn swap_cert(resp: &[u8], alg: &str, key: &str, cert_der: &[u8], chain: &[Vec<u8>]) -> Vec<u8> {
    let cert = Certificate::from_der(cert_der).unwrap();
    let (r, mut sd) = signed_data(resp);
    let mut set = vec![CertificateChoices::Certificate(cert.clone())];
    for c in chain {
        set.push(CertificateChoices::Certificate(
            Certificate::from_der(c).unwrap(),
        ));
    }
    sd.certificates = Some(CertificateSet::try_from(set).unwrap());
    let mut sis = sd.signer_infos.0.clone().into_vec();
    sis[0].sid = SignerIdentifier::IssuerAndSerialNumber(IssuerAndSerialNumber {
        issuer: cert.tbs_certificate().issuer().clone(),
        serial_number: cert.tbs_certificate().serial_number().clone(),
    });
    sd.signer_infos = cms::signed_data::SignerInfos::try_from(sis).unwrap();
    let swapped = put(r, &sd);
    let ess = ess_for(cert_der);
    resign(&swapped, alg, key, None, |attrs| {
        set_attr(&attrs, oid::ATTR_SIGNING_CERTIFICATE_V2, &ess)
    })
}
