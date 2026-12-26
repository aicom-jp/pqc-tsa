//! 検証（src/verify.rs）の失敗の経路の試験。拒否の応答、トークンの形式、署名アルゴリズム、署名属性、
//! 署名者の証明書、信頼点までのチェーンの各段の失敗について、エラーの種類（`ErrorKind`）と文を確かめる。
mod common;

use std::{fs, str::FromStr};

use cms::{cert::CertificateChoices, content_info::ContentInfo, signed_data::SignerIdentifier};
use common::{
    alg_id, assemble_cert, cert_der, edit_cert, edit_signed_data, edit_signer_info, fresh_dir, pki,
    resign_with, set_attr, tbs_parts, with_outer_sig_alg,
};
use der::{
    Any, Decode, Encode,
    asn1::{ObjectIdentifier, OctetString, SetOfVec},
};
use pqctsa::{
    ErrorKind,
    asn1::{PkiStatusInfo, TimeStampResp, status},
    config::Config,
    oid,
    request::{QueryParams, build},
    serial::SerialAllocator,
    signer::{Algorithm, DigestAlg},
    tsa::Tsa,
    verify::{self, VerifyOptions},
};
use x509_cert::{
    Certificate,
    attr::Attribute,
    ext::{
        Extension,
        pkix::{KeyUsage, KeyUsages, SubjectAltName, name::GeneralName},
    },
    name::Name,
};

/// ML-DSA-65 のポリシーの TSA。`include_certs` で、certReq のときにトークンへ入れる証明書を選ぶ
fn tsa(name: &str, include_certs: &str) -> Tsa {
    let dir = fresh_dir(name);
    let text = format!(
        "[tsa]\ndefault_policy = \"0.1.2.1.1\"\n[serial]\nstate_file = \"serial.state\"\nregistry_file = \"serial.registry\"\nreserve = 3\n\
         [[policy]]\noid = \"0.1.2.1.1\"\nalgorithm = \"ml-dsa-65\"\nkey = \"{}\"\ncert = \"{}\"\nchain = [\"{}\"]\nroot = \"{}\"\ninclude_certs = \"{include_certs}\"\n",
        pki("mldsa/tsa-65.p8"),
        pki("mldsa/tsa-65.der"),
        pki("mldsa/inter.der"),
        pki("mldsa/root.der"),
    );
    let path = dir.join("tsa.toml");
    fs::write(&path, text).unwrap();
    let cfg = Config::load(&path).unwrap();
    SerialAllocator::init(&cfg.serial.state_file, &cfg.serial.registry_file, 1, 1).unwrap();
    Tsa::from_config(&cfg).unwrap()
}

fn request(policy: Option<&str>, cert_req: bool) -> Vec<u8> {
    build(&QueryParams {
        hash: DigestAlg::Sha512,
        hashed_message: DigestAlg::Sha512.digest(b"verify errors"),
        req_policy: policy.map(|p| p.parse().unwrap()),
        nonce: true,
        cert_req,
    })
    .unwrap()
}

/// TSA 証明書だけを入れたトークン（中間 CA は入れない）
fn token_tsa_only(name: &str) -> Vec<u8> {
    let (resp, issued) = tsa(name, "tsa").respond(&request(None, true));
    assert!(issued.is_some());
    resp
}

/// 中間 CA まで入れたトークン（既定）
fn token_chain(name: &str) -> Vec<u8> {
    let (resp, issued) = tsa(name, "chain").respond(&request(None, true));
    assert!(issued.is_some());
    resp
}

fn verify_err(resp: &[u8], opts: &VerifyOptions) -> pqctsa::Error {
    verify::verify_response_with(resp, None, opts).unwrap_err()
}

/// SignerInfo の書き換え
type SignerInfoEdit = Box<dyn Fn(&mut cms::signed_data::SignerInfo)>;

/// 署名属性の書き換え
type AttrsEdit = Box<dyn FnOnce(SetOfVec<Attribute>) -> SetOfVec<Attribute>>;

fn assert_err(e: &pqctsa::Error, kind: ErrorKind, phrase: &str) {
    let text = format!("{e:#}");
    assert_eq!(e.kind(), kind, "{text}");
    assert!(text.contains(phrase), "「{phrase}」がありません: {text}");
}

fn anchors(certs: Vec<Certificate>, intermediates: Vec<Certificate>) -> VerifyOptions {
    VerifyOptions {
        trust_anchors: certs,
        intermediates,
        ..Default::default()
    }
}

/// 拒否の応答（status が rejection）は Rejected で、failInfo と statusString を文に入れる
#[test]
fn rejected_response_is_reported_with_fail_info() {
    let (resp, issued) = tsa("rej", "chain").respond(&request(Some("0.1.2.9.9"), true));
    assert!(issued.is_none());
    let e = verify::verify_response(&resp, None).unwrap_err();
    assert_err(&e, ErrorKind::Rejected, "発行が拒否されています");
    let text = e.to_string();
    assert!(text.contains("UnacceptedPolicy"), "{text}");
    assert!(text.contains("policy not supported"), "{text}");
    assert!(e.kind().is_verification_failure());
}

/// failInfo のない拒否の応答（status が waiting などの値）も Rejected
#[test]
fn rejected_response_without_fail_info() {
    for st in [status::REJECTION, 3, 5] {
        let resp = TimeStampResp {
            status: PkiStatusInfo {
                status: st,
                status_string: None,
                fail_info: None,
            },
            time_stamp_token: None,
        }
        .to_der()
        .unwrap();
        let e = verify::verify_response(&resp, None).unwrap_err();
        assert_err(&e, ErrorKind::Rejected, &format!("status={st}"));
        assert!(e.to_string().contains("failInfo=[]"), "{e}");
    }
}

/// grantedWithMods（変更つきで発行）の応答は granted と同じに検証する
#[test]
fn granted_with_mods_is_accepted() {
    let resp = token_chain("mods");
    let mut r = TimeStampResp::from_der(&resp).unwrap();
    r.status.status = status::GRANTED_WITH_MODS;
    let v = verify::verify_response(&r.to_der().unwrap(), None).unwrap();
    assert_eq!(v.algorithm, Algorithm::MlDsa65);
}

/// granted なのにトークンのない応答は形式の誤り
#[test]
fn granted_without_token_is_a_format_error() {
    let mut r = TimeStampResp::from_der(&token_chain("notoken")).unwrap();
    r.time_stamp_token = None;
    let e = verify::verify_response(&r.to_der().unwrap(), None).unwrap_err();
    assert_err(&e, ErrorKind::Format, "応答にトークンがありません");
}

/// ContentInfo の contentType が SignedData でないトークンは形式の誤り
#[test]
fn token_that_is_not_signed_data() {
    let r = TimeStampResp::from_der(&token_chain("notsd")).unwrap();
    let mut token: ContentInfo = r.time_stamp_token.unwrap();
    token.content_type = oid::ID_CT_TST_INFO;
    let e = verify::verify_token(&token, None).unwrap_err();
    assert_err(
        &e,
        ErrorKind::Format,
        "トークンが SignedData ではありません",
    );
}

/// eContentType が TSTInfo でないトークンは形式の誤り
#[test]
fn econtent_type_that_is_not_tst_info() {
    let resp = edit_signed_data(&token_chain("ect"), |sd| {
        sd.encap_content_info.econtent_type = oid::ID_SIGNED_DATA;
    });
    let e = verify_err(&resp, &VerifyOptions::default());
    assert_err(
        &e,
        ErrorKind::Format,
        "eContentType が TSTInfo ではありません",
    );
}

/// TSTInfo の version が 1 でないトークンは形式の誤り
#[test]
fn tst_info_version_other_than_one() {
    let resp = edit_signed_data(&token_chain("ver"), |sd| {
        let ec = sd.encap_content_info.econtent.as_ref().unwrap();
        let os: OctetString = ec.decode_as().unwrap();
        let mut tst = pqctsa::asn1::TstInfo::from_der(os.as_bytes()).unwrap();
        tst.version = der::asn1::Int::new(&[2]).unwrap();
        let os = OctetString::new(tst.to_der().unwrap()).unwrap();
        sd.encap_content_info.econtent = Some(Any::encode_from(&os).unwrap());
    });
    let e = verify_err(&resp, &VerifyOptions::default());
    assert_err(
        &e,
        ErrorKind::Format,
        "TSTInfo の version が 1 ではありません",
    );
}

/// SignerInfo の署名アルゴリズム・ハッシュが知らない OID、または parameters があるときは Algorithm
#[test]
fn unsupported_or_parameterised_algorithms() {
    let resp = token_chain("alg");
    let cases: Vec<(SignerInfoEdit, &str)> = vec![
        (
            Box::new(|si| si.signature_algorithm = alg_id("1.2.840.113549.1.1.11")),
            "対応していない署名アルゴリズムです",
        ),
        (
            Box::new(|si| {
                si.signature_algorithm.parameters = Some(Any::from_der(&[0x05, 0x00]).unwrap());
            }),
            "署名アルゴリズムに parameters があります",
        ),
        (
            Box::new(|si| si.digest_alg = alg_id("1.2.840.113549.2.5")),
            "対応していないハッシュです",
        ),
        (
            // SHA-2 の NULL は受け入れる（RFC 5754）ので、NULL 以外の値で試す
            Box::new(|si| {
                si.digest_alg.parameters = Some(Any::from_der(&[0x02, 0x01, 0x00]).unwrap());
            }),
            "digestAlgorithm に parameters があります",
        ),
    ];
    for (edit, phrase) in cases {
        let bad = edit_signer_info(&resp, |si| edit(si));
        let e = verify_err(&bad, &VerifyOptions::default());
        assert_err(&e, ErrorKind::Algorithm, phrase);
    }
}

/// sid が subjectKeyIdentifier の SignerInfo は、署名者の証明書を見つけられない（Certificate）
#[test]
fn subject_key_identifier_sid_finds_no_certificate() {
    let resp = edit_signer_info(&token_chain("ski"), |si| {
        si.sid = SignerIdentifier::SubjectKeyIdentifier(
            x509_cert::ext::pkix::SubjectKeyIdentifier(OctetString::new([1u8; 20]).unwrap()),
        );
    });
    let e = verify_err(&resp, &VerifyOptions::default());
    assert_err(&e, ErrorKind::Certificate, "署名者の証明書が見つかりません");
}

/// certificates に X.509 以外の形式（other）の証明書があっても、無視して検証できる
#[test]
fn other_certificate_formats_are_ignored() {
    let resp = edit_signed_data(&token_chain("other"), |sd| {
        let mut certs = sd.certificates.clone().unwrap().0.into_vec();
        certs.push(CertificateChoices::Other(
            cms::cert::OtherCertificateFormat {
                other_cert_format: "1.2.3.4".parse().unwrap(),
                other_cert: Any::from_der(&[0x05, 0x00]).unwrap(),
            },
        ));
        sd.certificates = Some(cms::signed_data::CertificateSet(
            SetOfVec::try_from(certs).unwrap(),
        ));
    });
    let v = verify::verify_response_with(
        &resp,
        None,
        &anchors(vec![cert_der("mldsa/root.der")], vec![]),
    )
    .unwrap();
    assert!(v.trusted);
}

/// 署名アルゴリズムを証明書の鍵と違う方式に替える（CMSAlgorithmProtection も揃えて署名し直す）と Certificate
#[test]
fn certificate_key_algorithm_differs_from_signature_algorithm() {
    let resp = edit_signer_info(&token_chain("keyalg"), |si| {
        si.signature_algorithm = Algorithm::MlDsa87.algorithm_identifier();
    });
    let resp = resign_with(
        &resp,
        "mldsa/tsa-65.p8",
        Algorithm::MlDsa65,
        DigestAlg::Sha512,
        |a| a,
    );
    let e = verify_err(&resp, &VerifyOptions::default());
    assert_err(
        &e,
        ErrorKind::Certificate,
        "証明書の鍵のアルゴリズムが署名と一致しません",
    );
}

/// 署名属性の誤り（値が 2 つある・contentType が違う・messageDigest が違う）は Signature
#[test]
fn signed_attribute_errors() {
    let resp = token_chain("attrs");
    let two_values = |attrs: SetOfVec<Attribute>| {
        let list: Vec<Attribute> = attrs
            .iter()
            .map(|a| {
                if a.oid == oid::ATTR_CONTENT_TYPE {
                    let mut values = SetOfVec::new();
                    for o in [oid::ID_CT_TST_INFO, oid::ID_SIGNED_DATA] {
                        values
                            .insert(Any::from_der(&o.to_der().unwrap()).unwrap())
                            .unwrap();
                    }
                    Attribute { oid: a.oid, values }
                } else {
                    a.clone()
                }
            })
            .collect();
        SetOfVec::try_from(list).unwrap()
    };
    let wrong_ct =
        |attrs: SetOfVec<Attribute>| set_attr(&attrs, oid::ATTR_CONTENT_TYPE, &oid::ID_SIGNED_DATA);
    let wrong_md = |attrs: SetOfVec<Attribute>| {
        set_attr(
            &attrs,
            oid::ATTR_MESSAGE_DIGEST,
            &OctetString::new([0u8; 64]).unwrap(),
        )
    };
    let cases: Vec<(AttrsEdit, String)> = vec![
        (
            Box::new(two_values),
            format!(
                "署名属性 {} の値がちょうど 1 つではありません",
                oid::ATTR_CONTENT_TYPE
            ),
        ),
        (
            Box::new(wrong_ct),
            "contentType 属性が TSTInfo ではありません".into(),
        ),
        (Box::new(wrong_md), "messageDigest が一致しません".into()),
    ];
    for (edit, phrase) in cases {
        let bad = resign_with(
            &resp,
            "mldsa/tsa-65.p8",
            Algorithm::MlDsa65,
            DigestAlg::Sha512,
            edit,
        );
        let e = verify_err(&bad, &VerifyOptions::default());
        assert_err(&e, ErrorKind::Signature, &phrase);
    }
}

/// TSTInfo の tsa は、証明書の subject でなくても subjectAltName のどれかと一致すればよい（RFC 3161 2.4.2 節）
#[test]
fn tsa_name_matching_subject_alt_name() {
    let resp = token_chain("san");
    let r = TimeStampResp::from_der(&resp).unwrap();
    let mut tst = pqctsa::text::tst_info_unverified(r.time_stamp_token.as_ref().unwrap()).unwrap();
    let dns = GeneralName::DnsName(der::asn1::Ia5String::new("tsa.example.test").unwrap());
    let san = SubjectAltName(vec![dns.clone()]);
    let leaf = cert_der("mldsa/tsa-65.der");
    let with_san = edit_cert(&leaf, |t| {
        t.extensions.push(Extension {
            extn_id: "2.5.29.17".parse().unwrap(),
            critical: false,
            extn_value: OctetString::new(san.to_der().unwrap()).unwrap(),
        });
    });
    tst.tsa = Some(dns);
    verify::check_tsa_name(&tst, &with_san).unwrap();
    // SAN のない証明書では一致しない
    let e = verify::check_tsa_name(&tst, &leaf).unwrap_err();
    assert_err(&e, ErrorKind::Certificate, "TSTInfo の tsa（TSA 名）");
    // SAN にない別の名前も一致しない
    let other_name = Name::from_str("CN=Other TSA,O=PQC TSA Test").unwrap();
    tst.tsa = Some(GeneralName::DirectoryName(other_name));
    let e = verify::check_tsa_name(&tst, &with_san).unwrap_err();
    assert_err(&e, ErrorKind::Certificate, "一致しません");
}

/// 自己署名の証明書に着いたが、それが指定した信頼点でないときは Untrusted
#[test]
fn self_signed_certificate_that_is_not_an_anchor() {
    let resp = token_tsa_only("selfsigned");
    let opts = anchors(
        vec![cert_der("revocation/root.der")],
        vec![cert_der("mldsa/inter.der"), cert_der("mldsa/root.der")],
    );
    let e = verify_err(&resp, &opts);
    assert_err(
        &e,
        ErrorKind::Untrusted,
        "自己署名の証明書ですが、指定した信頼点ではありません",
    );
}

/// 中間 CA の公開鍵を壊したトークン（発行者の候補の鍵で署名を検証できない）
fn broken_issuer_key_error() -> pqctsa::Error {
    let resp = token_tsa_only("badkey");
    let inter = cert_der("mldsa/inter.der");
    let broken = edit_cert(&inter, |t| {
        let mut pk = t
            .subject_public_key_info
            .subject_public_key
            .raw_bytes()
            .to_vec();
        pk[10] ^= 0xff;
        t.subject_public_key_info.subject_public_key =
            der::asn1::BitString::from_bytes(&pk).unwrap();
    });
    verify_err(
        &resp,
        &anchors(vec![cert_der("mldsa/root.der")], vec![broken]),
    )
}

/// 発行者の候補の鍵で署名を検証できない（中間 CA の公開鍵を壊した）ときは、検証の不合格になる
#[test]
fn issuer_candidate_with_wrong_key() {
    let e = broken_issuer_key_error();
    let text = format!("{e:#}");
    assert!(e.kind().is_verification_failure(), "{text}");
    assert!(text.contains("の鍵で署名を検証できません"), "{text}");
    assert!(text.contains("の発行者"), "{text}");
    assert!(
        text.contains("署名者の証明書を信頼点まで検証できません"),
        "{text}"
    );
}

/// チェーンの CA の署名が合わないときの種類は Untrusted のはず（ErrorKind::Untrusted の説明）。
/// いまは verify_signature の付けた Signature が内側で優先され、Signature になる
#[test]
fn issuer_candidate_with_wrong_key_is_untrusted() {
    let e = broken_issuer_key_error();
    assert_eq!(e.kind(), ErrorKind::Untrusted, "{e:#}");
}

/// 中間 CA の証明書の署名方式が pqctsa の知らないものなら、ルートまで検証できない（Untrusted）
#[test]
fn intermediate_signed_with_unknown_algorithm() {
    let resp = token_tsa_only("unkalg");
    let inter = with_outer_sig_alg(
        &cert_der("mldsa/inter.der"),
        alg_id("1.2.840.113549.1.1.11"),
    );
    let e = verify_err(
        &resp,
        &anchors(vec![cert_der("mldsa/root.der")], vec![inter]),
    );
    assert_err(
        &e,
        ErrorKind::Untrusted,
        "の署名方式（1.2.840.113549.1.1.11）は、pqctsa が扱う PQC（またはコンポジット）の署名方式ではないので受け入れません",
    );
}

/// 中間 CA の証明書の署名方式が発行者（ルート）の鍵と違えば Untrusted
#[test]
fn intermediate_signature_algorithm_differs_from_root_key() {
    let resp = token_tsa_only("mismatch");
    let inter = with_outer_sig_alg(
        &cert_der("mldsa/inter.der"),
        Algorithm::MlDsa44.algorithm_identifier(),
    );
    let e = verify_err(
        &resp,
        &anchors(vec![cert_der("mldsa/root.der")], vec![inter]),
    );
    assert_err(
        &e,
        ErrorKind::Untrusted,
        "の鍵のアルゴリズムが署名と一致しません",
    );
}

/// 発行者が CA でない（basicConstraints がない）、または keyUsage に keyCertSign がなければ Untrusted
#[test]
fn issuer_that_is_not_a_ca() {
    let resp = token_tsa_only("notca");
    let inter = cert_der("mldsa/inter.der");
    let bc_oid: ObjectIdentifier = "2.5.29.19".parse().unwrap();
    let ku_oid: ObjectIdentifier = "2.5.29.15".parse().unwrap();
    // 信頼点は署名を確かめないので、書き換えた中間 CA をそのまま信頼点にする
    let no_bc = edit_cert(&inter, |t| t.extensions.retain(|e| e.extn_id != bc_oid));
    let e = verify_err(&resp, &anchors(vec![no_bc], vec![]));
    assert_err(
        &e,
        ErrorKind::Untrusted,
        "は CA ではありません（basicConstraints の cA）",
    );

    let ku = KeyUsage(KeyUsages::DigitalSignature.into());
    let no_cert_sign = edit_cert(&inter, |t| {
        for e in &mut t.extensions {
            if e.extn_id == ku_oid {
                e.extn_value = OctetString::new(ku.to_der().unwrap()).unwrap();
            }
        }
    });
    let e = verify_err(&resp, &anchors(vec![no_cert_sign], vec![]));
    assert_err(
        &e,
        ErrorKind::Untrusted,
        "の keyUsage に keyCertSign がありません",
    );
}

/// 署名し直した証明書（同じ鍵・同じ名前）を信頼点にしても、元の中間 CA と同じに扱える
#[test]
fn reassembled_anchor_with_same_key_is_usable() {
    // assemble_cert の確認：中身を書き換えなければ元の証明書とバイト列まで同じ
    let inter = cert_der("mldsa/inter.der");
    let same = assemble_cert(
        &tbs_parts(&inter),
        inter.signature_algorithm().clone(),
        inter.signature().raw_bytes(),
    );
    assert_eq!(same.to_der().unwrap(), inter.to_der().unwrap());
    let v =
        verify::verify_response_with(&token_tsa_only("reasm"), None, &anchors(vec![same], vec![]))
            .unwrap();
    assert!(v.trusted);
}

/// 要求との照合：messageImprint が違えば Mismatch、要求が壊れていれば Format
#[test]
fn check_against_request_errors() {
    let v = verify::verify_response(&token_chain("req"), None).unwrap();
    let other = build(&QueryParams {
        hash: DigestAlg::Sha512,
        hashed_message: DigestAlg::Sha512.digest(b"other data"),
        req_policy: None,
        nonce: false,
        cert_req: false,
    })
    .unwrap();
    let e = verify::check_against_request(&v, &other).unwrap_err();
    assert_err(
        &e,
        ErrorKind::Mismatch,
        "messageImprint が要求と一致しません",
    );
    let e = verify::check_against_request(&v, b"\x30\x00").unwrap_err();
    assert_err(&e, ErrorKind::Format, "要求の形式が不正です");
    let e = verify::check_against_data(&v, b"other data").unwrap_err();
    assert_err(
        &e,
        ErrorKind::Mismatch,
        "データのハッシュが messageImprint と一致しません",
    );
    verify::check_against_data(&v, b"verify errors").unwrap();
}
