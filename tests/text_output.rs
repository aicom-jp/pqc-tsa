//! 要求・応答の文での表示（src/text.rs。openssl ts -text に当たる）の試験。
//! 拒否の応答、status の各値、TSTInfo の任意の項目（accuracy・ordering・nonce・tsa・extensions）の表示と、
//! 形式の誤りの種類（Format）を確かめる。
mod common;

use cms::{content_info::ContentInfo, signed_data::SignedData};
use common::{edit_signed_data, setup};
use der::{
    Any, Decode, Encode,
    asn1::{Ia5String, Int, OctetString},
};
use pqctsa::{
    ErrorKind,
    asn1::{
        Accuracy, FailureInfo, MessageImprint, PkiStatusInfo, TimeStampReq, TimeStampResp, TstInfo,
        status,
    },
    request::Reject,
    signer::DigestAlg,
    text::{request_text, response_text, tst_info_unverified},
    tsa::rejection,
};
use x509_cert::ext::{Extension, pkix::name::GeneralName};

fn ext() -> Extension {
    Extension {
        extn_id: "1.2.3.4".parse().unwrap(),
        critical: false,
        extn_value: OctetString::new([0x05, 0x00]).unwrap(),
    }
}

fn assert_has(text: &str, lines: &[&str]) {
    for l in lines {
        assert!(text.contains(l), "「{l}」がありません:\n{text}");
    }
}

/// 発行した応答のトークンの TSTInfo を `edit` で書き換えた応答（署名し直さない。表示は署名を確かめない）
fn with_tst(name: &str, edit: impl FnOnce(&mut TstInfo)) -> Vec<u8> {
    let mut tsa = setup(name);
    let resp = common::issue(&mut tsa, "0.1.2.1.1");
    edit_signed_data(&resp, |sd| {
        let os: OctetString = sd
            .encap_content_info
            .econtent
            .as_ref()
            .unwrap()
            .decode_as()
            .unwrap();
        let mut tst = TstInfo::from_der(os.as_bytes()).unwrap();
        edit(&mut tst);
        let os = OctetString::new(tst.to_der().unwrap()).unwrap();
        sd.encap_content_info.econtent = Some(Any::encode_from(&os).unwrap());
    })
}

/// 要求の任意の項目（reqPolicy・nonce・certReq・extensions）と、知らないハッシュの OID を表示する
#[test]
fn request_with_every_optional_field() {
    let req = TimeStampReq {
        version: Int::new(&[1]).unwrap(),
        message_imprint: MessageImprint {
            hash_algorithm: common::alg_id("1.2.3.99"),
            hashed_message: OctetString::new([0xab; 4]).unwrap(),
        },
        req_policy: Some("0.1.2.1.1".parse().unwrap()),
        nonce: Some(Int::new(&[0x12, 0x34]).unwrap()),
        cert_req: Some(true),
        extensions: Some(vec![ext()]),
    }
    .to_der()
    .unwrap();
    let t = request_text(&req).unwrap();
    assert_has(
        &t,
        &[
            "Version: 01",
            "Hash Algorithm: 1.2.3.99",
            "Message data: abababab",
            "Policy OID: 0.1.2.1.1",
            "Nonce: 0x1234",
            "Certificate required: true",
            "Extensions: present",
        ],
    );
}

/// 要求として読めないものは Format
#[test]
fn malformed_request_is_a_format_error() {
    let e = request_text(b"\x30\x03\x02\x01\x01").unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Format, "{e:#}");
    assert!(e.to_string().contains("要求の形式が不正です"), "{e}");
}

/// 拒否の応答：status・statusString・failInfo を表示し、TSTInfo はないと書く
#[test]
fn rejection_response() {
    let resp = rejection(Reject::new(
        FailureInfo::BadAlg,
        "hash algorithm not accepted",
    ));
    let t = response_text(&resp).unwrap();
    assert_has(
        &t,
        &[
            "Status: Rejected.",
            "Status description: hash algorithm not accepted",
            "Failure info: BadAlg",
            "TST info: not included",
        ],
    );
}

/// grantedWithMods と、それ以外の status の値（waiting など）の表示。statusString は複数を「 / 」でつなぐ
#[test]
fn other_status_values() {
    for (st, label) in [
        (
            status::GRANTED_WITH_MODS,
            "Status: Granted with modifications.",
        ),
        (3, "Status: Other."),
        (5, "Status: Other."),
    ] {
        let resp = TimeStampResp {
            status: PkiStatusInfo {
                status: st,
                status_string: Some(vec!["one".into(), "two".into()]),
                fail_info: None,
            },
            time_stamp_token: None,
        }
        .to_der()
        .unwrap();
        let t = response_text(&resp).unwrap();
        assert_has(&t, &[label, "Status description: one / two"]);
        assert!(!t.contains("Failure info"), "{t}");
    }
}

/// TSTInfo の任意の項目（accuracy の 3 つ・ordering・nonce・tsa の directoryName・extensions）をすべて表示する
#[test]
fn tst_info_with_every_optional_field() {
    let name: x509_cert::name::Name = "CN=Text TSA,O=PQC TSA Test".parse().unwrap();
    let resp = with_tst("text-all", |t| {
        t.accuracy = Some(Accuracy {
            seconds: Some(1),
            millis: Some(2),
            micros: Some(3),
        });
        t.ordering = Some(true);
        t.nonce = Some(Int::new(&[0x7f, 0x01]).unwrap());
        t.tsa = Some(GeneralName::DirectoryName(name));
        t.extensions = Some(vec![ext()]);
    });
    let t = response_text(&resp).unwrap();
    assert_has(
        &t,
        &[
            "Status: Granted.",
            "TST info:",
            "Policy OID: 0.1.2.1.1",
            "Hash Algorithm: SHA-512",
            "Accuracy: 1 seconds, 2 millis, 3 micros",
            "Ordering: yes",
            "Nonce: 0x7f01",
            "TSA: DirName:CN=Text TSA,O=PQC TSA Test",
            "Extensions: present",
        ],
    );
}

/// TSTInfo の任意の項目がないときの表示と、directoryName 以外の tsa（dNSName）の表示
#[test]
fn tst_info_without_optional_fields() {
    let resp = with_tst("text-none", |t| {
        t.accuracy = None;
        t.ordering = Some(false);
        t.nonce = None;
        t.tsa = Some(GeneralName::DnsName(
            Ia5String::new("tsa.example.test").unwrap(),
        ));
        t.message_imprint.hash_algorithm = DigestAlg::Sha3_256.algorithm_identifier();
    });
    let t = response_text(&resp).unwrap();
    assert_has(
        &t,
        &[
            "Accuracy: unspecified",
            "Ordering: no",
            "Nonce: unspecified",
            "TSA: DnsName",
            "tsa.example.test",
            "Hash Algorithm: SHA3-256",
            "Extensions: none",
        ],
    );
    // accuracy の一部だけがあるときは、ない項目を 0 と書く
    let resp = with_tst("text-acc", |t| {
        t.accuracy = Some(Accuracy {
            seconds: None,
            millis: Some(500),
            micros: None,
        });
    });
    let t = response_text(&resp).unwrap();
    assert_has(&t, &["Accuracy: 0 seconds, 500 millis, 0 micros"]);
}

/// トークンから TSTInfo を取り出せないもの（SignedData でない・eContent がない・TSTInfo でない）は Format
#[test]
fn tst_info_extraction_errors() {
    let mut tsa = setup("text-err");
    let resp = common::issue(&mut tsa, "0.1.2.1.1");
    let token = TimeStampResp::from_der(&resp)
        .unwrap()
        .time_stamp_token
        .unwrap();

    let not_sd = ContentInfo {
        content_type: token.content_type,
        content: Any::from_der(&[0x05, 0x00]).unwrap(),
    };
    let no_econtent = edit_token(&token, |sd| sd.encap_content_info.econtent = None);
    let not_tst = edit_token(&token, |sd| {
        sd.encap_content_info.econtent =
            Some(Any::encode_from(&OctetString::new([0x30, 0x00]).unwrap()).unwrap());
    });
    for (t, phrase) in [
        (not_sd, "SignedData の形式が不正です"),
        (no_econtent, "TSTInfo がありません"),
        (not_tst.clone(), "TSTInfo の形式が不正です"),
    ] {
        let e = tst_info_unverified(&t).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Format, "{e:#}");
        assert!(format!("{e:#}").contains(phrase), "{e:#}");
    }
    // 応答の表示でも同じ誤りになる
    let mut r = TimeStampResp::from_der(&resp).unwrap();
    r.time_stamp_token = Some(not_tst);
    let e = response_text(&r.to_der().unwrap()).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Format, "{e:#}");
    assert!(
        format!("{e:#}").contains("TSTInfo の形式が不正です"),
        "{e:#}"
    );
    // 応答として読めないもの
    let e = response_text(b"\x30\x00").unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Format, "{e:#}");
    assert!(e.to_string().contains("応答の形式が不正です"), "{e}");
}

fn edit_token(token: &ContentInfo, edit: impl FnOnce(&mut SignedData)) -> ContentInfo {
    let mut sd: SignedData = token.content.decode_as().unwrap();
    edit(&mut sd);
    ContentInfo {
        content_type: token.content_type,
        content: Any::encode_from(&sd).unwrap(),
    }
}
