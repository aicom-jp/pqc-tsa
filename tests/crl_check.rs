//! CRL（src/crl.rs）の読み込みと失効の確認の試験。PEM の CRL の読み込みと、その誤り、
//! 失効の理由ごとの扱い（RFC 3161 4 節）、使えない CRL（署名方式・鍵・cRLSign・拡張・日時）を確かめる。
//! CRL は試験の中で、試験用 PKI（testdata/pki/mldsa）の CA の鍵で作る。
mod common;

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use common::{cert_der, edit_cert, pem_signer, pki};
use der::{
    Encode,
    asn1::{BitString, ObjectIdentifier, OctetString},
};
use pqctsa::{
    ErrorKind,
    config::Config,
    crl::parse_crls,
    request::{QueryParams, build},
    serial::SerialAllocator,
    signer::{Algorithm, DigestAlg, TokenSigner},
    tsa::Tsa,
    verify::{self, VerifyOptions},
};
use x509_cert::{
    Certificate,
    crl::{CertificateList, RevokedCert, TbsCertList},
    ext::{
        Extension,
        pkix::{CrlReason, KeyUsage, KeyUsages},
    },
    time::Time,
};

/// 中間 CA まで入れた ML-DSA-65 のトークン（TSA 証明書 ← 中間 CA ← ルート）
fn token(name: &str) -> Vec<u8> {
    let dir = common::fresh_dir(name);
    let text = format!(
        "[tsa]\ndefault_policy = \"0.1.2.1.1\"\n[serial]\nstate_file = \"serial.state\"\nregistry_file = \"serial.registry\"\nreserve = 3\n\
         [[policy]]\noid = \"0.1.2.1.1\"\nalgorithm = \"ml-dsa-65\"\nkey = \"{}\"\ncert = \"{}\"\nchain = [\"{}\"]\n",
        pki("mldsa/tsa-65.p8"),
        pki("mldsa/tsa-65.der"),
        pki("mldsa/inter.der"),
    );
    let path = dir.join("tsa.toml");
    std::fs::write(&path, text).unwrap();
    let cfg = Config::load(&path).unwrap();
    SerialAllocator::init(&cfg.serial.state_file, &cfg.serial.registry_file, 1, 1).unwrap();
    let req = build(&QueryParams {
        hash: DigestAlg::Sha512,
        hashed_message: DigestAlg::Sha512.digest(b"crl"),
        req_policy: None,
        nonce: true,
        cert_req: true,
    })
    .unwrap();
    let (resp, issued) = Tsa::from_config(&cfg).unwrap().respond(&req);
    assert!(issued.is_some());
    resp
}

/// 今から `delta_secs` 秒ずらした時刻（秒単位に丸める）
fn time(delta_secs: i64) -> Time {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        .cast_signed();
    let t = UNIX_EPOCH + Duration::from_secs((now + delta_secs).cast_unsigned());
    Time::try_from(t).unwrap()
}

struct Ca {
    cert: Certificate,
    key: Box<dyn TokenSigner>,
}

fn root() -> Ca {
    Ca {
        cert: cert_der("mldsa/root.der"),
        key: pem_signer(Algorithm::MlDsa87, "mldsa/root.key"),
    }
}

fn inter() -> Ca {
    Ca {
        cert: cert_der("mldsa/inter.der"),
        key: pem_signer(Algorithm::MlDsa87, "mldsa/inter.key"),
    }
}

/// `ca` の出す CRL の中身（1 時間前に発行、1 日後に次回更新、`entries` を失効させる）
fn tbs(ca: &Ca, entries: Vec<RevokedCert>) -> TbsCertList {
    TbsCertList {
        version: x509_cert::Version::V2,
        signature: ca.key.algorithm().algorithm_identifier(),
        issuer: ca.cert.tbs_certificate().subject().clone(),
        this_update: time(-3600),
        next_update: Some(time(86400)),
        revoked_certificates: (!entries.is_empty()).then_some(entries),
        crl_extensions: None,
    }
}

/// `tbs` を `ca` の鍵で署名した CRL（外側の署名方式は tbs.signature と同じにする）
fn sign(ca: &Ca, tbs: TbsCertList) -> CertificateList {
    let sig = ca.key.sign(&tbs.to_der().unwrap()).unwrap();
    CertificateList {
        signature_algorithm: tbs.signature.clone(),
        tbs_cert_list: tbs,
        signature: BitString::from_bytes(&sig).unwrap(),
    }
}

fn reason_ext(r: CrlReason) -> Extension {
    Extension {
        extn_id: "2.5.29.21".parse().unwrap(),
        critical: false,
        extn_value: OctetString::new(r.to_der().unwrap()).unwrap(),
    }
}

/// TSA 証明書（mldsa/tsa-65.der）の失効のエントリ
fn tsa_entry(when: Time, exts: Vec<Extension>) -> RevokedCert {
    RevokedCert {
        serial_number: cert_der("mldsa/tsa-65.der")
            .tbs_certificate()
            .serial_number()
            .clone(),
        revocation_date: when,
        crl_entry_extensions: (!exts.is_empty()).then_some(exts),
    }
}

/// 中間 CA が出した CRL（`inter_crl`）と、ルートの出した空の CRL で検証する
fn verify_with(resp: &[u8], crls: Vec<CertificateList>) -> pqctsa::Result<verify::Verified> {
    verify_with_anchor(resp, crls, root().cert)
}

fn verify_with_anchor(
    resp: &[u8],
    crls: Vec<CertificateList>,
    anchor: Certificate,
) -> pqctsa::Result<verify::Verified> {
    let opts = VerifyOptions {
        trust_anchors: vec![anchor],
        crls,
        ..Default::default()
    };
    verify::verify_response_with(resp, None, &opts)
}

fn root_crl() -> CertificateList {
    let r = root();
    sign(&r, tbs(&r, vec![]))
}

fn assert_err(e: &pqctsa::Error, kind: ErrorKind, phrase: &str) {
    let text = format!("{e:#}");
    assert_eq!(e.kind(), kind, "{text}");
    assert!(text.contains(phrase), "「{phrase}」がありません: {text}");
}

/// PEM の CRL を読める。1 つのファイルに複数あれば、間の文を飛ばしてすべて読む
#[test]
fn pem_crls_are_parsed() {
    let der = std::fs::read(pki("revocation/root.crl")).unwrap();
    let pem = pem_rfc7468::encode_string("X509 CRL", pem_rfc7468::LineEnding::LF, &der).unwrap();
    let one = parse_crls(pem.as_bytes()).unwrap();
    assert_eq!(one.len(), 1);
    assert_eq!(one[0].to_der().unwrap(), der);

    let two = format!("{pem}\n# 2 つ目\n{pem}");
    let v = parse_crls(two.as_bytes()).unwrap();
    assert_eq!(v.len(), 2);
    assert_eq!(v[1].to_der().unwrap(), der);
}

/// PEM の誤り（UTF-8 でない・終わりの行がない・CRL がない・中身が壊れている）と、壊れた DER は Format
#[test]
fn malformed_crl_files() {
    let der = std::fs::read(pki("revocation/root.crl")).unwrap();
    let pem = pem_rfc7468::encode_string("X509 CRL", pem_rfc7468::LineEnding::LF, &der).unwrap();
    let no_end = pem.replace("-----END X509 CRL-----", "");
    let cert_pem = std::fs::read(pki("mldsa/root.pem")).unwrap();
    let garbage = pem_rfc7468::encode_string(
        "X509 CRL",
        pem_rfc7468::LineEnding::LF,
        &[0x30, 0x03, 0x02, 0x01, 0x01],
    )
    .unwrap();
    let mut not_utf8 = b"-----BEGIN X509 CRL-----\n".to_vec();
    not_utf8.extend([0xff, 0xfe, 0xfd]);
    let cases: [(&[u8], &str); 5] = [
        (&not_utf8, "CRL の PEM が UTF-8 ではありません"),
        (no_end.as_bytes(), "CRL の PEM の終わりがありません"),
        (&cert_pem, "PEM に CRL（X509 CRL）がありません"),
        (garbage.as_bytes(), "CRL の形式が不正です"),
        (&der[..der.len() - 1], "CRL の形式が不正です"),
    ];
    for (input, phrase) in cases {
        let e = parse_crls(input).unwrap_err();
        assert_err(&e, ErrorKind::Format, phrase);
    }
}

/// 自分で作った CRL（失効なし）なら、チェーンの両方の段で失効を確かめられる
#[test]
fn generated_crls_without_entries_pass() {
    let i = inter();
    let v = verify_with(
        &token("gen-ok"),
        vec![sign(&i, tbs(&i, vec![])), root_crl()],
    )
    .unwrap();
    assert!(v.trusted && v.revocation_checked);
    assert!(v.warnings.is_empty(), "{:?}", v.warnings);
}

const BENIGN: [(CrlReason, &str); 4] = [
    (CrlReason::Unspecified, "unspecified"),
    (CrlReason::AffiliationChanged, "affiliationChanged"),
    (CrlReason::Superseded, "superseded"),
    (CrlReason::CessationOfOperation, "cessationOfOperation"),
];

const FATAL: [(CrlReason, &str); 6] = [
    (CrlReason::KeyCompromise, "keyCompromise"),
    (CrlReason::CaCompromise, "cACompromise"),
    (CrlReason::CertificateHold, "certificateHold"),
    (CrlReason::RemoveFromCRL, "removeFromCRL"),
    (CrlReason::PrivilegeWithdrawn, "privilegeWithdrawn"),
    (CrlReason::AaCompromise, "aACompromise"),
];

/// 救える理由（unspecified など）は、genTime が失効より前なら警告つきで有効、後なら無効（RFC 3161 4 節）
#[test]
fn benign_reasons_depend_on_the_revocation_date() {
    let resp = token("benign");
    let i = inter();
    for (r, name) in BENIGN {
        // 失効の日時が genTime より後
        let crl = sign(
            &i,
            tbs(&i, vec![tsa_entry(time(3600), vec![reason_ext(r)])]),
        );
        let v = verify_with(&resp, vec![crl, root_crl()]).unwrap();
        assert!(v.revocation_checked);
        assert_eq!(v.warnings.len(), 1, "{:?}", v.warnings);
        assert!(v.warnings[0].contains(name), "{:?}", v.warnings);
        assert!(v.warnings[0].contains("RFC 3161 4 節"), "{:?}", v.warnings);

        // 失効の日時が genTime より前
        let crl = sign(
            &i,
            tbs(&i, vec![tsa_entry(time(-1800), vec![reason_ext(r)])]),
        );
        let e = verify_with(&resp, vec![crl, root_crl()]).unwrap_err();
        assert_err(&e, ErrorKind::Revoked, "genTime はそれより後です");
        assert!(e.to_string().contains("失効の確認に失敗しました"), "{e}");
        assert!(format!("{e:#}").contains(name), "{e:#}");
    }
}

/// 救えない理由（keyCompromise など）は、失効の日時が genTime より後でも無効
#[test]
fn fatal_reasons_invalidate_every_token() {
    let resp = token("fatal");
    let i = inter();
    for (r, name) in FATAL {
        let crl = sign(
            &i,
            tbs(&i, vec![tsa_entry(time(3600), vec![reason_ext(r)])]),
        );
        let e = verify_with(&resp, vec![crl, root_crl()]).unwrap_err();
        assert_err(
            &e,
            ErrorKind::Revoked,
            "この鍵の署名はいつのものでも無効です",
        );
        assert!(format!("{e:#}").contains(name), "{e:#}");
    }
}

/// エントリの拡張：クリティカルな知らない拡張は失敗、クリティカルでなければ無視、理由が壊れていれば失敗
#[test]
fn crl_entry_extensions() {
    let resp = token("entry");
    let i = inter();
    let unknown = |critical| Extension {
        extn_id: "1.2.3.4".parse().unwrap(),
        critical,
        extn_value: OctetString::new([0x05, 0x00]).unwrap(),
    };
    let crl = sign(
        &i,
        tbs(&i, vec![tsa_entry(time(3600), vec![unknown(true)])]),
    );
    let e = verify_with(&resp, vec![crl, root_crl()]).unwrap_err();
    assert_err(
        &e,
        ErrorKind::Revoked,
        "CRL のエントリに対応していないクリティカルな拡張（1.2.3.4）があります",
    );

    // クリティカルでない知らない拡張だけなら、理由のない失効と同じ
    let crl = sign(
        &i,
        tbs(&i, vec![tsa_entry(time(3600), vec![unknown(false)])]),
    );
    let e = verify_with(&resp, vec![crl, root_crl()]).unwrap_err();
    assert_err(&e, ErrorKind::Revoked, "理由の記載なし");

    // 理由（ENUMERATED）として読めない
    let bad_reason = Extension {
        extn_id: "2.5.29.21".parse().unwrap(),
        critical: false,
        extn_value: OctetString::new([0x04, 0x00]).unwrap(),
    };
    let crl = sign(&i, tbs(&i, vec![tsa_entry(time(3600), vec![bad_reason])]));
    let e = verify_with(&resp, vec![crl, root_crl()]).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Revoked, "{e:#}");
}

/// 使えない CRL（署名方式・鍵・拡張・日時）しかなければ、失効を確かめられない（Revoked）
#[test]
fn unusable_crls() {
    let resp = token("unusable");
    let i = inter();
    let rsa: ObjectIdentifier = "1.2.840.113549.1.1.11".parse().unwrap();
    let mut cases: Vec<(CertificateList, String)> = Vec::new();

    // 内側（tbs.signature）と外側の署名方式が違う
    let mut c = sign(&i, tbs(&i, vec![]));
    c.signature_algorithm = Algorithm::MlDsa65.algorithm_identifier();
    cases.push((c, "の CRL の署名方式が内外で一致しません".into()));

    // pqctsa の知らない署名方式
    let mut t = tbs(&i, vec![]);
    t.signature.oid = rsa;
    cases.push((
        sign(&i, t),
        format!("の CRL の署名方式（{rsa}）は、pqctsa が扱う PQC（またはコンポジット）の署名方式ではないので受け入れません"),
    ));

    // 発行者の鍵（ML-DSA-87）と違う署名方式
    let mut t = tbs(&i, vec![]);
    t.signature = Algorithm::MlDsa65.algorithm_identifier();
    cases.push((
        sign(&i, t),
        "の鍵のアルゴリズムが CRL の署名と一致しません".into(),
    ));

    // クリティカルな知らない拡張（差分 CRL など）
    let mut t = tbs(&i, vec![]);
    t.crl_extensions = Some(vec![Extension {
        extn_id: "1.2.3.5".parse().unwrap(),
        critical: true,
        extn_value: OctetString::new([0x05, 0x00]).unwrap(),
    }]);
    cases.push((
        sign(&i, t),
        "の CRL に対応していないクリティカルな拡張（1.2.3.5）があります".into(),
    ));

    // 発行日時がまだ来ていない
    let mut t = tbs(&i, vec![]);
    t.this_update = time(3600);
    cases.push((sign(&i, t), "の CRL の発行日時".into()));

    // 次回更新日時がない
    let mut t = tbs(&i, vec![]);
    t.next_update = None;
    cases.push((
        sign(&i, t),
        "の CRL に次回更新日時（nextUpdate）がありません".into(),
    ));

    for (crl, phrase) in cases {
        let e = verify_with(&resp, vec![crl, root_crl()]).unwrap_err();
        assert_err(&e, ErrorKind::Revoked, &phrase);
        assert!(
            format!("{e:#}").contains("の失効を確かめられません"),
            "{e:#}"
        );
    }
}

/// 発行者の keyUsage に cRLSign がなければ、その発行者の CRL は使えない
#[test]
fn issuer_without_crl_sign() {
    let resp = token("crlsign");
    let i = inter();
    let ku_oid: ObjectIdentifier = "2.5.29.15".parse().unwrap();
    let ku = KeyUsage(KeyUsages::KeyCertSign.into());
    // 信頼点は署名を確かめないので、keyUsage を書き換えたルートをそのまま信頼点にする
    let anchor = edit_cert(&root().cert, |t| {
        for e in &mut t.extensions {
            if e.extn_id == ku_oid {
                e.extn_value = OctetString::new(ku.to_der().unwrap()).unwrap();
            }
        }
    });
    let e =
        verify_with_anchor(&resp, vec![sign(&i, tbs(&i, vec![])), root_crl()], anchor).unwrap_err();
    assert_err(
        &e,
        ErrorKind::Revoked,
        "の keyUsage に cRLSign がありません",
    );
}

/// 使える CRL が複数あれば、いちばん新しいもの（thisUpdate が最も後）で判断する
#[test]
fn newest_usable_crl_wins() {
    let resp = token("newest");
    let i = inter();
    let revoked = |this: i64| {
        let mut t = tbs(
            &i,
            vec![tsa_entry(
                time(-7200),
                vec![reason_ext(CrlReason::KeyCompromise)],
            )],
        );
        t.this_update = time(this);
        sign(&i, t)
    };
    let clean = |this: i64| {
        let mut t = tbs(&i, vec![]);
        t.this_update = time(this);
        sign(&i, t)
    };
    // 新しい CRL では失効していない（古い CRL の誤りを取り消した）
    verify_with(&resp, vec![revoked(-3000), clean(-60), root_crl()]).unwrap();
    // 新しい CRL で失効している
    let e = verify_with(&resp, vec![clean(-3000), revoked(-60), root_crl()]).unwrap_err();
    assert_err(&e, ErrorKind::Revoked, "keyCompromise");
}

/// 中間 CA の失効は、ルートの出した CRL で確かめる（チェーンの 2 段目）
#[test]
fn intermediate_revoked_by_root() {
    let resp = token("inter-rev");
    let i = inter();
    let r = root();
    let entry = RevokedCert {
        serial_number: i.cert.tbs_certificate().serial_number().clone(),
        revocation_date: time(-60),
        crl_entry_extensions: Some(vec![reason_ext(CrlReason::CaCompromise)]),
    };
    let crl = sign(&r, tbs(&r, vec![entry]));
    let e = verify_with(&resp, vec![sign(&i, tbs(&i, vec![])), crl]).unwrap_err();
    assert_err(&e, ErrorKind::Revoked, "Test Intermediate CA");
    assert!(format!("{e:#}").contains("cACompromise"), "{e:#}");
}

/// 中間 CA の出した、署名を壊した CRL で検証した結果
fn broken_signature_error() -> pqctsa::Error {
    let resp = token("badsig");
    let i = inter();
    let mut crl = sign(&i, tbs(&i, vec![]));
    let mut sig = crl.signature.raw_bytes().to_vec();
    sig[0] ^= 0xff;
    crl.signature = BitString::from_bytes(&sig).unwrap();
    verify_with(&resp, vec![crl, root_crl()]).unwrap_err()
}

/// 署名の壊れた CRL しかなければ、失効を確かめられない（検証の不合格）
#[test]
fn crl_with_broken_signature() {
    let e = broken_signature_error();
    let text = format!("{e:#}");
    assert!(e.kind().is_verification_failure(), "{text}");
    assert!(text.contains("の失効を確かめられません"), "{text}");
    assert!(text.contains("の CRL の署名を検証できません"), "{text}");
}

/// 失効を確かめられないときの種類は Revoked のはず（ErrorKind::Revoked の説明）。
/// いまは verify_signature の付けた Signature が内側で優先され、Signature になる
#[test]
fn crl_with_broken_signature_is_revoked_kind() {
    let e = broken_signature_error();
    assert_eq!(e.kind(), ErrorKind::Revoked, "{e:#}");
}
