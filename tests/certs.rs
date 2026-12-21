//! トークンに入っている証明書を取り出す（`pqctsa certs`、`pqctsa::certs`）。
mod common;

use std::{fs, process::Command};

use cms::content_info::ContentInfo;
use der::{
    Decode, DecodePem, Encode,
    asn1::{Int, OctetString},
};
use pqctsa::{
    asn1::{MessageImprint, TimeStampReq, TimeStampResp},
    certs,
    signer::DigestAlg,
};
use x509_cert::Certificate;

use common::{POLICIES, issue, pki, setup};

fn cert_der(p: &str) -> Vec<u8> {
    fs::read(pki(p)).unwrap()
}

/// certReq と reqPolicy を選んで要求を作る
fn req(policy: &str, cert_req: bool) -> Vec<u8> {
    TimeStampReq {
        version: Int::new(&[1]).unwrap(),
        message_imprint: MessageImprint {
            hash_algorithm: DigestAlg::Sha512.algorithm_identifier(),
            hashed_message: OctetString::new(DigestAlg::Sha512.digest(b"certs")).unwrap(),
        },
        req_policy: Some(policy.parse().unwrap()),
        nonce: None,
        // DER では DEFAULT FALSE は書かない（書いた要求は TSA が拒否する）
        cert_req: cert_req.then_some(true),
        extensions: None,
    }
    .to_der()
    .unwrap()
}

#[test]
fn signer_and_chain_are_extracted_from_response_and_token() {
    for (i, (p, _, _, c)) in POLICIES.iter().enumerate() {
        let mut tsa = setup(&format!("certs-{i}"));
        let resp = issue(&mut tsa, p);
        let tc = certs::extract(&resp).unwrap();
        // 署名者は設定の TSA 証明書そのもの
        assert_eq!(
            tc.signer_cert().unwrap().to_der().unwrap(),
            cert_der(c),
            "{p}"
        );
        // トークン（ContentInfo）だけでも同じものが取れる
        let token = TimeStampResp::from_der(&resp)
            .unwrap()
            .time_stamp_token
            .unwrap();
        let tc2 = certs::extract(&token.to_der().unwrap()).unwrap();
        assert_eq!(tc.certs, tc2.certs);
        assert_eq!(tc.signer, tc2.signer);
        let tc3 =
            certs::from_token(&ContentInfo::from_der(&token.to_der().unwrap()).unwrap()).unwrap();
        assert_eq!(tc.certs, tc3.certs);
    }
}

#[test]
fn token_without_certificates_is_reported() {
    let mut tsa = setup("certs-nocert");
    let (resp, issued) = tsa.respond(&req(POLICIES[0].0, false));
    assert!(issued.is_some());
    let e = format!("{:#}", certs::extract(&resp).unwrap_err());
    assert!(e.contains("証明書が入っていません"), "{e}");
}

#[test]
fn rejected_response_and_other_files_are_reported() {
    let mut tsa = setup("certs-reject");
    let (resp, issued) = tsa.respond(&req("0.1.2.99.9", true));
    assert!(issued.is_none());
    let e = format!("{:#}", certs::extract(&resp).unwrap_err());
    assert!(e.contains("トークンがありません"), "{e}");
    // 要求のファイルは応答でもトークンでもない
    let e = format!(
        "{:#}",
        certs::extract(&req(POLICIES[0].0, true)).unwrap_err()
    );
    assert!(e.contains("でもありません"), "{e}");
}

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_pqctsa"))
}

#[test]
fn cli_writes_pem_and_der() {
    let mut tsa = setup("certs-cli");
    let resp = issue(&mut tsa, POLICIES[0].0);
    let dir = std::env::temp_dir().join(format!("pqctsa-certs-cli-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let tsr = dir.join("resp.tsr");
    fs::write(&tsr, &resp).unwrap();

    // 既定：全部を PEM で
    let pem = dir.join("certs.pem");
    let o = bin()
        .args(["certs", "-in"])
        .arg(&tsr)
        .arg("-out")
        .arg(&pem)
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let all = Certificate::load_pem_chain(&fs::read(&pem).unwrap()).unwrap();
    assert_eq!(all, certs::extract(&resp).unwrap().certs);
    assert!(String::from_utf8_lossy(&o.stderr).contains("署名者＝TSA 証明書"));

    // --signer --der：TSA 証明書だけを DER で
    let der_out = dir.join("tsa.der");
    let o = bin()
        .args(["certs", "--in"])
        .arg(&tsr)
        .args(["--signer", "--der", "--out"])
        .arg(&der_out)
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert_eq!(fs::read(&der_out).unwrap(), cert_der(POLICIES[0].3));

    // --signer だけ：TSA 証明書を PEM で標準出力に
    let o = bin()
        .args(["certs", "--in"])
        .arg(&tsr)
        .arg("--signer")
        .output()
        .unwrap();
    assert!(o.status.success());
    let c = Certificate::from_pem(&o.stdout).unwrap();
    assert_eq!(c.to_der().unwrap(), cert_der(POLICIES[0].3));

    // --der は --signer なしでは使えない（DER には 1 枚しか入らない）
    let o = bin()
        .args(["certs", "--in"])
        .arg(&tsr)
        .arg("--der")
        .output()
        .unwrap();
    assert!(!o.status.success());
}

/// reply -token_out：応答（.tsr）から中のトークン（.tst）だけを取り出す（openssl ts -reply -token_out）
#[test]
fn cli_reply_token_out() {
    let mut tsa = setup("token-out");
    let resp = issue(&mut tsa, POLICIES[0].0);
    let dir = std::env::temp_dir().join(format!("pqctsa-token-out-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let tsr = dir.join("resp.tsr");
    fs::write(&tsr, &resp).unwrap();

    let tst = dir.join("token.tst");
    let o = bin()
        .args(["reply", "-in"])
        .arg(&tsr)
        .args(["-token_out", "-out"])
        .arg(&tst)
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let got = fs::read(&tst).unwrap();
    // 応答の中のトークンとバイト単位で同じで、トークンとして検証できる
    let token = TimeStampResp::from_der(&resp)
        .unwrap()
        .time_stamp_token
        .unwrap();
    assert_eq!(got, token.to_der().unwrap());
    pqctsa::verify::verify_token(&ContentInfo::from_der(&got).unwrap(), None).unwrap();
    // certs はトークンのファイルも読める
    assert_eq!(
        certs::extract(&got).unwrap().certs,
        certs::extract(&resp).unwrap().certs
    );

    // --token-out の書き方も使える。-text とは一緒に使えない
    let o = bin()
        .args(["reply", "--in"])
        .arg(&tsr)
        .arg("--token-out")
        .output()
        .unwrap();
    assert!(o.status.success());
    assert_eq!(o.stdout, got);
    let o = bin()
        .args(["reply", "-in"])
        .arg(&tsr)
        .args(["-token_out", "-text"])
        .output()
        .unwrap();
    assert!(!o.status.success());

    // 拒否の応答にはトークンがない
    let (rej, issued) = tsa.respond(&req("0.1.2.99.9", true));
    assert!(issued.is_none());
    let rej_path = dir.join("reject.tsr");
    fs::write(&rej_path, &rej).unwrap();
    let o = bin()
        .args(["reply", "-in"])
        .arg(&rej_path)
        .arg("-token_out")
        .output()
        .unwrap();
    assert!(!o.status.success());
    assert!(String::from_utf8_lossy(&o.stderr).contains("トークンがありません"));
}
