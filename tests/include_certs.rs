//! トークンに入れる証明書の範囲（ポリシーの include_certs：tsa・chain・root）と、起動時の証明書の連なりの検査。
mod common;

use std::fs;

use cms::{cert::CertificateChoices, signed_data::SignedData};
use common::{issue, pki};
use der::{Decode, Encode};
use pqctsa::{asn1::TimeStampResp, config::Config, serial::SerialAllocator, tsa::Tsa, verify};
use x509_cert::Certificate;

const P_TSA: &str = "0.1.2.9.1";
const P_CHAIN: &str = "0.1.2.9.2";
const P_ROOT: &str = "0.1.2.9.3";

fn tsa_from(name: &str, policies: &str) -> anyhow::Result<Tsa> {
    let dir = std::env::temp_dir().join(format!("pqctsa-ic-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir)?;
    let text = format!(
        "[tsa]\ndefault_policy = \"{P_CHAIN}\"\n[serial]\nstate_file = \"serial.state\"\nregistry_file = \"serial.registry\"\nreserve = 3\n{policies}"
    );
    let path = dir.join("tsa.toml");
    fs::write(&path, text)?;
    let cfg = Config::load(&path)?;
    SerialAllocator::init(&cfg.serial.state_file, &cfg.serial.registry_file, 1, 1)?;
    Ok(Tsa::from_config(&cfg)?)
}

/// ML-DSA-65 の鍵と証明書のポリシー。`extra` に include_certs・chain・root を書く
fn mldsa(oid: &str, extra: &str) -> String {
    format!(
        "[[policy]]\noid = \"{oid}\"\nalgorithm = \"ml-dsa-65\"\nkey = \"{}\"\ncert = \"{}\"\n{extra}\n",
        pki("mldsa/tsa-65.p8"),
        pki("mldsa/tsa-65.der")
    )
}

fn chain_root() -> String {
    format!(
        "chain = [\"{}\"]\nroot = \"{}\"\n",
        pki("mldsa/inter.der"),
        pki("mldsa/root.der")
    )
}

/// トークンの certificates を、主体者名の集合で返す
fn subjects(resp: &[u8]) -> Vec<String> {
    let r = TimeStampResp::from_der(resp).unwrap();
    let sd: SignedData = r.time_stamp_token.unwrap().content.decode_as().unwrap();
    let mut v: Vec<String> = sd
        .certificates
        .iter()
        .flat_map(|cs| cs.0.iter())
        .map(|c| match c {
            CertificateChoices::Certificate(c) => c.tbs_certificate().subject().to_string(),
            CertificateChoices::Other(_) => panic!("証明書以外が入っている"),
        })
        .collect();
    v.sort();
    v
}

fn subject_of(p: &str) -> String {
    Certificate::from_der(&fs::read(pki(p)).unwrap())
        .unwrap()
        .tbs_certificate()
        .subject()
        .to_string()
}

#[test]
fn includes_certificates_by_policy() {
    let policies = [
        mldsa(P_TSA, &format!("include_certs = \"tsa\"\n{}", chain_root())),
        mldsa(P_CHAIN, &chain_root()), // 既定は chain
        mldsa(
            P_ROOT,
            &format!("include_certs = \"root\"\n{}", chain_root()),
        ),
    ]
    .concat();
    let mut tsa = tsa_from("by-policy", &policies).unwrap();
    let (t, i, r) = (
        subject_of("mldsa/tsa-65.der"),
        subject_of("mldsa/inter.der"),
        subject_of("mldsa/root.der"),
    );
    let sorted = |mut v: Vec<String>| {
        v.sort();
        v
    };
    for (p, want) in [
        (P_TSA, vec![t.clone()]),
        (P_CHAIN, sorted(vec![t.clone(), i.clone()])),
        (P_ROOT, sorted(vec![t.clone(), i.clone(), r.clone()])),
    ] {
        let resp = issue(&mut tsa, p);
        assert_eq!(subjects(&resp), want, "{p}");
        // どの範囲でもトークンだけで検証できる（signingCertificateV2 が指すのは TSA 証明書）
        verify::verify_response(&resp, None).unwrap_or_else(|e| panic!("{p}: {e:#}"));
    }
}

/// certReq=false なら、範囲の設定によらず証明書を入れない
#[test]
fn no_certificates_without_cert_req() {
    use der::asn1::{Int, OctetString};
    use pqctsa::{
        asn1::{MessageImprint, TimeStampReq},
        signer::DigestAlg,
    };
    let mut tsa = tsa_from(
        "no-req",
        &mldsa(
            P_CHAIN,
            &format!("include_certs = \"root\"\n{}", chain_root()),
        ),
    )
    .unwrap();
    let h = DigestAlg::Sha512;
    let req = TimeStampReq {
        version: Int::new(&[1]).unwrap(),
        message_imprint: MessageImprint {
            hash_algorithm: h.algorithm_identifier(),
            hashed_message: OctetString::new(h.digest(b"x")).unwrap(),
        },
        req_policy: None,
        nonce: None,
        cert_req: None, // DEFAULT FALSE は DER では省略する
        extensions: None,
    }
    .to_der()
    .unwrap();
    let (resp, issued) = tsa.respond(&req);
    assert!(issued.is_some());
    assert_eq!(subjects(&resp), [] as [String; 0]);
    let cert = Certificate::from_der(&fs::read(pki("mldsa/tsa-65.der")).unwrap()).unwrap();
    verify::verify_response(&resp, Some(&cert)).unwrap();
}

#[test]
fn refuses_bad_chain_configs() {
    let cases: [(&str, String, &str); 5] = [
        (
            "root なしで root を選ぶ",
            mldsa(
                P_CHAIN,
                &format!(
                    "include_certs = \"root\"\nchain = [\"{}\"]\n",
                    pki("mldsa/inter.der")
                ),
            ),
            "root（ルート CA 証明書）がありません",
        ),
        (
            "中間 CA を飛ばしてルートを chain に書く",
            mldsa(
                P_CHAIN,
                &format!("chain = [\"{}\"]\n", pki("mldsa/root.der")),
            ),
            "発行者名が次の証明書",
        ),
        (
            "別の系統のルート",
            mldsa(
                P_CHAIN,
                &format!(
                    "chain = [\"{}\"]\nroot = \"{}\"\n",
                    pki("mldsa/inter.der"),
                    pki("slhdsa/root.der")
                ),
            ),
            "発行者名が次の証明書",
        ),
        (
            "自己署名でないものを root に書く",
            mldsa(P_CHAIN, &format!("root = \"{}\"\n", pki("mldsa/inter.der"))),
            "自己署名ではありません",
        ),
        (
            "unknown な値",
            mldsa(P_CHAIN, "include_certs = \"all\"\n"),
            "設定ファイルの形式が不正です",
        ),
    ];
    for (i, (what, pol, msg)) in cases.into_iter().enumerate() {
        let e = match tsa_from(&format!("bad{i}"), &pol) {
            Ok(_) => panic!("{what}: 起動できてしまった"),
            Err(e) => format!("{e:#}"),
        };
        assert!(e.contains(msg), "{what}: {e}");
    }
}

/// SLH-DSA の系統（TSA 証明書をルートが直接発行）：chain は空で root だけ書ける
#[cfg(feature = "slh-dsa")]
#[test]
fn root_directly_above_tsa() {
    let pol = format!(
        "[[policy]]\noid = \"{P_CHAIN}\"\nalgorithm = \"slh-dsa-sha2-128s\"\nkey = \"{}\"\ncert = \"{}\"\nroot = \"{}\"\ninclude_certs = \"root\"\n",
        pki("slhdsa/tsa-128s.p8"),
        pki("slhdsa/tsa-128s.der"),
        pki("slhdsa/root.der")
    );
    let mut tsa = tsa_from("slh", &pol).unwrap();
    let resp = issue(&mut tsa, P_CHAIN);
    assert_eq!(subjects(&resp).len(), 2);
    verify::verify_response(&resp, None).unwrap();
}
