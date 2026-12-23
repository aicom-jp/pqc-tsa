//! SHAKE のダイジェスト（RFC 8702）と SLH-DSA の 192・256・SHAKE 系（RFC 9814）。
//!
//! - SLH-DSA-SHA2/SHAKE-192s・256s（CRYPTREC 暗号リストの改定案（2026年10月の意見募集）の PQC リストに載るもの）と SHAKE-128s、f 系の 6 種で発行・検証する
//! - SignerInfo の digestAlgorithm が RFC 9814 のとおり（SHA2-192・256 は SHA-512、SHAKE-128 は SHAKE128、
//!   SHAKE-192・256 は SHAKE256）で、parameters がないこと
//! - ML-DSA はポリシーの `digest` で SHAKE256・SHA3-512 を選べ、RFC 9882 の表 1 に満たないものは起動しない
mod common;

use std::fs;

use cms::signed_data::SignedData;
use common::{issue, issue_with, pki};
use der::Decode;
use pqctsa::{
    asn1::TimeStampResp, config::Config, serial::SerialAllocator, signer::DigestAlg, tsa::Tsa,
    verify,
};

fn tsa_from(name: &str, policies: &str) -> anyhow::Result<Tsa> {
    let dir = std::env::temp_dir().join(format!("pqctsa-sk-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir)?;
    let first = policies
        .lines()
        .find_map(|l| l.strip_prefix("oid = \""))
        .map_or_default(|s| s.trim_end_matches('"').to_string());
    let text = format!(
        "[tsa]\ndefault_policy = \"{first}\"\nenable_algorithms = [\"MLDSA65-ECDSA-P256-SHA512\"]\n[serial]\nstate_file = \"serial.state\"\nregistry_file = \"serial.registry\"\nreserve = 3\n{policies}"
    );
    let path = dir.join("tsa.toml");
    fs::write(&path, text)?;
    let cfg = Config::load(&path)?;
    SerialAllocator::init(&cfg.serial.state_file, &cfg.serial.registry_file, 1, 1)?;
    Ok(Tsa::from_config(&cfg)?)
}

fn policy(oid: &str, alg: &str, key: &str, cert: &str, extra: &str) -> String {
    format!(
        "[[policy]]\noid = \"{oid}\"\nalgorithm = \"{alg}\"\nkey = \"{}\"\ncert = \"{}\"\n{extra}\n",
        pki(key),
        pki(cert)
    )
}

/// 発行した応答の digestAlgorithm（OID、parameters の有無）
fn digest_of(resp: &[u8]) -> (DigestAlg, bool) {
    let r = TimeStampResp::from_der(resp).unwrap();
    let sd: SignedData = r.time_stamp_token.unwrap().content.decode_as().unwrap();
    let si = sd.signer_infos.0.iter().next().unwrap();
    (
        DigestAlg::from_oid(&si.digest_alg.oid).unwrap(),
        si.digest_alg.parameters.is_some(),
    )
}

#[cfg(feature = "slh-dsa")]
#[test]
fn slh_dsa_192_256_and_shake() {
    use DigestAlg::*;
    // (設定のアルゴリズム, 鍵と証明書の名前, 期待する digestAlgorithm)
    let cases = [
        ("slh-dsa-sha2-192s", "sha2-192s", Sha512),
        ("slh-dsa-shake-192s", "shake-192s", Shake256),
        ("slh-dsa-sha2-256s", "sha2-256s", Sha512),
        ("slh-dsa-shake-256s", "shake-256s", Shake256),
        ("slh-dsa-shake-128s", "shake-128s", Shake128),
    ];
    let mut pols = String::new();
    for (i, (alg, f, _)) in cases.iter().enumerate() {
        pols += &policy(
            &format!("0.1.2.5.{}", i + 1),
            alg,
            &format!("slhdsa/tsa-{f}.p8"),
            &format!("slhdsa/tsa-{f}.der"),
            &format!("root = \"{}\"", pki("slhdsa/root.der")),
        );
    }
    let mut tsa = tsa_from("slh", &pols).unwrap();
    for (i, (alg, _, want)) in cases.iter().enumerate() {
        let resp = issue(&mut tsa, &format!("0.1.2.5.{}", i + 1));
        assert_eq!(digest_of(&resp), (*want, false), "{alg}");
        let v = verify::verify_response(&resp, None).unwrap_or_else(|e| panic!("{alg}: {e:#}"));
        assert!(v.algorithm.name().eq_ignore_ascii_case(alg), "{alg}");
        println!("{alg}: {} バイト", resp.len());
    }
}

/// f 系の 6 種
#[cfg(feature = "slh-dsa")]
#[test]
fn slh_dsa_f_variants() {
    use DigestAlg::*;
    let cases = [
        ("slh-dsa-sha2-128f", "sha2-128f", Sha256),
        ("slh-dsa-shake-128f", "shake-128f", Shake128),
        ("slh-dsa-sha2-192f", "sha2-192f", Sha512),
        ("slh-dsa-shake-192f", "shake-192f", Shake256),
        ("slh-dsa-sha2-256f", "sha2-256f", Sha512),
        ("slh-dsa-shake-256f", "shake-256f", Shake256),
    ];
    let mut pols = String::new();
    for (i, (alg, f, _)) in cases.iter().enumerate() {
        pols += &policy(
            &format!("0.1.2.5.{}", i + 11),
            alg,
            &format!("slhdsa/tsa-{f}.p8"),
            &format!("slhdsa/tsa-{f}.der"),
            "",
        );
    }
    let mut tsa = tsa_from("slhf", &pols).unwrap();
    for (i, (alg, _, want)) in cases.iter().enumerate() {
        let resp = issue(&mut tsa, &format!("0.1.2.5.{}", i + 11));
        assert_eq!(digest_of(&resp), (*want, false), "{alg}");
        let v = verify::verify_response(&resp, None).unwrap_or_else(|e| panic!("{alg}: {e:#}"));
        assert!(v.algorithm.name().eq_ignore_ascii_case(alg), "{alg}");
        println!("{alg}: {} バイト", resp.len());
    }
}

#[test]
fn ml_dsa_with_shake256_and_sha3() {
    use DigestAlg::*;
    let pols = [
        policy(
            "0.1.2.6.1",
            "ml-dsa-65",
            "mldsa/tsa-65.p8",
            "mldsa/tsa-65.der",
            "digest = \"SHAKE256\"",
        ),
        policy(
            "0.1.2.6.2",
            "ml-dsa-87",
            "mldsa/tsa-87.p8",
            "mldsa/tsa-87.der",
            "digest = \"shake256\"",
        ),
        policy(
            "0.1.2.6.3",
            "ml-dsa-87",
            "mldsa/tsa-87.p8",
            "mldsa/tsa-87.der",
            "digest = \"SHA3-512\"",
        ),
        policy(
            "0.1.2.6.4",
            "ml-dsa-44",
            "mldsa/tsa-44.p8",
            "mldsa/tsa-44.der",
            "digest = \"SHAKE128\"",
        ),
        policy(
            "0.1.2.6.5",
            "ml-dsa-65",
            "mldsa/tsa-65.p8",
            "mldsa/tsa-65.der",
            "",
        ),
    ]
    .concat();
    let mut tsa = tsa_from("mldsa", &pols).unwrap();
    for (n, want) in [
        (1, Shake256),
        (2, Shake256),
        (3, Sha3_512),
        (4, Shake128),
        (5, Sha512),
    ] {
        let resp = issue(&mut tsa, &format!("0.1.2.6.{n}"));
        assert_eq!(digest_of(&resp), (want, false), "0.1.2.6.{n}");
        verify::verify_response(&resp, None).unwrap_or_else(|e| panic!("0.1.2.6.{n}: {e:#}"));
    }
}

/// messageImprint に SHAKE128・SHAKE256 を使った要求を受け付け、そのまま TSTInfo に写す
#[test]
fn shake_message_imprint() {
    let pols = policy(
        "0.1.2.6.1",
        "ml-dsa-65",
        "mldsa/tsa-65.p8",
        "mldsa/tsa-65.der",
        "",
    );
    let mut tsa = tsa_from("imprint", &pols).unwrap();
    for h in [DigestAlg::Shake128, DigestAlg::Shake256] {
        let resp = issue_with(&mut tsa, "0.1.2.6.1", h);
        let r = TimeStampResp::from_der(&resp).unwrap();
        assert!(r.time_stamp_token.is_some(), "{}", h.name());
        let v = verify::verify_response(&resp, None).unwrap();
        assert_eq!(
            v.tst.message_imprint.hash_algorithm.oid,
            h.oid(),
            "{}",
            h.name()
        );
        assert!(v.tst.message_imprint.hash_algorithm.parameters.is_none());
    }
}

#[test]
fn refuses_bad_digest_configs() {
    let cases = [
        (
            "ML-DSA-65 に SHAKE128（256 ビット）",
            policy(
                "0.1.2.6.9",
                "ml-dsa-65",
                "mldsa/tsa-65.p8",
                "mldsa/tsa-65.der",
                "digest = \"SHAKE128\"",
            ),
            "弱すぎます",
        ),
        (
            "ML-DSA-87 に SHA-384",
            policy(
                "0.1.2.6.9",
                "ml-dsa-87",
                "mldsa/tsa-87.p8",
                "mldsa/tsa-87.der",
                "digest = \"SHA-384\"",
            ),
            "弱すぎます",
        ),
        (
            "コンポジットに digest",
            policy(
                "0.1.2.6.9",
                "MLDSA65-ECDSA-P256-SHA512",
                "composite/MLDSA65-ECDSA-P256-SHA512.p8",
                "composite/MLDSA65-ECDSA-P256-SHA512.der",
                "digest = \"SHAKE256\"",
            ),
            "ML-DSA のときだけ",
        ),
        (
            "知らないハッシュ",
            policy(
                "0.1.2.6.9",
                "ml-dsa-65",
                "mldsa/tsa-65.p8",
                "mldsa/tsa-65.der",
                "digest = \"MD5\"",
            ),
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
