//! 暗号の構成の一覧（CBOM）を CycloneDX 1.6 の JSON で出す。
//!
//! 設定ファイルと、そこに書いた証明書（TSA・中間 CA・ルート）を読んで、次を並べる：
//! - 署名方式（ポリシーごと）と、SignerInfo のダイジェスト、受け付ける要求のハッシュ（止めたものを除く）
//! - 証明書（subject・issuer・有効期間・署名方式・公開鍵）
//! - 署名鍵（置き場所がファイルか HSM か。鍵の中身は読まない・出さない）
//! - プロトコル（RFC 3161 の TSP）
//!
//! PQC への移行で「どこに、どの暗号を使っているか」を棚卸しする材料にする。量子計算機に対する強さは
//! NIST の区分（nistQuantumSecurityLevel。0 は耐量子でない）で書く。
use std::{collections::BTreeMap, fs};

use anyhow::{Context, Result};
use der::Decode;
use serde_json::{Value, json};
use x509_cert::Certificate;

use crate::{
    composite::MlDsaLevel,
    config::Config,
    signer::{Algorithm, DigestAlg},
};

/// 署名方式の NIST の量子安全性の区分（FIPS 204・205 の区分。コンポジットは ML-DSA の成分の区分）
fn sig_level(a: Algorithm) -> u8 {
    use Algorithm::*;
    match a {
        MlDsa44 => 2,
        MlDsa65 => 3,
        MlDsa87 => 5,
        SlhDsaSha2_128s | SlhDsaSha2_128f | SlhDsaShake128s | SlhDsaShake128f => 1,
        SlhDsaSha2_192s | SlhDsaSha2_192f | SlhDsaShake192s | SlhDsaShake192f => 3,
        SlhDsaSha2_256s | SlhDsaSha2_256f | SlhDsaShake256s | SlhDsaShake256f => 5,
        // SHA-256（n = 32）の木。原像への強さは AES-256 の鍵の探索と同じ（区分 5）
        HssLms => 5,
        // 発行には使わない（設定で拒否する）。SP 800-208 の n = 32 の組と同じ扱い
        Xmss | XmssMt => 5,
        Composite(c) => match c.mldsa() {
            MlDsaLevel::L44 => 2,
            MlDsaLevel::L65 => 3,
            MlDsaLevel::L87 => 5,
        },
    }
}

/// ハッシュの NIST の区分（衝突への強さ。SHA-256 が区分 2、SHA-384 が 4、SHA-512 が 5）
fn hash_level(d: DigestAlg) -> u8 {
    use DigestAlg::*;
    match d {
        Sha256 | Sha3_256 | Shake128 => 2,
        Sha384 | Sha3_384 => 4,
        Sha512 | Sha3_512 | Shake256 => 5,
    }
}

fn sig_param(a: Algorithm) -> String {
    let n = a.name();
    match a {
        Algorithm::Composite(_) => n.to_string(),
        _ => n.rsplit('-').next().unwrap_or(n).to_string(),
    }
}

/// 一覧を組み立てる途中の状態（bom-ref ごとに 1 つの部品）
struct Bom {
    components: BTreeMap<String, Value>,
}

impl Bom {
    fn add(&mut self, r: &str, v: Value) {
        self.components.entry(r.to_string()).or_insert(v);
    }

    fn algorithm(&mut self, a: Algorithm, functions: &[&str]) -> String {
        let r = format!("crypto/algorithm/{}", a.name());
        let primitive = if a.composite().is_some() {
            "combiner"
        } else {
            "signature"
        };
        self.add(
            &r,
            json!({
                "type": "cryptographic-asset",
                "bom-ref": r,
                "name": a.name(),
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "algorithmProperties": {
                        "primitive": primitive,
                        "parameterSetIdentifier": sig_param(a),
                        "executionEnvironment": "software-plain-ram",
                        "cryptoFunctions": functions,
                        "nistQuantumSecurityLevel": sig_level(a),
                    },
                    "oid": a.oid().to_string(),
                }
            }),
        );
        r
    }

    fn hash(&mut self, d: DigestAlg) -> String {
        let r = format!("crypto/algorithm/{}", d.name());
        self.add(
            &r,
            json!({
                "type": "cryptographic-asset",
                "bom-ref": r,
                "name": d.name(),
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "algorithmProperties": {
                        "primitive": if matches!(d, DigestAlg::Shake128 | DigestAlg::Shake256) { "xof" } else { "hash" },
                        "cryptoFunctions": ["digest"],
                        "nistQuantumSecurityLevel": hash_level(d),
                    },
                    "oid": d.oid().to_string(),
                }
            }),
        );
        r
    }

    /// pqctsa が知らない署名方式（他の CA の証明書など）。耐量子かどうかは判断しない
    fn unknown_algorithm(&mut self, oid: &str) -> String {
        let r = format!("crypto/algorithm/{oid}");
        self.add(
            &r,
            json!({
                "type": "cryptographic-asset",
                "bom-ref": r,
                "name": oid,
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "algorithmProperties": { "primitive": "unknown" },
                    "oid": oid,
                }
            }),
        );
        r
    }

    fn sig_ref(&mut self, oid: &der::asn1::ObjectIdentifier) -> String {
        match Algorithm::from_oid(oid) {
            Some(a) => self.algorithm(a, &["sign", "verify"]),
            None => self.unknown_algorithm(&oid.to_string()),
        }
    }

    /// 証明書と、その公開鍵。bom-ref は証明書の SHA-256 で決める
    fn certificate(&mut self, c: &Certificate, role: &str) -> Result<String> {
        let der = crate::rawcert::cert_der(c)?;
        let fp = hex::encode(DigestAlg::Sha256.digest(&der));
        let tbs = c.tbs_certificate();
        let sig = self.sig_ref(&c.signature_algorithm().oid);
        let key_alg = self.sig_ref(&tbs.subject_public_key_info().algorithm.oid);
        let key_ref = format!("crypto/key/public/{fp}");
        self.add(
            &key_ref,
            json!({
                "type": "cryptographic-asset",
                "bom-ref": key_ref,
                "name": format!("{} の公開鍵", tbs.subject()),
                "cryptoProperties": {
                    "assetType": "related-crypto-material",
                    "relatedCryptoMaterialProperties": {
                        "type": "public-key",
                        "algorithmRef": key_alg,
                        "size": tbs.subject_public_key_info().subject_public_key.raw_bytes().len() * 8,
                        "format": "SubjectPublicKeyInfo",
                    }
                }
            }),
        );
        let r = format!("crypto/certificate/{fp}");
        self.add(
            &r,
            json!({
                "type": "cryptographic-asset",
                "bom-ref": r,
                "name": tbs.subject().to_string(),
                "cryptoProperties": {
                    "assetType": "certificate",
                    "certificateProperties": {
                        "subjectName": tbs.subject().to_string(),
                        "issuerName": tbs.issuer().to_string(),
                        "notValidBefore": tbs.validity().not_before.to_string(),
                        "notValidAfter": tbs.validity().not_after.to_string(),
                        "signatureAlgorithmRef": sig,
                        "subjectPublicKeyRef": key_ref,
                        "certificateFormat": "X.509",
                        "certificateExtension": "der",
                    }
                },
                "properties": [
                    { "name": "pqctsa:role", "value": role },
                    { "name": "pqctsa:sha256", "value": fp },
                ]
            }),
        );
        Ok(r)
    }
}

fn read_cert(p: &std::path::Path) -> Result<Certificate> {
    let b = fs::read(p).with_context(|| format!("証明書を読めません: {}", p.display()))?;
    Certificate::from_der(&b).with_context(|| format!("証明書の形式が不正です: {}", p.display()))
}

/// serialNumber に使う乱数の UUID（版 4、RFC 9562）を urn:uuid: の形で作る
fn random_urn_uuid() -> Result<String> {
    let mut uuid = [0u8; 16];
    aws_lc_rs::rand::fill(&mut uuid).map_err(|_| anyhow::anyhow!("乱数を作れません"))?;
    uuid[6] = (uuid[6] & 0x0f) | 0x40;
    uuid[8] = (uuid[8] & 0x3f) | 0x80;
    let h = hex::encode(uuid);
    Ok(format!(
        "urn:uuid:{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    ))
}

/// 設定から CBOM（CycloneDX 1.6 の JSON）を作る。`timestamp` は metadata.timestamp に入れる時刻（RFC 3339）
///
/// # Errors
///
/// - ポリシーの TSA 証明書・中間 CA・ルート CA のファイルを読めない、または証明書として復号できないとき
/// - 証明書の DER 再符号化に失敗したとき
/// - serialNumber の乱数を作れないとき
pub fn build(cfg: &Config, timestamp: &str) -> crate::Result<Value> {
    crate::error::with(crate::ErrorKind::Config, || {
        let mut bom = Bom {
            components: BTreeMap::new(),
        };
        let mut protocol_refs = Vec::new();

        for p in &cfg.policies {
            let disabled = cfg.tsa.disabled_algorithms.contains(&p.algorithm);
            let alg = bom.algorithm(p.algorithm, &["sign"]);
            let digest = bom.hash(p.digest.unwrap_or(p.algorithm.digest_algorithm()));
            protocol_refs.extend([alg.clone(), digest]);
            let cert = read_cert(&p.cert)?;
            bom.certificate(&cert, "TSA")?;
            for c in &p.chain {
                bom.certificate(&read_cert(c)?, "中間 CA")?;
            }
            if let Some(r) = &p.root {
                bom.certificate(&read_cert(r)?, "ルート CA")?;
            }
            let (mechanism, where_) = match (&p.key, &p.hsm_key) {
                (_, Some(label)) => ("HSM", format!("PKCS#11 のラベル {label}")),
                (Some(path), None) => (
                    "Software",
                    format!(
                        "ファイル {}",
                        path.file_name()
                            .map_or(String::new(), |n| n.to_string_lossy().into_owned())
                    ),
                ),
                (None, None) => ("Unknown", String::new()),
            };
            let key_ref = format!("crypto/key/private/policy-{}", p.oid);
            bom.add(
            &key_ref,
            json!({
                "type": "cryptographic-asset",
                "bom-ref": key_ref,
                "name": format!("ポリシー {} の署名鍵", p.oid),
                "cryptoProperties": {
                    "assetType": "related-crypto-material",
                    "relatedCryptoMaterialProperties": {
                        "type": "private-key",
                        "state": if disabled { "suspended" } else { "active" },
                        "algorithmRef": alg,
                        "format": if p.hsm_key.is_some() { "PKCS#11" } else { "PKCS#8" },
                        "securedBy": { "mechanism": mechanism },
                    }
                },
                "properties": [
                    { "name": "pqctsa:policy", "value": p.oid },
                    { "name": "pqctsa:keyLocation", "value": where_ },
                    { "name": "pqctsa:defaultPolicy", "value": (p.oid == cfg.tsa.default_policy).to_string() },
                    { "name": "pqctsa:disabled", "value": disabled.to_string() },
                ]
            }),
        );
        }
        // 要求の messageImprint に受け付けるハッシュ（止めたものを除く）
        for d in DigestAlg::ALL {
            if !cfg.tsa.disabled_hashes.contains(&d) {
                protocol_refs.push(bom.hash(d));
            }
        }
        protocol_refs.sort();
        protocol_refs.dedup();
        let proto_ref = "crypto/protocol/rfc3161-tsp".to_string();
        bom.add(
            &proto_ref,
            json!({
                "type": "cryptographic-asset",
                "bom-ref": proto_ref,
                "name": "Time-Stamp Protocol (RFC 3161)",
                "cryptoProperties": {
                    "assetType": "protocol",
                    "protocolProperties": {
                        "type": "other",
                        "version": "RFC 3161 / RFC 5816",
                        "cryptoRefArray": protocol_refs,
                    }
                }
            }),
        );

        let refs: Vec<&String> = bom.components.keys().collect();
        let serial = random_urn_uuid()?;
        Ok(json!({
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "serialNumber": serial,
            "version": 1,
            "metadata": {
                "timestamp": timestamp,
                "tools": { "components": [ { "type": "application", "name": "pqctsa", "version": env!("CARGO_PKG_VERSION") } ] },
                "component": { "type": "application", "bom-ref": "pqctsa", "name": "pqctsa", "version": env!("CARGO_PKG_VERSION") },
            },
            "components": bom.components.values().collect::<Vec<_>>(),
            "dependencies": [ { "ref": "pqctsa", "dependsOn": refs } ],
        }))
    })
}
