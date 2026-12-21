//! 試験用の TSA 証明書の発行（本番には使わない。本番の証明書は CA が発行する）。
//!
//! OpenSSL 3.5 はコンポジットの公開鍵を読めないため、コンポジットの TSA 証明書は Rust で組み立てる。
//! 拡張は scripts/make-test-ca.sh の `[tsa]` と同じ（basicConstraints・keyUsage・EKU timeStamping は
//! クリティカル、SKI、AKI）。examples/composite_tsa_cert.rs と HSM の試験から使う。
use std::str::FromStr;

use anyhow::{Context, Result};
use aws_lc_rs::{digest, rand};
use der::{
    Decode, Encode, Sequence,
    asn1::{BitString, OctetString},
};
use spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned};
use x509_cert::{
    Certificate,
    ext::{
        Extension, Extensions, ToExtension,
        pkix::{
            AuthorityKeyIdentifier, BasicConstraints, ExtendedKeyUsage, KeyUsage, KeyUsages,
            SubjectKeyIdentifier,
        },
    },
    name::Name,
    serial_number::SerialNumber,
    time::Validity,
};

use crate::{
    oid,
    signer::{Algorithm, TokenSigner},
    tsa::check_tsa_cert,
};

/// TBSCertificate（RFC 5280）。x509-cert の型はフィールドを外から組めないので、同じ形を定義して符号化する。
#[derive(Sequence)]
struct Tbs {
    #[asn1(context_specific = "0", tag_mode = "EXPLICIT")]
    version: u8,
    serial_number: SerialNumber,
    signature: AlgorithmIdentifierOwned,
    issuer: Name,
    validity: Validity,
    subject: Name,
    subject_public_key_info: SubjectPublicKeyInfoOwned,
    #[asn1(context_specific = "3", tag_mode = "EXPLICIT")]
    extensions: Extensions,
}

#[derive(Sequence)]
struct Cert {
    tbs: der::Any,
    signature_algorithm: AlgorithmIdentifierOwned,
    signature: BitString,
}

fn ext<'a, T>(subject: &Name, v: &'a T, critical: bool) -> Result<Extension>
where
    &'a T: ToExtension<Error = der::Error>,
{
    let mut e = v.to_extension(subject, &[])?;
    e.critical = critical;
    Ok(e)
}

/// `ca` の鍵（`ca_key`）で、`alg` の公開鍵 `public_key`（生のバイト列）の TSA 証明書を発行し、DER を返す。
/// 有効期間は今から 5 年。発行後に TSA の起動時と同じ検査（`check_tsa_cert`）に通す。
///
/// # Errors
///
/// - `ca_key` の公開鍵が `ca` の証明書の公開鍵と一致しないとき
/// - `ca` に SKI 拡張がない、または読めないとき
/// - 乱数を作れないとき、`ca_key` での署名に失敗したとき
/// - DER 符号化や有効期間の計算に失敗したとき
/// - 発行した証明書が `check_tsa_cert` の検査に通らないとき
pub fn issue_tsa_cert(
    ca: &Certificate,
    ca_key: &dyn TokenSigner,
    alg: Algorithm,
    public_key: &[u8],
) -> crate::Result<Vec<u8>> {
    crate::error::with(crate::ErrorKind::Sign, || {
        let ca_tbs = ca.tbs_certificate();
        anyhow::ensure!(
            ca_tbs
                .subject_public_key_info()
                .subject_public_key
                .raw_bytes()
                == ca_key.public_key(),
            "CA の鍵と証明書が一致しません"
        );
        let spki = SubjectPublicKeyInfoOwned {
            algorithm: alg.algorithm_identifier(),
            subject_public_key: BitString::from_bytes(public_key)?,
        };
        let subject = Name::from_str(&format!("CN=Test TSA {},O=PQC TSA Test", alg.name()))?;
        // SKI：subjectPublicKey の SHA-1（RFC 5280 4.2.1.2 の方法1。OpenSSL の `hash` と同じ）
        let ski = SubjectKeyIdentifier(OctetString::new(
            digest::digest(&digest::SHA1_FOR_LEGACY_USE_ONLY, public_key)
                .as_ref()
                .to_vec(),
        )?);
        let ca_ski = ca_tbs
            .get_extension::<SubjectKeyIdentifier>()?
            .context("CA 証明書に SKI がありません")?
            .1;
        let aki = AuthorityKeyIdentifier {
            key_identifier: Some(ca_ski.0),
            authority_cert_issuer: None,
            authority_cert_serial_number: None,
        };
        let extensions = vec![
            ext(
                &subject,
                &BasicConstraints {
                    ca: false,
                    path_len_constraint: None,
                },
                true,
            )?,
            ext(
                &subject,
                &KeyUsage(KeyUsages::DigitalSignature.into()),
                true,
            )?,
            ext(
                &subject,
                &ExtendedKeyUsage(vec![oid::KP_TIME_STAMPING]),
                true,
            )?,
            ext(&subject, &ski, false)?,
            ext(&subject, &aki, false)?,
        ];

        let mut serial = [0u8; 16];
        rand::fill(&mut serial).map_err(|_| anyhow::anyhow!("乱数を作れません"))?;
        serial[0] = (serial[0] & 0x7f) | 0x01;
        let sig_alg = ca_key.algorithm().algorithm_identifier();
        let tbs_der = Tbs {
            version: 2,
            serial_number: SerialNumber::new(&serial)?,
            signature: sig_alg.clone(),
            issuer: ca_tbs.subject().clone(),
            validity: Validity::from_now(std::time::Duration::from_hours(5 * 365 * 24))?,
            subject,
            subject_public_key_info: spki,
            extensions,
        }
        .to_der()?;
        let signature = ca_key.sign(&tbs_der)?;
        let cert_der = Cert {
            tbs: der::Any::from_der(&tbs_der)?,
            signature_algorithm: sig_alg,
            signature: BitString::from_bytes(&signature)?,
        }
        .to_der()?;
        let cert = Certificate::from_der(&cert_der).context("発行した証明書を読めません")?;
        check_tsa_cert(&cert, alg, public_key)?;
        Ok(cert_der)
    })
}
