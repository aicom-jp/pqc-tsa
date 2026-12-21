//! 要求・応答を人が読める文にする（openssl ts の -text に当たる）。
//! 応答は中身を見せるだけで、署名は検証しない（検証は `verify`）。
use std::fmt::Write;

use anyhow::Context;
use cms::signed_data::SignedData;
use der::{Decode, asn1::OctetString};

use crate::{
    asn1::{FailureInfo, TimeStampReq, TimeStampResp, TstInfo, status},
    signer::DigestAlg,
};

fn hash_name(o: &der::asn1::ObjectIdentifier) -> String {
    DigestAlg::from_oid(o).map_or_else(|| o.to_string(), |d| d.name().to_string())
}

fn int_hex(b: &[u8]) -> String {
    format!("0x{}", hex::encode(b))
}

/// 要求（DER）の中身
///
/// # Errors
///
/// - 要求が TimeStampReq の DER として正しくないとき
pub fn request_text(der_bytes: &[u8]) -> crate::Result<String> {
    crate::error::with(crate::ErrorKind::Format, || {
        let r = TimeStampReq::from_der(der_bytes).context("要求の形式が不正です")?;
        let mut s = String::new();
        writeln!(s, "Version: {}", hex::encode(r.version.as_bytes()))?;
        writeln!(
            s,
            "Hash Algorithm: {}",
            hash_name(&r.message_imprint.hash_algorithm.oid)
        )?;
        writeln!(
            s,
            "Message data: {}",
            hex::encode(r.message_imprint.hashed_message.as_bytes())
        )?;
        writeln!(
            s,
            "Policy OID: {}",
            r.req_policy.map_or("unspecified".into(), |o| o.to_string())
        )?;
        writeln!(
            s,
            "Nonce: {}",
            r.nonce
                .as_ref()
                .map_or("unspecified".into(), |n| int_hex(n.as_bytes()))
        )?;
        writeln!(s, "Certificate required: {}", r.cert_req.unwrap_or(false))?;
        writeln!(
            s,
            "Extensions: {}",
            if r.extensions.is_some() {
                "present"
            } else {
                "none"
            }
        )?;
        Ok(s)
    })
}

/// トークンから TSTInfo を取り出す（署名は検証しない）
///
/// # Errors
///
/// - 中身が SignedData として正しくない、eContent がない、または eContent が OCTET STRING でないとき
/// - eContent の中身が TSTInfo の DER として正しくないとき
pub fn tst_info_unverified(token: &cms::content_info::ContentInfo) -> crate::Result<TstInfo> {
    crate::error::with(crate::ErrorKind::Format, || {
        let sd: SignedData = token
            .content
            .decode_as()
            .context("SignedData の形式が不正です")?;
        let ec = sd
            .encap_content_info
            .econtent
            .context("TSTInfo がありません")?;
        let os: OctetString = ec.decode_as()?;
        TstInfo::from_der(os.as_bytes()).context("TSTInfo の形式が不正です")
    })
}

/// 応答（DER）の中身（署名は検証しない）
///
/// # Errors
///
/// - 応答が TimeStampResp の DER として正しくないとき
/// - トークンがあり、そこから TSTInfo を取り出せないとき（[`tst_info_unverified`]）
pub fn response_text(der_bytes: &[u8]) -> crate::Result<String> {
    crate::error::with(crate::ErrorKind::Format, || {
        let r = TimeStampResp::from_der(der_bytes).context("応答の形式が不正です")?;
        let mut s = String::new();
        let st = match r.status.status {
            status::GRANTED => "Granted.",
            status::GRANTED_WITH_MODS => "Granted with modifications.",
            status::REJECTION => "Rejected.",
            _ => "Other.",
        };
        writeln!(s, "Status info:\nStatus: {st}")?;
        if let Some(t) = &r.status.status_string {
            writeln!(s, "Status description: {}", t.join(" / "))?;
        }
        if let Some(f) = &r.status.fail_info {
            let names: Vec<String> = FailureInfo::from_bit_string(f)
                .iter()
                .map(|x| format!("{x:?}"))
                .collect();
            writeln!(s, "Failure info: {}", names.join(", "))?;
        }
        let Some(token) = &r.time_stamp_token else {
            writeln!(s, "\nTST info: not included")?;
            return Ok(s);
        };
        s.push('\n');
        write_tst_info(&mut s, token)?;
        Ok(s)
    })
}

/// トークン（TimeStampToken の DER）だけのファイルの中身を文で書く（openssl ts -reply -token_in -text に当たる）。
/// 署名は検証しない。
///
/// # Errors
///
/// - トークンの DER として正しくない、または TSTInfo を読めないとき
pub fn token_text(der_bytes: &[u8]) -> crate::Result<String> {
    crate::error::with(crate::ErrorKind::Format, || {
        let token = cms::content_info::ContentInfo::from_der(der_bytes)
            .context("トークンの形式が不正です")?;
        let mut s = String::new();
        write_tst_info(&mut s, &token)?;
        Ok(s)
    })
}

/// TSTInfo の中身を `s` に書く（応答とトークンで共通）
fn write_tst_info(s: &mut String, token: &cms::content_info::ContentInfo) -> anyhow::Result<()> {
    {
        let t = tst_info_unverified(token)?;
        writeln!(s, "TST info:")?;
        writeln!(s, "Version: {}", hex::encode(t.version.as_bytes()))?;
        writeln!(s, "Policy OID: {}", t.policy)?;
        writeln!(
            s,
            "Hash Algorithm: {}",
            hash_name(&t.message_imprint.hash_algorithm.oid)
        )?;
        writeln!(
            s,
            "Message data: {}",
            hex::encode(t.message_imprint.hashed_message.as_bytes())
        )?;
        writeln!(s, "Serial number: {}", int_hex(t.serial_number.as_bytes()))?;
        writeln!(s, "Time stamp: {}", t.gen_time)?;
        let acc = t.accuracy.as_ref().map_or("unspecified".into(), |a| {
            format!(
                "{} seconds, {} millis, {} micros",
                a.seconds.map_or("0".into(), |x| x.to_string()),
                a.millis.map_or("0".into(), |x| x.to_string()),
                a.micros.map_or("0".into(), |x| x.to_string())
            )
        });
        writeln!(s, "Accuracy: {acc}")?;
        writeln!(
            s,
            "Ordering: {}",
            if t.ordering == Some(true) {
                "yes"
            } else {
                "no"
            }
        )?;
        writeln!(
            s,
            "Nonce: {}",
            t.nonce
                .as_ref()
                .map_or("unspecified".into(), |n| int_hex(n.as_bytes()))
        )?;
        let tsa = match &t.tsa {
            None => "unspecified".to_string(),
            Some(x509_cert::ext::pkix::name::GeneralName::DirectoryName(n)) => {
                format!("DirName:{n}")
            }
            Some(g) => format!("{g:?}"),
        };
        writeln!(s, "TSA: {tsa}")?;
        writeln!(
            s,
            "Extensions: {}",
            if t.extensions.is_some() {
                "present"
            } else {
                "none"
            }
        )?;
    }
    Ok(())
}
