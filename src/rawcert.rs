//! 証明書を、読み込んだときと同じバイト列（DER）で書き出す。
//!
//! x509-cert 0.3 は、証明書を符号化するときに、有効期間の GeneralizedTime（2049 年まで）を UTCTime に直す
//! （RFC 5280 4.1.2.5 の、CA が証明書を作るときの決まり）。そのため、この決まりに合わない証明書（2049 年までの
//! 日付を GeneralizedTime で書いたもの）を読んで `to_der` で書き出すと、元と違うバイト列になる。
//! ESSCertIDv2 の certHash も、CA の署名も、元のバイト列に対するものなので、照合・署名の検証・トークンへの
//! 埋め込みには、このモジュールの関数で元のバイト列を使う。
//!
//! 読み込んだ `Certificate` は日付の形（UTCTime か GeneralizedTime か）を保っているので、有効期間だけを
//! その形のまま書けば元に戻る。直されない証明書（ふつうの証明書）は `to_der` のままにする。
use der::{Encode, asn1::UtcTime};
use x509_cert::{Certificate, certificate::Version, time::Time};

/// `to_der` で書くと形が変わる日付か（2049 年までの GeneralizedTime）
fn is_adjusted(t: &Time) -> bool {
    matches!(t, Time::GeneralTime(g) if g.to_date_time().year() <= UtcTime::MAX_YEAR)
}

/// `to_der` で書くと元と違うバイト列になる証明書か
fn needs_raw(c: &Certificate) -> bool {
    let v = c.tbs_certificate().validity();
    is_adjusted(&v.not_before) || is_adjusted(&v.not_after)
}

/// タグと中身から DER の TLV を作る
fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let len = content.len();
    let mut out = vec![tag];
    if len < 0x80 {
        out.push(u8::try_from(len).unwrap_or(0));
    } else {
        let bytes: Vec<u8> = len
            .to_be_bytes()
            .into_iter()
            .skip_while(|&b| b == 0)
            .collect();
        out.push(0x80 | u8::try_from(bytes.len()).unwrap_or(0));
        out.extend(bytes);
    }
    out.extend_from_slice(content);
    out
}

/// IMPLICIT のタグを付ける（BIT STRING の先頭のタグを差し替える）
fn implicit(tag: u8, der: Vec<u8>) -> Vec<u8> {
    let mut d = der;
    d[0] = tag;
    d
}

/// 証明書の TBSCertificate を、読み込んだときの形のまま DER で書く（CA の署名の対象）
///
/// # Errors
///
/// - 符号化に失敗したとき
pub fn tbs_der(c: &Certificate) -> der::Result<Vec<u8>> {
    let tbs = c.tbs_certificate();
    if !needs_raw(c) {
        return tbs.to_der();
    }
    let mut body = Vec::new();
    if tbs.version() != Version::V1 {
        // [0] EXPLICIT Version（v1 は既定値なので書かない）
        body.extend(tlv(0xa0, &tbs.version().to_der()?));
    }
    body.extend(tbs.serial_number().to_der()?);
    body.extend(tbs.signature().to_der()?);
    body.extend(tbs.issuer().to_der()?);
    let v = tbs.validity();
    let mut validity = v.not_before.to_der()?;
    validity.extend(v.not_after.to_der()?);
    body.extend(tlv(0x30, &validity));
    body.extend(tbs.subject().to_der()?);
    body.extend(tbs.subject_public_key_info().to_der()?);
    if let Some(u) = tbs.issuer_unique_id() {
        body.extend(implicit(0x81, u.to_der()?));
    }
    if let Some(u) = tbs.subject_unique_id() {
        body.extend(implicit(0x82, u.to_der()?));
    }
    if let Some(e) = tbs.extensions() {
        body.extend(tlv(0xa3, &e.to_der()?));
    }
    Ok(tlv(0x30, &body))
}

/// 証明書を、読み込んだときの形のまま DER で書く（ESSCertIDv2 の certHash の対象、トークンに入れるもの）
///
/// # Errors
///
/// - 符号化に失敗したとき
pub fn cert_der(c: &Certificate) -> der::Result<Vec<u8>> {
    if !needs_raw(c) {
        return c.to_der();
    }
    let mut body = tbs_der(c)?;
    body.extend(c.signature_algorithm().to_der()?);
    body.extend(c.signature().to_der()?);
    Ok(tlv(0x30, &body))
}

/// 証明書を、読み込んだときの形のまま PEM で書く
///
/// # Errors
///
/// - 符号化に失敗したとき
pub fn cert_pem(c: &Certificate) -> der::Result<String> {
    Ok(der::pem::encode_string(
        "CERTIFICATE",
        der::pem::LineEnding::LF,
        &cert_der(c)?,
    )?)
}

/// SignedData の DER（certificates なし）に、証明書を元のバイト列のまま入れる（\[0\] IMPLICIT CertificateSet）。
/// 証明書は DER の SET OF の順（符号化したバイト列の順）に並べる。
///
/// # Errors
///
/// - SignedData の形が想定と違う（certificates がすでにある、など）とき
/// - 証明書の符号化に失敗したとき
pub fn insert_certificates(signed_data: &[u8], certs: &[&Certificate]) -> crate::Result<Vec<u8>> {
    crate::error::with(crate::ErrorKind::Format, || {
        let mut ders = certs
            .iter()
            .map(|c| cert_der(c))
            .collect::<der::Result<Vec<_>>>()?;
        ders.sort();
        ders.dedup();
        let (hl, total) = head(signed_data)?;
        anyhow::ensure!(
            signed_data[0] == 0x30 && total == signed_data.len(),
            "SignedData の形が不正です"
        );
        let body = &signed_data[hl..];
        // version, digestAlgorithms, encapContentInfo の後ろに入れる
        let mut pos = 0;
        for _ in 0..3 {
            let (_, t) = head(&body[pos..])?;
            pos += t;
        }
        anyhow::ensure!(
            body.get(pos) != Some(&0xa0),
            "SignedData にすでに certificates があります"
        );
        let mut new_body = body[..pos].to_vec();
        new_body.extend(tlv(0xa0, &ders.concat()));
        new_body.extend_from_slice(&body[pos..]);
        Ok(tlv(0x30, &new_body))
    })
}

/// 先頭の TLV の（ヘッダーの長さ、全体の長さ）
fn head(b: &[u8]) -> anyhow::Result<(usize, usize)> {
    anyhow::ensure!(b.len() >= 2, "DER が短すぎます");
    let (len, hl) = match b[1] {
        l if l < 0x80 => (l as usize, 2),
        0x81..=0x84 => {
            let n = (b[1] & 0x7f) as usize;
            anyhow::ensure!(b.len() >= 2 + n, "DER が短すぎます");
            (
                b[2..2 + n]
                    .iter()
                    .fold(0usize, |a, &x| (a << 8) | x as usize),
                2 + n,
            )
        }
        _ => anyhow::bail!("DER の長さの形式に対応していません"),
    };
    let total = hl
        .checked_add(len)
        .ok_or_else(|| anyhow::anyhow!("長さが大きすぎます"))?;
    anyhow::ensure!(b.len() >= total, "DER が短すぎます");
    Ok((hl, total))
}

#[cfg(test)]
mod tests {
    use super::*;
    use der::Decode;

    /// ふつうの証明書は to_der と同じ
    #[test]
    fn normal_cert_is_unchanged() {
        let der = std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/testdata/pki/mldsa/tsa-65.der"
        ))
        .unwrap();
        let c = Certificate::from_der(&der).unwrap();
        assert!(!needs_raw(&c));
        assert_eq!(cert_der(&c).unwrap(), der);
        assert_eq!(tbs_der(&c).unwrap(), c.tbs_certificate().to_der().unwrap());
    }

    #[test]
    fn tlv_lengths() {
        assert_eq!(tlv(0x04, &[1, 2]), vec![0x04, 2, 1, 2]);
        let long = vec![0u8; 300];
        let t = tlv(0x04, &long);
        assert_eq!(&t[..4], &[0x04, 0x82, 0x01, 0x2c]);
        assert_eq!(t.len(), 304);
    }
}
