//! トークンに入っている証明書を取り出す（`pqctsa certs`）。
//!
//! openssl の `ts -reply -token_out` と `pkcs7 -print_certs` を合わせたものに当たる。
//! 署名は検証しない（取り出した証明書を信頼してよいかは、`verify` で確かめる）。
//! 応答（TimeStampResp）でも、トークン（ContentInfo）だけでも読める。
use anyhow::{Context, bail, ensure};
use cms::{
    cert::CertificateChoices,
    content_info::ContentInfo,
    signed_data::{SignedData, SignerIdentifier},
};
use der::Decode;
use x509_cert::{Certificate, ext::pkix::SubjectKeyIdentifier};

use crate::{asn1::TimeStampResp, oid};

/// トークンの証明書と、そのうち署名者（TSA 証明書）の位置
#[derive(Debug)]
pub struct TokenCerts {
    /// トークンの certificates に入っていた順の証明書
    pub certs: Vec<Certificate>,
    /// 署名者の証明書の位置（SignerInfo の sid と合うもの。なければ None）
    pub signer: Option<usize>,
}

impl TokenCerts {
    /// 署名者（TSA）の証明書
    pub fn signer_cert(&self) -> Option<&Certificate> {
        self.signer.map(|i| &self.certs[i])
    }
}

/// 応答かトークン（DER）から証明書を取り出す
///
/// # Errors
///
/// - 応答として読めたが、トークンが入っていない（拒否の応答）とき
/// - 応答としてもトークン（ContentInfo）としても読めないとき
/// - [`from_token`] が失敗したとき
pub fn extract(der_bytes: &[u8]) -> crate::Result<TokenCerts> {
    crate::error::with(crate::ErrorKind::Format, || {
        let token = match TimeStampResp::from_der(der_bytes) {
            Ok(r) => r
                .time_stamp_token
                .context("応答にトークンがありません（発行が拒否された応答です）")?,
            Err(_) => ContentInfo::from_der(der_bytes)
                .context("応答（TimeStampResp）でもトークン（ContentInfo）でもありません")?,
        };
        Ok(from_token(&token)?)
    })
}

/// トークン（ContentInfo）から証明書を取り出す
///
/// # Errors
///
/// - contentType が SignedData でないとき
/// - SignedData として復号できないとき
/// - certificates に証明書が 1 枚もないとき
pub fn from_token(token: &ContentInfo) -> crate::Result<TokenCerts> {
    crate::error::with(crate::ErrorKind::Format, || {
        ensure!(
            token.content_type == oid::ID_SIGNED_DATA,
            "トークンが SignedData ではありません"
        );
        let sd: SignedData = token
            .content
            .decode_as()
            .context("SignedData の形式が不正です")?;
        let certs: Vec<Certificate> = sd
            .certificates
            .iter()
            .flat_map(|cs| cs.0.iter())
            .filter_map(|c| match c {
                CertificateChoices::Certificate(c) => Some(c.clone()),
                CertificateChoices::Other(_) => None,
            })
            .collect();
        if certs.is_empty() {
            bail!(
                "トークンに証明書が入っていません（要求に certReq を付けると TSA が証明書を入れます。query の --cert）"
            );
        }
        let sid = sd.signer_infos.0.iter().next().map(|si| &si.sid);
        let signer = sid.and_then(|sid| certs.iter().position(|c| is_signer(c, sid)));
        Ok(TokenCerts { certs, signer })
    })
}

fn is_signer(c: &Certificate, sid: &SignerIdentifier) -> bool {
    match sid {
        SignerIdentifier::IssuerAndSerialNumber(isn) => {
            c.tbs_certificate().issuer() == &isn.issuer
                && c.tbs_certificate().serial_number() == &isn.serial_number
        }
        SignerIdentifier::SubjectKeyIdentifier(ski) => matches!(
            c.tbs_certificate().get_extension::<SubjectKeyIdentifier>(),
            Ok(Some((_, s))) if s.0 == ski.0
        ),
    }
}
