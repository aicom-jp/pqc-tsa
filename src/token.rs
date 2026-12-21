//! トークン（CMS SignedData に包んだ TSTInfo）の組み立て。
use anyhow::{Context, Result};
use cms::{
    cert::IssuerAndSerialNumber,
    content_info::{CmsVersion, ContentInfo},
    signed_data::{EncapsulatedContentInfo, SignedData, SignerIdentifier, SignerInfo, SignerInfos},
};
use der::{
    Any, Encode,
    asn1::{OctetString, SetOfVec},
};
use x509_cert::{Certificate, attr::Attribute, ext::pkix::name::GeneralName};

use crate::{
    asn1::{CmsAlgorithmProtection, EssCertIdV2, IssuerSerial, SigningCertificateV2, TstInfo},
    oid,
    signer::{DigestAlg, TokenSigner},
};

/// 署名に使う鍵と証明書
pub struct SigningIdentity {
    /// トークンに署名する鍵（ソフトウェアの鍵か HSM の鍵）
    pub signer: Box<dyn TokenSigner>,
    /// TSA 証明書（issuer と serialNumber を SignerInfo と ESSCertIDv2 に使う）
    pub cert: Certificate,
    /// TSA 証明書の DER（ESSCertIDv2 の certHash の対象）
    pub cert_der: Vec<u8>,
    /// SignerInfo の digestAlgorithm（ポリシーの `digest`、なければアルゴリズムの既定）
    pub digest: DigestAlg,
    /// certReq=true のとき、TSA 証明書に続けて入れる証明書（ポリシーの include_certs で選んだ中間 CA・ルート）
    pub extra_certs: Vec<Certificate>,
}

/// ESSCertIDv2 のハッシュ。SHA-512 を使い、hashAlgorithm を明示する。
pub const ESS_CERT_HASH: DigestAlg = DigestAlg::Sha512;

fn attr(oid: der::asn1::ObjectIdentifier, value: Any) -> Result<Attribute> {
    let mut values = SetOfVec::new();
    values.insert(value)?;
    Ok(Attribute { oid, values })
}

/// 署名属性を作る。順序は DER の SET OF の規則で並べ替えられる。
///
/// 入れるのは contentType・messageDigest・signingCertificateV2・CMSAlgorithmProtection の4つ。
///
/// # Errors
///
/// - 属性の値を DER に符号化できないとき
pub fn signed_attributes(
    id: &SigningIdentity,
    digest_alg: DigestAlg,
    econtent: &[u8],
) -> crate::Result<SetOfVec<Attribute>> {
    crate::error::with(crate::ErrorKind::Sign, || {
        let alg = id.signer.algorithm();
        let md = digest_alg.digest(econtent);

        let tbs = id.cert.tbs_certificate();
        // ESSCertIDv2 は TSA 証明書の 1 件だけ（RFC 3161・RFC 5816・ETSI EN 319 422 の求める最小限）。RFC 5035 では
        // 2 件目以降に中間 CA・ルートを入れて経路を署名で固定することも任意で認められるが、未対応（README の「未対応のもの」）
        let ess = SigningCertificateV2 {
            certs: vec![EssCertIdV2 {
                hash_algorithm: Some(ESS_CERT_HASH.algorithm_identifier()),
                cert_hash: OctetString::new(ESS_CERT_HASH.digest(&id.cert_der))?,
                issuer_serial: Some(IssuerSerial {
                    issuer: vec![GeneralName::DirectoryName(tbs.issuer().clone())],
                    serial_number: tbs.serial_number().clone(),
                }),
            }],
        };
        // CMSAlgorithmProtection は SignerInfo の digestAlgorithm・signatureAlgorithm と一致させる
        let cap = CmsAlgorithmProtection {
            digest_algorithm: digest_alg.algorithm_identifier(),
            signature_algorithm: Some(alg.algorithm_identifier()),
            mac_algorithm: None,
        };

        let attrs = vec![
            attr(
                oid::ATTR_CONTENT_TYPE,
                Any::encode_from(&oid::ID_CT_TST_INFO)?,
            )?,
            attr(
                oid::ATTR_MESSAGE_DIGEST,
                Any::encode_from(&OctetString::new(md)?)?,
            )?,
            attr(oid::ATTR_SIGNING_CERTIFICATE_V2, Any::encode_from(&ess)?)?,
            attr(oid::ATTR_CMS_ALGORITHM_PROTECTION, Any::encode_from(&cap)?)?,
        ];
        Ok(SetOfVec::try_from(attrs)?)
    })
}

/// TSTInfo に署名してトークンを作る。`include_certs` が true なら TSA 証明書と `extra_certs` を入れる。
///
/// # Errors
///
/// - TSTInfo・署名属性・SignedData を DER に符号化できないとき
/// - 署名に失敗したとき（HSM の鍵では、自己検証の失敗も含む）
pub fn build(
    id: &SigningIdentity,
    tst: &TstInfo,
    include_certs: bool,
) -> crate::Result<ContentInfo> {
    crate::error::with(crate::ErrorKind::Sign, || {
        let alg = id.signer.algorithm();
        let digest_alg = id.digest;
        let tst_der = tst.to_der().context("TSTInfo を符号化できません")?;

        let signed_attrs = signed_attributes(id, digest_alg, &tst_der)?;
        // 署名対象は、DER で符号化した SignedAttributes（SET の形）そのもの（RFC 5652 §5.4）
        let to_sign = signed_attrs.to_der()?;
        let signature = id.signer.sign(&to_sign)?;

        let tbs = id.cert.tbs_certificate();
        // PKCS#7 の実装（OpenSSL の ts など）も読めるよう issuerAndSerialNumber を使う（v1）
        let signer_info = SignerInfo {
            version: CmsVersion::V1,
            sid: SignerIdentifier::IssuerAndSerialNumber(IssuerAndSerialNumber {
                issuer: tbs.issuer().clone(),
                serial_number: tbs.serial_number().clone(),
            }),
            digest_alg: digest_alg.algorithm_identifier(),
            signed_attrs: Some(signed_attrs),
            signature_algorithm: alg.algorithm_identifier(),
            signature: OctetString::new(signature)?,
            unsigned_attrs: None,
        };

        // 証明書は、SignedData を符号化した後で元のバイト列のまま入れる（crate::rawcert）。
        // x509-cert で符号化すると有効期間の日付の形が直ることがあり、ESSCertIDv2 や CA の署名と合わなくなるため
        let mut digest_algorithms = SetOfVec::new();
        digest_algorithms.insert(digest_alg.algorithm_identifier())?;

        let sd = SignedData {
            // eContentType が id-data 以外なので v3（RFC 5652 §5.1）
            version: CmsVersion::V3,
            digest_algorithms,
            encap_content_info: EncapsulatedContentInfo {
                econtent_type: oid::ID_CT_TST_INFO,
                econtent: Some(Any::encode_from(&OctetString::new(tst_der)?)?),
            },
            certificates: None,
            crls: None,
            signer_infos: SignerInfos::try_from(vec![signer_info])?,
        };
        let content = if include_certs {
            let certs: Vec<&Certificate> =
                std::iter::once(&id.cert).chain(&id.extra_certs).collect();
            <Any as der::Decode>::from_der(&crate::rawcert::insert_certificates(
                &sd.to_der()?,
                &certs,
            )?)?
        } else {
            Any::encode_from(&sd)?
        };
        Ok(ContentInfo {
            content_type: oid::ID_SIGNED_DATA,
            content,
        })
    })
}
