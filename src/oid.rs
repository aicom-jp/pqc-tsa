//! この実装で使う OID。
use der::asn1::ObjectIdentifier as Oid;

// ハッシュ（NIST）
/// id-sha256（NIST の hashAlgs アーク、FIPS 180-4）
pub const SHA256: Oid = Oid::new_unwrap("2.16.840.1.101.3.4.2.1");
/// id-sha384（NIST の hashAlgs アーク、FIPS 180-4）
pub const SHA384: Oid = Oid::new_unwrap("2.16.840.1.101.3.4.2.2");
/// id-sha512（NIST の hashAlgs アーク、FIPS 180-4）
pub const SHA512: Oid = Oid::new_unwrap("2.16.840.1.101.3.4.2.3");
/// id-sha3-256（NIST の hashAlgs アーク、FIPS 202）
pub const SHA3_256: Oid = Oid::new_unwrap("2.16.840.1.101.3.4.2.8");
/// id-sha3-384（NIST の hashAlgs アーク、FIPS 202）
pub const SHA3_384: Oid = Oid::new_unwrap("2.16.840.1.101.3.4.2.9");
/// id-sha3-512（NIST の hashAlgs アーク、FIPS 202）
pub const SHA3_512: Oid = Oid::new_unwrap("2.16.840.1.101.3.4.2.10");
/// id-shake128（RFC 8702。CMS では出力 256 ビット、parameters なし）
pub const SHAKE128: Oid = Oid::new_unwrap("2.16.840.1.101.3.4.2.11");
/// id-shake256（RFC 8702。CMS では出力 512 ビット、parameters なし）
pub const SHAKE256: Oid = Oid::new_unwrap("2.16.840.1.101.3.4.2.12");
// 危殆化したハッシュ（受け付けない）
/// id-sha1（OIW のアーク）。拒否の判定にだけ使う。
pub const SHA1: Oid = Oid::new_unwrap("1.3.14.3.2.26");
/// MD5（RSADSI のアーク、RFC 1321）。拒否の判定にだけ使う。
pub const MD5: Oid = Oid::new_unwrap("1.2.840.113549.2.5");

// ML-DSA（RFC 9881）
/// id-ml-dsa-44（NIST の sigAlgs アーク、FIPS 204）
pub const ML_DSA_44: Oid = Oid::new_unwrap("2.16.840.1.101.3.4.3.17");
/// id-ml-dsa-65（NIST の sigAlgs アーク、FIPS 204）
pub const ML_DSA_65: Oid = Oid::new_unwrap("2.16.840.1.101.3.4.3.18");
/// id-ml-dsa-87（NIST の sigAlgs アーク、FIPS 204）
pub const ML_DSA_87: Oid = Oid::new_unwrap("2.16.840.1.101.3.4.3.19");

// SLH-DSA（RFC 9909、pure の id-slh-dsa-* だけ）
/// id-slh-dsa-sha2-128s（FIPS 205）
pub const SLH_DSA_SHA2_128S: Oid = Oid::new_unwrap("2.16.840.1.101.3.4.3.20");
/// id-slh-dsa-sha2-128f（FIPS 205）
pub const SLH_DSA_SHA2_128F: Oid = Oid::new_unwrap("2.16.840.1.101.3.4.3.21");
/// id-slh-dsa-sha2-192s（FIPS 205）
pub const SLH_DSA_SHA2_192S: Oid = Oid::new_unwrap("2.16.840.1.101.3.4.3.22");
/// id-slh-dsa-sha2-192f（FIPS 205）
pub const SLH_DSA_SHA2_192F: Oid = Oid::new_unwrap("2.16.840.1.101.3.4.3.23");
/// id-slh-dsa-sha2-256s（FIPS 205）
pub const SLH_DSA_SHA2_256S: Oid = Oid::new_unwrap("2.16.840.1.101.3.4.3.24");
/// id-slh-dsa-sha2-256f（FIPS 205）
pub const SLH_DSA_SHA2_256F: Oid = Oid::new_unwrap("2.16.840.1.101.3.4.3.25");
/// id-slh-dsa-shake-128s（FIPS 205）
pub const SLH_DSA_SHAKE_128S: Oid = Oid::new_unwrap("2.16.840.1.101.3.4.3.26");
/// id-slh-dsa-shake-128f（FIPS 205）
pub const SLH_DSA_SHAKE_128F: Oid = Oid::new_unwrap("2.16.840.1.101.3.4.3.27");
/// id-slh-dsa-shake-192s（FIPS 205）
pub const SLH_DSA_SHAKE_192S: Oid = Oid::new_unwrap("2.16.840.1.101.3.4.3.28");
/// id-slh-dsa-shake-192f（FIPS 205）
pub const SLH_DSA_SHAKE_192F: Oid = Oid::new_unwrap("2.16.840.1.101.3.4.3.29");
/// id-slh-dsa-shake-256s（FIPS 205）
pub const SLH_DSA_SHAKE_256S: Oid = Oid::new_unwrap("2.16.840.1.101.3.4.3.30");
/// id-slh-dsa-shake-256f（FIPS 205）
pub const SLH_DSA_SHAKE_256F: Oid = Oid::new_unwrap("2.16.840.1.101.3.4.3.31");
/// id-alg-hss-lms-hashsig（RFC 9708。HSS/LMS の署名と公開鍵）
pub const HSS_LMS: Oid = Oid::new_unwrap("1.2.840.113549.1.9.16.3.17");
/// id-alg-xmss-hashsig（RFC 9802。XMSS の署名と公開鍵）
pub const XMSS: Oid = Oid::new_unwrap("1.3.6.1.5.5.7.6.34");
/// id-alg-xmssmt-hashsig（RFC 9802。XMSS^MT の署名と公開鍵）
pub const XMSS_MT: Oid = Oid::new_unwrap("1.3.6.1.5.5.7.6.35");

// CMS
/// id-data（RFC 5652）
pub const ID_DATA: Oid = Oid::new_unwrap("1.2.840.113549.1.7.1");
/// id-signedData（RFC 5652）
pub const ID_SIGNED_DATA: Oid = Oid::new_unwrap("1.2.840.113549.1.7.2");
/// id-ct-TSTInfo（RFC 3161）
pub const ID_CT_TST_INFO: Oid = Oid::new_unwrap("1.2.840.113549.1.9.16.1.4");
/// 署名属性 id-contentType（RFC 5652）
pub const ATTR_CONTENT_TYPE: Oid = Oid::new_unwrap("1.2.840.113549.1.9.3");
/// 署名属性 id-messageDigest（RFC 5652）
pub const ATTR_MESSAGE_DIGEST: Oid = Oid::new_unwrap("1.2.840.113549.1.9.4");
/// 署名属性 id-aa-signingCertificateV2（RFC 5035）
pub const ATTR_SIGNING_CERTIFICATE_V2: Oid = Oid::new_unwrap("1.2.840.113549.1.9.16.2.47");
/// 署名属性 id-aa-CMSAlgorithmProtection（RFC 6211）
pub const ATTR_CMS_ALGORITHM_PROTECTION: Oid = Oid::new_unwrap("1.2.840.113549.1.9.52");

// 拡張鍵用途
/// id-kp-timeStamping（RFC 5280）。TSA 証明書の EKU に置く（RFC 3161 §2.3）。
pub const KP_TIME_STAMPING: Oid = Oid::new_unwrap("1.3.6.1.5.5.7.3.8");
