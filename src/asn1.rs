//! RFC 3161（TSP）、RFC 5035（ESS）、RFC 6211（CMSAlgorithmProtection）の ASN.1 構造。
use cms::content_info::ContentInfo;
use der::{
    Sequence,
    asn1::{BitString, Int, ObjectIdentifier, OctetString, Uint},
};
use spki::AlgorithmIdentifierOwned;
use x509_cert::{
    ext::{Extensions, pkix::name::GeneralName},
    serial_number::SerialNumber,
};

use crate::gentime::GenTime;

/// ```text
/// MessageImprint ::= SEQUENCE { hashAlgorithm AlgorithmIdentifier, hashedMessage OCTET STRING }
/// ```
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct MessageImprint {
    /// hashAlgorithm：対象データのハッシュ関数（RFC 3161 §2.4.1）
    pub hash_algorithm: AlgorithmIdentifierOwned,
    /// hashedMessage：対象データのハッシュ値（RFC 3161 §2.4.1）
    pub hashed_message: OctetString,
}

/// ```text
/// TimeStampReq ::= SEQUENCE {
///   version INTEGER { v1(1) }, messageImprint MessageImprint,
///   reqPolicy TSAPolicyId OPTIONAL, nonce INTEGER OPTIONAL,
///   certReq BOOLEAN DEFAULT FALSE, extensions [0] IMPLICIT Extensions OPTIONAL }
/// ```
/// certReq は DEFAULT を明示的に符号化した要求（FALSE）を拒否するため Option で受ける。
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct TimeStampReq {
    /// version：v1(1) だけ（RFC 3161 §2.4.1）
    pub version: Int,
    /// messageImprint：時刻を付ける対象のハッシュ（RFC 3161 §2.4.1）
    pub message_imprint: MessageImprint,
    /// reqPolicy：要求者が指定する TSA ポリシーの OID（RFC 3161 §2.4.1）
    #[asn1(optional = "true")]
    pub req_policy: Option<ObjectIdentifier>,
    /// nonce：応答の TSTInfo にそのまま返す乱数（RFC 3161 §2.4.1）
    #[asn1(optional = "true")]
    pub nonce: Option<Int>,
    /// certReq：TRUE なら応答の SignedData に TSA 証明書を入れる（RFC 3161 §2.4.1）
    #[asn1(optional = "true")]
    pub cert_req: Option<bool>,
    /// extensions \[0\]：要求の拡張（RFC 3161 §2.4.1）
    #[asn1(
        context_specific = "0",
        tag_mode = "IMPLICIT",
        constructed = "true",
        optional = "true"
    )]
    pub extensions: Option<Extensions>,
}

/// ```text
/// Accuracy ::= SEQUENCE { seconds INTEGER OPTIONAL,
///   millis [0] INTEGER (1..999) OPTIONAL, micros [1] INTEGER (1..999) OPTIONAL }
/// ```
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct Accuracy {
    /// seconds：誤差の秒の部分（RFC 3161 §2.4.2）
    #[asn1(optional = "true")]
    pub seconds: Option<u32>,
    /// millis \[0\]：誤差のミリ秒の部分、1〜999（RFC 3161 §2.4.2）
    #[asn1(context_specific = "0", tag_mode = "IMPLICIT", optional = "true")]
    pub millis: Option<u16>,
    /// micros \[1\]：誤差のマイクロ秒の部分、1〜999（RFC 3161 §2.4.2）
    #[asn1(context_specific = "1", tag_mode = "IMPLICIT", optional = "true")]
    pub micros: Option<u16>,
}

/// ```text
/// TSTInfo ::= SEQUENCE {
///   version INTEGER { v1(1) }, policy TSAPolicyId, messageImprint MessageImprint,
///   serialNumber INTEGER, genTime GeneralizedTime, accuracy Accuracy OPTIONAL,
///   ordering BOOLEAN DEFAULT FALSE, nonce INTEGER OPTIONAL,
///   tsa [0] GeneralName OPTIONAL, extensions [1] IMPLICIT Extensions OPTIONAL }
/// ```
/// ordering は常に FALSE なので符号化しない。受信時に TRUE があれば Some(true) になる。
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct TstInfo {
    /// version：v1(1)（RFC 3161 §2.4.2）
    pub version: Int,
    /// policy：このトークンを発行した TSA ポリシーの OID（RFC 3161 §2.4.2）
    pub policy: ObjectIdentifier,
    /// messageImprint：要求と同じ値を入れる（RFC 3161 §2.4.2）
    pub message_imprint: MessageImprint,
    /// serialNumber：TSA が発行するトークンごとに一意な正の整数（RFC 3161 §2.4.2）
    pub serial_number: Uint,
    /// genTime：トークンを作った時刻（RFC 3161 §2.4.2）
    pub gen_time: GenTime,
    /// accuracy：genTime の誤差（RFC 3161 §2.4.2）
    #[asn1(optional = "true")]
    pub accuracy: Option<Accuracy>,
    /// ordering：genTime だけでトークンの順序を決められるか（RFC 3161 §2.4.2）
    #[asn1(optional = "true")]
    pub ordering: Option<bool>,
    /// nonce：要求に nonce があればその値（RFC 3161 §2.4.2）
    #[asn1(optional = "true")]
    pub nonce: Option<Int>,
    /// tsa \[0\]：TSA の名前（RFC 3161 §2.4.2）
    #[asn1(context_specific = "0", tag_mode = "EXPLICIT", optional = "true")]
    pub tsa: Option<GeneralName>,
    /// extensions \[1\]：トークンの拡張（RFC 3161 §2.4.2）
    #[asn1(
        context_specific = "1",
        tag_mode = "IMPLICIT",
        constructed = "true",
        optional = "true"
    )]
    pub extensions: Option<Extensions>,
}

/// ```text
/// PKIStatusInfo ::= SEQUENCE { status PKIStatus,
///   statusString PKIFreeText OPTIONAL, failInfo PKIFailureInfo OPTIONAL }
/// PKIFreeText ::= SEQUENCE SIZE (1..MAX) OF UTF8String
/// ```
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct PkiStatusInfo {
    /// status：PKIStatus の値（[`status`] の定数、RFC 3161 §2.4.2）
    pub status: u8,
    /// statusString：利用者向けの説明文（RFC 3161 §2.4.2）
    #[asn1(optional = "true")]
    pub status_string: Option<Vec<String>>,
    /// failInfo：拒否理由のビット列（[`FailureInfo`]、RFC 3161 §2.4.2）
    #[asn1(optional = "true")]
    pub fail_info: Option<BitString>,
}

/// ```text
/// TimeStampResp ::= SEQUENCE { status PKIStatusInfo, timeStampToken TimeStampToken OPTIONAL }
/// ```
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct TimeStampResp {
    /// status：要求の処理結果（RFC 3161 §2.4.2）
    pub status: PkiStatusInfo,
    /// timeStampToken：成功時のトークン。SignedData を包んだ ContentInfo（RFC 3161 §2.4.2）
    #[asn1(optional = "true")]
    pub time_stamp_token: Option<ContentInfo>,
}

/// PKIStatus
pub mod status {
    /// granted(0)：トークンを発行した
    pub const GRANTED: u8 = 0;
    /// grantedWithMods(1)：要求を変えてトークンを発行した
    pub const GRANTED_WITH_MODS: u8 = 1;
    /// rejection(2)：要求を拒否した
    pub const REJECTION: u8 = 2;
}

/// PKIFailureInfo のビット番号（RFC 3161 §2.4.2）
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FailureInfo {
    /// badAlg(0)：認めないアルゴリズム
    BadAlg = 0,
    /// badRequest(2)：許されない、または対応しないトランザクション
    BadRequest = 2,
    /// badDataFormat(5)：データの形式が誤り
    BadDataFormat = 5,
    /// timeNotAvailable(14)：TSA の時刻源が使えない
    TimeNotAvailable = 14,
    /// unacceptedPolicy(15)：要求されたポリシーに対応しない
    UnacceptedPolicy = 15,
    /// unacceptedExtension(16)：要求された拡張に対応しない
    UnacceptedExtension = 16,
    /// addInfoNotAvailable(17)：要求された追加情報がわからない、または使えない
    AddInfoNotAvailable = 17,
    /// systemFailure(25)：システム障害で処理できない
    SystemFailure = 25,
}

impl FailureInfo {
    /// 名前付きビット列として DER 符号化する（末尾の 0 ビットは書かない）。
    ///
    /// # Panics
    ///
    /// 起こりえない：ビット番号は最大 25 で、未使用ビット数は常に 0〜7、バイト列は空にならないため。
    pub fn to_bit_string(self) -> BitString {
        let bit = self as usize;
        let nbytes = bit / 8 + 1;
        let mut bytes = vec![0u8; nbytes];
        bytes[bit / 8] = 0x80 >> (bit % 8);
        let unused = 7 - u8::try_from(bit % 8).expect("8 で割った余りは u8 に収まる");
        BitString::new(unused, bytes).expect("valid bit string")
    }

    /// ビット列から立っているビットのうち、この列挙にあるものを番号順に返す。知らないビットは無視する。
    pub fn from_bit_string(bs: &BitString) -> Vec<FailureInfo> {
        use FailureInfo::*;
        let all = [
            BadAlg,
            BadRequest,
            BadDataFormat,
            TimeNotAvailable,
            UnacceptedPolicy,
            UnacceptedExtension,
            AddInfoNotAvailable,
            SystemFailure,
        ];
        let bytes = bs.raw_bytes();
        all.into_iter()
            .filter(|f| {
                let b = *f as usize;
                bytes.get(b / 8).is_some_and(|x| x & (0x80 >> (b % 8)) != 0)
            })
            .collect()
    }
}

/// ```text
/// SigningCertificateV2 ::= SEQUENCE { certs SEQUENCE OF ESSCertIDv2,
///   policies SEQUENCE OF PolicyInformation OPTIONAL }
/// ```
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct SigningCertificateV2 {
    /// certs：先頭が署名者証明書の ESSCertIDv2（RFC 5035）。policies は符号化しない。
    pub certs: Vec<EssCertIdV2>,
}

/// ```text
/// ESSCertIDv2 ::= SEQUENCE { hashAlgorithm AlgorithmIdentifier DEFAULT {algorithm id-sha256},
///   certHash OCTET STRING, issuerSerial IssuerSerial OPTIONAL }
/// ```
/// SHA-256 のときは DEFAULT なので符号化しない（hash_algorithm = None）。
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct EssCertIdV2 {
    /// hashAlgorithm：certHash のハッシュ関数。None は DEFAULT の SHA-256（RFC 5035）
    #[asn1(optional = "true")]
    pub hash_algorithm: Option<AlgorithmIdentifierOwned>,
    /// certHash：証明書 DER 全体のハッシュ値（RFC 5035）
    pub cert_hash: OctetString,
    /// issuerSerial：証明書の発行者名とシリアル番号（RFC 5035）
    #[asn1(optional = "true")]
    pub issuer_serial: Option<IssuerSerial>,
}

/// ```text
/// IssuerSerial ::= SEQUENCE { issuer GeneralNames, serialNumber CertificateSerialNumber }
/// ```
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct IssuerSerial {
    /// issuer：証明書の発行者名（GeneralNames、RFC 5035）
    pub issuer: Vec<GeneralName>,
    /// serialNumber：証明書のシリアル番号（RFC 5035）
    pub serial_number: SerialNumber,
}

/// ```text
/// CMSAlgorithmProtection ::= SEQUENCE { digestAlgorithm DigestAlgorithmIdentifier,
///   signatureAlgorithm [1] SignatureAlgorithmIdentifier OPTIONAL,
///   macAlgorithm [2] MessageAuthenticationCodeAlgorithm OPTIONAL }
/// ```
/// RFC 6211 のモジュールは IMPLICIT TAGS。
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct CmsAlgorithmProtection {
    /// digestAlgorithm：SignerInfo の digestAlgorithm と同じ値（RFC 6211）
    pub digest_algorithm: AlgorithmIdentifierOwned,
    /// signatureAlgorithm \[1\]：SignerInfo の signatureAlgorithm と同じ値（RFC 6211）
    #[asn1(context_specific = "1", tag_mode = "IMPLICIT", optional = "true")]
    pub signature_algorithm: Option<AlgorithmIdentifierOwned>,
    /// macAlgorithm \[2\]：MAC 用。署名では使わない（RFC 6211）
    #[asn1(context_specific = "2", tag_mode = "IMPLICIT", optional = "true")]
    pub mac_algorithm: Option<AlgorithmIdentifierOwned>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use der::Encode;

    #[test]
    fn failure_info_bits() {
        // badAlg(0) → 03 02 07 80
        assert_eq!(
            FailureInfo::BadAlg.to_bit_string().to_der().unwrap(),
            [3, 2, 7, 0x80]
        );
        // unacceptedPolicy(15) → 03 03 00 00 01
        assert_eq!(
            FailureInfo::UnacceptedPolicy
                .to_bit_string()
                .to_der()
                .unwrap(),
            [3, 3, 0, 0, 1]
        );
        let bs = FailureInfo::BadDataFormat.to_bit_string();
        assert_eq!(
            FailureInfo::from_bit_string(&bs),
            vec![FailureInfo::BadDataFormat]
        );
    }
}
