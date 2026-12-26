//! PQC タイムスタンプ局（RFC 3161）と、その検証。
//!
//! - 要求（TimeStampReq）を厳格な DER で解析する
//! - ML-DSA（aws-lc-rs）または SLH-DSA（RustCrypto、`slh-dsa` feature）で署名する
//! - トークン（CMS SignedData / TSTInfo）を組み立てる
//! - 発行したトークンを検証する
//! - 要求を作る・要求と応答の中身を表示する（openssl ts の -query・-text に当たる）
//! - トークンに入っている証明書（TSA 証明書など）を取り出す（`certs`）
//! - コンポジット ML-DSA（RFC 10073 / RFC 10082）での発行と検証
//! - HSM（PKCS#11 3.2）の鍵での署名（`hsm`）
//! - HSS/LMS（RFC 8554・RFC 9708、`lms` feature）の検証と、鍵ファイルでの署名（`lms`）
#![forbid(unsafe_code)]

pub use error::{Error, ErrorKind, Result};

pub mod asn1;
pub mod cbom;
pub mod certgen;
pub mod certs;
pub mod composite;
pub mod config;
pub mod crl;
pub mod error;
pub mod gentime;
#[cfg(any(feature = "lms", feature = "xmss"))]
mod hbs_state;
pub mod hsm;
pub mod http;
#[cfg(feature = "lms")]
pub mod lms;
pub mod oid;
pub mod rawcert;
pub mod request;
pub mod serial;
pub mod signer;
mod slot_file;
pub mod text;
pub mod token;
pub mod tsa;
pub mod verify;
pub mod xmss;
