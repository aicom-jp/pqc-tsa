//! ライブラリのエラーの型（A3）。
//!
//! 外から使う関数は [`Result`]（エラーは [`Error`]）を返す。[`Error::kind`] で失敗の種類（[`ErrorKind`]）を
//! プログラムで見分けられる。文（`Display`）と原因の連なり（`source`）は、中で起きた誤りの文をそのまま持つ。
//!
//! 中の処理は `anyhow` で書き、外へ出る境目で種類を付ける（中の関数 `with`・`KindExt::kind`）。
//! 種類は、ふつうはより内側で付けたものを優先する（チェーンの検証・失効の確認のように、段階の失敗として見せる境目では `with_fixed`・`KindExt::set_kind` で上書きする）。内側で付けていなければ、原因の連なりに
//! 入出力の誤り（`std::io::Error`）があれば [`ErrorKind::Io`]、なければ境目で決めた種類にする。
use std::fmt;

/// 失敗の種類。
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ErrorKind {
    /// ファイルを読めない・書けない
    Io,
    /// 設定ファイル・鍵の設定が不正
    Config,
    /// 採番の状態ファイル・記録ファイルの不整合
    Serial,
    /// HSM（PKCS#11）を開けない、または HSM の中の操作に失敗した
    Hsm,
    /// 署名に失敗した（自己検査の不合格を含む）
    Sign,
    /// 入力（要求・応答・トークン・証明書・CRL）の形式が不正
    Format,
    /// 対応しないアルゴリズム・ハッシュ、または組み合わせが弱すぎる
    Algorithm,
    /// 応答が発行の拒否（status が granted でない）
    Rejected,
    /// 署名・署名属性が正しくない（改ざん、または別の鍵）
    Signature,
    /// 署名者の証明書を TSA の証明書として使えない（見つからない、EKU、有効期間、名前、signingCertificateV2）
    Certificate,
    /// 署名者の証明書を信頼点まで検証できない
    Untrusted,
    /// 失効している、または失効を確かめられない（CRL）
    Revoked,
    /// 要求・データ・ハッシュ値とトークンの中身が一致しない
    Mismatch,
    /// 内部の誤り（起こりえないはずのもの）
    Internal,
}

impl ErrorKind {
    /// 検証で不合格になった種類か（トークンそのものに問題がある）。CLI の verify の終了コード 3 に使う。
    ///
    /// 入出力・設定・HSM・内部の誤りは、トークンの良し悪しとは別の理由なので含めない。
    pub const fn is_verification_failure(self) -> bool {
        matches!(
            self,
            Self::Format
                | Self::Algorithm
                | Self::Rejected
                | Self::Signature
                | Self::Certificate
                | Self::Untrusted
                | Self::Revoked
                | Self::Mismatch
        )
    }

    /// 種類の短い名前（日本語）
    pub const fn description(self) -> &'static str {
        match self {
            Self::Io => "入出力の誤り",
            Self::Config => "設定の誤り",
            Self::Serial => "採番の誤り",
            Self::Hsm => "HSM の誤り",
            Self::Sign => "署名の失敗",
            Self::Format => "形式の誤り",
            Self::Algorithm => "アルゴリズムの誤り",
            Self::Rejected => "発行の拒否",
            Self::Signature => "署名の不一致",
            Self::Certificate => "証明書の誤り",
            Self::Untrusted => "信頼点への検証の失敗",
            Self::Revoked => "失効",
            Self::Mismatch => "内容の不一致",
            Self::Internal => "内部の誤り",
        }
    }
}

impl fmt::Display for ErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.description())
    }
}

/// ライブラリのエラー。種類（[`ErrorKind`]）と、中で起きた誤り（文と原因の連なり）を持つ。
///
/// `{}` は一番外側の文だけを、`{:#}` は原因の連なりを「: 」でつないで書く（`anyhow` と同じ）。
pub struct Error {
    kind: ErrorKind,
    inner: anyhow::Error,
}

/// ライブラリの `Result`。
pub type Result<T, E = Error> = std::result::Result<T, E>;

impl Error {
    /// 種類と文から作る。
    pub fn new(
        kind: ErrorKind,
        message: impl fmt::Display + fmt::Debug + Send + Sync + 'static,
    ) -> Self {
        Self {
            kind,
            inner: anyhow::Error::msg(message),
        }
    }

    /// 失敗の種類。
    pub const fn kind(&self) -> ErrorKind {
        self.kind
    }

    /// `anyhow` の誤りに種類を付ける。原因の連なりに種類の付いた [`Error`] があればその種類を、
    /// 入出力の誤りがあれば [`ErrorKind::Io`] を、どちらもなければ `default` を使う。
    pub(crate) fn classify(default: ErrorKind, e: anyhow::Error) -> Self {
        let kind = e
            .chain()
            .find_map(|c| c.downcast_ref::<Self>().map(Self::kind))
            .or_else(|| {
                e.chain()
                    .any(<dyn std::error::Error>::is::<std::io::Error>)
                    .then_some(ErrorKind::Io)
            })
            .unwrap_or(default);
        Self { kind, inner: e }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if f.alternate() {
            write!(f, "{:#}", self.inner)
        } else {
            write!(f, "{}", self.inner)
        }
    }
}

impl fmt::Debug for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Error")
            .field("kind", &self.kind)
            .field("message", &format_args!("{:#}", self.inner))
            .finish()
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        // 一番外側の文は Display で書くので、原因はその次から返す
        let top: &(dyn std::error::Error + 'static) = self.inner.as_ref();
        top.source()
    }
}

impl From<crate::composite::CompositeError> for Error {
    fn from(e: crate::composite::CompositeError) -> Self {
        Self::classify(e.kind(), anyhow::Error::new(e))
    }
}

/// `anyhow` で書いた処理を実行し、誤りに種類を付ける（外へ出る境目で使う）。
///
/// # Errors
///
/// `f` が誤りを返したとき。種類の決め方は [`Error::classify`] と同じ。
pub(crate) fn with<T>(default: ErrorKind, f: impl FnOnce() -> anyhow::Result<T>) -> Result<T> {
    f().map_err(|e| Error::classify(default, e))
}

/// [`with`] と同じだが、誤りの種類を内側で付けた種類にかかわらず `kind` にする。
///
/// 内側の細かい種類（署名の不一致など）より、その段階の失敗（失効の確認、チェーンの検証など）として
/// 見せたいときに使う。
///
/// # Errors
///
/// `f` が誤りを返したとき。
pub(crate) fn with_fixed<T>(kind: ErrorKind, f: impl FnOnce() -> anyhow::Result<T>) -> Result<T> {
    f().map_err(|e| Error { kind, inner: e })
}

/// `Result` に種類を付ける。
pub(crate) trait KindExt<T> {
    /// 誤りに種類を付ける。内側で付けた種類があれば、そちらを優先する。
    fn kind(self, default: ErrorKind) -> Result<T>;
    /// 誤りの種類を、内側で付けた種類にかかわらず `kind` にする（その段階の失敗として扱うとき）。
    fn set_kind(self, kind: ErrorKind) -> Result<T>;
}

impl<T> KindExt<T> for anyhow::Result<T> {
    fn kind(self, default: ErrorKind) -> Result<T> {
        self.map_err(|e| Error::classify(default, e))
    }
    fn set_kind(self, kind: ErrorKind) -> Result<T> {
        self.map_err(|e| Error { kind, inner: e })
    }
}

/// 種類の付いた誤りを `anyhow::Error` として作る（中の処理で `return Err(...)` に使う）。
pub(crate) fn fail(
    kind: ErrorKind,
    message: impl fmt::Display + fmt::Debug + Send + Sync + 'static,
) -> anyhow::Error {
    anyhow::Error::new(Error::new(kind, message))
}

#[cfg(test)]
mod tests {
    use std::error::Error as _;

    use anyhow::Context;

    use super::*;
    use crate::composite::{CompositeAlg, CompositeError};

    const ALL: [ErrorKind; 14] = [
        ErrorKind::Io,
        ErrorKind::Config,
        ErrorKind::Serial,
        ErrorKind::Hsm,
        ErrorKind::Sign,
        ErrorKind::Format,
        ErrorKind::Algorithm,
        ErrorKind::Rejected,
        ErrorKind::Signature,
        ErrorKind::Certificate,
        ErrorKind::Untrusted,
        ErrorKind::Revoked,
        ErrorKind::Mismatch,
        ErrorKind::Internal,
    ];

    /// 種類ごとに名前があり、重ならない。検証の不合格に当たるのは 8 種類
    #[test]
    fn every_kind_has_its_own_name() {
        let names: std::collections::HashSet<String> =
            ALL.iter().map(ToString::to_string).collect();
        assert_eq!(names.len(), ALL.len());
        assert!(ALL.iter().all(|k| !k.description().is_empty()));
        let failures: Vec<_> = ALL.iter().filter(|k| k.is_verification_failure()).collect();
        assert_eq!(failures.len(), 8);
        for k in [
            ErrorKind::Io,
            ErrorKind::Config,
            ErrorKind::Serial,
            ErrorKind::Hsm,
            ErrorKind::Sign,
            ErrorKind::Internal,
        ] {
            assert!(!k.is_verification_failure(), "{k}");
        }
    }

    /// `{}` は一番外側の文だけ、`{:#}` と Debug は原因の連なりを書く。source は 1 つ内側から
    #[test]
    fn display_debug_and_source() {
        let r: anyhow::Result<()> = Err(anyhow::anyhow!("内側")).context("外側");
        let e = r.kind(ErrorKind::Format).unwrap_err();
        assert_eq!(e.to_string(), "外側");
        assert_eq!(format!("{e:#}"), "外側: 内側");
        let d = format!("{e:?}");
        assert!(d.contains("Format") && d.contains("外側: 内側"), "{d}");
        assert_eq!(e.source().map(ToString::to_string).as_deref(), Some("内側"));

        let e = Error::new(ErrorKind::Internal, "それだけ");
        assert_eq!(e.kind(), ErrorKind::Internal);
        assert_eq!(e.to_string(), "それだけ");
        assert!(e.source().is_none());
    }

    /// 内側で付けた種類が、外側の境目の種類より優先される
    #[test]
    fn inner_kind_wins() {
        let inner: anyhow::Result<()> = Err(fail(ErrorKind::Revoked, "失効しています"));
        let e = with(ErrorKind::Format, || inner.context("検証できません")).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Revoked);
        assert_eq!(format!("{e:#}"), "検証できません: 失効しています");

        // 種類の付いた Error を ? で anyhow に入れても同じ
        let typed: Result<()> = Err(Error::new(ErrorKind::Serial, "採番"));
        let e = with(ErrorKind::Config, || Ok(typed?)).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Serial);
    }

    /// 種類がなく、原因に入出力の誤りがあれば Io、なければ境目の種類
    #[test]
    fn io_errors_become_io_and_others_take_the_default() {
        let e = with(ErrorKind::Config, || {
            std::fs::read("no/such/file").context("読めません")
        })
        .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Io);

        let e = with(ErrorKind::Config, || -> anyhow::Result<()> {
            anyhow::bail!("値が不正です")
        })
        .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Config);
    }

    /// コンポジットの誤りは、それぞれ決まった種類になる
    #[test]
    fn composite_errors_map_to_kinds() {
        let cases = [
            (CompositeError::ContextTooLong, ErrorKind::Format),
            (CompositeError::InvalidPublicKey, ErrorKind::Format),
            (CompositeError::UnknownAlgorithm, ErrorKind::Algorithm),
            (
                CompositeError::Unsupported(CompositeAlg::ALL[0]),
                ErrorKind::Algorithm,
            ),
            (CompositeError::InvalidSignature, ErrorKind::Signature),
            (CompositeError::InvalidPrivateKey("x"), ErrorKind::Config),
            (CompositeError::SigningFailed, ErrorKind::Sign),
        ];
        for (c, k) in cases {
            let text = c.to_string();
            let e = Error::from(c);
            assert_eq!(e.kind(), k, "{text}");
            assert_eq!(e.to_string(), text);
        }
    }
}
