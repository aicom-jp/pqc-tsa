//! CRL（RFC 5280）による失効の確認。
//!
//! 検証で信頼点までのチェーンを作ったあと、チェーンの各証明書（信頼点そのものは除く）について、
//! その発行者が出した CRL を探して確かめる。CRL は呼び出し側が渡す（取りに行かない）。
//! - CRL の署名を発行者の鍵で確かめる。発行者に keyUsage があれば cRLSign が要る
//! - CRL が今（`at`）の時点で新しいこと（thisUpdate ≦ 今 ≦ nextUpdate）。nextUpdate のない CRL は使わない
//! - クリティカルな拡張のある CRL・エントリ（分割 CRL・差分 CRL・間接 CRL など）には対応しない
//! - 発行者の CRL が 1 つもなければ失敗（失効を確かめられないため）
//!
//! 失効していたときの扱いは RFC 3161 4 節に従う。理由が unspecified・affiliationChanged・superseded・
//! cessationOfOperation で、genTime が失効の日時より前なら、トークンは有効（警告を出す）。
//! 理由がない、または keyCompromise などの理由なら、いつ発行したトークンでも無効。
use anyhow::{Context, Result, bail, ensure};
use der::{Decode, DecodePem, Encode};
use x509_cert::{
    Certificate,
    crl::{CertificateList, RevokedCert},
    ext::pkix::{CrlReason, KeyUsage, KeyUsages},
    time::Time,
};

use crate::signer::{Algorithm, verify_signature};

/// CRL のファイルの中身（DER か PEM。PEM は 1 つのファイルに複数入れられる）を読む
///
/// # Errors
///
/// - DER として、または PEM の中の CRL として復号できないとき
/// - PEM が UTF-8 でない、終わりの行がない、X509 CRL が 1 つもないとき
pub fn parse_crls(bytes: &[u8]) -> crate::Result<Vec<CertificateList>> {
    crate::error::with(crate::ErrorKind::Format, || {
        if !bytes.starts_with(b"-----BEGIN") {
            return Ok(vec![
                CertificateList::from_der(bytes).context("CRL の形式が不正です")?,
            ]);
        }
        let text = std::str::from_utf8(bytes).context("CRL の PEM が UTF-8 ではありません")?;
        let mut out = Vec::new();
        let mut rest = text;
        while let Some(start) = rest.find("-----BEGIN X509 CRL-----") {
            let end_marker = "-----END X509 CRL-----";
            let end = rest[start..]
                .find(end_marker)
                .context("CRL の PEM の終わりがありません")?
                + start
                + end_marker.len();
            out.push(CertificateList::from_pem(&rest[start..end]).context("CRL の形式が不正です")?);
            rest = &rest[end..];
        }
        ensure!(!out.is_empty(), "PEM に CRL（X509 CRL）がありません");
        Ok(out)
    })
}

fn secs(t: &Time) -> i128 {
    i128::from(t.to_unix_duration().as_secs())
}

/// 失効していても、それより前に発行したトークンは有効とする理由（RFC 3161 4 節）
fn is_benign(reason: CrlReason) -> bool {
    matches!(
        reason,
        CrlReason::Unspecified
            | CrlReason::AffiliationChanged
            | CrlReason::Superseded
            | CrlReason::CessationOfOperation
    )
}

fn reason_name(r: CrlReason) -> &'static str {
    match r {
        CrlReason::Unspecified => "unspecified",
        CrlReason::KeyCompromise => "keyCompromise",
        CrlReason::CaCompromise => "cACompromise",
        CrlReason::AffiliationChanged => "affiliationChanged",
        CrlReason::Superseded => "superseded",
        CrlReason::CessationOfOperation => "cessationOfOperation",
        CrlReason::CertificateHold => "certificateHold",
        CrlReason::RemoveFromCRL => "removeFromCRL",
        CrlReason::PrivilegeWithdrawn => "privilegeWithdrawn",
        CrlReason::AaCompromise => "aACompromise",
    }
}

/// `crl` が `issuer` の出した、時刻 `at` に使える CRL であることを確かめる
fn check_crl(crl: &CertificateList, issuer: &Certificate, at: time::OffsetDateTime) -> Result<()> {
    let name = issuer.tbs_certificate().subject().to_string();
    let tbs = &crl.tbs_cert_list;
    ensure!(
        tbs.signature == crl.signature_algorithm,
        "{name} の CRL の署名方式が内外で一致しません"
    );
    ensure!(
        crl.signature_algorithm.parameters.is_none(),
        "{name} の CRL の署名方式に parameters があります"
    );
    let alg = Algorithm::from_oid(&crl.signature_algorithm.oid).with_context(|| {
        format!(
            "{name} の CRL の署名方式（{}）は、pqctsa が扱う PQC（またはコンポジット）の署名方式ではないので受け入れません",
            crl.signature_algorithm.oid
        )
    })?;
    let pk = issuer.tbs_certificate().subject_public_key_info();
    ensure!(
        pk.algorithm.oid == alg.oid(),
        "{name} の鍵のアルゴリズムが CRL の署名と一致しません"
    );
    verify_signature(
        alg,
        pk.subject_public_key.raw_bytes(),
        &tbs.to_der()?,
        crl.signature.raw_bytes(),
    )
    .with_context(|| format!("{name} の CRL の署名を検証できません"))?;
    if let Some((_, ku)) = issuer.tbs_certificate().get_extension::<KeyUsage>()? {
        ensure!(
            ku.0.contains(KeyUsages::CRLSign),
            "{name} の keyUsage に cRLSign がありません"
        );
    }
    if let Some(e) = tbs.crl_extensions.iter().flatten().find(|e| e.critical) {
        bail!(
            "{name} の CRL に対応していないクリティカルな拡張（{}）があります",
            e.extn_id
        );
    }
    let now = i128::from(at.unix_timestamp());
    ensure!(
        secs(&tbs.this_update) <= now,
        "{name} の CRL の発行日時（{}）がまだ来ていません",
        tbs.this_update
    );
    let next = tbs
        .next_update
        .as_ref()
        .with_context(|| format!("{name} の CRL に次回更新日時（nextUpdate）がありません"))?;
    ensure!(
        now <= secs(next),
        "{name} の CRL が古くなっています（次回更新日時 {next} を過ぎています）"
    );
    Ok(())
}

/// エントリの失効の理由（なければ None）。クリティカルな拡張のあるエントリには対応しない
fn entry_reason(entry: &RevokedCert) -> Result<Option<CrlReason>> {
    let mut reason = None;
    for e in entry.crl_entry_extensions.iter().flatten() {
        if e.extn_id == <CrlReason as der::oid::AssociatedOid>::OID {
            reason = Some(CrlReason::from_der(e.extn_value.as_bytes())?);
        } else if e.critical {
            bail!(
                "CRL のエントリに対応していないクリティカルな拡張（{}）があります",
                e.extn_id
            );
        }
    }
    Ok(reason)
}

/// チェーン（証明書とその発行者の組。信頼点そのものは含めない）の各証明書が、`gen_time` に発行した
/// トークンについて失効していないことを `crls` で確かめる。CRL は時刻 `at` に新しくなければならない。
/// 失効の日時より前のトークンとして有効とした場合は `warnings` に書く。
///
/// # Errors
///
/// - ある証明書について、発行者の使える CRL が 1 つもないとき（署名が合わない、keyUsage に cRLSign がない、
///   クリティカルな拡張がある、`at` が thisUpdate〜nextUpdate の外、nextUpdate がない、などで使えない場合を含む）
/// - 失効していて、理由がない、または RFC 3161 4 節で救えない理由（keyCompromise など）のとき
/// - 救える理由で失効していても、`gen_time` が失効の日時より後のとき
/// - エントリにクリティカルな拡張がある、または理由を復号できないとき
pub fn check_revocation(
    chain: &[(Certificate, Certificate)],
    crls: &[CertificateList],
    gen_time: time::OffsetDateTime,
    at: time::OffsetDateTime,
    warnings: &mut Vec<String>,
) -> crate::Result<()> {
    crate::error::with_fixed(crate::ErrorKind::Revoked, || {
        for (cert, issuer) in chain {
            let tbs = cert.tbs_certificate();
            let subject = tbs.subject().to_string();
            let mut usable: Vec<&CertificateList> = Vec::new();
            let mut last_err = None;
            for crl in crls
                .iter()
                .filter(|c| &c.tbs_cert_list.issuer == tbs.issuer())
            {
                match check_crl(crl, issuer, at) {
                    Ok(()) => usable.push(crl),
                    Err(e) => last_err = Some(e),
                }
            }
            // 使える CRL のうち、いちばん新しいもの
            let Some(crl) = usable
                .into_iter()
                .max_by_key(|c| secs(&c.tbs_cert_list.this_update))
            else {
                return Err(match last_err {
                    Some(e) => e.context(format!("{subject} の失効を確かめられません")),
                    None => anyhow::anyhow!(
                        "{subject} の失効を確かめる CRL がありません（発行者：{}）",
                        tbs.issuer()
                    ),
                });
            };
            let Some(entry) = crl
                .tbs_cert_list
                .revoked_certificates
                .iter()
                .flatten()
                .find(|r| &r.serial_number == tbs.serial_number())
            else {
                continue;
            };
            let when = &entry.revocation_date;
            match entry_reason(entry)? {
                Some(r) if is_benign(r) && i128::from(gen_time.unix_timestamp()) < secs(when) => {
                    warnings.push(format!(
                    "{subject} は {when} に失効しています（理由：{}）が、genTime はそれより前なので有効とします（RFC 3161 4 節）",
                    reason_name(r)
                ));
                }
                Some(r) if is_benign(r) => bail!(
                    "{subject} は {when} に失効しています（理由：{}）。genTime はそれより後です",
                    reason_name(r)
                ),
                Some(r) => bail!(
                    "{subject} は {when} に失効しています（理由：{}）。この鍵の署名はいつのものでも無効です（RFC 3161 4 節）",
                    reason_name(r)
                ),
                None => bail!(
                    "{subject} は {when} に失効しています（理由の記載なし）。この鍵の署名はいつのものでも無効です（RFC 3161 4 節）"
                ),
            }
        }
        Ok(())
    })
}
