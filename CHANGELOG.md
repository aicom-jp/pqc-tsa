# 変更の記録

## 0.1.0（未リリース）

最初の公開の版です。実証用です。

- RFC 3161（RFC 5816 による更新を含む）のタイムスタンプを、ML-DSA（FIPS 204）、SLH-DSA（FIPS 205）、コンポジット ML-DSA（RFC 10073・10082）で発行・検証する
- `openssl ts` に合わせたコマンド（`query`・`reply`・`verify`・`certs`）と、HTTP での受け付け（`serve`）
- 証明書と CRL の配布（`[publish]`）、CRL による失効の確認
- PKCS#11 3.2 の HSM の鍵での署名（試験用の疑似 HSM `pqhsm` を含む）
- 暗号の構成の一覧（CBOM、CycloneDX 1.6）
- OpenSSL 3.5、Bouncy Castle 1.87 などとの相互運用の確認と、見本のデータ（`samples/`）
