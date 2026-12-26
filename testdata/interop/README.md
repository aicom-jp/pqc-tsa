# 他の実装が発行したタイムスタンプ

`tests/cms_algorithm_protection.rs` の回帰試験に使う。どれも pqctsa の試験用の鍵と証明書（`testdata/pki`）を
相手の実装に読み込ませて、2026年12月12日に WSL2 の Ubuntu 26.04 で発行させたもの（ポリシー OID はダミー）。

| ファイル | 発行した実装 | アルゴリズム | 特徴 |
| --- | --- | --- | --- |
| `sigstore-v2.2.2-mldsa65.tsr`（データ `sigstore-data.txt`） | Sigstore timestamp-authority v2.2.2（`--experimental-enable-pqc`、file signer） | ML-DSA-65、SHA-512 | CMSAlgorithmProtection なし、signingTime あり、TSTInfo の tsa あり、証明書は TSA だけ |
| `signserver-ce-7.7.1-mldsa65.tsr`（要求 `.tsq`、データ `signserver-data.txt`） | Keyfactor SignServer CE 7.7.1（Docker、PKCS#12 の鍵） | ML-DSA-65、SHA-512 | CMSAlgorithmProtection・signingTime あり、証明書はルートまで |
| `signserver-ce-7.7.1-mldsa87-rsa3072.tsr`（要求 `.tsq`） | 同上（SignServer の中で作ったコンポジットの鍵。証明書は pqctsa の `examples/composite_tsa_cert` で試験用の中間 CA から発行） | MLDSA87-RSA3072-PSS-SHA512（1.3.6.1.5.5.7.6.52）、SHA-512 | 同上 |

## 両方向の結果

| 方向 | アルゴリズム | 結果 |
| --- | --- | --- |
| SignServer → pqctsa | ML-DSA-65・87、SLH-DSA-SHAKE-192s、MLDSA87-RSA3072-PSS-SHA512 | 成功（OpenSSL 3.5.5 の `cms -verify`、Bouncy Castle 1.87 でも成功） |
| pqctsa → SignServer（`signclient timestamp -verify`） | ML-DSA-65・87（SHA-512・SHAKE256）、SLH-DSA-SHAKE-192s、コンポジット 3 種 | 成功（改ざん・信頼点違いは拒否） |
| Sigstore → pqctsa | ML-DSA-65・87 | CMSAlgorithmProtection がないため警告つきで成功。OpenSSL の `cms -verify` も成功 |
| pqctsa → Sigstore（`timestamp-cli verify`） | ML-DSA-65・87（SHA-512） | 成功 |
| pqctsa → Sigstore | ML-DSA-65（digestAlgorithm SHAKE256） | 失敗（Sigstore が SHAKE を扱えない） |

注意：Sigstore（Go 1.27 の標準ライブラリ）は、ML-DSA の秘密鍵を seed だけの形式でしか読めない
（`openssl pkey -provparam ml-dsa.output_formats=seed-only` で変換して読ませた）。

## Bouncy Castle 1.87 の XMSS・XMSS^MT

`src/xmss.rs` と `tests/xmss_verify.rs` の試験に使う。2026年12月24日に Windows 11 の Java 17 で、
`scripts/bc-interop/BcInterop.java` を使って作ったもの（ポリシー OID はダミー。鍵は残していない）。

| ファイル | 中身 |
| --- | --- |
| `bc-1.87-xmss-vectors.txt` | 14 の組（XMSS 8、XMSS^MT 6）の公開鍵・メッセージ・署名（`xmss-vectors`、番号を 33 まで進めた署名）。n = 24 の組は SP 800-208 と違う（`docs/xmss-design.md` 5 章） |
| `bc-1.87-xmss-sha2_10_256.tsr`（要求 `.tsq`、データ `bc-xmss-data.txt`） | BC が TSA になって発行したトークン。XMSS-SHA2_10_256、digestAlgorithm SHA-256。TSA 証明書は試験用の SLH-DSA のルート（`testdata/pki/slhdsa`）が発行 |
| `bc-1.87-xmss-under-xmssmt-root.tsr`（要求 `.tsq`）、`bc-1.87-xmssmt-root.pem` | 同上。XMSS-SHAKE256_10_256、digestAlgorithm SHAKE256。TSA 証明書は BC の XMSS^MT のルート CA（XMSSMT-SHA2_20/4_256）が発行 |
