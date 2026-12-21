# 他の実装が発行したタイムスタンプ

`tests/cms_algorithm_protection.rs` の回帰試験に使う。どれも pqctsa の試験用の鍵と証明書（`testdata/pki`）を
相手の実装に読み込ませて、2026年12月12日に WSL2 の Ubuntu 26.04 で発行させたもの（ポリシー OID はダミー）。

| ファイル | 発行した実装 | アルゴリズム | 特徴 |
| --- | --- | --- | --- |
| `sigstore-v2.2.2-mldsa65.tsr`（データ `sigstore-data.txt`） | sigstore timestamp-authority v2.2.2（`--experimental-enable-pqc`、file signer） | ML-DSA-65、SHA-512 | CMSAlgorithmProtection なし、signingTime あり、TSTInfo の tsa あり、証明書は TSA だけ |
| `signserver-ce-7.7.1-mldsa65.tsr`（要求 `.tsq`、データ `signserver-data.txt`） | Keyfactor SignServer CE 7.7.1（Docker、PKCS#12 の鍵） | ML-DSA-65、SHA-512 | CMSAlgorithmProtection・signingTime あり、証明書はルートまで |
| `signserver-ce-7.7.1-mldsa87-rsa3072.tsr`（要求 `.tsq`） | 同上（SignServer の中で作ったコンポジットの鍵。証明書は pqctsa の `examples/composite_tsa_cert` で試験用の中間 CA から発行） | MLDSA87-RSA3072-PSS-SHA512（1.3.6.1.5.5.7.6.52）、SHA-512 | 同上 |

## 両方向の結果

| 方向 | アルゴリズム | 結果 |
| --- | --- | --- |
| SignServer → pqctsa | ML-DSA-65・87、SLH-DSA-SHAKE-192s、MLDSA87-RSA3072-PSS-SHA512 | 成功（OpenSSL 3.5.5 の `cms -verify`、Bouncy Castle 1.87 でも成功） |
| pqctsa → SignServer（`signclient timestamp -verify`） | ML-DSA-65・87（SHA-512・SHAKE256）、SLH-DSA-SHAKE-192s、コンポジット 3 種 | 成功（改ざん・信頼点違いは拒否） |
| sigstore → pqctsa | ML-DSA-65・87 | CMSAlgorithmProtection がないため警告つきで成功（修正前は拒否していた）。OpenSSL の `cms -verify` も成功 |
| pqctsa → sigstore（`timestamp-cli verify`） | ML-DSA-65・87（SHA-512） | 成功 |
| pqctsa → sigstore | ML-DSA-65（digestAlgorithm SHAKE256） | 失敗（sigstore が SHAKE を扱えない） |

注意：sigstore（Go 1.27 の標準ライブラリ）は、ML-DSA の秘密鍵を seed だけの形式でしか読めない
（`openssl pkey -provparam ml-dsa.output_formats=seed-only` で変換して読ませた）。
