# HSM（PKCS#11）の設計

HSM での鍵の保管と、署名のトレイト化（鍵ファイルと HSM の鍵を同じ形で扱う）の設計。
本物の HSM では確かめていないため、PKCS#11 3.2 のソフトウェアトークンを「疑似 HSM」として使う。HSM は製品を切り替えることを前提にする。

## 1. 方針

- TSA は鍵の操作（鍵の生成、公開鍵の取り出し、署名）を **PKCS#11 3.2 の標準の関数と機構だけ**で行う。疑似 HSM と本物の HSM の違いは、読み込む PKCS#11 モジュール（共有ライブラリ）とトークンのラベル、PIN だけにする。
- 切り替えは設定の `[hsm] module` で行う。試験では、次の2つの疑似 HSM を切り替えて使う。
  1. **Kryoptic**（優先）：Rust で書かれた PKCS#11 3.2 のソフトウェアトークン（Apache-2.0）。暗号は OpenSSL 3.5 以降。Linux のみ。開発では WSL2 の Ubuntu 26.04（OpenSSL 3.5.5）で動かす。
  2. **自作の疑似 HSM（pqhsm）**：PKCS#11 のモジュールとして作る別のクレート。TSA が使う関数と機構だけを持つ。Windows でも動き、PKCS#11 v3.3 草案のコンポジット（`CKM_COMP_SIG`）を試す場にする（4 章）。
- TSA 側の PKCS#11 の呼び出しには `cryptoki` クレート（0.12）を使う。`unsafe` は cryptoki の中に閉じ込め、pqctsa は `forbid(unsafe_code)` のままにする。
  - cryptoki 0.12 にない HSS・XMSS の機構（`CKM_HSS`・`CKM_XMSS` など）だけは、小さなクレート `p11-hss/` で PKCS#11 を直接呼ぶ（`unsafe` はそこに閉じ込める）。
- 鍵ファイル（PKCS#8）で署名するソフトウェアの鍵も残す（試験と、HSM なしでの開発用）。

## 2. 使う機構（PKCS#11 3.2）

| 用途 | 鍵の型 | 鍵の生成 | 署名 |
|---|---|---|---|
| ML-DSA-44/65/87 | `CKK_ML_DSA`（`CKA_PARAMETER_SET`＝`CKP_ML_DSA_*`） | `CKM_ML_DSA_KEY_PAIR_GEN` | `CKM_ML_DSA`（`CK_SIGN_ADDITIONAL_CONTEXT`：ヘッジは `CKH_HEDGE_PREFERRED`、context は空） |
| SLH-DSA-SHA2-* | `CKK_SLH_DSA`（`CKP_SLH_DSA_SHA2_*`） | `CKM_SLH_DSA_KEY_PAIR_GEN` | `CKM_SLH_DSA`（同上） |
| コンポジットの ML-DSA 部 | `CKK_ML_DSA` | `CKM_ML_DSA_KEY_PAIR_GEN` | `CKM_ML_DSA`（context＝Label） |
| コンポジットの ECDSA 部 | `CKK_EC`（`CKA_EC_PARAMS`＝曲線の OID） | `CKM_EC_KEY_PAIR_GEN` | `CKM_ECDSA_SHA256/384/512`（M′ を渡し、トークンがハッシュする。出力の r‖s を Ecdsa-Sig-Value の DER に直す） |
| コンポジットの RSA 部 | `CKK_RSA`（法の長さ、公開指数 65537） | `CKM_RSA_PKCS_KEY_PAIR_GEN` | PSS：`CKM_SHA256_RSA_PKCS_PSS` / `CKM_SHA384_RSA_PKCS_PSS`（MGF1 は同じハッシュ、salt はハッシュ長）。v1.5：`CKM_SHA256_RSA_PKCS` / `CKM_SHA384_RSA_PKCS` |
| コンポジットの Ed25519 部 | `CKK_EC_EDWARDS`（`CKA_EC_PARAMS`＝id-Ed25519） | `CKM_EC_EDWARDS_KEY_PAIR_GEN` | `CKM_EDDSA`（pure） |
| HSS/LMS（`lms` 機能） | `CKK_HSS` | `CKM_HSS_KEY_PAIR_GEN`（`CKA_HSS_LEVELS`・`CKA_HSS_LMS_TYPES`・`CKA_HSS_LMOTS_TYPES`） | `CKM_HSS`（引数なし）。状態は HSM が持つ。詳しくは `docs/lms-design.md` 4 章 |
| XMSS・XMSS^MT（`xmss` 機能） | `CKK_XMSS`・`CKK_XMSSMT`（`CKA_PARAMETER_SET`＝RFC 8391 の番号） | `CKM_XMSS_KEY_PAIR_GEN`・`CKM_XMSSMT_KEY_PAIR_GEN` | `CKM_XMSS`・`CKM_XMSSMT`（引数なし）。状態は HSM が持つ。残りの回数の属性はない。本物の HSM では確かめていない。詳しくは `docs/xmss-design.md` 4.3 節 |

- 公開鍵は次の属性から RFC の形に組み立てる。ML-DSA・SLH-DSA は `CKA_VALUE`、EC と Ed25519 は `CKA_EC_POINT`（生の点、または DER の OCTET STRING で包まれた点のどちらも受け付ける）、RSA は `CKA_MODULUS` と `CKA_PUBLIC_EXPONENT` から RSAPublicKey を組む。
- 署名したら、HSM の外（aws-lc-rs、RustCrypto）で公開鍵を使って検証し直す。HSM の出力を別の実装で確かめることになる。

## 3. 鍵の属性と見つけ方

- 秘密鍵：`CKA_TOKEN`=true、`CKA_PRIVATE`=true、`CKA_SENSITIVE`=true、`CKA_EXTRACTABLE`=false、`CKA_SIGN`=true。HSM の中で生成し、外から持ち込まない。
- 公開鍵：`CKA_TOKEN`=true、`CKA_VERIFY`=true。
- 鍵は `CKA_LABEL`（設定の `hsm_key`）で探す。同じラベルの秘密鍵と公開鍵の組を `CKA_ID` で結びつける。同じラベルで鍵の型が同じ秘密鍵が2つ以上あれば、起動を止める（取り違えの防止）。
- PIN は設定ファイルに書かない。環境変数（既定 `PQCTSA_HSM_PIN`）から読む。
- 起動時に、秘密鍵から取り出した公開鍵と TSA 証明書の公開鍵が一致することを確かめる（今のソフトウェアの鍵と同じ検査）。

## 4. コンポジット

PKCS#11 3.2 にはコンポジットがない。作業中の v3.3 の草案（OASIS の作業用ヘッダ、2026年10月）には `CKK_COMP_SIG`（0x4d）、`CKM_COMP_SIG`（0x403e）、`CKM_COMP_SIG_KEY_PAIR_GEN`（0x403d）、`CKP_COMP_SIG_*` があるが、公開前で文面が変わる可能性があり、対応するトークンも HSM もまだない。

そこで2つの方式を差し替えられるようにする。

- **方式1（今使う）：成分ごとの2つの鍵**。トークンに ML-DSA の鍵と古典暗号の鍵を同じラベル・同じ `CKA_ID` で置き、組み合わせ（M′、連結）は TSA 側の `composite.rs` が行う。成分の鍵を別々に置くことは RFC 10073 3.1.1 節が認めている。PKCS#11 3.2 に対応した HSM ならどれでも動く。
  - 2つの鍵は、コンポジット用の鍵の生成の手順（`pqctsa hsm-keygen --composite`）で同時に新しく作る（3.1 節）。
  - 成分の鍵を単独で使われないよう、秘密鍵の `CKA_ALLOWED_MECHANISMS` を、その成分で使う機構1つに絞る（トークンが対応する場合）。それでも「同じ機構での単独の署名」はトークンでは止められないので、鍵のラベルの命名と鍵の生成の記録で管理する（9.3 節の使い回しの禁止）。
- **方式2：コンポジットの鍵1つ**。`CKM_COMP_SIG` で、組み合わせをトークンの中で行う。自作の疑似 HSM で草案どおりに作って試している。v3.3 が公開されて HSM が対応すれば、本物の HSM でも使える。
- `composite.rs` の署名鍵は、ML-DSA 部と古典成分を「成分の署名器」として受け取る形にする。ソフトウェアの鍵と PKCS#11 の鍵は、どちらもこの成分の署名器として実装する。方式2は、コンポジット全体の署名器として別に足す。

## 5. 設定

```toml
[hsm]
module = "/opt/src/kryoptic/target/release/libkryoptic_pkcs11.so"  # 切り替えはここ
token_label = "pqctsa-test"
pin_env = "PQCTSA_HSM_PIN"   # 省略時の既定

[[policy]]
oid = "0.1.2.1.1"
algorithm = "ml-dsa-65"
hsm_key = "tsa-mldsa65"      # key（PKCS#8 ファイル）の代わり
cert = "..."

[[policy]]                   # コンポジット
oid = "0.1.2.3.1"
algorithm = "MLDSA65-ECDSA-P256-SHA512"
hsm_key = "comp-p256"
hsm_composite = "pair"       # 方式1（既定）。"native" は方式2（CKM_COMP_SIG。自作の疑似 HSM だけ）
cert = "..."
```

Kryoptic の設定ファイル（トークンの保存先）は、Kryoptic の決まりどおり環境変数 `KRYOPTIC_CONF` で渡す（`C_Initialize` の予約引数で渡す方法は、cryptoki では `unsafe` になるため使わない）。

## 6. 試験

- `scripts/hsm-test.sh`（Linux。開発では WSL2 の Ubuntu 26.04）：一時的なトークンを作り、SO PIN と利用者の PIN を毎回乱数で作って、
  `tests/hsm_pkcs11.rs` を `PQCTSA_TEST_PKCS11_MODULE`・`PQCTSA_TEST_PKCS11_TOKEN`・`PQCTSA_HSM_PIN` を渡して動かす。
  - `pq_keys_sign_and_verify_outside`：HSM の中で ML-DSA-44/65/87・SLH-DSA-SHA2-128f の鍵を作り、署名を HSM の外で検証する。ML-DSA はヘッジ付きで毎回違う署名になることも確かめる。
  - `composite_keys_sign_and_verify_outside`：対応する 15 種のコンポジットで、2つの鍵を作り、署名（ctx は空と非空）を `composite.rs` で検証する。別のコンポジットとしての読み込みは拒否される。成分の鍵が許可していない機構（ML-DSA 部の HashML-DSA、ECDSA 部のハッシュなしの CKM_ECDSA、RSA 部のハッシュなしの CKM_RSA_PKCS）では使えないことも確かめる。
  - `label_reuse_and_type_mismatch_are_rejected`：同じラベルでの鍵の生成、パラメータセットの違う読み込み、ない鍵、古典成分のないコンポジットを拒否する。
- `scripts/hsm-e2e.sh`：`pqctsa hsm-keygen` で HSM に ML-DSA-65 の鍵を作り、試験用の中間 CA でその公開鍵に TSA 証明書を発行し（`openssl x509 -new -force_pubkey`）、
  `[hsm]` と `hsm_key` の設定でトークンを発行して、`pqctsa verify` と `openssl cms -verify`（`-purpose timestampsign`）で検証する。
  最後に、トークンの秘密鍵がすべて sensitive・never extractable であることを確かめる。
- 切り替えは環境変数 `PKCS11_MODULE` だけで行う。`PKCS11_MODULE=pqhsm` で自作の疑似 HSM（docs/pqhsm-design.md）をビルドして使う。
  Windows では `scripts/hsm-test-pqhsm.sh` で自作の疑似 HSM の試験を流せる。
- `allowed_mechanisms_are_enforced`：CKA_ALLOWED_MECHANISMS で許可していない機構を拒否することを、モジュールによらず確かめる。
- `composite_native_keys_sign_and_verify_outside`：方式2（CKM_COMP_SIG）。対応するモジュール（自作の疑似 HSM）だけで動かす。
- `composite_tokens_from_hsm_keys`：HSM のコンポジットの鍵（方式1、対応していれば方式2）に試験用の証明書を発行し
  （`pqctsa::certgen`）、TSA でタイムスタンプを発行して検証する。方式を取り違えた設定では起動しないことも確かめる。
  `scripts/hsm-e2e.sh` もコンポジットの鍵で発行し、`pqctsa verify` で検証する（OpenSSL 3.5 はコンポジットを検証できない）。
- `PQCTSA_TEST_PKCS11_MODULE` がない環境（Windows の `cargo test`）では、PKCS#11 の試験は何もせずに通す。

## 7. 結果（2026-12、Kryoptic 1.5.5、OpenSSL 3.5.5、WSL2 の Ubuntu 26.04）

- `scripts/hsm-test.sh --features slh-dsa`：3 件すべて合格（ML-DSA 3 種・SLH-DSA 1 種、コンポジット 15 種）。
- `scripts/hsm-e2e.sh`：HSM の鍵で発行したトークンを `openssl cms -verify` で検証できた。Kryoptic が作った秘密鍵は
  「sensitive, always sensitive, never extractable, local」で、CKA_ALLOWED_MECHANISMS も効いている。
- 変異の確認：鍵の生成で CKA_ALLOWED_MECHANISMS を外すと、`composite_keys_sign_and_verify_outside` が失敗する（検出できる）。
- 分かったこと
  - `pkcs11-tool --read-object --type privkey` は秘密鍵の読み出しに対応しておらず、何も書かずに終了コード 0 を返す。
    取り出せないことの確認には使えないので、属性で確かめる。
  - OpenSSL 3.5.5（Ubuntu 26.04）の `cms -verify` には `-untrusted` がない。中間 CA は `-certfile` で渡す。
  - Windows には Kryoptic がない（Linux だけ）。Windows での開発中は、PKCS#11 の試験だけ WSL で流す。

コンポジットの発行：Kryoptic で方式1、pqhsm で方式1・方式2の鍵からタイムスタンプを発行し、検証できた
（`hsm-test.sh` 6 件、`hsm-e2e.sh`）。
