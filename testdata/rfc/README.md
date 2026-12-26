# RFC の見本のデータ

このフォルダのファイルは、IETF の RFC に載っている見本（鍵、証明書、署名、試験データ）を写したものです。pqctsa が RFC と同じ結果を出すことを確かめる試験に使います。

| ファイル | 出どころ |
| --- | --- |
| `rfc9881-*.pem` | RFC 9881（X.509 での ML-DSA の鍵と証明書）の付録の見本。鍵の形式（seed・expanded・both）と、わざと矛盾させた鍵を含む |
| `rfc9882-example*.pem` | RFC 9882（CMS での ML-DSA）の付録の見本の署名データ |
| `rfc10073-testvectors.json` | RFC 10073（コンポジット ML-DSA）付録 E の試験データ |
| `rfc10082-example.cms.pem` | RFC 10082（CMS でのコンポジット ML-DSA）の付録の見本の署名データ |
| `rfc8554-test-cases.txt` | RFC 8554（LMS）付録 F の 2 つの試験ケース（公開鍵、メッセージ、署名。ケース 2 は秘密鍵の SEED と I も）。RFC の本文から 16 進を取り出したもの |

- 著作権は IETF Trust と各 RFC の著者にあります。RFC の中のコード部品（Code Components）は、IETF Trust の Legal Provisions により Revised BSD License で使えます。
- 見本の秘密鍵は、RFC で誰でも読めるものです。試験以外に使ってはいけません。
