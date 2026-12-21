"""証明書（PEM か DER）を、署名対象（TBSCertificate の DER）と署名値に分けて書く。

OpenSSL 3.5 はコンポジットの公開鍵を読めず、コンポジット TSA 証明書を openssl verify で検証できない。
代わりに、ここで取り出したものを openssl pkeyutl -verify -rawin（発行者の ML-DSA の公開鍵）で検証する。

使い方: python split-cert.py <証明書> <TBS の出力> <署名の出力>
"""
import base64
import sys


def tlv(b, i):
    """(タグ, 内容の先頭, 次の位置)"""
    tag = b[i]
    n = b[i + 1]
    j = i + 2
    if n & 0x80:
        k = n & 0x7F
        n = int.from_bytes(b[j:j + k], "big")
        j += k
    return tag, j, j + n


def main(src, tbs_out, sig_out):
    raw = open(src, "rb").read()
    if raw.startswith(b"-----BEGIN"):
        body = b"".join(l for l in raw.splitlines() if l and not l.startswith(b"-----"))
        raw = base64.b64decode(body)
    tag, start, end = tlv(raw, 0)
    assert tag == 0x30 and end == len(raw), "Certificate の形式"
    t, _, tbs_end = tlv(raw, start)               # tbsCertificate
    assert t == 0x30
    t, _, alg_end = tlv(raw, tbs_end)             # signatureAlgorithm
    assert t == 0x30
    t, s, sig_end = tlv(raw, alg_end)             # signatureValue
    assert t == 0x03 and raw[s] == 0 and sig_end == end, "signatureValue の形式"
    open(tbs_out, "wb").write(raw[start:tbs_end])
    open(sig_out, "wb").write(raw[s + 1:sig_end])


if __name__ == "__main__":
    main(*sys.argv[1:4])
