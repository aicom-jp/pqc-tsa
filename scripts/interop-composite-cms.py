"""pqctsa が発行したコンポジットのタイムスタンプ（RFC 10082）を、別の実装（Python。このリポジトリには含まれていない）で検証する。

使い方: python interop-composite-cms.py <composite_mldsa.py のあるフォルダ> <応答 .tsr> ...

CMS の分解と RFC 10082 の規則の確認は cms_verify.py の関数、コンポジットの署名の検証は
composite_mldsa.verify（OpenSSL 3.5 を部品に使う）を使う。署名者の証明書はトークンの中のものを使う。
"""
import sys

sys.path.insert(0, sys.argv[1])
from composite_mldsa import (ALGS, OID_TO_NAME, PH, alg_oid, check, children,  # noqa: E402
                             decode_oid, parse_certificate, read_tlv, verify)
from cms_verify import (DIGEST_OID, ID_CONTENT_TYPE, ID_MESSAGE_DIGEST,  # noqa: E402
                        cert_issuer_serial, check_alg_protection, parse_signed_data,
                        parse_signer_info, signed_attrs_for_signing)

ID_CT_TST_INFO = "1.2.840.113549.1.9.16.1.4"


def verify_response(path):
    resp = open(path, "rb").read()
    _, body, _, _ = read_tlv(resp)
    parts = children(body)
    assert len(parts) == 2, "timeStampToken がありません"
    token = parts[1][2]
    _, digest_algs, e_type, e_content, cert_sets, sis = parse_signed_data(token)
    si = parse_signer_info(sis[0][1])
    sig_oid, sig_params = si["signatureAlgorithm"]
    name = OID_TO_NAME[sig_oid]
    ph = ALGS[name][2]
    dig_oid, dig_params = si["digestAlgorithm"]
    print("%s: %s, %d バイト" % (path, name, len(resp)))

    certs = [raw for s in cert_sets for _, _, raw in children(s[1])]
    sid = children(si["sid"][1])
    signer = [c for c in certs
              if cert_issuer_serial(c)[0] == sid[1][1] and cert_issuer_serial(c)[1] == sid[0][2]]
    ok = check("署名者の証明書がトークンにある（issuerAndSerialNumber）", len(signer) == 1)
    _, _, _, spki_oid, pk = parse_certificate(signer[0])

    ok &= check("signatureAlgorithm はコンポジットの OID、parameters なし",
                sig_oid == alg_oid(name) and sig_params == [])
    ok &= check("証明書の公開鍵のアルゴリズム == signatureAlgorithm", spki_oid == sig_oid)
    ok &= check("digestAlgorithm == PH（%s）、parameters なし" % ph,
                dig_oid == DIGEST_OID[ph] and dig_params == [])
    ok &= check("SignedData.digestAlgorithms に含まれる", dig_oid in digest_algs)
    ok &= check("eContentType は TSTInfo", e_type == ID_CT_TST_INFO)
    attrs = {o: v for o, v, _ in si["signedAttrs"]}
    ok &= check("content-type 属性 == eContentType",
                decode_oid(attrs[ID_CONTENT_TYPE][0][1]) == e_type)
    ok &= check("message-digest == %s(eContent)" % ph,
                attrs[ID_MESSAGE_DIGEST][0][1] == PH[ph](e_content))
    ap = check_alg_protection(si)
    ok &= check("CMSAlgorithmProtection がある", ap is not None) and bool(ap)
    m = signed_attrs_for_signing(si["signedAttrs_tlv"])
    sig = si["signature"]
    ok &= check("コンポジットの署名を検証できる（ctx 空）", verify(name, pk, m, sig))
    ok &= check("拒否：署名属性を 1 ビット変える", not verify(name, pk, m[:-1] + bytes([m[-1] ^ 1]), sig))
    ok &= check("拒否：ctx を入れる", not verify(name, pk, m, sig, b"pqctsa"))
    print("RESULT:", "VALID" if ok else "INVALID")
    return ok


if __name__ == "__main__":
    results = [verify_response(p) for p in sys.argv[2:]]
    print("%d / %d 件 VALID" % (sum(results), len(results)))
    sys.exit(0 if all(results) else 1)
