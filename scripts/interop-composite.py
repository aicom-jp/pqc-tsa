"""Rust で作ったコンポジット署名を、別の実装（Python。OpenSSL を部品にしたもの。このリポジトリには含まれていない）で検証する。

使い方: python interop-composite.py <composite_mldsa.py のあるフォルダ> <composite_dump の JSON>

各署名について次を確かめる。
  - 「ctx 空」の署名が ctx 空で通る
  - 「ctx あり」の署名が ctx ありで通り、ctx 空では通らない
  - 署名の古典成分を1ビット変えると通らない
"""
import base64
import json
import sys

sys.path.insert(0, sys.argv[1])
import composite_mldsa as ref  # noqa: E402

data = json.load(open(sys.argv[2], encoding="utf-8"))
b64 = base64.b64decode
m, ctx = b64(data["m"]), b64(data["ctx"])
ok_all = True
for t in data["tests"]:
    name = t["tcId"]
    pk, s, s_ctx = b64(t["pk"]), b64(t["s"]), b64(t["sWithContext"])
    bad = s[:-1] + bytes([s[-1] ^ 1])
    results = [
        ref.verify(name, pk, m, s),
        ref.verify(name, pk, m, s_ctx, ctx),
        not ref.verify(name, pk, m, s_ctx),
        not ref.verify(name, pk, m, bad),
    ]
    ok = all(results)
    ok_all &= ok
    print("[%s] %s %s" % ("PASS" if ok else "FAIL", name, results))
print("RESULT:", "ALL PASS (%d)" % len(data["tests"]) if ok_all else "SOME FAILED")
sys.exit(0 if ok_all else 1)
