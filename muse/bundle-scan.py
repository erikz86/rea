#!/usr/bin/env python3
"""bundle-scan.py — Inventaris statis bundle JS minified (tanpa eksekusi).

Membaca bundle sebagai teks tidak dipercaya dan mengeluarkan JSON:
ukuran, sha256, URL/endpoint, path API, string mencolok, pola fungsi,
dan statistik sederhana. Setiap temuan menyertakan offset byte supaya
bisa diverifikasi dengan membaca konteks di sekitarnya.

Pakai: python3 muse/bundle-scan.py <bundle.js> [--max N] [--out file.json]
Kode keluar: 0 sukses; 1 pemakaian/file salah.
"""
import argparse, hashlib, json, re, sys
from collections import Counter

PATTERNS = {
    "urls": re.compile(r"https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]+"),
    "api_paths": re.compile(r"""["'`](/api/[A-Za-z0-9._~!$&'()*+,;=:@%/?#-]*)["'`]"""),
    "fetch_calls": re.compile(r"\b(fetch|axios|XMLHttpRequest|WebSocket)\b"),
    "eval_like": re.compile(r"\b(eval|Function|setTimeout|setInterval)\s*\("),
    "storage": re.compile(r"\b(localStorage|sessionStorage|indexedDB|document\.cookie)\b"),
    "crypto": re.compile(r"\b(crypto\.subtle|createHash|createHmac|signMessage|keccak256|sha256)\b"),
    "function_defs": re.compile(r"\bfunction\s+([A-Za-z_$][\w$]*)?\s*\("),
    "arrow_defs": re.compile(r"(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?\([^)]*\)\s*=>"),
    "strings_long": re.compile(r"""["'`]([^"'`\\\n]{40,200})["'`]"""),
}
SECRET_HINT = re.compile(r"(private.?key|seed|mnemonic|password|api[_-]?key|secret|token)", re.I)

def scan(path, max_items):
    data = open(path, "rb").read()
    text = data.decode("utf-8", errors="replace")
    result = {
        "file": path,
        "bytes": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "lines": text.count("\n") + 1,
        "avg_line_bytes": round(len(data) / max(1, text.count("\n") + 1), 1),
        "minified_likely": len(data) / max(1, text.count("\n") + 1) > 500,
        "findings": {},
        "note": "Inventaris statis; verifikasi temuan dari konteks offset. Nilai yang terindikasi secret tidak ditampilkan.",
    }
    for name, pat in PATTERNS.items():
        hits, seen = [], Counter()
        for m in pat.finditer(text):
            val = m.group(1) if m.groups() and m.group(1) else m.group(0)
            seen[val] += 1
            if len(hits) < max_items and not SECRET_HINT.search(val):
                hits.append({"value": val[:200], "offset": m.start()})
        result["findings"][name] = {
            "total": sum(seen.values()),
            "unique": len(seen),
            "top": [{"value": v[:200], "count": c} for v, c in seen.most_common(10)
                    if not SECRET_HINT.search(v)],
            "samples": hits,
        }
    result["secret_hint_mentions"] = len(SECRET_HINT.findall(text))
    return result

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("bundle")
    ap.add_argument("--max", type=int, default=20, help="sampel maks per kategori")
    ap.add_argument("--out", help="tulis JSON ke file ini (default stdout)")
    args = ap.parse_args()
    try:
        result = scan(args.bundle, args.max)
    except OSError as e:
        print(f"ERROR: {e}", file=sys.stderr); return 1
    out = json.dumps(result, indent=2, ensure_ascii=False)
    if args.out:
        open(args.out, "w").write(out + "\n")
        print(f"ditulis: {args.out} ({result['bytes']} byte, sha256 {result['sha256'][:16]}…)")
    else:
        print(out)
    return 0

if __name__ == "__main__":
    sys.exit(main())
