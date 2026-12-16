#!/usr/bin/env python3
"""semantic.py — Lapisan semantik awal di atas evidence REA / bundle-scan.

Dua mode, keduanya statis (target tidak dijalankan), output JSON berbukti:

1. callgraph <dir_decompiled_functions>
   Baca file pseudocode per fungsi (header "// name:" + "// address:"),
   ekstrak panggilan ke fungsi lain yang dikenal (FUN_<addr> atau nama),
   keluarkan node + edge caller->callee dengan alamat. Edge hanya dari
   nama yang benar-benar muncul sebagai panggilan di pseudocode.

2. apimap <bundle.js>
   Petakan endpoint (/api/..., URL) ke konteks pemanggil terdekat:
   fetch/axios/WebSocket terdekat sebelum endpoint + nama fungsi
   terdekat sebelumnya, semua dengan offset byte untuk verifikasi.
   Nilai terindikasi secret tidak ditampilkan.

Pakai: python3 muse/semantic.py callgraph <dir> [--out f.json]
       python3 muse/semantic.py apimap <bundle.js> [--out f.json]
"""
import argparse, json, os, re, sys

SECRET_HINT = re.compile(r"(private.?key|seed|mnemonic|password|api[_-]?key|secret|token)", re.I)

def callgraph(d):
    nodes, bodies = {}, {}
    for fn in sorted(os.listdir(d)):
        if not fn.endswith(".c"):
            continue
        text = open(os.path.join(d, fn), errors="replace").read()
        name = re.search(r"^// name: (.+)$", text, re.M)
        addr = re.search(r"^// address: (\S+)$", text, re.M)
        if not (name and addr):
            continue
        nm, ad = name.group(1).strip(), addr.group(1).strip()
        nodes[ad] = {"address": ad, "name": nm, "file": fn}
        bodies[ad] = text.split("// pseudocode:", 1)[-1]
    # peta nama panggilan -> alamat: FUN_00101140 / FUN_101140 dan nama polos
    callmap = {}
    for ad, n in nodes.items():
        hexpart = ad.replace("0x", "").lstrip("0") or "0"
        callmap[f"FUN_{hexpart}"] = ad
        callmap[f"FUN_{hexpart.zfill(8)}"] = ad
        plain = n["name"].split("::")[-1]
        if re.fullmatch(r"[A-Za-z_][\w]*", plain):
            callmap.setdefault(plain, ad)
    edges, seen = [], set()
    for ad, body in bodies.items():
        for m in re.finditer(r"\b([A-Za-z_][\w]*)\s*\(", body):
            callee = callmap.get(m.group(1))
            if callee and callee != ad and (ad, callee) not in seen:
                seen.add((ad, callee))
                edges.append({"caller": ad, "caller_name": nodes[ad]["name"],
                              "callee": callee, "callee_name": nodes[callee]["name"],
                              "evidence": f"{nodes[ad]['file']}: panggilan {m.group(1)}(...)"})
    called = {e["callee"] for e in edges}
    return {"mode": "callgraph", "source_dir": d,
            "nodes": sorted(nodes.values(), key=lambda n: n["address"]),
            "edges": sorted(edges, key=lambda e: (e["caller"], e["callee"])),
            "stats": {"functions": len(nodes), "edges": len(edges),
                      "entry_candidates": [nodes[a]["name"] for a in nodes
                                           if a not in called]},
            "note": "Edge dari pseudocode Ghidra; indirect call/vtable tidak terlihat."}

def apimap(path):
    data = open(path, "rb").read()
    text = data.decode("utf-8", errors="replace")
    callers = [(m.start(), m.group(1)) for m in
               re.finditer(r"\b(fetch|axios|XMLHttpRequest|WebSocket)\b", text)]
    funcs = [(m.start(), m.group(1) or m.group(2)) for m in re.finditer(
        r"\bfunction\s+([A-Za-z_$][\w$]*)?\s*\(|(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?\([^)]*\)\s*=>",
        text) if m.group(1) or m.group(2)]
    import bisect
    # daftar offset dibangun sekali (bisect per endpoint, bukan O(n^2))
    caller_offs = [o for o, _ in callers]
    func_offs = [o for o, _ in funcs]
    def nearest_fast(lst, offs, off):
        i = bisect.bisect_right(offs, off) - 1
        return lst[i] if i >= 0 else None
    endpoints = []
    for m in re.finditer(r"""["'`](/api/[A-Za-z0-9._~!$&'()*+,;=:@%/?#-]*)["'`]|(https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]+)""", text):
        val = m.group(1) or m.group(2)
        if SECRET_HINT.search(val):
            continue
        c = nearest_fast(callers, caller_offs, m.start())
        f = nearest_fast(funcs, func_offs, m.start())
        endpoints.append({
            "endpoint": val[:200], "offset": m.start(),
            "caller_api": c[1] if c else None,
            "caller_api_offset": c[0] if c else None,
            "nearest_function": f[1] if f else None,
            "nearest_function_offset": f[0] if f else None,
            "distance_to_function": m.start() - f[0] if f else None})
    uniq = {}
    for e in endpoints:
        uniq.setdefault(e["endpoint"], e)
    return {"mode": "apimap", "file": path, "bytes": len(data),
            "endpoints_total": len(endpoints), "endpoints_unique": len(uniq),
            "endpoints": sorted(uniq.values(), key=lambda e: e["offset"]),
            "note": "Fungsi terdekat = dugaan konteks, bukan bukti data flow; "
                    "verifikasi dari offset."}

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("mode", choices=["callgraph", "apimap"])
    ap.add_argument("target")
    ap.add_argument("--out")
    args = ap.parse_args()
    try:
        result = callgraph(args.target) if args.mode == "callgraph" else apimap(args.target)
    except OSError as e:
        print(f"ERROR: {e}", file=sys.stderr); return 1
    out = json.dumps(result, indent=2, ensure_ascii=False)
    if args.out:
        open(args.out, "w").write(out + "\n")
        print(f"ditulis: {args.out}")
    else:
        print(out)
    return 0

if __name__ == "__main__":
    sys.exit(main())
