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
   Caller hanya dipasangkan bila jaraknya <= --max-caller-distance
   byte (default 5000); lebih jauh = caller_api null (unknown),
   bukan dipasangkan ke fetch yang tidak berhubungan. Di bundle
   nyata mayoritas endpoint lewat API client terpusat, jadi unknown
   adalah jawaban jujur, bukan kegagalan.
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

DEFAULT_MAX_CALLER_DISTANCE = 5000

# Endpoint: pola method API-client, path polos, template dinamis, URL.
ENDPOINT_RE = re.compile(
    r"""["'`]((?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS) """
    r"""/api/[A-Za-z0-9._~!$&'()*+,;=:@%/?#{}-]*)["'`]"""
    r"""|["'`](/api/[A-Za-z0-9._~!$&'()*+,;=:@%/?#-]*)["'`]"""
    r"""|`(/api/[^`]*\$\{[^`]*)`"""
    r"""|(https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]+)""")
SECRET_VALUE_HINT = re.compile(r"(token|api[_-]?key|secret|password)\s*=", re.I)
COLLECTION_CALLEES = {"Set", "Map", "Array", "Object", "Promise"}
KEYWORD_CALLEES = {"if", "for", "while", "switch", "catch", "return"}

def _correlate(text, start, callers, caller_offs, max_dist):
    """Klasifikasi caller dari bukti callsite, bukan fetch terdekat.

    VERIFIED: literal endpoint argumen langsung panggilan, mis.
    R(`GET /api/...`) / fetch("/api/...") — callee terbaca persis
    sebelum literal. INFERRED: definisi variabel atau fetch dekat.
    UNKNOWN: literal koleksi/objek atau tidak ada bukti dekat.
    Mengembalikan (caller, caller_offset, kelas, confidence, bukti).
    """
    import bisect
    window = text[max(0, start - 160):start]
    m = re.search(r"([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)?)\s*\(\s*$",
                  window)
    if m and m.group(1).split(".")[0] not in KEYWORD_CALLEES:
        callee = m.group(1)
        off = start - (len(window) - m.start(1))
        if callee.split(".")[-1] in COLLECTION_CALLEES:
            return None, None, "UNKNOWN", 0.1, f"literal dalam {callee}(...)"
        return callee, off, "VERIFIED", 0.95, \
            f"literal argumen langsung {callee}(...)"
    m = re.search(r"(?:var|let|const|,|;)\s*([A-Za-z_$][\w$]*)\s*=\s*$",
                  window)
    if m:
        return m.group(1), start - (len(window) - m.start(1)), \
            "INFERRED", 0.5, f"definisi variabel {m.group(1)}=..."
    if re.search(r"[\[,:]\s*$", window):
        return None, None, "UNKNOWN", 0.1, "literal koleksi/objek"
    i = bisect.bisect_right(caller_offs, start) - 1
    if i >= 0:
        off, api = callers[i]
        dist = start - off
        if dist <= max_dist:
            conf = round(0.7 - 0.4 * dist / max_dist, 2)
            return api, off, "INFERRED", conf, \
                f"{api} terdekat {dist} byte sebelumnya (bukan callsite)"
    return None, None, "UNKNOWN", 0.0, "tidak ada bukti caller dekat"

def apimap(path, max_caller_distance=DEFAULT_MAX_CALLER_DISTANCE):
    data = open(path, "rb").read()
    text = data.decode("utf-8", errors="replace")
    callers = [(m.start(), m.group(1)) for m in
               re.finditer(r"\b(fetch|axios|XMLHttpRequest|WebSocket)\b", text)]
    funcs = [(m.start(), m.group(1) or m.group(2)) for m in re.finditer(
        r"\bfunction\s+([A-Za-z_$][\w$]*)?\s*\(|(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?\([^)]*\)\s*=>",
        text) if m.group(1) or m.group(2)]
    import bisect, statistics
    caller_offs = [o for o, _ in callers]
    func_offs = [o for o, _ in funcs]
    def nearest_fast(lst, offs, off):
        i = bisect.bisect_right(offs, off) - 1
        return lst[i] if i >= 0 else None
    endpoints = []
    for m in ENDPOINT_RE.finditer(text):
        val = next(g for g in m.groups() if g)
        # template rute /api/... bukan nilai secret (held-secrets/refuse
        # sah); URL umum tetap disaring SECRET_HINT penuh
        hint = SECRET_HINT if val.startswith("http") else SECRET_VALUE_HINT
        if hint.search(val):
            continue
        caller, coff, kelas, conf, bukti = _correlate(
            text, m.start(), callers, caller_offs, max_caller_distance)
        f = nearest_fast(funcs, func_offs, m.start())
        endpoints.append({
            "endpoint": val[:200], "offset": m.start(),
            "caller_api": caller,
            "caller_api_offset": coff,
            "caller_status": "paired" if caller else "unknown",
            "correlation": kelas, "confidence": conf, "evidence": bukti,
            "distance_to_caller": m.start() - coff if coff is not None else None,
            "nearest_function": f[1] if f else None,
            "nearest_function_offset": f[0] if f else None,
            "distance_to_function": m.start() - f[0] if f else None})
    # dedupe: simpan kemunculan ber-confidence tertinggi per endpoint
    uniq = {}
    for e in endpoints:
        cur = uniq.get(e["endpoint"])
        if cur is None or e["confidence"] > cur["confidence"]:
            uniq[e["endpoint"]] = e
    uniq_list = sorted(uniq.values(), key=lambda e: e["offset"])
    paired_n = sum(1 for e in uniq_list if e["caller_status"] == "paired")
    by_class = {k: sum(1 for e in uniq_list if e["correlation"] == k)
                for k in ("VERIFIED", "INFERRED", "UNKNOWN")}
    vdist = [e["distance_to_caller"] for e in uniq_list
             if e["correlation"] == "VERIFIED"]
    return {"mode": "apimap", "file": path, "bytes": len(data),
            "endpoints_total": len(endpoints), "endpoints_unique": len(uniq),
            "max_caller_distance": max_caller_distance,
            "caller_paired": paired_n,
            "caller_unknown": len(uniq_list) - paired_n,
            "correlation_counts": by_class,
            "verified_median_caller_distance":
                statistics.median(vdist) if vdist else None,
            "endpoints": uniq_list,
            "note": "VERIFIED=literal argumen langsung callsite; "
                    "INFERRED=definisi variabel/fetch dekat; "
                    "UNKNOWN=tanpa bukti caller. Fungsi terdekat = "
                    "dugaan konteks. Verifikasi dari offset."}

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("mode", choices=["callgraph", "apimap"])
    ap.add_argument("target")
    ap.add_argument("--out")
    ap.add_argument("--max-caller-distance", type=int,
                    default=DEFAULT_MAX_CALLER_DISTANCE,
                    help="jarak maks byte caller->endpoint (apimap)")
    args = ap.parse_args()
    try:
        result = (callgraph(args.target) if args.mode == "callgraph"
                  else apimap(args.target, args.max_caller_distance))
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
