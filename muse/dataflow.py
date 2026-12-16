#!/usr/bin/env python3
"""dataflow.py — Interprocedural data flow (taint) statis untuk JS.

Melacak aliran: source (fetch, localStorage.getItem, location,
document.cookie, process.argv) -> assignment -> parameter/return
antar-fungsi -> sink (innerHTML, localStorage.setItem, eval,
document.write). Fixpoint: taint menyebar lewat variabel, argumen
panggilan fungsi (param callee), dan nilai return fungsi.

Ini analisis regex ringan, bukan parser penuh: cocok untuk bundle
sederhana/minified dengan nama variabel utuh. Batas dinyatakan di
output. Nilai terindikasi secret tidak ditampilkan.

Mode chain: verifikasi bukti dynamic — urutan fungsi dari events.log
+ nilai output file vs expected (input -> transformasi -> output).

Pakai: python3 muse/dataflow.py js <file.js> [--out f.json]
       python3 muse/dataflow.py chain <evidence.json> --expected 122
           --sequence main,process_data,transform_data
"""
import argparse, json, os, re, sys

SOURCES = [
    ("fetch", re.compile(r"\bfetch\s*\(")),
    ("localStorage.getItem", re.compile(r"localStorage\.getItem\s*\(")),
    ("location", re.compile(r"\blocation\.(search|hash|href)\b")),
    ("document.cookie", re.compile(r"document\.cookie\b")),
    ("process.argv", re.compile(r"process\.argv\b")),
]
SINKS = [
    ("innerHTML", re.compile(r"\.innerHTML\s*=\s*([^;]+)")),
    ("localStorage.setItem", re.compile(r"localStorage\.setItem\s*\(([^)]*)\)")),
    ("eval", re.compile(r"\beval\s*\(([^)]*)\)")),
    ("document.write", re.compile(r"document\.write\s*\(([^)]*)\)")),
]
FUNC_DEF = re.compile(
    r"(?:function\s+([A-Za-z_$][\w$]*)\s*\(([^)]*)\)|"
    r"(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?\(([^)]*)\)\s*=>)")
ASSIGN = re.compile(
    r"(?<![\w$.])(?:const|let|var)?\s*([A-Za-z_$][\w$]*)\s*=\s*(?:await\s+)?([^;]+);")
CALL = re.compile(r"\b([A-Za-z_$][\w$]*)\s*\(([^()]*(?:\([^()]*\)[^()]*)*)\)")
IDENT = re.compile(r"[A-Za-z_$][\w$]*")

def parse_functions(text):
    funcs = {}
    for m in FUNC_DEF.finditer(text):
        name = m.group(1) or m.group(3)
        params = [p.strip() for p in (m.group(2) or m.group(4) or "").split(",")
                  if p.strip()]
        # badan fungsi: kurung kurawal seimbang dari posisi def, atau
        # ekspresi arrow satu baris
        brace = text.find("{", m.end())
        semi = text.find(";", m.end())
        if brace == -1 or (0 <= semi < brace):
            body, end = text[m.end():semi if semi >= 0 else len(text)], semi
        else:
            depth, i = 0, brace
            while i < len(text):
                if text[i] == "{":
                    depth += 1
                elif text[i] == "}":
                    depth -= 1
                    if depth == 0:
                        break
                i += 1
            body, end = text[brace:i + 1], i
        funcs[name] = {"params": params, "body": body, "offset": m.start(),
                       "body_offset": m.end()}
    return funcs

def js_taint(path):
    text = open(path, errors="replace").read()
    funcs = parse_functions(text)
    # scope: nama scope -> {var: asal taint}
    scopes = {"<global>": {}}
    for name in funcs:
        scopes[name] = {}
    def scope_of(offset):
        best = "<global>"
        for name, f in funcs.items():
            if f["offset"] <= offset and (best == "<global>" or
                                          f["offset"] > funcs[best]["offset"]):
                best = name
        return best
    def expr_taint(expr, scope):
        for sname, pat in SOURCES:
            if pat.search(expr):
                return f"source:{sname}"
        for var in IDENT.findall(expr):
            if var in scopes.get(scope, {}):
                return scopes[scope][var]
            if var in scopes["<global>"]:
                return scopes["<global>"][var]
        for cm in CALL.finditer(expr):
            callee = cm.group(1)
            if callee in funcs:
                for rm in re.finditer(r"return\s+([^;]+);", funcs[callee]["body"]):
                    t = expr_taint(rm.group(1), callee)
                    if t:
                        return t
                # return ekspresi arrow tanpa kurung kurawal
                if "return" not in funcs[callee]["body"]:
                    t = expr_taint(funcs[callee]["body"], callee)
                    if t:
                        return t
        return None

    assignments = [(m.start(), m.group(1), m.group(2)) for m in ASSIGN.finditer(text)]
    for _ in range(12):  # fixpoint
        changed = False
        for off, var, expr in assignments:
            scope = scope_of(off)
            t = expr_taint(expr, scope)
            if t and scopes[scope].get(var) != t:
                scopes[scope][var] = t; changed = True
            # argumen tainted -> param callee tainted (antar-fungsi)
            for cm in CALL.finditer(expr):
                callee = cm.group(1)
                if callee in funcs:
                    args = [a.strip() for a in cm.group(2).split(",")]
                    for param, arg in zip(funcs[callee]["params"], args):
                        t2 = expr_taint(arg, scope)
                        if t2 and scopes[callee].get(param) != t2:
                            scopes[callee][param] = t2; changed = True
        # panggilan statement (bukan assignment)
        for cm in CALL.finditer(text):
            callee = cm.group(1)
            if callee in funcs:
                scope = scope_of(cm.start())
                args = [a.strip() for a in cm.group(2).split(",")]
                for param, arg in zip(funcs[callee]["params"], args):
                    t2 = expr_taint(arg, scope)
                    if t2 and scopes[callee].get(param) != t2:
                        scopes[callee][param] = t2; changed = True
        if not changed:
            break

    flows = []
    for sname, pat in SINKS:
        for m in pat.finditer(text):
            scope = scope_of(m.start())
            t = expr_taint(m.group(1), scope)
            flows.append({"sink": sname, "offset": m.start(), "scope": scope,
                          "tainted": bool(t), "origin": t,
                          "expr": m.group(1).strip()[:80]})
    return {"mode": "js-taint", "file": path,
            "functions": {n: f["params"] for n, f in funcs.items()},
            "tainted_vars": {s: v for s, v in scopes.items() if v},
            "flows": flows,
            "tainted_sinks": [f for f in flows if f["tainted"]],
            "note": "Regex taint ringan; aliasing/objek kompleks & eval "
                    "dinamis di luar jangkauan. Verifikasi dari offset."}

def chain(evidence_path, expected, sequence):
    ev = json.load(open(evidence_path))
    events = (ev.get("events") or {}).get("events", [])
    enters = [e["function"] for e in events if e["kind"] == "enter"]
    want = [s for s in sequence.split(",") if s]
    pos, ordered = -1, True
    for w in want:
        try:
            pos = enters.index(w, pos + 1)
        except ValueError:
            ordered = False; break
    out_file = os.path.join(ev.get("evidence_dir", ""), "out.txt")
    out_val = open(out_file).read().strip() if os.path.exists(out_file) else None
    return {"mode": "chain", "enter_sequence": enters,
            "expected_sequence": want, "sequence_ordered": ordered,
            "output_value": out_val, "expected_output": expected,
            "output_matches": out_val == expected,
            "verdict": "LULUS" if ordered and out_val == expected else "GAGAL"}

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("mode", choices=["js", "chain"])
    ap.add_argument("target")
    ap.add_argument("--expected")
    ap.add_argument("--sequence", default="")
    ap.add_argument("--out")
    args = ap.parse_args()
    try:
        result = js_taint(args.target) if args.mode == "js" else \
            chain(args.target, args.expected, args.sequence)
    except OSError as e:
        print(f"ERROR: {e}", file=sys.stderr); return 1
    text = json.dumps(result, indent=2, ensure_ascii=False)
    if args.out:
        open(args.out, "w").write(text + "\n")
    print(text)
    return 0

if __name__ == "__main__":
    sys.exit(main())
