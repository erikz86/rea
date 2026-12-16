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

Mode c: taint antar-fungsi program C / pseudocode C hasil decompile.
Source: argv, getenv, fgets/gets/scanf/read/recv/fread ke buffer.
Sink: system/popen/exec*, strcpy/strcat/sprintf, printf format,
fopen path. Sanitizer: sanitize*/validate*/escape* dan konversi
numerik atoi/strtol (hasil bersih). Fixpoint param/return seperti JS.

Pakai: python3 muse/dataflow.py js <file.js> [--out f.json]
       python3 muse/dataflow.py c <file.c|dir_decompiled> [--out f.json]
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

MAX_EXPR = 4000        # ekspresi lebih panjang dipotong (dihitung di limits)
MAX_ASSIGNMENTS = 200000
MAX_EXPR_DEPTH = 6     # kedalaman mengikuti return antar-fungsi

def js_taint(path):
    text = open(path, errors="replace").read()
    errors, truncated = [], 0
    def note_error(where, exc):
        if len(errors) < 20:
            errors.append({"where": where, "error": type(exc).__name__,
                           "detail": str(exc)[:120]})
    try:
        funcs = parse_functions(text)
    except Exception as e:  # recovery: lanjut tanpa peta fungsi
        note_error("parse_functions", e); funcs = {}
    scopes = {"<global>": {}}
    for name in funcs:
        scopes[name] = {}
    # scope_of via bisect (bundle besar: ribuan fungsi x puluhan ribu
    # assignment; pemindaian linear per assignment terlalu lambat)
    import bisect
    _sorted = sorted(funcs.items(), key=lambda kv: kv[1]["offset"])
    _offs = [f["offset"] for _, f in _sorted]
    def scope_of(offset):
        i = bisect.bisect_right(_offs, offset) - 1
        return _sorted[i][0] if i >= 0 else "<global>"
    # Akar crash bundle nyata (make.fun 1,86 MB): expr_taint rekursif
    # mengikuti return callee tanpa guard; fungsi rekursif/saling
    # rekursif (dan tabrakan nama minified) -> RecursionError.
    # Guard: batas kedalaman + himpunan callee yang sedang ditelusuri.
    limits = {"max_expr_depth": MAX_EXPR_DEPTH, "max_expr_chars": MAX_EXPR,
              "depth_truncations": 0, "cycle_skips": 0,
              "oversized_expr_truncations": 0}
    def expr_taint(expr, scope, depth=0, seen=frozenset()):
        if len(expr) > MAX_EXPR:
            limits["oversized_expr_truncations"] += 1
            expr = expr[:MAX_EXPR]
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
            if callee in funcs and callee in seen:
                limits["cycle_skips"] += 1
                continue
            if callee in funcs and depth >= MAX_EXPR_DEPTH:
                limits["depth_truncations"] += 1
                continue
            if callee in funcs:
                body = funcs[callee]["body"]
                for rm in re.finditer(r"return\s+([^;]+);", body):
                    t = expr_taint(rm.group(1), callee, depth + 1,
                                   seen | {callee})
                    if t:
                        return t
                if "return" not in body:
                    t = expr_taint(body, callee, depth + 1, seen | {callee})
                    if t:
                        return t
        return None

    assignments = [(m.start(), m.group(1), m.group(2))
                   for m in ASSIGN.finditer(text)]
    if len(assignments) > MAX_ASSIGNMENTS:
        truncated += len(assignments) - MAX_ASSIGNMENTS
        assignments = assignments[:MAX_ASSIGNMENTS]
    stmt_calls = [(m.start(), m.group(1), m.group(2))
                  for m in CALL.finditer(text) if m.group(1) in funcs]
    for _ in range(12):  # fixpoint
        changed = False
        for off, var, expr in assignments:
            try:
                scope = scope_of(off)
                t = expr_taint(expr, scope)
                if t and scopes[scope].get(var) != t:
                    scopes[scope][var] = t; changed = True
                for cm in CALL.finditer(expr[:MAX_EXPR]):
                    callee = cm.group(1)
                    if callee in funcs:
                        args = [a.strip() for a in cm.group(2).split(",")]
                        for param, arg in zip(funcs[callee]["params"], args):
                            t2 = expr_taint(arg, scope)
                            if t2 and scopes[callee].get(param) != t2:
                                scopes[callee][param] = t2; changed = True
            except Exception as e:  # recovery per assignment/fungsi
                note_error(f"assignment@{off}", e)
        for off, callee, argstr in stmt_calls:
            try:
                scope = scope_of(off)
                args = [a.strip() for a in argstr.split(",")]
                for param, arg in zip(funcs[callee]["params"], args):
                    t2 = expr_taint(arg, scope)
                    if t2 and scopes[callee].get(param) != t2:
                        scopes[callee][param] = t2; changed = True
            except Exception as e:
                note_error(f"call@{off}", e)
        if not changed:
            break

    flows = []
    for sname, pat in SINKS:
        for m in pat.finditer(text):
            try:
                scope = scope_of(m.start())
                t = expr_taint(m.group(1), scope)
            except Exception as e:
                note_error(f"sink {sname}@{m.start()}", e)
                scope, t = "<global>", None
            flows.append({"sink": sname, "offset": m.start(), "scope": scope,
                          "tainted": bool(t), "origin": t,
                          "expr": m.group(1).strip()[:80]})
    complete = (not errors and not truncated
                and not limits["depth_truncations"]
                and not limits["oversized_expr_truncations"])
    return {"mode": "js-taint", "file": path,
            "functions": {n: f["params"] for n, f in funcs.items()},
            "tainted_vars": {s: v for s, v in scopes.items() if v},
            "flows": flows,
            "tainted_sinks": [f for f in flows if f["tainted"]],
            "limits": limits,
            "completeness": {"complete": complete, "errors": errors,
                             "truncated_assignments": truncated,
                             "assignments": len(assignments),
                             "note": "complete=false berarti hasil PARSIAL; "
                                     "jangan klaim lengkap."},
            "note": "Regex taint ringan; aliasing/objek kompleks & eval "
                    "dinamis di luar jangkauan. Verifikasi dari offset."}

C_FUNC = re.compile(
    r"(?:^|\n)\s*(?:static\s+|inline\s+)*[\w\*]+\s+\*?\s*(\w+)\s*"
    r"\(([^;{}]*)\)\s*\{")
C_ASSIGN = re.compile(
    r"(?<![\w$.])(?:[\w]+\s+\*?\s*)?\*?\s*(\w+)\s*(?:\[[^\]]*\])?\s*"
    r"(?<![=!<>+\-*/%&|^])=(?!=)\s*([^;]+);")
C_SANITIZER = re.compile(r"^(sanitize|validate|escape|atoi|atol|atoll|"
                         r"strtol|strtoll|strtod|abs)\w*$")
C_SOURCES = [("argv", re.compile(r"\bargv\s*\[|(?<![\w])argv(?![\w\[] )")),
             ("getenv", re.compile(r"\bgetenv\s*\("))]
C_BUFFER_SOURCES = [  # fungsi pengisi buffer: argumen buffer jadi tainted
    ("fgets", re.compile(r"\bfgets\s*\(\s*(\w+)")),
    ("gets", re.compile(r"\bgets\s*\(\s*(\w+)")),
    ("scanf", re.compile(r"\bscanf\s*\([^,]+,\s*&?(\w+)")),
    ("read", re.compile(r"\bread\s*\([^,]+,\s*(\w+)")),
    ("recv", re.compile(r"\brecv\s*\([^,]+,\s*(\w+)")),
    ("fread", re.compile(r"\bfread\s*\(\s*(\w+)")),
]
C_SINKS = [  # (nama, pola, indeks argumen berbahaya)
    ("system", re.compile(r"\bsystem\s*\(([^()]*(?:\([^()]*\)[^()]*)*)\)"), 0),
    ("popen", re.compile(r"\bpopen\s*\(([^()]*(?:\([^()]*\)[^()]*)*)\)"), 0),
    ("exec", re.compile(r"\bexec\w*\s*\(([^()]*(?:\([^()]*\)[^()]*)*)\)"), 0),
    ("strcpy", re.compile(r"\bstrcpy\s*\(([^()]*(?:\([^()]*\)[^()]*)*)\)"), 1),
    ("strcat", re.compile(r"\bstrcat\s*\(([^()]*(?:\([^()]*\)[^()]*)*)\)"), 1),
    ("sprintf", re.compile(r"\bsprintf\s*\(([^()]*(?:\([^()]*\)[^()]*)*)\)"), 1),
    ("printf-format", re.compile(r"\bprintf\s*\(([^()]*(?:\([^()]*\)[^()]*)*)\)"), 0),
    ("fopen", re.compile(r"\bfopen\s*\(([^()]*(?:\([^()]*\)[^()]*)*)\)"), 0),
]
C_KEYWORDS = {"if", "while", "for", "switch", "return", "sizeof"}

def _split_args(s):
    args, depth, cur = [], 0, ""
    for ch in s:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        if ch == "," and depth == 0:
            args.append(cur.strip()); cur = ""
        else:
            cur += ch
    if cur.strip():
        args.append(cur.strip())
    return args

def c_taint(path):
    if os.path.isdir(path):
        files = sorted(f for f in os.listdir(path) if f.endswith(".c"))
        text = "\n".join(open(os.path.join(path, f), errors="replace").read()
                         for f in files)
    else:
        text = open(path, errors="replace").read()
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    text = re.sub(r"//[^\n]*", "", text)
    funcs = {}
    for m in C_FUNC.finditer(text):
        name = m.group(1)
        if name in C_KEYWORDS:
            continue
        params = []
        for p in m.group(2).split(","):
            ids = IDENT.findall(p)
            if ids and ids[-1] not in ("void",):
                params.append(ids[-1])
        brace = text.find("{", m.start())
        depth, i = 0, brace
        while i < len(text):
            if text[i] == "{":
                depth += 1
            elif text[i] == "}":
                depth -= 1
                if depth == 0:
                    break
            i += 1
        funcs[name] = {"params": params, "body": text[brace:i + 1],
                       "offset": m.start()}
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
    def expr_taint(expr, scope, depth=0):
        expr = expr.strip()
        call = re.match(r"^(\w+)\s*\(", expr)
        if call and C_SANITIZER.match(call.group(1)):
            return None  # sanitizer/konversi numerik: hasil bersih
        for sname, pat in C_SOURCES:
            if pat.search(expr):
                return f"source:{sname}"
        for var in IDENT.findall(expr):
            if var in scopes.get(scope, {}):
                return scopes[scope][var]
            if var in scopes["<global>"]:
                return scopes["<global>"][var]
        if depth < 4:
            for cm in CALL.finditer(expr):
                callee = cm.group(1)
                if callee in funcs and not C_SANITIZER.match(callee):
                    for rm in re.finditer(r"return\s+([^;]+);",
                                          funcs[callee]["body"]):
                        t = expr_taint(rm.group(1), callee, depth + 1)
                        if t:
                            return t
        return None

    assignments = [(m.start(), m.group(1), m.group(2))
                   for m in C_ASSIGN.finditer(text)
                   if m.group(1) not in C_KEYWORDS]
    for _ in range(16):  # fixpoint antar-fungsi
        changed = False
        for sname, pat in C_BUFFER_SOURCES:
            for m in pat.finditer(text):
                scope = scope_of(m.start())
                if scopes[scope].get(m.group(1)) != f"source:{sname}":
                    scopes[scope][m.group(1)] = f"source:{sname}"
                    changed = True
        for off, var, expr in assignments:
            scope = scope_of(off)
            t = expr_taint(expr, scope)
            if t and scopes[scope].get(var) != t:
                scopes[scope][var] = t; changed = True
            # sprintf/snprintf menulis ke argumen pertama
            sm = re.search(r"\bs?n?printf\s*\(\s*(\w+)\s*,(.*)\)\s*$",
                           expr.strip())
            if sm and expr_taint(sm.group(2), scope):
                if scopes[scope].get(sm.group(1)) is None:
                    scopes[scope][sm.group(1)] = expr_taint(sm.group(2), scope)
                    changed = True
        for cm in CALL.finditer(text):
            callee = cm.group(1)
            if callee in funcs:
                scope = scope_of(cm.start())
                for param, arg in zip(funcs[callee]["params"],
                                      _split_args(cm.group(2))):
                    t = expr_taint(arg, scope)
                    if t and scopes[callee].get(param) != t:
                        scopes[callee][param] = t; changed = True
        # statement sprintf/snprintf (bukan assignment)
        for m in re.finditer(r"\bs?n?printf\s*\(\s*(\w+)\s*,([^;]+);", text):
            scope = scope_of(m.start())
            t = expr_taint(m.group(2), scope)
            if t and scopes[scope].get(m.group(1)) != t:
                scopes[scope][m.group(1)] = t; changed = True
        if not changed:
            break

    flows = []
    for sname, pat, arg_idx in C_SINKS:
        for m in pat.finditer(text):
            args = _split_args(m.group(1))
            if sname == "sprintf" and len(args) < 2:
                continue
            # sprintf: berbahaya bila argumen sesudah format tainted
            check = args[1:] if sname == "sprintf" else \
                args[arg_idx:arg_idx + 1]
            scope = scope_of(m.start())
            t = next((expr_taint(a, scope) for a in check
                      if expr_taint(a, scope)), None)
            flows.append({"sink": sname, "offset": m.start(),
                          "scope": scope, "tainted": bool(t), "origin": t,
                          "expr": m.group(1).strip()[:80]})
    return {"mode": "c-taint", "file": path,
            "functions": {n: f["params"] for n, f in funcs.items()},
            "tainted_vars": {s: v for s, v in scopes.items() if v},
            "flows": flows,
            "tainted_sinks": [f for f in flows if f["tainted"]],
            "note": "Regex taint C ringan; aliasing pointer kompleks, "
                    "struct field, dan makro di luar jangkauan. "
                    "Verifikasi dari offset."}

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
    ap.add_argument("mode", choices=["js", "c", "chain"])
    ap.add_argument("target")
    ap.add_argument("--expected")
    ap.add_argument("--sequence", default="")
    ap.add_argument("--out")
    args = ap.parse_args()
    try:
        result = (js_taint(args.target) if args.mode == "js" else
                  c_taint(args.target) if args.mode == "c" else
                  chain(args.target, args.expected, args.sequence))
    except OSError as e:
        print(f"ERROR: {e}", file=sys.stderr); return 1
    text = json.dumps(result, indent=2, ensure_ascii=False)
    if args.out:
        open(args.out, "w").write(text + "\n")
    print(text)
    return 0

if __name__ == "__main__":
    sys.exit(main())
