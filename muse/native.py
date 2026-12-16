#!/usr/bin/env python3
"""native.py — REA Phase 3+4: native & large binary intelligence.

1. inventory: inventaris statis ELF cepat (ukuran, PIE/stripped, simbol,
   impor PLT, section) tanpa eksekusi — jalur binary besar.
2. run: dynamic binary native SUNGGUHAN tanpa instrumentasi target.
   Tracer ptrace kita (native-tracer.c, dikompilasi host) memasang
   breakpoint int3 sementara di fungsi symtab + stub PLT di dalam
   sandbox terverifikasi yang sama dengan dynamic.py (SecurityController
   gerbang, network mati, writable /evidence saja, prlimit+timeout).
   Target tidak diubah di disk, tidak di-recompile, tanpa LD_PRELOAD.
   Stripped: symtab hilang, PLT impor tetap teramati (ala ltrace).
   Phase 4 --internal: fungsi internal stripped dipetakan dari FDE
   .eh_frame + target call langsung di .text (nama FUN_<offset>),
   coverage diukur terhadap symtab bila ada; tracer mengikuti
   fork/vfork/clone/exec, hit + edge dicatat per pid.
   Edge caller dari return address stack, diselesaikan ke rentang simbol.
3. benchmark overhead: plain vs tracer vs strace terfilter vs strace
   penuh (median), di sandbox yang sama.

Pakai:
  python3 muse/native.py inventory <binary>
  python3 muse/native.py run <binary> [--strace] [--callgraph cg.json]
      [--benchmark N] [--evidence-dir DIR] [--out f.json] [-- args...]
"""
import argparse, collections, datetime, glob, hashlib, json, os, re
import resource, statistics, subprocess, sys, tempfile, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from architecture import EvidenceStore, FeedbackLoop, SecurityController, build_claims
from dynamic import correlate, limits_inner, parse_strace, run_sandbox, verify_isolation

HERE = os.path.dirname(os.path.abspath(__file__))
SKIP_FUNCS = {"_init", "_fini", "_start", "__do_global_dtors_aux",
              "deregister_tm_clones", "register_tm_clones", "frame_dummy",
              "__libc_csu_init", "__libc_csu_fini", "_dl_relocate_static_pie"}

def sh(cmd, timeout=120):
    t0 = time.time()
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    return p.returncode, p.stdout, p.stderr, round(time.time() - t0, 3)

def elf_info(path):
    rc, out, _, _ = sh(["readelf", "-hW", path], 30)
    info = {"pie": "DYN" in out, "type": None, "entry": None, "machine": None}
    for line in out.splitlines():
        if "Type:" in line:
            info["type"] = line.split(":", 1)[1].strip()
        if "Entry point" in line:
            info["entry"] = line.split(":", 1)[1].strip()
        if "Machine:" in line:
            info["machine"] = line.split(":", 1)[1].strip()
    rc, out, _, _ = sh(["readelf", "-lW", path], 30)
    loads = []
    for line in out.splitlines():
        m = re.match(r"\s*LOAD\s+0x[0-9a-f]+\s+(0x[0-9a-f]+)", line)
        if m:
            loads.append(int(m.group(1), 16))
    info["load_bias"] = min(loads) & ~0xfff if loads else 0
    rc, out, _, _ = sh(["readelf", "-SW", path], 30)
    info["sections"] = re.findall(r"\]\s+(\.\S+)", out)
    info["stripped"] = ".symtab" not in info["sections"]
    return info

def symbols(path):
    """Fungsi symtab (addr, size, name) + stub PLT dari objdump."""
    funcs = []
    rc, out, _, _ = sh(["nm", "-S", "--defined-only", path], 120)
    for line in out.splitlines():
        m = re.match(r"([0-9a-f]+) ([0-9a-f]+) [Tt] (\S+)$", line)
        if m and m.group(3) not in SKIP_FUNCS:
            funcs.append({"addr": int(m.group(1), 16),
                          "size": int(m.group(2), 16), "name": m.group(3),
                          "kind": "func"})
    plt = []
    rc, out, _, _ = sh(["objdump", "-d", "--no-show-raw-insn", path], 300)
    for m in re.finditer(r"^([0-9a-f]+) <([\w.]+)@plt>:", out, re.M):
        plt.append({"addr": int(m.group(1), 16), "size": 16,
                    "name": m.group(2), "kind": "plt"})
    return funcs, plt

def section_ranges(path):
    rc, out, _, _ = sh(["readelf", "-SW", path], 30)
    secs = {}
    for line in out.splitlines():
        m = re.search(r"\]\s+(\.\S+)\s+\S+\s+([0-9a-f]+)\s+[0-9a-f]+\s+([0-9a-f]+)", line)
        if m:
            secs[m.group(1)] = (int(m.group(2), 16), int(m.group(3), 16))
    return secs

def stripped_functions(path):
    """Fungsi internal tanpa symtab: FDE .eh_frame + call langsung di .text.

    .eh_frame bertahan sesudah strip (unwind info); FDE memberi rentang
    pc fungsi. Target call langsung menangkap fungsi tanpa FDE.
    Nama FUN_<offset>; sumber tiap fungsi dicatat. Bukan vonis: fungsi
    hanya lewat pointer/indirect tanpa FDE bisa terlewat (coverage
    diukur terhadap symtab pada inventory bila symtab ada)."""
    secs = section_ranges(path)
    text = secs.get(".text")
    if not text:
        return []
    lo, hi = text[0], text[0] + text[1]
    found = {}
    rc, out, _, _ = sh(["readelf", "-wF", path], 120)
    for m in re.finditer(r"FDE .* pc=([0-9a-f]+)\.\.([0-9a-f]+)", out):
        a, b = int(m.group(1), 16), int(m.group(2), 16)
        if lo <= a < hi:
            e = found.setdefault(a, {"addr": a, "size": 0, "sources": set()})
            e["size"] = max(e["size"], b - a)
            e["sources"].add("eh_frame")
    rc, out, _, _ = sh(["objdump", "-d", "--no-show-raw-insn", path], 300)
    for m in re.finditer(r"^\s*[0-9a-f]+:\s+call\s+([0-9a-f]+)\s", out, re.M):
        a = int(m.group(1), 16)
        if lo <= a < hi:
            e = found.setdefault(a, {"addr": a, "size": 0, "sources": set()})
            e["sources"].add("call_target")
    starts = sorted(found)
    funcs = []
    for i, a in enumerate(starts):
        e = found[a]
        size = e["size"] or (starts[i + 1] - a if i + 1 < len(starts) else 16)
        funcs.append({"addr": a, "size": size, "name": f"FUN_{a:x}",
                      "kind": "internal", "sources": sorted(e["sources"])})
    return funcs

def inventory(path):
    t0 = time.time()
    info = elf_info(path)
    funcs, plt = symbols(path)
    h = hashlib.sha256(open(path, "rb").read()).hexdigest()
    internal = stripped_functions(path)
    cov = None
    if funcs:
        secs = section_ranges(path)
        text = secs.get(".text", (0, 0))
        truth = {f["addr"] for f in funcs
                 if text[0] <= f["addr"] < text[0] + text[1]}
        disc = {f["addr"] for f in internal}
        tp = len(truth & disc)
        cov = {"truth_text_functions": len(truth), "discovered": len(disc),
               "true_positive": tp,
               "recall": round(tp / len(truth), 4) if truth else None,
               "precision": round(tp / len(disc), 4) if disc else None,
               "missed": sorted(hex(a) for a in truth - disc)[:20]}
    return {"mode": "inventory", "target": os.path.abspath(path),
            "internal_discovered": len(internal),
            "internal_sources": {
                src: sum(1 for f in internal if src in f["sources"])
                for src in ("eh_frame", "call_target")},
            "internal_coverage_vs_symtab": cov,
            "bytes": os.path.getsize(path), "sha256": h, **info,
            "functions_symtab": len(funcs), "plt_imports": len(plt),
            "plt_names": sorted(p["name"] for p in plt),
            "function_names_sample": sorted(f["name"] for f in funcs)[:20],
            "seconds": round(time.time() - t0, 3),
            "child_peak_rss_mb": round(
                resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss / 1024, 1),
            "note": "statis, target tidak dijalankan"}

def resolve_caller(ret, base, ranges):
    off = ret - base
    for addr, size, name in ranges:
        if addr <= off < addr + max(size, 1):
            return name
    return None

def parse_tracer(out, base, ranges):
    seq, seq_pid = [], []
    counts, plt_counts, internal_counts = {}, {}, {}
    by_pid, plt_by_pid = {}, {}
    edges = collections.Counter()
    proc_events, exits = [], {}
    main_exit = None
    max_hits = None
    for line in out.splitlines():
        p = line.split()
        if not p:
            continue
        if p[0] == "SEQ" and len(p) == 3:
            seq_pid.append({"pid": int(p[1]), "function": p[2]})
            seq.append(p[2])
        elif p[0] == "COUNT" and len(p) == 5:
            pid, kind, name, n = int(p[1]), p[2], p[3], int(p[4])
            agg = (plt_counts if kind == "plt" else
                   internal_counts if kind == "internal" else counts)
            agg[name] = agg.get(name, 0) + n
            bucket = plt_by_pid if kind == "plt" else by_pid
            bucket.setdefault(pid, {})[name] = \
                bucket.setdefault(pid, {}).get(name, 0) + n
        elif p[0] == "EDGE" and len(p) == 5:
            caller = resolve_caller(int(p[3], 16), base, ranges)
            edges[(caller or "<external>", p[2])] += int(p[4])
        elif p[0] == "PROC" and len(p) >= 4:
            proc_events.append({"kind": p[1], "pid": int(p[2]),
                                "child_pid": int(p[3])})
        elif p[0] == "EXIT" and len(p) == 3:
            exits[int(p[1])] = int(p[2])
        elif p[0] == "MAXHITS" and len(p) == 2:
            max_hits = int(p[1])
        elif p[0] == "MAINEXIT" and len(p) == 2:
            main_exit = int(p[1])
    # process tree ringkas dari event tracer
    nodes = {}
    for ev in proc_events:
        if ev["kind"] in ("fork", "vfork", "clone"):
            nodes.setdefault(ev["pid"], {"pid": ev["pid"], "ppid": None,
                                         "children": [], "exec_foreign": False})
            nodes.setdefault(ev["child_pid"],
                             {"pid": ev["child_pid"], "ppid": ev["pid"],
                              "children": [], "exec_foreign": False,
                              "via": ev["kind"]})
            if ev["child_pid"] not in nodes[ev["pid"]]["children"]:
                nodes[ev["pid"]]["children"].append(ev["child_pid"])
        elif ev["kind"] == "exec_foreign":
            nodes.setdefault(ev["pid"], {"pid": ev["pid"], "ppid": None,
                                         "children": []})
            nodes[ev["pid"]]["exec_foreign"] = True
    for pid, code in exits.items():
        nodes.setdefault(pid, {"pid": pid, "ppid": None, "children": [],
                               "exec_foreign": False})
        nodes[pid]["exit_code"] = code
    return {"sequence": seq, "sequence_by_pid": seq_pid,
            "executed_functions": sorted(set(counts) | set(internal_counts)),
            "call_counts": counts, "plt_calls": plt_counts,
            "internal_executed": sorted(internal_counts),
            "internal_counts": internal_counts,
            "executed_by_pid": {str(k): v for k, v in sorted(by_pid.items())},
            "plt_by_pid": {str(k): v for k, v in sorted(plt_by_pid.items())},
            "runtime_edges": sorted([list(e) for e in edges]),
            "edge_counts": {f"{a}->{b}": n for (a, b), n in sorted(edges.items())},
            "process_events": proc_events,
            "process_tree": [nodes[k] for k in sorted(nodes)],
            "exits": {str(k): v for k, v in sorted(exits.items())},
            "max_hits_per_bp": max_hits,
            "counts_capped": bool(max_hits) and any(
                n >= max_hits for n in
                list(counts.values()) + list(plt_counts.values()) +
                list(internal_counts.values())),
            "target_exit_code": main_exit}

def build_tracer(workdir):
    tracer = os.path.join(workdir, "native-tracer")
    if not os.path.isfile(tracer):
        rc, _, err, _ = sh(["gcc", "-O2", "-o", tracer,
                            os.path.join(HERE, "native-tracer.c")], 120)
        if rc != 0:
            raise RuntimeError(f"gcc native-tracer gagal: {err[:300]}")
    return tracer

def execute_native(args, evidence_dir, tracer, bpfile, mode):
    binds = [(os.path.abspath(args.target), "/target"),
             (os.path.abspath(tracer), "/tracer"),
             (os.path.abspath(bpfile), "/bp.txt")]
    if mode == "plain":
        inner = ["/target"] + args.target_args
        binds = binds[:1]
    elif mode == "tracer":
        inner = ["/tracer", "/bp.txt", "/target"] + args.target_args
    else:  # strace-lean / strace-filtered / strace-full
        binds = binds[:1]
        # lean: tanpa read/write massal (syscall terpanas) — overhead jauh
        # lebih rendah, bukti file/jaringan/proses tetap terekam.
        filt = (["--seccomp-bpf", "-e", "trace=%file,%network,%process"]
                if mode == "strace-lean" else
                ["-e", "trace=openat,read,write,connect,execve,exit_group"]
                if mode == "strace-filtered" else [])
        inner = ["/usr/bin/strace", "-f", "-tt", "-qq"] + filt + \
                ["-o", "/evidence/strace.log", "/target"] + args.target_args
    inner = limits_inner(args.cpu, args.mem_mb, inner)
    return run_sandbox(evidence_dir, binds, inner, args.timeout)

def run_native(args):
    if not os.path.isfile(args.target):
        print(f"ERROR: target tidak ada: {args.target}", file=sys.stderr)
        return 1
    started = datetime.datetime.now(datetime.timezone.utc).isoformat()
    info = elf_info(args.target)
    funcs, plt = symbols(args.target)
    if args.no_plt:
        plt = []  # breakpoint PLT per panggilan mahal di loop panas
    internal = stripped_functions(args.target) if args.internal else []
    if internal and funcs:
        known = {f["addr"] for f in funcs}
        internal = [f for f in internal if f["addr"] not in known]
    bps = funcs + internal + plt
    evidence_dir = args.evidence_dir or tempfile.mkdtemp(prefix="rea-native-")
    os.makedirs(evidence_dir, exist_ok=True)
    # PIE: offset dari load_bias, tracer menambah base runtime.
    # Non-PIE: vaddr absolut, base tracer 0 (bias tidak dikurangkan).
    bias = info["load_bias"] if info["pie"] else 0
    bpfile = os.path.join(evidence_dir, "bp.txt")
    with open(bpfile, "w") as f:
        f.write(f"# max_hits {args.max_hits}\n")
        for b in bps:
            f.write(f"{b['addr'] - bias:x} {b['kind']} {b['name']}\n")
    tracer = build_tracer(evidence_dir)
    iso = verify_isolation()
    limits = {"timeout_s": args.timeout, "cpu_s": args.cpu,
              "mem_mb": args.mem_mb, "network": "disabled",
              "writable": "/evidence saja"}
    controller = SecurityController().decide(iso, limits)
    result = {"tool": "native.py phase3+4", "target": os.path.abspath(args.target),
              "started_at_utc": started, "elf": info,
              "breakpoints": {"functions": len(funcs), "plt": len(plt),
                              "internal": len(internal)},
              "isolation": iso, "evidence_dir": evidence_dir,
              "limits": limits, "security_controller": controller,
              "instrumentation": "none (ptrace breakpoint sementara; "
                                 "target tidak diubah/di-recompile)"}
    if not controller["allowed"]:
        result["verdict"] = (f"DIBATALKAN SecurityController "
                             f"{controller['failed_checks']}: static-only")
        print(json.dumps(result, indent=2, ensure_ascii=False))
        return 2
    rc, out, err, secs = execute_native(args, evidence_dir, tracer, bpfile, "tracer")
    base = 0
    m = re.search(r"^BASE ([0-9a-f]+)", out, re.M)
    if m:
        base = int(m.group(1), 16)
    ranges = [(b["addr"] - bias, b["size"], b["name"]) for b in bps]
    trace = parse_tracer(out, base, ranges)
    result.update({"exit_code": rc, "seconds": secs, "timed_out": err == "TIMEOUT",
                   "stderr": err.strip()[:500], "trace": trace,
                   "executed_functions": trace["executed_functions"]})
    if args.strace:
        rc2, out2, err2, secs2 = execute_native(
            args, evidence_dir, tracer, bpfile, "strace-filtered")
        result["strace_run"] = {"exit_code": rc2, "seconds": secs2,
                                "stdout": out2.strip()[:500]}
        result["strace"] = parse_strace(os.path.join(evidence_dir, "strace.log"))
    if args.callgraph:
        result["correlation"] = correlate(trace["executed_functions"],
                                          trace["runtime_edges"],
                                          args.callgraph)
    if args.benchmark > 0:
        bench = {}
        for mode in ("plain", "tracer", "strace-lean", "strace-filtered",
                     "strace-full"):
            times = [execute_native(args, evidence_dir, tracer, bpfile, mode)[3]
                     for _ in range(args.benchmark)]
            bench[mode] = {"median_s": statistics.median(times), "runs": times}
        plain = bench["plain"]["median_s"]
        for mode in bench:
            bench[mode]["ratio_vs_plain"] = (
                round(bench[mode]["median_s"] / plain, 2) if plain else None)
        result["overhead"] = bench
    result["feedback"] = FeedbackLoop().annotate(result)
    result["claims"] = build_claims(result)
    artifacts = [os.path.join(evidence_dir, n) for n in
                 ("strace.log", "out.txt", "bp.txt")]
    result["evidence_store"] = EvidenceStore(
        os.path.join(evidence_dir, "store")).put_run(result, artifacts)
    result["verdict"] = "SELESAI" if rc == 0 else f"exit={rc}"
    text = json.dumps(result, indent=2, ensure_ascii=False)
    if args.out:
        open(args.out, "w").write(text + "\n")
    print(text)
    return 0 if rc == 0 else 1

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("mode", choices=["inventory", "run"])
    ap.add_argument("target")
    ap.add_argument("--strace", action="store_true")
    ap.add_argument("--max-hits", type=int, default=100,
                    help="cap hit per breakpoint (count capped, bukti "
                         "executed tetap; 1 = tercepat binary besar panas)")
    ap.add_argument("--internal", action="store_true",
                    help="petakan+breakpoint fungsi internal stripped "
                         "(.eh_frame+call-target, nama FUN_<offset>)")
    ap.add_argument("--no-plt", action="store_true",
                    help="lewati breakpoint PLT (loop panggilan panas)")
    ap.add_argument("--callgraph")
    ap.add_argument("--benchmark", type=int, default=0)
    ap.add_argument("--evidence-dir")
    ap.add_argument("--timeout", type=float, default=15)
    ap.add_argument("--cpu", type=int, default=10)
    ap.add_argument("--mem-mb", type=int, default=1024)
    ap.add_argument("--out")
    argv = sys.argv[1:]
    target_args = []
    if "--" in argv:
        i = argv.index("--")
        target_args, argv = argv[i + 1:], argv[:i]
    args = ap.parse_args(argv)
    args.target_args = target_args
    if args.mode == "inventory":
        if not os.path.isfile(args.target):
            print(f"ERROR: target tidak ada: {args.target}", file=sys.stderr)
            return 1
        result = inventory(args.target)
        text = json.dumps(result, indent=2, ensure_ascii=False)
        if args.out:
            open(args.out, "w").write(text + "\n")
        print(text)
        return 0
    return run_native(args)

if __name__ == "__main__":
    sys.exit(main())
