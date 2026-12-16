#!/usr/bin/env python3
"""dynamic.py — Dynamic Analysis Runner REA Phase 2 (sandbox terverifikasi).

Target TIDAK dijalankan di host utama. Setiap eksekusi:
1. Probe isolasi dulu (HOME kosong, /etc/hostname tak terbaca, TCP keluar
   gagal, env kosong). Isolasi gagal -> eksekusi DIBATALKAN, kembali static.
2. Jalan di unshare -rn + bwrap: filesystem read-only /usr,/lib,/lib64,
   tmpfs /tmp, --clearenv, tanpa jaringan, target read-only, satu-satunya
   path writable adalah direktori evidence yang di-bind ke /evidence.
3. Batas: timeout host + prlimit CPU/AS/fsize/nproc di dalam sandbox.
4. Observasi: strace -f -tt (syscall + pid + timestamp; strace mengamati
   syscall, BUKAN logika internal fungsi), events.log instrumentasi GCC
   -finstrument-functions bila target dibangun dengan hooks.c, dan
   --cpu-prof node untuk target JS.
5. Korelasi runtime vs callgraph statis (semantic.py) bila diberikan:
   edge terkonfirmasi runtime, edge statis-saja, fungsi tak pernah jalan.

Pakai:
  python3 muse/dynamic.py run <binary> [-- args...] [--strace]
      [--evidence-dir DIR] [--timeout 10] [--callgraph cg.json]
      [--benchmark 5] [--out evidence.json] [--report laporan.md]
  python3 muse/dynamic.py run-js <app.js> [opsi sama]
"""
import argparse, collections, datetime, glob, json, os, re, statistics
import subprocess, sys, tempfile, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from architecture import (EvidenceStore, FeedbackLoop, ReportValidator,
                          SecurityController, build_claims)

PROBE = (
    "import os,socket,sys;"
    "print('home=%s'%os.environ.get('HOME','(none)'));"
    "print('env_keys=%s'%','.join(sorted(os.environ)));"
    "print('hostname_readable=%d'%os.path.exists('/etc/hostname'));"
    "s=socket.socket();s.settimeout(2);"
    "print('net_connect=%d'%(s.connect_ex(('1.1.1.1',53))==0))"
)

def sandbox_cmd(evidence_dir, binds, inner):
    cmd = ["unshare", "-rn", "bwrap",
           "--ro-bind", "/usr", "/usr", "--ro-bind", "/lib", "/lib",
           "--ro-bind", "/lib64", "/lib64", "--dev", "/dev",
           "--tmpfs", "/tmp", "--die-with-parent", "--clearenv"]
    if evidence_dir:
        cmd += ["--bind", evidence_dir, "/evidence"]
    for src, dst in binds:
        cmd += ["--ro-bind", src, dst]
    return cmd + ["--"] + inner

def run_sandbox(evidence_dir, binds, inner, timeout):
    t0 = time.time()
    try:
        p = subprocess.run(sandbox_cmd(evidence_dir, binds, inner),
                           capture_output=True, text=True, timeout=timeout)
        return p.returncode, p.stdout, p.stderr, round(time.time() - t0, 3)
    except subprocess.TimeoutExpired as e:
        return -9, (e.stdout or b"").decode(errors="replace") if isinstance(e.stdout, bytes) else (e.stdout or ""), "TIMEOUT", round(time.time() - t0, 3)

def verify_isolation(timeout=15):
    rc, out, err, secs = run_sandbox(None, [], ["/usr/bin/python3", "-c", PROBE], timeout)
    checks = {
        "home_none": "home=(none)" in out,
        # bwrap menyetel PWD, python LC_CTYPE; selain itu harus kosong
        # (tidak ada API key/token warisan host).
        "env_clean": any(line.startswith("env_keys=") and
                         set(line[9:].split(",")) <= {"PWD", "LC_CTYPE", ""}
                         for line in out.splitlines()),
        "hostname_unreadable": "hostname_readable=0" in out,
        "network_blocked": "net_connect=0" in out,
    }
    return {"passed": rc == 0 and all(checks.values()), "checks": checks,
            "probe_output": out.strip(), "seconds": secs}

def limits_inner(cpu, mem_mb, inner):
    return ["/usr/bin/prlimit", f"--cpu={cpu}", f"--as={mem_mb*1024*1024}",
            "--fsize=10485760", "--nproc=64", "--nofile=256"] + inner

def parse_strace(path):
    if not os.path.exists(path):
        return None
    counts, files, connects, pids = collections.Counter(), [], [], set()
    first_ts = last_ts = None
    for line in open(path, errors="replace"):
        m = re.match(r"(\d+) (\d\d:\d\d:\d\d\.\d+) (\w+)\((.*)\)\s+=\s+(-?\d+|\?)", line)
        if not m:
            continue
        pid, ts, call, args, ret = m.groups()
        pids.add(int(pid)); counts[call] += 1
        first_ts = first_ts or ts; last_ts = ts
        if call == "openat":
            fm = re.search(r'"([^"]+)"', args)
            if fm and ret != "-1":
                files.append(fm.group(1))
        if call == "connect":
            connects.append({"pid": int(pid), "ts": ts, "ret": ret,
                             "args": args[:120]})
    return {"syscalls": dict(counts.most_common()), "pids": sorted(pids),
            "first_ts": first_ts, "last_ts": last_ts,
            "files_opened_ok": sorted(set(files)),
            "connect_attempts": connects,
            "note": "strace = observasi syscall, bukan logika internal fungsi"}

def nm_symbols(binary):
    try:
        out = subprocess.run(["nm", binary], capture_output=True, text=True,
                             timeout=30).stdout
    except Exception:
        return {}
    syms = {}
    for line in out.splitlines():
        m = re.match(r"([0-9a-f]+) [Tt] (\S+)$", line)
        if m:
            syms[int(m.group(1), 16)] = m.group(2)
    return syms

def resolve(addr, syms):
    if addr in syms:
        return syms[addr]
    # PIE: alamat runtime = base + offset; cocokkan bit rendah unik.
    for bits in (12, 16, 20):
        mask = (1 << bits) - 1
        hits = {n for a, n in syms.items() if a & mask == addr & mask}
        if len(hits) == 1:
            return hits.pop()
    return None

def parse_events(path, binary):
    if not os.path.exists(path):
        return None
    syms = nm_symbols(binary) if binary else {}
    seq, stack, edges, counts = [], [], set(), collections.Counter()
    for line in open(path, errors="replace"):
        m = re.match(r"(enter|exit) (0x[0-9a-f]+) ([\d.]+)", line)
        if not m:
            continue
        kind, addr, ts = m.group(1), int(m.group(2), 16), float(m.group(3))
        name = resolve(addr, syms) or hex(addr)
        seq.append({"kind": kind, "function": name, "ts_monotonic": ts})
        if kind == "enter":
            counts[name] += 1
            if stack:
                edges.add((stack[-1], name))
            stack.append(name)
        elif stack and stack[-1] == name:
            stack.pop()
    return {"events": seq, "executed_functions": sorted(counts),
            "call_counts": dict(counts),
            "runtime_edges": sorted(list(e) for e in edges)}

def parse_cpuprofile(evidence_dir):
    profs = sorted(glob.glob(os.path.join(evidence_dir, "*.cpuprofile")))
    if not profs:
        return None
    d = json.load(open(profs[-1]))
    names = collections.Counter()
    for n in d.get("nodes", []):
        fn = n.get("callFrame", {}).get("functionName")
        if fn:
            names[fn] += n.get("hitCount", 0)
    return {"profile": os.path.basename(profs[-1]),
            "executed_functions": sorted(names),
            "hit_counts": dict(names),
            "note": "cpu-prof = sampling; fungsi sangat singkat bisa terlewat"}

def correlate(runtime_funcs, runtime_edges, callgraph_path):
    cg = json.load(open(callgraph_path))
    static_funcs = {n["name"] for n in cg.get("nodes", [])}
    # ground-truth sederhana: {"static_edges": [[a,b],...]}
    if "static_edges" in cg:
        static_edges = {tuple(e) for e in cg["static_edges"]}
        static_funcs |= {x for e in static_edges for x in e}
    else:
        static_edges = {(e["caller_name"].split("::")[-1],
                         e["callee_name"].split("::")[-1])
                        for e in cg.get("edges", [])}
    rt_edges = {tuple(e) for e in runtime_edges}
    return {
        "static_functions": sorted(static_funcs),
        "executed_confirmed": sorted(static_funcs & set(runtime_funcs)),
        "never_executed_candidates": sorted(static_funcs - set(runtime_funcs)),
        "runtime_only_functions": sorted(set(runtime_funcs) - static_funcs),
        "edges_confirmed_runtime": sorted(list(e) for e in static_edges & rt_edges),
        "edges_static_only": sorted(list(e) for e in static_edges - rt_edges),
        "edges_runtime_only": sorted(list(e) for e in rt_edges - static_edges),
    }

def execute(args, use_strace, evidence_dir):
    if args.mode == "run-js":
        binds = [(os.path.abspath(args.target), "/app.js")]
        inner = ["/usr/bin/node", "--cpu-prof", "--cpu-prof-dir=/evidence", "/app.js"]
        inner += args.target_args
    else:
        binds = [(os.path.abspath(args.target), "/target")]
        inner = ["/target"] + args.target_args
    inner = limits_inner(args.cpu, args.mem_mb, inner)
    if use_strace:
        inner = ["/usr/bin/strace", "-f", "-tt",
                 "-e", "trace=openat,read,write,connect,execve,exit_group",
                 "-o", "/evidence/strace.log"] + inner
    return run_sandbox(evidence_dir, binds, inner, args.timeout)

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("mode", choices=["run", "run-js"])
    ap.add_argument("target")
    ap.add_argument("--strace", action="store_true")
    ap.add_argument("--evidence-dir")
    ap.add_argument("--timeout", type=float, default=10)
    ap.add_argument("--cpu", type=int, default=5)
    ap.add_argument("--mem-mb", type=int, default=None,
                    help="default 512 (binary) / 2048 (node V8 butuh AS besar)")
    ap.add_argument("--callgraph")
    ap.add_argument("--benchmark", type=int, default=0,
                    help="N run plain vs strace, ukur overhead median")
    ap.add_argument("--out")
    ap.add_argument("--report")
    argv = sys.argv[1:]
    target_args = []
    if "--" in argv:
        i = argv.index("--")
        target_args, argv = argv[i + 1:], argv[:i]
    args = ap.parse_args(argv)
    args.target_args = target_args
    if args.mem_mb is None:
        args.mem_mb = 2048 if args.mode == "run-js" else 512
    if not os.path.isfile(args.target):
        print(f"ERROR: target tidak ada: {args.target}", file=sys.stderr)
        return 1

    started = datetime.datetime.now(datetime.timezone.utc).isoformat()
    iso = verify_isolation()
    evidence_dir = args.evidence_dir or tempfile.mkdtemp(prefix="rea-evidence-")
    os.makedirs(evidence_dir, exist_ok=True)
    limits = {"timeout_s": args.timeout, "cpu_s": args.cpu,
              "mem_mb": args.mem_mb, "network": "disabled",
              "writable": "/evidence saja"}
    controller = SecurityController().decide(iso, limits)
    result = {"tool": "dynamic.py phase2+architecture",
              "target": os.path.abspath(args.target),
              "mode": args.mode, "started_at_utc": started,
              "isolation": iso, "evidence_dir": evidence_dir,
              "limits": limits, "security_controller": controller}
    if not controller["allowed"]:
        result["verdict"] = ("DIBATALKAN SecurityController "
                             f"{controller['failed_checks']}: static-only")
        print(json.dumps(result, indent=2, ensure_ascii=False))
        return 2

    rc, out, err, secs = execute(args, args.strace, evidence_dir)
    result.update({"exit_code": rc, "stdout": out.strip()[:2000],
                   "stderr": err.strip()[:500], "seconds": secs,
                   "timed_out": err == "TIMEOUT"})
    result["strace"] = parse_strace(os.path.join(evidence_dir, "strace.log")) \
        if args.strace else None
    result["events"] = parse_events(os.path.join(evidence_dir, "events.log"),
                                    args.target if args.mode == "run" else None)
    result["cpuprofile"] = parse_cpuprofile(evidence_dir) \
        if args.mode == "run-js" else None
    runtime_funcs, runtime_edges = [], []
    if result["events"]:
        runtime_funcs = result["events"]["executed_functions"]
        runtime_edges = result["events"]["runtime_edges"]
    elif result["cpuprofile"]:
        runtime_funcs = result["cpuprofile"]["executed_functions"]
    result["executed_functions"] = runtime_funcs
    if args.callgraph:
        result["correlation"] = correlate(runtime_funcs, runtime_edges,
                                          args.callgraph)
    if args.benchmark > 0:
        plain, traced = [], []
        for _ in range(args.benchmark):
            plain.append(execute(args, False, evidence_dir)[3])
            traced.append(execute(args, True, evidence_dir)[3])
        mp, mt = statistics.median(plain), statistics.median(traced)
        result["overhead"] = {"runs": args.benchmark,
                              "plain_median_s": mp, "strace_median_s": mt,
                              "ratio": round(mt / mp, 2) if mp else None}
    result["feedback"] = FeedbackLoop().annotate(result)
    result["claims"] = build_claims(result)
    artifacts = [os.path.join(evidence_dir, n) for n in
                 ("strace.log", "events.log", "out.txt")]
    artifacts += sorted(glob.glob(os.path.join(evidence_dir, "*.cpuprofile")))
    result["evidence_store"] = EvidenceStore(
        os.path.join(evidence_dir, "store")).put_run(result, artifacts)
    result["verdict"] = "SELESAI" if rc == 0 else f"exit={rc}"
    result["cleanup"] = ("tmpfs sandbox hilang otomatis; evidence_dir "
                         "dipertahankan sebagai bukti")
    text = json.dumps(result, indent=2, ensure_ascii=False)
    if args.report:
        report = make_report(result)
        validation = ReportValidator().validate(
            report, result["evidence_store"]["store_dir"],
            result["evidence_store"]["run_id"])
        result["report_validation"] = validation
        text = json.dumps(result, indent=2, ensure_ascii=False)
        if validation["verdict"] == "LULUS":
            open(args.report, "w").write(report)
        else:  # Verified Report ditolak validator: simpan sebagai rejected
            open(args.report + ".rejected.md", "w").write(report)
    if args.out:
        open(args.out, "w").write(text + "\n")
    print(text)
    if args.report and result["report_validation"]["verdict"] != "LULUS":
        return 3
    return 0 if rc == 0 else 1

def make_report(r):
    lines = [
        "# Laporan Gabungan Static + Dynamic Analysis (Verified Report)", "",
        f"- Target: `{os.path.basename(r['target'])}` mode {r['mode']}",
        f"- Waktu: {r['started_at_utc']} UTC, durasi {r.get('seconds')} dtk, "
        f"exit {r.get('exit_code')}",
        f"- Evidence Store run_id: {r['evidence_store']['run_id']} "
        f"(manifest {r['evidence_store']['manifest']})",
        f"- SecurityController: {r['security_controller']['decision']} "
        f"cek {r['security_controller']['checks']}",
        f"- Batas: timeout {r['limits']['timeout_s']}s CPU {r['limits']['cpu_s']}s "
        f"RAM {r['limits']['mem_mb']}MB jaringan mati, writable /evidence saja",
        "", "## PASTI (bukti runtime, rujukan Evidence Store)", "",
    ]
    lines += [f"- [{c['id']}] {c['text']}" for c in r.get("claims", [])]
    fb = r.get("feedback") or {}
    if fb:
        lines += ["", "## Feedback Loop ke Static Analysis", "",
                  f"- Anotasi: {fb['annotations']}",
                  f"- Tindak lanjut terarah: {fb['followups'] or 'tidak ada'}"]
    lines += ["", "## DUGAAN", "",
              "- Fungsi statis tanpa bukti runtime mungkin dead code atau "
              "jalur lain yang tidak terpicu input ini.",
              "", "## BELUM DIKONFIRMASI", "",
              "- Perilaku pada input/jalur lain; strace tidak membuktikan "
              "logika internal fungsi; cpu-prof sampling bisa melewatkan "
              "fungsi sangat singkat.", ""]
    return "\n".join(lines)

if __name__ == "__main__":
    sys.exit(main())
