#!/usr/bin/env python3
"""proctree.py — REA Phase 4: process tree & cross-process intelligence.

Menjalankan target HANYA di sandbox terverifikasi yang sama dengan
dynamic.py (SecurityController gerbang, network mati, writable
/evidence saja, prlimit+timeout), di bawah strace -f:

1. Process tree: fork/vfork/clone/clone3/execve/exit/wait dikorelasikan
   parent-child per pid (termasuk baris unfinished/resumed strace).
2. Data flow antarproses: pipe/pipe2/socketpair + dup + warisan fd
   saat clone dilacak; write token di satu pid yang dibaca pid lain
   lewat pipe yang sama = aliran terbukti. File: write path di satu
   pid, read path sama di pid lain.
3. Mode --lean: strace seccomp-bpf %process,%file,%network (overhead
   rendah Phase 3 dipertahankan; tanpa read/write, aliran data tidak
   diklaim). --benchmark N: plain vs tree vs lean, median.

strace mengamati syscall, bukan logika internal fungsi; korelasi
fungsi per pid ada di native.py (tracer ptrace mengikuti fork/clone).

Pakai:
  python3 muse/proctree.py run <binary> [--lean] [--benchmark N]
      [--evidence-dir DIR] [--timeout 15] [--out f.json] [-- args...]
"""
import argparse, collections, datetime, json, os, re, statistics
import subprocess, sys, tempfile
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from architecture import EvidenceStore, FeedbackLoop, SecurityController, build_claims
from dynamic import limits_inner, run_sandbox, verify_isolation

TRACE_FULL = ("clone,clone3,fork,vfork,execve,execveat,exit,exit_group,"
              "wait4,waitid,pipe,pipe2,socketpair,dup,dup2,dup3,read,write,"
              "openat,close,connect")
CLONE_CALLS = {"clone", "clone3", "fork", "vfork"}

def parse_strace_tree(path):
    """Parse strace -f -tt menjadi tree + aliran antarproses."""
    nodes = {}          # pid -> node
    order = []
    events = []
    unfinished = {}     # (pid, call) -> args awal
    fd_map = {}         # pid -> {fd: ("pipe", pipe_id, "r"/"w") | ("file", path)}
    pipe_seq = [0]
    writes = []         # (pipe_id|path, pid, data, ts)
    flows = []
    syscalls = collections.Counter()

    def node(pid, ppid=None):
        if pid not in nodes:
            nodes[pid] = {"pid": pid, "ppid": ppid, "image": None,
                          "exit_code": None, "children": [], "events": []}
            order.append(pid)
            fd_map.setdefault(pid, {})
        if ppid is not None and nodes[pid]["ppid"] is None:
            nodes[pid]["ppid"] = ppid
        return nodes[pid]

    def record(pid, ts, kind, detail):
        ev = {"pid": pid, "ts": ts, "kind": kind, "detail": detail}
        events.append(ev)
        node(pid)["events"].append(ev)

    if not os.path.exists(path):
        return None
    for raw in open(path, errors="replace"):
        line = raw.rstrip("\n")
        m = re.match(r"(\d+) (\d\d:\d\d:\d\d\.\d+) (.*)$", line)
        if not m:
            continue
        pid, ts, rest = int(m.group(1)), m.group(2), m.group(3)
        node(pid)
        if rest.startswith("+++ exited with "):
            code = int(re.search(r"exited with (\d+)", rest).group(1))
            nodes[pid]["exit_code"] = code
            record(pid, ts, "exit", {"exit_code": code})
            continue
        if rest.startswith("+++ killed by "):
            sig = rest.split()[3] if len(rest.split()) > 3 else "?"
            nodes[pid]["exit_code"] = f"killed:{sig}"
            record(pid, ts, "killed", {"signal": sig})
            continue
        if rest.startswith("--- "):
            continue  # sinyal diterima, bukan event tree
        um = re.match(r"(\w+)\((.*) <unfinished \.\.\.>$", rest)
        if um:
            unfinished[(pid, um.group(1))] = um.group(2)
            continue
        rm = re.match(r"<\.\.\. (\w+) resumed>(.*)$", rest)
        if rm:
            call = rm.group(1)
            rest = f"{call}({unfinished.pop((pid, call), '')}{rm.group(2)}"
        cm = re.match(r"(\w+)\((.*)\)\s+=\s+(-?\d+|\?)(?:\s.*)?$", rest)
        if not cm:
            continue
        call, args, ret = cm.group(1), cm.group(2), cm.group(3)
        syscalls[call] += 1
        ret_i = int(ret) if ret.lstrip("-").isdigit() else None

        if call in CLONE_CALLS and ret_i and ret_i > 0:
            child = node(ret_i, ppid=pid)
            if ret_i not in nodes[pid]["children"]:
                nodes[pid]["children"].append(ret_i)
            fd_map[ret_i] = dict(fd_map.get(pid, {}))  # warisan fd
            record(pid, ts, call, {"child_pid": ret_i})
            record(ret_i, ts, "spawned", {"ppid": pid, "via": call})
        elif call in ("execve", "execveat") and ret_i == 0:
            pm = re.search(r'"([^"]+)"', args)
            image = pm.group(1) if pm else None
            nodes[pid]["image"] = image
            record(pid, ts, "exec", {"image": image})
        elif call in ("exit", "exit_group"):
            code = int(args.split(",")[0]) if args.split(",")[0].strip().lstrip("-").isdigit() else None
            if nodes[pid]["exit_code"] is None:
                nodes[pid]["exit_code"] = code
            record(pid, ts, "exit", {"exit_code": code})
        elif call in ("pipe", "pipe2", "socketpair") and ret_i == 0:
            fm = re.search(r"\[(\d+), (\d+)\]", args)
            if fm:
                pipe_seq[0] += 1
                pid_pipe = f"pipe-{pipe_seq[0]}"
                fd_map[pid][int(fm.group(1))] = ("pipe", pid_pipe, "r")
                fd_map[pid][int(fm.group(2))] = ("pipe", pid_pipe, "w")
                record(pid, ts, call, {"pipe": pid_pipe,
                                       "read_fd": int(fm.group(1)),
                                       "write_fd": int(fm.group(2))})
        elif call == "openat" and ret_i is not None and ret_i >= 0:
            pm = re.search(r'"([^"]+)"', args)
            if pm:
                fd_map[pid][ret_i] = ("file", pm.group(1), "rw")
        elif call in ("dup", "dup2", "dup3") and ret_i is not None and ret_i >= 0:
            old = args.split(",")[0].strip()
            if old.isdigit() and int(old) in fd_map.get(pid, {}):
                fd_map[pid][ret_i] = fd_map[pid][int(old)]
        elif call == "close" and ret_i == 0:
            fd = args.split(",")[0].strip()
            if fd.isdigit():
                fd_map.get(pid, {}).pop(int(fd), None)
        elif call in ("read", "write") and ret_i and ret_i > 0:
            fm = re.match(r'(\d+), "((?:[^"\\]|\\.)*)"', args)
            if not fm:
                continue
            fd, data = int(fm.group(1)), fm.group(2)
            chan = fd_map.get(pid, {}).get(fd)
            if not chan:
                continue
            key = (chan[0], chan[1])
            if call == "write":
                writes.append({"key": key, "pid": pid, "data": data,
                               "bytes": ret_i, "ts": ts})
            else:
                for wr in writes:
                    if (wr["key"] == key and wr["pid"] != pid
                            and data and (data in wr["data"]
                                          or wr["data"] in data)):
                        flows.append({
                            "from_pid": wr["pid"], "to_pid": pid,
                            "via": f"{chan[0]}:{chan[1]}",
                            "bytes": ret_i, "data_preview": data[:64],
                            "write_ts": wr["ts"], "read_ts": ts})
                        break
        elif call == "connect":
            record(pid, ts, "connect", {"args": args[:120], "ret": ret})
        elif call in ("wait4", "waitid") and ret_i and ret_i > 0:
            record(pid, ts, "wait", {"child_pid": ret_i})

    roots = [p for p in order if nodes[p]["ppid"] is None]
    return {"nodes": [nodes[p] for p in order], "roots": roots,
            "events": events, "cross_process_flows": flows,
            "syscalls": dict(syscalls.most_common()),
            "process_count": len(order),
            "note": "strace = observasi syscall; tree dari clone/exec/exit, "
                    "aliran dari pipe/file yang sama antar pid"}

def execute(args, evidence_dir, mode):
    binds = [(os.path.abspath(args.target), "/target")]
    if mode == "plain":
        inner = ["/target"] + args.target_args
    else:
        filt = (["--seccomp-bpf", "-e", "trace=%process,%file,%network"]
                if mode == "lean" else ["-e", f"trace={TRACE_FULL}"])
        inner = ["/usr/bin/strace", "-f", "-tt", "-qq", "-s", "256"] + filt + \
                ["-o", "/evidence/strace.log", "/target"] + args.target_args
    inner = limits_inner(args.cpu, args.mem_mb, inner)
    return run_sandbox(evidence_dir, binds, inner, args.timeout)

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("mode", choices=["run"])
    ap.add_argument("target")
    ap.add_argument("--lean", action="store_true",
                    help="strace seccomp-bpf lean (tanpa read/write)")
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
    if not os.path.isfile(args.target):
        print(f"ERROR: target tidak ada: {args.target}", file=sys.stderr)
        return 1
    started = datetime.datetime.now(datetime.timezone.utc).isoformat()
    evidence_dir = args.evidence_dir or tempfile.mkdtemp(prefix="rea-proctree-")
    os.makedirs(evidence_dir, exist_ok=True)
    iso = verify_isolation()
    limits = {"timeout_s": args.timeout, "cpu_s": args.cpu,
              "mem_mb": args.mem_mb, "network": "disabled",
              "writable": "/evidence saja"}
    controller = SecurityController().decide(iso, limits)
    result = {"tool": "proctree.py phase4",
              "target": os.path.abspath(args.target),
              "started_at_utc": started, "isolation": iso,
              "evidence_dir": evidence_dir, "limits": limits,
              "security_controller": controller,
              "mode": "lean" if args.lean else "tree+dataflow"}
    if not controller["allowed"]:
        result["verdict"] = (f"DIBATALKAN SecurityController "
                             f"{controller['failed_checks']}: static-only")
        print(json.dumps(result, indent=2, ensure_ascii=False))
        return 2
    rc, out, err, secs = execute(args, evidence_dir,
                                 "lean" if args.lean else "tree")
    tree = parse_strace_tree(os.path.join(evidence_dir, "strace.log"))
    result.update({"exit_code": rc, "seconds": secs,
                   "timed_out": err == "TIMEOUT",
                   "stdout": out.strip()[:1000],
                   "stderr": err.strip()[:500], "process_tree": tree})
    if args.benchmark > 0:
        bench = {}
        for mode in ("plain", "tree", "lean"):
            times = [execute(args, evidence_dir, mode)[3]
                     for _ in range(args.benchmark)]
            bench[mode] = {"median_s": statistics.median(times),
                           "runs": times}
        plain = bench["plain"]["median_s"]
        for mode in bench:
            bench[mode]["ratio_vs_plain"] = (
                round(bench[mode]["median_s"] / plain, 2) if plain else None)
        result["overhead"] = bench
    result["feedback"] = FeedbackLoop().annotate(result)
    result["claims"] = build_claims(result)
    if tree:
        result["claims"].append({
            "id": f"ev-{len(result['claims']) + 1:03d}",
            "text": f"Process tree {tree['process_count']} proses, "
                    f"aliran antarproses {len(tree['cross_process_flows'])}: "
                    f"{tree['cross_process_flows']}",
            "evidence": ["strace.log"]})
    artifacts = [os.path.join(evidence_dir, n)
                 for n in ("strace.log", "child-out.txt", "out.txt")]
    result["evidence_store"] = EvidenceStore(
        os.path.join(evidence_dir, "store")).put_run(result, artifacts)
    result["verdict"] = "SELESAI" if rc == 0 else f"exit={rc}"
    text = json.dumps(result, indent=2, ensure_ascii=False)
    if args.out:
        open(args.out, "w").write(text + "\n")
    print(text)
    return 0 if rc == 0 else 1

if __name__ == "__main__":
    sys.exit(main())
