#!/usr/bin/env python3
"""architecture.py — Empat komponen arsitektur flowchart REA (16 Des 2026).

Target -> Static Analysis -> Sandbox Runner/Security Controller ->
Execution Monitor -> strace + Runtime Trace -> Behavior Analyzer ->
Function & API Correlation -> Data Flow Analysis -> Evidence Store ->
Report Validator -> Verified Report. Feedback loop Correlation/DataFlow
-> Static Analysis.

Komponen di modul ini (fondasi Phase 1+2 tidak diubah):
1. SecurityController — satu gerbang keputusan sebelum eksekusi target:
   probe isolasi, jaringan mati, writable hanya /evidence, batas
   resource. Gagal -> mode static-only, target TIDAK dijalankan.
2. EvidenceStore — bukti terstruktur per run: hash target, timestamp,
   pid, artefak trace (disalin + sha256), korelasi, keputusan
   controller, klaim. run_id deterministik dari isi semantik run
   (tanpa timestamp/pid) sehingga reproducible. Secret diredaksi.
3. FeedbackLoop — anotasi balik ke static: fungsi terkonfirmasi jalan,
   kandidat dead, runtime-only, endpoint terpicu/tak teramati, sink
   taint terkonfirmasi + tindak lanjut analisis terarah.
4. ReportValidator — laporan hanya lulus bila Evidence Store lengkap
   dan setiap klaim PASTI merujuk bukti [ev-NNN] yang ada di store.
   Klaim PASTI tanpa rujukan bukti ditolak.

Pakai:
  python3 muse/architecture.py controller --isolation-json '{"passed":false}'
  python3 muse/architecture.py feedback <evidence.json> [--apimap a.json]
      [--dataflow d.json]
  python3 muse/architecture.py verify-store <store_dir>
  python3 muse/architecture.py validate --report laporan.md --store DIR
"""
import argparse, hashlib, json, os, re, shutil, sys

SECRET_KEY = re.compile(r"(?i)(token|secret|password|passwd|api[_-]?key|"
                        r"private[_-]?key|credential|authorization)")
SECRET_VALUE = re.compile(r"(sk-[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{16,}|"
                          r"-----BEGIN [A-Z ]*PRIVATE KEY-----)")

def redact(obj):
    """Redaksi rekursif: kunci sensitif dan nilai berpola secret."""
    if isinstance(obj, dict):
        return {k: ("[REDACTED]" if SECRET_KEY.search(str(k)) else redact(v))
                for k, v in obj.items()}
    if isinstance(obj, list):
        return [redact(v) for v in obj]
    if isinstance(obj, str) and SECRET_VALUE.search(obj):
        return SECRET_VALUE.sub("[REDACTED]", obj)
    return obj

def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()

def canonical(obj):
    return json.dumps(obj, sort_keys=True, ensure_ascii=False,
                      separators=(",", ":"))

# ---------------------------------------------------------------- controller
class SecurityController:
    """Satu gerbang keputusan sebelum target dijalankan di sandbox."""

    def decide(self, isolation, limits):
        checks = {
            "isolation_probe_passed": bool(isolation.get("passed")),
            "network_disabled": limits.get("network") == "disabled",
            "writable_evidence_only":
                str(limits.get("writable", "")).startswith("/evidence"),
            "timeout_bounded": 0 < float(limits.get("timeout_s", 0)) <= 120,
            "cpu_bounded": 0 < int(limits.get("cpu_s", 0)) <= 60,
            "memory_bounded": 0 < int(limits.get("mem_mb", 0)) <= 8192,
        }
        allowed = all(checks.values())
        reasons = [k for k, v in checks.items() if not v]
        return {
            "component": "SecurityController",
            "decision": "ALLOW_DYNAMIC" if allowed else "STATIC_ONLY",
            "allowed": allowed,
            "checks": checks,
            "failed_checks": reasons,
            "isolation": isolation,
            "limits": limits,
            "rule": "gagal satu cek = target tidak dijalankan, "
                    "kembali static analysis",
        }

# -------------------------------------------------------------- evidence store
class EvidenceStore:
    """Penyimpanan bukti per run di <root>/<run_id>/manifest.json."""

    REQUIRED = ("run_id", "target_sha256", "started_at_utc",
                "security_controller", "claims", "artifacts")

    def __init__(self, root):
        self.root = root

    def put_run(self, result, artifact_paths):
        semantic = {
            "target_sha256": sha256_file(result["target"]),
            "mode": result.get("mode"),
            "executed_functions": result.get("executed_functions", []),
            "correlation": result.get("correlation"),
            "feedback": result.get("feedback"),
            "exit_code": result.get("exit_code"),
        }
        run_id = "run-" + hashlib.sha256(
            canonical(semantic).encode()).hexdigest()[:16]
        run_dir = os.path.join(self.root, run_id)
        os.makedirs(run_dir, exist_ok=True)
        artifacts = []
        for path in artifact_paths:
            if path and os.path.isfile(path):
                dst = os.path.join(run_dir, os.path.basename(path))
                if os.path.abspath(path) != os.path.abspath(dst):
                    shutil.copyfile(path, dst)
                artifacts.append({"name": os.path.basename(path),
                                  "sha256": sha256_file(dst),
                                  "bytes": os.path.getsize(dst)})
        pids = sorted({p for p in
                       (result.get("strace") or {}).get("pids", [])})
        manifest = redact({
            "run_id": run_id,
            "target": os.path.basename(result["target"]),
            "target_sha256": semantic["target_sha256"],
            "mode": result.get("mode"),
            "started_at_utc": result.get("started_at_utc"),
            "pids": pids,
            "exit_code": result.get("exit_code"),
            "seconds": result.get("seconds"),
            "security_controller": result.get("security_controller"),
            "executed_functions": result.get("executed_functions", []),
            "correlation": result.get("correlation"),
            "feedback": result.get("feedback"),
            "claims": result.get("claims", []),
            "artifacts": artifacts,
            "reproducibility": "run_id dari hash isi semantik run "
                               "(target+mode+hasil), tanpa timestamp/pid",
        })
        with open(os.path.join(run_dir, "manifest.json"), "w") as f:
            f.write(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n")
        return {"run_id": run_id, "store_dir": self.root,
                "manifest": os.path.join(run_dir, "manifest.json")}

    def load(self, run_id=None):
        if run_id:
            path = os.path.join(self.root, run_id, "manifest.json")
        else:  # satu-satunya / terbaru menurut nama run dir
            dirs = sorted(d for d in os.listdir(self.root)
                          if os.path.isfile(os.path.join(
                              self.root, d, "manifest.json")))
            if not dirs:
                raise FileNotFoundError(f"store kosong: {self.root}")
            path = os.path.join(self.root, dirs[-1], "manifest.json")
        return json.load(open(path)), os.path.dirname(path)

    def verify(self, run_id=None):
        manifest, run_dir = self.load(run_id)
        errors = [f"field wajib hilang: {k}" for k in self.REQUIRED
                  if manifest.get(k) in (None, "", []) and k != "claims"]
        if not manifest.get("security_controller", {}).get("decision"):
            errors.append("keputusan SecurityController tidak tercatat")
        for art in manifest.get("artifacts", []):
            path = os.path.join(run_dir, art["name"])
            if not os.path.isfile(path):
                errors.append(f"artefak hilang: {art['name']}")
            elif sha256_file(path) != art["sha256"]:
                errors.append(f"hash artefak berubah: {art['name']}")
        claim_ids = [c.get("id") for c in manifest.get("claims", [])]
        if len(claim_ids) != len(set(claim_ids)):
            errors.append("id klaim duplikat")
        return {"run_id": manifest.get("run_id"),
                "target_sha256": manifest.get("target_sha256"),
                "artifacts": len(manifest.get("artifacts", [])),
                "claims": claim_ids,
                "errors": errors,
                "verdict": "LULUS" if not errors else "GAGAL"}

# ---------------------------------------------------------------- feedback
class FeedbackLoop:
    """Anotasi balik Correlation/DataFlow -> Static Analysis."""

    def annotate(self, result, apimap=None, dataflow=None):
        corr = result.get("correlation") or {}
        executed = set(result.get("executed_functions", []))
        confirmed = corr.get("executed_confirmed", sorted(executed))
        dead = corr.get("never_executed_candidates", [])
        runtime_only = corr.get("runtime_only_functions", [])
        annotations = (
            [{"function": f, "annotation": "confirmed_executed",
              "source": "runtime trace"} for f in confirmed] +
            [{"function": f, "annotation": "dead_candidate",
              "source": "statis ada, runtime tidak teramati"} for f in dead] +
            [{"function": f, "annotation": "runtime_only",
              "source": "runtime ada, statis tidak"} for f in runtime_only])
        endpoints = []
        for ep in (apimap or {}).get("endpoints", []):
            fn = ep.get("nearest_function") or ep.get("function")
            endpoints.append({
                "endpoint": ep.get("endpoint") or ep.get("path"),
                "nearest_function": fn,
                "annotation": "triggered" if fn in executed
                              else "not_observed"})
        sinks = [{"sink": s["sink"], "scope": s.get("scope"),
                  "annotation": "tainted_sink_confirmed_static",
                  "origin": s.get("origin")}
                 for s in (dataflow or {}).get("tainted_sinks", [])]
        followups = []
        if dead:
            followups.append("static: verifikasi dead_candidate "
                             f"{dead} (dead code vs jalur tak terpicu)")
        if runtime_only:
            followups.append("static: tambahkan runtime_only "
                             f"{runtime_only} ke inventaris fungsi")
        if corr.get("edges_static_only"):
            followups.append("dynamic terarah: picu edge statis-saja "
                             f"{corr['edges_static_only']} dengan input lain")
        if endpoints and any(e["annotation"] == "not_observed"
                             for e in endpoints):
            followups.append("dynamic terarah: endpoint not_observed "
                             "perlu input/jalur pemicu")
        return {"component": "FeedbackLoop",
                "annotations": annotations,
                "confirmed_executed": confirmed,
                "dead_candidates": dead,
                "runtime_only": runtime_only,
                "endpoints": endpoints,
                "tainted_sinks": sinks,
                "followups": followups}

# ---------------------------------------------------------------- validator
class ReportValidator:
    """Verified Report hanya bila store lengkap + klaim PASTI berbukti."""

    def validate(self, report_text, store_root, run_id=None):
        errors = []
        try:
            store = EvidenceStore(store_root)
            manifest, _ = store.load(run_id)
            check = store.verify(manifest["run_id"])
            errors += [f"evidence store: {e}" for e in check["errors"]]
        except Exception as e:  # store tidak ada/kosong = laporan ditolak
            return {"verdict": "GAGAL",
                    "errors": [f"evidence store tidak lengkap: {e}"]}
        claim_ids = {c["id"] for c in manifest.get("claims", [])}
        if not claim_ids:
            errors.append("evidence store tanpa klaim terdaftar")
        for label in ("PASTI", "DUGAAN", "BELUM DIKONFIRMASI"):
            if label not in report_text:
                errors.append(f"klasifikasi hilang: {label}")
        if manifest["run_id"] not in report_text:
            errors.append("laporan tidak merujuk run_id evidence store")
        pasti = re.split(r"(?m)^#{1,3} .*PASTI.*$", report_text)
        pasti_block = pasti[1].split("\n#")[0] if len(pasti) > 1 else ""
        bullets = [ln.strip() for ln in pasti_block.splitlines()
                   if ln.strip().startswith(("-", "*"))]
        if not bullets:
            errors.append("tidak ada klaim PASTI berbentuk bullet")
        for b in bullets:
            refs = re.findall(r"\[(ev-\d+)\]", b)
            if not refs:
                errors.append(f"klaim PASTI tanpa rujukan bukti: {b[:80]}")
            elif not set(refs) <= claim_ids:
                errors.append(f"rujukan bukti tidak ada di store: {refs}")
        if SECRET_VALUE.search(report_text):
            errors.append("pola secret tertulis di laporan")
        return {"verdict": "LULUS" if not errors else "GAGAL",
                "run_id": manifest["run_id"],
                "claims_in_store": sorted(claim_ids),
                "pasti_bullets": len(bullets),
                "errors": errors}

def build_claims(result):
    """Klaim PASTI terdaftar, tiap klaim menunjuk artefak buktinya."""
    claims = []
    def add(text, evidence):
        claims.append({"id": f"ev-{len(claims) + 1:03d}",
                       "text": text, "evidence": evidence})
    iso = result.get("isolation", {})
    add(f"Isolasi sandbox {'LULUS' if iso.get('passed') else 'GAGAL'}: "
        f"{iso.get('probe_output', '').replace(chr(10), ' ')}",
        ["security_controller"])
    if result.get("executed_functions"):
        add("Fungsi benar-benar berjalan: " +
            ", ".join(result["executed_functions"]),
            ["events.log", "cpuprofile"])
    if result.get("strace"):
        st = result["strace"]
        add(f"Syscall teramati pid {st['pids']} "
            f"{st['first_ts']}..{st['last_ts']}: {st['syscalls']}",
            ["strace.log"])
        add(f"File dibuka OK: {st['files_opened_ok']}; percobaan "
            f"connect: {st['connect_attempts'] or 'tidak ada'}",
            ["strace.log"])
    corr = result.get("correlation") or {}
    if corr:
        add(f"Edge terkonfirmasi runtime: "
            f"{corr['edges_confirmed_runtime']}", ["correlation"])
        add(f"Kandidat tak pernah jalan: "
            f"{corr['never_executed_candidates']}", ["correlation"])
    if result.get("overhead"):
        add(f"Overhead strace: {result['overhead']}", ["benchmark"])
    return claims

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("controller")
    c.add_argument("--isolation-json", required=True)
    c.add_argument("--network", default="disabled")
    c.add_argument("--writable", default="/evidence saja")
    c.add_argument("--timeout", type=float, default=10)
    c.add_argument("--cpu", type=int, default=5)
    c.add_argument("--mem-mb", type=int, default=512)
    f = sub.add_parser("feedback")
    f.add_argument("evidence")
    f.add_argument("--apimap")
    f.add_argument("--dataflow")
    v = sub.add_parser("verify-store")
    v.add_argument("store")
    v.add_argument("--run-id")
    r = sub.add_parser("validate")
    r.add_argument("--report", required=True)
    r.add_argument("--store", required=True)
    r.add_argument("--run-id")
    args = ap.parse_args()

    if args.cmd == "controller":
        out = SecurityController().decide(
            json.loads(args.isolation_json),
            {"network": args.network, "writable": args.writable,
             "timeout_s": args.timeout, "cpu_s": args.cpu,
             "mem_mb": args.mem_mb})
        print(json.dumps(out, indent=2, ensure_ascii=False))
        return 0 if out["allowed"] else 2
    if args.cmd == "feedback":
        result = json.load(open(args.evidence))
        apimap = json.load(open(args.apimap)) if args.apimap else None
        dataflow = json.load(open(args.dataflow)) if args.dataflow else None
        print(json.dumps(FeedbackLoop().annotate(result, apimap, dataflow),
                         indent=2, ensure_ascii=False))
        return 0
    if args.cmd == "verify-store":
        out = EvidenceStore(args.store).verify(args.run_id)
        print(json.dumps(out, indent=2, ensure_ascii=False))
        return 0 if out["verdict"] == "LULUS" else 1
    if args.cmd == "validate":
        out = ReportValidator().validate(
            open(args.report).read(), args.store, args.run_id)
        print(json.dumps(out, indent=2, ensure_ascii=False))
        return 0 if out["verdict"] == "LULUS" else 1

if __name__ == "__main__":
    sys.exit(main())
