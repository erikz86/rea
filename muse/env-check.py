#!/usr/bin/env python3
"""env-check.py — Pemeriksaan environment REA otomatis, output JSON.

Cek: REA CLI, JDK (wajib 25+), Ghidra, Python, gcc, bwrap (sandbox),
CPU/RAM/disk. Tidak mengubah apa pun, tidak mencetak nilai environment
selain path tool yang memang dicari. Kode keluar 0 bila semua wajib OK,
1 bila ada yang wajib gagal (JSON tetap dicetak).

Pakai: python3 muse/env-check.py [--out file.json]
"""
import argparse, json, os, shutil, subprocess, sys

def run(cmd, env=None):
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=30, env=env)
        return (p.stdout + p.stderr).strip().splitlines()
    except Exception as e:
        return [f"ERROR: {e}"]

def find_java():
    cands = []
    if os.environ.get("JAVA_HOME"):
        cands.append(os.path.join(os.environ["JAVA_HOME"], "bin", "java"))
    cands.append(os.path.expanduser("~/workspace/tools/jdk-25/bin/java"))
    w = shutil.which("java")
    if w:
        cands.append(w)
    for c in cands:
        if os.path.isfile(c) and os.access(c, os.X_OK):
            lines = run([c, "-version"])
            ver = lines[0] if lines else ""
            major = None
            for tok in ver.replace('"', " ").split():
                if tok[0].isdigit():
                    major = int(tok.split(".")[0]); break
            return {"path": c, "version_line": ver, "major": major,
                    "ok": bool(major and major >= 25)}
    return {"path": None, "version_line": None, "major": None, "ok": False}

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--out")
    args = ap.parse_args()
    rea = shutil.which("rea") or os.path.expanduser("~/.npm-global/bin/rea")
    rea_ok = os.path.isfile(rea)
    ghidra = os.environ.get("GHIDRA_INSTALL_DIR") or os.path.expanduser(
        "~/workspace/tools/ghidra_12.2_PUBLIC")
    ghidra_ok = os.path.isfile(os.path.join(ghidra, "support", "analyzeHeadless"))
    java = find_java()
    st = os.statvfs(os.path.expanduser("~"))
    mem_kb = {}
    try:
        for line in open("/proc/meminfo"):
            k, v = line.split(":", 1)
            mem_kb[k] = int(v.split()[0])
    except OSError:
        pass
    checks = {
        "rea_cli": {"path": rea if rea_ok else None,
                    "version": run([rea, "--version"])[0] if rea_ok else None,
                    "ok": rea_ok, "required": True},
        "jdk25": {**java, "required": True,
                  "note": "JDK 21 ditolak provider Ghidra; wajib 25+"},
        "ghidra": {"path": ghidra if ghidra_ok else None, "ok": ghidra_ok,
                   "required": True},
        "python3": {"version": sys.version.split()[0], "ok": True, "required": True},
        "gcc": {"path": shutil.which("gcc"), "ok": bool(shutil.which("gcc")),
                "required": False, "note": "untuk smoke test buatan sendiri"},
        "bwrap_sandbox": {"path": shutil.which("bwrap"),
                          "ok": bool(shutil.which("bwrap")), "required": False,
                          "note": "dynamic analysis terisolasi; lihat SANDBOX-DYNAMIC.md"},
    }
    result = {
        "checks": checks,
        "resources": {
            "cpu_count": os.cpu_count(),
            "ram_total_mb": round(mem_kb.get("MemTotal", 0) / 1024),
            "ram_available_mb": round(mem_kb.get("MemAvailable", 0) / 1024),
            "disk_free_gb": round(st.f_bavail * st.f_frsize / 1e9, 1),
        },
        "verdict": "SIAP" if all(c["ok"] for c in checks.values() if c["required"])
                   else "BELUM SIAP",
    }
    out = json.dumps(result, indent=2, ensure_ascii=False)
    if args.out:
        open(args.out, "w").write(out + "\n")
    print(out)
    return 0 if result["verdict"] == "SIAP" else 1

if __name__ == "__main__":
    sys.exit(main())
