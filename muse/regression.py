#!/usr/bin/env python3
"""regression.py — Suite regresi + benchmark lapisan muse REA.

Semua target buatan sendiri. Mengukur: env-check, bundle-scan FP/FN
terhadap ground truth yang dibuat, semantic apimap + callgraph,
validate-report, isolasi sandbox bwrap (tanpa jaringan, tanpa home),
dan (kecuali --skip-binary) analyze-safe.sh pada binary stripped
buatan sendiri. Output JSON: tiap tes pass/fail + detik.

Pakai: python3 muse/regression.py [--skip-binary] [--out f.json]
Kode keluar 0 bila semua tes lulus.
"""
import argparse, json, os, subprocess, sys, tempfile, time

HERE = os.path.dirname(os.path.abspath(__file__))
PY = sys.executable

def timed(cmd, timeout=600, env=None):
    t0 = time.time()
    try:
        p = subprocess.run(cmd, capture_output=True, text=True,
                           timeout=timeout, env=env)
        return p.returncode, p.stdout, p.stderr, round(time.time() - t0, 2)
    except subprocess.TimeoutExpired:
        return -1, "", "TIMEOUT", round(time.time() - t0, 2)

def make_bundle(path, n=50):
    parts = []
    for i in range(n):
        parts.append(
            f'const load{i}=async()=>{{const r=await fetch("/api/items/{i}");'
            f'return r.json()}};')
    # pengecoh: bukan endpoint, bukan fetch
    parts.append('const s="/apiary/not-endpoint";const t="fetching data";')
    open(path, "w").write("".join(parts))
    return {"api_paths": n, "fetch_calls": n, "function_defs": 0, "arrow_defs": n}

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--skip-binary", action="store_true")
    ap.add_argument("--out")
    args = ap.parse_args()
    tests = []
    def record(name, ok, secs, detail):
        tests.append({"test": name, "pass": bool(ok), "seconds": secs,
                      "detail": detail})

    with tempfile.TemporaryDirectory(prefix="rea-regression-") as td:
        rc, out, _, s = timed([PY, f"{HERE}/env-check.py"])
        try:
            env = json.loads(out)
            record("env-check", rc == 0 and env["verdict"] == "SIAP", s,
                   env["verdict"])
        except Exception:
            record("env-check", False, s, out[:200])

        bundle = os.path.join(td, "bundle.js")
        truth = make_bundle(bundle)
        rc, out, _, s = timed([PY, f"{HERE}/bundle-scan.py", bundle])
        scan = json.loads(out)
        fp = fn = 0
        for k, want in truth.items():
            got = scan["findings"][k]["total"]
            fp += max(0, got - want); fn += max(0, want - got)
        record("bundle-scan FP/FN", fp == 0 and fn == 0, s,
               f"ground_truth={truth} FP={fp} FN={fn} bytes={scan['bytes']}")

        rc, out, _, s = timed([PY, f"{HERE}/semantic.py", "apimap", bundle])
        am = json.loads(out)
        ok = (am["endpoints_unique"] == truth["api_paths"] and
              all(e["caller_api"] == "fetch" for e in am["endpoints"]))
        record("semantic apimap", ok, s,
               f"unique={am['endpoints_unique']} caller=fetch semua")

        logs = sorted(os.listdir(f"{HERE}/logs")) if os.path.isdir(f"{HERE}/logs") else []
        cg_dir = None
        for lg in reversed(logs):
            cand = f"{HERE}/logs/{lg}/decompiled/functions"
            if os.path.isdir(cand):
                cg_dir = cand; break
        if cg_dir:
            rc, out, _, s = timed([PY, f"{HERE}/semantic.py", "callgraph", cg_dir])
            cg = json.loads(out)
            record("semantic callgraph", cg["stats"]["functions"] > 0, s,
                   f"functions={cg['stats']['functions']} edges={cg['stats']['edges']}")
        else:
            record("semantic callgraph", False, 0, "tidak ada logs decompiled")

        rc, out, _, s = timed(["bash", f"{HERE}/validate-report.sh",
                               f"{HERE}/LAPORAN-template.md"])
        record("validate-report template", rc == 0, s,
               out.strip().splitlines()[-1] if out.strip() else "")

        # Sandbox: binary buatan sendiri di bwrap, tanpa jaringan, home kosong.
        src = os.path.join(td, "probe.c")
        open(src, "w").write(
            '#include <stdio.h>\n#include <stdlib.h>\n#include <unistd.h>\n'
            '#include <sys/socket.h>\n#include <netinet/in.h>\n'
            '#include <arpa/inet.h>\n'
            'int main(void){printf("home=%s\\n",'
            'getenv("HOME")?getenv("HOME"):"(none)");'
            'FILE*f=fopen("/etc/hostname","r");'
            'printf("hostname_readable=%d\\n",f!=0);'
            'int sk=socket(AF_INET,SOCK_STREAM,0);'
            'struct sockaddr_in a={.sin_family=AF_INET,.sin_port=htons(53)};'
            'inet_pton(AF_INET,"1.1.1.1",&a.sin_addr);'
            'printf("net_connect=%d\\n",'
            'connect(sk,(struct sockaddr*)&a,sizeof a)==0);return 0;}\n')
        probe = os.path.join(td, "probe")
        rc, _, err, s = timed(["gcc", "-O2", "-o", probe, src])
        if rc == 0:
            # unshare -rn = namespace jaringan+user; bwrap = filesystem+env.
            # (bwrap --unshare-net gagal di VM ini: RTM_NEWADDR.)
            rc, out, err, s = timed([
                "unshare", "-rn", "bwrap", "--ro-bind", "/usr", "/usr",
                "--ro-bind", "/lib", "/lib", "--ro-bind", "/lib64", "/lib64",
                "--dev", "/dev", "--tmpfs", "/tmp", "--die-with-parent",
                "--clearenv", "--ro-bind", probe, "/probe", "/probe"])
            ok = (rc == 0 and "hostname_readable=0" in out
                  and "home=(none)" in out and "net_connect=0" in out)
            record("sandbox bwrap isolasi", ok, s, out.strip().replace("\n", " "))
        else:
            record("sandbox bwrap isolasi", False, s, f"gcc gagal: {err[:150]}")

        if not args.skip_binary:
            smoke = os.path.join(td, "smoke_stripped")
            rc, _, err, s = timed(["gcc", "-O2", "-o", smoke,
                                   f"{HERE}/contoh-smoke-test/smoke_test.c"])
            if rc == 0:
                subprocess.run(["strip", smoke])
                env = dict(os.environ)
                env["PATH"] = os.path.expanduser("~/.npm-global/bin:") + env["PATH"]
                rc, out, err, s = timed(["bash", f"{HERE}/analyze-safe.sh", smoke],
                                        timeout=900, env=env)
                record("analyze-safe stripped", rc == 0, s,
                       (out + err).strip().splitlines()[-1][:160]
                       if (out + err).strip() else "")
            else:
                record("analyze-safe stripped", False, s, f"gcc gagal: {err[:150]}")

    result = {"tests": tests,
              "passed": sum(t["pass"] for t in tests), "total": len(tests),
              "verdict": "LULUS" if all(t["pass"] for t in tests) else "GAGAL"}
    out = json.dumps(result, indent=2, ensure_ascii=False)
    if args.out:
        open(args.out, "w").write(out + "\n")
    print(out)
    return 0 if result["verdict"] == "LULUS" else 1

if __name__ == "__main__":
    sys.exit(main())
