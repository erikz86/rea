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

        # --- Phase 2: dynamic runner + data flow (ground truth) ---
        gt = json.load(open(f"{HERE}/contoh-dynamic/ground-truth.json"))
        dyn = os.path.join(td, "dataflow")
        rc, _, err, s = timed(["gcc", "-O0", "-fno-inline",
                               "-finstrument-functions", "-o", dyn,
                               f"{HERE}/contoh-dynamic/dataflow.c",
                               f"{HERE}/contoh-dynamic/hooks.c"])
        if rc == 0:
            cg = os.path.join(td, "cg.json")
            nodes = [{"name": n} for n in
                     gt["c_sample"]["executed_functions"] +
                     gt["c_sample"]["never_executed"]]
            json.dump({"nodes": nodes,
                       "static_edges": gt["c_sample"]["static_edges"]},
                      open(cg, "w"))
            ev_dir, ev_json = os.path.join(td, "ev"), os.path.join(td, "ev.json")
            rc, out, err, s = timed([PY, f"{HERE}/dynamic.py", "run", dyn,
                                     "--strace", "--evidence-dir", ev_dir,
                                     "--callgraph", cg, "--benchmark", "3",
                                     "--out", ev_json, "--",
                                     gt["c_sample"]["input"]])
            d = json.loads(out)
            want = set(gt["c_sample"]["executed_functions"])
            got = set(d["executed_functions"])
            fp, fn = len(got - want), len(want - got)
            corr = d["correlation"]
            ok = (rc == 0 and d["isolation"]["passed"] and fp == 0 and fn == 0
                  and corr["never_executed_candidates"] ==
                  gt["c_sample"]["never_executed"]
                  and len(corr["edges_confirmed_runtime"]) ==
                  len(gt["c_sample"]["static_edges"])
                  and d["strace"]["connect_attempts"] == []
                  and "/evidence/out.txt" in d["strace"]["files_opened_ok"])
            record("dynamic C sandbox+strace+korelasi", ok, s,
                   f"executed={sorted(got)} FP={fp} FN={fn} "
                   f"overhead_ratio={d['overhead']['ratio']}")
            rc, out, _, s = timed([PY, f"{HERE}/dataflow.py", "chain", ev_json,
                                   "--expected",
                                   gt["c_sample"]["expected_output"],
                                   "--sequence",
                                   ",".join(gt["c_sample"]
                                            ["executed_functions"])])
            ch = json.loads(out)
            record("dataflow chain input->output", ch["verdict"] == "LULUS", s,
                   f"seq={ch['enter_sequence']} out={ch['output_value']}")

            # --- Arsitektur flowchart: 4 komponen baru ---
            rc, out, _, s = timed([PY, f"{HERE}/architecture.py",
                                   "controller", "--isolation-json",
                                   '{"passed": false}'])
            ctl = json.loads(out)
            record("security controller menolak isolasi gagal",
                   rc == 2 and ctl["decision"] == "STATIC_ONLY"
                   and not ctl["allowed"], s,
                   f"decision={ctl['decision']} failed={ctl['failed_checks']}")

            store = d["evidence_store"]["store_dir"]
            rc, out, _, s = timed([PY, f"{HERE}/architecture.py",
                                   "verify-store", store])
            ver1 = json.loads(out)
            ev2_dir = os.path.join(td, "ev2")
            rc2, out2, _, s2 = timed([PY, f"{HERE}/dynamic.py", "run", dyn,
                                      "--strace", "--evidence-dir", ev2_dir,
                                      "--callgraph", cg, "--",
                                      gt["c_sample"]["input"]])
            d2 = json.loads(out2)
            rc, out, _, s = timed([PY, f"{HERE}/architecture.py",
                                   "verify-store",
                                   d2["evidence_store"]["store_dir"]])
            ver2 = json.loads(out)
            record("evidence store reproducible",
                   ver1["verdict"] == ver2["verdict"] == "LULUS"
                   and ver1["run_id"] == ver2["run_id"]
                   and ver1["target_sha256"] == ver2["target_sha256"],
                   s + s2, f"run_id={ver1['run_id']} artefak={ver1['artifacts']}")

            fb = d["feedback"]
            record("feedback loop anotasi ground truth",
                   sorted(fb["confirmed_executed"]) ==
                   sorted(gt["c_sample"]["executed_functions"])
                   and fb["dead_candidates"] ==
                   gt["c_sample"]["never_executed"]
                   and any(a["function"] == "unused_dead" and
                           a["annotation"] == "dead_candidate"
                           for a in fb["annotations"]), 0,
                   f"confirmed={len(fb['confirmed_executed'])} "
                   f"dead={fb['dead_candidates']}")

            bad = os.path.join(td, "laporan-tanpa-bukti.md")
            open(bad, "w").write(
                "# Laporan\n\n## PASTI\n\n- Fungsi main berjalan.\n\n"
                "## DUGAAN\n\n- Mungkin dead code.\n\n"
                "## BELUM DIKONFIRMASI\n\n- Jalur lain.\n")
            rc, out, _, s = timed([PY, f"{HERE}/architecture.py",
                                   "validate", "--report", bad,
                                   "--store", store])
            val = json.loads(out)
            good = os.path.join(td, "laporan-verified.md")
            rcg, outg, _, sg = timed([PY, f"{HERE}/dynamic.py", "run", dyn,
                                      "--strace", "--evidence-dir",
                                      os.path.join(td, "ev3"),
                                      "--callgraph", cg,
                                      "--report", good, "--",
                                      gt["c_sample"]["input"]])
            dg = json.loads(outg)
            record("report validator tolak tanpa bukti, terima berbukti",
                   rc == 1 and val["verdict"] == "GAGAL" and val["errors"]
                   and rcg == 0
                   and dg["report_validation"]["verdict"] == "LULUS"
                   and os.path.isfile(good), s + sg,
                   f"tolak={len(val['errors'])} error "
                   f"terima={dg['report_validation']['pasti_bullets']} klaim")
        else:
            record("dynamic C sandbox+strace+korelasi", False, s,
                   f"gcc gagal: {err[:150]}")

        rc, out, _, s = timed([PY, f"{HERE}/dataflow.py", "js",
                               f"{HERE}/contoh-dynamic/app.js"])
        df = json.loads(out)
        sinks = sorted(f["sink"] for f in df["tainted_sinks"])
        decoy_fp = sum(1 for f in df["flows"]
                       if f["expr"] == gt["js_sample"]["decoy_not_tainted"]
                       and f["tainted"])
        record("dataflow JS taint antar-fungsi",
               sinks == sorted(gt["js_sample"]["taint_sinks"]) and decoy_fp == 0,
               s, f"sinks={sinks} decoy_FP={decoy_fp}")

        ev_js = os.path.join(td, "evjs")
        rc, out, err, s = timed([PY, f"{HERE}/dynamic.py", "run-js",
                                 f"{HERE}/contoh-dynamic/app.js",
                                 "--evidence-dir", ev_js])
        d = json.loads(out)
        got = {f for f in d["executed_functions"]
               if f in gt["js_sample"]["executed_functions"] +
               gt["js_sample"]["never_executed"]}
        record("dynamic JS cpu-prof sandbox",
               rc == 0 and got == set(gt["js_sample"]["executed_functions"]),
               s, f"executed={sorted(got)}")

        sleep_src = os.path.join(td, "sleep.c")
        open(sleep_src, "w").write(
            "#include <unistd.h>\nint main(void){sleep(30);return 0;}\n")
        sleep_bin = os.path.join(td, "sleepbin")
        timed(["gcc", "-O2", "-o", sleep_bin, sleep_src])
        rc, out, _, s = timed([PY, f"{HERE}/dynamic.py", "run", sleep_bin,
                               "--evidence-dir", os.path.join(td, "evsleep"),
                               "--timeout", "2"])
        d = json.loads(out)
        record("dynamic batas timeout", d["timed_out"] and s < 10, s,
               f"exit={d['exit_code']} secs={d['seconds']}")

        # --- Phase 3: native tanpa instrumentasi, C taint, large, cache ---
        plain_bin = os.path.join(td, "dataflow_plain")
        rc, _, err, s = timed(["gcc", "-O0", "-fno-inline", "-o", plain_bin,
                               f"{HERE}/contoh-dynamic/dataflow.c"])
        if rc == 0:
            cg3 = os.path.join(td, "cg3.json")
            nodes = [{"name": n} for n in
                     gt["c_sample"]["executed_functions"] +
                     gt["c_sample"]["never_executed"]]
            json.dump({"nodes": nodes,
                       "static_edges": gt["c_sample"]["static_edges"]},
                      open(cg3, "w"))
            rc, out, err, s = timed([PY, f"{HERE}/native.py", "run", plain_bin,
                                     "--callgraph", cg3, "--evidence-dir",
                                     os.path.join(td, "evnat"), "--",
                                     gt["c_sample"]["input"]])
            d = json.loads(out)
            want = set(gt["c_sample"]["executed_functions"])
            got = set(d["executed_functions"])
            record("native simbol tanpa instrumentasi",
                   rc == 0 and d["isolation"]["passed"] and got == want
                   and len(d["correlation"]["edges_confirmed_runtime"]) ==
                   len(gt["c_sample"]["static_edges"])
                   and d["trace"]["plt_calls"].get("atoi") == 1
                   and d["correlation"]["never_executed_candidates"] ==
                   gt["c_sample"]["never_executed"], s,
                   f"executed={sorted(got)} FP={len(got-want)} "
                   f"FN={len(want-got)} plt={sorted(d['trace']['plt_calls'])}")
            stripped_bin = os.path.join(td, "dataflow_stripped")
            subprocess.run(["cp", plain_bin, stripped_bin])
            subprocess.run(["strip", stripped_bin])
            rc, out, err, s = timed([PY, f"{HERE}/native.py", "run",
                                     stripped_bin, "--evidence-dir",
                                     os.path.join(td, "evstrip"), "--",
                                     gt["c_sample"]["input"]])
            d = json.loads(out)
            record("native stripped PLT saja",
                   rc == 0 and d["elf"]["stripped"]
                   and d["executed_functions"] == []
                   and {"atoi", "fopen", "printf"} <=
                   set(d["trace"]["plt_calls"]), s,
                   f"plt={sorted(d['trace']['plt_calls'])} "
                   "fungsi internal tidak diklaim")

        rc, out, _, s = timed([PY, f"{HERE}/dataflow.py", "c",
                               f"{HERE}/contoh-native/taint.c"])
        df = json.loads(out)
        sinks = sorted(f["sink"] for f in df["tainted_sinks"])
        decoy_fp = sum(1 for f in df["flows"] if f["tainted"]
                       and f["scope"] == "main" and f["sink"] == "system")
        record("dataflow C taint antar-fungsi",
               sinks == ["strcpy", "system"] and decoy_fp == 0, s,
               f"tainted_sinks={sinks} decoy_FP={decoy_fp} "
               f"flows={len(df['flows'])}")

        large_c = os.path.join(td, "large.c")
        large_gt = os.path.join(td, "large-gt.json")
        timed([PY, f"{HERE}/contoh-native/gen_large.py", large_c, large_gt,
               "800", "2"])
        large_bin = os.path.join(td, "large")
        rc, _, err, s = timed(["gcc", "-O1", "-fno-inline", "-o", large_bin,
                               large_c], timeout=300)
        if rc == 0:
            rc, out, _, s_inv = timed([PY, f"{HERE}/native.py", "inventory",
                                       large_bin])
            inv = json.loads(out)
            rc, out, err, s = timed([PY, f"{HERE}/native.py", "run", large_bin,
                                     "--evidence-dir",
                                     os.path.join(td, "evlarge")], timeout=300)
            d = json.loads(out)
            lgt = json.load(open(large_gt))
            want = set(lgt["executed_expected"])
            got = set(d["executed_functions"])
            record("binary besar inventory+native",
                   inv["functions_symtab"] >= 800 and inv["bytes"] > 2_000_000
                   and got == want, s_inv + s,
                   f"bytes={inv['bytes']} funcs={inv['functions_symtab']} "
                   f"executed={len(got)}/{len(want)} FP={len(got-want)} "
                   f"FN={len(want-got)} inv_s={inv['seconds']}")
        else:
            record("binary besar inventory+native", False, s,
                   f"gcc gagal: {err[:150]}")

        # Cache: hit identik, invalidasi isi, entri rusak, incremental dir
        cache_dir = os.path.join(td, "cache")
        js_dir = os.path.join(td, "jsdir")
        os.makedirs(js_dir)
        for i in range(10):
            open(os.path.join(js_dir, f"f{i}.js"), "w").write(
                f'const l{i}=async()=>fetch("/api/items/{i}");')
        rc, out, _, s = timed([PY, f"{HERE}/cache.py", "scan-dir", js_dir,
                               "--cache-dir", cache_dir])
        scan1 = json.loads(out)
        rc, out, _, s2 = timed([PY, f"{HERE}/cache.py", "scan-dir", js_dir,
                                "--cache-dir", cache_dir])
        scan2 = json.loads(out)
        with open(os.path.join(js_dir, "f3.js"), "a") as fh:
            fh.write('const extra=async()=>fetch("/api/items/extra");')
        rc, out, _, s3 = timed([PY, f"{HERE}/cache.py", "scan-dir", js_dir,
                                "--cache-dir", cache_dir])
        scan3 = json.loads(out)
        # rusak satu entri cache -> harus terdeteksi + dihitung ulang benar
        entries = [os.path.join(cache_dir, f) for f in os.listdir(cache_dir)
                   if f.endswith(".json")]
        victim = json.load(open(entries[0]))
        victim["result"] = "{}"
        json.dump(victim, open(entries[0], "w"))
        rc, out, _, s4 = timed([PY, f"{HERE}/cache.py", "scan-dir", js_dir,
                                "--cache-dir", cache_dir])
        scan4 = json.loads(out)
        record("cache correctness+invalidasi+incremental",
               scan1["totals"].get("api_paths") == 10
               and scan2["cache_hits"] == 10 and scan2["recomputed"] == []
               and scan2["totals"] == scan1["totals"]
               and scan3["recomputed"] == ["f3.js"]
               and scan3["totals"].get("api_paths") == 11
               and scan4["stats"]["corrupt"] == 1
               and scan4["totals"].get("api_paths") == 11,
               s + s2 + s3 + s4,
               f"hits2={scan2['cache_hits']} recomputed3={scan3['recomputed']} "
               f"corrupt4={scan4['stats']['corrupt']} totals={scan4['totals']}")

        sys_src = os.path.join(td, "sysheavy.c")
        open(sys_src, "w").write(
            "#include <fcntl.h>\n#include <unistd.h>\n"
            "int work(int n){char b[64];int fd=open(\"/dev/null\",O_RDONLY);"
            "long s=0;for(int i=0;i<n;i++){if(read(fd,b,64)<0)break;s+=b[0];}"
            "close(fd);return (int)s;}\n"
            "int main(void){return work(20000)!=0;}\n")
        sys_bin = os.path.join(td, "sysheavy")
        timed(["gcc", "-O2", "-fno-inline", "-o", sys_bin, sys_src])
        rc, out, err, s = timed([PY, f"{HERE}/native.py", "run", sys_bin,
                                 "--no-plt", "--benchmark", "3",
                                 "--evidence-dir", os.path.join(td, "evsys")],
                                timeout=300)
        d = json.loads(out)
        ov = d["overhead"]
        record("overhead strace lean seccomp-bpf",
               ov["strace-lean"]["ratio_vs_plain"] <
               ov["strace-filtered"]["ratio_vs_plain"] / 3
               and ov["tracer"]["ratio_vs_plain"] < 3, s,
               " ".join(f"{k}={v['median_s']}s/{v['ratio_vs_plain']}x"
                        for k, v in ov.items()))

        # --- Phase 4: process tree, stripped internal, real-world ---
        pt_bin = os.path.join(td, "proctree")
        rc, _, err, s = timed(["gcc", "-O0", "-fno-inline", "-o", pt_bin,
                               f"{HERE}/contoh-proctree/proctree.c",
                               "-pthread"])
        pt_gt = json.load(open(f"{HERE}/contoh-proctree/ground-truth.json"))
        if rc == 0:
            ev_pt = os.path.join(td, "evproctree")
            rc, out, err, s = timed([PY, f"{HERE}/proctree.py", "run", pt_bin,
                                     "--evidence-dir", ev_pt,
                                     "--benchmark", "3"])
            d = json.loads(out)
            t = d["process_tree"]
            nodes = {n["pid"]: n for n in t["nodes"]}
            root = nodes[t["roots"][0]]
            kids = [nodes[k] for k in root["children"]]
            child = next((k for k in kids if k["exit_code"] == 7), None)
            gc = nodes[child["children"][0]] if child and child["children"] else {}
            exec_kid = next((k for k in kids
                             if k["image"] == "/usr/bin/true"), None)
            flows = t["cross_process_flows"]
            out_file = open(os.path.join(ev_pt, "child-out.txt")).read().strip()
            record("proctree fork/vfork/clone/exec+pipe flow",
                   rc == 0 and t["process_count"] == 5
                   and child is not None and gc.get("exit_code") == 5
                   and exec_kid is not None and exec_kid["exit_code"] == 0
                   and len(flows) == 1
                   and flows[0]["data_preview"] == pt_gt["token"]
                   and flows[0]["from_pid"] == root["pid"]
                   and flows[0]["to_pid"] == child["pid"]
                   and out_file == pt_gt["file_output"]
                   and d["overhead"]["lean"]["ratio_vs_plain"] is not None,
                   s, f"procs={t['process_count']} flows={len(flows)} "
                      f"out={out_file} lean_ratio="
                      f"{d['overhead']['lean']['ratio_vs_plain']}")

            rc, out, err, s = timed([PY, f"{HERE}/native.py", "run", pt_bin,
                                     "--evidence-dir",
                                     os.path.join(td, "evnatpt")])
            d = json.loads(out)
            by_pid = d["trace"]["executed_by_pid"]
            funcs_by_pid = [set(v) for v in by_pid.values()]
            kinds = [e["kind"] for e in d["trace"]["process_events"]]
            record("native process tree hit per pid",
                   rc == 0 and set(d["executed_functions"]) ==
                   {"main", "parent_work", "child_work", "grandchild_work",
                    "th", "thread_work"}
                   and {"child_work"} in funcs_by_pid
                   and {"grandchild_work"} in funcs_by_pid
                   and {"th", "thread_work"} in funcs_by_pid
                   and kinds.count("fork") == 2 and "vfork" in kinds
                   and "clone" in kinds and "exec_foreign" in kinds
                   and "dead_work" not in d["executed_functions"], s,
                   f"by_pid={by_pid} events={kinds}")
        else:
            record("proctree fork/vfork/clone/exec+pipe flow", False, s,
                   f"gcc gagal: {err[:150]}")

        # Stripped internal: coverage vs symtab + executed FUN_*
        if "stripped_bin" not in locals():
            stripped_bin = os.path.join(td, "dataflow_stripped")
            subprocess.run(["cp", plain_bin, stripped_bin])
            subprocess.run(["strip", stripped_bin])
        rc, out, _, s = timed([PY, f"{HERE}/native.py", "inventory", plain_bin])
        inv = json.loads(out)
        cov = inv["internal_coverage_vs_symtab"]
        rc, out, err, s2 = timed([PY, f"{HERE}/native.py", "run", stripped_bin,
                                  "--internal", "--evidence-dir",
                                  os.path.join(td, "evstripint"), "--",
                                  gt["c_sample"]["input"]])
        d = json.loads(out)
        record("stripped internal eh_frame+call-target",
               cov["recall"] == 1.0 and cov["precision"] >= 0.7
               and rc == 0 and d["elf"]["stripped"]
               and len(d["trace"]["internal_executed"]) >= 5
               and {"atoi", "fopen", "printf"} <=
               set(d["trace"]["plt_calls"]), s + s2,
               f"recall={cov['recall']} precision={cov['precision']} "
               f"discovered={inv['internal_discovered']} "
               f"internal_executed={len(d['trace']['internal_executed'])}")

        # Real-world: binary sistem nyata legal terkontrol di sandbox
        real_ok, real_detail = True, []
        for target, targs, min_internal in (
                ("/usr/bin/ls", ["/usr/bin"], 10),
                ("/usr/bin/grep", ["-a", "-c", "ELF", "/target"], 10)):
            if not os.path.isfile(target):
                real_detail.append(f"{target} absen")
                continue
            rc, out, err, s = timed(
                [PY, f"{HERE}/native.py", "run", target, "--internal",
                 "--evidence-dir",
                 os.path.join(td, "evreal" + os.path.basename(target)),
                 "--"] + targs, timeout=300)
            d = json.loads(out)
            ok = (rc == 0 and d["elf"]["stripped"]
                  and len(d["trace"]["internal_executed"]) >= min_internal)
            real_ok = real_ok and ok
            real_detail.append(
                f"{os.path.basename(target)}: internal_bps="
                f"{d['breakpoints']['internal']} executed="
                f"{len(d['trace']['internal_executed'])} {d['seconds']}s")
        if os.path.isfile("/usr/bin/python3.12"):
            rc, out, err, s = timed(
                [PY, f"{HERE}/native.py", "run", "/usr/bin/python3.12",
                 "--internal", "--no-plt", "--max-hits", "1",
                 "--timeout", "60", "--mem-mb", "2048",
                 "--evidence-dir", os.path.join(td, "evrealpy"), "--",
                 "-c", "print(sum(range(100)))"], timeout=300)
            d = json.loads(out)
            ok = (rc == 0 and d["breakpoints"]["internal"] > 5000
                  and len(d["trace"]["internal_executed"]) > 500)
            real_ok = real_ok and ok
            real_detail.append(
                f"python3.12: internal_bps={d['breakpoints']['internal']} "
                f"executed={len(d['trace']['internal_executed'])} "
                f"{d['seconds']}s capped={d['trace']['counts_capped']}")
        if os.path.isfile("/usr/bin/bash"):
            rc, out, err, s = timed(
                [PY, f"{HERE}/proctree.py", "run", "/usr/bin/bash",
                 "--evidence-dir", os.path.join(td, "evrealbash"), "--",
                 "-c", "echo halo; /usr/bin/true; echo selesai"])
            d = json.loads(out)
            t = d["process_tree"]
            ok = (rc == 0 and t["process_count"] >= 2 and any(
                n["image"] == "/usr/bin/true" and n["exit_code"] == 0
                for n in t["nodes"]))
            real_ok = real_ok and ok
            real_detail.append(f"bash tree procs={t['process_count']}")
        record("real-world ls/grep/python/bash sandbox", real_ok, 0,
               "; ".join(real_detail))


        # --- Uji nyata bundle publik: 3 kekurangan + regression-nya ---
        # (1) dataflow JS: fungsi rekursif/saling rekursif tidak crash
        rec_js = os.path.join(td, "recursive.js")
        open(rec_js, "w").write(
            "function a(x){return b(x);}"
            "function b(x){return a(x);}"
            "function c(){return location.search;}"
            "const r=(n)=>r(n);"
            "const q=a(1);const w=r(1);const v=c();"
            "document.body.innerHTML=v;")
        rc, out, err, s = timed([PY, f"{HERE}/dataflow.py", "js", rec_js])
        try:
            df = json.loads(out)
            ok = (rc == 0
                  and any(f["sink"] == "innerHTML" and f["tainted"]
                          for f in df["flows"])
                  and df["limits"]["cycle_skips"] > 0)
            detail = (f"rc={rc} cycle_skips={df['limits']['cycle_skips']} "
                      f"depth_trunc={df['limits']['depth_truncations']}")
        except Exception:
            ok, detail = False, (out + err)[:200]
        record("dataflow JS rekursi tidak crash", ok, s, detail)

        # (2) apimap: caller jauh tidak dipasangkan (unknown/null)
        far_js = os.path.join(td, "far-caller.js")
        open(far_js, "w").write(
            'const near=async()=>fetch("/api/near");'
            + "/*" + "x" * 6000 + "*/"
            + 'const cfg={endpoint:"/api/far/away"};')
        rc, out, _, s = timed([PY, f"{HERE}/semantic.py", "apimap", far_js])
        am = json.loads(out)
        by_ep = {e["endpoint"]: e for e in am["endpoints"]}
        record("apimap caller jauh = unknown",
               by_ep["/api/near"]["caller_status"] == "paired"
               and by_ep["/api/near"]["caller_api"] == "fetch"
               and by_ep["/api/far/away"]["caller_status"] == "unknown"
               and by_ep["/api/far/away"]["caller_api"] is None
               and am["caller_paired"] == 1 and am["caller_unknown"] == 1,
               s, f"paired={am['caller_paired']} unknown={am['caller_unknown']} "
                  f"max_dist={am['max_caller_distance']}")

        # (3) bundle-scan: pola METHOD /api/... + decoy pesan error
        method_js = os.path.join(td, "method-paths.js")
        open(method_js, "w").write(
            "const a=`GET /api/items/:id`;"
            'const b="POST /api/items";'
            "const c='DELETE /api/items/:id/held-secrets/refuse';"
            "const decoy=`GET /api/me did not answer`;"
            'const plain="/api/plain";'
            "const dyn=`/api/items/${id}`;")
        rc, out, _, s = timed([PY, f"{HERE}/bundle-scan.py", method_js,
                               "--max", "50"])
        scan = json.loads(out)
        mp = scan["findings"]["api_method_paths"]
        vals = {x["value"] for x in mp["samples"]}
        record("bundle-scan METHOD /api paths",
               mp["unique"] == 3
               and vals == {"GET /api/items/:id", "POST /api/items",
                            "DELETE /api/items/:id/held-secrets/refuse"}
               and scan["findings"]["api_dynamic_paths"]["unique"] == 1,
               s, f"method_unique={mp['unique']} vals={sorted(vals)}")

        # (4) apimap korelasi callsite: wrapper VERIFIED, definisi
        # INFERRED, literal koleksi UNKNOWN (uji nyata make.fun)
        corr_js = os.path.join(td, "corr.js")
        open(corr_js, "w").write(
            "const a=()=>R(`GET /api/items/:id`,{signal:1});"
            "const b=()=>z(`POST /api/items`,{});"
            "var pl=`/api/discord/cta`;"
            "const s=new Set([`GET /api/only/in/set`]);")
        rc, out, _, s = timed([PY, f"{HERE}/semantic.py", "apimap", corr_js])
        am = json.loads(out)
        by_ep = {e["endpoint"]: e for e in am["endpoints"]}
        record("apimap korelasi VERIFIED/INFERRED/UNKNOWN",
               by_ep["GET /api/items/:id"]["correlation"] == "VERIFIED"
               and by_ep["GET /api/items/:id"]["caller_api"] == "R"
               and by_ep["POST /api/items"]["correlation"] == "VERIFIED"
               and by_ep["/api/discord/cta"]["correlation"] == "INFERRED"
               and by_ep["GET /api/only/in/set"]["correlation"] == "UNKNOWN",
               s, f"counts={am['correlation_counts']} "
                  f"median_verified={am['verified_median_caller_distance']}")

        # (5) bundle nyata make.fun bila tersedia (fixture lokal,
        # tidak di-commit): taint tidak crash, method recall, korelasi
        real_bundle = os.environ.get(
            "REA_REAL_BUNDLE",
            os.path.expanduser(
                "~/workspace/rea/uji-nyata-20261216/app.js"))
        if os.path.isfile(real_bundle):
            rc1, out1, _, s1 = timed([PY, f"{HERE}/dataflow.py", "js",
                                      real_bundle], timeout=300)
            rc2, out2, _, s2 = timed([PY, f"{HERE}/bundle-scan.py",
                                      real_bundle, "--max", "5"])
            rc3, out3, _, s3 = timed([PY, f"{HERE}/semantic.py",
                                      "apimap", real_bundle])
            df, scan, am = json.loads(out1), json.loads(out2), json.loads(out3)
            mp = scan["findings"]["api_method_paths"]["unique"]
            record("bundle nyata make.fun (taint+scan+apimap)",
                   rc1 == 0 and mp >= 120
                   and am["correlation_counts"]["VERIFIED"] >= 100
                   and (am["verified_median_caller_distance"] or 999) <= 10,
                   s1 + s2 + s3,
                   f"taint_rc={rc1} method_unique={mp} "
                   f"verified={am['correlation_counts']['VERIFIED']} "
                   f"median_dist={am['verified_median_caller_distance']}")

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
