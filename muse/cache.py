#!/usr/bin/env python3
"""cache.py — Intelligent caching + incremental analysis REA Phase 3.

Kunci cache = sha256(isi file target) + nama tool + versi tool +
parameter. Isi berubah / versi berubah / parameter berubah -> miss
(invalidasi otomatis, bukan TTL). Entri menyimpan hash hasil;
integritas diverifikasi tiap hit, entri rusak -> dibuang + dihitung
ulang (akurasi tidak turun demi kecepatan).

Mode:
  exec: jalankan perintah analisis, cache stdout-nya.
    python3 muse/cache.py exec --cache-dir D --file target --tool bundle-scan
        --version 1 --params '{}' -- python3 muse/bundle-scan.py target
    stdout = hasil perintah (identik hit/miss); status cache JSON ke stderr.
  scan-dir: incremental per file — hanya file berubah yang dianalisis ulang.
    python3 muse/cache.py scan-dir --cache-dir D <dir> [--pattern '*.js']
"""
import argparse, glob, hashlib, json, os, subprocess, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))

def sha256_bytes(b):
    return hashlib.sha256(b).hexdigest()

def cache_key(file_path, tool, version, params):
    h = hashlib.sha256()
    with open(file_path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    material = json.dumps({"file_sha256": h.hexdigest(), "tool": tool,
                           "version": version, "params": params},
                          sort_keys=True)
    return sha256_bytes(material.encode()), h.hexdigest()

class Cache:
    def __init__(self, cache_dir):
        self.dir = cache_dir
        os.makedirs(cache_dir, exist_ok=True)
        self.stats = {"hits": 0, "misses": 0, "corrupt": 0}

    def get(self, key):
        path = os.path.join(self.dir, key + ".json")
        if not os.path.isfile(path):
            self.stats["misses"] += 1
            return None
        try:
            entry = json.load(open(path))
            if entry["key"] != key or \
                    sha256_bytes(entry["result"].encode()) != entry["result_sha256"]:
                raise ValueError("integritas")
        except Exception:
            self.stats["corrupt"] += 1
            self.stats["misses"] += 1
            os.unlink(path)
            return None
        self.stats["hits"] += 1
        return entry

    def put(self, key, result, meta):
        entry = {"key": key, "created_at": time.time(), "meta": meta,
                 "result": result,
                 "result_sha256": sha256_bytes(result.encode())}
        tmp = os.path.join(self.dir, key + ".tmp")
        with open(tmp, "w") as f:
            json.dump(entry, f)
        os.replace(tmp, os.path.join(self.dir, key + ".json"))
        return entry

    def run_cached(self, file_path, tool, version, params, cmd):
        key, file_sha = cache_key(file_path, tool, version, params)
        t0 = time.time()
        entry = self.get(key)
        if entry is not None:
            return entry["result"], {"cache": "hit", "key": key,
                                     "file_sha256": file_sha,
                                     "seconds": round(time.time() - t0, 4)}
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=900)
        if p.returncode != 0:
            raise RuntimeError(f"perintah gagal rc={p.returncode}: {p.stderr[:300]}")
        self.put(key, p.stdout, {"tool": tool, "version": version,
                                 "params": params, "file": file_path,
                                 "file_sha256": file_sha})
        return p.stdout, {"cache": "miss", "key": key,
                          "file_sha256": file_sha,
                          "seconds": round(time.time() - t0, 4)}

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("mode", choices=["exec", "scan-dir"])
    ap.add_argument("target", nargs="?")
    ap.add_argument("--cache-dir", default=os.path.expanduser("~/.cache/rea-muse"))
    ap.add_argument("--file")
    ap.add_argument("--tool", default="bundle-scan")
    ap.add_argument("--version", default="1")
    ap.add_argument("--params", default="{}")
    ap.add_argument("--pattern", default="*.js")
    argv = sys.argv[1:]
    cmd = []
    if "--" in argv:
        i = argv.index("--")
        cmd, argv = argv[i + 1:], argv[:i]
    args = ap.parse_args(argv)
    cache = Cache(args.cache_dir)
    if args.mode == "exec":
        if not args.file or not cmd:
            print("ERROR: exec butuh --file dan perintah sesudah --",
                  file=sys.stderr)
            return 2
        result, meta = cache.run_cached(
            args.file, args.tool, args.version,
            json.loads(args.params), cmd)
        sys.stdout.write(result)
        print(json.dumps({**meta, "stats": cache.stats}), file=sys.stderr)
        return 0
    # scan-dir incremental: bundle-scan per file, agregat total temuan
    files = sorted(glob.glob(os.path.join(args.target, "**", args.pattern),
                             recursive=True))
    totals, recomputed, hits = {}, [], 0
    t0 = time.time()
    for path in files:
        result, meta = cache.run_cached(
            path, "bundle-scan", args.version, {},
            [sys.executable, os.path.join(HERE, "bundle-scan.py"), path])
        if meta["cache"] == "hit":
            hits += 1
        else:
            recomputed.append(os.path.relpath(path, args.target))
        scan = json.loads(result)
        for name, finding in scan["findings"].items():
            totals[name] = totals.get(name, 0) + finding["total"]
    print(json.dumps({"mode": "scan-dir", "dir": args.target,
                      "files": len(files), "cache_hits": hits,
                      "recomputed": recomputed, "totals": totals,
                      "seconds": round(time.time() - t0, 3),
                      "stats": cache.stats}, indent=2, ensure_ascii=False))
    return 0

if __name__ == "__main__":
    sys.exit(main())
