#!/usr/bin/env python3
"""Generator binary besar buatan sendiri untuk uji Phase 3.

Membuat source C: N fungsi rantai f0..fN-1 (main memanggil separuh
pertama lewat rantai, separuh kedua dead candidate), blob data besar
yang dirujuk agar tidak dibuang linker, ground truth JSON.

Pakai: python3 gen_large.py <out.c> <ground-truth.json> [n_funcs] [blob_mb]
Build: gcc -O1 -fno-inline -o large large.c   (lalu salin + strip)
"""
import json, sys

def main():
    out_c, out_gt = sys.argv[1], sys.argv[2]
    n = int(sys.argv[3]) if len(sys.argv) > 3 else 3000
    blob_mb = float(sys.argv[4]) if len(sys.argv) > 4 else 8
    half = n // 2
    lines = ["#include <stdio.h>", "#include <string.h>"]
    blob = int(blob_mb * 1024 * 1024)
    lines.append(f"static const unsigned char blob[{blob}] = "
                 f"{{" + ",".join(str(i % 251) for i in range(4096)) + "};")
    for i in range(n):
        if i < half - 1:
            lines.append(f"int f{i}(int x);")
        lines.append(f"int f{i}(int x) {{ return x + {i % 7 + 1} + "
                     f"(blob[{i % 4096}] & 1); }}")
    # rantai panggilan separuh pertama lewat wrapper agar callgraph nyata
    lines.append("int chain(int x) {")
    lines.append("  int v = x;")
    for i in range(half):
        lines.append(f"  v = f{i}(v);")
    lines.append("  return v; }")
    lines.append("int main(int argc, char **argv) { (void)argc; (void)argv;")
    lines.append("  long sum = 0; for (long i = 0; i < (long)sizeof blob; i += 4096) sum += blob[i];")
    lines.append('  printf("chain=%d blob_sum=%ld\\n", chain(1), sum); return 0; }')
    open(out_c, "w").write("\n".join(lines) + "\n")
    gt = {"n_funcs": n, "blob_bytes": blob,
          "executed_expected": ["main", "chain"] + [f"f{i}" for i in range(half)],
          "never_expected_count": n - half,
          "never_expected_sample": [f"f{half}", f"f{n - 1}"]}
    json.dump(gt, open(out_gt, "w"), indent=2)
    print(json.dumps(gt))

if __name__ == "__main__":
    main()
