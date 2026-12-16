# Contoh Dynamic + Data Flow (Phase 2)

Sampel buatan sendiri, ground truth di `ground-truth.json`. Hanya
source, binary tidak disertakan.

```bash
# C: instrumentasi fungsi + strace + korelasi callgraph
gcc -O0 -fno-inline -finstrument-functions -o /tmp/dataflow \
  muse/contoh-dynamic/dataflow.c muse/contoh-dynamic/hooks.c
python3 muse/dynamic.py run /tmp/dataflow --strace \
  --evidence-dir /tmp/ev --report /tmp/laporan.md -- 7
# input 7 -> transform 7*3+1=22 -> +100 -> /evidence/out.txt = 122
# unused_dead tidak pernah jalan

# JS: taint statis + cpu-prof dynamic
python3 muse/dataflow.py js muse/contoh-dynamic/app.js
python3 muse/dynamic.py run-js muse/contoh-dynamic/app.js --evidence-dir /tmp/evjs
```

Semua eksekusi di sandbox unshare+bwrap (lihat `../SANDBOX-DYNAMIC.md`):
tanpa jaringan, tanpa home/env host, writable hanya /evidence,
batas timeout/CPU/RAM. Isolasi diverifikasi sebelum tiap eksekusi;
gagal = eksekusi dibatalkan, kembali ke static analysis.
