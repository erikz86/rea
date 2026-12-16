# Contoh Process Tree (Phase 4)

Sampel buatan sendiri untuk process tree tracing + data flow
antarproses. `proctree.c`: main fork child (pipe token
`REA-TOKEN-42`, child menulis `/evidence/child-out.txt`), child fork
grandchild (exit 5, child exit 7), main vfork+exec `/usr/bin/true`,
main clone thread via pthread. Ground truth di `ground-truth.json`.

Pakai (selalu di sandbox terverifikasi, target tidak di host):

```bash
gcc -O0 -fno-inline -o /tmp/proctree muse/contoh-proctree/proctree.c -pthread
python3 muse/proctree.py run /tmp/proctree --benchmark 3
python3 muse/native.py run /tmp/proctree   # hit fungsi per pid
```
