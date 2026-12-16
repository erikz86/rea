# Peta Gap REA vs Master Directive (tahap 1, 16 Des 2026)

Audit implementasi aktual lapisan `muse/` di atas REA 7.0.0 + Ghidra 12.2.
Status per kemampuan: PASTI (terbukti tes), DUGAAN, BELUM DIKONFIRMASI.

| # | Kemampuan | Status | Bukti / kekurangan |
|---|---|---|---|
| 1 | Binary analysis | PASTI | analyze-safe.sh + native inventory; besar buatan sendiri 8,6MB/3000 fungsi inventory 0,117dtk, Ghidra list stripped 47,3dtk/1522 prosedur |
| 2 | Decompile/disassembly | PASTI | decompile-all Ghidra, manifest written/failed |
| 3 | Stripped binary | PASTI (PLT+Ghidra) | stripped kecil 21/21; stripped internal .eh_frame+call-target (recall 1,0 sampel, ls/grep/python nyata); nama FUN_<offset> |
| 4 | JS/minified bundle | PASTI (inventaris+apimap) | bundle-scan + semantic apimap; semantik penuh bundle besar lemah |
| 5 | Static analysis | PASTI | semua jalur statis, target tidak dijalankan |
| 6 | Isolated dynamic | PASTI | dynamic.py runner sandbox, probe isolasi tiap eksekusi, prlimit+timeout |
| 7 | Runtime behavior | PASTI (sampel) | strace + instrumentasi C + cpu-prof JS + native ptrace mengikuti fork/vfork/clone/exec hit per pid + proctree strace tree/aliran antarproses |
| 8 | Dependency/API mapping | PASTI (awal) | apimap endpoint->caller+fungsi; dependency graph JS belum |
| 9 | Data flow/function relationship | PASTI (awal) | callgraph + korelasi runtime + taint JS + taint C antar-fungsi ground truth + chain; aliasing pointer kompleks belum |
| 10 | Automated reporting + QC | PASTI | template + validate-report.sh + regression.py |

## Kekurangan prioritas

Phase 4 selesai 16 Des 2026: process tree fork/vfork/clone/exec +
aliran pipe antarproses ground truth, stripped internal
.eh_frame+call-target, validasi binary nyata ls/grep/python3.12/bash
di sandbox, regresi 26/26. Sisa:
1. Native: nama asli fungsi internal stripped (Ghidra), decompile-all
   binary besar, count eksak fungsi panas tanpa cap overhead besar.
2. Data flow: aliasing pointer/struct C, objek JS kompleks, taint
   pseudocode Ghidra skala besar, aliran socket antarproses.
3. Parallel: bundle-scan/apimap per file paralel untuk banyak target.

Prinsip bos: jangan batasi kemampuan karena takut risiko — bangun kontrol
yang tepat (sandbox terverifikasi, redaksi secret, quality gate) agar REA
kerja maksimal tanpa membahayakan sistem. Fondasi yang sudah ter-push
dipertahankan, pengembangan bertahap, tiap tahap terukur regresi.
