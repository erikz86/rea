# Peta Gap REA vs Master Directive (tahap 1, 16 Des 2026)

Audit implementasi aktual lapisan `muse/` di atas REA 7.0.0 + Ghidra 12.2.
Status per kemampuan: PASTI (terbukti tes), DUGAAN, BELUM DIKONFIRMASI.

| # | Kemampuan | Status | Bukti / kekurangan |
|---|---|---|---|
| 1 | Binary analysis | PASTI | analyze-safe.sh + native inventory; besar buatan sendiri 8,6MB/3000 fungsi inventory 0,117dtk, Ghidra list stripped 47,3dtk/1522 prosedur |
| 2 | Decompile/disassembly | PASTI | decompile-all Ghidra, manifest written/failed |
| 3 | Stripped binary | PASTI (PLT+Ghidra) | stripped kecil 21/21; stripped besar PLT teramati + Ghidra 1522 prosedur; fungsi internal stripped tidak diklaim native |
| 4 | JS/minified bundle | PASTI (inventaris+apimap) | bundle-scan + semantic apimap; semantik penuh bundle besar lemah |
| 5 | Static analysis | PASTI | semua jalur statis, target tidak dijalankan |
| 6 | Isolated dynamic | PASTI | dynamic.py runner sandbox, probe isolasi tiap eksekusi, prlimit+timeout |
| 7 | Runtime behavior | PASTI (sampel) | strace + instrumentasi C + cpu-prof JS + native ptrace tanpa instrumentasi (simbol+PLT, edge caller); fork/clone belum diikuti |
| 8 | Dependency/API mapping | PASTI (awal) | apimap endpoint->caller+fungsi; dependency graph JS belum |
| 9 | Data flow/function relationship | PASTI (awal) | callgraph + korelasi runtime + taint JS + taint C antar-fungsi ground truth + chain; aliasing pointer kompleks belum |
| 10 | Automated reporting + QC | PASTI | template + validate-report.sh + regression.py |

## Kekurangan prioritas

Phase 3 selesai 16 Des 2026: native ptrace tanpa instrumentasi,
taint C, binary besar 8,6MB terukur, cache konten+incremental,
strace lean seccomp-bpf. Sisa:
1. Native: ikuti fork/clone, fungsi internal stripped (sampling RIP /
   batas fungsi Ghidra), binary besar sungguhan + decompile-all besar.
2. Data flow: aliasing pointer/struct C, objek JS kompleks, taint
   pseudocode Ghidra skala besar.
3. Parallel: bundle-scan/apimap per file paralel untuk banyak target.

Prinsip bos: jangan batasi kemampuan karena takut risiko — bangun kontrol
yang tepat (sandbox terverifikasi, redaksi secret, quality gate) agar REA
kerja maksimal tanpa membahayakan sistem. Fondasi yang sudah ter-push
dipertahankan, pengembangan bertahap, tiap tahap terukur regresi.
