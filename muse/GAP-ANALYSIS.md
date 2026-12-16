# Peta Gap REA vs Master Directive (tahap 1, 16 Des 2026)

Audit implementasi aktual lapisan `muse/` di atas REA 7.0.0 + Ghidra 12.2.
Status per kemampuan: PASTI (terbukti tes), DUGAAN, BELUM DIKONFIRMASI.

| # | Kemampuan | Status | Bukti / kekurangan |
|---|---|---|---|
| 1 | Binary analysis | PASTI (kecil) | analyze-safe.sh ELF kecil; binary MB-an belum teruji |
| 2 | Decompile/disassembly | PASTI | decompile-all Ghidra, manifest written/failed |
| 3 | Stripped binary | PASTI (kecil) | stripped 14,4 KB coverage 21/21; stripped besar belum |
| 4 | JS/minified bundle | PASTI (inventaris+apimap) | bundle-scan + semantic apimap; semantik penuh bundle besar lemah |
| 5 | Static analysis | PASTI | semua jalur statis, target tidak dijalankan |
| 6 | Isolated dynamic | PASTI (probe) | unshare+bwrap terverifikasi regresi; belum ada runner dynamic umum |
| 7 | Runtime behavior | BELUM | belum ada tracing syscall/API di sandbox |
| 8 | Dependency/API mapping | PASTI (awal) | apimap endpoint->caller+fungsi; dependency graph JS belum |
| 9 | Data flow/function relationship | PASTI (call graph) | semantic callgraph dari pseudocode; data flow antar-fungsi belum |
| 10 | Automated reporting + QC | PASTI | template + validate-report.sh + regression.py |

## Kekurangan prioritas

1. Runtime behavior: runner sandbox + strace/ltrace terisolasi (tahap 2).
2. Data flow: taint sederhana endpoint->fungsi->storage dari bundle.
3. Binary besar/stripped besar: benchmark + batas waktu/RAM terukur.
4. Caching/incremental: hash target -> hasil lama dipakai ulang bila sama.
5. Parallel: bundle-scan/apimap per file paralel untuk banyak target.

Prinsip bos: jangan batasi kemampuan karena takut risiko — bangun kontrol
yang tepat (sandbox terverifikasi, redaksi secret, quality gate) agar REA
kerja maksimal tanpa membahayakan sistem. Fondasi yang sudah ter-push
dipertahankan, pengembangan bertahap, tiap tahap terukur regresi.
