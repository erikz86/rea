# Adaptasi Muse untuk Fork REA

> Fork dari https://github.com/morluto/rea (lisensi MIT, atribusi tetap).
> Repo fork: https://github.com/erikz86/rea (publik).
> Kode upstream TIDAK diubah — semua tambahan ada di folder `muse/`,
> file ini, dan satu seksi penunjuk di `README.md`.
> Total tambahan terdaftar: 37 file, 231116 byte (di luar file ini).

## Apa ini

REA (Reverse Engineer Anything) adalah alat open-source untuk membongkar
cara kerja aplikasi tanpa kode sumbernya. Fork ini menambah lapisan
adaptasi supaya **agen Muse** bisa memakai REA lewat perintah CLI
(Muse tidak punya sambungan MCP langsung ke REA), dengan alur kerja
yang sudah terverifikasi, panduan Bahasa Indonesia, skrip defensif,
dan aturan pakai defensif (belajar + audit + lapor resmi — bukan merusak).

## Daftar tambahan (file + fungsi + kegunaan)

| File | Ukuran (byte) | Fungsi & kegunaan |
|---|---|---|
| `muse/SKILL.md` | 11621 | **Skill agen Muse.** Apa itu REA, instalasi terverifikasi (CLI v7.0.0, Ghidra 12.2, JDK 25), perintah terbukti, alur list-procedures → decompile-all → cek statistik bukti, batas terbukti, aturan defensif + PASTI/DUGAAN/BELUM DIKONFIRMASI. |
| `muse/PANDUAN.md` | 14694 | **Panduan lengkap Bahasa Indonesia.** Penjelasan awam, instalasi langkah demi langkah, perintah terbukti, contoh smoke test, batas terbukti, aturan pakai defensif. |
| `muse/KEAMANAN-AGEN.md` | 4063 | **Panduan keamanan agen (wajib).** Target tidak dipercaya, jangan jalankan binary target, snapshot sebelum analisis, redaksi secret, batas data sensitif pemilik, izin aksi berisiko, log audit, aturan bundle JS. |
| `muse/analyze-safe.sh` | 8642 | **Wrapper analisis aman satu perintah.** `./muse/analyze-safe.sh <target> [--heap-mb N]`: validasi target → rea doctor → snapshot tar (target tidak diubah) → list-procedures → decompile-all → validasi manifest → SUMMARY.md di muse/logs/<timestamp>/. Keluar bukan-nol bila gagal. |
| `muse/recovery.sh` | 8656 | **Utilitas pemulihan.** `./muse/recovery.sh help`: retry-failed, restore-snapshot, clear-cache, validate-target, extract-evidence. |
| `muse/validate-report.sh` | 3679 | **Quality gate laporan.** `./muse/validate-report.sh <laporan.md>`: section wajib, cek pola data sensitif, klasifikasi confidence, referensi bukti, panjang minimal. |
| `muse/bundle-scan.py` | 3477 | **Inventaris statis bundle JS minified.** `python3 muse/bundle-scan.py <bundle.js> [--max N] [--out file.json]`: URL, path /api, fetch, storage, crypto, fungsi, string panjang — JSON berbukti offset, tanpa eksekusi, nilai terindikasi secret tidak ditampilkan. |
| `muse/contoh-smoke-test/smoke_test.c` | 636 | **Source C kecil untuk uji.** 4 fungsi isi diketahui (add_numbers, multiply_by_magic x*7+3, classify_score ambang 90/70/50, main). Hanya source, binary tidak disertakan. |
| `muse/contoh-smoke-test/README.md` | 1760 | **Cara build + hasil diharapkan** untuk contoh di atas (gcc, output add=42 magic=45 grade=GOOD, angka REA yang harus cocok). |
| `muse/LAPORAN-template.md` | 5529 | **Template laporan hasil analisis.** PASTI / DUGAAN / BELUM DIKONFIRMASI + batas + vonis + bukti. |
| `muse/README-MUSE.md` | 6902 | **Status kemampuan fork.** Alur terbukti + hasil smoke test 16 Des 2026 (binary normal, stripped 21/21 written 15 failed 0, bundle-scan 300/300) + batas jujur. |
| `muse/env-check.py` | 3805 | **Environment check otomatis.** `python3 muse/env-check.py`: REA, JDK 25+, Ghidra, Python, gcc, bwrap, CPU/RAM/disk — JSON + verdict SIAP/BELUM SIAP. |
| `muse/semantic.py` | 5652 | **Lapisan semantik awal.** `callgraph <dir_decompiled>` (edge caller->callee berbukti file) dan `apimap <bundle.js>` (endpoint->caller API + fungsi terdekat, offset). Statis, tanpa eksekusi. |
| `muse/regression.py` | 30413 | **Suite regresi + benchmark.** env-check, bundle-scan FP/FN ground truth, semantic, validate-report, isolasi sandbox, analyze-safe stripped — JSON pass/fail + detik. |
| `muse/GAP-ANALYSIS.md` | 2435 | **Peta gap vs Master Directive.** Status 10 kemampuan PASTI/DUGAAN/BELUM + prioritas tahap berikutnya. |
| `muse/SANDBOX-DYNAMIC.md` | 2525 | **Desain sandbox dynamic.** unshare+bwrap terverifikasi tes (tanpa jaringan/home/env), syarat sebelum menjalankan target. |
| `muse/dynamic.py` | 15742 | **Dynamic Analysis Runner Phase 2.** Sandbox unshare+bwrap, probe isolasi tiap eksekusi (gagal=batal), prlimit+timeout, strace, instrumentasi GCC, node cpu-prof, korelasi callgraph, overhead, laporan Static+Dynamic. |
| `muse/dataflow.py` | 16427 | **Data flow antar-fungsi.** Taint JS + taint C (argv/getenv/buffer->sink, sanitizer/atoi bersih) fixpoint param/return + chain verifikasi input->urutan fungsi->output. |
| `muse/contoh-dynamic/dataflow.c` | 963 | **Sampel C dynamic.** read_input->process->transform->write_output, unused_dead, ground truth 7->122. |
| `muse/contoh-dynamic/hooks.c` | 893 | **Hook -finstrument-functions.** enter/exit+timestamp ke /evidence/events.log, no_instrument agar tak rekursi. |
| `muse/contoh-dynamic/app.js` | 1043 | **Sampel JS.** fetch->sanitize->setItem/innerHTML + decoy safe; cpu-prof process/transform. |
| `muse/contoh-dynamic/ground-truth.json` | 554 | **Ground truth Phase 2** untuk FP/FN regresi. |
| `muse/contoh-dynamic/README.md` | 977 | **Cara pakai contoh dynamic.** |
| `muse/architecture.py` | 16783 | **Empat komponen arsitektur flowchart.** SecurityController (gerbang keputusan eksekusi, gagal=static-only), EvidenceStore (manifest per run, run_id deterministik, artefak ber-sha256, redaksi secret), FeedbackLoop (anotasi korelasi/dataflow balik ke static), ReportValidator (klaim PASTI wajib rujukan bukti di store). |
| `muse/ARSITEKTUR.md` | 3461 | **Dokumentasi arsitektur flowchart.** Diagram Target->Static->Sandbox/Security Controller->Monitor->strace+Runtime->Behavior->Correlation->DataFlow->Evidence Store->Report Validator->Verified Report + feedback loop, pemetaan node ke implementasi, batas jujur. |
| `muse/native.py` | 19109 | **Phase 3 native & large binary. inventory ELF cepat; run dynamic tanpa instrumentasi target via tracer ptrace di sandbox (fungsi symtab+PLT, edge caller return-address, stripped PLT + --internal .eh_frame/call-target, tracer mengikuti fork/vfork/clone/exec hit per pid, cap --max-hits), benchmark overhead plain/tracer/strace-lean seccomp-bpf/filtered/full, integrasi SecurityController/EvidenceStore/FeedbackLoop.** |
| `muse/native-tracer.c` | 14246 | **Tracer ptrace x86_64 alat kita: breakpoint int3 sementara, base PIE dari auxv stack tanpa /proc, hit count+sequence+return address; target tidak diubah di disk. Phase 4 mengikuti fork/vfork/clone/exec, hit per pid, exec asing tidak di-patch, cap hit per bp.** |
| `muse/cache.py` | 5890 | **Cache konten Phase 3: kunci sha256 isi+tool+versi+parameter, invalidasi otomatis, integritas hasil diverifikasi, exec + scan-dir incremental per file.** |
| `muse/contoh-native/taint.c` | 1161 | **Sampel taint C antar-fungsi + decoy sanitize/atoi/konstanta.** |
| `muse/contoh-native/gen_large.py` | 1997 | **Generator binary besar buatan sendiri N fungsi + blob MB + ground truth.** |
| `muse/contoh-native/ground-truth.json` | 661 | **Ground truth Phase 3 + angka benchmark binary besar 16 Des 2026.** |
| `muse/contoh-native/README.md` | 858 | **Cara pakai contoh native Phase 3.** |
| `muse/proctree.py` | 12517 | **Phase 4 process tree & cross-process.** strace -f di sandbox: tree fork/vfork/clone/exec/exit/wait parent-child, aliran data pipe/file antarproses (warisan fd), mode --lean seccomp-bpf, benchmark plain/tree/lean, EvidenceStore. |
| `muse/contoh-proctree/proctree.c` | 2094 | **Sampel process tree.** fork child+grandchild, vfork+exec true, clone thread, pipe token main->child, file output child. |
| `muse/contoh-proctree/ground-truth.json` | 484 | **Ground truth Phase 4** tree/exit/token/aliran/fungsi per peran. |
| `muse/contoh-proctree/README.md` | 630 | **Cara pakai contoh proctree.** |
| `muse/.gitignore` | 137 | **Abaikan muse/logs/** (hasil analisis lokal, bisa besar, tidak di-commit). |
| `ADAPTASI-MUSE.md` | — | **File ini.** Daftar seluruh tambahan fork + fungsi dan kegunaannya. |

## Smoke test terakhir (16 Des 2026, REA 7.0.0 + Ghidra 12.2 + JDK 25)

- Binary C kecil normal: list-procedures menemukan 4 fungsi contoh.
- Binary C kecil stripped buatan sendiri via analyze-safe.sh:
  coverage 21/21, written 15, failed 0, external 6, verdict LULUS.
- Bundle JS minified contoh buatan sendiri (44.597 byte) via
  bundle-scan.py: 300/300 path /api, fetch, dan fungsi terdeteksi.
- Batas jujur: bundle minified besar (5,8 MB) hasil semantik REA
  hampir kosong; binary besar/stripped besar belum teruji.
  Detail: `muse/README-MUSE.md`.

## Yang TIDAK diubah

- `src/`, `tests/`, `website/`, dan seluruh kode upstream: TIDAK disentuh.
- `README.md` upstream: hanya ditambah satu seksi penunjuk fork
  ("Fork adaptation for Muse agents (muse/)") sebelum Disclaimer.
- Lisensi MIT + atribusi morluto: TETAP. Kode upstream tidak diklaim
  sebagai buatan sendiri.

## Keamanan (untuk publik)

- Tambahan di atas TIDAK mengandung: nilai rahasia apa pun, email,
  alamat wallet, nama/isi repo privat, jalur internal, atau panduan
  merusak/exploit. Aturan lengkap: `muse/KEAMANAN-AGEN.md`.
- Edukasi di sini HANYA defensif: belajar cara kerja aplikasi, audit
  kode sendiri, dan lapor celah resmi.
- Sebelum push, seluruh tambahan dipindai rahasia (grep pola + cek nama
  file) — hasil wajib NOL temuan.
