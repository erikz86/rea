# REA untuk Agen Muse — Reverse Engineer Anything (Defensive)

Tool RE open-source (lisensi MIT, repo asli: https://github.com/morluto/rea)
untuk membongkar cara kerja aplikasi tanpa kode sumber: binary native,
aplikasi JavaScript/Electron, .NET, Android, website, firmware, sampai
aktivitas runtime/jaringan. Analisis jalan lokal di mesin sendiri, hasil
berupa Evidence (fakta + batasan, bukan klaim mutlak).

> Fork ini = kode upstream morluto/rea + lapisan adaptasi Muse di folder
> `muse/`. Kode upstream bukan buatan kami; atribusi dan lisensi MIT
> tetap dipertahankan. Adaptasi Muse hanya menambah cara pakai yang
> terverifikasi untuk agen Muse — tidak mengubah isi `src/`, `tests/`,
> atau `website/` upstream.

## Mindset (defensive by default)

- **Defensive by default:** anggap hasil belum terbukti sampai ada bukti.
- **Evidence-based:** tiap klaim menunjuk file bukti (evidence JSON,
  pseudocode, output perintah) — bukan ingatan atau tebakan.
- **Transparent:** catat batasan, cakupan partial, dan kegagalan apa adanya.
- **Responsible:** hanya target yang diizinkan; pembuktian di lingkungan
  sendiri; laporkan resmi. Jangan pernah memakai hasil untuk merusak.

## Pre-Analysis Checklist (WAJIB sebelum analisis)

- [ ] **Legal check:** target diizinkan — program bounty yang mengundang,
  aplikasi milik sendiri, atau target publik pasif. Bila ragu, JANGAN jalan.
- [ ] **Environment ready:** `rea --version` jalan, `rea doctor` melapor
  ghidra available True (JDK 25, lihat Instalasi). Bila ghidra tidak
  available, perbaiki dulu — jangan analisis dengan mesin yang belum siap.
- [ ] **Scope defined:** tulis apa yang dianalisis (file/direktori target,
  bagian mana) dan apa yang di luar scope.
- [ ] **Backup plan:** target akan di-snapshot otomatis oleh
  `analyze-safe.sh` (tar + sha256) sebelum analisis. Jangan analisis
  file yang tidak punya salinan aman.
- [ ] **Log directory:** setiap analisis memakai `muse/logs/<timestamp>/`
  (dibuat otomatis oleh `analyze-safe.sh`) supaya semua langkah bisa
  diaudit ulang.

## Instalasi yang terverifikasi

- CLI: `rea` v7.0.0, instal global dari npm resmi:
  `npm install -g rea-agents`. Verifikasi: `rea --version` = 7.0.0,
  `rea --help` jalan, `rea doctor --json` jalan.
- Engine dekompilasi: **Ghidra 12.2** (gratis, open-source).
  Verifikasi: `rea doctor` → ghidra available True, semua cek
  provider ghidra sehat. Hopper = berbayar, JANGAN diinstal tanpa
  perintah eksplisit. IDA = berbayar/tertutup, lewati.
- **Java: WAJIB JDK 25 (64-bit, full JDK).** JDK 21 DITOLAK oleh
  provider Ghidra REA — jangan pakai. `rea doctor` tetap melapor
  `healthy: false` secara keseluruhan bila provider ida/jadx tidak
  terkonfigurasi — itu NORMAL; yang penting provider ghidra sehat.
- **JAVA_HOME harus menetap.** Atur sekali supaya berlaku di semua
  shell baru (contoh: tambahkan `export JAVA_HOME="<direktori-jdk-25>"`
  ke `~/.bashrc` dan `~/.profile`, lalu verifikasi dengan shell login
  bersih: `env -i bash -lc 'echo $JAVA_HOME; rea doctor'` — JAVA_HOME
  harus terisi dan ghidra available True tanpa set manual.

## Perintah yang terbukti jalan

```bash
rea --help                    # daftar perintah CLI
rea doctor --json             # kesiapan (node, engine, registrasi, skill)
rea capabilities              # kapabilitas provider + efek samping

# Analisis aplikasi JavaScript (multi-file):
rea analyze-javascript-application <dir-aplikasi> --detail summary \
  --evidence_output <file.json> --json

# Native (Ghidra) — TERBUKTI di smoke test:
rea list-procedures <binary> --detail summary \
  --evidence_output <file.json> --json   # inventaris fungsi + coverage
rea decompile-all <binary> --output <dir-kosong> --json
  # tulis pseudocode tiap fungsi + manifest (counts: selected/requested/
  # written/failed/external). Direktori output HARUS belum ada.
rea decompile <binary> --procedure <nama-fungsi>  # satu fungsi saja
```

> CATATAN: perintah `rea restore` TIDAK ADA di REA v7.0.0 (terverifikasi
> dari `rea --help`, 9 Des 2026). Pemulihan snapshot dilakukan dengan
> tar/cp lewat `muse/recovery.sh restore-snapshot`, bukan perintah REA.

## Analysis Workflow (4 fase)

### Fase 1 — Preparation (pakai `analyze-safe.sh`)

```bash
muse/analyze-safe.sh <target> [--heap-mb 4096]
```

Script ini menjalankan pre-flight (`rea doctor`), snapshot target (tar +
sha256, target tidak diubah), `list-procedures`, `decompile-all`, lalu
validasi manifest dan menulis `SUMMARY.md` — semua di
`muse/logs/<timestamp>/`. JANGAN jalankan `rea decompile-all` mentah
tanpa wrapper ini bila hasilnya akan dilaporkan.

### Fase 2 — Validation (cek statistics, coverage, audit manual)

1. Buka `SUMMARY.md` di log directory: catat coverage
   (`list-procedures`) dan counts manifest (`written` vs `failed`).
   `failed` harus 0 dan `written` harus sama dengan jumlah fungsi lokal
   sebelum klaim "lengkap".
2. Cek `statistics` di evidence JSON (visited_ast_nodes, modules, routes,
   findings). Jangan klaim "REA sudah menganalisis X" hanya dari exit 0
   + file evidence ada.
3. Audit manual: baca pseudocode fungsi kunci, cocokkan dengan fakta
   yang diketahui (nama fungsi, konstanta, string). Bila tidak cocok,
   laporkan apa adanya.
4. Bila `failed` > 0: jalankan `muse/recovery.sh retry-failed <log-dir>`
   untuk daftar prosedur gagal + instruksi retry (lihat Recovery).

### Fase 3 — Reporting (template + klasifikasi confidence)

Tulis laporan mengikuti `muse/LAPORAN-template.md`. Bedakan dengan tegas:

- **PASTI** (confidence 95%+): ada bukti langsung + langkah reproduksi.
- **DUGAAN** (confidence 60–80%): masuk akal dari bukti, belum terbukti
  penuh — tulis alasan ragu + cara verifikasi.
- **BELUM DIKONFIRMASI**: belum ada bukti cukup — tulis status, indikasi,
  blocker, dan next steps.

### Fase 4 — Quality Gate (pakai `validate-report.sh`)

```bash
muse/validate-report.sh <laporan.md>
```

Gate memeriksa: 5 section wajib, tidak ada data sensitif tertulis,
klasifikasi confidence dipakai, ada referensi Evidence/bukti, dan panjang
minimal 200 kata. Exit 1 = ada error — perbaiki sebelum laporan
dibagikan. Exit 0 = lulus (warning tetap boleh ada, tapi baca dulu).

## Hasil terverifikasi

- **Smoke test decompile LULUS** (binary C kecil buatan sendiri,
  17.704 byte, 4 fungsi diketahui: `add_numbers`,
  `multiply_by_magic` = `x * 7 + 3`, `classify_score` ambang
  90/70/50, `main`; output runtime `add=42 magic=45 grade=GOOD`):
  `list-procedures` → 25 prosedur (19 lokal + 6 eksternal), coverage
  complete 25/25, alamat 4 fungsi cocok dengan `nm`.
  `decompile-all` → 19/19 file pseudocode, failed 0. Isi decompile
  SAMA PERSIS dengan source (konstanta 7/3/90/70/50, string
  EXCELLENT/GOOD/PASS/FAIL). **Vonis: REA + Ghidra GUNA untuk binary
  native kecil — decompile akurat, bukan halu.** Contoh lengkap di
  `muse/contoh-smoke-test/`.
- **Batas yang terbukti:** one-shot CLI pada SATU file bundle
  JavaScript minified 5,8 MB hampir tidak menghasilkan fakta semantik
  (visited_ast_nodes 0, modules 0, routes 0) — padahal grep mentah
  menemukan fakta kunci di file yang sama. REA kuat untuk: aplikasi
  multi-file / ASAR Electron, APK, binary native (Ghidra), dan alur
  dengan query bertarget — BUKAN untuk satu file minified raksasa.
  Binary besar/stripped BELUM teruji — jangan ekstrapolasi tanpa uji.
- Catatan: direktori `--output` decompile-all HARUS belum ada (bila
  ada, error "Output directory already exists" — hapus dulu atau
  pakai --resume). Heap default 1024 MiB bisa habis pada target besar;
  ulangi dengan `--max-heap-mb 4096` bila kehabisan heap.

## Known Limitations (jangan dilanggar)

- **Bundle JS minified satu file:** lemah — hampir tidak ada fakta
  semantik. Audit manual lebih banyak menghasilkan; REA hanya pelengkap.
- **Binary besar / stripped:** belum teruji. Jangan ekstrapolasi hasil
  smoke test ke target besar tanpa uji dulu.
- **JDK 21 vs 25:** JDK 21 DITOLAK provider Ghidra REA. Selalu JDK 25
  (64-bit, full JDK).
- **Hopper berbayar:** jangan instal tanpa perintah eksplisit + dana.
  IDA/Kuna berbayar/tertutup — lewati.
- **`rea doctor` melapor `healthy: false` secara keseluruhan** bila
  provider ida/jadx tidak terkonfigurasi — itu NORMAL; yang penting
  provider ghidra sehat.

## Recovery Procedures (pakai `muse/recovery.sh`)

| Situasi | Perintah |
|---|---|
| Decompile gagal sebagian (`failed` > 0) | `recovery.sh retry-failed <log-dir>` — daftar gagal + instruksi retry manual (`rea decompile --procedure <id>` atau `decompile-all --resume`) |
| Target perlu dipulihkan dari snapshot | `recovery.sh restore-snapshot <file.tar.gz> [dest]` — tar/cp (BUKAN `rea restore`, perintah itu tidak ada) |
| Cache REA bermasalah | `recovery.sh clear-cache` — hapus `.rea-cache/` dan `~/.rea/cache/` |
| Ragukan target sebelum analisis | `recovery.sh validate-target <target>` — cek ada, jenis, ukuran, doctor |
| Kumpulkan bukti untuk dibagikan | `recovery.sh extract-evidence <log-dir>` — salin hasil ke `evidence/` + `INDEX.md` |

## Ethics & Legal

- Hanya analisis target yang diizinkan: program bounty yang mengundang,
  aplikasi milik sendiri, atau target publik pasif.
- Pembuktian hanya di fork/testnet/akun sendiri; laporkan resmi.
  DILARANG: exploit live, mengambil dana orang lain, menguji di luar
  izin program.
- Jangan kirim data sensitif (kredensial, kunci akses, kata sandi) ke
  REA. Analisis jalan lokal, tapi evidence JSON bisa mengandung string
  dari target — baca sebelum dibagikan.
- Jangan klaim hasil yang tidak ada buktinya. Bila ragu, tulis
  BELUM DIKONFIRMASI.

## Output Format

- **Log directory:** `muse/logs/<YYYYMMDD-HHMMSS>/` — berisi `analyze.log`,
  `doctor.json`, `procedures-evidence.json`, `list-procedures.json`,
  `decompiled/` (+ `decompile-index.json`), `decompile-manifest.json`,
  `snapshot/target.tar.gz` (+ `target.sha256`), dan `SUMMARY.md`.
  Log TIDAK di-commit (lihat `muse/.gitignore`).
- **Summary:** `SUMMARY.md` di log directory — target, SHA256, coverage,
  counts manifest, verdict.
- **Laporan:** mengikuti `muse/LAPORAN-template.md`, lolos
  `muse/validate-report.sh`.
- **Evidence files:** hasil `recovery.sh extract-evidence` — folder
  `evidence/` + `INDEX.md` (daftar file + sha256).

## Pemakaian

- **Bug bounty (defensif saja, prioritas 1):** target web/dApp
  multi-file → coba REA dulu untuk peta permukaan (endpoint, alur
  auth, IPC); target bundle minified satu file → audit manual seperti
  biasa, REA hanya pelengkap. Target binary native / APK / .NET →
  langsung pakai `list-procedures` + `decompile-all` (lewat
  `analyze-safe.sh`). Selalu DEFENSIF: analisis pasif + pembuktian di
  fork/testnet/akun sendiri, laporkan resmi. JANGAN pakai REA untuk
  exploit live, mengambil dana orang lain, atau menguji di luar izin
  program bounty.
- **Riset fitur sebelum membangun:** "lihat fitur aplikasi lain →
  pahami → bangun versi sendiri". Cocok untuk riset fitur.
- **Bukan untuk:** memindai rahasia di repo (itu kerja pemindai
  rahasia seperti gitleaks, bukan REA).

## Aturan keras

- Jangan instal Hopper (berbayar) tanpa perintah eksplisit.
- Jangan analisis target di luar izin: hanya program bounty yang
  mengundang, aplikasi milik sendiri, atau target publik pasif.
- Jangan kirim data sensitif (kredensial, kunci akses, kata sandi) ke
  REA — analisis lokal, tapi buktinya (evidence JSON) bisa mengandung
  string dari target; baca sebelum dibagikan.
- Update: `rea update` (global npm) atau `npx rea-agents@latest setup`
  untuk refresh registrasi. Cek versi live sebelum klaim "terbaru".
