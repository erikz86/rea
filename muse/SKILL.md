# REA untuk Agen Muse — Reverse Engineer Anything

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

## Alur kerja yang terbukti (jangan one-shot)

1. `list-procedures` dulu — inventaris fungsi + coverage. Bila
   coverage tidak complete, jangan klaim hasil lengkap.
2. `decompile-all` — pseudocode tiap fungsi + manifest. Cek counts:
   `written` harus sama dengan fungsi lokal, `failed` harus 0.
3. Cek `statistics` di evidence SEBELUM melapor (visited_ast_nodes,
   modules, routes, findings). Jangan klaim "REA sudah menganalisis X"
   hanya dari exit 0 + file evidence ada.
4. Cocokkan isi decompile dengan fakta yang diketahui (nama fungsi,
   konstanta, string). Bila tidak cocok, laporkan apa adanya.
5. Tulis laporan mengikuti template `muse/LAPORAN-template.md` dan
   bedakan PASTI / DUGAAN / BELUM DIKONFIRMASI.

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

## Pemakaian

- **Bug bounty (defensif saja, prioritas 1):** target web/dApp
  multi-file → coba REA dulu untuk peta permukaan (endpoint, alur
  auth, IPC); target bundle minified satu file → audit manual seperti
  biasa, REA hanya pelengkap. Target binary native / APK / .NET →
  langsung pakai `list-procedures` + `decompile-all`. Selalu DEFENSIF:
  analisis pasif + pembuktian di fork/testnet/akun sendiri, laporkan
  resmi. JANGAN pakai REA untuk exploit live, mengambil dana orang
  lain, atau menguji di luar izin program bounty.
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
