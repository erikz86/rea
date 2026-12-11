# Panduan REA untuk Agen Muse (Bahasa Indonesia)

> Fork dari https://github.com/morluto/rea (lisensi MIT, atribusi tetap).
> Lapisan adaptasi Muse ada di folder `muse/`. Kode upstream tidak diubah.
> Aturan lengkap ada di `muse/SKILL.md` — panduan ini adalah cara pakai
> langkah-demi-langkahnya.

---

## Quick Start

```bash
# 1. Instal REA (bila belum ada)
npm install -g rea-agents
rea --version        # harus: 7.0.0 (atau lebih baru)

# 2. Cek environment (Ghidra + JDK 25)
rea doctor --json    # ghidra available harus True

# 3. Validasi target (file yang diizinkan untuk dianalisis)
muse/recovery.sh validate-target <target>

# 4. Jalankan analisis aman (semua output masuk muse/logs/<timestamp>/)
muse/analyze-safe.sh <target>

# 5. Kumpulkan bukti
muse/recovery.sh extract-evidence muse/logs/<timestamp>

# 6. Tulis laporan (salin muse/LAPORAN-template.md, isi dari bukti)
# 7. Quality gate — laporan harus lulus sebelum dibagikan
muse/validate-report.sh <laporan.md>
```

---

## Bagian Umum — Apa itu REA dan untuk apa

### REA itu apa, dalam bahasa awam

REA (Reverse Engineer Anything) adalah alat untuk **membongkar cara kerja
aplikasi tanpa kode sumbernya**. Ibarat membuka mesin untuk melihat isinya:
kamu beri file aplikasi, REA menampilkan daftar fungsi, logika, dan alur
kerjanya dalam bentuk yang bisa dibaca manusia.

### Apa yang bisa dibongkar

- Program/binary native (Windows/Linux/macOS)
- Aplikasi JavaScript/Electron dan website (bundle JS, aplikasi web)
- Aplikasi .NET dan Android (APK)
- Firmware dan aktivitas runtime/jaringan aplikasi

### Untuk siapa

- **Agen Muse** — skill dan alur kerja di folder `muse/` ini dibuat supaya
  agen Muse bisa memakai REA lewat perintah CLI (Muse tidak punya
  sambungan MCP langsung ke REA).
- **Pembelajar** — memahami cara kerja aplikasi yang disukai, lalu
  membangun versi sendiri dengan cara sendiri.
- **Bug bounty (defensif)** — mempelajari target yang mengundang
  pengujian, menemukan celah, membuktikannya di lingkungan sendiri,
  lalu melaporkannya resmi. BUKAN untuk merusak, mencuri dana, atau
  menguji di luar izin.

### Yang TIDAK bisa dilakukan REA

- REA tidak menulis ulang aplikasi jadi untukmu; ia hanya menjelaskan
  cara kerja yang sudah ada.
- REA tidak menjamin hasil 100% benar — hasilnya berupa Evidence
  (fakta + batasan). Selalu verifikasi sebelum dipakai.
- REA bukan pemindai rahasia: untuk mencegah kredensial ter-commit
  ke repo, pakai pemindai rahasia (misalnya gitleaks), bukan REA.

---

## Bagian Spesifik — Instalasi (yang terverifikasi)

### 1. Pasang CLI REA

```bash
npm install -g rea-agents
rea --version        # harus: 7.0.0 (atau lebih baru)
rea --help           # daftar perintah
rea doctor --json    # cek kesiapan
```

### 2. Pasang Ghidra 12.2 (gratis) — mesin dekompilasi

Ghidra adalah mesin yang mengubah binary menjadi pseudocode yang bisa
dibaca. Unduh dari situs resmi Ghidra, ekstrak, lalu daftarkan jalurnya
ke REA (lihat `rea doctor` bila belum terdeteksi).

- **Jangan** instal Hopper (berbayar) tanpa perintah eksplisit.
- IDA berbayar/tertutup — lewati.

### 3. Java WAJIB JDK 25

REA butuh **JDK 25 (64-bit, full JDK)** untuk provider Ghidra.

- **JDK 21 DITOLAK** oleh provider Ghidra REA — jangan pakai.
- Atur `JAVA_HOME` sekali supaya berlaku di semua shell baru, contoh:

```bash
export JAVA_HOME="<direktori-jdk-25>"
```

Tambahkan baris itu ke `~/.bashrc` dan `~/.profile`, lalu verifikasi
dengan shell login bersih (tanpa set manual):

```bash
env -i bash -lc 'echo $JAVA_HOME; rea doctor'
```

JAVA_HOME harus terisi dan `rea doctor` harus melapor ghidra
available True. Bila `rea doctor` keseluruhan melapor `healthy:
false` karena provider ida/jadx tidak terkonfigurasi, itu NORMAL —
yang penting provider ghidra sehat.

---

## Alur yang Terbukti

Alur ini sudah terbukti jalan (smoke test, lihat di bawah). Jangan
one-shot — ikuti urutan ini:

1. **Inventaris fungsi** — `list-procedures` untuk daftar fungsi +
   coverage. Bila coverage tidak complete, jangan klaim hasil lengkap.
2. **Dekompilasi semua** — `decompile-all` untuk pseudocode tiap fungsi
   + manifest. Cek counts: `written` harus sama dengan jumlah fungsi
   lokal, `failed` harus 0.
3. **Validasi manifest** — buka manifest, catat `selected / requested /
   written / failed / external` apa adanya.
4. **Cek statistics** — buka evidence JSON, periksa `statistics`
   (visited_ast_nodes, modules, routes, findings). Jangan klaim "REA
   sudah menganalisis X" hanya dari exit 0 + file evidence ada.
5. **Tulis laporan** — pakai template `muse/LAPORAN-template.md`,
   bedakan PASTI / DUGAAN / BELUM DIKONFIRMASI.
6. **Quality gate** — `muse/validate-report.sh <laporan.md>` harus
   lulus (exit 0) sebelum laporan dibagikan.

Cara termudah menjalankan langkah 1–4: `muse/analyze-safe.sh <target>`
— script itu melakukan semuanya + snapshot + SUMMARY.md otomatis.

### Perintah (yang terbukti jalan)

```bash
# Inventaris fungsi + coverage (native, Ghidra):
rea list-procedures <binary> --detail summary \
  --evidence_output <file.json> --json

# Dekompilasi semua fungsi (direktori output HARUS belum ada):
rea decompile-all <binary> --output <dir-kosong> --json

# Satu fungsi saja:
rea decompile <binary> --procedure <nama-fungsi>

# Aplikasi JavaScript multi-file:
rea analyze-javascript-application <dir-aplikasi> --detail summary \
  --evidence_output <file.json> --json

# Cek kesiapan + kapabilitas:
rea doctor --json
rea capabilities
```

---

## Contoh yang Terbukti Jalan: Smoke Test

Contoh lengkap ada di `muse/contoh-smoke-test/` — program C kecil
(4 fungsi yang isinya diketahui) beserta cara build dan hasil yang
diharapkan. Ringkasnya:

- Binary uji 17.704 byte: `add_numbers`, `multiply_by_magic`
  (`x * 7 + 3`), `classify_score` (ambang 90/70/50), `main`.
  Output runtime: `add=42 magic=45 grade=GOOD`.
- `list-procedures` → 25 prosedur (19 lokal + 6 eksternal),
  coverage complete 25/25, alamat 4 fungsi cocok dengan `nm`.
- `decompile-all` → 19/19 file pseudocode, failed 0. Isi decompile
  SAMA PERSIS dengan source (konstanta 7/3/90/70/50, string
  EXCELLENT/GOOD/PASS/FAIL).
- **Vonis: REA + Ghidra GUNA untuk binary native kecil — decompile
  akurat, bukan halu.**

Untuk mengulang sendiri:

```bash
muse/analyze-safe.sh muse/contoh-smoke-test/smoke_test
# Harapkan: coverage complete 25/25, manifest written 19, failed 0.
```

---

## Batas yang Terbukti (jangan dilanggar)

- **Satu file bundle JavaScript minified 5,8 MB: LEMAH.** One-shot CLI
  hampir tidak menghasilkan fakta semantik (visited_ast_nodes 0,
  modules 0, routes 0), padahal grep mentah menemukan fakta kunci di
  file yang sama. Untuk target seperti ini, audit manual lebih banyak
  menghasilkan; REA hanya pelengkap.
- **Binary besar / stripped: BELUM teruji.** Jangan ekstrapolasi hasil
  smoke test ke target besar tanpa uji dulu.
- Direktori `--output` decompile-all HARUS belum ada (bila ada, error
  "Output directory already exists" — hapus dulu atau pakai --resume).
- Heap default 1024 MiB bisa habis pada target besar; ulangi dengan
  `--max-heap-mb 4096` bila kehabisan heap.
- **JDK 21 DITOLAK** provider Ghidra REA — selalu JDK 25.
- **Hopper berbayar** — jangan instal tanpa perintah eksplisit + dana.

---

## Recovery Procedures

### Jika `rea decompile-all` gagal di tengah

1. Buka manifest (`decompile-manifest.json` di log directory) — catat
   `written` vs `failed` apa adanya.
2. Jalankan `muse/recovery.sh retry-failed <log-dir>` — prosedur gagal
   ditulis ke `failed-ids.txt` + instruksi retry manual.
3. Retry satu prosedur: `rea decompile <target> --procedure <id>`.
   Bila banyak yang gagal: `rea decompile-all <target> --output <dir-yang-sama> --resume --json`.
4. Bila masih gagal, coba provider lain (bila tersedia) atau audit manual
   fungsi itu, lalu dokumentasikan sebagai BELUM DIKONFIRMASI — jangan
   klaim berhasil.
5. Bila target dicurigai berubah/rusak: `muse/recovery.sh restore-snapshot
   <snapshot.tar.gz>` untuk memulihkan salinan target dari snapshot.

### Jika evidence tidak konsisten

1. Reset ke snapshot: `muse/recovery.sh restore-snapshot <snapshot.tar.gz>`.
2. Bersihkan cache: `muse/recovery.sh clear-cache`.
3. Ulangi analisis dengan verbose (jalankan `analyze-safe.sh` lagi —
   log baru dibuat per timestamp, log lama tidak ditimpa).
4. Verifikasi manual: cocokkan isi decompile dengan fakta yang diketahui
   (nama fungsi, konstanta, string) sebelum melapor.

### Jika agen overclaim hasil

1. Cross-check dengan audit manual: buka binary di Ghidra (atau
   Hopper bila tersedia dan diizinkan), baca pseudocode fungsi kunci.
2. Uji rekonstruksi: jalankan ulang perintah yang sama, bandingkan
   manifest counts.
3. Dokumentasikan ketidakpastian: turunkan temuan ke DUGAAN atau
   BELUM DIKONFIRMASI di laporan, dan jalankan
   `muse/validate-report.sh` lagi.

---

## Troubleshooting

| Gejala | Penyebab umum | Perbaikan |
|---|---|---|
| `rea doctor` gagal / ghidra available False | JAVA_HOME kosong atau menunjuk JDK 21 | Set `JAVA_HOME` ke JDK 25 (64-bit, full); verifikasi `env -i bash -lc 'rea doctor'` |
| `rea doctor` melapor `healthy: false` keseluruhan | Provider ida/jadx tidak terkonfigurasi | NORMAL — yang penting ghidra available True |
| Dekompilasi lambat / macet | Target besar, heap habis | Ulangi dengan `--max-heap-mb 4096` (atau via `analyze-safe.sh --heap-mb 4096`) |
| Manifest menunjukkan `failed` > 0 | Sebagian fungsi gagal didekompilasi | `muse/recovery.sh retry-failed <log-dir>` |
| `Output directory already exists` | Direktori output decompile-all sudah ada | Hapus dulu atau pakai `--resume` |
| Validasi laporan gagal (exit 1) | Section hilang / data sensitif / terlalu pendek | Baca daftar error `validate-report.sh`, perbaiki laporan, jalankan lagi |
| `rea` tidak ditemukan | PATH belum memuat direktori instalasi global npm | Tambahkan direktori bin npm global ke PATH (contoh: `$HOME/.npm-global/bin`) |

---

## Best Practices

1. **Selalu pakai safe wrapper** (`muse/analyze-safe.sh`) — jangan
   jalankan `rea decompile-all` mentah bila hasilnya akan dilaporkan.
2. **Validasi sebelum melapor** — cek manifest counts + statistics
   evidence SEBELUM menulis klaim apa pun.
3. **Dokumentasikan semuanya** — tiap analisis punya log directory
   sendiri (timestamp), snapshot, dan SUMMARY.md.
4. **Cross-validate temuan** — satu bukti saja belum cukup untuk PASTI;
   cari bukti kedua (fungsi lain, string, konstanta, runtime).
5. **Ethical first** — hanya target yang diizinkan; pembuktian di
   fork/testnet/akun sendiri; laporkan resmi.
6. **Jangan overclaim** — bila ragu, tulis BELUM DIKONFIRMASI.
7. **Jangan kirim data sensitif** — baca evidence JSON sebelum dibagikan;
   evidence bisa mengandung string dari target.

---

## File Structure

```
muse/
├── SKILL.md               # Skill defensif (checklist, workflow 4 fase, recovery, etika)
├── PANDUAN.md             # Panduan ini (quick start, alur, troubleshooting)
├── LAPORAN-template.md    # Template laporan (lolos validate-report.sh)
├── README-MUSE.md         # Ringkasan adaptasi Muse di fork ini
├── analyze-safe.sh        # Wrapper analisis aman (doctor, snapshot, decompile, validasi)
├── validate-report.sh     # Quality gate laporan (section, sensitif, confidence, bukti)
├── recovery.sh            # Utilitas pemulihan (retry, restore, cache, evidence)
├── .gitignore             # logs/ tidak di-commit
├── logs/                  # (dibuat otomatis, tidak di-commit) hasil analisis per timestamp
│   └── <YYYYMMDD-HHMMSS>/
│       ├── analyze.log
│       ├── doctor.json
│       ├── procedures-evidence.json
│       ├── list-procedures.json
│       ├── decompiled/ (+ decompile-index.json)
│       ├── decompile-manifest.json
│       ├── snapshot/target.tar.gz (+ target.sha256)
│       └── SUMMARY.md
└── contoh-smoke-test/      # Contoh uji: program C kecil + cara build + hasil harapan
    ├── README.md
    └── smoke_test.c
```

---

## Commands Reference

| Command | Fungsi | Kapan dipakai |
|---|---|---|
| `rea --version` | Tampilkan versi CLI | Verifikasi instalasi |
| `rea --help` | Daftar perintah CLI | Cari perintah yang benar (jangan karang) |
| `rea doctor --json` | Cek kesiapan (node, engine, registrasi) | Pre-flight sebelum analisis |
| `rea capabilities` | Kapabilitas provider + efek samping | Sebelum memakai provider baru |
| `rea list-procedures <bin> --detail summary --evidence_output <f.json> --json` | Inventaris fungsi + coverage | Langkah 1 tiap analisis native |
| `rea decompile-all <bin> --output <dir-baru> --json` | Pseudocode semua fungsi + manifest | Langkah 2 tiap analisis native |
| `rea decompile <bin> --procedure <nama>` | Pseudocode satu fungsi | Retry satu fungsi gagal / cek manual |
| `rea analyze-javascript-application <dir> --detail summary --evidence_output <f.json> --json` | Analisis aplikasi JS multi-file | Target aplikasi JavaScript/Electron |
| `muse/analyze-safe.sh <target> [--heap-mb N]` | Analisis aman end-to-end + log + SUMMARY.md | Setiap analisis yang akan dilaporkan |
| `muse/validate-report.sh <laporan.md>` | Quality gate laporan | Sebelum laporan dibagikan |
| `muse/recovery.sh help` | Daftar perintah pemulihan | Bila ada yang gagal / perlu bukti |
| `muse/recovery.sh retry-failed <log-dir>` | Daftar prosedur gagal + instruksi retry | Manifest menunjukkan failed > 0 |
| `muse/recovery.sh restore-snapshot <file> [dest]` | Pulihkan target dari snapshot tar | Target dicurigai berubah/rusak |
| `muse/recovery.sh clear-cache` | Hapus cache REA | Cache dicurigai bermasalah |
| `muse/recovery.sh validate-target <target>` | Validasi cepat target + pre-flight | Sebelum analisis |
| `muse/recovery.sh extract-evidence <log-dir>` | Salin hasil ke evidence/ + INDEX.md | Kumpulkan bukti untuk dibagikan |

---

## Aturan pakai (defensif)

1. Hanya analisis target yang diizinkan: program bounty yang
   mengundang, aplikasi milik sendiri, atau target publik pasif.
2. Pembuktian hanya di fork/testnet/akun sendiri; laporkan resmi.
   Jangan exploit live, jangan ambil dana orang lain, jangan uji di
   luar izin program.
3. Jangan kirim data sensitif (kredensial, kunci akses, kata sandi)
   ke REA. Analisis jalan lokal, tapi evidence JSON bisa mengandung
   string dari target — baca sebelum dibagikan.
4. Jangan klaim hasil yang tidak ada buktinya. Bila ragu, tulis
   BELUM DIKONFIRMASI.
5. Update: `rea update` (global npm) atau `npx rea-agents@latest setup`.
   Cek versi live sebelum klaim "terbaru".
