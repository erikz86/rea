# Panduan REA untuk Agen Muse (Bahasa Indonesia)

> Fork dari https://github.com/morluto/rea (lisensi MIT, atribusi tetap).
> Lapisan adaptasi Muse ada di folder `muse/`. Kode upstream tidak diubah.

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

## Bagian Spesifik — Cara pakai yang terbukti

### Alur yang benar (jangan one-shot)

1. **Inventaris dulu** — `list-procedures` untuk daftar fungsi +
   coverage. Bila coverage tidak complete, jangan klaim hasil lengkap.
2. **Dekompilasi** — `decompile-all` untuk pseudocode tiap fungsi +
   manifest. Cek counts: `written` harus sama dengan jumlah fungsi
   lokal, `failed` harus 0.
3. **Cek statistik bukti** — buka evidence JSON, periksa
   `statistics` (visited_ast_nodes, modules, routes, findings).
   Jangan klaim "REA sudah menganalisis X" hanya dari exit 0 + file
   evidence ada.
4. **Cocokkan dengan fakta yang diketahui** — nama fungsi, konstanta,
   string. Bila tidak cocok, laporkan apa adanya.
5. **Tulis laporan** — pakai template `muse/LAPORAN-template.md`,
   bedakan PASTI / DUGAAN / BELUM DIKONFIRMASI.

### Perintah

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

### Contoh yang terbukti: smoke test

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

### Batas yang terbukti (jangan dilanggar)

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
