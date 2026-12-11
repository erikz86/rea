# Laporan Hasil Analisis REA

> Salin file ini untuk tiap target analisis. Isi HANYA dari bukti
> (evidence JSON, pseudocode, output perintah). Bedakan PASTI /
> DUGAAN / BELUM DIKONFIRMASI — jangan campur. Sebelum dibagikan,
> jalankan `muse/validate-report.sh` pada file ini.

## Header

- **Tanggal analisis:**
- **Analyzer (agen/orang):**
- **REA version:** (isi dari `rea --version`)
- **Target:** (path + jenis file)
- **SHA256 target:**
- **Ukuran target:**
- **Log directory:** (contoh: `muse/logs/20261209-103000/`)

## Ringkasan Eksekutif

- **Target:** (nama + jenis: binary native / aplikasi JavaScript / APK / ...)
- **Scope:** (bagian target yang dianalisis; bila partial, sebutkan bagiannya)
- **Confidence level keseluruhan:** (PASTI / DUGAAN / BELUM DIKONFIRMASI — pilih yang paling jujur)
- **Status:** (selesai / selesai sebagian / gagal — dengan alasan)
- **Coverage:** (contoh: `list-procedures` 25/25 complete; `decompile-all` written 19, failed 0)
- **Temuan utama:** (2–3 kalimat: apa yang paling penting dari bukti)

## Metodologi

### Tools & Environment

- REA version, provider yang dipakai (contoh: Ghidra 12.2), Java (JDK 25),
  sistem operasi, dan perintah `rea doctor` (ghidra available True/False).
- Semua langkah dijalankan lewat `muse/analyze-safe.sh` (log lengkap di
  log directory di atas) atau, bila manual, catat tiap perintah di sini.

### Langkah yang dijalankan

1. Pre-flight: `rea doctor` — hasil:
2. Snapshot target sebelum analisis: (path arsip snapshot + sha256)
3. Inventaris prosedur: `rea list-procedures` — jumlah prosedur + coverage:
4. Dekompilasi: `rea decompile-all` — manifest counts (selected / requested /
   written / failed / external):
5. Audit manual: (fungsi/area yang dibaca langsung di pseudocode + yang dicocokkan
   dengan fakta yang diketahui)
6. Validasi silang: (bukti kedua yang menguatkan temuan — bila ada)

### Validation checklist

- [ ] `statistics` di evidence dicek SEBELUM klaim hasil (bukan hanya exit 0)
- [ ] Angka manifest (`written` vs `failed`) dicatat apa adanya
- [ ] Isi decompile dicocokkan dengan fakta yang diketahui (nama, konstanta, string)
- [ ] Temuan yang tidak punya bukti ditulis sebagai DUGAAN / BELUM DIKONFIRMASI

## Temuan

### PASTI (confidence 95%+, terverifikasi dari bukti)

Untuk tiap temuan PASTI, tulis: **Evidence** (file + baris/alamat yang
membuktikan), **langkah reproduksi** (perintah yang bisa diulang orang lain),
**dampak** (apa artinya bagi target), dan **validasi silang** (bukti kedua
yang menguatkan, bila ada).

- (Contoh: `list-procedures` → 25 prosedur, coverage complete 25/25 —
  evidence: `procedures-evidence.json`.)
- (Contoh: `decompile-all` → written 19, failed 0 —
  evidence: `decompile-manifest.json`.)
- (Contoh: fungsi X terdekompilasi, isi cocok dengan fakta yang diketahui —
  evidence: `decompiled/<alamat>.c`, konstanta ...)

### DUGAAN (confidence 60–80%, masuk akal dari bukti, belum terbukti penuh)

Untuk tiap temuan DUGAAN, tulis: **alasan ragu** (apa yang belum terbukti)
dan **cara verifikasi** (langkah konkret untuk menaikkan jadi PASTI atau
menjatuhkannya).

- (Contoh: fungsi Y diduga menangani autentikasi karena memanggil ... —
  perlu pembuktian lanjutan: ...)

### BELUM DIKONFIRMASI (belum ada bukti cukup)

Untuk tiap poin, tulis: **status** (apa yang sudah dicoba), **indikasi**
(bila ada), **blocker** (apa yang menghalangi), dan **next steps**.

- (Contoh: perilaku target pada input X belum diuji — blocker: ...)
- (Contoh: cakupan analisis partial — bagian ... belum tercakup.)

## Batasan Analisis

### Teknis

- (Contoh: binary besar/stripped — hasil belum tentu lengkap.)
- (Contoh: satu file bundle minified — fakta semantik minim.)
- (Contoh: provider ... tidak terkonfigurasi, jadi ... tidak diuji.)

### Scope

- (Contoh: hanya fungsi ... yang dianalisis; area ... di luar scope.)
- (Contoh: analisis statis saja — perilaku runtime tidak diamati.)

### Uncertainty

- (Contoh: pseudocode adalah output decompiler, bukan source asli —
  nama variabel dan struktur bisa berbeda dari aslinya.)

## Rekomendasi

### Immediate Actions

- (Contoh: laporkan temuan ... secara resmi ke ...)

### Further Investigation

- (Contoh: uji ... di lingkungan sendiri untuk mengonfirmasi DUGAAN ...)

### Remediation

- (Contoh: bila temuan adalah celah, saran perbaikan ... — hanya bila
  target mengizinkan dan laporan ditujukan ke pemilik target.)

## Lampiran

- **Files:** (daftar file bukti: evidence JSON, manifest, pseudocode)
- **References:** (tautan program bounty / dokumentasi target / issue terkait)
- **Log directory:** (path lengkap log analisis ini)

## Checklist Integritas

- [ ] Data sensitif dihapus dari laporan (tidak ada kredensial, kata sandi,
  atau kunci rahasia yang tertulis)
- [ ] Setiap temuan punya referensi bukti (file evidence / pseudocode)
- [ ] Batasan analisis didokumentasikan di atas
- [ ] Confidence terklasifikasi (PASTI / DUGAAN / BELUM DIKONFIRMASI)
- [ ] Laporan lolos `muse/validate-report.sh` (errors = 0)
- [ ] Second party review: (nama + tanggal — bila ada)
- [ ] Target legal/sah untuk dianalisis (izin program / milik sendiri /
  target publik pasif)
- [ ] Tidak ada overclaim (tidak ada klaim di luar bukti)

## Disclaimer

Analisis ini BERSIFAT STATIS dan terbatas pada bukti yang tercantum di
Lampiran. Temuan DUGAAN dan BELUM DIKONFIRMASI memerlukan validasi
lanjutan sebelum dipakai sebagai dasar keputusan. Pseudocode adalah
output decompiler, bukan source asli target.
