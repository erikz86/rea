# Seksi README untuk Agen Muse — USULAN (belum digabung ke README.md)

> File ini adalah USULAN tambahan untuk README.md upstream. Belum
> digabung karena penggabungan butuh perintah git di dalam clone yang
> saat ini ditahan oleh pemeriksaan keamanan. Isi di bawah ini siap
> ditempel ke README.md (di bawah quick start upstream) sesudah
> disetujui.

---

## Untuk Agen Muse

Fork ini menambah lapisan adaptasi Muse di folder `muse/` — supaya agen
Muse bisa memakai REA lewat perintah CLI (Muse tidak punya sambungan
MCP langsung ke REA). Kode upstream tidak diubah.

### Mulai (Muse)

```bash
npm install -g rea-agents   # CLI rea v7.0.0
rea doctor --json           # cek kesiapan (butuh Ghidra 12.2 + JDK 25)
```

Panduan lengkap (Bahasa Indonesia, umum + spesifik):
[`muse/PANDUAN.md`](muse/PANDUAN.md). Skill agen:
[`muse/SKILL.md`](muse/SKILL.md).

### Alur yang terbukti

1. `rea list-procedures <binary>` — inventaris fungsi + coverage.
2. `rea decompile-all <binary> --output <dir-kosong>` — pseudocode
   tiap fungsi + manifest (written harus sama dengan fungsi lokal,
   failed harus 0).
3. Cek `statistics` di evidence SEBELUM melapor — jangan klaim hasil
   hanya dari exit 0.
4. Tulis laporan pakai [`muse/LAPORAN-template.md`](muse/LAPORAN-template.md),
   bedakan PASTI / DUGAAN / BELUM DIKONFIRMASI.

Contoh yang terbukti jalan: [`muse/contoh-smoke-test/`](muse/contoh-smoke-test/)
(binary C kecil, 25 prosedur, decompile 19/19, failed 0).

### Batas yang terbukti

- Satu file bundle JavaScript minified besar (5,8 MB): hasil semantik
  hampir kosong — audit manual lebih banyak menghasilkan.
- Binary besar/stripped: belum teruji, jangan ekstrapolasi.
- JDK 21 ditolak provider Ghidra — wajib JDK 25. Hopper berbayar —
  jangan diinstal tanpa perintah eksplisit.

### Aturan pakai (defensif)

Hanya target yang diizinkan (program bounty yang mengundang, aplikasi
milik sendiri, target publik pasif). Pembuktian di fork/testnet/akun
sendiri, laporkan resmi. Jangan exploit live, jangan ambil dana orang
lain, jangan uji di luar izin program. Jangan kirim data sensitif
(kredensial, kunci akses, kata sandi) ke REA.
