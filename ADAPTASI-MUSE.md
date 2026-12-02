# Adaptasi Muse untuk Fork REA

> Fork dari https://github.com/morluto/rea (lisensi MIT, atribusi tetap).
> Repo fork: https://github.com/erikz86/rea (publik).
> Kode upstream TIDAK diubah — semua tambahan ada di folder `muse/`
> (dan file ini). Total tambahan: 7 file, 22.489 byte.

## Apa ini

REA (Reverse Engineer Anything) adalah alat open-source untuk membongkar
cara kerja aplikasi tanpa kode sumbernya. Fork ini menambah lapisan
adaptasi supaya **agen Muse** bisa memakai REA lewat perintah CLI
(Muse tidak punya sambungan MCP langsung ke REA), dengan alur kerja
yang sudah terverifikasi, panduan Bahasa Indonesia, dan aturan pakai
defensif (belajar + audit + lapor resmi — bukan merusak).

## Daftar tambahan (file + fungsi + kegunaan)

| File | Ukuran | Fungsi & kegunaan |
|---|---|---|
| `muse/SKILL.md` | 6.059 byte | **Skill agen Muse (umum + spesifik).** Umum: apa itu REA, instalasi terverifikasi (CLI v7.0.0, Ghidra 12.2, JDK 25), perintah yang terbukti. Spesifik: alur kerja list-procedures → decompile-all → cek statistik bukti; hasil smoke test (25 prosedur, decompile 19/19, failed 0); batas yang terbukti (bundle JS minified besar lemah, binary besar/stripped belum teruji); aturan defensif + aturan PASTI/DUGAAN/BELUM DIKONFIRMASI. Kegunaan: agen Muse langsung tahu cara pakai REA yang benar tanpa mengarang. |
| `muse/PANDUAN.md` | 6.585 byte | **Panduan lengkap Bahasa Indonesia (umum + spesifik).** Umum: penjelasan awam (REA itu alat membongkar aplikasi), apa yang bisa dibongkar, untuk siapa, apa yang tidak bisa. Spesifik: instalasi langkah demi langkah (npm + Ghidra + JDK 25 + JAVA_HOME menetap), perintah terbukti, contoh smoke test, batas terbukti, aturan pakai defensif. Kegunaan: siapa pun (termasuk bukan developer) bisa memasang dan memakai REA mengikuti panduan ini. |
| `muse/contoh-smoke-test/smoke_test.c` | 636 byte | **Source program C kecil untuk uji.** 4 fungsi yang isinya diketahui (add_numbers, multiply_by_magic `x*7+3`, classify_score ambang 90/70/50, main). Kegunaan: bahan uji — hasil decompile bisa dicocokkan langsung dengan source, jadi terbukti alatnya bekerja atau tidak. Hanya source yang disertakan; binary TIDAK disertakan. |
| `muse/contoh-smoke-test/README.md` | 1.760 byte | **Cara build + hasil yang diharapkan untuk contoh di atas.** Perintah `gcc`, output runtime (`add=42 magic=45 grade=GOOD`), perintah REA yang dijalankan, dan angka yang harus cocok (25 prosedur, decompile 19/19, failed 0). Kegunaan: siapa pun bisa mengulang smoke test yang sama dan memperoleh vonis yang sama. |
| `muse/LAPORAN-template.md` | 1.201 byte | **Template laporan hasil analisis.** Bagian PASTI / DUGAAN / BELUM DIKONFIRMASI + batas analisis + vonis + bukti terlampir. Kegunaan: setiap hasil REA dilaporkan dengan format yang sama, jadi bisa diverifikasi sebelum dipakai. |
| `muse/README-MUSE.md` | 2.150 byte | **Usulan seksi README untuk agen Muse (belum digabung).** Berisi langkah awal, alur terbukti, batas, dan aturan defensif — siap ditempel ke README.md upstream sesudah disetujui. Kegunaan: pengunjung repo langsung melihat cara pakai REA untuk agen Muse tanpa membaca seluruh panduan. |
| `ADAPTASI-MUSE.md` | 4.098 byte | **File ini.** Daftar seluruh tambahan + fungsi dan kegunaannya. Kegunaan: pemilik repo bisa memeriksa apa saja yang berubah dari master sebelum menyetujui push. |

## Yang TIDAK diubah

- `src/`, `tests/`, `website/`, dan seluruh kode upstream: TIDAK disentuh.
- `README.md` upstream: BELUM diubah — seksi Muse masih berupa usulan
  di `muse/README-MUSE.md`, menunggu persetujuan pemilik sebelum digabung.
- Lisensi MIT + atribusi morluto: TETAP. Kode upstream tidak diklaim
  sebagai buatan sendiri.

## Keamanan (untuk publik)

- Tambahan di atas TIDAK mengandung: nilai rahasia apa pun, email,
  alamat wallet, nama/isi repo privat, jalur internal, atau panduan
  merusak/exploit.
- Edukasi di sini HANYA defensif: belajar cara kerja aplikasi, audit
  kode sendiri, dan lapor celah resmi.
- Sebelum push, seluruh tambahan dipindai rahasia (grep pola + cek nama
  file) — hasil wajib NOL temuan.
