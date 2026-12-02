# Template Laporan Hasil REA

> Salin file ini untuk tiap target analisis. Isi hanya dari bukti
> (evidence JSON / pseudocode / output perintah). Bedakan PASTI /
> DUGAAN / BELUM DIKONFIRMASI — jangan campur.

## Target

- Nama/jenis target:
- Ukuran + hash (bila ada):
- Perintah yang dijalankan:
- Tanggal:

## PASTI (terverifikasi dari bukti)

- (Contoh: `list-procedures` → 25 prosedur, coverage complete 25/25.)
- (Contoh: `decompile-all` → written 19, failed 0.)
- (Contoh: fungsi X terdekompilasi, isi cocok dengan fakta yang
  diketahui: ...)

## DUGAAN (masuk akal dari bukti, belum terbukti penuh)

- (Contoh: fungsi Y diduga menangani autentikasi karena memanggil
  ... — perlu pembuktian lanjutan.)

## BELUM DIKONFIRMASI

- (Contoh: perilaku target pada input X belum diuji.)
- (Contoh: cakupan analisis partial — bagian ... belum tercakup.)

## Batas analisis ini

- (Contoh: binary besar/stripped — hasil belum tentu lengkap.)
- (Contoh: satu file bundle minified — fakta semantik minim.)

## Vonis

- (Satu kalimat jujur: alat ini guna / tidak guna untuk target ini,
  dengan bukti di atas.)

## Bukti terlampir

- Evidence JSON:
- Manifest decompile:
- File pseudocode:
