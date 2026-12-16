# Untuk Agen Muse (Fork REA)

> Lapisan adaptasi Muse di folder `muse/`. Kode upstream tidak diubah.
> Keamanan agen: [`KEAMANAN-AGEN.md`](KEAMANAN-AGEN.md) — wajib dibaca
> sebelum menganalisis target apa pun.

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

Jalur aman satu perintah (snapshot + doctor + list + decompile +
validasi manifest): `./muse/analyze-safe.sh <target>`. Pemulihan:
`./muse/recovery.sh help`. Quality gate laporan:
`./muse/validate-report.sh <laporan.md>`. Inventaris bundle JS
minified tanpa eksekusi: `python3 muse/bundle-scan.py <bundle.js>`.
Tahap 1 Master Directive: environment check
`python3 muse/env-check.py`, lapisan semantik
`python3 muse/semantic.py callgraph|apimap <target>`, suite regresi +
benchmark `python3 muse/regression.py`, peta gap
[`GAP-ANALYSIS.md`](GAP-ANALYSIS.md), sandbox dynamic terverifikasi
[`SANDBOX-DYNAMIC.md`](SANDBOX-DYNAMIC.md).
Phase 2 Dynamic + Data Flow: `python3 muse/dynamic.py run|run-js
<target> --strace --evidence-dir DIR --report laporan.md` (sandbox,
probe isolasi tiap eksekusi, strace/instrumentasi/cpu-prof, korelasi
callgraph, overhead), `python3 muse/dataflow.py js|chain ...` (taint
antar-fungsi + verifikasi input->output), sampel ground truth
[`contoh-dynamic/`](contoh-dynamic/). Regresi 11/11 tanpa binary.
Arsitektur flowchart (16 Des 2026): [`ARSITEKTUR.md`](ARSITEKTUR.md) —
Security Controller, Feedback Loop, Evidence Store, Report Validator
di `python3 muse/architecture.py`; `dynamic.py --report` hanya menulis
Verified Report yang lulus validator (klaim PASTI wajib rujukan bukti
`[ev-NNN]` di Evidence Store).

### Status kemampuan (smoke test 16 Des 2026)

**PASTI (terbukti di mesin ini, REA 7.0.0 + Ghidra 12.2 + JDK 25):**

- Binary C kecil normal: `list-procedures` menemukan
  add_numbers/multiply_by_magic/classify_score/main.
- Binary C kecil **stripped** buatan sendiri (14.472 byte) lewat
  `analyze-safe.sh`: coverage 21/21, decompile written 15,
  failed 0, external 6, verdict LULUS.
- Bundle JS minified contoh buatan sendiri (44.597 byte, 1 baris):
  `bundle-scan.py` menemukan 300/300 path `/api/...`, 300 fetch,
  300 fungsi, 300 arrow function, URL dan string penanda — akurat
  terhadap isi yang dibuat, lengkap dengan offset untuk verifikasi.

**DUGAAN:**

- Binary stripped ukuran menengah berperilaku mirip contoh kecil;
  belum diuji di atas ~15 KB.

**BELUM DIKONFIRMASI / batas terbukti:**

- Satu file bundle JavaScript minified besar (5,8 MB): hasil semantik
  REA hampir kosong — pakai `bundle-scan.py` sebagai peta awal +
  audit manual, jangan jadikan REA satu-satunya alat di sini.
- Binary besar (MB-an) dan stripped besar: belum teruji, jangan
  ekstrapolasi dari smoke test kecil.
- JDK 21 ditolak provider Ghidra — wajib JDK 25. Hopper berbayar —
  jangan diinstal tanpa perintah eksplisit.

### Aturan pakai (defensif)

Hanya target yang diizinkan (program bounty yang mengundang, aplikasi
milik sendiri, target publik pasif). Pembuktian di fork/testnet/akun
sendiri, laporkan resmi. Jangan exploit live, jangan ambil dana orang
lain, jangan uji di luar izin program. Jangan kirim data sensitif
(kredensial, kunci akses, kata sandi) ke REA.
