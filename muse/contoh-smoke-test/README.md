# Contoh Smoke Test — REA + Ghidra

Program C kecil ini dipakai untuk membuktikan REA + Ghidra bekerja
dengan benar. Isinya diketahui, jadi hasil decompile bisa dicocokkan
langsung dengan source — bila cocok, alatnya terbukti; bila tidak,
jangan klaim berhasil.

## Cara build (hanya source yang disertakan — binary TIDAK disertakan)

```bash
gcc -O0 -g smoke_test.c -o smoke_test
./smoke_test
```

## Hasil yang diharapkan

- Output runtime: `add=42 magic=45 grade=GOOD`
- Ukuran binary: sekitar 17.704 byte (ELF x86-64).
- 4 fungsi yang diketahui:
  - `add_numbers` — `a + b`
  - `multiply_by_magic` — `x * 7 + 3`
  - `classify_score` — ambang 90/70/50 → EXCELLENT/GOOD/PASS/FAIL
  - `main` — memanggil ketiganya dengan argumen 40, 2, 6, 85

## Cara uji dengan REA

```bash
# 1. Inventaris fungsi + coverage:
rea list-procedures smoke_test --detail summary \
  --evidence_output procedures.json --json
# Harapan: 25 prosedur (19 lokal + 6 eksternal), coverage complete 25/25,
# alamat 4 fungsi cocok dengan `nm smoke_test`.

# 2. Dekompilasi semua fungsi (direktori output HARUS belum ada):
rea decompile-all smoke_test --output decompiled --json
# Harapan: manifest counts selected 25, requested 25, written 19,
# failed 0, external 6, skipped 0.

# 3. Cocokkan isi decompile dengan source:
# - multiply_by_magic harus berisi: return x * 7 + 3;
# - classify_score harus berisi: ambang 0x5a/0x46/0x32 (= 90/70/50)
#   + string EXCELLENT/GOOD/PASS/FAIL
# - main harus berisi: classify_score(0x55), multiply_by_magic(6),
#   add_numbers(0x28, 2)
```

## Vonis

Bila ketiga cocok: **REA + Ghidra GUNA untuk binary native kecil —
decompile akurat, bukan halu.** Batas: binary besar/stripped belum
teruji — jangan ekstrapolasi tanpa uji dulu.
