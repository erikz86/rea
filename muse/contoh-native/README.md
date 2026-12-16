# Contoh Native Phase 3 (buatan sendiri, ground truth diketahui)

- `taint.c` — uji `dataflow.py c`: sink tainted wajib `system`
  (argv→pass→run_cmd, antar-fungsi) + `strcpy` (fgets→buf); decoy
  sanitize/atoi/konstanta tidak boleh terdeteksi. Statis saja, binary
  tidak dijalankan untuk uji taint.
- `gen_large.py` — generator binary besar: N fungsi rantai (separuh
  jalan, separuh dead candidate) + blob data MB-an + ground truth JSON.
  Build: `gcc -O1 -fno-inline -o large large.c`, salin lalu `strip`
  untuk varian stripped.
- Binary native tanpa instrumentasi diuji dari
  `../contoh-dynamic/dataflow.c` dibangun TANPA hooks.c:
  `gcc -O0 -fno-inline -o dataflow_plain ../contoh-dynamic/dataflow.c`
  lalu `python3 ../native.py run dataflow_plain -- 7` di sandbox.
  Stripped: fungsi internal tidak diklaim, panggilan PLT tetap teramati.
