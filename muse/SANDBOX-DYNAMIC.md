# Sandbox Dynamic Analysis — Desain + Verifikasi Isolasi

Target tidak dipercaya TIDAK dijalankan di host utama. Dynamic analysis
hanya di sandbox yang isolasinya terverifikasi tes, bukan diasumsikan.

## Mekanisme terverifikasi di VM ini (16 Des 2026)

Kombinasi dua lapis (satu lapis saja tidak cukup di VM ini):

```bash
unshare -rn bwrap \
  --ro-bind /usr /usr --ro-bind /lib /lib --ro-bind /lib64 /lib64 \
  --dev /dev --tmpfs /tmp --die-with-parent --clearenv \
  --ro-bind <target> /target /target
```

- `unshare -rn`: namespace jaringan + user baru (tanpa rute keluar).
- `bwrap`: filesystem minimal read-only (tanpa /home, tanpa /etc),
  environment dikosongkan (`--clearenv`: tidak ada API key/token warisan).
- Catatan VM ini: `bwrap --unshare-net` gagal
  (`loopback: Failed RTM_NEWADDR`), dan `--proc` di dalam unshare gagal
  mount — karena itu kombinasi di atas, bukan bwrap sendirian.

## Bukti isolasi (regression.py, probe buatan sendiri)

```
home=(none) hostname_readable=0 net_connect=0
```

Artinya: HOME tidak ada, /etc/hostname tidak terbaca, koneksi TCP ke
1.1.1.1:53 gagal. Tes ini jalan tiap regresi; bila gagal, dynamic
analysis DILARANG sampai isolasi terbukti lagi — kembali ke static.

## Syarat sebelum menjalankan target sungguhan

1. `python3 muse/regression.py --skip-binary` lulus termasuk tes sandbox.
2. Target di-bind read-only, output hanya ke tmpfs /tmp sandbox.
3. Batas waktu + CPU/RAM (timeout, ulimit) ditetapkan sebelum jalan.
4. Tidak ada kredensial, sesi, atau jaringan internal yang bisa dijangkau.
5. Hasil runtime dicatat sebagai bukti terpisah dari hasil statis,
   dibedakan PASTI/DUGAAN/BELUM DIKONFIRMASI di laporan.

## Phase 2 — Dynamic Analysis Engine (16 Des 2026)

`muse/dynamic.py` runner umum: probe isolasi sebelum TIAP eksekusi
(gagal = batal, kembali static), prlimit CPU/AS/fsize/nproc + timeout,
satu-satunya writable /evidence (bind direktori bukti), strace -f -tt
(syscall+pid+timestamp — observasi syscall, bukan logika internal),
events instrumentasi GCC -finstrument-functions (hooks.c), node
--cpu-prof untuk JS, korelasi runtime vs callgraph statis, benchmark
overhead plain vs strace, laporan gabungan Static+Dynamic.
`muse/dataflow.py`: taint JS antar-fungsi (source->param/return->sink)
+ verifikasi chain input->urutan fungsi->output dari bukti dynamic.
Sampel ground truth: `muse/contoh-dynamic/`. Regresi 11/11
(--skip-binary) termasuk FP/FN runtime 0, decoy taint FP 0, batas
timeout terbukti membunuh target tidur 30 dtk di 2 dtk.
