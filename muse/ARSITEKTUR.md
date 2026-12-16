# Arsitektur REA — Flowchart (16 Des 2026)

Fondasi Phase 1 (env-check, semantic callgraph/apimap, bundle-scan,
sandbox) dan Phase 2 (dynamic runner, strace, instrumentasi, taint)
dipertahankan. Empat komponen baru di `architecture.py` mengikatnya
jadi satu alur dengan gerbang keamanan dan bukti terverifikasi.

```mermaid
flowchart TD
 A["Target Program"] --> B["Static Analysis"]
 B --> C["Sandbox Runner<br/>Security Controller"]
 C --> D["Execution Monitor"]
 D --> E["strace System Call"]
 D --> F["Runtime Trace"]
 E --> G["Behavior Analyzer"]
 F --> G
 G --> H["Function & API Correlation"]
 H --> I["Data Flow Analysis"]
 H -.-> B
 I -.-> B
 I --> J["Evidence Store"]
 J --> K["Report Validator"]
 K --> L["Verified Report"]
```

## Pemetaan komponen ke implementasi

| Node | Implementasi |
|---|---|
| Static Analysis | `semantic.py` callgraph/apimap, `bundle-scan.py`, `dataflow.py` taint |
| Sandbox Runner / **Security Controller** | `dynamic.py` unshare+bwrap + `architecture.SecurityController`: satu gerbang keputusan (probe isolasi, jaringan mati, writable hanya `/evidence`, batas timeout/CPU/RAM). Gagal satu cek = `STATIC_ONLY`, target tidak dijalankan |
| Execution Monitor | `dynamic.py` prlimit + timeout host, cleanup tmpfs |
| strace System Call | `strace -f -tt` syscall+pid+timestamp (observasi syscall, bukan logika internal fungsi) |
| Runtime Trace | instrumentasi GCC `-finstrument-functions`, node `--cpu-prof` |
| Behavior Analyzer | parse strace/events/cpu-prof di `dynamic.py` |
| Function & API Correlation | `dynamic.correlate` runtime vs callgraph statis |
| Data Flow Analysis | `dataflow.py` taint antar-fungsi + chain input→output |
| **Feedback Loop** (H/I -.-> B) | `architecture.FeedbackLoop`: anotasi balik ke static — `confirmed_executed`, `dead_candidate`, `runtime_only`, endpoint `triggered`/`not_observed`, sink taint + tindak lanjut analisis terarah |
| **Evidence Store** | `architecture.EvidenceStore`: `<evidence>/store/<run_id>/manifest.json` + artefak trace tersalin ber-sha256; hash target, timestamp, pid, korelasi, keputusan controller, klaim terdaftar. `run_id` deterministik dari isi semantik run (reproducible), secret diredaksi |
| **Report Validator** | `architecture.ReportValidator`: laporan hanya lulus bila store lengkap+hash cocok dan setiap klaim PASTI merujuk `[ev-NNN]` yang ada di store; klaim tanpa bukti ditolak (`<laporan>.rejected.md`) |
| Verified Report | `dynamic.py --report laporan.md` yang lulus validator |

## Pakai

```bash
python3 muse/dynamic.py run <binary> --strace --callgraph cg.json \
    --evidence-dir DIR --report laporan.md -- <args>
python3 muse/architecture.py verify-store DIR/store
python3 muse/architecture.py validate --report laporan.md --store DIR/store
python3 muse/architecture.py controller --isolation-json '{"passed":false}'
python3 muse/architecture.py feedback evidence.json [--apimap a.json] [--dataflow d.json]
python3 muse/regression.py   # 12 tes lama + 4 tes komponen arsitektur
```

## Batas jujur

- Feedback endpoint `triggered` = fungsi terdekat endpoint teramati
  jalan, bukan bukti request jaringan (jaringan sandbox mati).
- `dead_candidate` = kandidat, bukan vonis dead code: jalur lain
  mungkin belum terpicu input ini.
- Artefak trace mengandung timestamp/pid sehingga hash artefak beda
  tiap run; yang reproducible adalah `run_id`, hash target, dan hasil
  semantik run. Verifikasi store memastikan artefak tersimpan utuh.
