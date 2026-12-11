#!/usr/bin/env bash
# analyze-safe.sh — Wrapper analisis REA yang aman (defensive by default).
#
# Alur: validasi target -> rea doctor (pre-flight) -> snapshot target (tar,
# target tidak pernah diubah) -> list-procedures -> decompile-all ->
# validasi manifest (written vs failed) -> SUMMARY.md.
# Semua output masuk ke muse/logs/<YYYYMMDD-HHMMSS>/.
# Non-destructive: script ini TIDAK mengubah target dan TIDAK mengubah
# kode upstream REA. Keluar bukan-nol bila ada langkah yang gagal.
#
# Pakai: ./muse/analyze-safe.sh <target> [--heap-mb N]
#   <target>   file binary / direktori aplikasi yang diizinkan untuk dianalisis
#   --heap-mb  heap V8 untuk REA bila target besar (default: tidak diset;
#              isi 4096 bila kehabisan heap 1024 MiB)
#
# Kode keluar: 0 sukses (failed=0, written>0); 1 pemakaian/validasi salah;
#   2 pre-flight doctor gagal; 3 decompile gagal / manifest tidak valid.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LOG_BASE="$SCRIPT_DIR/logs"
TIMESTAMP="$(date +%Y%m%d-%H%M%S)"
LOG_DIR="$LOG_BASE/$TIMESTAMP"

usage() {
  echo "Pakai: $0 <target> [--heap-mb N]" >&2
  echo "  <target>  file atau direktori target yang diizinkan untuk dianalisis" >&2
  echo "  --heap-mb N  heap V8 REA dalam MiB (contoh: 4096 untuk target besar)" >&2
  exit 1
}

log() { echo "[$(date +%H:%M:%S)] $*"; }

# ---------- 0. Argumen + prasyarat ----------
[ $# -ge 1 ] || usage
TARGET="$1"
HEAP_MB=""
if [ "${2:-}" = "--heap-mb" ]; then
  [ -n "${3:-}" ] || usage
  HEAP_MB="$3"
elif [ -n "${2:-}" ]; then
  usage
fi

for cmd in jq sha256sum tar file; do
  command -v "$cmd" >/dev/null 2>&1 || { echo "ERROR: perintah '$cmd' tidak ditemukan di PATH." >&2; exit 1; }
done
# Fallback: lokasi instalasi global npm standar bila 'rea' belum ada di PATH.
if ! command -v rea >/dev/null 2>&1 && [ -x "$HOME/.npm-global/bin/rea" ]; then
  export PATH="$HOME/.npm-global/bin:$PATH"
  log "PATH ditambah \$HOME/.npm-global/bin ('rea' belum ada di PATH)."
fi
command -v rea >/dev/null 2>&1 || { echo "ERROR: perintah 'rea' tidak ditemukan di PATH." >&2; exit 1; }

# JAVA_HOME: pakai yang sudah ada; bila kosong dan JDK 25 standar ada, pakai itu.
if [ -z "${JAVA_HOME:-}" ] && [ -d "$HOME/workspace/tools/jdk-25" ]; then
  export JAVA_HOME="$HOME/workspace/tools/jdk-25"
  log "JAVA_HOME diset ke \$HOME/workspace/tools/jdk-25 (belum ada di environment)."
fi

# ---------- 1. Validasi target ----------
[ -e "$TARGET" ] || { echo "ERROR: target tidak ditemukan: $TARGET" >&2; exit 1; }
[ -s "$TARGET" ] || { echo "ERROR: target kosong (0 byte): $TARGET" >&2; exit 1; }
TARGET_ABS="$(readlink -f "$TARGET")"
TARGET_SHA="$(sha256sum "$TARGET_ABS" | cut -d' ' -f1)"
TARGET_TYPE="$(file -b "$TARGET_ABS" | head -c 200)"
TARGET_SIZE="$(stat -c %s "$TARGET_ABS" 2>/dev/null || stat -f %z "$TARGET_ABS")"
REA_VERSION="$(rea --version 2>/dev/null || echo "tidak diketahui")"

mkdir -p "$LOG_DIR"
exec > >(tee -a "$LOG_DIR/analyze.log") 2>&1

log "=== analyze-safe.sh mulai: $TIMESTAMP ==="
log "Target      : $TARGET_ABS"
log "Jenis       : $TARGET_TYPE"
log "Ukuran      : $TARGET_SIZE byte"
log "SHA256      : $TARGET_SHA"
log "REA version : $REA_VERSION"
log "Log dir     : $LOG_DIR"

# ---------- 2. Pre-flight: rea doctor ----------
log "--- Langkah 1/5: pre-flight (rea doctor) ---"
# CATATAN: 'rea doctor' keluar bukan-nol bila overall healthy:false
# (mis. provider ida/jadx tidak terkonfigurasi) — itu NORMAL. Yang dinilai
# adalah ISI JSON-nya (provider ghidra available), bukan exit code.
rea doctor --json > "$LOG_DIR/doctor.json" 2> "$LOG_DIR/doctor.stderr.txt" || true
[ -s "$LOG_DIR/doctor.json" ] || {
  echo "ERROR: 'rea doctor' tidak menghasilkan JSON. Lihat $LOG_DIR/doctor.stderr.txt" >&2; exit 2;
}
GHIDRA_OK="$(jq -r '.providerInspections[]? | select(.id=="ghidra") | .available' "$LOG_DIR/doctor.json" 2>/dev/null || echo "unknown")"
log "Provider ghidra available: $GHIDRA_OK"
if [ "$GHIDRA_OK" != "true" ]; then
  echo "ERROR: provider Ghidra tidak available (cek $LOG_DIR/doctor.json; pastikan JAVA_HOME menunjuk JDK 25)." >&2
  exit 2
fi
log "Pre-flight LULUS (ghidra available)."

# ---------- 3. Snapshot target (tidak mengubah target) ----------
log "--- Langkah 2/5: snapshot target ---"
mkdir -p "$LOG_DIR/snapshot"
tar czf "$LOG_DIR/snapshot/target.tar.gz" -C "$(dirname "$TARGET_ABS")" "$(basename "$TARGET_ABS")"
echo "$TARGET_SHA  $(basename "$TARGET_ABS")" > "$LOG_DIR/snapshot/target.sha256"
log "Snapshot: $LOG_DIR/snapshot/target.tar.gz (sha256 tercatat, target tidak diubah)."

# ---------- 4. Inventaris prosedur ----------
log "--- Langkah 3/5: list-procedures ---"
REA_ARGS=()
[ -n "$HEAP_MB" ] && REA_ARGS+=(--max-heap-mb "$HEAP_MB")
rea list-procedures "$TARGET_ABS" --detail summary \
  --evidence_output "$LOG_DIR/procedures-evidence.json" --json \
  "${REA_ARGS[@]}" > "$LOG_DIR/list-procedures.json" 2> "$LOG_DIR/list-procedures.stderr.txt" || {
  echo "ERROR: 'rea list-procedures' gagal. Lihat $LOG_DIR/list-procedures.stderr.txt" >&2; exit 3;
}
COV_STATUS="$(jq -r '.summary.normalized_result.coverage.status // .normalized_result.coverage.status // "unknown"' "$LOG_DIR/list-procedures.json" 2>/dev/null)"
COV_EXAMINED="$(jq -r '.summary.normalized_result.coverage.examined // .normalized_result.coverage.examined // "?"' "$LOG_DIR/list-procedures.json" 2>/dev/null)"
COV_TOTAL="$(jq -r '.summary.normalized_result.coverage.total // .normalized_result.coverage.total // "?"' "$LOG_DIR/list-procedures.json" 2>/dev/null)"
log "Coverage: $COV_STATUS ($COV_EXAMINED/$COV_TOTAL prosedur diperiksa)."

# ---------- 5. Dekompilasi semua ----------
log "--- Langkah 4/5: decompile-all ---"
# Direktori output HARUS belum ada (syarat REA); LOG_DIR/decompiled masih baru.
rea decompile-all "$TARGET_ABS" --output "$LOG_DIR/decompiled" --json \
  "${REA_ARGS[@]}" > "$LOG_DIR/decompile-manifest.json" 2> "$LOG_DIR/decompile.stderr.txt" || {
  echo "ERROR: 'rea decompile-all' gagal. Lihat $LOG_DIR/decompile.stderr.txt" >&2; exit 3;
}

# ---------- 6. Validasi manifest SEBELUM klaim hasil ----------
log "--- Langkah 5/5: validasi manifest ---"
WRITTEN="$(jq -r '.normalized_result.counts.written // empty' "$LOG_DIR/decompile-manifest.json" 2>/dev/null || true)"
FAILED="$(jq -r '.normalized_result.counts.failed // empty' "$LOG_DIR/decompile-manifest.json" 2>/dev/null || true)"
SELECTED="$(jq -r '.normalized_result.counts.selected // empty' "$LOG_DIR/decompile-manifest.json" 2>/dev/null || true)"
REQUESTED="$(jq -r '.normalized_result.counts.requested // empty' "$LOG_DIR/decompile-manifest.json" 2>/dev/null || true)"
EXTERNAL="$(jq -r '.normalized_result.counts.external // empty' "$LOG_DIR/decompile-manifest.json" 2>/dev/null || true)"
if [ -z "$WRITTEN" ] || [ -z "$FAILED" ]; then
  echo "ERROR: manifest tidak memuat counts.written/failed — struktur tidak dikenal. Jangan klaim hasil." >&2
  echo "Periksa: $LOG_DIR/decompile-manifest.json" >&2
  exit 3
fi
log "Manifest counts: selected=$SELECTED requested=$REQUESTED written=$WRITTEN failed=$FAILED external=$EXTERNAL"

VERDICT="LULUS"
EXIT_CODE=0
if [ "$FAILED" != "0" ]; then
  VERDICT="GAGAL SEBAGIAN (failed=$FAILED — pakai muse/recovery.sh retry-failed)"
  EXIT_CODE=3
elif [ "$WRITTEN" = "0" ]; then
  VERDICT="GAGAL (written=0 — tidak ada pseudocode dihasilkan)"
  EXIT_CODE=3
fi

# ---------- 7. SUMMARY.md ----------
cat > "$LOG_DIR/SUMMARY.md" <<EOF
# Ringkasan Analisis Aman — $TIMESTAMP

- **Target:** \`$TARGET_ABS\`
- **Jenis:** $TARGET_TYPE
- **Ukuran:** $TARGET_SIZE byte
- **SHA256 target:** \`$TARGET_SHA\`
- **REA version:** $REA_VERSION
- **Log directory:** \`$LOG_DIR\`
- **Snapshot:** \`snapshot/target.tar.gz\` (sha256 tercatat di \`snapshot/target.sha256\`)

## Hasil

- **Coverage list-procedures:** $COV_STATUS ($COV_EXAMINED/$COV_TOTAL)
- **Manifest decompile-all:** selected=$SELECTED requested=$REQUESTED written=$WRITTEN failed=$FAILED external=$EXTERNAL
- **Verdict:** $VERDICT

## File bukti

- \`doctor.json\` — hasil pre-flight \`rea doctor\`
- \`procedures-evidence.json\` + \`list-procedures.json\` — inventaris prosedur
- \`decompiled/\` — pseudocode tiap fungsi (+ \`decompile-index.json\`)
- \`decompile-manifest.json\` — manifest decompile-all (counts di atas)
- \`analyze.log\` — log lengkap langkah ini

## Catatan

Jangan klaim hasil di luar angka di atas. Bila \`failed\` > 0, jalankan
\`muse/recovery.sh retry-failed $LOG_DIR\` untuk daftar prosedur yang gagal
dan instruksi retry manual.
EOF

log "SUMMARY.md ditulis: $LOG_DIR/SUMMARY.md"
log "Verdict: $VERDICT"
log "=== analyze-safe.sh selesai (exit $EXIT_CODE) ==="
exit "$EXIT_CODE"
