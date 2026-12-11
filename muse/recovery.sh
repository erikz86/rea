#!/usr/bin/env bash
# recovery.sh — Utilitas pemulihan untuk analisis REA.
#
# Perintah yang didukung:
#   retry-failed <log-dir>        daftar prosedur gagal dari manifest + instruksi retry
#   restore-snapshot <file> [dest]  pulihkan target dari snapshot tar (BUKAN 'rea restore'
#                                 — perintah itu TIDAK ADA di REA v7.0.0, terverifikasi
#                                 dari 'rea --help' 9 Des 2026)
#   clear-cache                   hapus .rea-cache/ (lokal) dan ~/.rea/cache/
#   validate-target <target>      cek cepat: file ada, jenis, ukuran, rea doctor
#   extract-evidence <log-dir>    salin hasil ke evidence/ + INDEX.md
#   help                          tampilkan bantuan ini
#
# Pakai: ./muse/recovery.sh <perintah> [argumen...]
set -euo pipefail

usage() {
  cat <<'EOF'
Pakai: recovery.sh <perintah> [argumen...]

Perintah:
  retry-failed <log-dir>          Ekstrak prosedur gagal dari manifest
                                  (tulis failed-ids.txt + instruksi retry manual)
  restore-snapshot <file> [dest]  Pulihkan target dari snapshot .tar.gz
                                  (dest default: ./restored/)
  clear-cache                     Hapus .rea-cache/ dan ~/.rea/cache/
  validate-target <target>        Validasi cepat target (ada, jenis, ukuran, doctor)
  extract-evidence <log-dir>      Salin hasil analisis ke evidence/ + INDEX.md
  help                            Tampilkan bantuan ini
EOF
}

cmd_retry_failed() {
  local log_dir="${1:-}"
  [ -n "$log_dir" ] || { echo "ERROR: retry-failed butuh <log-dir>." >&2; usage >&2; exit 1; }
  local manifest="$log_dir/decompile-manifest.json"
  [ -f "$manifest" ] || { echo "ERROR: manifest tidak ditemukan: $manifest" >&2; exit 1; }
  command -v jq >/dev/null 2>&1 || { echo "ERROR: 'jq' tidak ditemukan." >&2; exit 1; }

  local failed selected written
  failed="$(jq -r '.normalized_result.counts.failed // "?"' "$manifest")"
  selected="$(jq -r '.normalized_result.counts.selected // "?"' "$manifest")"
  written="$(jq -r '.normalized_result.counts.written // "?"' "$manifest")"
  echo "Manifest: selected=$selected written=$written failed=$failed"
  if [ "$failed" = "0" ]; then
    echo "Tidak ada prosedur gagal — tidak ada yang perlu di-retry."
    return 0
  fi

  local out="$log_dir/failed-ids.txt"
  # Bentuk tiap entri failures[] tidak dijamin; ambil nama/alamat bila ada,
  # bila tidak, simpan mentahan JSON-nya supaya tetap bisa ditindaklanjuti.
  jq -r '.normalized_result.failures[]? | (.procedure // .name // .address // tostring)' "$manifest" > "$out" || true
  local n
  n="$(wc -l < "$out" | tr -d ' ')"
  echo "Prosedur gagal ($n entri) disimpan di: $out"
  cat "$out"
  echo
  local target
  target="$(jq -r '.subject.local_path // .normalized_result.target_sha256 // "TARGET"' "$manifest")"
  echo "--- Instruksi retry manual ---"
  echo "1. Coba satu prosedur dulu (ganti <id> dengan satu baris dari failed-ids.txt):"
  echo "     rea decompile \"$target\" --procedure <id>"
  echo "2. Bila banyak yang gagal, ulangi decompile-all dengan --resume:"
  echo "     rea decompile-all \"$target\" --output <dir-decompiled-yang-sama> --resume --json"
  echo "3. Bila masih gagal, coba provider lain (bila tersedia) atau audit manual"
  echo "   fungsi itu di pseudocode / Ghidra, lalu dokumentasikan sebagai"
  echo "   BELUM DIKONFIRMASI di laporan — jangan klaim berhasil."
}

cmd_restore_snapshot() {
  local snap="${1:-}"
  local dest="${2:-./restored/}"
  [ -n "$snap" ] || { echo "ERROR: restore-snapshot butuh <file>." >&2; usage >&2; exit 1; }
  [ -f "$snap" ] || { echo "ERROR: snapshot tidak ditemukan: $snap" >&2; exit 1; }
  tar tzf "$snap" >/dev/null 2>&1 || { echo "ERROR: bukan arsip tar.gz yang valid: $snap" >&2; exit 1; }
  mkdir -p "$dest"
  tar xzf "$snap" -C "$dest"
  echo "Snapshot dipulihkan ke: $dest"
  echo "Isi:"
  tar tzf "$snap"
  local sha_file
  sha_file="$(readlink -f "$(dirname "$snap")/target.sha256" 2>/dev/null || echo "$(dirname "$snap")/target.sha256")"
  if [ -f "$sha_file" ]; then
    echo "Verifikasi sha256 terhadap $sha_file:"
    (cd "$dest" && sha256sum -c "$sha_file") || echo "PERINGATAN: sha256 TIDAK cocok — snapshot mungkin rusak."
  else
    echo "(Tidak ada file target.sha256 di samping arsip — lewati verifikasi hash.)"
  fi
}

cmd_clear_cache() {
  local removed=0
  if [ -d ".rea-cache" ]; then rm -rf ".rea-cache"; echo "Dihapus: ./.rea-cache/"; removed=1; else echo "Tidak ada: ./.rea-cache/"; fi
  if [ -d "$HOME/.rea/cache" ]; then rm -rf "$HOME/.rea/cache"; echo "Dihapus: ~/.rea/cache/"; removed=1; else echo "Tidak ada: ~/.rea/cache/"; fi
  [ "$removed" -eq 1 ] && echo "Cache dibersihkan." || echo "Tidak ada cache untuk dibersihkan."
}

cmd_validate_target() {
  local target="${1:-}"
  [ -n "$target" ] || { echo "ERROR: validate-target butuh <target>." >&2; usage >&2; exit 1; }
  [ -e "$target" ] || { echo "ERROR: target tidak ditemukan: $target" >&2; exit 1; }
  [ -s "$target" ] || { echo "ERROR: target kosong (0 byte): $target" >&2; exit 1; }
  echo "Target: $target"
  echo "Jenis : $(file -b "$target" | head -c 200)"
  echo "Ukuran: $(stat -c %s "$target" 2>/dev/null || stat -f %z "$target") byte"
  echo "SHA256: $(sha256sum "$target" | cut -d' ' -f1)"
  command -v rea >/dev/null 2>&1 || {
    if [ -x "$HOME/.npm-global/bin/rea" ]; then
      export PATH="$HOME/.npm-global/bin:$PATH"
    else
      echo "ERROR: 'rea' tidak ditemukan di PATH." >&2; exit 1
    fi
  }
  # JAVA_HOME: pakai yang sudah ada; bila kosong dan JDK 25 standar ada, pakai itu.
  if [ -z "${JAVA_HOME:-}" ] && [ -d "$HOME/workspace/tools/jdk-25" ]; then
    export JAVA_HOME="$HOME/workspace/tools/jdk-25"
  fi
  local doctor
  doctor="$(mktemp)"
  # CATATAN: 'rea doctor' keluar bukan-nol bila overall healthy:false
  # (mis. provider ida/jadx tidak terkonfigurasi) — itu NORMAL. Yang dinilai
  # adalah ISI JSON-nya (provider ghidra available), bukan exit code.
  rea doctor --json > "$doctor" 2>/dev/null || true
  if [ -s "$doctor" ]; then
    local ghidra_ok
    ghidra_ok="$(jq -r '.providerInspections[]? | select(.id=="ghidra") | .available' "$doctor" 2>/dev/null || echo "unknown")"
    echo "Provider ghidra available: $ghidra_ok"
    [ "$ghidra_ok" = "true" ] || { echo "PERINGATAN: ghidra tidak available — periksa JAVA_HOME (harus JDK 25)." >&2; rm -f "$doctor"; exit 2; }
    echo "Target VALID + pre-flight LULUS."
  else
    echo "ERROR: 'rea doctor' tidak menghasilkan JSON." >&2; rm -f "$doctor"; exit 2
  fi
  rm -f "$doctor"
}

cmd_extract_evidence() {
  local log_dir="${1:-}"
  [ -n "$log_dir" ] || { echo "ERROR: extract-evidence butuh <log-dir>." >&2; usage >&2; exit 1; }
  [ -d "$log_dir" ] || { echo "ERROR: log dir tidak ditemukan: $log_dir" >&2; exit 1; }
  local ev="$log_dir/evidence"
  mkdir -p "$ev"
  local copied=0
  for item in decompiled decompile-manifest.json list-procedures.json procedures-evidence.json doctor.json SUMMARY.md analyze.log failed-ids.txt; do
    if [ -e "$log_dir/$item" ]; then cp -r "$log_dir/$item" "$ev/"; copied=$((copied + 1)); fi
  done
  local manifest_counts="tidak diketahui"
  if [ -f "$log_dir/decompile-manifest.json" ]; then
    manifest_counts="$(jq -r '"selected=\(.normalized_result.counts.selected // "?") written=\(.normalized_result.counts.written // "?") failed=\(.normalized_result.counts.failed // "?") external=\(.normalized_result.counts.external // "?")"' "$log_dir/decompile-manifest.json" 2>/dev/null || echo "tidak terbaca")"
  fi
  {
    echo "# Evidence — $(basename "$log_dir")"
    echo
    echo "- **Sumber log:** \`$log_dir\`"
    echo "- **Tanggal ekstrak:** $(date +%Y-%m-%d\ %H:%M:%S)"
    echo "- **Manifest decompile-all:** $manifest_counts"
    echo
    echo "## File"
    echo
    (cd "$ev" && find . -type f | sort | while read -r f; do
      echo "- \`$f\` — sha256 \`$(sha256sum "$f" | cut -d' ' -f1)\`"
    done)
    echo
    echo "## Catatan"
    echo
    echo "Salinan bukti dari log analisis. File asli tetap di \`$log_dir\`."
    echo "Jangan klaim hasil di luar angka manifest di atas."
  } > "$ev/INDEX.md"
  echo "Evidence disalin ($copied item) ke: $ev"
  echo "INDEX.md: $ev/INDEX.md"
}

# ---------- Router ----------
[ $# -ge 1 ] || { usage; exit 1; }
case "$1" in
  retry-failed)     shift; cmd_retry_failed "$@" ;;
  restore-snapshot) shift; cmd_restore_snapshot "$@" ;;
  clear-cache)      shift; cmd_clear_cache "$@" ;;
  validate-target)  shift; cmd_validate_target "$@" ;;
  extract-evidence) shift; cmd_extract_evidence "$@" ;;
  help|--help|-h)   usage ;;
  *) echo "ERROR: perintah tidak dikenal: $1" >&2; usage >&2; exit 1 ;;
esac
