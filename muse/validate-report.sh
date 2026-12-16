#!/usr/bin/env bash
# validate-report.sh — Quality gate untuk laporan hasil REA.
#
# Memeriksa laporan sebelum dibagikan/dilaporkan:
#   1. Lima section wajib ada (heading harus sama dengan template baru).
#   2. Tidak ada data sensitif tertulis (kunci, kata sandi, kredensial).
#   3. Klasifikasi confidence dipakai (PASTI / DUGAAN / BELUM DIKONFIRMASI).
#   4. Ada referensi bukti ("Evidence" atau "bukti").
#   5. Panjang laporan minimal 200 kata.
#
# Pakai: ./muse/validate-report.sh <laporan.md>
# Kode keluar: 0 lulus (boleh ada warning), 1 ada error.
set -euo pipefail

usage() {
  echo "Pakai: $0 <laporan.md>" >&2
  exit 1
}

[ $# -eq 1 ] || usage
REPORT="$1"
[ -f "$REPORT" ] || { echo "ERROR: laporan tidak ditemukan: $REPORT" >&2; exit 1; }

ERRORS=0
WARNINGS=0
fail() { echo "  [ERROR] $*"; ERRORS=$((ERRORS + 1)); }
warn() { echo "  [WARNING] $*"; WARNINGS=$((WARNINGS + 1)); }
ok()   { echo "  [OK] $*"; }

echo "== Quality gate: $REPORT =="

# ---------- 1. Section wajib ----------
REQUIRED_SECTIONS=(
  "Ringkasan Eksekutif"
  "Metodologi"
  "Temuan"
  "Batasan Analisis"
  "Checklist Integritas"
)
echo "-- Section wajib --"
for section in "${REQUIRED_SECTIONS[@]}"; do
  if grep -Eq "^#{1,3} +${section}([[:space:]]|$)" "$REPORT"; then
    ok "section ada: $section"
  else
    fail "section HILANG: $section"
  fi
done

# ---------- 2. Data sensitif ----------
# Pola yang dicek (tulis persis seperti ini di laporan = error):
SENSITIVE_PATTERNS=(
  "password="
  "api_key="
  "secret="
  "token="
  "private_key="
  "AWS_ACCESS_KEY"
  "sk_live_"
  "ghp_"
)
echo "-- Pindai data sensitif --"
SENSITIVE_FOUND=0
for pattern in "${SENSITIVE_PATTERNS[@]}"; do
  if grep -qiF "$pattern" "$REPORT"; then
    fail "pola sensitif ditemukan: $pattern"
    SENSITIVE_FOUND=1
  fi
done
[ "$SENSITIVE_FOUND" -eq 0 ] && ok "tidak ada pola sensitif"

# ---------- 3. Klasifikasi confidence ----------
echo "-- Klasifikasi confidence --"
PASTI_N="$(grep -oc "PASTI" "$REPORT" || true)"
DUGAAN_N="$(grep -oc "DUGAAN" "$REPORT" || true)"
BELUM_N="$(grep -oc "BELUM DIKONFIRMASI" "$REPORT" || true)"
echo "  PASTI: $PASTI_N | DUGAAN: $DUGAAN_N | BELUM DIKONFIRMASI: $BELUM_N"
[ "$PASTI_N" -gt 0 ] || warn "tidak ada temuan PASTI (laporan tanpa temuan terverifikasi)"
if [ "$DUGAAN_N" -eq 0 ] && [ "$BELUM_N" -eq 0 ]; then
  warn "tidak ada DUGAAN / BELUM DIKONFIRMASI — risiko overclaim (ketidakpastian tidak didokumentasikan)"
else
  ok "ketidakpastian didokumentasikan"
fi

# ---------- 4. Referensi bukti ----------
echo "-- Referensi bukti --"
if grep -qiE "evidence|bukti" "$REPORT"; then
  ok "ada referensi Evidence/bukti"
else
  fail "tidak ada kata 'Evidence' atau 'bukti' — laporan tanpa referensi bukti"
fi

# ---------- 5. Panjang laporan ----------
echo "-- Panjang laporan --"
WORDS="$(wc -w < "$REPORT" | tr -d ' ')"
LINES="$(wc -l < "$REPORT" | tr -d ' ')"
echo "  Kata: $WORDS | Baris: $LINES"
if [ "$WORDS" -ge 200 ]; then
  ok "panjang memadai (>= 200 kata)"
else
  fail "terlalu pendek: $WORDS kata (minimal 200 kata)"
fi

# ---------- 6. Reproducibility ----------
echo "-- Reproducibility --"
if grep -qiE "sha256|evidence_id|ev_[0-9a-f]{16}" "$REPORT"; then
  ok "ada penanda reproduksi (sha256/evidence_id)"
else
  warn "tidak ada sha256/evidence_id — hasil sulit direproduksi"
fi
if grep -qE "\b[0-9a-fA-F]{64}\b" "$REPORT"; then
  warn "ada hex 64 karakter — pastikan itu hash, bukan private key"
fi

# ---------- Ringkasan ----------
echo "== Ringkasan: errors=$ERRORS warnings=$WARNINGS =="
if [ "$ERRORS" -gt 0 ]; then
  echo "HASIL: GAGAL — perbaiki error di atas sebelum laporan dibagikan." >&2
  exit 1
fi
echo "HASIL: LULUS"
exit 0
