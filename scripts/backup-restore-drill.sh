#!/usr/bin/env bash
# Scripted backup, tamper-check, fail-closed key check, and restore-time (RTO) drill for Gantry.
#
# Runs completely offline in a temporary directory against a compiled `gantry` binary:
#   1. Generates isolated master and signing keys in a separate escrow directory.
#   2. Starts Gantry with encryption at rest enabled on an ephemeral loopback port.
#   3. Seeds a real transfer and verifies it is stored.
#   4. Takes a live online backup (`gantry --backup`) and records elapsed time.
#   5. Verifies the backup (`gantry --verify-backup` and `sha256sum -c SHA256SUMS`).
#   6. Restores into a fresh empty directory (`gantry --restore`) and records elapsed time.
#   7. Proves that starting the restored directory WITHOUT `gantry.master.key` fails closed.
#   8. Restores escrowed keys, checks the audit hash chain (`--verify-audit-log`), restarts Gantry,
#      and proves `/readyz`, admin sign-in, signing public key identity, and the seeded transfer
#      are all intact.
#
# Usage:
#   scripts/backup-restore-drill.sh [path/to/gantry-binary]
#
# Environment overrides:
#   GANTRY_BIN   Path to the gantry binary (defaults to $1, target/release/gantry,
#                target/debug/gantry, or `gantry` on PATH).
#   DRILL_PORT   Loopback TCP port to use (defaults to 18491).
#   KEEP_WORK    Set to 1 to preserve the temporary working directory after exit.

set -euo pipefail

resolve_bin() {
  if [ "${1:-}" != "" ] && [ -x "$1" ]; then
    printf '%s\n' "$1"
    return
  fi
  if [ "${GANTRY_BIN:-}" != "" ] && [ -x "$GANTRY_BIN" ]; then
    printf '%s\n' "$GANTRY_BIN"
    return
  fi
  for candidate in \
    "${CARGO_TARGET_DIR:-target}/release/gantry" \
    "${CARGO_TARGET_DIR:-target}/debug/gantry" \
    "target/release/gantry" \
    "target/debug/gantry"; do
    if [ -x "$candidate" ]; then
      printf '%s\n' "$candidate"
      return
    fi
  done
  if command -v gantry > /dev/null 2>&1; then
    command -v gantry
    return
  fi
  echo "error: gantry binary not found. Pass its path as \$1 or run 'cargo build -p gantry-server'." >&2
  exit 2
}

now_ms() {
  python3 -c 'import time; print(int(time.monotonic() * 1000))'
}

sha_check() {
  if command -v sha256sum > /dev/null 2>&1; then
    sha256sum -c "$1" > /dev/null
  elif command -v shasum > /dev/null 2>&1; then
    shasum -a 256 -c "$1" > /dev/null
  else
    echo "error: neither sha256sum nor shasum found on PATH" >&2
    exit 2
  fi
}

BIN=$(resolve_bin "${1:-}")
PORT="${DRILL_PORT:-18491}"
BASE="http://127.0.0.1:${PORT}"
WORK=$(mktemp -d "${TMPDIR:-/tmp}/gantry-dr-drill.XXXXXX")
ORIG_DATA="$WORK/data-original"
RESTORED_DATA="$WORK/data-restored"
BACKUP_ROOT="$WORK/backups"
ESCROW="$WORK/escrow"
PID=""

cleanup() {
  code=$?
  if [ -n "$PID" ] && kill -0 "$PID" 2> /dev/null; then
    kill "$PID" 2> /dev/null || true
    wait "$PID" 2> /dev/null || true
  fi
  if [ "${KEEP_WORK:-0}" = "1" ]; then
    echo "Preserved drill directory: $WORK" >&2
  else
    rm -rf "$WORK"
  fi
  exit "$code"
}
trap cleanup EXIT

mkdir -p "$ORIG_DATA" "$RESTORED_DATA" "$BACKUP_ROOT" "$ESCROW"
chmod 700 "$ORIG_DATA" "$RESTORED_DATA" "$BACKUP_ROOT" "$ESCROW"

PASSWORD="Drill-$(openssl rand -hex 12)"
openssl rand -hex 32 > "$ESCROW/gantry.master.key"
openssl genpkey -algorithm ed25519 -out "$ESCROW/agency_signing_key.pem" 2> /dev/null
chmod 600 "$ESCROW/gantry.master.key" "$ESCROW/agency_signing_key.pem"

cp "$ESCROW/gantry.master.key" "$ORIG_DATA/gantry.master.key"
cp "$ESCROW/agency_signing_key.pem" "$ORIG_DATA/agency_signing_key.pem"
chmod 600 "$ORIG_DATA/gantry.master.key" "$ORIG_DATA/agency_signing_key.pem"

start_server() {
  local data_dir=$1
  local log_file=$2
  GANTRY_BIND="127.0.0.1:${PORT}" \
  GANTRY_DATA_DIR="$data_dir" \
  GANTRY_ADMIN_PASSWORD="$PASSWORD" \
  GANTRY_CLASSIFICATION_PRESET="au-pspf-ism" \
  GANTRY_ENCRYPT_AT_REST="true" \
  GANTRY_CDR_SANDBOX="false" \
  GANTRY_API_RATE_LIMIT_RPM="10000" \
  "$BIN" > "$log_file" 2>&1 &
  PID=$!
}

stop_server() {
  if [ -n "$PID" ] && kill -0 "$PID" 2> /dev/null; then
    kill "$PID" 2> /dev/null || true
    wait "$PID" 2> /dev/null || true
  fi
  PID=""
}

wait_ready() {
  local i
  for i in $(seq 60); do
    if curl -fsS "$BASE/readyz" 2> /dev/null | grep -q '"status":"ready"'; then
      return 0
    fi
    if [ -n "$PID" ] && ! kill -0 "$PID" 2> /dev/null; then
      return 1
    fi
    sleep 0.5
  done
  return 1
}

login_cookie() {
  local jar="$WORK/cookies.txt"
  rm -f "$jar"
  curl -fsS -c "$jar" -H 'Content-Type: application/json' \
    -d "{\"user\":\"admin\",\"password\":\"$PASSWORD\"}" \
    "$BASE/api/v4/auth/login" > /dev/null
  awk '$6 == "gantry_session" { print $7 }' "$jar"
}

echo "=== Gantry Backup & Restore Drill ==="
echo "Binary: $BIN"
echo "Work dir: $WORK"

echo "[1/7] Starting source instance with encryption at rest..."
start_server "$ORIG_DATA" "$WORK/source.log"
if ! wait_ready; then
  echo "error: source Gantry did not become ready" >&2
  cat "$WORK/source.log" >&2
  exit 1
fi

SESSION=$(login_cookie)

# Record the signing public key fingerprint before backup.
ORIG_PUBKEY=$(curl -fsS -H "Cookie: gantry_session=$SESSION" \
  "$BASE/api/v4/system/audit/verify" | python3 -c '
import json, sys
d = json.load(sys.stdin)["api_response"]
print(d.get("public_key_pem") or d.get("signing_public_key_pem") or d.get("signing_key_id") or "")
')

# Accept running without antivirus inside this isolated drill so a test file can be released.
curl -fsS -X PUT -H "Cookie: gantry_session=$SESSION" -H 'Content-Type: application/json' \
  -d '{"accept":true,"why":"Isolated backup and restore drill"}' \
  "$BASE/api/v4/system/without-antivirus" > /dev/null

echo "[2/7] Submitting a test transfer before backup..."
TRANSFER_ID=$(printf 'Gantry disaster recovery drill payload %s\n' "$(date -u +%Y%m%dT%H%M%SZ)" | \
  curl -fsS -X POST -H "Cookie: gantry_session=$SESSION" \
    -H 'Content-Type: application/octet-stream' \
    --data-binary @- \
    "$BASE/api/v4/transfer/submit?filename=dr-drill-sample.txt&classification=OFFICIAL" | \
  python3 -c 'import json, sys; print(json.load(sys.stdin)["api_response"]["transfer"]["id"])')
echo "      Seeded transfer: $TRANSFER_ID"

echo "[3/7] Running live online backup..."
T0=$(now_ms)
BACKUP_OUT=$("$BIN" --data-dir "$ORIG_DATA" --backup "$BACKUP_ROOT" 2>&1)
T1=$(now_ms)
BACKUP_MS=$((T1 - T0))
BACKUP_DIR=$(printf '%s\n' "$BACKUP_OUT" | sed -n 's|^Backed up to ||p' | tail -n 1)
if [ -z "$BACKUP_DIR" ] || [ ! -d "$BACKUP_DIR" ]; then
  echo "error: could not parse backup directory from output:" >&2
  printf '%s\n' "$BACKUP_OUT" >&2
  exit 1
fi
echo "      Backup created at $BACKUP_DIR (${BACKUP_MS} ms)"

echo "[4/7] Verifying backup integrity (--verify-backup and SHA256SUMS)..."
T2=$(now_ms)
"$BIN" --verify-backup "$BACKUP_DIR" > /dev/null
(cd "$BACKUP_DIR" && sha_check SHA256SUMS)
T3=$(now_ms)
VERIFY_MS=$((T3 - T2))
echo "      Backup verified cleanly (${VERIFY_MS} ms)"

stop_server

echo "[5/7] Restoring into a fresh empty directory and proving fail-closed key requirement..."
T4=$(now_ms)
"$BIN" --data-dir "$RESTORED_DATA" --restore "$BACKUP_DIR" > /dev/null
T5=$(now_ms)
RESTORE_MS=$((T5 - T4))
echo "      Restore completed (${RESTORE_MS} ms)"

# Confirm Gantry refuses to start without the escrowed master key.
if GANTRY_BIND="127.0.0.1:${PORT}" \
   GANTRY_DATA_DIR="$RESTORED_DATA" \
   GANTRY_ENCRYPT_AT_REST="true" \
   GANTRY_CDR_SANDBOX="false" \
   "$BIN" > "$WORK/no-key.log" 2>&1 & then
  NOKEY_PID=$!
  sleep 2
  if kill -0 "$NOKEY_PID" 2> /dev/null; then
    kill "$NOKEY_PID" 2> /dev/null || true
    echo "error: restored Gantry started without gantry.master.key" >&2
    exit 1
  fi
  wait "$NOKEY_PID" 2> /dev/null || true
fi
echo "      Confirmed fail-closed startup without gantry.master.key"

echo "[6/7] Installing escrowed keys, verifying audit log chain, and starting restored server..."
T6=$(now_ms)
cp "$ESCROW/gantry.master.key" "$RESTORED_DATA/gantry.master.key"
cp "$ESCROW/agency_signing_key.pem" "$RESTORED_DATA/agency_signing_key.pem"
chmod 600 "$RESTORED_DATA/gantry.master.key" "$RESTORED_DATA/agency_signing_key.pem"

"$BIN" --data-dir "$RESTORED_DATA" --verify-audit-log > /dev/null

start_server "$RESTORED_DATA" "$WORK/restored.log"
if ! wait_ready; then
  echo "error: restored Gantry did not become ready" >&2
  cat "$WORK/restored.log" >&2
  exit 1
fi
T7=$(now_ms)
BOOT_MS=$((T7 - T6))
TOTAL_RTO_MS=$((RESTORE_MS + BOOT_MS))

echo "[7/7] Checking sign-in, signing key identity, and restored transfer..."
SESSION2=$(login_cookie)

RESTORED_PUBKEY=$(curl -fsS -H "Cookie: gantry_session=$SESSION2" \
  "$BASE/api/v4/system/audit/verify" | python3 -c '
import json, sys
d = json.load(sys.stdin)["api_response"]
print(d.get("public_key_pem") or d.get("signing_public_key_pem") or d.get("signing_key_id") or "")
')
if [ -n "$ORIG_PUBKEY" ] && [ "$ORIG_PUBKEY" != "$RESTORED_PUBKEY" ]; then
  echo "error: signing public key changed after restore" >&2
  exit 1
fi

curl -fsS -H "Cookie: gantry_session=$SESSION2" \
  "$BASE/api/v4/transfer/status/$TRANSFER_ID" | grep -q "dr-drill-sample.txt"

"$BIN" --healthcheck "$BASE/healthz" > /dev/null

echo ""
echo "=== Drill Passed ==="
echo "Online backup time:      ${BACKUP_MS} ms"
echo "Backup verify time:      ${VERIFY_MS} ms"
echo "Data restore time:       ${RESTORE_MS} ms"
echo "Key install + boot time: ${BOOT_MS} ms"
echo "Measured total RTO:      ${TOTAL_RTO_MS} ms"
