#!/usr/bin/env bash
# Scripted clean install and acceptance verification for a 30-day Gantry pilot.
#
# Sets up a self-contained single-server pilot workspace (escrowed master and signing keys,
# generated admin password, environment file, and data/backup directories), starts Gantry,
# runs the sandbox self-test (on Linux), mints a scoped R+W API key, runs
# scripts/acceptance-test.py, and writes a dated pilot readiness report.
#
# Usage:
#   scripts/pilot-install.sh [--dir /srv/gantry-pilot] [--bin /path/to/gantry] \
#     [--port 8443] [--clamd host:port] [--stop-after-test]
#
# Notes:
#   - When --clamd is omitted, the script accepts operation without an antivirus ONLY for the
#     isolated pilot test run, and clearly flags that in the readiness report. Connect ClamAV
#     or an ICAP antivirus scanner before putting real agency files through the pilot.
#   - Requires openssl, curl, and python3 (3.9+).

set -euo pipefail

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
REPO_ROOT=$(cd "$SCRIPT_DIR/.." && pwd)

PILOT_DIR=""
BIN=""
PORT="18495"
CLAMD_ADDR=""
STOP_AFTER="0"
CLASSIFICATION_PRESET="au-pspf-ism"

while [ $# -gt 0 ]; do
  case "$1" in
    --dir) PILOT_DIR="$2"; shift 2 ;;
    --bin) BIN="$2"; shift 2 ;;
    --port) PORT="$2"; shift 2 ;;
    --clamd) CLAMD_ADDR="$2"; shift 2 ;;
    --preset) CLASSIFICATION_PRESET="$2"; shift 2 ;;
    --stop-after-test) STOP_AFTER="1"; shift ;;
    -h|--help)
      sed -n '2,18p' "$0"
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 2
      ;;
  esac
done

resolve_bin() {
  if [ -n "$BIN" ] && [ -x "$BIN" ]; then
    printf '%s\n' "$BIN"
    return
  fi
  for candidate in \
    "${CARGO_TARGET_DIR:-$REPO_ROOT/target}/release/gantry" \
    "${CARGO_TARGET_DIR:-$REPO_ROOT/target}/debug/gantry" \
    "$REPO_ROOT/target/release/gantry" \
    "$REPO_ROOT/target/debug/gantry"; do
    if [ -x "$candidate" ]; then
      printf '%s\n' "$candidate"
      return
    fi
  done
  if command -v gantry > /dev/null 2>&1; then
    command -v gantry
    return
  fi
  echo "error: gantry binary not found. Pass --bin /path/to/gantry or install a release archive." >&2
  exit 2
}

BIN=$(resolve_bin)
if [ -z "$PILOT_DIR" ]; then
  PILOT_DIR=$(mktemp -d "${TMPDIR:-/tmp}/gantry-pilot.XXXXXX")
fi

mkdir -p "$PILOT_DIR/data" "$PILOT_DIR/backups" "$PILOT_DIR/escrow" "$PILOT_DIR/reports"
chmod 700 "$PILOT_DIR" "$PILOT_DIR/data" "$PILOT_DIR/backups" "$PILOT_DIR/escrow"

if [ ! -f "$PILOT_DIR/escrow/gantry.master.key" ]; then
  umask 077
  openssl rand -hex 32 > "$PILOT_DIR/escrow/gantry.master.key"
fi
if [ ! -f "$PILOT_DIR/escrow/agency_signing_key.pem" ]; then
  umask 077
  openssl genpkey -algorithm ed25519 -out "$PILOT_DIR/escrow/agency_signing_key.pem" 2> /dev/null
fi
if [ ! -f "$PILOT_DIR/escrow/admin.password" ]; then
  umask 077
  printf 'Pilot-%s\n' "$(openssl rand -hex 14)" > "$PILOT_DIR/escrow/admin.password"
fi
ADMIN_PASSWORD=$(cat "$PILOT_DIR/escrow/admin.password")

cp "$PILOT_DIR/escrow/gantry.master.key" "$PILOT_DIR/data/gantry.master.key"
cp "$PILOT_DIR/escrow/agency_signing_key.pem" "$PILOT_DIR/data/agency_signing_key.pem"
chmod 600 "$PILOT_DIR/data/gantry.master.key" "$PILOT_DIR/data/agency_signing_key.pem"

OS_NAME=$(uname -s)
SANDBOX_FLAG="false"
if [ "$OS_NAME" = "Linux" ]; then
  SANDBOX_FLAG="true"
fi

cat > "$PILOT_DIR/pilot.env" <<EOF
GANTRY_BIND=127.0.0.1:${PORT}
GANTRY_DATA_DIR=${PILOT_DIR}/data
GANTRY_BACKUP_DIR=${PILOT_DIR}/backups
GANTRY_BACKUP_EVERY_HOURS=24
GANTRY_BACKUP_KEEP=30
GANTRY_CLASSIFICATION_PRESET=${CLASSIFICATION_PRESET}
GANTRY_ENCRYPT_AT_REST=true
GANTRY_CDR_SANDBOX=${SANDBOX_FLAG}
GANTRY_TRANSFER_DAYS=30
GANTRY_API_RATE_LIMIT_RPM=10000
EOF
if [ -n "$CLAMD_ADDR" ]; then
  printf 'GANTRY_CLAMD_ADDR=%s\nGANTRY_CLAMAV_FAIL_CLOSED=true\n' "$CLAMD_ADDR" >> "$PILOT_DIR/pilot.env"
fi
chmod 600 "$PILOT_DIR/pilot.env"

BASE="http://127.0.0.1:${PORT}"
LOG_FILE="$PILOT_DIR/gantry.log"
PID_FILE="$PILOT_DIR/gantry.pid"
STARTED_PID=""
JAR=""

stop_if_requested() {
  code=$?
  if [ -n "$JAR" ]; then
    rm -f "$JAR"
  fi
  if [ "$STOP_AFTER" = "1" ] || [ "$code" -ne 0 ]; then
    if [ -n "$STARTED_PID" ] && kill -0 "$STARTED_PID" 2> /dev/null; then
      kill "$STARTED_PID" 2> /dev/null || true
      wait "$STARTED_PID" 2> /dev/null || true
      rm -f "$PID_FILE"
    fi
  fi
  exit "$code"
}
trap stop_if_requested EXIT

echo "=== Gantry 30-Day Pilot Clean Install ==="
echo "Pilot directory: $PILOT_DIR"
echo "Binary:          $BIN ($("$BIN" --version 2>&1 || true))"
echo "Address:         $BASE"

SANDBOX_RESULT="skipped (non-Linux host: $OS_NAME)"
if [ "$OS_NAME" = "Linux" ]; then
  echo "[1/5] Running Linux seccomp-bpf sandbox self-test..."
  "$BIN" --sandbox-selftest | grep -q '"seccomp_supported":true'
  for probe in open socket exec signal; do
    set +e
    "$BIN" --sandbox-selftest --sandbox-selftest-probe "$probe" > /dev/null 2>&1
    rc=$?
    set -e
    if [ "$rc" -ne 159 ]; then
      echo "error: sandbox probe '$probe' exited $rc (expected 159)" >&2
      exit 1
    fi
  done
  SANDBOX_RESULT="passed (seccomp_supported=true; open/socket/exec/signal killed with 159)"
else
  echo "[1/5] Non-Linux host ($OS_NAME): skipping Linux seccomp-bpf probe."
fi

echo "[2/5] Starting Gantry pilot instance..."
set -a
# shellcheck disable=SC1091
. "$PILOT_DIR/pilot.env"
set +a
GANTRY_ADMIN_PASSWORD="$ADMIN_PASSWORD" "$BIN" > "$LOG_FILE" 2>&1 &
STARTED_PID=$!
echo "$STARTED_PID" > "$PID_FILE"

READY=0
for _ in $(seq 60); do
  if curl -fsS "$BASE/readyz" 2> /dev/null | grep -q '"status":"ready"'; then
    READY=1
    break
  fi
  if ! kill -0 "$STARTED_PID" 2> /dev/null; then
    break
  fi
  sleep 0.5
done
if [ "$READY" -ne 1 ]; then
  echo "error: Gantry did not become ready. Last log lines:" >&2
  tail -n 40 "$LOG_FILE" >&2
  exit 1
fi
"$BIN" --healthcheck "$BASE/healthz" > /dev/null

echo "[3/5] Signing in and creating temporary acceptance-test API key..."
JAR=$(mktemp)
curl -fsS -c "$JAR" -H 'Content-Type: application/json' \
  -d "{\"user\":\"admin\",\"password\":\"$ADMIN_PASSWORD\"}" \
  "$BASE/api/v4/auth/login" > /dev/null
SESSION=$(awk '$6 == "gantry_session" { print $7 }' "$JAR")

AV_MODE="connected ($CLAMD_ADDR)"
if [ -z "$CLAMD_ADDR" ]; then
  curl -fsS -X PUT -H "Cookie: gantry_session=$SESSION" -H 'Content-Type: application/json' \
    -d '{"accept":true,"why":"Isolated pilot install verification without ClamAV"}' \
    "$BASE/api/v4/system/without-antivirus" > /dev/null
  AV_MODE="not connected (accepted for isolated pilot verification only)"
fi

# Include E so the bootstrap admin account can reach the review endpoint and verify Separation of Duties.
API_KEY=$(curl -fsS -X POST -H "Cookie: gantry_session=$SESSION" \
  -H 'Content-Type: application/json' \
  -d '{"name":"pilot-acceptance","acl":["R","W","E"]}' \
  "$BASE/api/v4/auth/apikey" | \
  python3 -c 'import json, sys; print(json.load(sys.stdin)["api_response"]["apikey"])')

echo "[4/5] Running scripts/acceptance-test.py (15 automated checks)..."
REPORT_JSON="$PILOT_DIR/reports/acceptance-$(date -u +%Y%m%dT%H%M%SZ).json"
GANTRY_API_KEY="$API_KEY" python3 "$REPO_ROOT/scripts/acceptance-test.py" \
  --url "$BASE" \
  --classification OFFICIAL \
  --protected-marking PROTECTED \
  --json-out "$REPORT_JSON"

# Revoke the temporary acceptance API key once testing finishes.
curl -fsS -X DELETE -H "Cookie: gantry_session=$SESSION" \
  "$BASE/api/v4/auth/apikey/pilot-acceptance" > /dev/null

echo "[5/5] Verifying initial backup and audit log integrity..."
"$BIN" --data-dir "$PILOT_DIR/data" --verify-audit-log > /dev/null
BACKUP_OUT=$("$BIN" --data-dir "$PILOT_DIR/data" --backup "$PILOT_DIR/backups" 2>&1)
BACKUP_DIR=$(printf '%s\n' "$BACKUP_OUT" | sed -n 's|^Backed up to ||p' | tail -n 1)
"$BIN" --verify-backup "$BACKUP_DIR" > /dev/null

SUMMARY_FILE="$PILOT_DIR/reports/pilot-readiness.txt"
cat > "$SUMMARY_FILE" <<EOF
Gantry 30-Day Pilot Readiness Summary
Date (UTC):        $(date -u +%Y-%m-%dT%H:%M:%SZ)
Version:           $("$BIN" --version 2>&1 || true)
Host OS:           $OS_NAME
Address:           $BASE
Sandbox check:     $SANDBOX_RESULT
Antivirus status:  $AV_MODE
Acceptance report: $REPORT_JSON
Verified backup:   $BACKUP_DIR
Escrowed keys:     $PILOT_DIR/escrow/ (move off this host before production use)
EOF

echo ""
cat "$SUMMARY_FILE"
if [ "$STOP_AFTER" = "0" ]; then
  echo ""
  echo "Pilot server is running (PID $STARTED_PID). Stop with: kill \$(cat $PID_FILE)"
  echo "Admin password stored at: $PILOT_DIR/escrow/admin.password"
fi
