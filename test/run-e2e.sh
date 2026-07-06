#!/bin/bash
# Orquesta el E2E: e4coind regtest + qd-auth + test node
set -euo pipefail
export PATH="$HOME/.local/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
ROOT="$HOME/developer/ab4cus/projects/heliomultiverso"
E4=$ROOT/e4coin-core/src
QD_AUTH=$ROOT/qd-auth

T=$(mktemp -d)
TICKETS=$(mktemp -d)
AUTH_PID=""
cleanup() {
  [ -n "$AUTH_PID" ] && kill "$AUTH_PID" 2>/dev/null || true
  "$E4/e4coin-cli" -regtest -datadir="$T" stop >/dev/null 2>&1 || true
  sleep 2; rm -rf "$T" "$TICKETS" "$QD_AUTH/accounts-test.json"
}
trap cleanup EXIT

echo "[e2e] arrancando e4coind regtest..."
"$E4/e4coind" -regtest -datadir="$T" -daemon >/dev/null
sleep 4

echo "[e2e] arrancando qd-auth..."
cd "$QD_AUTH"
E4COIND_RPC_URL="http://127.0.0.1:17839" \
E4COIND_COOKIE="$T/regtest/.cookie" \
QD_TICKET_DIR="$TICKETS" \
QD_ACCOUNTS_FILE="$QD_AUTH/accounts-test.json" \
QD_SECRET="e2e-test-secret" \
node src/server.mjs & AUTH_PID=$!
sleep 1.5

echo "[e2e] corriendo test..."
E4COIN_CLI="$E4/e4coin-cli" E4COIN_DATADIR="$T" QD_TICKET_DIR="$TICKETS" \
node test/e2e.mjs
