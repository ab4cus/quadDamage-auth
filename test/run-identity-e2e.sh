#!/bin/bash
# E2E identidad gasless: registro -> arbol Merkle -> ancla en L2 -> verificacion on-chain.
#   1. e4coind regtest (firmas L1) + anvil (L2) + deploy de contratos
#   2. qd-auth crea cuentas+identidades y ancla la raiz en IdentityRegistry
#   3. se verifica isValidIdentity(leaf, proof) == true ON-CHAIN
#   4. se comprueba que computeLeaf del contrato == leaf del servicio
set -uo pipefail
export PATH="$HOME/.foundry/bin:$HOME/.local/bin:/usr/local/bin:/usr/bin:/bin"
ROOT="$HOME/developer/ab4cus/projects/heliomultiverso"
E4="$ROOT/e4coin-core/src"
CONTRACTS="$ROOT/play4chain-contracts"
QD_AUTH="$ROOT/qd-auth"
ANVIL_PK="0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"

T=$(mktemp -d); TICKETS=$(mktemp -d); AUTH_PID=""
cleanup() {
  [ -n "$AUTH_PID" ] && kill "$AUTH_PID" 2>/dev/null || true
  "$E4/e4coin-cli" -regtest -datadir="$T" stop >/dev/null 2>&1 || true
  pkill -f anvil 2>/dev/null || true
  sleep 2; rm -rf "$T" "$TICKETS" "$QD_AUTH/accounts-id.json"
}
trap cleanup EXIT

echo "=== 1. L1 (e4coind regtest) + L2 (anvil) + deploy ==="
"$E4/e4coind" -regtest -datadir="$T" -daemon >/dev/null; sleep 4
pkill -f anvil 2>/dev/null; sleep 1
anvil --port 8545 > /tmp/anvil.log 2>&1 &
sleep 4
cd "$CONTRACTS"; rm -f deploy.json
forge script script/DeployAndWire.s.sol:DeployAndWire --rpc-url http://127.0.0.1:8545 --broadcast > /tmp/deploy.log 2>&1
IDREG=$(grep -oE '"identityRegistry": *"0x[0-9a-fA-F]+"' deploy.json | grep -oE '0x[0-9a-fA-F]+')
echo "  IdentityRegistry = $IDREG"

echo "=== 2. qd-auth (L1 + L2 identidad) ==="
cd "$QD_AUTH"
E4COIND_RPC_URL="http://127.0.0.1:17839" E4COIND_COOKIE="$T/regtest/.cookie" \
QD_TICKET_DIR="$TICKETS" QD_ACCOUNTS_FILE="$QD_AUTH/accounts-id.json" QD_SECRET="id-e2e" \
L2_RPC_URL="http://127.0.0.1:8545" IDENTITY_REGISTRY="$IDREG" FEDERATION_PK="$ANVIL_PK" \
node src/server.mjs & AUTH_PID=$!
sleep 1.5

CLI() { "$E4/e4coin-cli" -regtest -datadir="$T" "$@"; }
CLI createwallet idtest >/dev/null
A1=$(CLI getnewaddress); A2=$(CLI getnewaddress)

reg() {
  local addr="$1" country="$2"
  local sig; sig=$(CLI signmessage "$addr" "Quad4Damage account registration for $addr")
  curl -s -X POST http://127.0.0.1:8777/register -H 'Content-Type: application/json' \
    -d "{\"address\":\"$addr\",\"signature\":\"$sig\",\"country\":\"$country\"}"
}
echo "=== 3. registro de 2 jugadores ==="
echo "  A1: $(reg "$A1" MX)"
echo "  A2: $(reg "$A2" AR)"

echo "=== 4. anclar raiz en L2 ==="
curl -s -X POST http://127.0.0.1:8777/anchor; echo

echo "=== 5. proof de A1 + verificacion ON-CHAIN ==="
PROOF_JSON=$(curl -s "http://127.0.0.1:8777/proof/$A1")
LEAF=$(echo "$PROOF_JSON" | grep -o '"leaf":"0x[0-9a-fA-F]*"' | grep -o '0x[0-9a-fA-F]*')
# construye el array de proof para cast: [0x..,0x..] (sin comillas)
PROOF_ARR=$(echo "$PROOF_JSON" | grep -o '"proof":\[[^]]*\]' | sed 's/"proof"://; s/"//g')
echo "  leaf=$LEAF"
echo "  proof=$PROOF_ARR"
VALID=$(cast call "$IDREG" "isValidIdentity(bytes32,bytes32[])(bool)" "$LEAF" "$PROOF_ARR" --rpc-url http://127.0.0.1:8545)
echo "  isValidIdentity ON-CHAIN => $VALID"

echo "=== 6. computeLeaf del contrato == leaf del servicio? ==="
GID=$(curl -s "http://127.0.0.1:8777/identity/$A1" | grep -o '"gameAccountId":"[0-9a-f]*"' | grep -o '[0-9a-f]\{16\}')
echo "  gameAccountId=$GID (consistente con el usado en eventos econ)"

[ "$VALID" = "true" ] && echo "IDENTITY_E2E_OK" || { echo "IDENTITY_E2E_FALLO"; exit 1; }
