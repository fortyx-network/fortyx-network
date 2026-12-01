#!/usr/bin/env bash
# FORTYX v1.8.0 EVM — local 4-node all-Rust testnet + MetaMask-equivalent e2e.
#
# NEW test genesis only (FYX, slim-v2, evm-cancun-v1, ML-DSA-65, mTLS), all
# processes on 127.0.0.1. Never point this at a resident/production home.
#
#   BIN=<dir with fortress-node, fortress-evm-rpc, fortress-core-cli> \
#   scripts/evm_v180_local_testnet.sh <new-home-dir> <evidence-dir>
#
# Env: BASE_PORT (47910), RPC_PORT (47945), FUND (50000000), KEEP=1 to leave it running.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
HOME_DIR="${1:?new home dir}"; EVID="${2:?evidence dir}"
BIN="${BIN:-${CARGO_TARGET_DIR:-$ROOT/rust/target-build}/release}"
BASE_PORT="${BASE_PORT:-47910}"; RPC_PORT="${RPC_PORT:-47945}"; FUND="${FUND:-50000000}"
E2E="$ROOT/tools/evm-e2e"
TEST_EVM_ADDR=0x8ace16e7ef28ea0c341b2d122d583577eeca01c1   # keccak256("FORTYX/V180/TEST/KEY/1") test key
[ -e "$HOME_DIR" ] && { echo "refusing: $HOME_DIR exists (use a NEW home)"; exit 2; }
mkdir -p "$EVID"
export FORTYX_ALLOW_PLAINTEXT_KEYS=1      # throwaway local test keys only
PIDS=()
cleanup() { [ "${KEEP:-0}" = 1 ] || for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null || true; done; }
trap cleanup EXIT
log() { echo "[$(date '+%H:%M:%S JST')] $*" | tee -a "$EVID/run.log.txt"; }
verify_all() {
  for i in 0 1 2 3; do
    "$BIN/fortress-core-cli" verify-chain --home "$HOME_DIR/node$i" | python3 -c \
      "import json,sys; d=json.load(sys.stdin); print(json.dumps({'node':$i,'ok':d.get('ok'),'height':d.get('blocks'),'state_root':(d.get('state_roots') or [''])[-1],'final_state_digest':d.get('final_state_digest'),'error':d.get('error')}))"
  done | tee "$EVID/$1.jsonl"
  python3 - "$EVID/$1.jsonl" <<'PY'
import json, sys
rows = [json.loads(l) for l in open(sys.argv[1])]
ok = all(r['ok'] for r in rows) and len({(r['height'], r['state_root'], r['final_state_digest']) for r in rows}) == 1
print('IDENTICAL on all 4 nodes' if ok else 'MISMATCH'); sys.exit(0 if ok else 1)
PY
}
serve_node() { "$BIN/fortress-node" serve --home "$HOME_DIR" --node "$1" >"$EVID/node$1.log.txt" 2>&1 & PIDS+=($!); }

log "init (FYX, slim-v2, evm-cancun-v1, ML-DSA-65, mTLS) ports $BASE_PORT-$((BASE_PORT+3))"
FORTYX_BENCH_TX_FORMAT=slim-v2 FORTYX_GENESIS_EVM_MODE=evm-cancun-v1 "$BIN/fortress-node" init --home "$HOME_DIR" \
  --algorithm ML-DSA-65 --nodes 4 --base-port "$BASE_PORT" --native-symbol FYX --genesis-supply 500000000 \
  --consensus bft-lab --secure-transport | tee "$EVID/network.json"
for i in 0 1 2 3; do serve_node $i; done
sleep 3
log "fund $TEST_EVM_ADDR with $FUND (native evm_fund through BFT)"
"$BIN/fortress-evm-rpc" fund --home "$HOME_DIR" --to "$TEST_EVM_ADDR" --amount "$FUND" | tee "$EVID/fund.json"
log "start fortress-evm-rpc on 127.0.0.1:$RPC_PORT"
"$BIN/fortress-evm-rpc" serve --home "$HOME_DIR" --port "$RPC_PORT" >"$EVID/rpc.log.txt" 2>&1 & PIDS+=($!); RPC_PID=$!
sleep 3
[ -d "$E2E/node_modules" ] || (cd "$E2E" && npm ci --ignore-scripts >/dev/null)
log "MetaMask-equivalent e2e (ethers)"
RPC_URL="http://127.0.0.1:$RPC_PORT" OUT="$EVID/e2e_result.json" node "$E2E/e2e_metamask_equiv.js" | tee "$EVID/e2e.log.txt"
CONTRACT=$(python3 -c "import json;d=json.load(open('$EVID/e2e_result.json'));print([s for s in d['steps'] if s['name']=='deploy'][0]['contract_address'])")
log "4-node state check after e2e"; verify_all after_e2e
log "stop node2, write through 3/4 quorum, restart node2, /sync catch-up"
kill "${PIDS[2]}"; sleep 1
RPC_URL="http://127.0.0.1:$RPC_PORT" node "$E2E/one_set.js" "$CONTRACT" 77 | tee -a "$EVID/restart.log.txt"
serve_node 2; sleep 2
"$BIN/fortress-node" sync --home "$HOME_DIR" --from-port "$BASE_PORT" --to-port "$((BASE_PORT+2))" >/dev/null
RPC_URL="http://127.0.0.1:$RPC_PORT" node "$E2E/one_set.js" "$CONTRACT" 78 | tee -a "$EVID/restart.log.txt"
sleep 1; verify_all after_restart
log "restart fortress-evm-rpc (re-index from genesis by local re-execution)"
kill "$RPC_PID"; sleep 1
"$BIN/fortress-evm-rpc" serve --home "$HOME_DIR" --port "$RPC_PORT" >"$EVID/rpc2.log.txt" 2>&1 & PIDS+=($!)
sleep 3
DEPLOY_TX=$(python3 -c "import json;d=json.load(open('$EVID/e2e_result.json'));print([s for s in d['steps'] if s['name']=='deploy'][0]['tx_hash'])")
curl -s -X POST -H 'content-type: application/json' --data "[{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_getTransactionReceipt\",\"params\":[\"$DEPLOY_TX\"]},{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"eth_getStorageAt\",\"params\":[\"$CONTRACT\",\"0x0\",\"latest\"]},{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"fortyx_status\"}]" \
  "http://127.0.0.1:$RPC_PORT" | tee "$EVID/rpc_after_restart.json"; echo
log "done"
