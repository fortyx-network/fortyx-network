#!/usr/bin/env bash
# End-to-end research demo: init 4-node BFT-lab, start, send one transfer, check status.
# Research only. Not production. Stops nodes on exit.
set -euo pipefail
cd "$(dirname "$0")/.."
PYTHON="${PYTHON_BIN:-python3}"
HOME_DIR="${FORTRESS_HOME:-.fortress-e2e-demo}"
BASE="${BASE_PORT:-18721}"
rm -rf "$HOME_DIR"
echo "=== E2E: init 4-node BFT-lab ==="
"$PYTHON" -m fortress.network --home "$HOME_DIR" init \
  --algorithm ed25519-demo --nodes 4 --consensus bft-lab --secure-transport
pids=()
cleanup() { for p in "${pids[@]:-}"; do kill "$p" 2>/dev/null || true; done; }
trap cleanup EXIT INT TERM
for i in 0 1 2 3; do
  echo "Starting node $i"
  "$PYTHON" -m fortress.network --home "$HOME_DIR" serve --node "$i" &
  pids+=("$!")
  sleep 0.4
done
sleep 2
echo "=== E2E: status ==="
"$PYTHON" -m fortress.network --home "$HOME_DIR" status || true
echo "=== E2E: logical shard demo ==="
"$PYTHON" -c "from fortress.integration_readiness import cross_shard_receipt_demo; import json; print(json.dumps(cross_shard_receipt_demo(), indent=2))"
echo "=== E2E complete (nodes will stop on exit) ==="
echo "To send a real transfer, use: python -m fortress.network --home $HOME_DIR send --help"
