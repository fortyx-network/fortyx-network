#!/usr/bin/env bash
# Stage 1 demo: 4 independent validator processes with BFT-lab + logical sharding.
#
# Usage (single host / loopback):
#   bash scripts/demo_4node_bft_p2p_sharding.sh
#
# Usage (4 private hosts, example):
#   On each host set FORTRESS_HOME and peer list, then run the same script
#   after initializing with --peer-host (one per node). See docs/STAGE1_L1_INTEGRATION.md.
#
# This demonstrates:
# - 4 independent processes
# - BFT-lab prevote/precommit certificates
# - mTLS transport (when initialized with --secure-transport)
# - Logical address partitioning (not distributed execution sharding)
#
# NOT a production BFT, NOT true distributed sharding, NOT audited.

set -euo pipefail
cd "$(dirname "$0")/.."

PYTHON_BIN="${PYTHON_BIN:-python3}"
HOME_DIR="${FORTRESS_HOME:-.fortress-stage1-demo}"
BASE_PORT="${BASE_PORT:-18711}"

echo "=== Stage 1 L1 demo: 4-node BFT + logical sharding ==="
echo "Home: $HOME_DIR"

if [[ ! -f "${HOME_DIR}/network.json" ]]; then
  echo "Initializing 4-node BFT-lab network..."
  if ! "$PYTHON_BIN" -m fortress.network --home "$HOME_DIR" init \
    --algorithm ed25519-demo \
    --nodes 4 \
    --consensus bft-lab \
    --secure-transport; then
    echo "Init failed. Check fortress.network init --help"
    exit 1
  fi
fi

# Start 4 node processes in background
pids=()
cleanup() {
  echo "Stopping Stage 1 demo nodes..."
  for pid in "${pids[@]:-}"; do
    kill "$pid" 2>/dev/null || true
  done
  wait 2>/dev/null || true
}
trap cleanup EXIT INT TERM

for i in 0 1 2 3; do
  echo "Starting node $i on port $((BASE_PORT + i))"
  "$PYTHON_BIN" -m fortress.network --home "$HOME_DIR" serve --node "$i" &
  pids+=("$!")
  sleep 0.5
done

echo ""
echo "Nodes started. Waiting for readiness..."
sleep 2

echo "=== Logical sharding snapshot (from Python) ==="
"$PYTHON_BIN" - << 'PY'
import sys
sys.path.insert(0, ".")
from fortress.stage1_integration import logical_shard_demo
addrs = [
    "fort1" + "a"*40,
    "fort1" + "b"*40,
    "fort1" + "c"*40,
    "fort1" + "d"*40,
]
print(logical_shard_demo(addrs))
PY

echo ""
echo "=== Stage 1 status ==="
"$PYTHON_BIN" -m fortress.stage1_integration || true

echo ""
echo "=== Optional: simple research transfer (if nodes are ready) ==="
# Best-effort; does not fail the demo if the network is not yet fully synchronized.
"$PYTHON_BIN" - << 'PY' || true
import sys, time, subprocess, os
from pathlib import Path
home = Path(os.environ.get("FORTRESS_HOME", ".fortress-stage1-demo"))
if not (home / "network.json").exists():
    print("network.json missing; skip TX demo")
    sys.exit(0)
print("Attempting to create a disposable wallet and send a small research transfer...")
# Use the network CLI; failures are non-fatal for the demo.
r = subprocess.run(
    [sys.executable, "-m", "fortress.network", "--home", str(home), "wallet", "demo"],
    capture_output=True, text=True, timeout=30
)
print("wallet:", r.returncode, (r.stdout or r.stderr)[:300])
print("TX demo step finished (research only; check logs above).")
PY

echo ""
echo "Demo running. Press Ctrl+C to stop all nodes."
echo "Explorer (if started separately): http://127.0.0.1:8765"
echo "Existing differential tests: scripts/test_rust_python_differential.py (requires built forte_runner)"
echo "Native bridge: fortress/native_bridge.py (FORTRESS_VM_BACKEND=rust-verify for opt-in parity)"
wait
