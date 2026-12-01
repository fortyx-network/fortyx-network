#!/usr/bin/env bash
# FORTRESS v0.8: opt-in experimental 4-node BFT + mTLS local devnet.
set -euo pipefail
cd "$(dirname "$0")"
PYTHON_BIN="${PYTHON_BIN:-python3}"
HOME_DIR="${FORTRESS_HOME:-.fortress-bft-v08}"
if [[ ! -f "${HOME_DIR}/network.json" ]]; then
  "$PYTHON_BIN" -m fortress.network --home "$HOME_DIR" init \
    --algorithm ed25519-demo --nodes 4 --consensus bft-lab --secure-transport
fi
pids=()
cleanup() {
  for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || true; done
  wait 2>/dev/null || true
}
trap cleanup EXIT INT TERM
for i in 0 1 2 3; do
  "$PYTHON_BIN" -m fortress.network --home "$HOME_DIR" serve --node "$i" &
  pids+=("$!")
done
printf '\nFORTRESS BFT/mTLS research devnet is running on loopback only.\n'
printf 'Explorer: http://127.0.0.1:8765\n'
printf 'For encrypted validator keys, initialize manually with --encrypt-keys before running this script.\n'
"$PYTHON_BIN" -m fortress.network --home "$HOME_DIR" explorer --port 8765
