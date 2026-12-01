#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
PYTHON_BIN="${PYTHON_BIN:-python3}"
ALGORITHM="${ALGORITHM:-ed25519-demo}"
HOME_DIR="${FORTRESS_HOME:-.fortress-network}"
if [[ ! -f "${HOME_DIR}/network.json" ]]; then
  "$PYTHON_BIN" -m fortress.network --home "$HOME_DIR" init --algorithm "$ALGORITHM" --nodes 4
fi
pids=()
function cleanup() {
  echo 'Stopping local FORTRESS node processes.'
  for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || true; done
  wait 2>/dev/null || true
}
trap cleanup EXIT INT TERM
for i in 0 1 2 3; do
  "$PYTHON_BIN" -m fortress.network --home "$HOME_DIR" serve --node "$i" &
  pids+=("$!")
done
printf '\nFORTRESS research devnet running.\nExplorer: http://127.0.0.1:8765\n'
"$PYTHON_BIN" -m fortress.network --home "$HOME_DIR" explorer --port 8765
