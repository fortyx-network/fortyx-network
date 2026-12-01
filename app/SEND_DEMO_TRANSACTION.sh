#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
PYTHON_BIN="${PYTHON_BIN:-python3}"
HOME_DIR="${FORTRESS_HOME:-.fortress-dashboard-v12}"
if [[ ! -f "$HOME_DIR/wallets/demo_receiver.json" ]]; then
  "$PYTHON_BIN" -m fortress.network --home "$HOME_DIR" wallet demo_receiver
fi
"$PYTHON_BIN" - <<'PY'
from pathlib import Path
from fortress.storage import load
import os
home=Path(os.getenv('FORTRESS_HOME','.fortress-dashboard-v12'))
wallet=load(home/'wallets'/'demo_receiver.json')
print('Demo recipient:',wallet['address'])
PY
RECEIVER="$($PYTHON_BIN -c "from fortress.storage import load;from pathlib import Path;import os;print(load(Path(os.environ.get('FORTRESS_HOME','.fortress-dashboard-v12'))/'wallets'/'demo_receiver.json')['address'])")"
"$PYTHON_BIN" -m fortress.network --home "$HOME_DIR" send --from-wallet faucet --to "$RECEIVER" --amount 5
printf '\nExplorer: http://127.0.0.1:8765\n'
