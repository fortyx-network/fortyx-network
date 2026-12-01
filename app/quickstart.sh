#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
if [[ ! -f .fortress-demo/chain.json ]]; then
  python3 -m fortress --home .fortress-demo init
fi
python3 -m fortress --home .fortress-demo verify
printf '\nRun: python3 -m fortress --home .fortress-demo explorer --port 8765\n'
