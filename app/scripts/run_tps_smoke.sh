#!/usr/bin/env bash
# Short real 4-node BFT-lab smoke (single host). Not multi-host, not 10k TPS.
# Records whatever the existing bench returns. Does not invent numbers.
set -euo pipefail
cd "$(dirname "$0")/.."
OUT="${1:-/tmp/fortress_tps_smoke.json}"
echo "Running short sustained bench (3s target 1000) on loopback..."
python3 scripts/bench_sustained_smoke_v200.py --seconds 3 --target-tps 1000 --output "$OUT" || true
echo "Result file: $OUT"
if [[ -f "$OUT" ]]; then
  python3 -c "import json,sys; d=json.load(open(sys.argv[1])); print('keys', list(d)[:12]); print('note: this is a short smoke, not 60s 10k certification')" "$OUT" || cat "$OUT"
fi
