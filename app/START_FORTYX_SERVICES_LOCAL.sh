#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
printf '%s\n' 'FORTYX v1.3 research services: loopback-only signed tx relay and faucet.' 'NEVER expose port 8765/validator ports to the public or use real assets.'
exec "${PYTHON_BIN:-python3}" -m fortress.launcher --home .fortyx-fyx-v13-devnet --fyx-profile --enable-devnet-services --enable-faucet "$@"
