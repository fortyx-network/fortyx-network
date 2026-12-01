#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
python -m fortress.evm_rpc_lab --accounts examples/evm_lab_accounts.json
