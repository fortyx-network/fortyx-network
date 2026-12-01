#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
PYTHON_BIN="${PYTHON_BIN:-python3}"
if ! "$PYTHON_BIN" -c 'import cryptography' >/dev/null 2>&1; then
  echo 'Missing dependencies. Install using: python3 -m pip install -e .'
  exit 1
fi
exec "$PYTHON_BIN" -m fortress.launcher "$@"
