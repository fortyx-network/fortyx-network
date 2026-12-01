#!/usr/bin/env sh
# Local debug-only mode; serial replay is intentionally slow.
set -eu
cd "$(dirname "$0")"
export FORTRESS_EXEC_BACKEND=smart-verified
exec python -m fortress.launcher "$@"
