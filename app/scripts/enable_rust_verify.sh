#!/usr/bin/env bash
# Enable the existing opt-in Rust FORTE differential path for local research.
# Requires a built forte_runner. Does not make the network production-ready.
set -euo pipefail
cd "$(dirname "$0")/.."
export FORTRESS_VM_BACKEND="${FORTRESS_VM_BACKEND:-rust-verify}"
echo "FORTRESS_VM_BACKEND=$FORTRESS_VM_BACKEND"
# Same lookup order as scripts/build_rust_v240.sh (2026-11-17 fix: the build
# script writes to $CARGO_TARGET_DIR or rust/target-build, not crate/target).
RUNNER="${FORTRESS_FORTE_RUNNER:-}"
for c in "${CARGO_TARGET_DIR:-}/release/forte_runner" rust/target-build/release/forte_runner rust/fortress-engine/target/release/forte_runner; do
  [[ -z "$RUNNER" && -x "$c" ]] && RUNNER="$c"
done
export FORTRESS_FORTE_RUNNER="$RUNNER"
if [[ -z "$RUNNER" || ! -x "$RUNNER" ]]; then
  echo "forte_runner not found. Build first:"
  echo "  cd rust/fortress-engine && cargo build --release --bin forte_runner"
  exit 1
fi
echo "Runner present. Running differential smoke (if tests exist)..."
python3 scripts/test_rust_python_differential.py || echo "Differential test failed or incomplete (research only)."
python3 -m fortress.integration_readiness
