#!/usr/bin/env bash
# Build forte_runner + fortress-evm-revm and run the Python differential test.
# Fails loudly; never reports success without a real cargo build.
# Results are written to docs/RUST_BUILD_LOG_V240.txt on the machine that ran it.
set -uo pipefail
cd "$(dirname "$0")/.."
LOG=docs/RUST_BUILD_LOG_V240.txt
: > "$LOG"
say(){ echo "$*" | tee -a "$LOG"; }

# Prefer a rustup toolchain (distro cargo 1.85 is too old for revm 43).
[[ -x "$HOME/.cargo/bin/cargo" ]] && export PATH="$HOME/.cargo/bin:$PATH"
command -v cargo >/dev/null || { say "FAIL: cargo not found (revm needs Rust >= 1.94.1)"; exit 1; }
say "$(rustc --version) / $(cargo --version)"

# 'Permission denied' on build-script-build is usually a noexec target dir.
TARGET="${CARGO_TARGET_DIR:-$PWD/rust/target-build}"
mkdir -p "$TARGET"
printf '#!/bin/sh\nexit 0\n' > "$TARGET/.exec_probe"; chmod +x "$TARGET/.exec_probe"
if ! "$TARGET/.exec_probe"; then
  say "FAIL: $TARGET is mounted noexec. Set CARGO_TARGET_DIR to an exec-capable dir (e.g. \$HOME/cargo-target)."
  exit 1
fi
rm -f "$TARGET/.exec_probe"
chmod +x scripts/*.sh 2>/dev/null || true
export CARGO_TARGET_DIR="$TARGET"

rc=0
for crate in rust/fortress-engine rust/fortress-evm-revm; do
  say "== cargo build --release ($crate)"
  (cd "$crate" && cargo build --release 2>&1 | tee -a "../../$LOG"; exit "${PIPESTATUS[0]}") || { say "FAIL: $crate"; rc=1; }
done
[[ $rc -eq 0 ]] || exit $rc

RUNNER="$TARGET/release/forte_runner"
[[ -x "$RUNNER" ]] || { say "FAIL: forte_runner missing at $RUNNER"; exit 1; }
say "== differential test (FORTRESS_VM_BACKEND=rust-verify; Python stays default)"
FORTRESS_VM_BACKEND=rust-verify PYTHONPATH="$PWD" FORTRESS_FORTE_RUNNER="$RUNNER" \
  python3 scripts/test_rust_python_differential.py 2>&1 | tee -a "$LOG"
rc=${PIPESTATUS[0]}
[[ $rc -eq 0 ]] || exit $rc
say "== revm ledger differential (FORTRESS_EVM_BACKEND=revm-verify is opt-in; Python stays default)"
FORTRESS_REVM_TRANSFER="$TARGET/release/revm_transfer" PYTHONPATH="$PWD" \
  python3 scripts/test_revm_ledger_differential.py 2>&1 | tail -5 | tee -a "$LOG"
exit "${PIPESTATUS[0]}"
