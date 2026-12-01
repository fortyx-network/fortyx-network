#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
if ! command -v cargo >/dev/null 2>&1; then
  echo 'NOT VERIFIED: cargo/rustc unavailable. Native FORTE and revm builds remain unverified.' >&2
  exit 2
fi
cargo test --locked --manifest-path rust/fortress-engine/Cargo.toml --all-targets
cargo build --locked --release --manifest-path rust/fortress-engine/Cargo.toml --bin forte_runner
python scripts/test_rust_python_differential.py
cargo test --locked --manifest-path rust/fortress-evm-revm/Cargo.toml
