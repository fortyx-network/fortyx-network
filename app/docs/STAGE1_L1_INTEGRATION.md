# Stage 1 — L1 Core Closer to Completion

**Date:** 2026-11-17  
**Status:** Research progress. Not production-ready. Not consensus-critical.

## Goal (from prioritized roadmap)

> Rust VMとrevmを正式統合。4台の独立サーバーでBFT・P2P・分散シャーディングを実証する。  
> 最優先。ほかの機能の信頼性を支える基盤。

## What was added in this update

| Component | Location | Notes |
|-----------|----------|-------|
| Stage 1 integration harness | `fortress/stage1_integration.py` | Lightweight status by default. Optional best-effort calls to Rust full_vm / revm lab (stdin for forte_runner). Not consensus-critical. |
| 4-node demo script | `scripts/demo_4node_bft_p2p_sharding.sh` | Starts 4 independent validator processes with BFT-lab. Supports loopback; multi-host requires private IPv4 + `--peer-host`. |
| Rust crates | `rust/fortress-engine`, `rust/fortress-evm-revm` | Experimental FORTE VM (full_vm) and in-memory revm ERC-20 lab (Cancun). Build with a normal Rust toolchain (`cargo build --release`). Sandbox build-script restrictions may prevent compilation in some environments. |
| Existing 4-node BFT | `start_secure_bft.sh`, `fortress/network.py` | Research mTLS + BFT-lab (prevote/precommit). Not Tendermint/HotStuff. |
| Logical sharding | `fortress/sharding.py` | Address partitioning + parallel Merkle roots. **Not** distributed execution sharding. |

## Current integration boundary

- **Rust VM**: Source and differential harness exist. Not wired into the consensus `apply_tx` path. Requires independent verification against the Python canonical VM before any consensus use. Cargo builds can fail in restricted environments.
- **revm**: Isolated in-memory lab. `consensus_integrated: false` is explicit in the lab output. No JSON-RPC, no receipts, no gas metering tied to the ledger.
- **4 independent servers**: Process-level isolation works on one host. Multi-host is possible with private IPs and mTLS, but there is no public P2P gossip, no Byzantine fault injection suite, and no view-change recovery that has been formally proven.
- **Distributed sharding**: Only logical partitioning and research escrow labs exist. True cross-shard receipts, independent shard BFT finality, and data availability are not implemented.

## Distributed execution sharding (research model)

- `fortress/distributed_execution.py`: independent shard executors, cross-shard receipts (prepare / settle / cancel-or-timeout), per-shard state roots published as a simple DA log.
- Demo: `python -m fortress.distributed_execution`
- This advances beyond pure logical partitioning. It is still a **local research model** — not multi-host independent BFT committees, not network data-availability sampling, and not audited.

| Flag | Effect | Default |
|------|--------|---------|
| `FORTRESS_VM_BACKEND=rust-verify` | FORTE calls must match `forte_runner` or block is rejected (`native_bridge`) | `python` |
| `FORTRESS_TRANSFER_VERIFY=rust` | Native simple transfers call registered backend; mismatch rejects (`transfer_verify` + hook in `apply_tx`) | off |
| `FORTRESS_EVM_REVM_OBSERVE=1` | Records revm lab result next to Python EVM simple transfers (`consensus_integration` / `revm_adapter`) | off |

`python -m fortress.consensus_integration` prints the current mode.  
`revm` lab still reports `consensus_integrated: false`. These switches are fail-closed research tools, not production integration or an audit.

- `fortress/native_bridge.py`: Python VM remains the consensus reference. With `FORTRESS_VM_BACKEND=rust-verify`, successful contract calls must match the independent `forte_runner` result or the block is rejected.
- Helper: `scripts/enable_rust_verify.sh` and `python -m fortress.integration_readiness`.
- `scripts/test_rust_python_differential.py` and `scripts/test_rust_consensus_bridge_v230.py`: finite regression tests. Require a built `forte_runner` binary.
- Cross-shard research: `fortress/cross_shard_lab.py` (escrow + receipt + cancel). Demonstrated by `integration_readiness.cross_shard_receipt_demo()`. Not distributed BFT.
- revm remains an isolated lab (`consensus_integrated: false`). Current consensus EVM path is Python simple transfers only.
- These are research differential and lab checks, not a full replacement of the Python execution path and not audited.

## How to demonstrate (single host)

```bash
# Build Rust components (requires Rust toolchain)
cd rust/fortress-engine && cargo build --release
cd ../fortress-evm-revm && cargo build --release

# Run Stage 1 status + logical shard demo
python -m fortress.stage1_integration

# Start 4-node BFT-lab demo
bash scripts/demo_4node_bft_p2p_sharding.sh
```

## Remaining work for “formal integration”

1. Differential test suite: every Rust full_vm result must match the Python FORTE VM on a large corpus (including malformed inputs).
2. Consensus wiring: only after the above, add an opt-in execution backend flag that calls the Rust VM for selected transaction kinds, with serial fallback and mismatch rejection.
3. revm path: isolate execution, produce receipts, and only then consider a narrow set of verified simple transfers. No mint/burn across chains without audited proofs.
4. True distributed sharding: independent shard committees, cross-shard receipts with timeout/cancellation, data availability sampling, and recovery drills.
5. Independent multi-host Byzantine testing (network partitions, leader failure, equivocation).

## Release gate

`python -m fortress.production_check` still returns NO-GO.  
Explorer `/api/readiness` continues to report unfinished items honestly.

This document records research progress only. Real assets remain forbidden.
