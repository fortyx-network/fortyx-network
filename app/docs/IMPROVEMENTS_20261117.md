# Improvements added 2026-11-17 (research)

Cumulative research improvements. None authorize mainnet or real assets.

## Stage 1
- `fortress/stage1_integration.py` — lightweight status, optional Rust/revm calls
- `fortress/consensus_integration.py` — opt-in flags for FORTE verify, transfer verify, EVM-revm observe
- `fortress/transfer_verify.py` + hook in `apply_tx` — fail-closed when `FORTRESS_TRANSFER_VERIFY=rust`
- `fortress/revm_adapter.py` — records revm lab results (`consensus_integrated: false`)
- `fortress/distributed_execution.py` — independent shard state, cross-shard receipts, root publication
- `scripts/demo_4node_bft_p2p_sharding.sh`, `scripts/demo_4node_e2e.sh`, `scripts/enable_rust_verify.sh`

## Stage 2
- Existing FYX UI / faucet / staking / history (research)
- `fortress/public_faucet_policy.py` — rejects mainnet / real-asset / non-devnet public faucet

## Stage 3–4
- Status in `fortress/stage234_integration.py`
- `docs/BENCH_USAGE.md` for sustained benchmark
- `scripts/test_cross_shard_lab.py` for receipt lab cases

## Integration step (research)
- Fixed undefined `_run_cargo` in `stage1_integration.py` (revm lab call)
- Added `docker-compose.research.yml` (process isolation layout, not production BFT)
- Added `.github/workflows/research-ci.yml` (Python checks + best-effort cargo)
- Added `fortress/measurement_report.py` (honest environment report; no invented TPS)
- SHA-256 of the package is recorded alongside the zip

- `fortress/forte_remaining.py` — status and demos for formal spec, messages, assets, ABI/source map, cross-shard atomicity, ZK, borrow, Rust VM replacement
- `python -m fortress.forte_remaining`
```bash
python -m fortress.stage1_integration
python -m fortress.stage234_integration
python -m fortress.consensus_integration
python -m fortress.distributed_execution
python -m fortress.public_faucet_policy
python -m fortress.production_check   # still NO-GO
```

Real assets remain forbidden. Production BFT, true multi-host shard committees, audit, and certified 10k TPS are not done.
