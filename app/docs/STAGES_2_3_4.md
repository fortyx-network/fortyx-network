# Stages 2–4 — FYX Services, Quantum/FORTE/AI, and TPS Measurement

**Date:** 2026-11-17  
**Status:** Research progress. MAINNET NO-GO. Real assets forbidden until independent audit.

## Stage 2 — FYX Services Completion

**Goal:** Safe wallet, public faucet, formal staking, bridge, and transaction history integrated into the Web UI. Real-asset features remain devnet-only until audit.

### Current state
- Browser wallet (`fortress/ui/fyx_wallet_v13.js`): non-extractable Ed25519 WebCrypto keys in IndexedDB; explicit confirmation before submit.
- Faucet: SQLite one-address guard, per-IP rate/daily limits, fail-closed on uncertain commits.
- Staking: consensus-backed delegation/unbonding/withdraw + fee-only rewards claim (research only).
- Bridge: read-only dual HTTPS observation of finalized events; **no mint, lock, burn, or redemption**.
- History and Explorer integrated in the local web UI.
- Opt-in via `START_FORTYX_SERVICES_LOCAL.sh` (loopback only).

### Public faucet and real-asset boundary

- `fortress/public_faucet_policy.py`: explicit fail-closed checks. Any attempt to set `mainnet`, `real_assets`, or non-devnet public faucet raises `RealAssetForbidden`.
- Existing research faucet (`FaucetQuota` in `fyx_gateway.py`) remains the only claim path: SQLite one-address, per-IP limits, fail-closed.
- **Real assets are forbidden.** Public exposure requires independent audit, anti-Sybil, recovery, and a `production_check` GO. None of these are present.
- Independent security audit of wallet, faucet, and staking paths.
- CAPTCHA / anti-Sybil and proper rate-limiting infrastructure for any public faucet.
- Recovery story for non-extractable browser keys.
- Formal specification of staking rewards and slashing.

## Stage 3 — Quantum Resistance, FORTE, AI Enhancement

**Goal:** PQC wallet, Agent type, strict ownership, FN-DSA, ZK-STARK, security verification.

### Current state
- ML-DSA-65 research signing and verification paths exist.
- Agent capabilities (`fortress/agent_capability.py`): bounded, non-transferable, owner-signed grants; not an LLM runtime.
- FORTE: restricted linear ownership / borrow checking in research compiler and VMs.
- `zk_pok.py`: educational Schnorr proof-of-knowledge (not a STARK, not quantum-resistant privacy).
- FN-DSA held pending acceptable implementations; no production PQC wallet in the browser.

### Remaining
- Browser or HSM-backed PQC wallet.
- Formal verification of FORTE ownership and VM invariants.
- Actual ZK-STARK circuit, prover, and verifier for shielded assets.
- Independent review of Agent capability model and revocation.

## Stage 4 — 10,000 TPS Measurement

**Goal:** Stepwise measurement 1,000 → 3,000 → 5,000 → 10,000 TPS; ultimately 600,000 confirmed transactions in 60 seconds.

### Current state
- `fortress/sustained_bench_v200.py` supports targeting those TPS levels on a local 4-node BFT-lab devnet.
- Records latency percentiles, errors, and post-run state consistency.
- Prior short and 60-second runs exist in `docs/BENCH_*.json`.
- No certified production 10k TPS result under full signature + BFT + persistence + Byzantine conditions.

### How to run a measurement (research)
```bash
# Start 4-node devnet first (see Stage 1 scripts)
python -m fortress.sustained_bench_v200 --target-tps 1000 --duration 60
# Repeat for 3000, 5000, 10000
```

## Overall
`python -m fortress.stage234_integration` prints a machine-readable status snapshot.  
`python -m fortress.production_check` remains NO-GO.

These stages advance research tooling and documentation. They do not authorize real-asset use.
