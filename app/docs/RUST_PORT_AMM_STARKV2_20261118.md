# Rust port of AMM + STARK pool v2, pool genesis init — 2026-11-18 (v1.7.3)

Owner-approved follow-up to the v1.7.2 VPS deployment. On the
resident mixed network (Python×2 + Rust×2) the `amm_*` and
`stark_v2_*` transaction kinds existed only in Python, so an AMM
block collected prevotes only from the two Python validators and
never reached quorum; and the STARK pools (v1 and v2) were not
initialized on network homes at all (`/api/stark-pool` reported
`present:false`), because `init_pool` was only wired into
single-chain/test setups. This batch fixes all three points and
re-genesises the resident network.

## 1. Rust port (rust/fortress-core)

New modules, mirroring the Python apply paths exactly (same draft-
swap atomicity, same check order, same Reject messages):

- `src/amm.rs` — `amm_create_pool`, `amm_add_liquidity`,
  `amm_remove_liquidity`, `amm_swap`. Reserves remain the pool
  accounts' real ledger balances; the exact-ratio add rule, the
  MIN_LIQUIDITY (1000) first-deposit lock under the pool's own
  native account, slippage (`min_out`/`min_shares`/`min_a`/`min_b`)
  and deadline (`max_height`) checks, and the first-use EVM link
  binding (`amm_evm_links`) are all replicated.
- `src/stark_v2.rs` — `stark_v2_deposit`, `stark_v2_transfer`,
  `stark_v2_withdraw`, plus `init_pool_v2`. Pool state handling
  shares the v1 tree code (`crate::stark`'s insertion routine),
  exactly as the Python v2 module imports `_insert` from
  `stark_pool`.

Supporting changes:

- `src/core.rs`: `TX_KINDS` 25 → 32 (the 7 kinds appended in
  Python's order) and dispatch arms for the two new families.
- `rust/fortress-node/src/admission.rs`: the node's admission
  `KINDS` list also goes 25 → 32 — without this the Rust nodes
  rejected the new kinds at admission ("invalid chain or tx
  kind") before core apply ever saw them.
- `rust/fortress-exec/src/analyze.rs`: the 7 kinds added to the
  barrier-kind list, for exact parity with
  `fortress/parallel_exec.py` (the reason strings for these kinds
  now match Python's instead of the generic unknown-kind string).

### STARK v2 proof verification wiring

v1 verification shells out to the `stark_runner` binary (mirroring
`stark_lab.py`). v2 verifies **in-process**: fortress-core depends
on the `fortress-stark` crate and calls
`fortress_stark::prover_v2::verify_spend_v2` — the same Winterfell
verifier, with the same `AcceptableOptions`
(`MinConjecturedSecurity(95)`), that the runner's `verify_v2` op
calls. Dependency check: fortress-stark depends only on
winterfell / winter-utils / serde_json, so there is **no cycle**;
fortress-core pins `winterfell = "=0.13.1"` and
`winter-utils = "=0.13.1"` (identical to fortress-stark's pins, so
the `Proof`/`BaseElement` types unify). Proof deserialization and
verification run under `catch_unwind`, mirroring the runner.
One deliberate difference: Python's "verifier unavailable" reject
(a missing/crashed runner subprocess) has no in-process analogue —
the verifier is linked in, and any internal error or panic rejects
the operation as an invalid proof (fail-closed), which is the same
outcome the runner path produces for a bad proof.

### Exact-math notes

Python ints are unbounded; Rust ledger values are i128 with
`MAX_AMOUNT = 2^63 − 1`. Products of two ledger values fit i128
(< 2^126). The two quote formulas multiply in a third factor
(997/1000) and can reach ~2^136, so `get_amount_out` /
`get_amount_in` compute through an exact 256-bit `mul_div_floor`
(schoolbook product + binary long division) — results are identical
to Python's big-int arithmetic for every representable input.
`isqrt` is Newton's method over u128. The k-invariant check
compares in u128 (both sides < 2^127).

### Python quirks replicated

- AMM `_credit`/`_debit` always write the account key, even for a
  zero-amount leg (a dust remove still creates the user entries);
  the Rust port's credit/debit do the same.
- `amm_evm_links` is written on the *draft* during account
  resolution (a later rejection in the same tx discards the link),
  and a policy `evm_address` of JSON `null` counts as "not
  provided", exactly like Python's `policy.get(...)`.
- The AMM fee is deducted from the sender inside the draft before
  the kind dispatch, so leg balance checks see the post-fee
  balance; `fee_pool` is credited at the end.
- STARK v2's nested public-input parsing reuses the **v1** error
  strings for decimal/digest elements ("malformed stark public
  inputs (…)") while the v2-level checks use v2 strings — the
  Python module imports those helpers from `stark_pool`, and the
  port mirrors the split (shared `pub(crate)` helpers in
  `stark.rs`).
- The v2 deposit's tree-full pre-check has its own message
  ("stark pool v2 tree is full"), distinct from the shared
  insertion routine's "stark pool tree is full"; both are
  replicated at the same points.
- The bridge_release owner-quirk class of issue does not arise
  here: no Python bug was found in the AMM/v2 apply paths during
  the port, so nothing needed preserving beyond the behaviours
  above.

## 2. Pool init for network homes (Phase 2)

**Mechanism: the pools are born in FYX `make_genesis`, in both
implementations.** `fortress/core.py::make_genesis` (FYX branch,
after the staking registry) now calls `init_pool(state)` and
`init_pool_v2(state)` with the pool defaults (depth 20, root
window 100); `rust/fortress-core`'s `make_genesis` calls the
identical constructors at the same point.

Why genesis and not a setup step: every state-reconstruction path
— Python `verify_chain`, verified-history synchronization, and the
Rust verifier — replays from a bare `make_genesis` and compares
full states (the state root is a digest of the entire state dict).
A setup-time init that only some paths run would diverge at the
first pool transaction's state root. Genesis-embedded init is
inherited by every path for free, including `network.init` (both
the Python CLI and `fortress-node init`), so Python and Rust nodes
derive byte-identical initial state — proven by the differential
harness's full-chain genesis comparison (below). Legacy (non-FYX)
geneses are byte-identical to before. FYX genesis hashes change
versus v1.7.2 (expected; FYX networks are fresh devnets, and the
resident network was re-genesised with owner approval).

Call sites that used to init the pool after an FYX genesis were
updated (they would now raise "already initialized"): the v1/v2
pool tests' chain builders, the explorer-service test, the
exec-engine and sharding tests, and both differential harnesses.
Bare-state test flows (hand-built state dicts) still call
`init_pool` directly, unchanged. The pool modules' own semantics
are untouched — single-chain behaviour is unchanged.

The explorer's `/api/stark-pool` gained an additive `v2` section
(present flag, pool address, depth, leaf count, root, totals, pool
balance, nullifier count — public aggregates only, same policy as
v1).

## 3. Gates (Phase 3)

- **Core differential** (`scripts/test_rust_core_differential.py`),
  extended with AMM corpora (create/add/swap/remove, a seeded
  14-op random sequence, slippage/ratio/link/deadline adversarial
  cases) and STARK v2 corpora (deposit → hidden transfer → public
  withdraw with **real proofs**, plus double-spend, tampered-proof,
  mode-confusion and binding adversarial cases):
  **537 checks, 0 failures** (v1.7.2 baseline: 440).
- **Exec differential**: 461 checks, 0 failures (three engines
  identical, with the new barrier kinds).
- **Cargo suites**: fortress-core 3 + 4, fortress-node 15,
  fortress-stark 18 (v1) + 8 (v2), fortress-exec 7 — all pass.
- **Full pytest**: 740 passed / 1 skipped; 5 multi-process network
  tests failed in the full run and **all 5 passed in isolation**
  (the known sandbox-contention flake class, same as the v1.7.2
  baseline).
- **Mixed-devnet gate** (new
  `tests/test_rust_port_gate_20261118.py`): Python×2 + Rust×2,
  ML-DSA-65, FYX home — blocks containing `amm_swap` and
  `stark_v2_transfer` finalize with quorum and identical
  height/hash/full state on all four nodes. This is the exact
  configuration that failed before the port (the gate caught the
  fortress-node admission list during development — see §1).

## 4. Redeploy to the VPS (Phase 4)

- New `fortress-node` binary (md5 `72fd891c3def26c3779df836ae9487d2`,
  built in the sandbox; same arch/glibc as established) and the
  updated Python tree uploaded to `/home/solbot/fortyx/`
  (`bin/`, `app/`). ZERONYTH data/processes untouched.
- Previous home backed up to `home-backup-20261118/`; fresh home
  created with the identical layout (ML-DSA-65, base port 18711,
  bft-lab, mTLS, FYX 500M). New genesis hash
  `e592e2234310b87026810d4ec654977e8a36ba948d96d15ac9f7324a070b4064`
  (changed because the pools are now in genesis). Both pools
  verified present in the genesis state before start.
- Services restarted under the unchanged `ecosystem.config.js`
  (pm2 `fortyx-*`, dashboard via tsproxy on Tailscale
  100.125.204.125:8765, explorer :8770, P2P HighSpeed with
  listeners pinned to loopback — re-verified with `ss`: TCP and
  QUIC on 127.0.0.1:19401/19402 only). `pm2 save` done.

Live verification evidence (2026-11-18):

- All 4 nodes finalizing identical hashes (tip h14
  `4cd2885bec2f8a0c…` at verification time).
- Faucet → alice 1000; alice → bob 10; alice escrow stake 50;
  faucet-wallet top-up 100,000 — all finalized round 0.
- AMM: pool created (h6), liquidity 10,000/10,000 added (h7),
  swap 1,000 FYX → 906 WFYX finalized (h8) with reserves exactly
  11,000 / 9,094 (the quote function's own output). A second swap
  (500 FYX, h13) left reserves 11,500 / 8,700 per `/api/amm`.
- **All-4 prevote evidence**: each node's own `bft.json` records
  its prevote. For the h13 `amm_swap` block
  (`d60f80003d02b623…`) and the h14 `stark_v2_transfer` block
  (`4cd2885bec2f8a0c…`), all four nodes' files show a prevote for
  the identical block hash from four distinct validator keys
  (fingerprints 926fd547a8, 48afd34ac7, 4fb8e2d7af, df47d6c122 —
  nodes 0/1 Python, 2/3 Rust). Block certificates carry the
  3-of-4 quorum precommits, as expected for two-phase BFT.
- STARK v2 on-chain: deposits 3 + 5 (h9, h10), hidden transfer
  (h11), withdraw 2 to bob (h12), second hidden transfer (h14).
  Pool totals: total_in 8, total_out 2, pool balance 6,
  leaf_count 6, nullifiers 3 — internally consistent
  (balance = in − out). v1 pool present (unused, leaf_count 0).
- `/api/amm` shows the live pool; `/api/stark-pool` shows v1 and
  the new v2 section; `/api/health` reports
  `verified_snapshot: true`, `quorum_observed`, 4 online nodes;
  `/api/staking` returns the 4-validator ML-DSA-65 registry.
- Restart test: `fortyx-node3` (Rust) restarted via pm2; all four
  nodes agree at the tip afterwards.

## 5. Measured numbers

- STARK v2 proof verification is now in-process in Rust
  validators (previously: not possible at all — the kinds were
  unexecutable). Python nodes still verify via the runner
  subprocess; both paths run the same Winterfell verifier with the
  same options, and the differential harness proves identical
  accept/reject outcomes on real and tampered proofs.
- No TPS re-benchmark was run for this batch (the change is a
  correctness/coverage port, not a performance change); the
  sandbox figures from v1.7.2 stand.
