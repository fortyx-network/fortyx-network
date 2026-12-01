# Node Execution Integration — the unified schedule inside fortress-node (2026-11-17, Team Y5)

Wires `rust/fortress-exec` (the unified execution schedule: cross-shard
receipt segments with synchronous settlement, parallel wave segments,
serial barriers — a faithful port of `fortress/exec_engine.py`, proven
byte-equivalent by the 461-check three-way differential in
`docs/RUST_EXEC_SCHEDULE_20261117.md`) into `rust/fortress-node`'s block
execution, natively. Before this change the Rust node executed every
block through `fortress-core`'s sequential apply only.

## 1. Wiring design

The routing layer is a new module, **`rust/fortress-node/src/exec.rs`**,
exposing three functions with the exact signatures of the
`fortress_core::core` entry points they replace:

- `exec::proposal(chain, txs) -> (header, candidate_state)`
- `exec::commit(chain, block)`
- `exec::verify_chain(chain)`

It lives in fortress-node, not fortress-core, for a structural reason:
`fortress-exec` depends on `fortress-core`, so fortress-core cannot
route through it (dependency cycle). The node's routing layer mirrors
`core::commit` / `core::verify_chain` line-for-line (key-set checks,
header-field comparison, certificate verification — BFT dict or vote
list — supply-conservation check, genesis-origin check) with **only**
the internal re-execution swapped to the routed `proposal`. One private
helper (`fee_pool_of`) is re-implemented locally because it is not
exported from fortress-core. No fortress-core or fortress-exec code or
public behaviour was changed.

Every block-execution call site in the node now goes through this one
layer — proposal creation, vote-time re-execution, peer-proposal
validation, commit, `/sync` verification, startup chain verification,
shadow following, and the bench coordinator:

| File | Sites |
|---|---|
| `coordinator.rs` | `HistoryCache::verify` (verify_chain + commit), `HistoryCache::synchronize` (commit), `finalize` (verify_chain, proposal, commit), `finalize_bft_attempt` (proposal, commit) |
| `node.rs` | `proposal_from` (proposal — serves vote, verify_bft_request, bft_propose), `accept_block` (commit), `Node::new` + `sync()` (verify_chain) |
| `shadow.rs` | shadow commit |
| `bench.rs` | start-chain anchor verify_chain |

**Single-route guarantee:** within a process, proposal creation and
proposal validation/commit resolve the same route from the same config
on every call, so a node can never propose with one engine and validate
with another. Mixed-route *networks* are safe for the usual reason: the
engines are proven output-identical, and any hypothetical divergence
produces a state root that simply fails to reach quorum (see §3).

The schedule route's proposal enforces the same caps as
`core::proposal` first (≤100 tx/block, ≤1,000,000 canonical tx bytes),
then calls `fortress_exec::engine::execute_block(state, txs, height,
Some(genesis_hash), shards=4, workers=4)` — the same shard/worker
parameters as the Python wiring in `core.py` — and builds the header
byte-identically to `core::proposal_uncached` (same fields, tx root,
partition roots, state root, header hash).

## 2. Config surface

| Variable | Values | Default |
|---|---|---|
| `FORTYX_NODE_EXEC` | `schedule` \| `sequential` | `schedule` |
| `FORTYX_NODE_EXEC_VALIDATE` | `1` enables the cross-check | off |

- `sequential` is the escape hatch: pure `fortress_core::core`
  execution, exactly the pre-integration behaviour.
- An unrecognised `FORTYX_NODE_EXEC` value **fails closed** (the call
  errors; the node never silently guesses an engine).
- Config is read per call (no caching), so it cannot drift inside a
  process.
- The bench result JSON now records `exec_route`, `exec_validate` and
  `tx_kind` for traceability (bench output only; no wire change).

This is a node-local execution choice, exactly like `core.py`'s
`FORTYX_EXEC_ENGINE` switch on the Python side: consensus rules, the
wire protocol, block/transaction formats and signature specs are
unchanged.

## 3. Why full sequential-replay validation is opt-in (default off)

Inside the schedule route, wave segments keep their **intrinsic**
safety checks always on, as in fortress-exec today: per-wave write-set
verification with serial re-execution of the segment, deterministic
whole-block sequential fallback on any fast-path fault, and cross-leg
protocol checks with synchronous settlement. What
`FORTYX_NODE_EXEC_VALIDATE=1` adds is the *additional* full
sequential-replay cross-check (the Python engine's `validate=True`
equivalent): the node's routing layer also runs `core::proposal` and
compares the complete `(header, candidate_state)` pair.

It is off by default because:

1. **The outputs are already proven identical.** The 461-check
   three-way differential (Python sequential / Python exec_engine /
   Rust fortress-exec — full state, state root and engine info) pins
   the schedule's equivalence, and fortress-exec's own design omits the
   replay for the same reason (its equivalence is pinned by the
   harness, not re-proven per block).
2. **The failure mode of a hypothetical validate-off engine bug is
   safe.** A node whose schedule execution diverged would compute a
   different state root; its proposals would fail to collect a quorum
   and its votes would not match the majority's root. It loses votes —
   it cannot fork the chain, because finality requires a quorum
   agreeing on one root, and the diverging root is a minority of one.
3. **The cost is real:** the cross-check re-executes every block
   sequentially, erasing the schedule's purpose on nodes that enable
   it.

When enabled and a divergence is found, the sequential outcome is used
(sequential is ground truth), the event is counted
(`exec::validate_divergences()`) and logged to stderr as
`VALIDATE DIVERGENCE`. During the gate runs below, validate mode was
exercised on the mixed devnet: zero divergences were recorded.

## 4. Gate evidence (schedule = default route)

- **Cargo tests:** fortress-node 15/15 (12 pre-existing + 3 new
  routing tests in `exec.rs`: byte-identical headers/candidates across
  sequential / schedule / schedule+validate; a 3-block history with
  cross-shard legs, a contract deploy and calls agreeing across routes
  and under `core::verify_chain`; overspend reject parity including the
  error message), fortress-exec 7/7, fortress-core 7/7.
- **Stage-2 Python gates** (`tests/test_rust_node_stage2_20261117.py`,
  which spawns Rust serves *without* `FORTYX_NODE_EXEC`, i.e. on the
  schedule default): **3/3 passed** —
  - mixed devnet Python×2 + Rust×2, Ed25519, mTLS: 5 blocks finalized
    with identical height/hash/state on all 4 nodes (Python nodes on
    core.py's default exec_engine path); leader killed at height 6 →
    BFT round escalation, restart + `/sync` catch-up, re-agreement at
    6, one further block to 7;
  - mixed ML-DSA-65 devnet: 3 blocks agreed;
  - full-Rust devnet: Python `verify_chain` accepts the chain and the
    Python replay agrees per block; shadow follower roots agree.
- **Escape hatch:** the same 3 tests pass with
  `FORTYX_NODE_EXEC=sequential`.
- **Validate mode:** the mixed Ed25519 gate passes with
  `FORTYX_NODE_EXEC_VALIDATE=1`; no `VALIDATE DIVERGENCE` line appears
  in any serve log.
- **Full pytest suite:** 664 passed / 1 skipped / 1 failed, where the
  one failure (`test_i18n_20261117.py::test_i18n_dom_rendering_and_persistence`,
  a node-based DOM harness over dashboard HTML/JS) passes standalone in
  0.58 s and has no dependency on this change (no Python, UI or JS file
  was touched; the flake class — sandbox CPU contention — was already
  observed earlier today). No Python file was modified by this task.

## 5. Bench — sequential vs schedule at the node level

Protocol: the repo sustained bench (10 s window, target 1000 TPS,
40 tx/block, mTLS, 4 Rust nodes, fresh home in /tmp per run, BFT
coordinator, end-of-run verified-head equality on all nodes), median of
3 runs per cell, routes interleaved to cancel load drift. The bench
gained a `--contract-heavy` mode for this task (§6). Result JSONs:
`~/workspace/fortyx/work/y5-bench/`.

### Confirmed TPS (median of 3; runs in parentheses)

| Workload | sequential | schedule | ratio |
|---|---|---|---|
| Ed25519 transfers | **416** (384/424/416) | **224** (224/220/236) | 0.54× |
| ML-DSA-65 transfers | **96** (96/96/96) | **76** (76/76/68) | 0.79× |
| Ed25519 contract-heavy | **280** (284/280/268) | **136** (132/136/144) | 0.49× |

Sequential medians reproduce the stage-2 baselines (Ed ~428, ML-DSA
~96), so the harness and conditions are comparable. Submit-to-quorum
p50 latency roughly doubles under the schedule route on Ed25519
transfers (88 → 174 ms) and contract-heavy (125 → 286 ms); on ML-DSA it
goes 302 → 410 ms.

### Where the time goes (coordinator stage totals, ms per measured block)

Ed25519 transfers (306 seq / 170 sched blocks):

| Stage | sequential | schedule |
|---|---|---|
| proposal_and_auth | 28.8 | 33.9 |
| leader_and_votes | 22.9 | 36.1 |
| verified_peer_sync | 20.7 | 30.6 |
| peer_validation_and_commit | 10.2 | 49.9 |
| local_block_validation | 5.2 | 16.1 |
| pending_journal_write | 0.4 | 0.4 |

ML-DSA-65 transfers: local_block_validation 6.3 → 35.6;
peer_validation_and_commit 69.0 → 114.4. Contract-heavy:
local_block_validation 6.2 → 28.7; peer_validation_and_commit
16.8 → 84.2; all other stages inflate similarly by knock-on.

### Honest reading

**The schedule route does not beat sequential at the node level in
this sandbox — on any of the three workloads.** The execution-bearing
stages (`local_block_validation`, `peer_validation_and_commit`, the
execution part of `proposal_and_auth`) inflate roughly 3–5× per block,
and the vote/sync stages inflate behind them because peers answer
slower while their own commits cost more. The causes are the ones the
apply-level study predicted (docs/RUST_EXEC_SCHEDULE_20261117.md),
amplified by node-level structure:

- **Fixed per-block costs dominate at 40 tx/block.** Every schedule
  execution clones the state, partitions it into 4 shard ledgers per
  segment, runs the receipt protocol for cross-shard legs (in the
  transfer bench ~3/4 of sender→receiver pairs are cross-shard), and
  pays the wave machinery even when a segment is small.
- **Threads without cores.** Wave segments spawn scoped worker threads
  (workers=4) per execution, and a 4-node devnet runs 5 executing
  processes (4 serves + coordinator) on **1.5 shared vCPUs**: the
  parallelism is almost entirely context-switching. The intrinsic
  write-set verification additionally re-executes wave segments
  serially, so a wave segment costs *more* than plain sequential
  execution whenever it cannot actually run in parallel.
- **Contract-heavy is closest at apply level (≈72 % of sequential) but
  not at node level**, because the per-block fixed costs and thread
  contention are workload-independent while the VM work they were
  supposed to parallelise is still only ~40 calls per block.

The integration is therefore landed for **correctness and parity**
(the default route is proven equivalent and all gates pass), not for a
sandbox speed win. The conditions under which the schedule is expected
to win — 4+ real cores per node, larger blocks, state-rich
contract-heavy blocks — should be re-measured on a real multi-core
host before any production conclusion is drawn; the escape hatch
(`FORTYX_NODE_EXEC=sequential`) remains one env var away.

### Measurement caveats

- This sandbox is shared: an early Ed25519 run under a concurrent
  fortress-p2p build (load >3) read 108 TPS and was discarded; the
  first contract-heavy set (sequential spread 76–244) was discarded
  for load variance and re-measured (spread 268–284). All reported
  cells were measured interleaved in quiet windows (load ≲1.3 at
  start).
- /tmp is a 512 MB tmpfs here; ML-DSA bench homes are ~64 MB each.
  Two ML-DSA schedule runs initially failed from ENOSPC (full /tmp);
  the driver now deletes each home after its run. Unrelated to the
  execution routes.
- Numbers are sandbox-relative (1.5 shared vCPU); the *sequential*
  baselines matching stage 2 is the comparability anchor.

## 6. Contract-heavy bench mode

`fortress-node bench --contract-heavy` keeps the sustained protocol
identical (pre-funding, virtual producer, coordinator finalization,
end-of-run verification) and changes only the workload: an untimed
setup block deploys the Two and Vault FORTE contracts from the
apply-level corpus (disjoint-field calls + a resource move with an
invariant), and the timed loop submits `call_contract` txs rotating
Two.incx / Two.incy / Vault.lock with deterministic arguments from the
40 pre-funded senders. The result JSON records `"tx_kind":
"call_contract"`. Parent/child INVOKE call chains are intentionally
not in the node-level rotation — they are covered by the 461-check
differential; the rotation covers the disjoint-write and
resource-move shapes that dominate the apply-level corpus.

## 7. Invariants respected

- No Python file changed. No fortress-core or fortress-exec behaviour
  changed (no bug was exposed by the gates, so the 461-check
  differential did not need re-running).
- Consensus rules, wire protocol, block/transaction formats, Chain ID,
  genesis and signature specs: unchanged. The validator BFT plane is
  untouched; this is execution routing only.
