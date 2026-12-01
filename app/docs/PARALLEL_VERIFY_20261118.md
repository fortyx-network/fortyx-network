# Parallel signature verification — 2026-11-18

Owner question ("署名検証の並列化もできる？") → implemented in the Rust
validation path, sandbox only. Nothing was rebuilt or redeployed to
the VPS, and no release zip was cut: the VPS A/B measurement is a
separate later step.

## What was parallelized, and where

Signature verification is the one per-transaction cost that is a pure
function of the transaction alone: `apply_tx` checks the sender
signature over `DOMAIN_TX + canonical(tx without auth)`, and any
guardian votes over `DOMAIN_GUARDIAN` + the same payload. Neither
input depends on ledger state. The change adds a **pre-pass** that
extracts exactly those jobs and verifies them in parallel, purely to
warm the positive-only verification cache in `crypto::verify`.
Application/execution order is untouched.

New code, all in `rust/fortress-core/src/core.rs`:

- `signature_jobs(txs)` — extracts one job `(algorithm, public_key,
  message, signature)` per signature `apply_tx` could check, in block
  order (per tx: sender signature first, then its guardian votes in
  order). The derivation mirrors `apply_tx` line for line (same field
  defaults, same payload bytes).
- `preverify_block_signatures_with(txs, threads)` — runs the jobs:
  sequentially inline when `threads <= 1` or fewer than 8 jobs,
  otherwise over `std::thread::scope` workers with static contiguous
  chunking; verdicts are collected back by job index.
- `preverify_block_signatures(txs)` — the configured entry point.
- `verify_threads()` — the knob (below).

Call sites (the only two edits outside the new section):

- `core::proposal_uncached` (core.rs) — before the sequential apply
  loop. This one site covers proposal assembly, `core::commit`
  (which re-executes through `proposal`), `verify_chain` replay,
  `local_finalize`, and the core CLI.
- `fortress_exec::engine::execute_block` (rust/fortress-exec/src/
  engine.rs) — right after the block caps, before classification, so
  every engine route (wave / barrier / cross-shard segments, the
  serial guard, and the sequential fallback) starts with a warm
  cache. This is the fortress-node default (schedule) route:
  `fortress-node/src/exec.rs` needs no change of its own.

All three signature schemes on the Rust path go through the pre-pass,
because all three go through `crypto::verify`: ML-DSA-65, Ed25519
(`ed25519-demo`), and SLH-DSA-SHA2-128s, plus guardian votes of any
scheme.

Deliberately NOT touched:

- `evm_raw_transfer` — sender recovery is ECDSA inside `crate::evm`,
  a different (and cheap) helper, not `crypto::verify`. Skipped by
  the extractor.
- Vote / certificate verification (`bft::verify_bft_certificate`,
  the legacy certificate loop in `commit`) — at most one signature
  per validator per block; it does not share the block-tx helper and
  was left sequential rather than contorting the code for ~4 jobs.
- Node admission (`fortress-node/src/admission.rs`) — performs no
  signature verification at all (schema / sender-binding / nonce /
  balance prechecks only). The node mempool replay paths
  (`submit_tx`, `prune_pending` in node.rs) apply one candidate at a
  time against already-verified pool entries, i.e. they are already
  cache-served; the cold-verification path is block execution, which
  is what the two call sites cover.

## Why outcomes cannot change (determinism argument)

- Each job's verdict is a deterministic function of (algorithm,
  public key, message, signature) — ML-DSA-65, Ed25519 and SLH-DSA
  verification are all deterministic algorithms.
- Jobs are partitioned into static contiguous chunks and results are
  written back by job index. There is no work stealing and no
  shared mutable state except the verification cache.
- The cache is positive-only: an entry is inserted only after a
  genuine successful `verify_raw` of that exact (algorithm, key,
  signature, message-hash) tuple, so a hit returns exactly what
  re-verification would return. This cache — and its Python mirror —
  predates this change.
- `apply_tx` itself is byte-for-byte unchanged. It still runs
  strictly sequentially in block order and re-derives every verdict
  at exactly the same program point as before: a cache hit for valid
  signatures, a full re-verification for invalid ones (negatives are
  never cached, so the rejecting node re-checks the bad signature
  itself and raises the identical `"invalid signature"` error).
  The first failure in block order — whatever check produces it —
  is therefore the same error as on a purely sequential node, and no
  outcome can depend on thread scheduling.
- The pre-pass may verify signatures of transactions that sequential
  application would reject earlier or never reach (e.g. a tx after
  the first failure). That wastes bounded CPU and cannot change any
  outcome, because a cache entry asserts only the true fact that one
  exact signature verified once.

Unit tests pin this down (`core::tests` in core.rs):
`preverify_parallel_matches_sequential` (24 txs, two tampered
signatures: threads=1 and threads=4 verdicts identical, per-job
agreement with direct sequential `verify`),
`preverify_includes_guardian_votes_in_order`,
`proposal_first_failure_order_is_mode_independent` (a nonce failure
at index 0 still beats a signature failure at index 1 under both
`FORTYX_VERIFY_THREADS=1` and `=4`; the `"invalid signature"` string
is exact; all-valid proposals are identical across modes), and
`verify_threads_knob_parsing`.

## Configuration

- `FORTYX_VERIFY_THREADS` — resolved at every call, the same pattern
  as `FORTYX_NODE_EXEC`. `1` forces sequential verification (A/B
  measurement and escape hatch). Any other positive integer is the
  worker count (capped at 256). Unset or invalid: available
  parallelism, capped at 16. Default behaviour is parallel.
- Below 8 jobs the pre-pass always runs inline
  (`PARALLEL_VERIFY_MIN_JOBS`), so trivial blocks never pay
  thread-spawn overhead.

Dependency choice: **no new dependency**. Rayon is not in any
workspace lockfile; `std::thread::scope` (stable since Rust 1.63)
does everything needed, and static chunking makes the
scheduling-independence argument trivial. Adding rayon would have
bought work stealing, which this design deliberately does not want.

## Micro-bench (sandbox, release build)

`cargo test -p fortress-node parverify_bench -- --ignored
--nocapture` (new `rust/fortress-node/src/parverify_bench.rs`;
best of 3, verification cache cleared before every repetition, job
extraction included in both arms). Sandbox = 1.5 shared vCPUs,
`available_parallelism = 4`.

| jobs | sequential | parallel (4 workers) | speedup |
|---|---|---|---|
| ML-DSA-65 × 400 | 193.7 ms | 75.1 ms | 2.58× |
| ML-DSA-65 × 40  | 27.1 ms  | 9.7 ms  | 2.79× |
| Ed25519 × 400    | 30.5 ms  | 12.3 ms | 2.47× |
| Ed25519 × 40     | 3.0 ms   | 1.3 ms  | 2.35× |

Sequential ML-DSA-65 verification measures ≈ 0.48 ms per signature,
matching the ~0.5 ms planning figure. Speedups are sub-linear in the
sandbox because 4 worker threads share ~1.5 vCPUs; on the VPS's 4
real cores the same code should scale closer to linear — that is
what the later VPS A/B is for. The small-block case (×40) is faster
in parallel for both schemes, so there is no small-block regression
for the threshold to guard against; the 8-job floor remains as cheap
insurance for near-empty blocks.

Honest sizing of the win: both proposal paths currently cap blocks
at 100 transactions, so at today's 40 tx/block the verification
component is ~19 ms of a ~260–370 ms block — the pre-pass cuts that
component by ~2.5–2.8×, it does not multiply TPS. The headroom in
the ×400 row is the point: verification stops being the wall when
block sizes grow (the parallel block-size bench is measuring that
axis separately).

## Gates

- Rust-core differential (`scripts/test_rust_core_differential.py`):
  **537 checks, 0 failures** — parallel pre-pass vs Python sequential
  semantics identical, including invalid-signature error strings.
- Rust-exec differential (`scripts/test_rust_exec_differential.py`):
  **461 checks, 0 failures** (run because engine.rs gained the
  second call site).
- `cargo test --release`: fortress-core 7 lib + 4 fixture tests,
  fortress-exec 7, fortress-node 15 (+1 ignored bench) — all green,
  including the 4 new core tests above.

## Files changed

- `rust/fortress-core/src/core.rs` — pre-pass implementation, knob,
  `proposal_uncached` call site, unit tests.
- `rust/fortress-exec/src/engine.rs` — `execute_block` call site.
- `rust/fortress-node/src/parverify_bench.rs` — new micro-bench
  (test-only), registered `#[cfg(test)]` in `src/main.rs`.
- `docs/PARALLEL_VERIFY_20261118.md` — this report.

No Python files changed. No VPS access. No zip.
