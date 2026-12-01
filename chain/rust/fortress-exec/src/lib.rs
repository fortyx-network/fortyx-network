//! FORTYX unified execution schedule — Rust port of the Python unified
//! execution engine (`fortress/exec_engine.py`, which composes
//! `fortress/parallel_exec.py` and the `fortress/sharding.py` receipt
//! protocol), following the determinism spec in
//! docs/EXEC_ENGINE_20261117.md §3. Design notes:
//! docs/RUST_EXEC_SCHEDULE_20261117.md.
//!
//! The schedule is an internal execution strategy only: for every block,
//! the produced state is byte-identical to canonical sequential execution
//! (`fortress_core::core::apply_tx` in block order), and `Reject` is
//! raised under the same conditions. Three mechanisms mirror the Python
//! engine:
//!
//! 1. Segmentation: each tx is classified against the pre-block state as
//!    CROSS (native transfer/agent_transfer across the address partition),
//!    BARRIER (statically unmodelled kinds — EVM, staking, bridge, STARK,
//!    unresolvable call graphs) or WAVE (everything else). Consecutive
//!    same-class txs form a segment; segments run in block order.
//! 2. Wave segments run the key-level wave scheduler: static access sets,
//!    longest-path levelling, isolated execution of `apply_tx` on sparse
//!    projections, verified diff-merge in block order (undeclared writes
//!    abort to a serial re-execution of the segment). `fee_pool` is an
//!    ordered integer reduction and contract `last_call` stamps are
//!    ordered last-writer merges — the only two conflict exemptions.
//! 3. Cross segments run the receipt protocol over per-shard partition
//!    states with SYNCHRONOUS settlement (debit leg -> recipient-overflow
//!    check against the untouched destination partition -> credit leg),
//!    so a recipient can spend received funds later in the same block,
//!    exactly as in sequential execution. Receipt bookkeeping
//!    (`xshard_outbox` / `xshard_consumed`) is intra-block scratch and
//!    never appears in the produced state.
//!
//! Determinism: classification, segment boundaries, wave schedules,
//! receipt order and every fallback decision are pure functions of
//! (pre-state, txs). No wall-clock, no randomness, and no hash-map
//! iteration order can influence the output (sets are `BTreeSet`s and
//! parallel wave results are consumed in block order).

pub mod analyze;
pub mod engine;
pub mod schedule;
pub mod sharded;
pub mod waves;
