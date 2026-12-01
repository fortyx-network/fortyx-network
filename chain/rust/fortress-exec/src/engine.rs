//! The unified block execution engine: a port of
//! `fortress/exec_engine.py::execute_block` / `_execute_unified` /
//! `_execute_cross_run`, minus the Python engine's optional
//! validate-and-compare replay (docs/EXEC_ENGINE_20261117.md §3.6 makes
//! it optional on the Rust side; equivalence is pinned by the
//! differential harness instead). Detected fast-path failures — static
//! analysis faults and cross-leg protocol faults, Python's `_Divergence`
//! — deterministically fall back to whole-block sequential execution,
//! exactly as the Python engine's validation path resolves them.
//!
//! The Python engine's two serial guards are mirrored: a state carrying
//! raw `xshard_*` bookkeeping keys executes wholly sequentially. (The
//! second guard, the opt-in `transfer_verify` hook, is a Python-side
//! feature with no counterpart in the Rust core; see the design doc.)

use crate::analyze::{analyze_tx, AnalysisFault};
use crate::sharded::{DebitError, ShardedLedger};
use crate::waves::{execute_block_parallel, execute_block_sequential, ExecError};
use fortress_core::json::Json;
use fortress_core::policy::MAX_AMOUNT;
use fortress_core::Reject;
use std::collections::BTreeMap;

#[derive(Clone, Debug, PartialEq)]
pub struct SegmentInfo {
    pub kind: &'static str,
    pub transactions: usize,
    pub waves: Option<usize>,
    pub fallback: Option<bool>,
}

impl SegmentInfo {
    fn simple(kind: &'static str, transactions: usize) -> SegmentInfo {
        SegmentInfo {
            kind,
            transactions,
            waves: None,
            fallback: None,
        }
    }

    pub fn to_json(&self) -> Json {
        let mut map: BTreeMap<String, Json> = BTreeMap::new();
        map.insert("type".to_string(), Json::Str(self.kind.to_string()));
        map.insert(
            "transactions".to_string(),
            Json::Int(self.transactions as i128),
        );
        if let Some(w) = self.waves {
            map.insert("waves".to_string(), Json::Int(w as i128));
        }
        if let Some(f) = self.fallback {
            map.insert("fallback".to_string(), Json::Bool(f));
        }
        Json::Object(map)
    }
}

/// Mirror of the Python engine's `info` dict (same field names, so the
/// differential harness can compare segment structure across engines).
#[derive(Clone, Debug, PartialEq)]
pub struct ExecInfo {
    pub shards: usize,
    pub workers: usize,
    pub transactions: usize,
    pub segments: Vec<SegmentInfo>,
    pub wave_transactions: usize,
    pub barrier_transactions: usize,
    pub cross_shard_transactions: usize,
    pub receipts_settled: usize,
    pub wave_count: usize,
    pub wave_fallbacks: usize,
    pub fallback: bool,
    pub divergence: Option<String>,
}

impl ExecInfo {
    fn new(shards: usize, workers: usize, transactions: usize) -> ExecInfo {
        ExecInfo {
            shards,
            workers,
            transactions,
            segments: Vec::new(),
            wave_transactions: 0,
            barrier_transactions: 0,
            cross_shard_transactions: 0,
            receipts_settled: 0,
            wave_count: 0,
            wave_fallbacks: 0,
            fallback: false,
            divergence: None,
        }
    }

    pub fn to_json(&self) -> Json {
        let mut map: BTreeMap<String, Json> = BTreeMap::new();
        map.insert(
            "mode".to_string(),
            Json::Str("fortyx-exec-engine-v1 (rust)".to_string()),
        );
        map.insert("shards".to_string(), Json::Int(self.shards as i128));
        map.insert("workers".to_string(), Json::Int(self.workers as i128));
        map.insert(
            "transactions".to_string(),
            Json::Int(self.transactions as i128),
        );
        map.insert(
            "segments".to_string(),
            Json::List(self.segments.iter().map(|s| s.to_json()).collect()),
        );
        map.insert(
            "wave_transactions".to_string(),
            Json::Int(self.wave_transactions as i128),
        );
        map.insert(
            "barrier_transactions".to_string(),
            Json::Int(self.barrier_transactions as i128),
        );
        map.insert(
            "cross_shard_transactions".to_string(),
            Json::Int(self.cross_shard_transactions as i128),
        );
        map.insert(
            "receipts_settled".to_string(),
            Json::Int(self.receipts_settled as i128),
        );
        map.insert("wave_count".to_string(), Json::Int(self.wave_count as i128));
        map.insert(
            "wave_fallbacks".to_string(),
            Json::Int(self.wave_fallbacks as i128),
        );
        map.insert("fallback".to_string(), Json::Bool(self.fallback));
        map.insert(
            "divergence".to_string(),
            match &self.divergence {
                Some(d) => Json::Str(d.clone()),
                None => Json::Null,
            },
        );
        Json::Object(map)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Class {
    Wave,
    Barrier,
    Cross,
}

/// `exec_engine._is_cross_shard_transfer`: a native transfer/agent_transfer
/// whose parties sit on different shards. Pure function of the envelope.
fn is_cross_shard_transfer(tx: &Json, shard_count: usize) -> bool {
    let kind = tx.get("kind").and_then(|v| v.as_str());
    if !matches!(kind, Some("transfer") | Some("agent_transfer")) {
        return false;
    }
    let sender = tx.get("sender").and_then(|v| v.as_str());
    let recipient = tx.get("recipient").and_then(|v| v.as_str());
    let (sender, recipient) = match (sender, recipient) {
        (Some(s), Some(r)) => (s, r),
        _ => return false,
    };
    if !crate::sharded::is_native(sender)
        || !crate::sharded::is_native(recipient)
        || sender == recipient
    {
        return false;
    }
    crate::sharded::partition(sender, shard_count).ok()
        != crate::sharded::partition(recipient, shard_count).ok()
}

/// `exec_engine._classify`.
fn classify(tx: &Json, state: &Json, shard_count: usize) -> Result<Class, AnalysisFault> {
    if is_cross_shard_transfer(tx, shard_count) {
        return Ok(Class::Cross);
    }
    let acc = analyze_tx(tx, state)?;
    Ok(if acc.barrier { Class::Barrier } else { Class::Wave })
}

enum CrossError {
    Reject(Reject),
    /// Python `_Divergence`: deterministic whole-block sequential fallback.
    Fallback(String),
}

/// `exec_engine._execute_cross_run`: consecutive cross-shard transfers
/// through the receipt protocol with synchronous settlement, on a
/// ShardedLedger built from the current candidate.
fn execute_cross_run(
    candidate: &Json,
    run: &[Json],
    shard_count: usize,
    block_height: i128,
    genesis_hash: Option<&str>,
    info: &mut ExecInfo,
) -> Result<Json, CrossError> {
    let mut ledger = ShardedLedger::new(candidate, shard_count)
        .map_err(|f| CrossError::Fallback(f.0))?;
    for tx in run {
        let rid = ledger
            .debit_cross_shard(tx, block_height, genesis_hash)
            .map_err(|e| match e {
                DebitError::Reject(r) => CrossError::Reject(r),
                DebitError::Fault(f) => CrossError::Fallback(f.0),
            })?;
        // The debit leg defers exactly one sequential check: the recipient
        // balance overflow, performed against the untouched destination
        // partition before the credit leg runs, so an overflow rejects
        // the block exactly as sequential execution does.
        let recipient = tx
            .get("recipient")
            .and_then(|v| v.as_str())
            .ok_or_else(|| CrossError::Fallback("cross recipient missing".to_string()))?;
        let amount = tx
            .get("amount")
            .and_then(|v| v.as_int())
            .ok_or_else(|| CrossError::Fallback("cross amount not an integer".to_string()))?;
        let balance = ledger
            .balance_of(recipient)
            .map_err(|f| CrossError::Fallback(f.0))?;
        if balance > MAX_AMOUNT - amount {
            return Err(CrossError::Reject(Reject::new(
                "recipient balance overflow",
            )));
        }
        ledger
            .claim_receipt(&rid)
            .map_err(|f| CrossError::Fallback(f.0))?;
        info.receipts_settled += 1;
    }
    if ledger.has_pending_receipts() {
        return Err(CrossError::Fallback(
            "cross-shard receipts left unsettled at segment end".to_string(),
        ));
    }
    Ok(ledger.merged_state())
}

/// Execute one block through the unified schedule. Returns the new state
/// and execution info; raises `Reject` exactly when canonical sequential
/// execution rejects the block. The input state is never mutated.
pub fn execute_block(
    state: &Json,
    txs: &[Json],
    block_height: i128,
    genesis_hash: Option<&str>,
    shards: usize,
    workers: usize,
) -> Result<(Json, ExecInfo), Reject> {
    if txs.len() > 100 {
        return Err(Reject::new("block transaction cap exceeded"));
    }
    if !(1..=1024).contains(&shards) {
        return Err(Reject::new("invalid shard count"));
    }
    let mut info = ExecInfo::new(shards, workers, txs.len());

    // Warm the signature-verification cache in parallel before any
    // segment runs; execution below (segments, fallbacks, and the
    // sequential reference alike) is unchanged and re-derives every
    // verdict through `core::apply_tx` exactly as before.  See
    // fortress_core::core::preverify_block_signatures and
    // docs/PARALLEL_VERIFY_20261118.md.  The dispatch is state-aware
    // (TX-SLIM design §2.7): v2 chains resolve the jobs' keys from
    // the pre-block state via `signature_jobs_v2`.  Classification
    // itself is envelope-based (the barrier-kind list is
    // format-independent) and every segment applies through
    // `core::apply_tx` with state in hand; the wave route's v2
    // support lives in analyze/waves (per-sender ("keys", sender)
    // access keys, projections carrying the tx_format predicate and
    // registry entries, and registry diffing on merge).
    fortress_core::core::preverify_block_signatures_for_state(state, txs);

    // Serial guard: input carries raw ShardedLedger bookkeeping; the
    // partition/merge round-trip would not preserve it.
    if state.get("xshard_outbox").is_some() || state.get("xshard_consumed").is_some() {
        info.segments
            .push(SegmentInfo::simple("serial-guard", txs.len()));
        let out = execute_block_sequential(state, txs, block_height, genesis_hash)?;
        return Ok((out, info));
    }

    // Classification is a pure function of the PRE-block state.
    let mut classes: Vec<Class> = Vec::with_capacity(txs.len());
    for tx in txs {
        match classify(tx, state, shards) {
            Ok(c) => classes.push(c),
            Err(fault) => {
                // Python: the exception becomes a recorded divergence and
                // the sequential result is used (validation path).
                return sequential_fallback(state, txs, block_height, genesis_hash, info, &fault);
            }
        }
    }

    let mut candidate = state.clone();
    let mut i = 0;
    while i < txs.len() {
        let kind = classes[i];
        let mut j = i;
        while j < txs.len() && classes[j] == kind {
            j += 1;
        }
        let run = &txs[i..j];
        match kind {
            Class::Wave => {
                match execute_block_parallel(
                    &candidate,
                    run,
                    block_height,
                    genesis_hash,
                    workers,
                ) {
                    Ok((next, pinfo)) => {
                        info.wave_transactions += run.len();
                        info.wave_count += pinfo.wave_count;
                        if pinfo.fallback {
                            info.wave_fallbacks += 1;
                        }
                        info.segments.push(SegmentInfo {
                            kind: "wave",
                            transactions: run.len(),
                            waves: Some(pinfo.wave_count),
                            fallback: Some(pinfo.fallback),
                        });
                        candidate = next;
                    }
                    Err(ExecError::Reject(e)) => return Err(e),
                    Err(ExecError::Fault(fault)) => {
                        return sequential_fallback(
                            state,
                            txs,
                            block_height,
                            genesis_hash,
                            info,
                            &fault,
                        );
                    }
                }
            }
            Class::Barrier => {
                for tx in run {
                    fortress_core::core::apply_tx(
                        &mut candidate,
                        tx,
                        block_height,
                        genesis_hash,
                    )?;
                }
                info.barrier_transactions += run.len();
                info.segments
                    .push(SegmentInfo::simple("barrier", run.len()));
            }
            Class::Cross => {
                match execute_cross_run(
                    &candidate,
                    run,
                    shards,
                    block_height,
                    genesis_hash,
                    &mut info,
                ) {
                    Ok(next) => {
                        info.cross_shard_transactions += run.len();
                        info.segments
                            .push(SegmentInfo::simple("cross", run.len()));
                        candidate = next;
                    }
                    Err(CrossError::Reject(e)) => return Err(e),
                    Err(CrossError::Fallback(detail)) => {
                        let fault = AnalysisFault(detail);
                        return sequential_fallback(
                            state,
                            txs,
                            block_height,
                            genesis_hash,
                            info,
                            &fault,
                        );
                    }
                }
            }
        }
        i = j;
    }
    Ok((candidate, info))
}

/// Whole-block sequential fallback for a detected fast-path failure: the
/// sequential result (or its `Reject`) is the outcome, and the fallback
/// is recorded in the info — the Python engine's deterministic
/// `_Divergence` resolution.
fn sequential_fallback(
    state: &Json,
    txs: &[Json],
    block_height: i128,
    genesis_hash: Option<&str>,
    mut info: ExecInfo,
    fault: &AnalysisFault,
) -> Result<(Json, ExecInfo), Reject> {
    info.fallback = true;
    info.divergence = Some(fault.0.clone());
    let out = execute_block_sequential(state, txs, block_height, genesis_hash)?;
    Ok((out, info))
}
