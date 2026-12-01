//! Isolated wave execution with verified merge: a port of
//! `parallel_exec._project`, `_diff_writes`, `_apply_changes`,
//! `_run_isolated`, `_execute_waves` and the `execute_block_parallel` /
//! `execute_block_serial` entry points.
//!
//! Each non-barrier tx runs `fortress_core::core::apply_tx` against a
//! sparse projection holding ONLY its declared keys. The actual write set
//! is recovered by diffing the projection and MUST be a subset of the
//! declared write set, and the fee delta MUST be exactly `MIN_FEE`;
//! otherwise the whole segment is transparently re-executed serially
//! (fail-safe fallback, reported in the info). Diffs are merged into the
//! candidate in original block order; `last_call` stamps are collected
//! and merged once at the end in ascending block order.
//!
//! Parallelism uses scoped std threads; results are consumed in block
//! order, so the first failure (in block order) decides the outcome,
//! exactly as the Python process-pool path consumes its futures in order.

use crate::analyze::{analyze_tx, AccessSet, AnalysisFault, Key};
use crate::schedule::build_schedule;
use fortress_core::core::{self, MIN_FEE};
use fortress_core::json::Json;
use fortress_core::Reject;
use std::collections::BTreeMap;

/// `parallel_exec._ACCOUNT_FIELDS`.
pub const ACCOUNT_FIELDS: [&str; 8] = [
    "balances",
    "nonces",
    "policies",
    "agents",
    "agent_spent",
    "last_transfer_height",
    "evm_balances",
    "evm_nonces",
];

/// `parallel_exec._MODELED_FIELDS` (account fields + contracts).
pub const MODELED_FIELDS: [&str; 9] = [
    "balances",
    "nonces",
    "policies",
    "agents",
    "agent_spent",
    "last_transfer_height",
    "evm_balances",
    "evm_nonces",
    "contracts",
];

/// Declared access sets were violated; the caller must fall back to
/// serial execution of the segment (`parallel_exec.ParallelSafetyError`).
#[derive(Clone, Debug, PartialEq)]
pub struct SafetyError(pub String);

fn safety(message: impl Into<String>) -> SafetyError {
    SafetyError(message.into())
}

/// Failure modes of `execute_block_parallel` other than a segment-internal
/// safety fallback (which is reported via `ParallelInfo::fallback`).
pub enum ExecError {
    /// The block rejects, exactly as sequential execution rejects it.
    Reject(Reject),
    /// Static analysis raised (Python exception path); the engine falls
    /// back to whole-block sequential execution.
    Fault(AnalysisFault),
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ParallelInfo {
    pub wave_count: usize,
    pub peak_parallel: usize,
    pub barrier_transactions: Vec<usize>,
    pub fallback: bool,
}

/// `parallel_exec.execute_block_serial`: canonical sequential reference.
pub fn execute_block_sequential(
    state: &Json,
    txs: &[Json],
    block_height: i128,
    genesis_hash: Option<&str>,
) -> Result<Json, Reject> {
    let mut candidate = state.clone();
    for tx in txs {
        core::apply_tx(&mut candidate, tx, block_height, genesis_hash)?;
    }
    Ok(candidate)
}

/// `parallel_exec._project`: sparse state holding ONLY the declared keys.
fn project(state: &Json, acc: &AccessSet) -> Json {
    let mut proj: BTreeMap<String, Json> = BTreeMap::new();
    for field in MODELED_FIELDS {
        proj.insert(field.to_string(), Json::obj());
    }
    proj.insert("fee_pool".to_string(), Json::Int(0));
    if let Some(tx_format) = state.get("tx_format") {
        // TX-SLIM v2: apply_tx dispatches on the state predicate and
        // resolves sender keys from the registry, so the projection
        // must carry the predicate and the declared registry entries
        // (the generic loop below materialises ("keys", addr) access
        // keys).
        proj.insert("tx_format".to_string(), tx_format.clone());
        proj.insert("keys".to_string(), Json::obj());
    }
    if let Some(forte_resources) = state.get("forte_resources") {
        // Stage 4: apply_tx dispatches on the state predicate
        // (resource sends enabled) exactly like tx_format, so the
        // projection must carry it; without it a wave-executed deploy
        // would evaluate as flag-off and reject asset policies.
        proj.insert("forte_resources".to_string(), forte_resources.clone());
    }
    if let Some(ecdsa_mode) = state.get("ecdsa_mode") {
        // Native ECDSA: same predicate carry — apply_tx gates ECDSA
        // identities on the state predicate, so the projection must
        // carry it; without it a wave-executed ECDSA tx would
        // evaluate as flag-off and reject.
        proj.insert("ecdsa_mode".to_string(), ecdsa_mode.clone());
    }
    let empty = BTreeMap::new();
    for key in acc.reads.iter().chain(acc.writes.iter()) {
        match key {
            Key::FeePool => {}
            Key::ContractMeta(addr)
            | Key::ContractAll(addr)
            | Key::ContractLastCall(addr)
            | Key::ContractStorage(addr, _) => {
                let contracts = state.get("contracts").and_then(|c| c.as_map()).unwrap_or(&empty);
                if let Some(record) = contracts.get(addr) {
                    let proj_contracts = proj
                        .get_mut("contracts")
                        .and_then(|c| c.as_map_mut())
                        .expect("projection contracts map");
                    proj_contracts
                        .entry(addr.clone())
                        .or_insert_with(|| record.clone());
                }
            }
            Key::Account(field, addr) => {
                let source = state.get(field).and_then(|m| m.as_map()).unwrap_or(&empty);
                if let Some(value) = source.get(addr) {
                    let target = proj
                        .get_mut(*field)
                        .and_then(|m| m.as_map_mut())
                        .expect("projection field map");
                    target.insert(addr.clone(), value.clone());
                }
            }
        }
    }
    Json::Object(proj)
}

fn fee_of(state: &Json) -> i128 {
    state.get("fee_pool").and_then(|v| v.as_int()).unwrap_or(0)
}

/// One verified change: `(key, Some(value))` to set, `(key, None)` to
/// delete — the `_DELETE` sentinel of `_diff_writes`.
type Change = (Key, Option<Json>);

/// `parallel_exec._diff_writes`: actual writes of an isolated run, as
/// mergeable changes. Raises `SafetyError` if the run wrote anything not
/// declared, or its fee delta is not exactly `MIN_FEE`.
fn diff_writes(before: &Json, after: &Json, acc: &AccessSet) -> Result<Vec<Change>, SafetyError> {
    if fee_of(after) - fee_of(before) != MIN_FEE {
        return Err(safety("isolated transaction fee delta is not MIN_FEE"));
    }
    let empty = BTreeMap::new();
    fn map_of<'a>(
        state: &'a Json,
        field: &str,
        empty: &'a BTreeMap<String, Json>,
    ) -> &'a BTreeMap<String, Json> {
        state.get(field).and_then(|m| m.as_map()).unwrap_or(empty)
    }
    let mut changes: Vec<Change> = Vec::new();
    // "keys" is diffed only when the projections carry it (TX-SLIM v2
    // states); v1 projections are untouched by the registry.
    let mut diff_fields: Vec<&'static str> = ACCOUNT_FIELDS.to_vec();
    if before.get("keys").is_some() || after.get("keys").is_some() {
        diff_fields.push("keys");
    }
    for field in diff_fields {
        let bmap = map_of(before, field, &empty);
        let amap = map_of(after, field, &empty);
        let mut addrs: std::collections::BTreeSet<&String> = bmap.keys().collect();
        addrs.extend(amap.keys());
        for addr in addrs {
            let bv = bmap.get(addr);
            let av = amap.get(addr);
            if bv != av {
                let key = Key::Account(field, addr.clone());
                if !acc.writes.contains(&key) {
                    return Err(safety(format!("undeclared write to {key:?}")));
                }
                changes.push((key, av.cloned()));
            }
        }
    }
    let bcontracts = map_of(before, "contracts", &empty);
    let acontracts = map_of(after, "contracts", &empty);
    let mut addrs: std::collections::BTreeSet<&String> = bcontracts.keys().collect();
    addrs.extend(acontracts.keys());
    for addr in addrs {
        let b = bcontracts.get(addr);
        let a = acontracts.get(addr);
        if b == a {
            continue;
        }
        if acc.writes.contains(&Key::ContractAll(addr.clone())) {
            changes.push((Key::ContractAll(addr.clone()), a.cloned()));
            continue;
        }
        let (b, a) = match (b, a) {
            (Some(b), Some(a)) => (b, a),
            _ => {
                return Err(safety(format!(
                    "undeclared contract record change at {addr}"
                )))
            }
        };
        let strip_storage = |record: &Json| -> BTreeMap<String, Json> {
            let mut map = record.as_map().cloned().unwrap_or_default();
            map.remove("storage");
            map
        };
        let bmeta = strip_storage(b);
        let ameta = strip_storage(a);
        if bmeta != ameta {
            let mut changed_meta: std::collections::BTreeSet<&String> = bmeta.keys().collect();
            changed_meta.extend(ameta.keys());
            let changed: Vec<&String> = changed_meta
                .into_iter()
                .filter(|k| bmeta.get(*k) != ameta.get(*k))
                .collect();
            let only_last_call = changed.len() == 1 && changed[0] == "last_call";
            if only_last_call
                && (acc.writes.contains(&Key::ContractLastCall(addr.clone()))
                    || acc.writes.contains(&Key::ContractMeta(addr.clone())))
            {
                changes.push((
                    Key::ContractLastCall(addr.clone()),
                    ameta.get("last_call").cloned(),
                ));
            } else if acc.writes.contains(&Key::ContractMeta(addr.clone())) {
                changes.push((
                    Key::ContractMeta(addr.clone()),
                    Some(Json::Object(ameta.clone())),
                ));
            } else {
                return Err(safety(format!("undeclared contract meta write at {addr}")));
            }
        }
        let bstore = b.get("storage").and_then(|s| s.as_map()).unwrap_or(&empty);
        let astore = a.get("storage").and_then(|s| s.as_map()).unwrap_or(&empty);
        let mut fields: std::collections::BTreeSet<&String> = bstore.keys().collect();
        fields.extend(astore.keys());
        for field_name in fields {
            let bv = bstore.get(field_name);
            let av = astore.get(field_name);
            if bv != av {
                let key = Key::ContractStorage(addr.clone(), field_name.clone());
                if !acc.writes.contains(&key) {
                    return Err(safety(format!("undeclared storage write to {key:?}")));
                }
                changes.push((key, av.cloned()));
            }
        }
    }
    Ok(changes)
}

/// `parallel_exec._apply_changes`: merge one transaction's verified diff
/// into the candidate, in order. `last_call` changes are deferred (the
/// caller merges them after all waves, in block order).
fn apply_changes(candidate: &mut Json, changes: &[Change]) -> Result<(), SafetyError> {
    for (key, value) in changes {
        match key {
            Key::ContractAll(addr) => {
                let contracts = candidate
                    .get_mut("contracts")
                    .and_then(|c| c.as_map_mut())
                    .ok_or_else(|| safety("candidate contracts map missing"))?;
                match value {
                    None => {
                        contracts.remove(addr);
                    }
                    Some(v) => {
                        contracts.insert(addr.clone(), v.clone());
                    }
                }
            }
            Key::ContractMeta(addr) => {
                let contracts = candidate
                    .get_mut("contracts")
                    .and_then(|c| c.as_map_mut())
                    .ok_or_else(|| safety("candidate contracts map missing"))?;
                let record = contracts
                    .get_mut(addr)
                    .ok_or_else(|| safety("meta merge into missing contract"))?;
                let record_map = record
                    .as_map_mut()
                    .ok_or_else(|| safety("contract record is not an object"))?;
                let storage = record_map.remove("storage");
                let meta = value
                    .as_ref()
                    .and_then(|v| v.as_map().cloned())
                    .unwrap_or_default();
                record_map.clear();
                record_map.extend(meta);
                if let Some(storage) = storage {
                    if storage != Json::Null {
                        record_map.insert("storage".to_string(), storage);
                    }
                }
            }
            Key::ContractLastCall(_) => {
                // Deferred: applied after all waves in block order.
            }
            Key::ContractStorage(addr, field) => {
                let contracts = candidate
                    .get_mut("contracts")
                    .and_then(|c| c.as_map_mut())
                    .ok_or_else(|| safety("candidate contracts map missing"))?;
                let record = contracts
                    .get_mut(addr)
                    .ok_or_else(|| safety("storage merge into missing contract"))?;
                let storage = record
                    .get_mut("storage")
                    .and_then(|s| s.as_map_mut())
                    .ok_or_else(|| safety("storage merge into missing contract"))?;
                match value {
                    None => {
                        storage.remove(field);
                    }
                    Some(v) => {
                        storage.insert(field.clone(), v.clone());
                    }
                }
            }
            Key::Account(field, addr) => {
                let map = candidate
                    .get_mut(field)
                    .and_then(|m| m.as_map_mut())
                    .ok_or_else(|| safety("candidate field map missing"))?;
                match value {
                    None => {
                        map.remove(addr);
                    }
                    Some(v) => {
                        map.insert(addr.clone(), v.clone());
                    }
                }
            }
            Key::FeePool => {
                // Never appears as a diff change; the fee is merged by
                // summation below.
            }
        }
    }
    let fee = fee_of(candidate);
    if let Some(map) = candidate.as_map_mut() {
        map.insert("fee_pool".to_string(), Json::Int(fee + MIN_FEE));
    }
    Ok(())
}

enum TaskError {
    Reject(Reject),
    Safety(SafetyError),
}

/// `parallel_exec._run_isolated`.
fn run_isolated(
    proj: &Json,
    tx: &Json,
    acc: &AccessSet,
    block_height: i128,
    genesis_hash: Option<&str>,
) -> Result<Vec<Change>, TaskError> {
    let before = proj.clone();
    let mut working = proj.clone();
    core::apply_tx(&mut working, tx, block_height, genesis_hash).map_err(TaskError::Reject)?;
    diff_writes(&before, &working, acc).map_err(TaskError::Safety)
}

/// `parallel_exec.execute_block_parallel`: execute a block's transactions
/// through the wave scheduler; the result equals the serial result. A
/// safety violation anywhere re-executes the whole segment serially and
/// reports `info.fallback = true` — a safety valve, never a divergence.
pub fn execute_block_parallel(
    state: &Json,
    txs: &[Json],
    block_height: i128,
    genesis_hash: Option<&str>,
    workers: usize,
) -> Result<(Json, ParallelInfo), ExecError> {
    if txs.len() > 100 {
        return Err(ExecError::Reject(Reject::new(
            "block transaction cap exceeded",
        )));
    }
    let mut access: Vec<AccessSet> = Vec::with_capacity(txs.len());
    for tx in txs {
        access.push(analyze_tx(tx, state).map_err(ExecError::Fault)?);
    }
    let waves = build_schedule(&access);
    let info = ParallelInfo {
        wave_count: waves.len(),
        peak_parallel: waves.iter().map(|w| w.len()).max().unwrap_or(0),
        barrier_transactions: access
            .iter()
            .enumerate()
            .filter(|(_, a)| a.barrier)
            .map(|(i, _)| i)
            .collect(),
        fallback: false,
    };

    // The input `state` is never mutated (candidate is a separate clone),
    // so the serial fallback can read it directly — no second clone.
    let original = state;
    let mut candidate = state.clone();
    if candidate.as_map().is_none() {
        return Err(ExecError::Fault(AnalysisFault(
            "state is not an object".to_string(),
        )));
    }
    {
        let map = candidate.as_map_mut().expect("checked above");
        for field in MODELED_FIELDS {
            map.entry(field.to_string()).or_insert_with(Json::obj);
        }
        map.entry("fee_pool".to_string()).or_insert(Json::Int(0));
    }

    // last_call stamps are write-only metadata (never read by apply_tx):
    // collected during the waves and applied once, in ascending block
    // order, after all waves — the sequential last-writer outcome.
    let mut stamps: Vec<(usize, Key, Option<Json>)> = Vec::new();

    let serial_fallback = |info: &ParallelInfo| -> Result<(Json, ParallelInfo), ExecError> {
        let mut info = info.clone();
        info.fallback = true;
        match execute_block_sequential(original, txs, block_height, genesis_hash) {
            Ok(state) => Ok((state, info)),
            Err(e) => Err(ExecError::Reject(e)),
        }
    };

    for wave in &waves {
        // Analysis is a function of state, and an in-block deploy can
        // change it. If any member's set moved, the precomputed schedule
        // is no longer proven sound: fail safe to the serial fallback.
        for &i in wave {
            if access[i].barrier {
                continue;
            }
            let fresh = match analyze_tx(&txs[i], &candidate) {
                Ok(f) => f,
                Err(e) => return Err(ExecError::Fault(e)),
            };
            if fresh.barrier || fresh.reads != access[i].reads || fresh.writes != access[i].writes
            {
                return serial_fallback(&info);
            }
        }
        let mut runnable: Vec<usize> = Vec::new();
        for &i in wave {
            if access[i].barrier {
                // Barriers are alone in their wave by construction and run
                // directly on the full candidate, in block order.
                core::apply_tx(&mut candidate, &txs[i], block_height, genesis_hash)
                    .map_err(ExecError::Reject)?;
            } else {
                runnable.push(i);
            }
        }
        if runnable.is_empty() {
            continue;
        }
        let tasks: Vec<(usize, Json, AccessSet)> = runnable
            .iter()
            .map(|&i| (i, project(&candidate, &access[i]), access[i].clone()))
            .collect();
        let results: Vec<Result<Vec<Change>, TaskError>> =
            if workers <= 1 || tasks.len() == 1 {
                tasks
                    .iter()
                    .map(|(i, proj, acc)| {
                        let _ = i;
                        run_isolated(proj, &txs[*i], acc, block_height, genesis_hash)
                    })
                    .collect()
            } else {
                std::thread::scope(|scope| {
                    let handles: Vec<_> = tasks
                        .iter()
                        .map(|(i, proj, acc)| {
                            let tx = &txs[*i];
                            scope.spawn(move || {
                                run_isolated(proj, tx, acc, block_height, genesis_hash)
                            })
                        })
                        .collect();
                    handles
                        .into_iter()
                        .map(|h| {
                            h.join().unwrap_or_else(|_| {
                                Err(TaskError::Safety(safety("wave worker thread panicked")))
                            })
                        })
                        .collect()
                })
            };
        // Consume in block order: deterministic first failure and merge.
        for (result, &i) in results.into_iter().zip(runnable.iter()) {
            let changes = match result {
                Ok(c) => c,
                Err(TaskError::Reject(e)) => return Err(ExecError::Reject(e)),
                Err(TaskError::Safety(_)) => return serial_fallback(&info),
            };
            if apply_changes(&mut candidate, &changes).is_err() {
                return serial_fallback(&info);
            }
            stamps.extend(changes.into_iter().filter_map(|(key, value)| {
                if key.is_ordered() && key != Key::FeePool {
                    Some((i, key, value))
                } else {
                    None
                }
            }));
        }
    }

    stamps.sort_by_key(|(index, _, _)| *index);
    for (_, key, value) in stamps {
        let addr = key.addr_component().unwrap_or("").to_string();
        let record = candidate
            .get_mut("contracts")
            .and_then(|c| c.as_map_mut())
            .and_then(|m| m.get_mut(&addr));
        let record = match record {
            Some(r) => r,
            None => return serial_fallback(&info),
        };
        let record_map = match record.as_map_mut() {
            Some(m) => m,
            None => return serial_fallback(&info),
        };
        match value {
            None => {
                record_map.remove("last_call");
            }
            Some(v) => {
                record_map.insert("last_call".to_string(), v);
            }
        }
    }
    Ok((candidate, info))
}

#[cfg(test)]
mod tests {
    use super::*;
    use fortress_core::json::Json;
    use std::collections::BTreeMap;

    fn obj(entries: Vec<(&str, Json)>) -> Json {
        Json::Object(
            entries
                .into_iter()
                .map(|(k, v)| (k.to_string(), v))
                .collect::<BTreeMap<_, _>>(),
        )
    }

    #[test]
    fn sequential_empty_block_is_identity() {
        let state = obj(vec![("fee_pool", Json::Int(0))]);
        let out = execute_block_sequential(&state, &[], 1, None).unwrap();
        assert_eq!(out, state);
    }
}
