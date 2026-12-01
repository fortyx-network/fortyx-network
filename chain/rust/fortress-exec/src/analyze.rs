//! Static access-set analysis: a line-by-line port of
//! `fortress/parallel_exec.py::analyze_tx` (plus its helpers
//! `_contract_function_effects` and `_call_closure`), which was itself
//! audited line by line against `core.apply_tx`.
//!
//! Python signals "cannot analyse" in two ways: returning a barrier
//! `AccessSet`, or raising (e.g. `derived_address` raising `ContractFault`
//! for a malformed deploy identity, or a malformed program record). The
//! barrier case maps to `AccessSet { barrier: true, .. }`; the raising
//! case maps to `Err(AnalysisFault)`, which the engine converts into a
//! whole-block sequential fallback — exactly what the Python engine's
//! validation path does with the same exception (the live wiring runs
//! `validate=True`).

use fortress_core::forte;
use fortress_core::json::Json;
use std::collections::{BTreeMap, BTreeSet, HashSet};

/// `fortress.native_bridge.MAX_CALL_DEPTH`.
const MAX_CALL_DEPTH: usize = 4;

/// A state key, mirroring the tuple keys of `parallel_exec.py`:
/// `(field, addr)` for account maps, `("fee_pool",)`, and
/// `("contracts", addr, "@meta" | "@all" | "@last_call")` /
/// `("contracts", addr, "storage", field)`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Key {
    FeePool,
    Account(&'static str, String),
    ContractMeta(String),
    ContractAll(String),
    ContractLastCall(String),
    ContractStorage(String, String),
}

impl Key {
    /// `parallel_exec._is_ordered_key`: writes that merge deterministically
    /// in block order and are therefore not conflicts — the `fee_pool`
    /// integer reduction and the write-only `last_call` stamp.
    pub fn is_ordered(&self) -> bool {
        matches!(self, Key::FeePool | Key::ContractLastCall(_))
    }

    /// The `key[1]` component (address) of tuple keys; `None` for the
    /// fee-pool key, matching Python where `(fee_pool,)` has no index 1.
    pub fn addr_component(&self) -> Option<&str> {
        match self {
            Key::FeePool => None,
            Key::Account(_, addr) => Some(addr),
            Key::ContractMeta(addr)
            | Key::ContractAll(addr)
            | Key::ContractLastCall(addr)
            | Key::ContractStorage(addr, _) => Some(addr),
        }
    }

    pub fn is_contracts(&self) -> bool {
        matches!(
            self,
            Key::ContractMeta(_)
                | Key::ContractAll(_)
                | Key::ContractLastCall(_)
                | Key::ContractStorage(_, _)
        )
    }

    pub fn is_all(&self) -> bool {
        matches!(self, Key::ContractAll(_))
    }
}

/// Conservative static read/write sets over state keys for one tx
/// (`parallel_exec.AccessSet`).
#[derive(Clone, Debug, PartialEq)]
pub struct AccessSet {
    pub reads: BTreeSet<Key>,
    pub writes: BTreeSet<Key>,
    pub barrier: bool,
    pub reason: String,
}

impl AccessSet {
    pub fn barrier(reason: impl Into<String>) -> AccessSet {
        AccessSet {
            reads: BTreeSet::new(),
            writes: BTreeSet::new(),
            barrier: true,
            reason: reason.into(),
        }
    }

    fn plain(reads: BTreeSet<Key>, writes: BTreeSet<Key>, reason: &str) -> AccessSet {
        AccessSet {
            reads,
            writes,
            barrier: false,
            reason: reason.to_string(),
        }
    }

    /// (reads, writes) minus ordered-merge keys (`AccessSet.conflict_keys`).
    pub fn conflict_keys(&self) -> (BTreeSet<Key>, BTreeSet<Key>) {
        (
            self.reads.iter().filter(|k| !k.is_ordered()).cloned().collect(),
            self.writes.iter().filter(|k| !k.is_ordered()).cloned().collect(),
        )
    }
}

/// The Python analysis raised instead of answering (malformed program
/// record, invalid deploy identity, ...). The engine treats this as a
/// deterministic whole-block sequential fallback.
#[derive(Clone, Debug, PartialEq)]
pub struct AnalysisFault(pub String);

impl AnalysisFault {
    fn new(message: impl Into<String>) -> AnalysisFault {
        AnalysisFault(message.into())
    }
}

type A<T> = Result<T, AnalysisFault>;

/// Kinds whose state footprint lives outside the modeled key space
/// (`parallel_exec._BARRIER_KINDS`).
const BARRIER_KINDS: &[&str] = &[
    "evm_raw_transfer",
    "evm_raw_contract",
    "evm_fund",
    "stake",
    "unstake",
    "withdraw_stake",
    "delegate",
    "undelegate",
    "withdraw_delegated",
    "distribute_staking_rewards",
    "claim_staking_rewards",
    "slash_equivocation",
    "bridge_lock",
    "bridge_mint",
    "bridge_burn",
    "bridge_release",
    "stark_deposit",
    "stark_spend",
    "stark_withdraw",
    "stark_v2_deposit",
    "stark_v2_transfer",
    "stark_v2_withdraw",
    "amm_create_pool",
    "amm_add_liquidity",
    "amm_remove_liquidity",
    "amm_swap",
];

const MODELED_KINDS: &[&str] = &[
    "transfer",
    "agent_transfer",
    "set_policy",
    "grant_agent",
    "revoke_agent",
    "deploy_contract",
    "call_contract",
    "agent_call_contract",
];

fn account(field: &'static str, addr: &str) -> Key {
    Key::Account(field, addr.to_string())
}

/// `forte_contract.analyze_effects` applied to one function, plus the
/// fields every call reads regardless of the function body: all
/// resource-typed fields (the runtime sums them for the linear-resource
/// conservation check) and every field referenced by the contract's
/// invariants. Returns `Ok(None)` when the function does not exist.
fn contract_function_effects(
    program: &Json,
    function: &str,
) -> A<Option<(BTreeSet<String>, BTreeSet<String>)>> {
    let functions = match program.get("functions") {
        None => return Ok(None),
        Some(f) => f,
    };
    let functions = match functions.as_map() {
        Some(m) => m,
        None => return Err(AnalysisFault::new("program.functions is not an object")),
    };
    let fn_rec = match functions.get(function) {
        None => return Ok(None),
        Some(r) => r,
    };
    let fn_map = match fn_rec.as_map() {
        Some(m) => m,
        None => return Err(AnalysisFault::new("function record is not an object")),
    };
    let code = match fn_map.get("code") {
        Some(c) => c,
        None => return Err(AnalysisFault::new("function record has no code")),
    };
    if code.as_list().is_none() {
        return Err(AnalysisFault::new("function code is not a list"));
    }
    let effects = forte::analyze_effects(code);
    let mut reads: BTreeSet<String> = effects.reads.iter().cloned().collect();
    let writes: BTreeSet<String> = effects.writes.iter().cloned().collect();
    // All resource-typed fields are read by every call.
    match program.get("state") {
        None => {}
        Some(state) => {
            let state = match state.as_map() {
                Some(m) => m,
                None => return Err(AnalysisFault::new("program.state is not an object")),
            };
            for (name, desc) in state {
                if let Some(d) = desc.as_map() {
                    if d.get("type").and_then(|t| t.as_str()) == Some("resource") {
                        reads.insert(name.clone());
                    }
                }
            }
        }
    }
    // Every field referenced by an invariant is read by every call.
    match program.get("invariants") {
        None | Some(Json::Null) => {}
        Some(Json::List(rules)) => {
            for rule in rules {
                if matches!(rule, Json::Int(_) | Json::Bool(_)) {
                    return Err(AnalysisFault::new("invariant rule is not iterable code"));
                }
                let rule_effects = forte::analyze_effects(rule);
                reads.extend(rule_effects.reads.iter().cloned());
            }
        }
        // Python iterates dict keys / string chars here; every per-element
        // effect set is empty, so non-list containers contribute no reads.
        Some(_) => {}
    }
    Ok(Some((reads, writes)))
}

/// Transitive static INVOKE closure of a contract call, from pre-state
/// (`parallel_exec._call_closure`). `Ok(None)` when any hop cannot be
/// resolved statically — the caller must treat the tx as a barrier.
fn call_closure(
    state: &Json,
    root: &str,
    function: &str,
) -> A<Option<BTreeMap<String, (BTreeSet<String>, BTreeSet<String>)>>> {
    let empty = BTreeMap::new();
    let contracts = match state.get("contracts") {
        None => &empty,
        Some(c) => match c.as_map() {
            Some(m) => m,
            None => return Err(AnalysisFault::new("state.contracts is not an object")),
        },
    };
    let mut result: BTreeMap<String, (BTreeSet<String>, BTreeSet<String>)> = BTreeMap::new();
    let mut agenda: Vec<(String, String, usize)> = vec![(root.to_string(), function.to_string(), 1)];
    let mut seen: HashSet<(String, String)> = HashSet::new();
    while let Some((addr, method, depth)) = agenda.pop() {
        if !seen.insert((addr.clone(), method.clone())) {
            continue;
        }
        let instance = contracts.get(&addr);
        let program = match instance {
            Some(inst) => match inst.as_map() {
                Some(_) => match inst.get("program") {
                    Some(p) if p.as_map().is_some() => p.clone(),
                    _ => return Ok(None),
                },
                None => return Ok(None),
            },
            None => return Ok(None),
        };
        let (reads, writes) = match contract_function_effects(&program, &method)? {
            Some(e) => e,
            None => return Ok(None),
        };
        let entry = result.entry(addr.clone()).or_default();
        entry.0.extend(reads);
        entry.1.extend(writes);
        let fn_rec = program
            .get("functions")
            .and_then(|f| f.get(&method))
            .cloned()
            .unwrap_or(Json::Null);
        let code = fn_rec.get("code").cloned().unwrap_or(Json::Null);
        // Settlement also reads the receiver's invariant dependencies.
        // A serial barrier keeps the existing parallel access map honest.
        if forte::contains_resource_send(&code) {
            return Ok(None);
        }
        if depth >= MAX_CALL_DEPTH {
            continue; // deeper invokes fault at runtime before touching state
        }
        let mut flat: Vec<&Json> = Vec::new();
        forte::flatten_code(&code, &mut flat);
        for inst in flat {
            match inst {
                Json::List(parts) => {
                    if parts.is_empty() {
                        return Err(AnalysisFault::new("empty instruction in call graph scan"));
                    }
                    if parts[0].as_str() == Some("INVOKE") {
                        if parts.len() != 4 {
                            return Ok(None);
                        }
                        let target = parts[1].as_str();
                        let target_fn = parts[2].as_str();
                        match (target, target_fn) {
                            (Some(a), Some(m)) => {
                                agenda.push((a.to_string(), m.to_string(), depth + 1))
                            }
                            _ => return Ok(None),
                        }
                    }
                }
                // A bare string instruction: Python indexes its first
                // character, which never equals "INVOKE" — skip.
                Json::Str(_) => {}
                _ => return Err(AnalysisFault::new("non-list instruction in call graph scan")),
            }
        }
    }
    Ok(Some(result))
}

/// `parallel_exec.analyze_tx`: conservative key-level access set for one
/// transaction. When in doubt the answer is a serial barrier.
pub fn analyze_tx(tx: &Json, state: &Json) -> A<AccessSet> {
    if tx.as_map().is_none() {
        return Ok(AccessSet::barrier("malformed transaction envelope"));
    }
    let kind = tx.get("kind").and_then(|v| v.as_str());
    if let Some(k) = kind {
        if BARRIER_KINDS.contains(&k) {
            return Ok(AccessSet::barrier(format!(
                "kind {k:?} is outside the modeled key space"
            )));
        }
    }
    let kind = match kind {
        Some(k) if MODELED_KINDS.contains(&k) => k,
        other => {
            return Ok(AccessSet::barrier(format!(
                "unknown kind {}",
                other
                    .map(|k| format!("{k:?}"))
                    .unwrap_or_else(|| "None".to_string())
            )))
        }
    };
    let sender = tx.get("sender").and_then(|v| v.as_str());
    let recipient = tx.get("recipient").and_then(|v| v.as_str());
    let (sender, recipient) = match (sender, recipient) {
        (Some(s), Some(r)) => (s, r),
        _ => return Ok(AccessSet::barrier("sender/recipient not statically known")),
    };

    // Common to every native kind in apply_tx: signature/policy gate reads
    // the sender policy; nonce and fee are always written.
    let mut reads: BTreeSet<Key> = BTreeSet::new();
    let mut writes: BTreeSet<Key> = BTreeSet::new();
    reads.insert(account("nonces", sender));
    reads.insert(account("balances", sender));
    reads.insert(account("policies", sender));
    writes.insert(account("nonces", sender));
    writes.insert(account("balances", sender));
    writes.insert(Key::FeePool);

    if state.get("tx_format").and_then(|v| v.as_str()) == Some("slim-v2") {
        // TX-SLIM v2 (design §2.5): the sender key is resolved from
        // the registry on every native tx, and a carriage tx writes
        // the registration on success.  Both are per-sender keys, so
        // a register->spend sequence from one sender is ordered
        // exactly like its nonce dependency.
        reads.insert(account("keys", sender));
        let carries_key = tx
            .get("auth")
            .and_then(|a| a.as_map())
            .map(|m| m.contains_key("public_key"))
            .unwrap_or(false);
        if carries_key {
            writes.insert(account("keys", sender));
        }
    }

    match kind {
        "transfer" | "agent_transfer" => {
            reads.insert(account("balances", recipient));
            reads.insert(Key::ContractMeta(recipient.to_string()));
            reads.insert(account("last_transfer_height", sender));
            writes.insert(account("balances", recipient));
            writes.insert(account("last_transfer_height", sender));
            if kind == "agent_transfer" {
                reads.insert(account("agents", sender));
                reads.insert(account("agent_spent", sender));
                writes.insert(account("agent_spent", sender));
            }
        }
        "set_policy" => {
            writes.insert(account("policies", sender));
        }
        "grant_agent" | "revoke_agent" => {
            writes.insert(account("agents", sender));
            writes.insert(account("agent_spent", sender));
        }
        "deploy_contract" => {
            let nonce = match tx.get("nonce") {
                Some(Json::Int(n)) => *n,
                _ => return Ok(AccessSet::barrier("deploy nonce not statically known")),
            };
            // Python's derived_address raises ContractFault for a malformed
            // creation identity; that propagates out of analyze_tx.
            let derived = forte::derived_address(sender, nonce)
                .map_err(|e| AnalysisFault::new(e.0))?;
            reads.insert(Key::ContractMeta(derived.clone()));
            reads.insert(account("balances", &derived));
            writes.insert(Key::ContractAll(derived));
        }
        _ => {
            // call_contract / agent_call_contract
            let function = tx
                .get("policy")
                .and_then(|p| p.get("function"))
                .and_then(|f| f.as_str());
            let function = match function {
                Some(f) => f.to_string(),
                None => {
                    return Ok(AccessSet::barrier(
                        "call target function not statically known",
                    ))
                }
            };
            if kind == "agent_call_contract" {
                reads.insert(account("agents", sender));
                writes.insert(account("agents", sender)); // calls_used counter
            }
            let contracts = state.get("contracts");
            let has_contract = match contracts {
                None => false,
                Some(c) => match c.as_map() {
                    Some(m) => m.contains_key(recipient),
                    None => {
                        return Err(AnalysisFault::new("state.contracts is not an object"))
                    }
                },
            };
            if !has_contract {
                // The call rejects deterministically ('unknown FORTE
                // contract'); a whole-record key still orders it against
                // an in-block deploy of the same address.
                reads.insert(Key::ContractAll(recipient.to_string()));
                writes.insert(Key::ContractMeta(recipient.to_string()));
                return Ok(AccessSet::plain(
                    reads,
                    writes,
                    "call to unknown contract (rejects deterministically)",
                ));
            }
            let closure = match call_closure(state, recipient, &function)? {
                Some(c) => c,
                None => {
                    return Ok(AccessSet::barrier(
                        "cross-contract call graph not statically resolvable",
                    ))
                }
            };
            for (addr, (rfields, wfields)) in &closure {
                reads.insert(Key::ContractMeta(addr.clone()));
                for f in rfields {
                    reads.insert(Key::ContractStorage(addr.clone(), f.clone()));
                }
                for f in wfields {
                    writes.insert(Key::ContractStorage(addr.clone(), f.clone()));
                }
            }
            // core stamps last_call on the root contract record after
            // success; that stamp is an ordered-merge write.
            writes.insert(Key::ContractLastCall(recipient.to_string()));
        }
    }
    Ok(AccessSet::plain(reads, writes, ""))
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
    fn transfer_access_set() {
        let tx = obj(vec![
            ("kind", Json::Str("transfer".into())),
            ("sender", Json::Str("fort1aaa".into())),
            ("recipient", Json::Str("fort1bbb".into())),
        ]);
        let acc = analyze_tx(&tx, &Json::obj()).unwrap();
        assert!(!acc.barrier);
        assert!(acc.writes.contains(&Key::FeePool));
        assert!(acc
            .writes
            .contains(&account("balances", "fort1bbb")));
        assert!(acc
            .reads
            .contains(&Key::ContractMeta("fort1bbb".to_string())));
        let (cr, cw) = acc.conflict_keys();
        assert!(!cw.contains(&Key::FeePool));
        // reads: nonces/balances/policies of sender, balances + contract
        // meta of recipient, last_transfer_height of sender = 6.
        // writes minus the ordered fee key: nonces/balances of sender,
        // balances + last_transfer_height = 4.
        assert_eq!(cr.len(), 6);
        assert_eq!(cw.len(), 4);
    }

    #[test]
    fn v2_keys_access_entries() {
        // TX-SLIM v2: every modeled kind reads ("keys", sender); a
        // carriage tx (auth carries public_key) also writes it.  The
        // entries are gated on state tx_format == "slim-v2".
        let state_v2 = obj(vec![("tx_format", Json::Str("slim-v2".into()))]);
        let plain = obj(vec![
            ("kind", Json::Str("transfer".into())),
            ("sender", Json::Str("fort1aaa".into())),
            ("recipient", Json::Str("fort1bbb".into())),
            (
                "auth",
                obj(vec![
                    ("algorithm", Json::Str("ML-DSA-65".into())),
                    ("signature", Json::Str("ab".into())),
                ]),
            ),
        ]);
        let acc = analyze_tx(&plain, &state_v2).unwrap();
        assert!(!acc.barrier);
        assert!(acc.reads.contains(&account("keys", "fort1aaa")));
        assert!(!acc.writes.contains(&account("keys", "fort1aaa")));
        let carriage = obj(vec![
            ("kind", Json::Str("transfer".into())),
            ("sender", Json::Str("fort1aaa".into())),
            ("recipient", Json::Str("fort1bbb".into())),
            (
                "auth",
                obj(vec![
                    ("algorithm", Json::Str("ML-DSA-65".into())),
                    ("public_key", Json::Str("cd".into())),
                    ("signature", Json::Str("ab".into())),
                ]),
            ),
        ]);
        let acc = analyze_tx(&carriage, &state_v2).unwrap();
        assert!(acc.reads.contains(&account("keys", "fort1aaa")));
        assert!(acc.writes.contains(&account("keys", "fort1aaa")));
        // v1 analysis is unchanged: no keys entries at all.
        let acc = analyze_tx(&carriage, &Json::obj()).unwrap();
        assert!(!acc.reads.contains(&account("keys", "fort1aaa")));
        assert!(!acc.writes.contains(&account("keys", "fort1aaa")));
    }

    #[test]
    fn barrier_kinds_and_unknown() {
        for kind in ["stake", "bridge_lock", "stark_spend", "evm_fund", "nope"] {
            let tx = obj(vec![
                ("kind", Json::Str(kind.into())),
                ("sender", Json::Str("fort1aaa".into())),
                ("recipient", Json::Str("fort1bbb".into())),
            ]);
            assert!(analyze_tx(&tx, &Json::obj()).unwrap().barrier, "{kind}");
        }
    }
}
