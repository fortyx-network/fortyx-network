//! Per-shard partition states and the cross-shard receipt protocol: the
//! subset of `fortress/sharding.py::ShardedLedger` that the unified
//! engine's cross segment uses (`__init__` split, `_debit_cross_shard`,
//! `balance_of`, `claim_receipt`, `merged_state`), ported operation by
//! operation.
//!
//! Partition rule (docs/EXEC_ENGINE_20261117.md §3.1):
//! `partition(address, N) = int(sha3_256(address)[:8], BE) mod N` for
//! native `fort1` addresses; the EVM sub-ledger partitions on
//! `sha3_256("evm:" + addr)`. This duplicates the private helpers in
//! `fortress-core::merkle` (kept there for `partition_roots`) so this
//! crate needs no changes to fortress-core; the differential harness
//! pins the two to identical results via full-state comparisons.
//!
//! Receipt bookkeeping (`xshard_outbox` / `xshard_consumed`) lives only
//! inside the per-shard partition states of this module; `merged_state`
//! never emits it, so it cannot leak into a canonical state.

use fortress_core::core;
use fortress_core::json::{digest, sha3_256, Json};
use fortress_core::policy::MAX_AMOUNT;
use fortress_core::Reject;
use std::collections::BTreeMap;

pub const RECEIPT_DOMAIN: &str = "FORTYX/CROSS-SHARD-RECEIPT/V1";

/// `sharding._ACCOUNT_COLLECTIONS`.
const ACCOUNT_COLLECTIONS: [&str; 11] = [
    "balances",
    "nonces",
    "policies",
    "agents",
    "agent_spent",
    "last_transfer_height",
    "stakes",
    "unbonding",
    "delegations",
    "delegation_unbonding",
    "staking_rewards",
];

/// `sharding._EVM_COLLECTIONS`.
const EVM_COLLECTIONS: [&str; 2] = ["evm_balances", "evm_nonces"];

const XSHARD_KEYS: [&str; 2] = ["xshard_outbox", "xshard_consumed"];

/// A sharded-ledger protocol fault (`sharding.ShardFault`). Inside the
/// unified engine these become `_Divergence`s — deterministic sequential
/// fallbacks — never shipped states.
#[derive(Clone, Debug, PartialEq)]
pub struct ShardFault(pub String);

fn fault(message: impl Into<String>) -> ShardFault {
    ShardFault(message.into())
}

/// `sharding._is_native`: fullmatch of `fort1[0-9a-f]{40}`.
pub fn is_native(addr: &str) -> bool {
    addr.len() == 45
        && addr.starts_with("fort1")
        && addr[5..].bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Fullmatch of `0x[0-9a-f]{40}` (`sharding._EVM_RE`).
fn is_evm(addr: &str) -> bool {
    addr.len() == 42
        && addr.starts_with("0x")
        && addr[2..].bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

thread_local! {
    /// Partition memo, mirroring the `lru_cache` on Python's
    /// `sharding._partition_cached` / `_evm_partition_cached`. The cached
    /// function is pure, so cache state can never influence outputs —
    /// it only skips re-hashing an address across the many ledger
    /// constructions of a long-lived node process.
    static PARTITION_CACHE: std::cell::RefCell<
        std::collections::HashMap<(String, usize, bool), usize>,
    > = std::cell::RefCell::new(std::collections::HashMap::new());
}

fn partition_cached(address: &str, shard_count: usize, evm: bool) -> usize {
    let key = (address.to_string(), shard_count, evm);
    if let Some(hit) = PARTITION_CACHE.with(|c| c.borrow().get(&key).copied()) {
        return hit;
    }
    let data = if evm {
        format!("evm:{address}").into_bytes()
    } else {
        address.as_bytes().to_vec()
    };
    let head = sha3_256(&data);
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(&head[..8]);
    let value = (u64::from_be_bytes(bytes) % shard_count as u64) as usize;
    PARTITION_CACHE.with(|c| {
        let mut cache = c.borrow_mut();
        if cache.len() < (1 << 18) {
            cache.insert(key, value);
        }
    });
    value
}

/// `sharding.partition` (validates the address, like the Python helper).
pub fn partition(address: &str, shard_count: usize) -> Result<usize, ShardFault> {
    if !is_native(address) {
        return Err(fault("invalid address"));
    }
    if !(1..=1024).contains(&shard_count) {
        return Err(fault("invalid shard_count"));
    }
    Ok(partition_cached(address, shard_count, false))
}

/// `sharding.partition_evm`.
pub fn partition_evm(eth_addr: &str, shard_count: usize) -> Result<usize, ShardFault> {
    if !is_evm(eth_addr) {
        return Err(fault("invalid EVM address"));
    }
    if !(1..=1024).contains(&shard_count) {
        return Err(fault("invalid shard_count"));
    }
    Ok(partition_cached(eth_addr, shard_count, true))
}

/// Why a debit leg failed: a genuine consensus `Reject` (propagates like
/// sequential execution) or a protocol fault (engine fallback).
pub enum DebitError {
    Reject(Reject),
    Fault(ShardFault),
}

pub struct ShardedLedger {
    pub shards: Vec<Json>,
    collections: Vec<String>,
    pub shard_count: usize,
}

impl ShardedLedger {
    /// `ShardedLedger.__init__` (without the optional total-supply
    /// conservation check, which the engine never enables).
    pub fn new(state: &Json, shard_count: usize) -> Result<ShardedLedger, ShardFault> {
        if !(1..=1024).contains(&shard_count) {
            return Err(fault("invalid shard_count"));
        }
        let state_map = match state.as_map() {
            Some(m) if m.contains_key("balances") && m.contains_key("fee_pool") => m,
            _ => return Err(fault("state must be a core ledger state dict")),
        };
        let collections: Vec<String> = state_map
            .keys()
            .filter(|k| !XSHARD_KEYS.contains(&k.as_str()))
            .cloned()
            .collect();
        // Single-pass bucketing with a per-build partition memo. Python's
        // _split_value iterates each collection once per shard but amortises
        // the hash through an lru_cached partition(); the memo below (the
        // same address recurs across ~11 collections) plus one pass per
        // collection gives the same economics. The resulting shard states
        // are identical either way — this is internal strategy only.
        let mut memo: std::collections::HashMap<String, usize> =
            std::collections::HashMap::new();
        let mut evm_memo: std::collections::HashMap<String, usize> =
            std::collections::HashMap::new();
        let mut shard_maps: Vec<BTreeMap<String, Json>> =
            (0..shard_count).map(|_| BTreeMap::new()).collect();
        for key in &collections {
            let value = &state_map[key];
            let parts = split_value_bucketed(key, value, shard_count, &mut memo, &mut evm_memo)?;
            for (idx, part) in parts.into_iter().enumerate() {
                shard_maps[idx].insert(key.clone(), part);
            }
        }
        let mut shards = Vec::with_capacity(shard_count);
        for mut shard in shard_maps {
            shard.insert("xshard_outbox".to_string(), Json::obj());
            shard.insert("xshard_consumed".to_string(), Json::obj());
            shards.push(Json::Object(shard));
        }
        Ok(ShardedLedger {
            shards,
            collections,
            shard_count,
        })
    }

    pub fn shard_of(&self, address: &str) -> Result<usize, ShardFault> {
        partition(address, self.shard_count)
    }

    /// `ShardedLedger.balance_of`.
    pub fn balance_of(&self, address: &str) -> Result<i128, ShardFault> {
        let shard = self.shard_of(address)?;
        match self.shards[shard].get("balances").and_then(|b| b.get(address)) {
            None => Ok(0),
            Some(Json::Int(v)) => Ok(*v),
            Some(_) => Err(fault("non-integer balance in partition")),
        }
    }

    /// `ShardedLedger._debit_cross_shard`: run the signed transfer
    /// against the SOURCE shard partition only; the credit the full
    /// `apply_tx` performs inside the working copy is converted into a
    /// committed outbox receipt instead of a balance on the wrong shard.
    pub fn debit_cross_shard(
        &mut self,
        tx: &Json,
        block_height: i128,
        genesis_hash: Option<&str>,
    ) -> Result<String, DebitError> {
        let sender = tx
            .get("sender")
            .and_then(|v| v.as_str())
            .ok_or_else(|| DebitError::Fault(fault("cross-shard sender not a string")))?
            .to_string();
        let recipient = tx
            .get("recipient")
            .and_then(|v| v.as_str())
            .ok_or_else(|| DebitError::Fault(fault("cross-shard recipient not a string")))?
            .to_string();
        let src = self.shard_of(&sender).map_err(DebitError::Fault)?;
        let dst = self.shard_of(&recipient).map_err(DebitError::Fault)?;
        if self.shards[dst]
            .get("contracts")
            .and_then(|c| c.as_map())
            .map(|m| m.contains_key(&recipient))
            .unwrap_or(false)
        {
            return Err(DebitError::Reject(Reject::new(
                "native transfer to contract without withdraw entrypoint is disabled",
            )));
        }
        let mut working = self.shards[src].clone();
        let balance_in = |state: &Json| -> Result<i128, ShardFault> {
            match state.get("balances").and_then(|b| b.get(&recipient)) {
                None => Ok(0),
                Some(Json::Int(v)) => Ok(*v),
                Some(_) => Err(fault("non-integer recipient balance in partition")),
            }
        };
        let before = balance_in(&working).map_err(DebitError::Fault)?;
        core::apply_tx(&mut working, tx, block_height, genesis_hash)
            .map_err(DebitError::Reject)?;
        let after = balance_in(&working).map_err(DebitError::Fault)?;
        let credited = after - before;
        let amount = tx
            .get("amount")
            .and_then(|v| v.as_int())
            .ok_or_else(|| DebitError::Fault(fault("cross-shard amount not an integer")))?;
        if credited != amount {
            return Err(DebitError::Fault(fault(
                "debit leg did not isolate the transfer amount",
            )));
        }
        if let Some(balances) = working.get_mut("balances").and_then(|b| b.as_map_mut()) {
            if before != 0 {
                balances.insert(recipient.clone(), Json::Int(before));
            } else {
                balances.remove(&recipient);
            }
        }
        let mut receipt_map: BTreeMap<String, Json> = BTreeMap::new();
        receipt_map.insert("domain".to_string(), Json::Str(RECEIPT_DOMAIN.to_string()));
        receipt_map.insert("tx_digest".to_string(), Json::Str(digest(tx)));
        receipt_map.insert("sender".to_string(), Json::Str(sender));
        receipt_map.insert("recipient".to_string(), Json::Str(recipient));
        receipt_map.insert(
            "amount".to_string(),
            tx.get("amount").cloned().unwrap_or(Json::Null),
        );
        receipt_map.insert(
            "nonce".to_string(),
            tx.get("nonce").cloned().unwrap_or(Json::Null),
        );
        receipt_map.insert("src_shard".to_string(), Json::Int(src as i128));
        receipt_map.insert("dst_shard".to_string(), Json::Int(dst as i128));
        receipt_map.insert("block_height".to_string(), Json::Int(block_height));
        let receipt = Json::Object(receipt_map);
        let rid = digest(&receipt);
        let outbox_has = working
            .get("xshard_outbox")
            .and_then(|o| o.as_map())
            .map(|m| m.contains_key(&rid))
            .unwrap_or(false);
        let consumed_has = working
            .get("xshard_consumed")
            .and_then(|o| o.as_map())
            .map(|m| m.contains_key(&rid))
            .unwrap_or(false);
        if outbox_has || consumed_has {
            return Err(DebitError::Fault(fault("duplicate cross-shard receipt")));
        }
        if let Some(outbox) = working.get_mut("xshard_outbox").and_then(|o| o.as_map_mut()) {
            outbox.insert(rid.clone(), receipt);
        }
        self.shards[src] = working;
        Ok(rid)
    }

    /// `ShardedLedger.claim_receipt` (with `receipt=None`: the committed
    /// body is always the presented body in the engine's flow).
    pub fn claim_receipt(&mut self, rid: &str) -> Result<(), ShardFault> {
        let mut located: Option<(usize, Json)> = None;
        for (idx, shard) in self.shards.iter().enumerate() {
            if shard
                .get("xshard_consumed")
                .and_then(|c| c.as_map())
                .map(|m| m.contains_key(rid))
                .unwrap_or(false)
            {
                return Err(fault("receipt already consumed (replay rejected)"));
            }
            if let Some(body) = shard
                .get("xshard_outbox")
                .and_then(|o| o.as_map())
                .and_then(|m| m.get(rid))
            {
                located = Some((idx, body.clone()));
                break;
            }
        }
        let (home, stored) = match located {
            Some(v) => v,
            None => {
                return Err(fault(
                    "receipt not found in any shard outbox (forgery or unknown)",
                ))
            }
        };
        let (src, dst) = self.verify_receipt(rid, &stored)?;
        if home != src {
            return Err(fault("receipt filed under the wrong source shard"));
        }
        let amount = stored
            .get("amount")
            .and_then(|v| v.as_int())
            .ok_or_else(|| fault("receipt amount malformed"))?;
        let recipient = stored
            .get("recipient")
            .and_then(|v| v.as_str())
            .ok_or_else(|| fault("receipt parties malformed"))?
            .to_string();
        let mut working_dst = self.shards[dst].clone();
        let current = match working_dst.get("balances").and_then(|b| b.get(&recipient)) {
            None => 0,
            Some(Json::Int(v)) => *v,
            Some(_) => return Err(fault("non-integer balance in partition")),
        };
        if current > MAX_AMOUNT - amount {
            return Err(fault(
                "destination balance overflow; receipt left pending for refund",
            ));
        }
        if let Some(balances) = working_dst.get_mut("balances").and_then(|b| b.as_map_mut()) {
            balances.insert(recipient, Json::Int(current + amount));
        }
        let mut working_src = self.shards[src].clone();
        if let Some(outbox) = working_src.get_mut("xshard_outbox").and_then(|o| o.as_map_mut()) {
            outbox.remove(rid);
        }
        let mut consumed_entry: BTreeMap<String, Json> = BTreeMap::new();
        consumed_entry.insert("receipt".to_string(), stored);
        consumed_entry.insert("outcome".to_string(), Json::Str("settled".to_string()));
        if let Some(consumed) = working_src
            .get_mut("xshard_consumed")
            .and_then(|c| c.as_map_mut())
        {
            consumed.insert(rid.to_string(), Json::Object(consumed_entry));
        }
        self.shards[dst] = working_dst;
        self.shards[src] = working_src;
        Ok(())
    }

    /// `ShardedLedger._verify_receipt`.
    fn verify_receipt(&self, rid: &str, receipt: &Json) -> Result<(usize, usize), ShardFault> {
        if receipt.as_map().is_none()
            || receipt.get("domain").and_then(|d| d.as_str()) != Some(RECEIPT_DOMAIN)
        {
            return Err(fault("malformed cross-shard receipt"));
        }
        if digest(receipt) != rid {
            return Err(fault("receipt body does not match its id (forgery)"));
        }
        let sender = receipt.get("sender").and_then(|v| v.as_str()).unwrap_or("");
        let recipient = receipt
            .get("recipient")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if !is_native(sender) || !is_native(recipient) {
            return Err(fault("receipt parties malformed"));
        }
        let src = receipt.get("src_shard").and_then(|v| v.as_int());
        let dst = receipt.get("dst_shard").and_then(|v| v.as_int());
        if src != Some(self.shard_of(sender)? as i128)
            || dst != Some(self.shard_of(recipient)? as i128)
        {
            return Err(fault("receipt shard binding mismatch"));
        }
        let amount = receipt.get("amount").and_then(|v| v.as_int());
        match amount {
            Some(a) if (1..=MAX_AMOUNT).contains(&a) => {}
            _ => return Err(fault("receipt amount malformed")),
        }
        Ok((src.unwrap() as usize, dst.unwrap() as usize))
    }

    /// True while any receipt is still unsettled (the engine treats a
    /// non-empty outbox at segment end as an internal divergence).
    pub fn has_pending_receipts(&self) -> bool {
        self.shards.iter().any(|s| {
            s.get("xshard_outbox")
                .and_then(|o| o.as_map())
                .map(|m| !m.is_empty())
                .unwrap_or(false)
        })
    }

    /// `ShardedLedger.merged_state`, minus the `xshard_*` bookkeeping
    /// keys (the engine pops them unconditionally; they are intra-block
    /// scratch and never part of a canonical state).
    pub fn merged_state(&self) -> Json {
        let mut out: BTreeMap<String, Json> = BTreeMap::new();
        for key in &self.collections {
            if key == "fee_pool" {
                let total: i128 = self
                    .shards
                    .iter()
                    .map(|s| s.get("fee_pool").and_then(|v| v.as_int()).unwrap_or(0))
                    .sum();
                out.insert(key.clone(), Json::Int(total));
            } else if ACCOUNT_COLLECTIONS.contains(&key.as_str())
                || key == "contracts"
                || key == "keys"
                || EVM_COLLECTIONS.contains(&key.as_str())
            {
                let mut merged: BTreeMap<String, Json> = BTreeMap::new();
                for shard in &self.shards {
                    if let Some(map) = shard.get(key).and_then(|v| v.as_map()) {
                        for (k, v) in map {
                            merged.insert(k.clone(), v.clone());
                        }
                    }
                }
                out.insert(key.clone(), Json::Object(merged));
            } else {
                out.insert(
                    key.clone(),
                    self.shards[0].get(key).cloned().unwrap_or(Json::Null),
                );
            }
        }
        Json::Object(out)
    }
}

/// `ShardedLedger._split_value`, computed for every shard in one pass:
/// returns the per-shard values of one collection (index = shard).
fn split_value_bucketed(
    key: &str,
    value: &Json,
    shard_count: usize,
    memo: &mut std::collections::HashMap<String, usize>,
    evm_memo: &mut std::collections::HashMap<String, usize>,
) -> Result<Vec<Json>, ShardFault> {
    if ACCOUNT_COLLECTIONS.contains(&key) || key == "contracts" || key == "keys" {
        // TX-SLIM v2: the pubkey registry is address-keyed exactly
        // like the account collections (an entry lives on its owner's
        // shard).  It is deliberately NOT added to ACCOUNT_COLLECTIONS
        // itself (mirrors the Python split, where the tuple is shared
        // with the shard store's on-disk partitioning decision).
        let map = value
            .as_map()
            .ok_or_else(|| fault(format!("collection {key} is not an object")))?;
        let mut buckets: Vec<BTreeMap<String, Json>> =
            (0..shard_count).map(|_| BTreeMap::new()).collect();
        for (addr, v) in map {
            let idx = match memo.get(addr) {
                Some(&i) => i,
                None => {
                    let i = partition(addr, shard_count)?;
                    memo.insert(addr.clone(), i);
                    i
                }
            };
            buckets[idx].insert(addr.clone(), v.clone());
        }
        return Ok(buckets.into_iter().map(Json::Object).collect());
    }
    if EVM_COLLECTIONS.contains(&key) {
        let map = value
            .as_map()
            .ok_or_else(|| fault(format!("collection {key} is not an object")))?;
        let mut buckets: Vec<BTreeMap<String, Json>> =
            (0..shard_count).map(|_| BTreeMap::new()).collect();
        for (addr, v) in map {
            let idx = match evm_memo.get(addr) {
                Some(&i) => i,
                None => {
                    let i = partition_evm(addr, shard_count)?;
                    evm_memo.insert(addr.clone(), i);
                    i
                }
            };
            buckets[idx].insert(addr.clone(), v.clone());
        }
        return Ok(buckets.into_iter().map(Json::Object).collect());
    }
    if key == "tx_format" || key == "forte_resources" || key == "ecdsa_mode" {
        // TX-SLIM v2 / Stage 4 / Native ECDSA: the format marker and
        // the genesis-flag predicates are read by apply_tx on EVERY
        // partition, so every shard carries the real value (unlike
        // global data, which lives on shard 0 only).
        return Ok((0..shard_count).map(|_| value.clone()).collect());
    }
    if key == "fee_pool" {
        return Ok((0..shard_count)
            .map(|idx| if idx == 0 { value.clone() } else { Json::Int(0) })
            .collect());
    }
    Ok((0..shard_count)
        .map(|idx| if idx == 0 { value.clone() } else { empty_like(value) })
        .collect())
}

/// `ShardedLedger._empty_like`.
fn empty_like(value: &Json) -> Json {
    match value {
        Json::Object(_) => Json::obj(),
        Json::List(_) => Json::List(Vec::new()),
        // Python: isinstance(True, int) is True, so bools also become 0.
        Json::Int(_) | Json::Bool(_) => Json::Int(0),
        _ => Json::Null,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn partition_vectors_match_python() {
        // Ground truth from fortress.sharding (see task notes).
        let cases = [
            ("fort10000000000000000000000000000000000000000", 2usize, 2usize),
            ("fort1aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", 2, 6),
            ("fort1bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", 3, 3),
            ("fort10123456789abcdef0123456789abcdef01234567", 1, 5),
        ];
        for (addr, p4, p8) in cases {
            assert_eq!(partition(addr, 4).unwrap(), p4, "{addr} mod 4");
            assert_eq!(partition(addr, 8).unwrap(), p8, "{addr} mod 8");
        }
        assert_eq!(partition_evm("0x2222222222222222222222222222222222222222", 4).unwrap(), 0);
        assert!(partition("fort1ZZZ", 4).is_err());
        assert!(!is_native("fort1AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"));
    }
}
