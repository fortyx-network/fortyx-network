//! Merkle commitments (`fortress/commitments.py`) and per-shard state
//! roots (`fortress/sharding.py::partition_roots`), byte-identical to the
//! Python construction (the Python fast paths and leaf caches are
//! performance-only and produce identical bytes).

use crate::json::{sha3_256, Json};
use crate::Reject;
use std::collections::BTreeMap;

const LEAF_DOMAIN: &[u8] = b"FORTRESS-MERKLE/LEAF/V1\0";
const NODE_DOMAIN: &[u8] = b"FORTRESS-MERKLE/NODE/V1\0";
const EMPTY_DOMAIN: &[u8] = b"FORTRESS-MERKLE/EMPTY/V1\0";

fn leaf_hash(item: &Json) -> [u8; 32] {
    let mut data = LEAF_DOMAIN.to_vec();
    data.extend_from_slice(&item.canonical());
    sha3_256(&data)
}

fn parent_hash(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut data = NODE_DOMAIN.to_vec();
    data.extend_from_slice(left);
    data.extend_from_slice(right);
    sha3_256(&data)
}

pub fn merkle_root_from_leaves(level: Vec<[u8; 32]>) -> String {
    if level.is_empty() {
        return hex::encode(sha3_256(EMPTY_DOMAIN));
    }
    let mut level = level;
    while level.len() > 1 {
        if level.len() % 2 == 1 {
            level.push(level[level.len() - 1]);
        }
        let mut next = Vec::with_capacity(level.len() / 2);
        for pair in level.chunks_exact(2) {
            next.push(parent_hash(&pair[0], &pair[1]));
        }
        level = next;
    }
    hex::encode(level[0])
}

/// v1.7.8 (fix 5): `merkle_root` from the items' canonical encodings
/// (already computed by the caller).  Leaf = SHA3(LEAF_DOMAIN ||
/// canonical(item)), exactly as `leaf_hash`, so the root is identical.
pub fn merkle_root_canonical(encoded: &[&[u8]]) -> Result<String, Reject> {
    if encoded.len() > 100_000 {
        return Err(Reject::new("invalid Merkle inputs"));
    }
    let leaves: Vec<[u8; 32]> = encoded
        .iter()
        .map(|bytes| {
            use sha3::{Digest, Sha3_256};
            let mut hasher = Sha3_256::new();
            hasher.update(LEAF_DOMAIN);
            hasher.update(bytes);
            hasher.finalize().into()
        })
        .collect();
    Ok(merkle_root_from_leaves(leaves))
}

/// `fortress.commitments.merkle_root`.
pub fn merkle_root(items: &[Json]) -> Result<String, Reject> {
    if items.len() > 100_000 {
        return Err(Reject::new("invalid Merkle inputs"));
    }
    let leaves: Vec<[u8; 32]> = items.iter().map(leaf_hash).collect();
    Ok(merkle_root_from_leaves(leaves))
}

fn partition(address: &str, shard_count: u64) -> usize {
    let digest = sha3_256(address.as_bytes());
    let mut head = [0u8; 8];
    head.copy_from_slice(&digest[..8]);
    (u64::from_be_bytes(head) % shard_count) as usize
}

fn evm_partition(eth_addr: &str, shard_count: u64) -> usize {
    let digest = sha3_256(format!("evm:{eth_addr}").as_bytes());
    let mut head = [0u8; 8];
    head.copy_from_slice(&digest[..8]);
    (u64::from_be_bytes(head) % shard_count) as usize
}

fn get_or<'a>(state: &'a Json, field: &str, key: &str, default: &'a Json) -> &'a Json {
    state
        .get(field)
        .and_then(|m| m.get(key))
        .unwrap_or(default)
}

fn get_int(state: &Json, field: &str, key: &str) -> Json {
    get_or(state, field, key, &Json::Int(0)).clone()
}

fn get_opt(state: &Json, field: &str, key: &str) -> Json {
    state
        .get(field)
        .and_then(|m| m.get(key))
        .cloned()
        .unwrap_or(Json::Null)
}

fn get_or_empty_map(state: &Json, field: &str, key: &str) -> Json {
    state
        .get(field)
        .and_then(|m| m.get(key))
        .cloned()
        .unwrap_or_else(|| Json::Object(BTreeMap::new()))
}

fn get_or_empty_list(state: &Json, field: &str, key: &str) -> Json {
    state
        .get(field)
        .and_then(|m| m.get(key))
        .cloned()
        .unwrap_or_else(|| Json::List(Vec::new()))
}

fn collect_keys(state: &Json, fields: &[&str]) -> Vec<String> {
    let mut set = std::collections::BTreeSet::new();
    for field in fields {
        if let Some(map) = state.get(field).and_then(|v| v.as_map()) {
            for key in map.keys() {
                set.insert(key.clone());
            }
        }
    }
    set.into_iter().collect()
}

fn is_evm_address(text: &str) -> bool {
    let bytes = text.as_bytes();
    bytes.len() == 42
        && text.starts_with("0x")
        && bytes[2..].iter().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

/// `fortress.sharding.partition_roots(state, shard_count=4)`.
pub fn partition_roots(state: &Json, shard_count: u64) -> Result<Vec<String>, Reject> {
    let zero = Json::Int(0);
    let mut buckets: Vec<Vec<Json>> = vec![Vec::new(); shard_count as usize];
    let base_collections = [
        "balances",
        "nonces",
        "policies",
        "agents",
        "agent_spent",
        "last_transfer_height",
        "contracts",
    ];
    let mut all_accounts = collect_keys(state, &base_collections);
    let escrow_collections = [
        "stakes",
        "unbonding",
        "delegations",
        "delegation_unbonding",
        "staking_rewards",
    ];
    for addr in collect_keys(state, &escrow_collections) {
        if !all_accounts.contains(&addr) {
            all_accounts.push(addr);
        }
    }
    // TX-SLIM v2 (design §2.2): the key registry joins the account
    // universe, gated on its presence so v1 roots are byte-identical.
    // (The Python side additionally disables its flat-record leaf
    // fast path for key-carrying records; this port has no such fast
    // path — every record is hashed from its canonical form — so
    // there is nothing to disable here.)
    let keys_present = state.get("keys").is_some();
    if keys_present {
        for addr in collect_keys(state, &["keys"]) {
            if !all_accounts.contains(&addr) {
                all_accounts.push(addr);
            }
        }
    }
    all_accounts.sort();
    let escrow_active = state.get("stakes").is_some() || state.get("unbonding").is_some();
    let registry_present = state.get("registry").is_some();
    for address in &all_accounts {
        let shard = partition(address, shard_count);
        let mut record = BTreeMap::new();
        record.insert("account".into(), Json::Str(address.clone()));
        record.insert("balance".into(), get_int(state, "balances", address));
        record.insert("nonce".into(), get_int(state, "nonces", address));
        record.insert("policy".into(), get_opt(state, "policies", address));
        record.insert("agent".into(), get_opt(state, "agents", address));
        record.insert(
            "agent_spent".into(),
            get_or(state, "agent_spent", address, &zero).clone(),
        );
        record.insert(
            "last_transfer_height".into(),
            get_opt(state, "last_transfer_height", address),
        );
        record.insert("contract".into(), get_opt(state, "contracts", address));
        if keys_present {
            record.insert("key".into(), get_opt(state, "keys", address));
        }
        if escrow_active {
            record.insert("stake".into(), get_int(state, "stakes", address));
            record.insert("unbonding".into(), get_or_empty_list(state, "unbonding", address));
        }
        if registry_present {
            record.insert(
                "delegations".into(),
                get_or_empty_map(state, "delegations", address),
            );
            record.insert(
                "delegation_unbonding".into(),
                get_or_empty_list(state, "delegation_unbonding", address),
            );
            record.insert(
                "claimable_rewards".into(),
                get_int(state, "staking_rewards", address),
            );
        }
        buckets[shard].push(Json::Object(record));
    }
    let evm_flag = state.get("evm_mode").is_some();
    let mut evm_addresses = collect_keys(state, &["evm_balances", "evm_nonces"]);
    evm_addresses.sort();
    for eth_addr in &evm_addresses {
        if !is_evm_address(eth_addr) {
            return Err(Reject::new("malformed EVM subledger address"));
        }
        let dest = evm_partition(eth_addr, shard_count);
        let mut record = BTreeMap::new();
        record.insert("evm_account".into(), Json::Str(eth_addr.clone()));
        record.insert("balance".into(), get_int(state, "evm_balances", eth_addr));
        record.insert("nonce".into(), get_int(state, "evm_nonces", eth_addr));
        // v1.8.0 EVM flag (design D-2): code hash + storage root join the
        // EVM account record only when the state carries `evm_mode`, so
        // flag-off roots are byte-identical to v1.7.x.
        if evm_flag {
            record.insert("code_hash".into(), get_opt(state, "evm_code_hash", eth_addr));
            let slots: Vec<Json> = state
                .get("evm_storage")
                .and_then(|m| m.get(eth_addr))
                .and_then(|m| m.as_map())
                .map(|m| {
                    m.iter()
                        .map(|(k, v)| Json::List(vec![Json::Str(k.clone()), v.clone()]))
                        .collect()
                })
                .unwrap_or_default();
            record.insert("storage_root".into(), Json::Str(merkle_root(&slots)?));
        }
        buckets[dest].push(Json::Object(record));
    }
    let mut roots = Vec::with_capacity(buckets.len());
    for bucket in buckets {
        if bucket.len() > 100_000 {
            return Err(Reject::new("invalid Merkle inputs"));
        }
        let leaves: Vec<[u8; 32]> = bucket.iter().map(leaf_hash).collect();
        roots.push(merkle_root_from_leaves(leaves));
    }
    Ok(roots)
}
