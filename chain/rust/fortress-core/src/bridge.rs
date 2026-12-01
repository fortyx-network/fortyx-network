//! Native↔EVM-subledger bridge — port of `fortress/bridge.py`
//! (research devnet only; threshold-attested mint/release within one
//! chain state).

use crate::bft::min_quorum;
use crate::crypto::verify;
use crate::json::{digest, Json};
use crate::policy::MAX_AMOUNT;
use crate::Reject;
use std::collections::BTreeMap;

pub const DOMAIN_BRIDGE: &[u8] = b"FORTRESS/BRIDGE-ATTEST/V1\0";
pub const MIN_FEE: i128 = 1;

const ZERO_EVM: &str = "0x0000000000000000000000000000000000000000";

/// EIP-55-aware address validation (`evm_primitives.validate_address`):
/// all-lower or all-upper hex accepted as-is; mixed case must match the
/// EIP-55 checksum (legacy Keccak-256).
pub fn validate_evm_address(address: &str) -> bool {
    let bytes = address.as_bytes();
    if bytes.len() != 42 || !address.starts_with("0x") {
        return false;
    }
    let body = &address[2..];
    if !body.bytes().all(|b| b.is_ascii_hexdigit()) {
        return false;
    }
    if body == body.to_lowercase() || body == body.to_uppercase() {
        return true;
    }
    checksum_address(address) == address
}

fn checksum_address(address: &str) -> String {
    use sha3::{Digest, Keccak256};
    let lower = address[2..].to_lowercase();
    let hash = Keccak256::digest(lower.as_bytes());
    let hash_hex = hex::encode(hash);
    let mut out = String::from("0x");
    for (i, c) in lower.chars().enumerate() {
        let nibble = u8::from_str_radix(&hash_hex[i..i + 1], 16).unwrap_or(0);
        if nibble >= 8 {
            out.push(c.to_ascii_uppercase());
        } else {
            out.push(c);
        }
    }
    out
}

/// `bridge.lock_id_for`.
pub fn lock_id_for(genesis_hash: Option<&str>, sender: &str, nonce: i128) -> String {
    let mut obj = BTreeMap::new();
    obj.insert("bridge".into(), Json::Str("lock-v1".to_string()));
    obj.insert(
        "genesis".into(),
        genesis_hash
            .map(|g| Json::Str(g.to_string()))
            .unwrap_or(Json::Null),
    );
    obj.insert("sender".into(), Json::Str(sender.to_string()));
    obj.insert("nonce".into(), Json::Int(nonce));
    digest(&Json::Object(obj))
}

/// `bridge.attestation_message`.
pub fn attestation_message(
    genesis_hash: Option<&str>,
    action: &str,
    lock: &Json,
) -> Result<Vec<u8>, Reject> {
    if action != "mint" && action != "release" {
        return Err(Reject::new("unknown bridge attestation action"));
    }
    let mut obj = BTreeMap::new();
    obj.insert(
        "genesis".into(),
        genesis_hash
            .map(|g| Json::Str(g.to_string()))
            .unwrap_or(Json::Null),
    );
    obj.insert("action".into(), Json::Str(action.to_string()));
    obj.insert(
        "lock_id".into(),
        lock.get("id").cloned().unwrap_or(Json::Null),
    );
    obj.insert(
        "amount".into(),
        lock.get("amount").cloned().unwrap_or(Json::Null),
    );
    obj.insert(
        "owner".into(),
        lock.get("owner").cloned().unwrap_or(Json::Null),
    );
    obj.insert(
        "dest_evm".into(),
        lock.get("dest_evm").cloned().unwrap_or(Json::Null),
    );
    let mut out = DOMAIN_BRIDGE.to_vec();
    out.extend_from_slice(&Json::Object(obj).canonical());
    Ok(out)
}

fn check_attestations(
    state: &Json,
    genesis_hash: Option<&str>,
    action: &str,
    lock: &Json,
    attestations: &Json,
) -> Result<(), Reject> {
    let err = |msg: &str| Reject::new(msg.to_string());
    let mut members = std::collections::BTreeSet::new();
    if let Some(registry) = state.get("registry").and_then(|r| r.as_map()) {
        for v in registry.values() {
            if let (Some(a), Some(p)) = (
                v.get("algorithm").and_then(|x| x.as_str()),
                v.get("public_key").and_then(|x| x.as_str()),
            ) {
                members.insert((a.to_string(), p.to_string()));
            }
        }
    }
    let list = attestations
        .as_list()
        .ok_or_else(|| err("bad bridge attestation list"))?;
    if list.is_empty() || list.len() > members.len() {
        return Err(err("bad bridge attestation list"));
    }
    let message = attestation_message(genesis_hash, action, lock)?;
    let mut seen = std::collections::BTreeSet::new();
    for record in list {
        if !record.key_set_eq(&["algorithm", "public_key", "signature"]) {
            return Err(err("malformed bridge attestation"));
        }
        let member = (
            record.get("algorithm").and_then(|v| v.as_str()).unwrap_or("").to_string(),
            record.get("public_key").and_then(|v| v.as_str()).unwrap_or("").to_string(),
        );
        if !members.contains(&member) || !seen.insert(member.clone()) {
            return Err(err("duplicate or unauthorized bridge attestation"));
        }
        let signature = record
            .get("signature")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if !verify(&member.0, &member.1, &message, signature) {
            return Err(err("invalid bridge attestation signature"));
        }
    }
    if seen.len() < min_quorum(members.len()) {
        return Err(err("bridge attestation threshold not reached"));
    }
    Ok(())
}

fn get_int(state: &Json, field: &str, key: &str) -> i128 {
    state
        .get(field)
        .and_then(|m| m.get(key))
        .and_then(|v| v.as_int())
        .unwrap_or(0)
}

fn set_int(state: &mut Json, field: &str, key: &str, value: i128) {
    if let Some(map) = state.get_mut(field).and_then(|v| v.as_map_mut()) {
        map.insert(key.to_string(), Json::Int(value));
    }
}

fn set_scalar(state: &mut Json, field: &str, value: i128) {
    if let Some(map) = state.as_map_mut() {
        map.insert(field.to_string(), Json::Int(value));
    }
}

/// `bridge.apply_bridge` — draft-swap atomic like the Python original.
/// NOTE: the assignment order in bridge_release (owner credited first,
/// then the sender's balance overwritten from the pre-transaction
/// snapshot) is preserved exactly, including the consequence that a
/// release submitted by the lock owner themself does not credit the
/// payout (and therefore fails core's supply-conservation check at
/// commit) — a faithfully preserved Python behaviour, documented in
/// docs/RUST_CORE_DESIGN_20261117.md.
pub fn apply_bridge(
    state: &mut Json,
    tx: &Json,
    block_height: i128,
    genesis_hash: Option<&str>,
) -> Result<(), Reject> {
    let err = |msg: &str| Reject::new(msg.to_string());
    let registry_empty = state
        .get("registry")
        .and_then(|r| r.as_map())
        .map(|m| m.is_empty())
        .unwrap_or(true);
    if registry_empty {
        return Err(err("bridge requires a fresh FYX genesis (validator registry)"));
    }
    let sender = tx.get("sender").and_then(|v| v.as_str()).unwrap_or("");
    if tx.get("recipient").and_then(|v| v.as_str()) != Some(sender)
        || tx.get("policy").and_then(|p| p.as_map()).is_none()
    {
        return Err(err("bridge transactions require signed self-recipient and policy object"));
    }
    let kind = tx.get("kind").and_then(|v| v.as_str()).unwrap_or("");
    let amount = tx
        .get("amount")
        .and_then(|v| v.as_int())
        .ok_or_else(|| err("invalid bridge amount"))?;
    if !(0..=MAX_AMOUNT).contains(&amount) {
        return Err(err("invalid bridge amount"));
    }
    let balance = get_int(state, "balances", sender);
    let fee_pool = state.get("fee_pool").and_then(|v| v.as_int()).unwrap_or(0);
    if balance < MIN_FEE || fee_pool >= MAX_AMOUNT {
        return Err(err("insufficient bridge fee balance"));
    }
    let policy = tx.get("policy").unwrap().clone();
    let mut draft = state.clone();
    if draft.get("bridge_locks").is_none() {
        if let Some(map) = draft.as_map_mut() {
            map.insert("bridge_locks".into(), Json::obj());
        }
    }

    let get_lock = |draft: &Json| -> Result<Json, Reject> {
        let keys_ok = policy.key_set_eq(&["lock_id"])
            || policy.key_set_eq(&["lock_id", "attestations"]);
        if !keys_ok {
            return Err(err("invalid bridge policy"));
        }
        let lock_id = policy.get("lock_id").and_then(|v| v.as_str()).unwrap_or("");
        draft
            .get("bridge_locks")
            .and_then(|locks| locks.get(lock_id))
            .cloned()
            .ok_or_else(|| err("unknown bridge lock"))
    };

    match kind {
        "bridge_lock" => {
            if !policy.key_set_eq(&["dest_evm"]) {
                return Err(err("bridge_lock requires exactly a dest_evm policy"));
            }
            let dest_raw = policy
                .get("dest_evm")
                .and_then(|v| v.as_str())
                .ok_or_else(|| err("invalid bridge destination EVM address"))?;
            if !validate_evm_address(dest_raw) || dest_raw.to_lowercase() == ZERO_EVM {
                return Err(err("invalid bridge destination EVM address"));
            }
            let dest = dest_raw.to_lowercase();
            if amount <= 0 || balance < amount + MIN_FEE {
                return Err(err("invalid lock amount or insufficient balance"));
            }
            let nonce = tx.get("nonce").and_then(|v| v.as_int()).unwrap_or(0);
            let lock_id = lock_id_for(genesis_hash, sender, nonce);
            if draft
                .get("bridge_locks")
                .and_then(|locks| locks.get(&lock_id))
                .is_some()
            {
                return Err(err("bridge lock id collision"));
            }
            let mut lock = BTreeMap::new();
            lock.insert("id".into(), Json::Str(lock_id.clone()));
            lock.insert("owner".into(), Json::Str(sender.to_string()));
            lock.insert("dest_evm".into(), Json::Str(dest));
            lock.insert("amount".into(), Json::Int(amount));
            lock.insert("status".into(), Json::Str("locked".to_string()));
            lock.insert("height".into(), Json::Int(block_height));
            if let Some(locks) = draft.get_mut("bridge_locks").and_then(|v| v.as_map_mut()) {
                locks.insert(lock_id, Json::Object(lock));
            }
            set_int(&mut draft, "balances", sender, balance - amount - MIN_FEE);
            let escrow = draft
                .get("bridge_escrow")
                .and_then(|v| v.as_int())
                .unwrap_or(0);
            set_scalar(&mut draft, "bridge_escrow", escrow + amount);
        }
        "bridge_mint" | "bridge_burn" | "bridge_release" => {
            let lock = get_lock(&draft)?;
            let lock_id = lock.get("id").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let lock_amount = lock.get("amount").and_then(|v| v.as_int()).unwrap_or(0);
            let status = lock.get("status").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let dest = lock
                .get("dest_evm")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            match kind {
                "bridge_mint" => {
                    if !policy.key_set_eq(&["lock_id", "attestations"]) {
                        return Err(err("bridge_mint requires lock_id and attestations"));
                    }
                    if status != "locked" {
                        return Err(err("bridge lock is not in locked status (replay or wrong order)"));
                    }
                    if amount != lock_amount {
                        return Err(err("bridge mint amount must equal the locked amount"));
                    }
                    check_attestations(
                        &draft,
                        genesis_hash,
                        "mint",
                        &lock,
                        policy.get("attestations").unwrap_or(&Json::Null),
                    )?;
                    if get_int(&draft, "evm_balances", &dest) > MAX_AMOUNT - amount {
                        return Err(err("wrapped balance overflow"));
                    }
                    let current = get_int(&draft, "evm_balances", &dest);
                    set_int(&mut draft, "evm_balances", &dest, current + amount);
                    let wrapped = draft
                        .get("bridge_wrapped")
                        .and_then(|v| v.as_int())
                        .unwrap_or(0);
                    set_scalar(&mut draft, "bridge_wrapped", wrapped + amount);
                    set_lock_status(&mut draft, &lock_id, "minted");
                    set_int(&mut draft, "balances", sender, balance - MIN_FEE);
                }
                "bridge_burn" => {
                    if !policy.key_set_eq(&["lock_id"]) {
                        return Err(err("bridge_burn requires exactly a lock_id policy"));
                    }
                    if lock.get("owner").and_then(|v| v.as_str()) != Some(sender) {
                        return Err(err("only the lock owner may burn its wrapped balance"));
                    }
                    if status != "minted" {
                        return Err(err("bridge lock is not in minted status (replay or wrong order)"));
                    }
                    if amount != lock_amount {
                        return Err(err("bridge burn amount must equal the locked amount"));
                    }
                    if get_int(&draft, "evm_balances", &dest) < amount {
                        return Err(err("insufficient wrapped balance to burn"));
                    }
                    let current = get_int(&draft, "evm_balances", &dest);
                    set_int(&mut draft, "evm_balances", &dest, current - amount);
                    let wrapped = draft
                        .get("bridge_wrapped")
                        .and_then(|v| v.as_int())
                        .unwrap_or(0);
                    set_scalar(&mut draft, "bridge_wrapped", wrapped - amount);
                    set_lock_status(&mut draft, &lock_id, "burned");
                    set_int(&mut draft, "balances", sender, balance - MIN_FEE);
                }
                _ => {
                    // bridge_release
                    if !policy.key_set_eq(&["lock_id", "attestations"]) {
                        return Err(err("bridge_release requires lock_id and attestations"));
                    }
                    if status != "burned" {
                        return Err(err("bridge lock is not in burned status (replay or wrong order)"));
                    }
                    if amount != lock_amount {
                        return Err(err("bridge release amount must equal the locked amount"));
                    }
                    check_attestations(
                        &draft,
                        genesis_hash,
                        "release",
                        &lock,
                        policy.get("attestations").unwrap_or(&Json::Null),
                    )?;
                    let owner = lock
                        .get("owner")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string();
                    if get_int(&draft, "balances", &owner) > MAX_AMOUNT - amount {
                        return Err(err("release balance overflow"));
                    }
                    let escrow = draft
                        .get("bridge_escrow")
                        .and_then(|v| v.as_int())
                        .unwrap_or(0);
                    if escrow < amount {
                        return Err(err("bridge escrow underflow"));
                    }
                    set_scalar(&mut draft, "bridge_escrow", escrow - amount);
                    let owner_balance = get_int(&draft, "balances", &owner);
                    set_int(&mut draft, "balances", &owner, owner_balance + amount);
                    set_lock_status(&mut draft, &lock_id, "released");
                    // Python assigns the sender balance from the pre-tx
                    // snapshot AFTER crediting the owner (see docstring).
                    set_int(&mut draft, "balances", sender, balance - MIN_FEE);
                }
            }
        }
        _ => return Err(err("unknown bridge operation")),
    }
    let draft_fee_pool = draft.get("fee_pool").and_then(|v| v.as_int()).unwrap_or(0);
    set_scalar(&mut draft, "fee_pool", draft_fee_pool + MIN_FEE);
    if draft.get("fee_pool").and_then(|v| v.as_int()).unwrap_or(0) > MAX_AMOUNT {
        return Err(err("bridge fee pool overflow"));
    }
    let nonce = tx.get("nonce").cloned().unwrap_or(Json::Null);
    if let Some(map) = draft.get_mut("nonces").and_then(|v| v.as_map_mut()) {
        map.insert(sender.to_string(), nonce);
    }
    *state = draft;
    Ok(())
}

fn set_lock_status(state: &mut Json, lock_id: &str, status: &str) {
    if let Some(lock) = state
        .get_mut("bridge_locks")
        .and_then(|locks| locks.get_mut(lock_id))
    {
        if let Some(map) = lock.as_map_mut() {
            map.insert("status".into(), Json::Str(status.to_string()));
        }
    }
}
