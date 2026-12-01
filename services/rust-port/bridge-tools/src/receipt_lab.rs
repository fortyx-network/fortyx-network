//! Read-only FYX bridge *proof laboratory* -- port of
//! `fortress/bridge_receipt_lab.py`.  No cross-chain mint, lock or
//! release.
//!
//! The Python module calls `fortress.core.verify_chain` (full
//! consensus replay), which is chain code and out of this crate's
//! scope: the predicate is injected, exactly like the Python tests
//! rely on a chain that has already passed replay.  Everything
//! else -- receipt shape, commitment checks, replay scoping -- is
//! reproduced here.

use serde_json::Value as SValue;

use crate::canonical::{canonical, digest, Json};
use crate::commitments::{inclusion_proof, verify_inclusion};
use crate::{BridgeError, Result};

/// Convert a serde_json value into the canonical [`Json`] tree
/// (numbers must be integers, as everywhere in the chain data).
pub fn json_from_serde(value: &SValue) -> Json {
    match value {
        SValue::Null => Json::Null,
        SValue::Bool(b) => Json::Bool(*b),
        SValue::Number(n) => Json::Int(n.as_i64().map(|v| v as i128).unwrap_or(0)),
        SValue::String(s) => Json::from(s.clone()),
        SValue::Array(items) => Json::Array(items.iter().map(json_from_serde).collect()),
        SValue::Object(map) => Json::Object(
            map.iter()
                .map(|(k, v)| (k.clone(), json_from_serde(v)))
                .collect(),
        ),
    }
}

fn obj_get<'a>(value: &'a Json, key: &str) -> Option<&'a Json> {
    match value {
        Json::Object(pairs) => pairs.iter().find(|(k, _)| k == key).map(|(_, v)| v),
        _ => None,
    }
}

fn obj_str(value: &Json, key: &str) -> String {
    match obj_get(value, key) {
        Some(Json::Str(s)) => s.clone(),
        _ => String::new(),
    }
}

fn blocks(chain: &Json) -> Vec<Json> {
    match obj_get(chain, "blocks") {
        Some(Json::Array(items)) => items.clone(),
        _ => Vec::new(),
    }
}

fn valid_destination(destination: &str) -> bool {
    let len = destination.chars().count();
    (1..=64).contains(&len) && destination.is_ascii()
}

/// `proof_for` -- generate a transaction inclusion receipt for a
/// local chain that has passed consensus replay (`verify_chain`
/// injected; see module docs).
pub fn proof_for(
    chain: &Json,
    height: u64,
    index: u64,
    destination: &str,
    verify_chain: &dyn Fn(&Json) -> bool,
) -> Result<Json> {
    if !valid_destination(destination) {
        return Err(BridgeError::new("invalid destination namespace"));
    }
    if !verify_chain(chain) {
        return Err(BridgeError::new("unverified source ledger"));
    }
    let all_blocks = blocks(chain);
    if height < 1 || height as usize > all_blocks.len() {
        return Err(BridgeError::new("invalid height"));
    }
    let block = &all_blocks[(height - 1) as usize];
    let transactions = match obj_get(block, "transactions") {
        Some(Json::Array(items)) => items.clone(),
        _ => Vec::new(),
    };
    if index as usize >= transactions.len() {
        return Err(BridgeError::new("invalid index"));
    }
    let tx = transactions[index as usize].clone();
    let genesis_hash = obj_str(
        obj_get(chain, "genesis").unwrap_or(&Json::Null),
        "hash",
    );
    Ok(Json::Object(vec![
        ("origin_genesis".into(), Json::from(genesis_hash)),
        ("height".into(), Json::from(height)),
        ("block_hash".into(), Json::from(obj_str(block, "hash"))),
        ("tx_root".into(), Json::from(obj_str(block, "tx_root"))),
        ("tx_hash".into(), Json::from(digest(&tx))),
        ("transaction".into(), tx),
        (
            "proof".into(),
            inclusion_proof(&transactions, index as usize)?,
        ),
        ("destination".into(), Json::from(destination)),
        (
            "scope".into(),
            Json::from("VERIFIED-LOCAL-SOURCE-NO-MINT"),
        ),
    ]))
}

/// `verify_receipt` -- returns the replay-scoped unique id.
/// `spent_ids` is the caller's replay ledger (insertion-ordered).
pub fn verify_receipt(
    source_chain: &Json,
    receipt: &Json,
    spent_ids: Option<&mut Vec<String>>,
    verify_chain: &dyn Fn(&Json) -> bool,
) -> Result<String> {
    const KEYS: [&str; 9] = [
        "origin_genesis",
        "height",
        "block_hash",
        "tx_root",
        "tx_hash",
        "transaction",
        "proof",
        "destination",
        "scope",
    ];
    let pairs = match receipt {
        Json::Object(pairs) if pairs.len() == KEYS.len() => pairs,
        _ => return Err(BridgeError::new("malformed bridge lab receipt")),
    };
    if !KEYS
        .iter()
        .all(|k| pairs.iter().any(|(pk, _)| pk.as_str() == *k))
    {
        return Err(BridgeError::new("malformed bridge lab receipt"));
    }
    if obj_str(receipt, "scope") != "VERIFIED-LOCAL-SOURCE-NO-MINT" {
        return Err(BridgeError::new("unsupported receipt scope"));
    }
    let genesis = obj_get(source_chain, "genesis").unwrap_or(&Json::Null);
    if !verify_chain(source_chain) || obj_str(genesis, "hash") != obj_str(receipt, "origin_genesis") {
        return Err(BridgeError::new("untrusted or mismatched source chain"));
    }
    let height = match obj_get(receipt, "height") {
        Some(Json::Int(h)) if *h >= 1 => *h as usize,
        _ => return Err(BridgeError::new("unknown source block")),
    };
    let all_blocks = blocks(source_chain);
    if height > all_blocks.len() {
        return Err(BridgeError::new("unknown source block"));
    }
    let block = &all_blocks[height - 1];
    if obj_str(block, "hash") != obj_str(receipt, "block_hash")
        || obj_str(block, "tx_root") != obj_str(receipt, "tx_root")
    {
        return Err(BridgeError::new("source commitment mismatch"));
    }
    let transaction = obj_get(receipt, "transaction").cloned().unwrap_or(Json::Null);
    let proof = obj_get(receipt, "proof").cloned().unwrap_or(Json::Null);
    if digest(&transaction) != obj_str(receipt, "tx_hash")
        || !verify_inclusion(&transaction, &proof, &obj_str(block, "tx_root"))
    {
        return Err(BridgeError::new("invalid inclusion proof"));
    }
    let in_block = match obj_get(block, "transactions") {
        Some(Json::Array(items)) => items
            .iter()
            .any(|item| canonical(item) == canonical(&transaction)),
        _ => false,
    };
    if !in_block {
        return Err(BridgeError::new("transaction absent from certified block"));
    }
    let destination = obj_str(receipt, "destination");
    if !valid_destination(&destination) {
        return Err(BridgeError::new("invalid destination"));
    }
    let unique_id = digest(&Json::Object(vec![
        ("origin".into(), Json::from(obj_str(receipt, "origin_genesis"))),
        ("destination".into(), Json::from(destination)),
        ("tx".into(), Json::from(obj_str(receipt, "tx_hash"))),
    ]));
    if let Some(spent) = spent_ids {
        if spent.contains(&unique_id) {
            return Err(BridgeError::new("bridge replay detected"));
        }
        spent.push(unique_id.clone());
    }
    Ok(unique_id)
}
