//! Deterministic SHA3-256 Merkle commitments -- port of
//! `fortress/commitments.py`.  NOT zero-knowledge proofs.
//!
//! The Python `cached_leaf` memoisation is a pure performance
//! optimisation and is not reproduced; results are identical.

use sha3::{Digest, Sha3_256};

use crate::canonical::{canonical, Json};
use crate::{hex_decode, hex_encode, BridgeError, Result};

fn hash(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha3_256::new();
    hasher.update(data);
    hasher.finalize().into()
}

fn leaf(value: &Json) -> [u8; 32] {
    let mut data = b"FORTRESS-MERKLE/LEAF/V1\0".to_vec();
    data.extend_from_slice(&canonical(value));
    hash(&data)
}

fn parent(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut data = b"FORTRESS-MERKLE/NODE/V1\0".to_vec();
    data.extend_from_slice(left);
    data.extend_from_slice(right);
    hash(&data)
}

fn reduce(mut level: Vec<[u8; 32]>) -> [u8; 32] {
    while level.len() > 1 {
        if level.len() % 2 == 1 {
            let last = *level.last().unwrap();
            level.push(last);
        }
        level = level
            .chunks_exact(2)
            .map(|pair| parent(&pair[0], &pair[1]))
            .collect();
    }
    level[0]
}

/// `merkle_root_from_leaves`
pub fn merkle_root_from_leaves(level: Vec<[u8; 32]>) -> String {
    if level.is_empty() {
        return hex_encode(&hash(b"FORTRESS-MERKLE/EMPTY/V1\0"));
    }
    hex_encode(&reduce(level))
}

/// `merkle_root`
pub fn merkle_root(items: &[Json]) -> Result<String> {
    if items.len() > 100_000 {
        return Err(BridgeError::new("invalid Merkle inputs"));
    }
    if items.is_empty() {
        return Ok(hex_encode(&hash(b"FORTRESS-MERKLE/EMPTY/V1\0")));
    }
    let level: Vec<[u8; 32]> = items.iter().map(leaf).collect();
    Ok(hex_encode(&reduce(level)))
}

/// `inclusion_proof`
pub fn inclusion_proof(items: &[Json], index: usize) -> Result<Json> {
    if index >= items.len() {
        return Err(BridgeError::new("Merkle index invalid"));
    }
    if items.len() > 100_000 {
        return Err(BridgeError::new("Merkle list too long"));
    }
    let mut level: Vec<[u8; 32]> = items.iter().map(leaf).collect();
    let mut path: Vec<Json> = Vec::new();
    let mut current = index;
    while level.len() > 1 {
        if level.len() % 2 == 1 {
            let last = *level.last().unwrap();
            level.push(last);
        }
        path.push(Json::from(hex_encode(&level[current ^ 1])));
        level = level
            .chunks_exact(2)
            .map(|pair| parent(&pair[0], &pair[1]))
            .collect();
        current /= 2;
    }
    Ok(Json::Object(vec![
        ("index".into(), Json::from(index as u64)),
        ("size".into(), Json::from(items.len() as u64)),
        ("siblings".into(), Json::Array(path)),
    ]))
}

/// `verify_inclusion` -- never raises; any malformation is `false`.
pub fn verify_inclusion(item: &Json, proof: &Json, expected_root: &str) -> bool {
    let pairs = match proof {
        Json::Object(pairs) if pairs.len() == 3 => pairs,
        _ => return false,
    };
    let get = |key: &str| pairs.iter().find(|(k, _)| k == key).map(|(_, v)| v);
    let (index, size, siblings) = match (get("index"), get("size"), get("siblings")) {
        (Some(i), Some(s), Some(sib)) => (i, s, sib),
        _ => return false,
    };
    let (index, size) = match (index, size) {
        (Json::Int(i), Json::Int(s)) if *i >= 0 && *s > *i && *s <= 100_000 => (*i, *s),
        _ => return false,
    };
    let siblings = match siblings {
        Json::Array(items) if items.len() <= 20 => items,
        _ => return false,
    };
    if expected_root.chars().count() != 64 {
        return false;
    }
    let mut h = leaf(item);
    let mut cursor = index;
    let mut width = size;
    for sibling in siblings {
        let sibling_hex = match sibling {
            Json::Str(s) if s.chars().count() == 64 => s,
            _ => return false,
        };
        if width <= 1 {
            return false;
        }
        let sibling_bytes = match hex_decode(sibling_hex) {
            Ok(raw) if raw.len() == 32 => raw,
            _ => return false,
        };
        let mut sibling_arr = [0u8; 32];
        sibling_arr.copy_from_slice(&sibling_bytes);
        // Duplicated last item must be its own hash, not an
        // attacker-supplied sibling.
        if cursor % 2 == 0 && cursor + 1 >= width && sibling_arr != h {
            return false;
        }
        h = if cursor % 2 == 0 {
            parent(&h, &sibling_arr)
        } else {
            parent(&sibling_arr, &h)
        };
        cursor /= 2;
        width = (width + 1) / 2;
    }
    width == 1 && hex_encode(&h) == expected_root
}
