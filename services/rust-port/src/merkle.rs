//! Merkle inclusion proofs — port of `fortress/commitments.py`.
//! (Root computation itself is shared with `fortress_core::merkle`.)

use fortress_core::json::{sha3_256, Json};

fn leaf(value: &Json) -> [u8; 32] {
    let mut data = Vec::with_capacity(24 + 256);
    data.extend_from_slice(b"FORTRESS-MERKLE/LEAF/V1\0");
    data.extend_from_slice(&value.canonical());
    sha3_256(&data)
}

fn parent(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut data = Vec::with_capacity(24 + 64);
    data.extend_from_slice(b"FORTRESS-MERKLE/NODE/V1\0");
    data.extend_from_slice(left);
    data.extend_from_slice(right);
    sha3_256(&data)
}

/// `inclusion_proof(items, index)` — Err mirrors Python's ValueError cases.
pub fn inclusion_proof(items: &[Json], index: i128) -> Result<Json, String> {
    if index < 0 || index >= items.len() as i128 {
        return Err("Merkle index invalid".to_string());
    }
    if items.len() > 100_000 {
        return Err("Merkle list too long".to_string());
    }
    let mut level: Vec<[u8; 32]> = items.iter().map(leaf).collect();
    let mut path: Vec<Json> = Vec::new();
    let mut current = index as usize;
    while level.len() > 1 {
        if level.len() % 2 == 1 {
            let last = *level.last().unwrap();
            level.push(last);
        }
        path.push(Json::Str(hex::encode(level[current ^ 1])));
        let mut next = Vec::with_capacity(level.len() / 2);
        for i in (0..level.len()).step_by(2) {
            next.push(parent(&level[i], &level[i + 1]));
        }
        level = next;
        current /= 2;
    }
    let mut proof = Json::obj();
    proof.as_map_mut().unwrap().insert("index".into(), Json::Int(index));
    proof.as_map_mut().unwrap().insert("size".into(), Json::Int(items.len() as i128));
    proof.as_map_mut().unwrap().insert("siblings".into(), Json::List(path));
    Ok(proof)
}

/// `verify_inclusion(item, proof, expected_root)` — never raises.
pub fn verify_inclusion(item: &Json, proof: &Json, expected_root: &str) -> bool {
    let map = match proof.as_map() {
        Some(m) => m,
        None => return false,
    };
    if map.len() != 3 || !map.contains_key("index") || !map.contains_key("size") || !map.contains_key("siblings") {
        return false;
    }
    let (index, size) = match (map["index"].as_int(), map["size"].as_int()) {
        (Some(i), Some(s)) => (i, s),
        _ => return false,
    };
    if !(0 <= index && index < size && size <= 100_000) {
        return false;
    }
    let siblings = match map["siblings"].as_list() {
        Some(s) => s,
        None => return false,
    };
    if siblings.len() > 20 || expected_root.len() != 64 {
        return false;
    }
    let mut h = leaf(item);
    let mut cursor = index;
    let mut width = size;
    for sibling in siblings {
        let sibling_hex = match sibling.as_str() {
            Some(s) => s,
            None => return false,
        };
        if width <= 1 || sibling_hex.len() != 64 {
            return false;
        }
        let sibling_bytes = match hex::decode(sibling_hex) {
            Ok(b) if b.len() == 32 => b,
            _ => return false,
        };
        let mut sib = [0u8; 32];
        sib.copy_from_slice(&sibling_bytes);
        if cursor % 2 == 0 && cursor + 1 >= width && sib != h {
            return false;
        }
        h = if cursor % 2 == 0 { parent(&h, &sib) } else { parent(&sib, &h) };
        cursor /= 2;
        width = (width + 1) / 2;
    }
    width == 1 && hex::encode(h) == expected_root
}
