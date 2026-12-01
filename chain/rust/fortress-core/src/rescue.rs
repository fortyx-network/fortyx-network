//! Rescue-Prime (Rp64_256) over the Goldilocks field — byte-exact port of
//! `fortress/rescue.py` (which itself mirrors winter-crypto's Rp64_256, the
//! hash inside the FORTYX STARK pool proofs). Constants come from
//! `rescue_constants.rs`, generated from the same source as the Python ones.

use crate::rescue_constants::{ARK1, ARK2, MDS};

pub const MODULUS: u64 = u64::MAX - (1u64 << 32) + 2; // 2^64 - 2^32 + 1
pub const INV_ALPHA: u64 = 10540996611094048183;
pub const DOM_C: u64 = 0xC0DE_0001;
pub const DOM_N: u64 = 0xC0DE_0002;

pub type Digest = [u64; 4];

fn add(a: u64, b: u64) -> u64 {
    ((a as u128 + b as u128) % MODULUS as u128) as u64
}

fn mul(a: u64, b: u64) -> u64 {
    ((a as u128 * b as u128) % MODULUS as u128) as u64
}

fn pow(base: u64, mut exp: u64) -> u64 {
    let mut result: u64 = 1;
    let mut b = base % MODULUS;
    while exp > 0 {
        if exp & 1 == 1 {
            result = mul(result, b);
        }
        b = mul(b, b);
        exp >>= 1;
    }
    result
}

fn mds(state: &[u64; 12]) -> [u64; 12] {
    let mut out = [0u64; 12];
    for i in 0..12 {
        let mut acc: u64 = 0;
        for j in 0..12 {
            acc = add(acc, mul(MDS[i][j], state[j]));
        }
        out[i] = acc;
    }
    out
}

/// One Rescue-XLIX permutation (7 rounds) on a 12-element state.
pub fn apply_permutation(state: &[u64; 12]) -> [u64; 12] {
    let mut s = *state;
    for x in s.iter_mut() {
        *x %= MODULUS;
    }
    for rnd in 0..7 {
        s = mds(&s.map(|x| pow(x, 7)));
        for i in 0..12 {
            s[i] = add(s[i], ARK1[rnd][i]);
        }
        s = mds(&s.map(|x| pow(x, INV_ALPHA)));
        for i in 0..12 {
            s[i] = add(s[i], ARK2[rnd][i]);
        }
    }
    s
}

/// Rp64_256 sponge hash: state[0] = element count, elements are ADDED into
/// the rate at state[4..12], a permutation runs whenever the rate fills and
/// once more at the end if a partial block remains. Inputs must be field
/// elements (callers validate, exactly as the Python callers do).
pub fn hash_elements(elements: &[u64]) -> Digest {
    let mut state = [0u64; 12];
    state[0] = elements.len() as u64;
    let mut i = 0usize;
    for &e in elements {
        state[4 + i] = add(state[4 + i], e);
        i += 1;
        if i % 8 == 0 {
            state = apply_permutation(&state);
            i = 0;
        }
    }
    if i > 0 {
        state = apply_permutation(&state);
    }
    [state[4], state[5], state[6], state[7]]
}

pub fn merge(left: &Digest, right: &Digest) -> Digest {
    let mut elems = Vec::with_capacity(8);
    elems.extend_from_slice(left);
    elems.extend_from_slice(right);
    hash_elements(&elems)
}

pub fn commitment(sk: u64, r: u64, v: u64) -> Digest {
    hash_elements(&[DOM_C, sk, r, v])
}

pub fn nullifier(sk: u64, leaf_index: u64) -> Digest {
    hash_elements(&[DOM_N, sk, leaf_index])
}

pub fn empty_leaf() -> Digest {
    hash_elements(&[0])
}

pub fn zero_roots(depth: usize) -> Vec<Digest> {
    let mut out = vec![empty_leaf()];
    for _ in 0..depth {
        let last = out[out.len() - 1];
        out.push(merge(&last, &last));
    }
    out
}

/// Encode a 4-element digest as 64 lowercase hex chars (stark_pool.digest_hex).
pub fn digest_hex(digest: &Digest) -> String {
    digest.iter().map(|x| format!("{x:016x}")).collect()
}

/// Decode a 64-hex-char digest (stark_pool.digest_from_hex): every element
/// must be a field element.
pub fn digest_from_hex(text: &str) -> Result<Digest, crate::Reject> {
    let bytes = text.as_bytes();
    if bytes.len() != 64 || !bytes.iter().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()) {
        return Err(crate::Reject::new("malformed stark digest"));
    }
    let mut out = [0u64; 4];
    for i in 0..4 {
        out[i] = u64::from_str_radix(&text[i * 16..(i + 1) * 16], 16)
            .map_err(|_| crate::Reject::new("malformed stark digest"))?;
        if out[i] >= MODULUS {
            return Err(crate::Reject::new("stark digest element out of field range"));
        }
    }
    Ok(out)
}
