//! EVM sub-ledger `evm_raw_transfer` — port of the `evm_raw_transfer`
//! branch of `fortress/core.py` (`_apply_evm_raw`), together with the
//! pieces of `fortress/evm_rlp.py`, `fortress/evm_signed_lab.py`
//! (`recover_eip1559`) and `fortress/evm_primitives.py` (`parse_data`,
//! `keccak256`) it depends on. Added after stage 1 (which documented
//! this kind as an exclusion); see docs/RUST_CORE_DESIGN_20261117.md
//! section 10 (addendum).
//!
//! Faithfulness notes:
//! - RLP decoding reproduces `evm_rlp._parse` exactly, including every
//!   canonicality fault (single-byte rule, long-form length rules,
//!   depth limit 16, 1024-item list limit, trailing-data rejection).
//! - Integer fields are kept as minimal big-endian byte strings
//!   (`Big`), because Python parses them as unbounded ints (up to 256
//!   bits) and the apply path compares/products them before the
//!   MAX_AMOUNT bounds reject. All comparisons Python performs are
//!   reproduced on the byte representation, so huge values reject in
//!   exactly the same places.
//! - In Python, `core.Reject` subclasses `ValueError`, so the
//!   'EVM envelope must be canonical lowercase hex' Reject raised
//!   inside `_apply_evm_raw`'s try block is caught by its own
//!   `except (SignedLabFault, ValueError)` handler and re-raised as
//!   'EVM signature/encoding rejected'. Every failure in the
//!   parse/recover region therefore surfaces with that single message;
//!   this port emits it directly.
//! - Python additionally verifies the recovered key with OpenSSL
//!   after `_recover`; that step is mathematically implied by a
//!   successful recovery (the recovered key verifies (r, s) over the
//!   same digest by construction), so k256's `recover_from_prehash`
//!   success/failure is equivalent.
//! - The opt-in `FORTRESS_EVM_BACKEND=revm-verify` re-execution layer
//!   is NOT performed here, mirroring the stage-1 treatment of the
//!   opt-in `transfer_verify` hook (design doc section 8.4): parity
//!   is with the default backend ('python'), under which no revm
//!   re-check runs.

use crate::core::{CHAIN_ID, EVM_CONSENSUS_CHAIN_ID, MIN_FEE};
use crate::json::Json;
use crate::policy::MAX_AMOUNT;
use crate::Reject;
use sha3::{Digest, Keccak256};
use std::cmp::Ordering;

const MAX_RLP: usize = 1048576; // STAGE4 PORT (Stage 1 lab patch): EVM raw tx size cap 1 MiB (verifier deployment envelopes ~438-510 KiB).
const SECP256K1_N: [u8; 32] = [
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFE,
    0xBA, 0xAE, 0xDC, 0xE6, 0xAF, 0x48, 0xA0, 0x3B, 0xBF, 0xD2, 0x5E, 0x8C, 0xD0, 0x36, 0x41, 0x41,
];
// (SECP256K1_N - 1) / 2 — Python's `SECP256K1_N // 2` bound for s.
const SECP256K1_N_HALF: [u8; 32] = [
    0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0x5D, 0x57, 0x6E, 0x73, 0x57, 0xA4, 0x50, 0x1D, 0xDF, 0xE9, 0x2F, 0x46, 0x68, 0x1B, 0x20, 0xA0,
];

fn err(msg: &str) -> Reject {
    Reject::new(msg.to_string())
}

pub fn keccak256(data: &[u8]) -> [u8; 32] {
    let digest = Keccak256::digest(data);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

// ---------------------------------------------------------------------------
// Minimal big-endian unsigned integers (empty slice = 0, no leading zero
// bytes — the `_u64` parser below rejects leading zeros, and every value
// constructed here is built minimal). Mirrors Python's unbounded ints
// for the exact operations `_apply_evm_raw` / `parse_eip1559_syntax`
// perform: comparisons, +1, min, *21000, and gas_limit * max_fee.
// ---------------------------------------------------------------------------

type Big = Vec<u8>;

fn big_cmp(a: &[u8], b: &[u8]) -> Ordering {
    a.len().cmp(&b.len()).then_with(|| a.cmp(b))
}

fn big_from_u64(mut v: u64) -> Big {
    if v == 0 {
        return Vec::new();
    }
    let mut out = Vec::new();
    while v > 0 {
        out.push((v & 0xff) as u8);
        v >>= 8;
    }
    out.reverse();
    out
}

fn big_from_i128(v: i128) -> Big {
    // Only called with non-negative state values (balances/nonces).
    debug_assert!(v >= 0);
    big_from_u64(v as u64)
}

/// Some(value) iff the big value fits the protocol bound (<= MAX_AMOUNT),
/// in which case it also fits an i128.
fn big_to_i128_bounded(a: &[u8]) -> Option<i128> {
    let max = big_from_i128(MAX_AMOUNT);
    if big_cmp(a, &max) == Ordering::Greater {
        return None;
    }
    let mut v: i128 = 0;
    for byte in a {
        v = (v << 8) | (*byte as i128);
    }
    Some(v)
}

fn big_add(a: &[u8], b: &[u8]) -> Big {
    let mut out = Vec::with_capacity(a.len().max(b.len()) + 1);
    let mut carry: u32 = 0;
    let mut i = a.len();
    let mut j = b.len();
    while i > 0 || j > 0 || carry > 0 {
        let mut sum = carry;
        if i > 0 {
            i -= 1;
            sum += a[i] as u32;
        }
        if j > 0 {
            j -= 1;
            sum += b[j] as u32;
        }
        out.push((sum & 0xff) as u8);
        carry = sum >> 8;
    }
    out.reverse();
    // Adding two minimal values can only produce a leading zero if both
    // are zero; normalise anyway.
    let first_nonzero = out.iter().position(|&x| x != 0).unwrap_or(out.len());
    out.drain(..first_nonzero);
    out
}

fn big_add_one(a: &[u8]) -> Big {
    big_add(a, &[1])
}

fn big_mul_small(a: &[u8], m: u32) -> Big {
    if a.is_empty() || m == 0 {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(a.len() + 4);
    let mut carry: u64 = 0;
    for i in (0..a.len()).rev() {
        let cur = (a[i] as u64) * (m as u64) + carry;
        out.push((cur & 0xff) as u8);
        carry = cur >> 8;
    }
    while carry > 0 {
        out.push((carry & 0xff) as u8);
        carry >>= 8;
    }
    out.reverse();
    out
}

// Retained for parity with the Python int toolkit (and exercised by
// the tests); the fee schedule made its last production use obsolete.
#[allow(dead_code)]
fn big_mul(a: &[u8], b: &[u8]) -> Big {
    if a.is_empty() || b.is_empty() {
        return Vec::new();
    }
    // Schoolbook with u64 accumulators (at most 32 terms of at most
    // 255*255 per position — far inside u64), then carry-normalise.
    // The product of an la-byte and an lb-byte value is < 256^(la+lb),
    // so the leading cell also lands within a byte.
    let mut acc = vec![0u64; a.len() + b.len()];
    for (i, &x) in a.iter().enumerate() {
        for (j, &y) in b.iter().enumerate() {
            acc[i + j + 1] += (x as u64) * (y as u64);
        }
    }
    for k in (1..acc.len()).rev() {
        acc[k - 1] += acc[k] >> 8;
        acc[k] &= 0xff;
    }
    let mut out: Vec<u8> = acc.iter().map(|&v| v as u8).collect();
    let first_nonzero = out.iter().position(|&x| x != 0).unwrap_or(out.len());
    out.drain(..first_nonzero);
    out
}

fn big_pad32(a: &[u8]) -> Option<[u8; 32]> {
    if a.len() > 32 {
        return None;
    }
    let mut out = [0u8; 32];
    out[32 - a.len()..].copy_from_slice(a);
    Some(out)
}

// ---------------------------------------------------------------------------
// RLP — port of `fortress/evm_rlp.py` (`decode`, `_parse`, `encode`).
// Every fault is the unit type: Python raises RLPFault (a ValueError)
// which `_apply_evm_raw` uniformly re-wraps, so the distinction
// between fault sites is not consensus-visible.
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq)]
enum Rlp {
    Bytes(Vec<u8>),
    List(Vec<Rlp>),
}

#[derive(Debug)]
struct RlpFault;

type R<T> = Result<T, RlpFault>;

fn rlp_decode(payload: &[u8]) -> R<Rlp> {
    if payload.is_empty() || payload.len() > MAX_RLP {
        return Err(RlpFault);
    }
    let (obj, pos) = rlp_parse(payload, 0, 0)?;
    if pos != payload.len() {
        return Err(RlpFault);
    }
    Ok(obj)
}

fn rlp_parse(s: &[u8], p: usize, depth: usize) -> R<(Rlp, usize)> {
    if depth > 16 || p >= s.len() {
        return Err(RlpFault);
    }
    let lead = s[p];
    if lead < 0x80 {
        return Ok((Rlp::Bytes(vec![lead]), p + 1));
    }
    if lead <= 0xb7 {
        let n = (lead - 0x80) as usize;
        let start = p + 1;
        let end = start + n;
        if end > s.len() {
            return Err(RlpFault);
        }
        if n == 1 && s[start] < 0x80 {
            return Err(RlpFault);
        }
        return Ok((Rlp::Bytes(s[start..end].to_vec()), end));
    }
    if lead <= 0xbf {
        let size_n = (lead - 0xb7) as usize;
        let start = p + 1;
        let end = start + size_n;
        if end > s.len() || s[start] == 0 {
            return Err(RlpFault);
        }
        let n = bytes_to_usize(&s[start..end]).ok_or(RlpFault)?;
        if n <= 55 || n > s.len() || end + n > s.len() {
            return Err(RlpFault);
        }
        return Ok((Rlp::Bytes(s[end..end + n].to_vec()), end + n));
    }
    let (start, end) = if lead <= 0xf7 {
        let size = (lead - 0xc0) as usize;
        (p + 1, p + 1 + size)
    } else {
        let size_n = (lead - 0xf7) as usize;
        let start = p + 1;
        let end = start + size_n;
        if end > s.len() || s[start] == 0 {
            return Err(RlpFault);
        }
        let size = bytes_to_usize(&s[start..end]).ok_or(RlpFault)?;
        if size <= 55 || size > s.len() {
            return Err(RlpFault);
        }
        (end, end + size)
    };
    if end > s.len() {
        return Err(RlpFault);
    }
    let mut result = Vec::new();
    let mut cursor = start;
    while cursor < end {
        if result.len() >= 1024 {
            return Err(RlpFault);
        }
        let (child, next) = rlp_parse(s, cursor, depth + 1)?;
        if next > end {
            return Err(RlpFault);
        }
        cursor = next;
        result.push(child);
    }
    Ok((Rlp::List(result), end))
}

fn bytes_to_usize(bytes: &[u8]) -> Option<usize> {
    let mut v: usize = 0;
    for &b in bytes {
        v = v.checked_mul(256)?.checked_add(b as usize)?;
    }
    Some(v)
}

fn rlp_encode(item: &Rlp) -> Vec<u8> {
    match item {
        Rlp::Bytes(data) => {
            if data.len() == 1 && data[0] < 0x80 {
                return data.clone();
            }
            let mut out = rlp_prefix(data.len(), 0x80, 0xb7);
            out.extend_from_slice(data);
            out
        }
        Rlp::List(items) => {
            let mut payload = Vec::new();
            for item in items {
                payload.extend_from_slice(&rlp_encode(item));
            }
            let mut out = rlp_prefix(payload.len(), 0xc0, 0xf7);
            out.extend_from_slice(&payload);
            out
        }
    }
}

fn rlp_prefix(n: usize, short: u8, long: u8) -> Vec<u8> {
    if n <= 55 {
        return vec![short + (n as u8)];
    }
    let lb = big_from_u64(n as u64);
    let mut out = vec![long + (lb.len() as u8)];
    out.extend_from_slice(&lb);
    out
}

// ---------------------------------------------------------------------------
// EIP-1559 syntax + sender recovery — port of
// `evm_rlp.parse_eip1559_syntax` and `evm_signed_lab.recover_eip1559`.
// ---------------------------------------------------------------------------

struct Eip1559 {
    chain_id: Big,
    nonce: Big,
    tip: Big,
    cap: Big,
    gas: Big,
    to: Option<[u8; 20]>,
    value: Big,
    data: Vec<u8>,
    access_count: usize,
    y_parity: u8,
    r: Big,
    s: Big,
    // The first nine decoded fields, kept for the signing-hash preimage
    // (Python re-encodes `fields[:9]`; canonical RLP makes the
    // re-encoding byte-identical to the original slice).
    signing_fields: Vec<Rlp>,
}

/// `evm_rlp._u64`: bytes of length <= 32, no leading zero byte.
fn u64_field(item: &Rlp) -> R<Big> {
    match item {
        Rlp::Bytes(v) => {
            if v.len() > 32 || (!v.is_empty() && v[0] == 0) {
                return Err(RlpFault);
            }
            Ok(v.clone())
        }
        Rlp::List(_) => Err(RlpFault),
    }
}

fn parse_eip1559_syntax(raw: &[u8]) -> R<Eip1559> {
    if raw.is_empty() || raw[0] != 0x02 || raw.len() > MAX_RLP {
        return Err(RlpFault);
    }
    let fields = match rlp_decode(&raw[1..])? {
        Rlp::List(items) => items,
        Rlp::Bytes(_) => return Err(RlpFault),
    };
    if fields.len() != 12 {
        return Err(RlpFault);
    }
    let (chain, nonce, tip, cap, gas, to, value, data, access, y_parity, r, s) = (
        &fields[0], &fields[1], &fields[2], &fields[3], &fields[4], &fields[5], &fields[6],
        &fields[7], &fields[8], &fields[9], &fields[10], &fields[11],
    );
    let to_bytes: &[u8] = match to {
        Rlp::Bytes(v) if v.len() == 0 || v.len() == 20 => v,
        _ => return Err(RlpFault),
    };
    let data_bytes: &[u8] = match data {
        Rlp::Bytes(v) if v.len() <= 65536 => v,
        _ => return Err(RlpFault),
    };
    let access_items: &[Rlp] = match access {
        Rlp::List(items) if items.len() <= 256 => items,
        _ => return Err(RlpFault),
    };
    for entry in access_items {
        let pair = match entry {
            Rlp::List(items) if items.len() == 2 => items,
            _ => return Err(RlpFault),
        };
        match &pair[0] {
            Rlp::Bytes(v) if v.len() == 20 => {}
            _ => return Err(RlpFault),
        }
        let slots = match &pair[1] {
            Rlp::List(items) if items.len() <= 1024 => items,
            _ => return Err(RlpFault),
        };
        for slot in slots {
            match slot {
                Rlp::Bytes(v) if v.len() == 32 => {}
                _ => return Err(RlpFault),
            }
        }
    }
    let parsed = Eip1559 {
        chain_id: u64_field(chain)?,
        nonce: u64_field(nonce)?,
        tip: u64_field(tip)?,
        cap: u64_field(cap)?,
        gas: u64_field(gas)?,
        to: if to_bytes.is_empty() {
            None
        } else {
            let mut addr = [0u8; 20];
            addr.copy_from_slice(to_bytes);
            Some(addr)
        },
        value: u64_field(value)?,
        data: data_bytes.to_vec(),
        access_count: access_items.len(),
        y_parity: match u64_field(y_parity)?.as_slice() {
            [] => 0,
            [1] => 1,
            _ => return Err(RlpFault),
        },
        r: u64_field(r)?,
        s: u64_field(s)?,
        signing_fields: fields[..9].to_vec(),
    };
    // Shape checks (Python evaluates all `_u64` fields first, then this
    // combined condition — fault order is not observable, all faults
    // surface as the same Reject).
    if big_cmp(&parsed.r, &[1]) == Ordering::Less
        || big_cmp(&parsed.r, &SECP256K1_N) != Ordering::Less
        || big_cmp(&parsed.s, &[1]) == Ordering::Less
        || big_cmp(&parsed.s, &SECP256K1_N_HALF) == Ordering::Greater
        || parsed.gas.is_empty()
        || big_cmp(&parsed.tip, &parsed.cap) == Ordering::Greater
    {
        return Err(RlpFault);
    }
    Ok(parsed)
}

struct Recovered {
    from: String,
    parsed: Eip1559,
}

fn recover_eip1559(raw: &[u8], expected_chain_id: i128) -> R<Recovered> {
    let parsed = parse_eip1559_syntax(raw)?;
    if big_cmp(&parsed.chain_id, &big_from_i128(expected_chain_id)) != Ordering::Equal {
        return Err(RlpFault);
    }
    let mut preimage = vec![0x02u8];
    preimage.extend_from_slice(&rlp_encode(&Rlp::List(parsed.signing_fields.clone())));
    let signing_hash = keccak256(&preimage);
    let r32 = big_pad32(&parsed.r).ok_or(RlpFault)?;
    let s32 = big_pad32(&parsed.s).ok_or(RlpFault)?;
    let signature = k256::ecdsa::Signature::from_scalars(r32, s32).map_err(|_| RlpFault)?;
    let recid = k256::ecdsa::RecoveryId::new(parsed.y_parity == 1, false);
    let key = k256::ecdsa::VerifyingKey::recover_from_prehash(&signing_hash, &signature, recid)
        .map_err(|_| RlpFault)?;
    let point = key.to_encoded_point(false);
    let point_bytes = point.as_bytes();
    if point_bytes.len() != 65 || point_bytes[0] != 0x04 {
        return Err(RlpFault);
    }
    let digest = keccak256(&point_bytes[1..]);
    let from = format!("0x{}", hex::encode(&digest[12..]));
    Ok(Recovered { from, parsed })
}

// ---------------------------------------------------------------------------
// `evm_primitives.parse_data` (hex envelope decoding).
// ---------------------------------------------------------------------------

/// Returns None exactly where Python's parse_data raises ValueError.
fn parse_data(value: &Json) -> Option<Vec<u8>> {
    let text = value.as_str()?;
    let body = text.strip_prefix("0x")?;
    if body.len() % 2 != 0 || body.len() > MAX_RLP * 2 {
        return None;
    }
    if !body.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    hex::decode(body).ok()
}

// ---------------------------------------------------------------------------
// The FORTYX fee schedule (owner spec 2026-12-01). EVM gas accounting and
// the FYX fee actually charged are decoupled: gas limits, gas consumption
// and execution semantics stay exactly Ethereum's, and only the
// conversion from (gas_used, effective_price) to a charged FYX amount is
// chain policy. The conversion lives here, in one function, so that the
// charge itself, the balance checks, the up-front bound and the
// receipts all read the same number.
//
//   legacy = gas_used * effective_price        (the legacy Ethereum form)
//   fee    = max(MIN_FEE, min(ceil(legacy / EVM_FEE_DIVISOR), legacy))
//
// EVM_FEE_DIVISOR = 21_000 * 2: at the reference price 2 (the price
// eth_gasPrice quotes), 21_000 gas of work costs exactly MIN_FEE
// (1 FYX) — the native transfer fee. The fee grows linearly with gas
// used and with the price the sender chose, never exceeds the legacy
// amount (for legacy >= 1), and is never zero: the MIN_FEE floor takes
// precedence in the degenerate legacy == 0 corner, where a zero fee is
// prohibited. All arithmetic is saturating u128; an absurd (gas,
// price) pair yields an absurd fee that no balance can cover, and the
// callers' protocol-bounds checks reject it exactly as before.
// ---------------------------------------------------------------------------

pub const EVM_FEE_DIVISOR: u128 = 42_000;

/// The FYX fee charged for `gas_used` gas at `effective_price`.
pub fn evm_fee_fyx(gas_used: u64, effective_price: u128) -> u128 {
    let legacy = (gas_used as u128).saturating_mul(effective_price);
    let scaled = legacy / EVM_FEE_DIVISOR + u128::from(legacy % EVM_FEE_DIVISOR != 0);
    scaled.min(legacy).max(MIN_FEE as u128)
}

/// The most `evm_fee_fyx` can charge a transaction with this gas limit
/// and fee cap. The schedule is monotone non-decreasing in both
/// arguments and the effective price never exceeds the cap, so
/// evaluating it at (gas_limit, max_fee) bounds every execution.
pub fn evm_fee_bound_fyx(gas_limit: u64, max_fee: u128) -> u128 {
    evm_fee_fyx(gas_limit, max_fee)
}

/// Activation height for the fee schedule (deployment-gated rollout,
/// the `starkx::STARKX_ACTIVATION_HEIGHT` pattern). Compile-time on
/// purpose: it is a consensus parameter, and a per-node env/config
/// value could diverge between validators and fork the chain at the
/// activation block. `None` applies the schedule at every height (the
/// configuration the schedule was developed and measured in). With
/// `Some(h)`, blocks below `h` charge the legacy fee (gas × price,
/// with the legacy up-front bound), reproducing the pre-schedule
/// code exactly, so replay of pre-activation history stays
/// byte-identical; blocks at or above `h` charge the schedule. The
/// value is set per deployment build and recorded in the deployment
/// report. (This tree carries Some(171): the resident-chain rollout
/// of 2026-12-01, set at tip 121 + 50.)
pub const EVM_FEE_ACTIVATION_HEIGHT: Option<i128> = Some(171);

/// The pre-schedule fee: the legacy Ethereum form, gas × price.
fn evm_fee_legacy(gas: u64, price: u128) -> u128 {
    (gas as u128).saturating_mul(price)
}

fn fee_with_activation(activation: Option<i128>, height: i128, gas: u64, price: u128) -> u128 {
    match activation {
        Some(h) if height < h => evm_fee_legacy(gas, price),
        _ => evm_fee_fyx(gas, price),
    }
}

fn bound_with_activation(
    activation: Option<i128>,
    height: i128,
    gas_limit: u64,
    max_fee: u128,
) -> u128 {
    match activation {
        Some(h) if height < h => evm_fee_legacy(gas_limit, max_fee),
        _ => evm_fee_bound_fyx(gas_limit, max_fee),
    }
}

/// The FYX fee charged for a transaction applied in block `height`:
/// the legacy amount below the activation height (when a deployment
/// build sets one), the schedule at or above it.
pub fn evm_fee_fyx_at(height: i128, gas_used: u64, effective_price: u128) -> u128 {
    fee_with_activation(EVM_FEE_ACTIVATION_HEIGHT, height, gas_used, effective_price)
}

/// The up-front bound companion to `evm_fee_fyx_at`, same gating.
pub fn evm_fee_bound_fyx_at(height: i128, gas_limit: u64, max_fee: u128) -> u128 {
    bound_with_activation(EVM_FEE_ACTIVATION_HEIGHT, height, gas_limit, max_fee)
}

fn big_to_u64_saturating(a: &[u8]) -> u64 {
    let mut v: u64 = 0;
    for byte in a {
        v = v.saturating_mul(256).saturating_add(*byte as u64);
    }
    v
}

fn big_to_u128_saturating(a: &[u8]) -> u128 {
    let mut v: u128 = 0;
    for byte in a {
        v = v.saturating_mul(256).saturating_add(*byte as u128);
    }
    v
}

// ---------------------------------------------------------------------------
// `_apply_evm_raw`.
// ---------------------------------------------------------------------------

fn evm_map_get(state: &Json, field: &str, key: &str) -> i128 {
    state
        .get(field)
        .and_then(|m| m.get(key))
        .and_then(|v| v.as_int())
        .unwrap_or(0)
}

fn set_in_map(state: &mut Json, field: &str, key: &str, value: Json) {
    if state.get(field).is_none() {
        if let Some(map) = state.as_map_mut() {
            map.insert(field.to_string(), Json::obj());
        }
    }
    if let Some(map) = state.get_mut(field).and_then(|v| v.as_map_mut()) {
        map.insert(key.to_string(), value);
    }
}

pub fn apply_evm_raw(state: &mut Json, tx: &Json, block_height: i128) -> Result<(), Reject> {
    if !tx.key_set_eq(&["chain_id", "kind", "raw"])
        || tx.get("chain_id").and_then(|v| v.as_str()) != Some(CHAIN_ID)
        || tx.get("kind").and_then(|v| v.as_str()) != Some("evm_raw_transfer")
    {
        return Err(err("malformed EVM consensus envelope"));
    }
    // Python: Reject subclasses ValueError, so every failure inside
    // this region — parse_data faults, the canonical-hex check, RLP
    // faults, chain-id mismatch, recovery faults — surfaces as
    // 'EVM signature/encoding rejected'. See the module docstring.
    let raw_text = tx.get("raw").and_then(|v| v.as_str()).unwrap_or("");
    let raw = match tx.get("raw").and_then(parse_data) {
        Some(bytes) if !bytes.is_empty() && raw_text == format!("0x{}", hex::encode(&bytes)) => {
            bytes
        }
        _ => return Err(err("EVM signature/encoding rejected")),
    };
    let verified = match recover_eip1559(&raw, EVM_CONSENSUS_CHAIN_ID) {
        Ok(v) => v,
        Err(_) => return Err(err("EVM signature/encoding rejected")),
    };
    let parsed = &verified.parsed;
    if parsed.to.is_none() || !parsed.data.is_empty() || parsed.access_count > 0 {
        return Err(err("only simple EIP-1559 transfers accepted in native devnet"));
    }
    let sender = verified.from.clone();
    let recipient = format!("0x{}", hex::encode(parsed.to.unwrap()));
    const ZERO: &str = "0x0000000000000000000000000000000000000000";
    if sender == ZERO || recipient == ZERO {
        return Err(err("zero address transfer forbidden in research subledger"));
    }
    if big_cmp(&parsed.gas, &big_from_u64(21000)) == Ordering::Less || parsed.cap.is_empty() {
        return Err(err("EVM intrinsic gas/fee cap invalid"));
    }
    // price = min(max_fee_per_gas, 1 + max_priority_fee_per_gas)
    let one_plus_tip = big_add_one(&parsed.tip);
    let price = if big_cmp(&parsed.cap, &one_plus_tip) == Ordering::Less {
        parsed.cap.clone()
    } else {
        one_plus_tip
    };
    // The legacy Ethereum-form amount (price * 21_000) is retained as
    // the protocol-bounds reference: an abnormal amount or price still
    // rejects here exactly as before. The fee actually charged is the
    // fee schedule's (`evm_fee_fyx`), never the legacy amount.
    let gas_fee = big_mul_small(&price, 21000);
    let amount = &parsed.value;
    let amount_plus_fee = big_add(amount, &gas_fee);
    let max_big = big_from_i128(MAX_AMOUNT);
    if big_cmp(amount, &max_big) == Ordering::Greater
        || big_cmp(&gas_fee, &max_big) == Ordering::Greater
        || big_cmp(&amount_plus_fee, &max_big) == Ordering::Greater
    {
        return Err(err("EVM amount/fee exceeds protocol bounds"));
    }
    let amount_i = big_to_i128_bounded(amount).unwrap();
    let gas_fee_i = big_to_i128_bounded(&gas_fee).unwrap();
    // gas_fee = price * 21_000 exactly, so the division recovers the
    // effective price; the bounds check above bounds it far inside u128.
    let fee_i = evm_fee_fyx_at(block_height, 21_000, (gas_fee_i / 21_000) as u128) as i128;
    let state_nonce = evm_map_get(state, "evm_nonces", &sender);
    if big_cmp(&parsed.nonce, &big_from_i128(state_nonce)) != Ordering::Equal {
        return Err(err("EVM nonce mismatch/replay"));
    }
    let before = evm_map_get(state, "evm_balances", &sender);
    if before < amount_i + fee_i {
        return Err(err("insufficient EVM subledger funds"));
    }
    // Rule v2 (Ethereum/revm semantics, fee-schedule form): the sender
    // must cover the MAXIMUM up-front cost value + the schedule's fee
    // bound at (gas_limit, max_fee_per_gas).
    let fee_bound = evm_fee_bound_fyx_at(
        block_height,
        big_to_u64_saturating(&parsed.gas),
        big_to_u128_saturating(&parsed.cap),
    );
    if (amount_i as u128).saturating_add(fee_bound) > before as u128 {
        return Err(err(
            "insufficient EVM subledger funds for up-front gas_limit*max_fee (rule v2)",
        ));
    }
    if sender != recipient && evm_map_get(state, "evm_balances", &recipient) > MAX_AMOUNT - amount_i
    {
        return Err(err("EVM balance overflow"));
    }
    let fee_pool = state.get("fee_pool").and_then(|v| v.as_int()).unwrap_or(0);
    if fee_pool > MAX_AMOUNT - fee_i {
        return Err(err("fee pool overflow"));
    }
    // Transactional, deterministic mutation AFTER all validation —
    // identical assignment order to Python, including creating a zero
    // entry for a first-time recipient of a zero-value transfer.
    let sender_after = if sender == recipient {
        before - fee_i
    } else {
        before - amount_i - fee_i
    };
    set_in_map(state, "evm_balances", &sender, Json::Int(sender_after));
    if sender != recipient {
        let recipient_after = evm_map_get(state, "evm_balances", &recipient) + amount_i;
        set_in_map(state, "evm_balances", &recipient, Json::Int(recipient_after));
    }
    set_in_map(state, "evm_nonces", &sender, Json::Int(state_nonce + 1));
    if let Some(map) = state.as_map_mut() {
        map.insert("fee_pool".into(), Json::Int(fee_pool + fee_i));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keccak_known_answers() {
        assert_eq!(
            hex::encode(keccak256(b"")),
            "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
        );
        assert_eq!(
            hex::encode(keccak256(b"abc")),
            "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"
        );
    }

    #[test]
    fn rlp_round_trip_and_canonicality() {
        // encode(decode(x)) == x for a canonical typed-tx-shaped payload.
        let item = Rlp::List(vec![
            Rlp::Bytes(vec![0x82, 0x01]),
            Rlp::Bytes(vec![]),
            Rlp::Bytes(vec![0x64]),
            Rlp::List(vec![Rlp::Bytes(vec![0xaa; 20]), Rlp::List(vec![])]),
        ]);
        let encoded = rlp_encode(&item);
        let (decoded, pos) = rlp_parse(&encoded, 0, 0).unwrap();
        assert_eq!(pos, encoded.len());
        assert_eq!(decoded, item);
        // Non-canonical single byte: 0x81 0x00 must fault.
        assert!(rlp_parse(&[0x81, 0x00], 0, 0).is_err());
        // Long form for a short string must fault.
        assert!(rlp_parse(&[0xb8, 0x01, 0x61], 0, 0).is_err());
        // Trailing data must fault at the decode level.
        assert!(rlp_decode(&[0x61, 0x61]).is_err());
    }

    #[test]
    fn evm_fee_schedule() {
        // Reference point: 21,000 gas at the quoted price 2 costs
        // exactly the native MIN_FEE (1 FYX).
        assert_eq!(evm_fee_fyx(21_000, 2), 1);
        assert_eq!(evm_fee_fyx(21_000, 1), 1);
        // Zero price / zero gas: the MIN_FEE floor forbids a zero fee.
        assert_eq!(evm_fee_fyx(21_000, 0), 1);
        assert_eq!(evm_fee_fyx(0, 0), 1);
        assert_eq!(evm_fee_fyx(0, 7), 1);
        // Exactly 21,000 gas at higher prices scales from the floor.
        assert_eq!(evm_fee_fyx(21_000, 4), 2);
        assert_eq!(evm_fee_fyx(21_000, 100), 50);
        // Contract-scale gas at the reference price: ceil(gas*2/42_000).
        assert_eq!(evm_fee_fyx(42_000, 2), 2);
        assert_eq!(evm_fee_fyx(100_000, 2), 5);
        assert_eq!(evm_fee_fyx(207_291, 2), 10);
        assert_eq!(evm_fee_fyx(1_000_000, 2), 48);
        // Invariants over the boundary grid: never zero, never above
        // the legacy amount (whenever legacy >= 1 and unsaturated),
        // monotone non-decreasing in both arguments, no overflow.
        let gases = [0u64, 1, 20_999, 21_000, 21_001, 100_000, 1_000_000, u64::MAX];
        let prices = [0u128, 1, 2, 3, 1_000, 1_000_000, u128::MAX];
        for gas in gases {
            for price in prices {
                let fee = evm_fee_fyx(gas, price);
                assert!(fee >= 1, "gas={gas} price={price}");
                let legacy = (gas as u128).saturating_mul(price);
                if (1..u128::MAX).contains(&legacy) {
                    assert!(fee <= legacy, "gas={gas} price={price} fee={fee} legacy={legacy}");
                }
            }
        }
        for price in prices {
            let mut prev = 0u128;
            for gas in gases {
                let fee = evm_fee_fyx(gas, price);
                assert!(fee >= prev, "gas monotone: price={price} gas={gas}");
                prev = fee;
            }
        }
        // The up-front bound is the same function at the limits.
        assert_eq!(evm_fee_bound_fyx(21_000, 2), evm_fee_fyx(21_000, 2));
        assert!(evm_fee_bound_fyx(1_000_000, 2) >= evm_fee_fyx(999_999, 2));
        assert!(evm_fee_bound_fyx(100_000, 3) >= evm_fee_fyx(100_000, 2));
    }

    #[test]
    fn evm_fee_activation_dispatch() {
        // No activation configured: the schedule applies at every
        // height (the lab-verified configuration).
        assert_eq!(fee_with_activation(None, 1, 21_000, 2), 1);
        assert_eq!(fee_with_activation(None, 1_000_000, 21_000, 2), 1);
        assert_eq!(bound_with_activation(None, 1, 1_000_000, 2), 48);
        // Activation at 100: strictly below it the legacy form is
        // charged (byte-identical replay of pre-schedule history);
        // at and above it the schedule applies.
        let act = Some(100);
        assert_eq!(fee_with_activation(act, 1, 21_000, 2), 42_000);
        assert_eq!(fee_with_activation(act, 99, 21_000, 2), 42_000);
        assert_eq!(fee_with_activation(act, 100, 21_000, 2), 1);
        assert_eq!(fee_with_activation(act, 101, 21_000, 2), 1);
        assert_eq!(fee_with_activation(act, 99, 207_291, 2), 414_582);
        assert_eq!(fee_with_activation(act, 100, 207_291, 2), 10);
        // The up-front bound follows the same gating.
        assert_eq!(bound_with_activation(act, 99, 1_000_000, 2), 2_000_000);
        assert_eq!(bound_with_activation(act, 100, 1_000_000, 2), 48);
        // The public entry points read the tree's constant, in
        // whichever configuration the current build carries.
        match EVM_FEE_ACTIVATION_HEIGHT {
            None => {
                assert_eq!(evm_fee_fyx_at(1, 21_000, 2), evm_fee_fyx(21_000, 2));
                assert_eq!(evm_fee_bound_fyx_at(1, 21_000, 2), evm_fee_bound_fyx(21_000, 2));
            }
            Some(h) => {
                assert_eq!(evm_fee_fyx_at(h, 21_000, 2), evm_fee_fyx(21_000, 2));
                assert_eq!(evm_fee_bound_fyx_at(h, 21_000, 2), evm_fee_bound_fyx(21_000, 2));
                if h > 1 {
                    assert_eq!(evm_fee_fyx_at(h - 1, 21_000, 2), 42_000);
                }
            }
        }
    }

    #[test]
    fn big_arithmetic() {
        assert_eq!(big_cmp(&[1, 0], &[0xff]), Ordering::Greater);
        assert_eq!(big_add(&[0xff], &[1]), vec![1, 0]);
        assert_eq!(big_add_one(&[]), vec![1]);
        assert_eq!(big_mul_small(&[2], 21000), big_from_u64(42000));
        assert_eq!(big_mul(&[0xff], &[0xff]), vec![0xfe, 0x01]);
        assert_eq!(big_mul(&big_from_u64(1_000_000), &big_from_u64(3)), big_from_u64(3_000_000));
    }
}
