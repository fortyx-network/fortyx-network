//! Solana leg -- port of `fortress/solana_bridge.py` (deterministic
//! core: base58 constants, PDA derivation, cross-chain messages,
//! account layouts, instruction builders, legacy transaction
//! assembly/parsing).  The JSON-RPC client, the coordinator and the
//! mock RPC are not ported (see the port report).

use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};

use crate::base58::{b58decode_pubkey, b58encode};
use crate::{check_amount, hex32, BridgeError, Result, MAX_AMOUNT};

pub const DEST_CHAIN: &str = "solana-devnet";
pub const SOLANA_CLUSTER: &str = "devnet";

pub const DOMAIN_INTENT: &[u8] = b"FORTYX/SOLANA-BRIDGE/INTENT/V1\0";
pub const MINT_MESSAGE_PREFIX: &[u8] = b"FORTYX/SOL-BRIDGE-MINT/V1"; // 25 bytes
pub const RELEASE_MESSAGE_PREFIX: &[u8] = b"FORTYX/SOL-BRIDGE-RELEASE/V1"; // 28 bytes

pub const SYSTEM_PROGRAM_ID: [u8; 32] = [0u8; 32];
pub const TOKEN_PROGRAM_ID_B58: &str = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA";
pub const ATA_PROGRAM_ID_B58: &str = "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL";
pub const ED25519_PROGRAM_ID_B58: &str = "Ed25519SigVerify111111111111111111111111111";
pub const SYSVAR_INSTRUCTIONS_B58: &str = "Sysvar1nstructions1111111111111111111111111";
pub const SYSVAR_RENT_B58: &str = "SysvarRent111111111111111111111111111111111";

pub const WFYX_DECIMALS: u32 = 0;

pub const CONFIG_DISC: &[u8; 8] = b"WFYXCFG1";
pub const LOCK_DISC: &[u8; 8] = b"WFYXLCK1";
pub const BURN_DISC: &[u8; 8] = b"WFYXBRN1";
pub const MAX_ATTESTERS: usize = 16;
pub const CONFIG_SIZE: usize = 76 + 32 * MAX_ATTESTERS; // 588
pub const LOCK_RECORD_SIZE: usize = 8 + 32 + 8 + 32; // 80
pub const BURN_RECORD_SIZE: usize = 8 + 32 + 8 + 32 + 1 + 64; // 145
pub const MINT_ACCOUNT_SIZE: usize = 82;
pub const TOKEN_ACCOUNT_SIZE: usize = 165;

pub fn token_program_id() -> [u8; 32] {
    b58decode_pubkey(TOKEN_PROGRAM_ID_B58).expect("static program id")
}
pub fn ata_program_id() -> [u8; 32] {
    b58decode_pubkey(ATA_PROGRAM_ID_B58).expect("static program id")
}
pub fn ed25519_program_id() -> [u8; 32] {
    b58decode_pubkey(ED25519_PROGRAM_ID_B58).expect("static program id")
}
pub fn sysvar_instructions_id() -> [u8; 32] {
    b58decode_pubkey(SYSVAR_INSTRUCTIONS_B58).expect("static program id")
}
pub fn sysvar_rent_id() -> [u8; 32] {
    b58decode_pubkey(SYSVAR_RENT_B58).expect("static program id")
}

// ---------------------------------------------------------------------------
// Ed25519 field arithmetic (mod 2^255-19), only what the Python
// `_is_on_curve` needs.  Python uses arbitrary-precision ints; this is a
// small [u64;4] bignum with pseudo-Mersenne reduction.  Every operation
// returns the canonical representative in [0, p).
// ---------------------------------------------------------------------------

const P: [u64; 4] = [
    0xFFFF_FFFF_FFFF_FFED,
    0xFFFF_FFFF_FFFF_FFFF,
    0xFFFF_FFFF_FFFF_FFFF,
    0x7FFF_FFFF_FFFF_FFFF,
];
const EXP_P_MINUS_2: [u64; 4] = [
    0xFFFF_FFFF_FFFF_FFEB,
    0xFFFF_FFFF_FFFF_FFFF,
    0xFFFF_FFFF_FFFF_FFFF,
    0x7FFF_FFFF_FFFF_FFFF,
];
const EXP_P_PLUS_3_DIV_8: [u64; 4] = [
    0xFFFF_FFFF_FFFF_FFFE,
    0xFFFF_FFFF_FFFF_FFFF,
    0xFFFF_FFFF_FFFF_FFFF,
    0x0FFF_FFFF_FFFF_FFFF,
];
const EXP_P_MINUS_1_DIV_4: [u64; 4] = [
    0xFFFF_FFFF_FFFF_FFFB,
    0xFFFF_FFFF_FFFF_FFFF,
    0xFFFF_FFFF_FFFF_FFFF,
    0x1FFF_FFFF_FFFF_FFFF,
];

type Fe = [u64; 4];

fn fe_cmp(a: &Fe, b: &Fe) -> std::cmp::Ordering {
    for i in (0..4).rev() {
        match a[i].cmp(&b[i]) {
            std::cmp::Ordering::Equal => continue,
            other => return other,
        }
    }
    std::cmp::Ordering::Equal
}

fn fe_is_zero(a: &Fe) -> bool {
    *a == [0, 0, 0, 0]
}

fn fe_add_raw(a: &Fe, b: &Fe) -> Fe {
    let mut out = [0u64; 4];
    let mut carry = 0u128;
    for i in 0..4 {
        let t = a[i] as u128 + b[i] as u128 + carry;
        out[i] = t as u64;
        carry = t >> 64;
    }
    debug_assert_eq!(carry, 0, "fe_add overflow (inputs must be < p)");
    out
}

fn fe_sub_raw(a: &Fe, b: &Fe) -> Fe {
    let mut out = [0u64; 4];
    let mut borrow = 0u64;
    for i in 0..4 {
        let (r1, b1) = a[i].overflowing_sub(b[i]);
        let (r2, b2) = r1.overflowing_sub(borrow);
        out[i] = r2;
        borrow = (b1 || b2) as u64;
    }
    debug_assert_eq!(borrow, 0, "fe_sub underflow (requires a >= b)");
    out
}

fn fe_add(a: &Fe, b: &Fe) -> Fe {
    let s = fe_add_raw(a, b);
    if fe_cmp(&s, &P) != std::cmp::Ordering::Less {
        fe_sub_raw(&s, &P)
    } else {
        s
    }
}

fn fe_sub(a: &Fe, b: &Fe) -> Fe {
    if fe_cmp(a, b) != std::cmp::Ordering::Less {
        fe_sub_raw(a, b)
    } else {
        fe_sub_raw(&fe_add_raw(a, &P), b)
    }
}

fn fe_neg(a: &Fe) -> Fe {
    if fe_is_zero(a) {
        *a
    } else {
        fe_sub_raw(&P, a)
    }
}

fn fe_from_u64(n: u64) -> Fe {
    [n, 0, 0, 0]
}

fn fe_mul(a: &Fe, b: &Fe) -> Fe {
    // Schoolbook 4x4 -> 8 limbs.
    let mut prod = [0u64; 8];
    for i in 0..4 {
        let mut carry = 0u128;
        for j in 0..4 {
            let t = a[i] as u128 * b[j] as u128 + prod[i + j] as u128 + carry;
            prod[i + j] = t as u64;
            carry = t >> 64;
        }
        prod[i + 4] += carry as u64;
    }
    fe_reduce512(&prod)
}

fn fe_reduce512(x: &[u64; 8]) -> Fe {
    // Split at bit 255: value = lo + hi * 2^255, and 2^255 == 19 (mod p).
    let lo: [u64; 5] = [x[0], x[1], x[2], x[3] & 0x7FFF_FFFF_FFFF_FFFF, 0];
    let hi: [u64; 4] = [
        (x[3] >> 63) | (x[4] << 1),
        (x[4] >> 63) | (x[5] << 1),
        (x[5] >> 63) | (x[6] << 1),
        (x[6] >> 63) | (x[7] << 1),
    ];
    // t = lo + 19*hi  (< 2^260, kept in 5 limbs)
    let mut t = [0u64; 5];
    let mut carry = 0u128;
    for i in 0..4 {
        let v = hi[i] as u128 * 19 + carry;
        let s = lo[i] as u128 + (v as u64) as u128;
        t[i] = s as u64;
        carry = (v >> 64) + (s >> 64);
    }
    let s = lo[4] as u128 + carry;
    t[4] = s as u64;
    debug_assert_eq!(s >> 64, 0);
    // Fold once more: t = lo2 + hi2 * 2^255 with hi2 < 2^6.
    let hi2 = (t[3] >> 63) | (t[4] << 1);
    let mut out = [0u64; 4];
    let mut c = hi2 as u128 * 19;
    for i in 0..4 {
        let limb = if i == 3 { t[3] & 0x7FFF_FFFF_FFFF_FFFF } else { t[i] };
        let s = limb as u128 + c;
        out[i] = s as u64;
        c = s >> 64;
    }
    debug_assert_eq!(c, 0);
    if fe_cmp(&out, &P) != std::cmp::Ordering::Less {
        out = fe_sub_raw(&out, &P);
    }
    out
}

fn fe_pow(base: &Fe, exp: &Fe) -> Fe {
    let mut result: Fe = [1, 0, 0, 0];
    for i in (0..256).rev() {
        result = fe_mul(&result, &result);
        if (exp[i / 64] >> (i % 64)) & 1 == 1 {
            result = fe_mul(&result, base);
        }
    }
    result
}

fn fe_inv(a: &Fe) -> Fe {
    // Fermat: a^(p-2); note pow(0, p-2, p) == 0 in Python and here.
    fe_pow(a, &EXP_P_MINUS_2)
}

/// The Python `_ED_D` / `_ED_I` constants, recomputed from the curve
/// equation exactly as the Python module does at import time.
fn ed_d() -> Fe {
    let inv = fe_inv(&fe_from_u64(121666));
    fe_neg(&fe_mul(&fe_from_u64(121665), &inv))
}
fn ed_i() -> Fe {
    fe_pow(&fe_from_u64(2), &EXP_P_MINUS_1_DIV_4)
}

/// Port of the Python `_is_on_curve` (curve-equation point check).
fn is_on_curve(point: &[u8]) -> bool {
    if point.len() != 32 {
        return false;
    }
    let mut y: Fe = [0; 4];
    for i in 0..4 {
        y[i] = u64::from_le_bytes(point[i * 8..i * 8 + 8].try_into().unwrap());
    }
    y[3] &= (1u64 << 63) - 1; // strip the sign bit, as Python does
    if fe_cmp(&y, &P) != std::cmp::Ordering::Less {
        return false;
    }
    let d = ed_d();
    let yy = fe_mul(&y, &y);
    let denom = fe_add(&fe_mul(&d, &yy), &fe_from_u64(1));
    let xx = fe_mul(&fe_sub(&yy, &fe_from_u64(1)), &fe_inv(&denom));
    let mut x = fe_pow(&xx, &EXP_P_PLUS_3_DIV_8);
    if fe_mul(&x, &x) != xx {
        x = fe_mul(&x, &ed_i());
    }
    fe_mul(&x, &x) == xx
}

// ---------------------------------------------------------------------------
// PDA derivation
// ---------------------------------------------------------------------------

pub fn find_program_address(seeds: &[&[u8]], program_id: &[u8; 32]) -> Result<([u8; 32], u8)> {
    if seeds.len() > 16 {
        return Err(BridgeError::new("invalid PDA inputs"));
    }
    for seed in seeds {
        if seed.len() > 32 {
            return Err(BridgeError::new("invalid PDA seed"));
        }
    }
    for bump in (0..=255u8).rev() {
        let mut hasher = Sha256::new();
        for seed in seeds {
            hasher.update(seed);
        }
        hasher.update([bump]);
        hasher.update(program_id);
        hasher.update(b"ProgramDerivedAddress");
        let candidate: [u8; 32] = hasher.finalize().into();
        if !is_on_curve(&candidate) {
            return Ok((candidate, bump));
        }
    }
    Err(BridgeError::new("no viable PDA bump"))
}

pub fn associated_token_address(owner: &[u8; 32], mint: &[u8; 32]) -> [u8; 32] {
    find_program_address(
        &[owner.as_slice(), token_program_id().as_slice(), mint.as_slice()],
        &ata_program_id(),
    )
    .expect("ATA derivation cannot fail for valid seeds")
    .0
}

pub fn config_pda(program_id: &[u8; 32]) -> ([u8; 32], u8) {
    find_program_address(&[b"config"], program_id).expect("config PDA")
}

pub fn mint_authority_pda(program_id: &[u8; 32]) -> ([u8; 32], u8) {
    find_program_address(&[b"mint-authority"], program_id).expect("mint authority PDA")
}

pub fn processed_lock_pda(program_id: &[u8; 32], lock_id: &str) -> Result<([u8; 32], u8)> {
    let lock = hex32(lock_id, "lock id")?;
    find_program_address(&[b"lock", lock.as_slice()], program_id)
}

pub fn burn_record_pda(program_id: &[u8; 32], lock_id: &str) -> Result<([u8; 32], u8)> {
    let lock = hex32(lock_id, "lock id")?;
    find_program_address(&[b"burn", lock.as_slice()], program_id)
}

// ---------------------------------------------------------------------------
// Cross-chain binary messages (must match the Solana program exactly)
// ---------------------------------------------------------------------------

pub fn mint_message(
    genesis_hash: &str,
    lock_id: &str,
    amount: u64,
    dest_pubkey: &[u8; 32],
    mint_pubkey: &[u8; 32],
) -> Result<Vec<u8>> {
    check_amount(amount, "mint amount")?;
    let mut out = Vec::with_capacity(MINT_MESSAGE_PREFIX.len() + 136);
    out.extend_from_slice(MINT_MESSAGE_PREFIX);
    out.extend_from_slice(&hex32(genesis_hash, "genesis hash")?);
    out.extend_from_slice(&hex32(lock_id, "lock id")?);
    out.extend_from_slice(&amount.to_le_bytes());
    out.extend_from_slice(dest_pubkey);
    out.extend_from_slice(mint_pubkey);
    Ok(out)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MintMessage {
    pub genesis: String,
    pub lock_id: String,
    pub amount: u64,
    pub dest: [u8; 32],
    pub mint: [u8; 32],
}

pub fn parse_mint_message(message: &[u8]) -> Result<MintMessage> {
    if message.len() != MINT_MESSAGE_PREFIX.len() + 136 {
        return Err(BridgeError::new("malformed mint message"));
    }
    if !message.starts_with(MINT_MESSAGE_PREFIX) {
        return Err(BridgeError::new("mint message prefix mismatch"));
    }
    let off = MINT_MESSAGE_PREFIX.len();
    Ok(MintMessage {
        genesis: crate::hex_encode(&message[off..off + 32]),
        lock_id: crate::hex_encode(&message[off + 32..off + 64]),
        amount: u64::from_le_bytes(message[off + 64..off + 72].try_into().unwrap()),
        dest: message[off + 72..off + 104].try_into().unwrap(),
        mint: message[off + 104..off + 136].try_into().unwrap(),
    })
}

pub fn release_message(
    genesis_hash: &str,
    lock_id: &str,
    amount: u64,
    burn_tx_signature: &[u8; 64],
    fortyx_owner: &str,
) -> Result<Vec<u8>> {
    check_amount(amount, "release amount")?;
    let owner = fortyx_owner.as_bytes();
    if owner.is_empty() || owner.len() > 64 || !fortyx_owner.is_ascii() {
        return Err(BridgeError::new("invalid FORTYX owner address"));
    }
    let mut out = Vec::with_capacity(RELEASE_MESSAGE_PREFIX.len() + 136 + 1 + owner.len());
    out.extend_from_slice(RELEASE_MESSAGE_PREFIX);
    out.extend_from_slice(&hex32(genesis_hash, "genesis hash")?);
    out.extend_from_slice(&hex32(lock_id, "lock id")?);
    out.extend_from_slice(&amount.to_le_bytes());
    out.extend_from_slice(burn_tx_signature);
    out.push(owner.len() as u8);
    out.extend_from_slice(owner);
    Ok(out)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseMessage {
    pub genesis: String,
    pub lock_id: String,
    pub amount: u64,
    pub burn_tx_signature: [u8; 64],
    pub owner: String,
}

pub fn parse_release_message(message: &[u8]) -> Result<ReleaseMessage> {
    let head = RELEASE_MESSAGE_PREFIX.len() + 32 + 32 + 8 + 64;
    if message.len() < head + 1 {
        return Err(BridgeError::new("malformed release message"));
    }
    if !message.starts_with(RELEASE_MESSAGE_PREFIX) {
        return Err(BridgeError::new("release message prefix mismatch"));
    }
    let off = RELEASE_MESSAGE_PREFIX.len();
    let owner_len = message[head] as usize;
    if message.len() != head + 1 + owner_len {
        return Err(BridgeError::new("malformed release message length"));
    }
    let owner = std::str::from_utf8(&message[head + 1..])
        .map_err(|_| BridgeError::new("malformed release message owner"))?
        .to_string();
    Ok(ReleaseMessage {
        genesis: crate::hex_encode(&message[off..off + 32]),
        lock_id: crate::hex_encode(&message[off + 32..off + 64]),
        amount: u64::from_le_bytes(message[off + 64..off + 72].try_into().unwrap()),
        burn_tx_signature: message[off + 72..off + 136].try_into().unwrap(),
        owner,
    })
}

// ---------------------------------------------------------------------------
// Attester set (threshold bookkeeping used by the instruction builders)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttesterSet {
    pub keys: Vec<[u8; 32]>,
    pub threshold: usize,
}

impl AttesterSet {
    /// Port of `AttesterSet.__init__`: hex keys, deduplicated in order,
    /// 1..=16 members, threshold = min_quorum(len).
    pub fn new(public_keys_hex: &[&str]) -> Result<Self> {
        let mut keys: Vec<[u8; 32]> = Vec::new();
        for item in public_keys_hex {
            let raw = crate::hex_decode(item)
                .map_err(|_| BridgeError::new("invalid attester public key"))?;
            if raw.len() != 32 {
                return Err(BridgeError::new("attester keys must be Ed25519 (32 bytes)"));
            }
            let mut key = [0u8; 32];
            key.copy_from_slice(&raw);
            if !keys.contains(&key) {
                keys.push(key);
            }
        }
        if keys.is_empty() || keys.len() > MAX_ATTESTERS {
            return Err(BridgeError::new("attester set size out of range"));
        }
        let threshold = crate::min_quorum(keys.len());
        Ok(AttesterSet { keys, threshold })
    }

    pub fn pubkeys_b58(&self) -> Vec<String> {
        self.keys.iter().map(|k| b58encode(k)).collect()
    }
}

// ---------------------------------------------------------------------------
// Account layouts (must match the Solana program exactly)
// ---------------------------------------------------------------------------

pub fn encode_config(
    authority: &[u8; 32],
    mint: &[u8; 32],
    threshold: u8,
    attesters: &[[u8; 32]],
    config_bump: u8,
    mint_authority_bump: u8,
) -> Vec<u8> {
    let mut out = vec![0u8; CONFIG_SIZE];
    out[0..8].copy_from_slice(CONFIG_DISC);
    out[8..40].copy_from_slice(authority);
    out[40..72].copy_from_slice(mint);
    out[72] = threshold;
    out[73] = attesters.len() as u8;
    out[74] = config_bump;
    out[75] = mint_authority_bump;
    for (i, key) in attesters.iter().enumerate() {
        out[76 + 32 * i..76 + 32 * (i + 1)].copy_from_slice(key);
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BridgeConfig {
    pub authority: [u8; 32],
    pub mint: [u8; 32],
    pub threshold: u8,
    pub attesters: Vec<[u8; 32]>,
    pub config_bump: u8,
    pub mint_authority_bump: u8,
}

pub fn decode_config(data: &[u8]) -> Result<BridgeConfig> {
    if data.len() != CONFIG_SIZE || &data[0..8] != CONFIG_DISC {
        return Err(BridgeError::new("malformed bridge config account"));
    }
    let count = data[73] as usize;
    if count > MAX_ATTESTERS {
        return Err(BridgeError::new("bridge config attester count out of range"));
    }
    Ok(BridgeConfig {
        authority: data[8..40].try_into().unwrap(),
        mint: data[40..72].try_into().unwrap(),
        threshold: data[72],
        attesters: (0..count)
            .map(|i| data[76 + 32 * i..76 + 32 * (i + 1)].try_into().unwrap())
            .collect(),
        config_bump: data[74],
        mint_authority_bump: data[75],
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BurnRecord {
    pub lock_id: String,
    pub amount: u64,
    pub burner: [u8; 32],
    pub owner: String,
}

pub fn decode_burn_record(data: &[u8]) -> Result<BurnRecord> {
    if data.len() != BURN_RECORD_SIZE || &data[0..8] != BURN_DISC {
        return Err(BridgeError::new("malformed burn record account"));
    }
    let owner_len = data[8 + 32 + 8 + 32] as usize;
    if owner_len > 64 {
        return Err(BridgeError::new("burn record owner too long"));
    }
    let owner = std::str::from_utf8(&data[81..81 + owner_len])
        .map_err(|_| BridgeError::new("malformed burn record owner"))?
        .to_string();
    Ok(BurnRecord {
        lock_id: crate::hex_encode(&data[8..40]),
        amount: u64::from_le_bytes(data[40..48].try_into().unwrap()),
        burner: data[48..80].try_into().unwrap(),
        owner,
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessedLock {
    pub lock_id: String,
    pub amount: u64,
    pub dest: [u8; 32],
}

pub fn decode_processed_lock(data: &[u8]) -> Result<ProcessedLock> {
    if data.len() != LOCK_RECORD_SIZE || &data[0..8] != LOCK_DISC {
        return Err(BridgeError::new("malformed processed-lock account"));
    }
    Ok(ProcessedLock {
        lock_id: crate::hex_encode(&data[8..40]),
        amount: u64::from_le_bytes(data[40..48].try_into().unwrap()),
        dest: data[48..80].try_into().unwrap(),
    })
}

// ---------------------------------------------------------------------------
// Legacy transaction serialisation
// ---------------------------------------------------------------------------

pub fn shortvec(n: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut n = n;
    loop {
        let mut byte = (n & 0x7F) as u8;
        n >>= 7;
        if n > 0 {
            byte |= 0x80;
            out.push(byte);
        } else {
            out.push(byte);
            return out;
        }
    }
}

fn read_shortvec(data: &[u8], off: usize) -> Result<(usize, usize)> {
    let mut value: usize = 0;
    let mut shift = 0u32;
    let mut off = off;
    loop {
        if off >= data.len() {
            return Err(BridgeError::new("truncated shortvec"));
        }
        let byte = data[off];
        off += 1;
        value |= ((byte & 0x7F) as usize) << shift;
        if byte & 0x80 == 0 {
            return Ok((value, off));
        }
        shift += 7;
        if shift > 28 {
            return Err(BridgeError::new("shortvec too long"));
        }
    }
}

/// (pubkey, is_signer, is_writable)
pub type AccountMeta = ([u8; 32], bool, bool);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Instruction {
    pub program_id: [u8; 32],
    pub accounts: Vec<AccountMeta>,
    pub data: Vec<u8>,
}

pub fn compile_message(
    instructions: &[Instruction],
    payer: &[u8; 32],
    blockhash: &[u8; 32],
) -> (Vec<u8>, Vec<[u8; 32]>) {
    // key -> (is_signer, is_writable), insertion-ordered like the
    // Python dict; the payer is the writable signer, first key.
    let mut metas: Vec<([u8; 32], bool, bool)> = vec![(*payer, true, true)];
    let merge = |metas: &mut Vec<([u8; 32], bool, bool)>, key: [u8; 32], s: bool, w: bool| {
        if let Some(entry) = metas.iter_mut().find(|e| e.0 == key) {
            entry.1 |= s;
            entry.2 |= w;
        } else {
            metas.push((key, s, w));
        }
    };
    for ix in instructions {
        for (pubkey, is_signer, is_writable) in &ix.accounts {
            merge(&mut metas, *pubkey, *is_signer, *is_writable);
        }
        // setdefault in Python: only inserted when absent.
        if !metas.iter().any(|e| e.0 == ix.program_id) {
            metas.push((ix.program_id, false, false));
        }
    }
    // Python's sort is stable; Rust's sort_by is stable too.  Key:
    // payer first, then signers before non-signers, writable before
    // read-only -- insertion order breaks the remaining ties.
    let payer_key = *payer;
    let mut ordered = metas;
    ordered.sort_by_key(|(key, signer, writable)| {
        (
            if *key == payer_key { 0 } else { 1 },
            if *signer { 0 } else { 1 },
            if *writable { 0 } else { 1 },
        )
    });
    let keys: Vec<[u8; 32]> = ordered.iter().map(|e| e.0).collect();
    let index = |key: &[u8; 32]| keys.iter().position(|k| k == key).unwrap();
    let num_signers = ordered.iter().filter(|e| e.1).count() as u8;
    let num_ro_signers = ordered.iter().filter(|e| e.1 && !e.2).count() as u8;
    let num_ro = ordered.iter().filter(|e| !e.1 && !e.2).count() as u8;
    let mut out = vec![num_signers, num_ro_signers, num_ro];
    out.extend_from_slice(&shortvec(keys.len()));
    for key in &keys {
        out.extend_from_slice(key);
    }
    out.extend_from_slice(blockhash);
    out.extend_from_slice(&shortvec(instructions.len()));
    for ix in instructions {
        out.push(index(&ix.program_id) as u8);
        out.extend_from_slice(&shortvec(ix.accounts.len()));
        for (pubkey, _, _) in &ix.accounts {
            out.push(index(pubkey) as u8);
        }
        out.extend_from_slice(&shortvec(ix.data.len()));
        out.extend_from_slice(&ix.data);
    }
    (out, keys)
}

/// Sign a legacy transaction.  `signer_seeds`: pubkey -> 32-byte seed
/// (mirrors the Python `build_transaction`; seeds are caller-supplied,
/// no key material is read from anywhere).
pub fn build_transaction(
    instructions: &[Instruction],
    payer: &[u8; 32],
    blockhash: &[u8; 32],
    signer_seeds: &[([u8; 32], [u8; 32])],
) -> Result<(Vec<u8>, String)> {
    let (message, keys) = compile_message(instructions, payer, blockhash);
    let num_signers = message[0] as usize;
    let mut signatures = Vec::with_capacity(num_signers);
    for key in &keys[..num_signers] {
        let seed = signer_seeds
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, s)| s)
            .ok_or_else(|| BridgeError::new("missing signer key for transaction"))?;
        let signing_key = SigningKey::from_bytes(seed);
        signatures.push(signing_key.sign(&message).to_bytes());
    }
    let mut tx = shortvec(signatures.len());
    for sig in &signatures {
        tx.extend_from_slice(sig);
    }
    tx.extend_from_slice(&message);
    Ok((tx, b58encode(&signatures[0])))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedInstruction {
    pub program_id: [u8; 32],
    pub accounts: Vec<[u8; 32]>,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedTransaction {
    pub signatures: Vec<[u8; 64]>,
    pub keys: Vec<[u8; 32]>,
    pub blockhash: [u8; 32],
    pub num_signers: u8,
    pub instructions: Vec<ParsedInstruction>,
    pub message: Vec<u8>,
}

pub fn parse_transaction(tx: &[u8]) -> Result<ParsedTransaction> {
    let (n_sig, mut off) = read_shortvec(tx, 0)?;
    let mut signatures = Vec::with_capacity(n_sig);
    for _ in 0..n_sig {
        if off + 64 > tx.len() {
            return Err(BridgeError::new("truncated transaction signature"));
        }
        signatures.push(tx[off..off + 64].try_into().unwrap());
        off += 64;
    }
    let message = &tx[off..];
    if message.len() < 3 {
        return Err(BridgeError::new("malformed transaction message"));
    }
    let (num_signers, _num_ro_signers, _num_ro) = (message[0], message[1], message[2]);
    if n_sig != num_signers as usize {
        return Err(BridgeError::new(
            "signature count does not match message header",
        ));
    }
    let mut moff = 3;
    let (n_keys, next) = read_shortvec(message, moff)?;
    moff = next;
    let mut keys = Vec::with_capacity(n_keys);
    for _ in 0..n_keys {
        if moff + 32 > message.len() {
            return Err(BridgeError::new("truncated transaction keys"));
        }
        keys.push(message[moff..moff + 32].try_into().unwrap());
        moff += 32;
    }
    if moff + 32 > message.len() {
        return Err(BridgeError::new("truncated transaction blockhash"));
    }
    let blockhash: [u8; 32] = message[moff..moff + 32].try_into().unwrap();
    moff += 32;
    let (n_instructions, next) = read_shortvec(message, moff)?;
    moff = next;
    let mut instructions = Vec::with_capacity(n_instructions);
    for _ in 0..n_instructions {
        if moff >= message.len() {
            return Err(BridgeError::new("truncated transaction instruction"));
        }
        let program = *keys
            .get(message[moff] as usize)
            .ok_or_else(|| BridgeError::new("instruction program index out of range"))?;
        moff += 1;
        let (n_acc, next) = read_shortvec(message, moff)?;
        moff = next;
        let mut accs = Vec::with_capacity(n_acc);
        for i in 0..n_acc {
            let idx = *message
                .get(moff + i)
                .ok_or_else(|| BridgeError::new("truncated instruction accounts"))?;
            accs.push(
                *keys
                    .get(idx as usize)
                    .ok_or_else(|| BridgeError::new("instruction account index out of range"))?,
            );
        }
        moff += n_acc;
        let (dlen, next) = read_shortvec(message, moff)?;
        moff = next;
        if moff + dlen > message.len() {
            return Err(BridgeError::new("truncated instruction data"));
        }
        let data = message[moff..moff + dlen].to_vec();
        moff += dlen;
        instructions.push(ParsedInstruction {
            program_id: program,
            accounts: accs,
            data,
        });
    }
    Ok(ParsedTransaction {
        signatures,
        keys,
        blockhash,
        num_signers,
        instructions,
        message: message.to_vec(),
    })
}

// ---------------------------------------------------------------------------
// Instruction builders
// ---------------------------------------------------------------------------

/// entries: (pubkey32, signature64, message).  Offsets reference the
/// Ed25519 instruction itself (0xFFFF instruction-index fields).
pub fn ed25519_verify_instruction(entries: &[([u8; 32], [u8; 64], &[u8])]) -> Instruction {
    // Identical messages are stored once and later entries point at
    // the first copy (the Python builder does this so a 3-of-4 mint
    // transaction stays under the 1232-byte legacy limit on a real
    // cluster; both on-chain parsers read per-entry offsets).
    let header_size = 2 + 14 * entries.len();
    let mut data = vec![entries.len() as u8, 0];
    let mut offsets = Vec::with_capacity(entries.len());
    let mut blobs: Vec<Vec<u8>> = Vec::new();
    let mut seen_messages: Vec<(&[u8], usize, usize)> = Vec::new();
    let mut cursor = header_size;
    for (pubkey, sig, message) in entries {
        let mut blob = Vec::with_capacity(64 + 32 + message.len());
        let sig_off = cursor;
        blob.extend_from_slice(sig);
        cursor += 64;
        let pk_off = cursor;
        blob.extend_from_slice(pubkey);
        cursor += 32;
        let (msg_off, msg_len) = match seen_messages
            .iter()
            .find(|(seen, _, _)| seen == message)
        {
            Some((_, off, len)) => (*off, *len),
            None => {
                let off = cursor;
                blob.extend_from_slice(message);
                cursor += message.len();
                seen_messages.push((message, off, message.len()));
                (off, message.len())
            }
        };
        offsets.push((sig_off, pk_off, msg_off, msg_len));
        blobs.push(blob);
    }
    for (sig_off, pk_off, msg_off, msg_len) in offsets {
        for v in [
            sig_off as u16,
            0xFFFFu16,
            pk_off as u16,
            0xFFFF,
            msg_off as u16,
            msg_len as u16,
            0xFFFF,
        ] {
            data.extend_from_slice(&v.to_le_bytes());
        }
    }
    for blob in blobs {
        data.extend_from_slice(&blob);
    }
    Instruction {
        program_id: ed25519_program_id(),
        accounts: vec![],
        data,
    }
}

pub fn parse_ed25519_instruction(data: &[u8]) -> Result<Vec<([u8; 32], [u8; 64], Vec<u8>)>> {
    if data.len() < 2 {
        return Err(BridgeError::new("malformed ed25519 instruction"));
    }
    let count = data[0] as usize;
    let mut entries = Vec::with_capacity(count);
    for i in 0..count {
        let base = 2 + 14 * i;
        if base + 14 > data.len() {
            return Err(BridgeError::new("malformed ed25519 instruction offsets"));
        }
        let field = |j: usize| u16::from_le_bytes(data[base + 2 * j..base + 2 * j + 2].try_into().unwrap()) as usize;
        let (sig_off, sig_ix, pk_off, pk_ix, msg_off, msg_len, msg_ix) =
            (field(0), field(1), field(2), field(3), field(4), field(5), field(6));
        if sig_ix != 0xFFFF || pk_ix != 0xFFFF || msg_ix != 0xFFFF {
            return Err(BridgeError::new(
                "ed25519 entries must reference the current instruction",
            ));
        }
        if sig_off + 64 > data.len() || pk_off + 32 > data.len() || msg_off + msg_len > data.len() {
            return Err(BridgeError::new("ed25519 entry out of bounds"));
        }
        entries.push((
            data[pk_off..pk_off + 32].try_into().unwrap(),
            data[sig_off..sig_off + 64].try_into().unwrap(),
            data[msg_off..msg_off + msg_len].to_vec(),
        ));
    }
    Ok(entries)
}

pub fn system_create_account(
    payer: &[u8; 32],
    new_account: &[u8; 32],
    lamports: u64,
    space: u64,
    owner: &[u8; 32],
) -> Instruction {
    let mut data = Vec::with_capacity(52);
    data.extend_from_slice(&0u32.to_le_bytes());
    data.extend_from_slice(&lamports.to_le_bytes());
    data.extend_from_slice(&space.to_le_bytes());
    data.extend_from_slice(owner);
    Instruction {
        program_id: SYSTEM_PROGRAM_ID,
        accounts: vec![(*payer, true, true), (*new_account, true, true)],
        data,
    }
}

pub fn system_transfer(source: &[u8; 32], dest: &[u8; 32], lamports: u64) -> Instruction {
    let mut data = Vec::with_capacity(12);
    data.extend_from_slice(&2u32.to_le_bytes());
    data.extend_from_slice(&lamports.to_le_bytes());
    Instruction {
        program_id: SYSTEM_PROGRAM_ID,
        accounts: vec![(*source, true, true), (*dest, false, true)],
        data,
    }
}

pub fn ata_create_instruction(
    payer: &[u8; 32],
    ata: &[u8; 32],
    owner: &[u8; 32],
    mint: &[u8; 32],
) -> Instruction {
    Instruction {
        program_id: ata_program_id(),
        accounts: vec![
            (*payer, true, true),
            (*ata, false, true),
            (*owner, false, false),
            (*mint, false, false),
            (SYSTEM_PROGRAM_ID, false, false),
            (token_program_id(), false, false),
        ],
        data: vec![1], // CreateIdempotent
    }
}

pub fn bridge_initialize_instruction(
    program_id: &[u8; 32],
    payer: &[u8; 32],
    config: &[u8; 32],
    mint: &[u8; 32],
    attesters: &AttesterSet,
) -> Instruction {
    // The config authority is the payer of the initialise transaction.
    let mut data = vec![0u8, attesters.threshold as u8, attesters.keys.len() as u8];
    for key in &attesters.keys {
        data.extend_from_slice(key);
    }
    Instruction {
        program_id: *program_id,
        accounts: vec![
            (*payer, true, true),
            (*config, false, true),
            (*mint, false, true),
            (mint_authority_pda(program_id).0, false, false),
            (token_program_id(), false, false),
            (sysvar_rent_id(), false, false),
            // REGRESSION GUARD (2026-11-28): the Rust program's
            // process_initialize consumes SEVEN accounts, ending with
            // the System Program.  The pre-fix Python builder omitted
            // it and the on-chain call failed with
            // NotEnoughAccountKeys.  Do not remove.
            (SYSTEM_PROGRAM_ID, false, false),
        ],
        data,
    }
}

pub fn bridge_mint_instruction(
    program_id: &[u8; 32],
    payer: &[u8; 32],
    config: &[u8; 32],
    mint: &[u8; 32],
    dest_token_account: &[u8; 32],
    processed_lock: &[u8; 32],
    genesis_hash: &str,
    lock_id: &str,
    amount: u64,
    dest_owner: &[u8; 32],
) -> Result<Instruction> {
    let mut data = vec![2u8];
    data.extend_from_slice(&hex32(genesis_hash, "genesis hash")?);
    data.extend_from_slice(&hex32(lock_id, "lock id")?);
    data.extend_from_slice(&amount.to_le_bytes());
    data.extend_from_slice(dest_owner);
    Ok(Instruction {
        program_id: *program_id,
        accounts: vec![
            (*payer, true, true),
            (*config, false, false),
            (*mint, false, true),
            (*dest_token_account, false, true),
            (mint_authority_pda(program_id).0, false, false),
            (*processed_lock, false, true),
            (token_program_id(), false, false),
            (SYSTEM_PROGRAM_ID, false, false),
            (sysvar_instructions_id(), false, false),
        ],
        data,
    })
}

pub fn bridge_burn_instruction(
    program_id: &[u8; 32],
    user: &[u8; 32],
    config: &[u8; 32],
    mint: &[u8; 32],
    user_token_account: &[u8; 32],
    burn_record: &[u8; 32],
    lock_id: &str,
    amount: u64,
    fortyx_owner: &str,
) -> Result<Instruction> {
    let owner = fortyx_owner.as_bytes();
    let mut data = vec![3u8];
    data.extend_from_slice(&hex32(lock_id, "lock id")?);
    data.extend_from_slice(&amount.to_le_bytes());
    data.push(owner.len() as u8);
    data.extend_from_slice(owner);
    Ok(Instruction {
        program_id: *program_id,
        accounts: vec![
            (*user, true, true),
            (*config, false, false),
            (*mint, false, true),
            (*user_token_account, false, true),
            (*burn_record, false, true),
            (token_program_id(), false, false),
            (SYSTEM_PROGRAM_ID, false, false),
        ],
        data,
    })
}

pub fn bridge_update_attesters_instruction(
    program_id: &[u8; 32],
    authority: &[u8; 32],
    config: &[u8; 32],
    attesters: &AttesterSet,
) -> Instruction {
    let mut data = vec![1u8, attesters.threshold as u8, attesters.keys.len() as u8];
    for key in &attesters.keys {
        data.extend_from_slice(key);
    }
    Instruction {
        program_id: *program_id,
        accounts: vec![(*authority, true, false), (*config, false, true)],
        data,
    }
}

/// Python `MAX_AMOUNT` re-exported for callers validating amounts.
pub const MAX_BRIDGE_AMOUNT: u64 = MAX_AMOUNT;

// ---------------------------------------------------------------------------
// Owner intent (signed on the FORTYX side with the lock owner's wallet)
// ---------------------------------------------------------------------------

/// The intent payload dict of `intent_payload` (field order as built
/// in Python; canonicalisation sorts keys for signing anyway).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntentPayload {
    pub dest_chain: String,
    pub cluster: String,
    pub genesis: String,
    pub lock_id: String,
    pub amount: u64,
    pub owner: String,
    pub dest_address: String,
    pub dest_mint: String,
}

impl IntentPayload {
    pub fn to_json(&self) -> crate::canonical::Json {
        use crate::canonical::Json;
        Json::Object(vec![
            ("dest_chain".into(), self.dest_chain.clone().into()),
            ("cluster".into(), self.cluster.clone().into()),
            ("genesis".into(), self.genesis.clone().into()),
            ("lock_id".into(), self.lock_id.clone().into()),
            ("amount".into(), Json::Int(self.amount as i128)),
            ("owner".into(), self.owner.clone().into()),
            ("dest_address".into(), self.dest_address.clone().into()),
            ("dest_mint".into(), self.dest_mint.clone().into()),
        ])
    }

    /// The payload as a JSON document (for fixture comparison and for
    /// callers that store intents as JSON).
    pub fn to_value(&self) -> serde_json::Value {
        serde_json::json!({
            "dest_chain": self.dest_chain,
            "cluster": self.cluster,
            "genesis": self.genesis,
            "lock_id": self.lock_id,
            "amount": self.amount,
            "owner": self.owner,
            "dest_address": self.dest_address,
            "dest_mint": self.dest_mint,
        })
    }
}

/// `intent_payload`.
pub fn intent_payload(
    genesis_hash: &str,
    lock_id: &str,
    amount: u64,
    owner: &str,
    dest_address: &str,
    dest_mint: &str,
) -> IntentPayload {
    IntentPayload {
        dest_chain: DEST_CHAIN.to_string(),
        cluster: SOLANA_CLUSTER.to_string(),
        genesis: genesis_hash.to_string(),
        lock_id: lock_id.to_string(),
        amount,
        owner: owner.to_string(),
        dest_address: dest_address.to_string(),
        dest_mint: dest_mint.to_string(),
    }
}

/// The `auth` block of a signed intent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntentAuth {
    pub algorithm: String,
    pub public_key: String,
    pub signature: String,
}

/// A signed intent (payload + `auth`), the return of `sign_intent`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedIntent {
    pub payload: IntentPayload,
    pub auth: IntentAuth,
}

impl SignedIntent {
    pub fn to_value(&self) -> serde_json::Value {
        let mut value = self.payload.to_value();
        value["auth"] = serde_json::json!({
            "algorithm": self.auth.algorithm,
            "public_key": self.auth.public_key,
            "signature": self.auth.signature,
        });
        value
    }
}

/// `sign_intent`: sign `DOMAIN_INTENT + canonical(payload)` with the
/// owner's FORTYX wallet.  DEMO wallets reproduce Python byte-for-byte
/// (Ed25519 is deterministic); PQ wallets raise (see
/// [`crate::wallet`]).
pub fn sign_intent(
    wallet: &crate::wallet::Wallet,
    genesis_hash: &str,
    lock_id: &str,
    amount: u64,
    dest_address: &str,
    dest_mint: &str,
) -> Result<SignedIntent> {
    let payload = intent_payload(
        genesis_hash,
        lock_id,
        amount,
        &wallet.address,
        dest_address,
        dest_mint,
    );
    let mut message = DOMAIN_INTENT.to_vec();
    message.extend_from_slice(&crate::canonical::canonical(&payload.to_json()));
    let signature = crate::wallet::fortress_sign(&wallet.algorithm, &wallet.private_key, &message)?;
    Ok(SignedIntent {
        payload,
        auth: IntentAuth {
            algorithm: wallet.algorithm.clone(),
            public_key: wallet.public_key.clone(),
            signature,
        },
    })
}

fn json_str_field<'a>(intent: &'a serde_json::Value, key: &str) -> Option<&'a str> {
    intent.get(key).and_then(serde_json::Value::as_str)
}

/// `verify_intent`: validate a signed intent document and return its
/// payload.  The check order and rejection texts mirror the Python
/// function exactly.  A PQ-signed intent raises the port's
/// PQ-unsupported error at the signature step (Python verifies it
/// with the chain's PQ engines; see [`crate::wallet`]).
pub fn verify_intent(intent: &serde_json::Value) -> Result<IntentPayload> {
    if !intent.is_object() {
        return Err(BridgeError::new("malformed bridge intent"));
    }
    let get = |key: &str| intent.get(key).cloned().unwrap_or(serde_json::Value::Null);
    if get("dest_chain") != serde_json::json!(DEST_CHAIN)
        || get("cluster") != serde_json::json!(SOLANA_CLUSTER)
    {
        return Err(BridgeError::new("intent is not for Solana devnet"));
    }
    let amount_raw = get("amount");
    let amount = match amount_raw.as_i64() {
        Some(n) if !amount_raw.is_f64() && n > 0 && (n as u64) <= MAX_AMOUNT => n as u64,
        _ => return Err(BridgeError::new("invalid intent amount")),
    };
    // `_hex32` rejects non-strings with "invalid {name}" (not the
    // length variant), so the type check comes first.
    let genesis = match json_str_field(intent, "genesis") {
        Some(s) => s,
        None => return Err(BridgeError::new("invalid genesis hash")),
    };
    hex32(genesis, "genesis hash")?;
    let lock_id = match json_str_field(intent, "lock_id") {
        Some(s) => s,
        None => return Err(BridgeError::new("invalid lock id")),
    };
    hex32(lock_id, "lock id")?;
    let dest_address = json_str_field(intent, "dest_address").unwrap_or("");
    b58decode_pubkey(dest_address)?;
    let dest_mint = json_str_field(intent, "dest_mint").unwrap_or("");
    b58decode_pubkey(dest_mint)?;
    let auth = intent.get("auth");
    let auth_ok = auth.map_or(false, |a| {
        a.is_object()
            && a.as_object().map_or(false, |m| {
                m.len() == 3
                    && m.contains_key("algorithm")
                    && m.contains_key("public_key")
                    && m.contains_key("signature")
            })
    });
    if !auth_ok {
        return Err(BridgeError::new("malformed intent auth"));
    }
    let auth = auth.unwrap();
    let algorithm = auth["algorithm"].as_str().unwrap_or("");
    let public_key = auth["public_key"].as_str().unwrap_or("");
    let signature = auth["signature"].as_str().unwrap_or("");
    let payload = IntentPayload {
        dest_chain: DEST_CHAIN.to_string(),
        cluster: SOLANA_CLUSTER.to_string(),
        genesis: genesis.to_string(),
        lock_id: lock_id.to_string(),
        amount,
        owner: json_str_field(intent, "owner").unwrap_or("").to_string(),
        dest_address: dest_address.to_string(),
        dest_mint: dest_mint.to_string(),
    };
    // Python: address() raises ValueError for a malformed key; inside
    // verify_intent that propagates as a rejection with the address
    // error's text.
    let signer_address = crate::wallet::fortress_address(algorithm, public_key)?;
    if signer_address != payload.owner {
        return Err(BridgeError::new("intent signer is not the stated owner"));
    }
    let mut message = DOMAIN_INTENT.to_vec();
    message.extend_from_slice(&crate::canonical::canonical(&payload.to_json()));
    match crate::wallet::fortress_verify(algorithm, public_key, &message, signature) {
        crate::wallet::VerifyOutcome::Valid => Ok(payload),
        crate::wallet::VerifyOutcome::Invalid => {
            Err(BridgeError::new("invalid intent signature"))
        }
        crate::wallet::VerifyOutcome::Unsupported => {
            Err(BridgeError::new(crate::wallet::PQ_UNSUPPORTED))
        }
    }
}

// ---------------------------------------------------------------------------
// Attestations (Ed25519 threshold over bridge messages)
// ---------------------------------------------------------------------------

/// One attestation record (`{"public_key", "signature"}`, hex).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttestationRecord {
    pub public_key: String,
    pub signature: String,
}

impl AttestationRecord {
    pub fn to_value(&self) -> serde_json::Value {
        serde_json::json!({
            "public_key": self.public_key,
            "signature": self.signature,
        })
    }
}

/// `attest_message`: a validator wallet signs a bridge message.  The
/// Python helper refuses non-Ed25519 (non-DEMO) wallets outright.
pub fn attest_message(
    wallet: &crate::wallet::Wallet,
    message: &[u8],
) -> Result<AttestationRecord> {
    if wallet.algorithm != crate::wallet::DEMO {
        return Err(BridgeError::new(
            "Solana bridge attestations require Ed25519 keys",
        ));
    }
    let signature = crate::wallet::fortress_sign(
        crate::wallet::DEMO,
        &wallet.private_key,
        message,
    )?;
    Ok(AttestationRecord {
        public_key: wallet.public_key.clone(),
        signature,
    })
}

/// `check_attestations`: verify a threshold of distinct attester
/// signatures over `message`.  `records` is the JSON list exactly as
/// submitted (shape checks mirror the Python type/set checks).
/// Returns the number of distinct valid attesters.
pub fn check_attestations(
    attesters: &AttesterSet,
    message: &[u8],
    records: &serde_json::Value,
) -> Result<usize> {
    let list = records.as_array();
    if list.is_none() || list.map_or(true, |l| l.is_empty() || l.len() > attesters.keys.len()) {
        return Err(BridgeError::new("bad attestation list"));
    }
    let list = list.unwrap();
    let mut seen: Vec<[u8; 32]> = Vec::new();
    for record in list {
        let shape_ok = record.is_object()
            && record.as_object().map_or(false, |m| {
                m.len() == 2 && m.contains_key("public_key") && m.contains_key("signature")
            });
        if !shape_ok {
            return Err(BridgeError::new("malformed attestation"));
        }
        // Python: bytes.fromhex() on a non-string or non-hex field
        // raises TypeError/ValueError -> "malformed attestation encoding".
        let (Some(pub_hex), Some(sig_hex)) = (
            record["public_key"].as_str(),
            record["signature"].as_str(),
        ) else {
            return Err(BridgeError::new("malformed attestation encoding"));
        };
        let (Ok(pub_raw), Ok(_sig_raw)) =
            (crate::hex_decode(pub_hex), crate::hex_decode(sig_hex))
        else {
            return Err(BridgeError::new("malformed attestation encoding"));
        };
        if pub_raw.len() != 32 {
            // Python: `pub not in attesters.keys` -- a non-32-byte key
            // can never be a member, so it lands in the same rejection.
            return Err(BridgeError::new("duplicate or unauthorized attester"));
        }
        let mut pub_key = [0u8; 32];
        pub_key.copy_from_slice(&pub_raw);
        if !attesters.keys.contains(&pub_key) || seen.contains(&pub_key) {
            return Err(BridgeError::new("duplicate or unauthorized attester"));
        }
        match crate::wallet::fortress_verify(crate::wallet::DEMO, pub_hex, message, sig_hex) {
            crate::wallet::VerifyOutcome::Valid => {}
            _ => return Err(BridgeError::new("invalid attestation signature")),
        }
        seen.push(pub_key);
    }
    if seen.len() < attesters.threshold {
        return Err(BridgeError::new("attestation threshold not reached"));
    }
    Ok(seen.len())
}

impl AttesterSet {
    /// `AttesterSet.from_chain_state`: the registry of an
    /// Ed25519-validator chain *is* the attester set.  A non-Ed25519
    /// registry member is rejected (bridge keys must then be supplied
    /// explicitly, as a plain `AttesterSet::new` list).
    pub fn from_chain_state(state: &crate::chain_state::ChainStateView) -> Result<Self> {
        if state.registry.is_empty() {
            return Err(BridgeError::new("chain state has no validator registry"));
        }
        let mut keys = Vec::new();
        for (_, member) in &state.registry {
            if member.algorithm != crate::wallet::DEMO {
                return Err(BridgeError::new(
                    "registry contains a non-Ed25519 validator; the Solana \
                     attester set must be supplied explicitly (bridge keys)",
                ));
            }
            keys.push(member.public_key.as_str());
        }
        AttesterSet::new(&keys)
    }
}
