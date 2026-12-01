//! Ethereum primitives: keccak, addresses (EIP-55), RLP, legacy
//! (EIP-155) transaction signing, ecrecover and minimal ABI coding.
//! Amounts are wei carried as u128 (lab scale only).

use k256::ecdsa::{RecoveryId, Signature, SigningKey, VerifyingKey};
use sha3::{Digest, Keccak256};

pub fn keccak256(data: &[u8]) -> [u8; 32] {
    let mut h = Keccak256::new();
    h.update(data);
    let out = h.finalize();
    let mut b = [0u8; 32];
    b.copy_from_slice(&out);
    b
}

pub fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

pub fn hex_decode(s: &str) -> Result<Vec<u8>, String> {
    let s = s.trim().strip_prefix("0x").unwrap_or(s.trim());
    if s.len() % 2 != 0 {
        return Err("odd hex length".into());
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|e| e.to_string()))
        .collect()
}

pub type Address = [u8; 20];

pub fn address_from_pubkey(verify: &VerifyingKey) -> Address {
    let point = verify.to_encoded_point(false);
    let hash = keccak256(&point.as_bytes()[1..]);
    let mut addr = [0u8; 20];
    addr.copy_from_slice(&hash[12..]);
    addr
}

pub fn address_of_key(key: &SigningKey) -> Address {
    address_from_pubkey(key.verifying_key())
}

pub fn eip55(addr: &Address) -> String {
    let lower = hex_encode(addr);
    let hash = keccak256(lower.as_bytes());
    let mut out = String::with_capacity(42);
    out.push_str("0x");
    for (i, c) in lower.chars().enumerate() {
        if c.is_ascii_digit() {
            out.push(c);
        } else {
            let nibble = if i % 2 == 0 { hash[i / 2] >> 4 } else { hash[i / 2] & 0x0f };
            if nibble >= 8 {
                out.push(c.to_ascii_uppercase());
            } else {
                out.push(c);
            }
        }
    }
    out
}

pub fn parse_address(s: &str) -> Result<Address, String> {
    let raw = hex_decode(s)?;
    if raw.len() != 20 {
        return Err("address must be 20 bytes".into());
    }
    let mut a = [0u8; 20];
    a.copy_from_slice(&raw);
    Ok(a)
}

/// Sign a 32-byte digest with a recoverable signature; returns
/// (r, s, v) with v in {27, 28}. k256 normalizes s to low form.
pub fn sign_digest(key: &SigningKey, digest: &[u8; 32]) -> ([u8; 32], [u8; 32], u8) {
    use k256::ecdsa::signature::hazmat::PrehashSigner;
    let sig: Signature = key
        .sign_prehash(digest)
        .expect("signing a valid digest cannot fail");
    let expected = address_of_key(key);
    for is_odd in [false, true] {
        let rid = RecoveryId::new(is_odd, false);
        if let Ok(vk) = VerifyingKey::recover_from_prehash(digest, &sig, rid) {
            if address_from_pubkey(&vk) == expected {
                let bytes = sig.to_bytes();
                let mut r = [0u8; 32];
                let mut s = [0u8; 32];
                r.copy_from_slice(&bytes[..32]);
                s.copy_from_slice(&bytes[32..]);
                return (r, s, if is_odd { 28 } else { 27 });
            }
        }
    }
    unreachable!("recovery id search must succeed for own signature");
}

/// ecrecover: recover the signer address of `digest` from (r, s, v).
pub fn ecrecover(digest: &[u8; 32], r: &[u8; 32], s: &[u8; 32], v: u8) -> Option<Address> {
    let mut sig_bytes = [0u8; 64];
    sig_bytes[..32].copy_from_slice(r);
    sig_bytes[32..].copy_from_slice(s);
    let sig = Signature::from_slice(&sig_bytes).ok()?;
    let is_odd = match v {
        27 => false,
        28 => true,
        0 => false,
        1 => true,
        _ => return None,
    };
    let rid = RecoveryId::new(is_odd, false);
    let vk = VerifyingKey::recover_from_prehash(digest, &sig, rid).ok()?;
    Some(address_from_pubkey(&vk))
}

// ---------- RLP ----------

fn rlp_len_prefix(len: usize, offset: u8) -> Vec<u8> {
    if len < 56 {
        vec![offset + len as u8]
    } else {
        let mut len_bytes = Vec::new();
        let mut n = len;
        while n > 0 {
            len_bytes.push((n & 0xff) as u8);
            n >>= 8;
        }
        len_bytes.reverse();
        let mut out = vec![offset + 55 + len_bytes.len() as u8];
        out.extend_from_slice(&len_bytes);
        out
    }
}

pub fn rlp_bytes(data: &[u8]) -> Vec<u8> {
    if data.len() == 1 && data[0] < 0x80 {
        return data.to_vec();
    }
    let mut out = rlp_len_prefix(data.len(), 0x80);
    out.extend_from_slice(data);
    out
}

pub fn rlp_uint(value: u128) -> Vec<u8> {
    if value == 0 {
        return rlp_bytes(&[]);
    }
    let bytes = value.to_be_bytes();
    let first = bytes.iter().position(|&b| b != 0).unwrap();
    rlp_bytes(&bytes[first..])
}

pub fn rlp_list(items: &[Vec<u8>]) -> Vec<u8> {
    let payload: Vec<u8> = items.concat();
    let mut out = rlp_len_prefix(payload.len(), 0xc0);
    out.extend_from_slice(&payload);
    out
}

/// Decode one RLP item at `pos`; returns (item, next_pos) where item is
/// either raw string bytes or the payload span of a list.
pub fn rlp_decode_at(data: &[u8], pos: usize) -> Result<(RlpItem, usize), String> {
    if pos >= data.len() {
        return Err("rlp: out of bounds".into());
    }
    let b = data[pos];
    match b {
        0x00..=0x7f => Ok((RlpItem::Bytes(vec![b]), pos + 1)),
        0x80..=0xb7 => {
            let len = (b - 0x80) as usize;
            let start = pos + 1;
            if start + len > data.len() {
                return Err("rlp: short string".into());
            }
            Ok((RlpItem::Bytes(data[start..start + len].to_vec()), start + len))
        }
        0xb8..=0xbf => {
            let ll = (b - 0xb7) as usize;
            let len = parse_rlp_len(data, pos + 1, ll)?;
            let start = pos + 1 + ll;
            if start + len > data.len() {
                return Err("rlp: short long string".into());
            }
            Ok((RlpItem::Bytes(data[start..start + len].to_vec()), start + len))
        }
        0xc0..=0xf7 => {
            let len = (b - 0xc0) as usize;
            let start = pos + 1;
            if start + len > data.len() {
                return Err("rlp: short list".into());
            }
            Ok((RlpItem::List(data[start..start + len].to_vec()), start + len))
        }
        0xf8..=0xff => {
            let ll = (b - 0xf7) as usize;
            let len = parse_rlp_len(data, pos + 1, ll)?;
            let start = pos + 1 + ll;
            if start + len > data.len() {
                return Err("rlp: short long list".into());
            }
            Ok((RlpItem::List(data[start..start + len].to_vec()), start + len))
        }
    }
}

fn parse_rlp_len(data: &[u8], pos: usize, ll: usize) -> Result<usize, String> {
    if pos + ll > data.len() {
        return Err("rlp: short length".into());
    }
    let mut len = 0usize;
    for i in 0..ll {
        len = (len << 8) | data[pos + i] as usize;
    }
    Ok(len)
}

#[derive(Debug, Clone, PartialEq)]
pub enum RlpItem {
    Bytes(Vec<u8>),
    List(Vec<u8>), // raw payload; decode children with rlp_decode_at
}

impl RlpItem {
    pub fn as_bytes(&self) -> Result<&[u8], String> {
        match self {
            RlpItem::Bytes(b) => Ok(b),
            _ => Err("rlp: expected bytes".into()),
        }
    }
    pub fn as_u128(&self) -> Result<u128, String> {
        let b = self.as_bytes()?;
        if b.len() > 16 {
            return Err("rlp: integer too large".into());
        }
        let mut v = 0u128;
        for &x in b {
            v = (v << 8) | x as u128;
        }
        Ok(v)
    }
    pub fn children(&self) -> Result<Vec<RlpItem>, String> {
        match self {
            RlpItem::List(payload) => {
                let mut out = Vec::new();
                let mut pos = 0;
                while pos < payload.len() {
                    let (item, next) = rlp_decode_at(payload, pos)?;
                    out.push(item);
                    pos = next;
                }
                Ok(out)
            }
            _ => Err("rlp: expected list".into()),
        }
    }
}

// ---------- Legacy transactions (EIP-155) ----------

#[derive(Debug, Clone)]
pub struct LegacyTx {
    pub nonce: u64,
    pub gas_price: u128,
    pub gas_limit: u64,
    pub to: Option<Address>, // None = contract creation
    pub value: u128,
    pub data: Vec<u8>,
}

impl LegacyTx {
    fn unsigned_fields(&self) -> Vec<Vec<u8>> {
        vec![
            rlp_uint(self.nonce as u128),
            rlp_uint(self.gas_price),
            rlp_uint(self.gas_limit as u128),
            rlp_bytes(self.to.as_ref().map(|a| &a[..]).unwrap_or(&[])),
            rlp_uint(self.value),
            rlp_bytes(&self.data),
        ]
    }

    pub fn sighash(&self, chain_id: u64) -> [u8; 32] {
        let mut fields = self.unsigned_fields();
        fields.push(rlp_uint(chain_id as u128));
        fields.push(rlp_uint(0));
        fields.push(rlp_uint(0));
        keccak256(&rlp_list(&fields))
    }

    /// Sign and return the raw transaction bytes.
    pub fn sign(&self, key: &SigningKey, chain_id: u64) -> Vec<u8> {
        let hash = self.sighash(chain_id);
        let (r, s, v0) = sign_digest(key, &hash);
        let v = chain_id * 2 + 35 + (v0 as u64 - 27);
        let mut fields = self.unsigned_fields();
        fields.push(rlp_uint(v as u128));
        fields.push(rlp_bytes(&strip_leading_zeros(&r)));
        fields.push(rlp_bytes(&strip_leading_zeros(&s)));
        rlp_list(&fields)
    }

    pub fn tx_hash(raw: &[u8]) -> [u8; 32] {
        keccak256(raw)
    }
}

fn strip_leading_zeros(b: &[u8; 32]) -> Vec<u8> {
    let first = b.iter().position(|&x| x != 0).unwrap_or(31);
    b[first..].to_vec()
}

/// A decoded legacy transaction (used by the mock chain).
#[derive(Debug, Clone)]
pub struct DecodedTx {
    pub nonce: u64,
    pub gas_price: u128,
    pub gas_limit: u64,
    pub to: Option<Address>,
    pub value: u128,
    pub data: Vec<u8>,
    pub v: u128,
    pub r: [u8; 32],
    pub s: [u8; 32],
    pub raw: Vec<u8>,
}

impl DecodedTx {
    pub fn decode(raw: &[u8]) -> Result<Self, String> {
        let (item, _) = rlp_decode_at(raw, 0)?;
        let f = item.children()?;
        if f.len() != 9 {
            return Err("legacy tx must have 9 fields".into());
        }
        let to_bytes = f[3].as_bytes()?;
        let to = if to_bytes.is_empty() {
            None
        } else {
            Some(parse_address(&hex_encode(to_bytes))?)
        };
        let mut word = |idx: usize| -> Result<[u8; 32], String> {
            let b = f[idx].as_bytes()?;
            if b.len() > 32 {
                return Err("word too long".into());
            }
            let mut w = [0u8; 32];
            w[32 - b.len()..].copy_from_slice(b);
            Ok(w)
        };
        Ok(DecodedTx {
            nonce: f[0].as_u128()? as u64,
            gas_price: f[1].as_u128()?,
            gas_limit: f[2].as_u128()? as u64,
            to,
            value: f[4].as_u128()?,
            data: f[5].as_bytes()?.to_vec(),
            v: f[6].as_u128()?,
            r: word(7)?,
            s: word(8)?,
            raw: raw.to_vec(),
        })
    }

    /// Recover the sender under EIP-155.
    pub fn sender(&self, chain_id: u64) -> Result<Address, String> {
        let base = LegacyTx {
            nonce: self.nonce,
            gas_price: self.gas_price,
            gas_limit: self.gas_limit,
            to: self.to,
            value: self.value,
            data: self.data.clone(),
        };
        let hash = base.sighash(chain_id);
        let v0 = self.v as u64;
        let rec = if v0 >= 35 {
            v0 - (chain_id * 2 + 35)
        } else {
            v0 - 27
        };
        if rec > 1 {
            return Err("bad v".into());
        }
        ecrecover(&hash, &self.r, &self.s, 27 + rec as u8)
            .ok_or_else(|| "sender recovery failed".to_string())
    }
}

// ---------- ABI ----------

pub fn selector(sig: &str) -> [u8; 4] {
    let h = keccak256(sig.as_bytes());
    [h[0], h[1], h[2], h[3]]
}

pub fn abi_u256(v: u128) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[16..].copy_from_slice(&v.to_be_bytes());
    out
}

pub fn abi_u256_full(v: &[u8; 32]) -> [u8; 32] {
    *v
}

pub fn abi_address(a: &Address) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[12..].copy_from_slice(a);
    out
}

pub fn abi_bytes32(b: &[u8; 32]) -> [u8; 32] {
    *b
}

pub fn abi_call(sig: &str, args: &[u8]) -> Vec<u8> {
    let mut out = selector(sig).to_vec();
    out.extend_from_slice(args);
    out
}

/// Encode a dynamic `bytes[]` argument (array of 65-byte signatures)
/// as it appears after the fixed head of a call.
pub fn abi_bytes_array(items: &[Vec<u8>]) -> Vec<u8> {
    // head: offset (relative to start of the args region) — the caller
    // composes this for a single dynamic argument at position 1.
    let mut out = Vec::new();
    out.extend_from_slice(&abi_u256(items.len() as u128));
    let mut offsets = Vec::new();
    let mut tails = Vec::new();
    let head_size = 32 * items.len();
    let mut cursor = head_size;
    for item in items {
        offsets.extend_from_slice(&abi_u256(cursor as u128));
        let mut tail = abi_u256(item.len() as u128).to_vec();
        tail.extend_from_slice(item);
        while tail.len() % 32 != 0 {
            tail.push(0);
        }
        cursor += tail.len();
        tails.extend_from_slice(&tail);
    }
    out.extend_from_slice(&offsets);
    out.extend_from_slice(&tails);
    out
}

/// Parse an ETH amount string like "0.01" into wei without floats.
pub fn parse_eth_to_wei(s: &str) -> Result<u128, String> {
    let s = s.trim();
    let (whole, frac) = match s.split_once('.') {
        Some((w, f)) => (w, f),
        None => (s, ""),
    };
    if frac.len() > 18 {
        return Err("too many decimal places".into());
    }
    let whole: u128 = whole
        .parse()
        .map_err(|_| "bad ETH amount".to_string())?;
    let mut frac_padded = frac.to_string();
    while frac_padded.len() < 18 {
        frac_padded.push('0');
    }
    let frac_val: u128 = if frac_padded.is_empty() {
        0
    } else {
        frac_padded
            .parse()
            .map_err(|_| "bad ETH amount".to_string())?
    };
    Ok(whole * 1_000_000_000_000_000_000 + frac_val)
}

pub fn format_wei(wei: u128) -> String {
    let whole = wei / 1_000_000_000_000_000_000;
    let frac = wei % 1_000_000_000_000_000_000;
    if frac == 0 {
        format!("{whole}")
    } else {
        let mut f = format!("{frac:018}");
        while f.ends_with('0') {
            f.pop();
        }
        format!("{whole}.{f}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn eth_amount_parse() {
        assert_eq!(parse_eth_to_wei("0.01").unwrap(), 10_000_000_000_000_000);
        assert_eq!(parse_eth_to_wei("1").unwrap(), 1_000_000_000_000_000_000);
        assert_eq!(parse_eth_to_wei("0.0514").unwrap(), 51_400_000_000_000_000);
        assert_eq!(format_wei(10_000_000_000_000_000), "0.01");
    }

    #[test]
    fn sign_and_recover_roundtrip() {
        let key = SigningKey::from_slice(&[7u8; 32]).unwrap();
        let digest = keccak256(b"hello");
        let (r, s, v) = sign_digest(&key, &digest);
        let recovered = ecrecover(&digest, &r, &s, v).unwrap();
        assert_eq!(recovered, address_of_key(&key));
    }

    #[test]
    fn legacy_tx_sign_decode() {
        let key = SigningKey::from_slice(&[9u8; 32]).unwrap();
        let tx = LegacyTx {
            nonce: 3,
            gas_price: 2_000_000_000,
            gas_limit: 100_000,
            to: Some([0x11; 20]),
            value: 12345,
            data: vec![1, 2, 3],
        };
        let raw = tx.sign(&key, 11155111);
        let decoded = DecodedTx::decode(&raw).unwrap();
        assert_eq!(decoded.nonce, 3);
        assert_eq!(decoded.value, 12345);
        assert_eq!(decoded.sender(11155111).unwrap(), address_of_key(&key));
    }
}
