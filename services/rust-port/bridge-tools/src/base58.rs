//! Base58 (Bitcoin alphabet), ported 1:1 from
//! `fortress/solana_bridge.py::b58encode/b58decode/b58decode_pubkey`.

use crate::{BridgeError, Result};

const ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

pub fn b58encode(data: &[u8]) -> String {
    // Count leading zero bytes -> leading '1's.
    let zeros = data.iter().take_while(|&&b| b == 0).count();
    // Big-number base conversion (input sizes here are tiny).
    let mut digits: Vec<u8> = Vec::new(); // little-endian base-58 digits
    for &byte in &data[zeros..] {
        let mut carry = byte as u32;
        for d in digits.iter_mut() {
            carry += (*d as u32) << 8;
            *d = (carry % 58) as u8;
            carry /= 58;
        }
        while carry > 0 {
            digits.push((carry % 58) as u8);
            carry /= 58;
        }
    }
    let mut out = String::with_capacity(zeros + digits.len());
    for _ in 0..zeros {
        out.push('1');
    }
    for d in digits.iter().rev() {
        out.push(ALPHABET[*d as usize] as char);
    }
    out
}

pub fn b58decode(value: &str) -> Result<Vec<u8>> {
    if value.is_empty() || value.chars().count() > 128 {
        return Err(BridgeError::new("invalid base58 string"));
    }
    // Big-number conversion into little-endian base-256 digits.
    let mut digits: Vec<u8> = Vec::new();
    for c in value.chars() {
        let v = ALPHABET
            .iter()
            .position(|&a| a == c as u8)
            .ok_or_else(|| BridgeError::new("invalid base58 character"))?;
        let mut carry = v as u32;
        for d in digits.iter_mut() {
            carry += (*d as u32) * 58;
            *d = (carry & 0xFF) as u8;
            carry >>= 8;
        }
        while carry > 0 {
            digits.push((carry & 0xFF) as u8);
            carry >>= 8;
        }
    }
    let zeros = value.chars().take_while(|&c| c == '1').count();
    let mut out = vec![0u8; zeros];
    out.extend(digits.iter().rev());
    Ok(out)
}

pub fn b58decode_pubkey(value: &str) -> Result<[u8; 32]> {
    let raw = b58decode(value)?;
    if raw.len() != 32 {
        return Err(BridgeError::new(
            "Solana public key must decode to 32 bytes",
        ));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&raw);
    Ok(out)
}
