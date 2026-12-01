//! Strict, *watch-only* multichain interfaces -- port of
//! `fortress/interop.py`.  Never submits or bridges assets: no
//! light-client proofs or external chain consensus verification
//! are implemented, and the builder rejects chains/addresses it
//! cannot validate unambiguously.

use sha2::{Digest, Sha256};
use sha3::Sha3_256;

use crate::canonical::{canonical, Json};
use crate::{hex_encode, BridgeError, Result};

const ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

/// The support plan of the Python module (ordered pairs).
pub fn support_plan() -> Json {
    let entry = |status: &str, method: &str| {
        Json::Object(vec![
            ("status".into(), Json::from(status)),
            ("method".into(), Json::from(method)),
        ])
    };
    Json::Object(vec![
        (
            "ethereum".into(),
            entry(
                "watch-only request schema",
                "proof-verifying EVM light client needed",
            ),
        ),
        (
            "ethereum_evm".into(),
            entry(
                "watch-only alias (legacy v0.8)",
                "proof-verifying EVM light client needed",
            ),
        ),
        (
            "near".into(),
            entry("watch-only request schema", "NEAR light client needed"),
        ),
        (
            "solana".into(),
            entry(
                "watch-only request schema",
                "Solana commitment verification needed",
            ),
        ),
        (
            "bitcoin".into(),
            entry(
                "legacy-address watch-only request schema",
                "Bitcoin header/SPV verification needed",
            ),
        ),
    ])
}

fn plan_has(chain: &str) -> bool {
    matches!(
        chain,
        "ethereum" | "ethereum_evm" | "near" | "solana" | "bitcoin"
    )
}

/// The Python modules' local base58 decoder (big-number form);
/// `None` on an invalid character.
pub(crate) fn b58_decode_raw(value: &str) -> Option<Vec<u8>> {
    let mut bytes: Vec<u8> = Vec::new();
    for c in value.chars() {
        let idx = ALPHABET.iter().position(|&a| a == c as u8)? as u32;
        let mut carry = idx;
        for byte in bytes.iter_mut().rev() {
            let v = *byte as u32 * 58 + carry;
            *byte = (v & 0xff) as u8;
            carry = v >> 8;
        }
        while carry > 0 {
            bytes.insert(0, (carry & 0xff) as u8);
            carry >>= 8;
        }
    }
    let leading = value.chars().take_while(|&c| c == '1').count();
    let mut out = vec![0u8; leading];
    out.extend_from_slice(&bytes);
    Some(out)
}

fn bitcoin_legacy(address: &str) -> bool {
    let decoded = match b58_decode_raw(address) {
        Some(d) => d,
        None => return false,
    };
    if decoded.len() != 25 || (decoded[0] != 0x00 && decoded[0] != 0x05) {
        return false;
    }
    let (body, checksum) = decoded.split_at(21);
    let first = Sha256::digest(body);
    let second = Sha256::digest(first);
    second[..4] == checksum[..4]
}

fn is_hex(chars: &[char]) -> bool {
    chars.iter().all(|c| c.is_ascii_hexdigit())
}

/// `validate_external_address`
pub fn validate_external_address(chain: &str, address: &str) -> bool {
    if address.chars().count() > 128 {
        return false;
    }
    let chars: Vec<char> = address.chars().collect();
    match chain {
        "ethereum" | "ethereum_evm" => {
            // Case-insensitive hex is accepted; the EIP-55
            // mixed-case checksum is NOT verified.
            chars.len() == 42
                && chars[0] == '0'
                && chars[1] == 'x'
                && is_hex(&chars[2..])
        }
        "near" => {
            // Named accounts and implicit (64 lower-case hex)
            // accounts.
            let len = chars.len();
            if !(2..=64).contains(&len) {
                return false;
            }
            address.split('.').all(|label| {
                !label.is_empty()
                    && label
                        .chars()
                        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
            })
        }
        "solana" => {
            let len = chars.len();
            (32..=44).contains(&len)
                && b58_decode_raw(address).map_or(false, |raw| raw.len() == 32)
        }
        "bitcoin" => bitcoin_legacy(address),
        _ => false,
    }
}

/// `watch_request` -- a canonical watch event; deliberately cannot
/// be submitted as a transaction.
pub fn watch_request(
    chain: &str,
    account: &str,
    external_block_id: &str,
    min_finality: i64,
    local_nonce: i64,
) -> Result<Json> {
    if !plan_has(chain) || !validate_external_address(chain, account) {
        return Err(BridgeError::new("unsupported chain or invalid address"));
    }
    let block_chars: Vec<char> = external_block_id.chars().collect();
    if block_chars.len() != 64
        || !block_chars
            .iter()
            .all(|c| c.is_ascii_digit() || ('a'..='f').contains(c))
    {
        return Err(BridgeError::new(
            "external block identifier must be a 32-byte hex digest",
        ));
    }
    if !(1..=10_000).contains(&min_finality) {
        return Err(BridgeError::new("invalid finality policy"));
    }
    if !(0..=i64::MAX).contains(&local_nonce) {
        return Err(BridgeError::new("invalid local nonce"));
    }
    let payload = Json::Object(vec![
        ("version".into(), Json::from(1i64)),
        (
            "mode".into(),
            Json::from("WATCH_ONLY_NO_ASSET_TRANSFER"),
        ),
        ("chain".into(), Json::from(chain)),
        ("account".into(), Json::from(account)),
        (
            "external_block_id".into(),
            Json::from(external_block_id),
        ),
        ("min_finality".into(), Json::from(min_finality)),
        ("local_nonce".into(), Json::from(local_nonce)),
    ]);
    let mut data = b"FORTRESS/INTEROP/WATCH/V1\0".to_vec();
    data.extend_from_slice(&canonical(&payload));
    let mut hasher = Sha3_256::new();
    hasher.update(&data);
    let request_id = hex_encode(&hasher.finalize());
    Ok(Json::Object(vec![
        ("payload".into(), payload),
        ("request_id".into(), Json::from(request_id)),
    ]))
}

/// `submit_external_tx` -- always unavailable, by design.
pub fn submit_external_tx() -> Result<()> {
    Err(BridgeError::new(
        "external submission not implemented: missing verified light clients; no funds moved",
    ))
}
