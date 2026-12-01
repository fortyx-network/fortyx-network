//! FORTYX bridge off-chain tools -- Rust port.
//!
//! Ported from the Python modules of `app-v182-src` (the tree carrying
//! the 2026-11-28 System Program fix in `bridge_initialize_instruction`):
//!
//! * [`solana`]   -- `fortress/solana_bridge.py`: base58, PDA derivation,
//!   cross-chain mint/release messages, account layouts, instruction
//!   builders and legacy transaction assembly/parsing.
//! * [`near`]     -- `fortress/near_bridge.py`: account ids, mint/release
//!   messages, Borsh serialisation of NEAR transactions (V0 layout),
//!   signing and parsing.
//! * [`internal`] -- the deterministic core of `fortress/bridge.py`:
//!   `lock_id_for`, `attestation_message` and the gateway addresses
//!   (canonical JSON + SHA3-256 `digest` from `fortress/crypto.py`).
//!
//! The operational layers followed in the completion port (see
//! BRIDGE_TOOLS_PORT_COMPLETION_REPORT.md): [`solana_rpc`] /
//! [`near_rpc`] (JSON-RPC clients over an injected [`transport`]),
//! [`solana_mock`] / [`near_mock`] (the in-process mock clusters and
//! the NEAR contract model), [`solana_coord`] / [`near_coord`] (the
//! bridge coordinators), [`watch`] (the two-RPC Ethereum observer),
//! [`interop`], [`svm_lab`], [`commitments`] and [`receipt_lab`].
//!
//! Phase 4 (the D layer) for the Solana leg landed on 2026-11-30
//! under the owner's instruction, after gate G1 (the 2026-11-29
//! devnet round trip) cleared: [`solana_relayer`] (relayer.py +
//! live-roundtrip wait helpers) and [`solana_deploy`]
//! (deploy_program.py).  The NEAR client scripts stay frozen
//! (gate G2, NEAR parked by the owner), as do the PQ signature
//! engines (ML-DSA-65 / SLH-DSA live with the chain's crypto, not
//! the bridge tools).  The deterministic core takes caller-supplied
//! seeds / wallet records and reads no key files; the phase-4
//! operational layer is the one place keypair files are read,
//! mirroring the Python scripts it ports.

pub mod base58;
pub mod canonical;
pub mod chain_state;
pub mod commitments;
pub mod internal;
pub mod interop;
pub mod jsonrpc;
pub mod near;
pub mod near_coord;
pub mod near_mock;
pub mod near_rpc;
pub mod pyjson;
pub mod receipt_lab;
pub mod solana;
pub mod solana_coord;
pub mod solana_deploy;
pub mod solana_mock;
pub mod solana_relayer;
pub mod solana_rpc;
pub mod svm_lab;
pub mod transport;
pub mod wallet;
pub mod watch;

use std::fmt;

/// Mirror of the Python `Reject`/`SolanaBridgeError`/`NearBridgeError`
/// rejection: a human-readable reason, no error codes (same as Python).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BridgeError(pub String);

impl BridgeError {
    pub fn new(msg: impl Into<String>) -> Self {
        BridgeError(msg.into())
    }
}

impl fmt::Display for BridgeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::error::Error for BridgeError {}

pub type Result<T> = std::result::Result<T, BridgeError>;

/// `fortress/core.py`: `MAX_AMOUNT = 2**63 - 1`.
pub const MAX_AMOUNT: u64 = (1u64 << 63) - 1;

/// `fortress/core.py`: `min_quorum(n) = (2*n)//3 + 1`.
pub fn min_quorum(n: usize) -> usize {
    (2 * n) / 3 + 1
}

/// Shared amount validation of the message builders:
/// `type(amount) is int and 0 < amount <= MAX_AMOUNT`.
pub(crate) fn check_amount(amount: u64, what: &str) -> Result<()> {
    if amount == 0 || amount > MAX_AMOUNT {
        return Err(BridgeError::new(format!("invalid {what}")));
    }
    Ok(())
}

/// Parse a 64-char hex string into 32 bytes (the Python `_hex32`).
pub(crate) fn hex32(value: &str, name: &str) -> Result<[u8; 32]> {
    let raw = hex_decode(value).map_err(|_| BridgeError::new(format!("invalid {name}")))?;
    if raw.len() != 32 {
        return Err(BridgeError::new(format!("invalid {name} length")));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&raw);
    Ok(out)
}

pub fn hex_decode(s: &str) -> std::result::Result<Vec<u8>, ()> {
    let bytes = s.as_bytes();
    if bytes.len() % 2 != 0 {
        return Err(());
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        let hi = hex_val(pair[0])?;
        let lo = hex_val(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_val(c: u8) -> std::result::Result<u8, ()> {
    match c {
        b'0'..=b'9' => Ok(c - b'0'),
        b'a'..=b'f' => Ok(c - b'a' + 10),
        b'A'..=b'F' => Ok(c - b'A' + 10),
        _ => Err(()),
    }
}

pub fn hex_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len() * 2);
    for b in data {
        out.push_str(&format!("{b:02x}"));
    }
    out
}
