//! The FORTYX wallet record and the `fortress/crypto.py` signature
//! surface the bridge tools use (`address`, `sign`, `verify`).
//!
//! Only the DEMO scheme (`ed25519-demo`) is implemented: it is plain
//! Ed25519, and it is the only scheme the external bridge legs ever
//! verify (the Solana attester set is Ed25519 by construction; NEAR
//! bridge keys are Ed25519 by construction).  The PQ schemes
//! (ML-DSA-65 / SLH-DSA) live in the chain's in-process PQ engines,
//! which are consensus-adjacent and NOT part of this port:
//!
//! * [`fortress_address`] still computes PQ addresses (address
//!   derivation is a bare SHA3-256 over the PEM bytes, no engine).
//! * [`fortress_sign`] / [`fortress_verify`] report
//!   [`VerifyOutcome::Unsupported`] / an error for PQ inputs instead
//!   of silently mis-verifying -- fail-closed, never fail-open.

use ed25519_dalek::{Signer, SigningKey, Verifier, VerifyingKey};
use sha3::{Digest, Sha3_256};

use crate::{hex_decode, hex_encode, BridgeError, Result};

/// `fortress/crypto.py`: `DEMO = "ed25519-demo"` (NOT post-quantum).
pub const DEMO: &str = "ed25519-demo";
/// `fortress/crypto.py`: `PQC = "ML-DSA-65"`.
pub const PQC: &str = "ML-DSA-65";
/// `fortress/crypto.py`: `SLH = "SLH-DSA-SHA2-128s"`.
pub const SLH: &str = "SLH-DSA-SHA2-128s";

/// Message used when a PQ operation is attempted through this port.
pub const PQ_UNSUPPORTED: &str =
    "PQ signature engines (ML-DSA-65 / SLH-DSA) are not part of the Rust bridge-tools port";

/// A FORTYX wallet record, mirroring the Python wallet dict
/// (`{"algorithm", "public_key", "private_key", "address"}`, keys as
/// hex strings).  Constructed by the caller; this crate never reads
/// key files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Wallet {
    pub algorithm: String,
    pub public_key: String,
    pub private_key: String,
    pub address: String,
}

impl Wallet {
    /// The DEMO wallet for a 32-byte seed (mirror of
    /// `crypto.new_wallet(DEMO)` for a fixed seed).
    pub fn from_demo_seed(seed: &[u8; 32]) -> Wallet {
        let signing = SigningKey::from_bytes(seed);
        let public_key = hex_encode(&signing.verifying_key().to_bytes());
        let address = fortress_address(DEMO, &public_key).expect("demo address");
        Wallet {
            algorithm: DEMO.to_string(),
            public_key,
            private_key: hex_encode(seed),
            address,
        }
    }
}

/// `fortress/crypto.py::address` -- `"fort1" + sha3_256(alg + ":" +
/// raw_pubkey)[..40]`, with the same key-shape validation.
pub fn fortress_address(algorithm: &str, public_key: &str) -> Result<String> {
    if algorithm != DEMO && algorithm != PQC && algorithm != SLH {
        return Err(BridgeError::new("unsupported signature algorithm"));
    }
    let raw = hex_decode(public_key)
        .map_err(|_| BridgeError::new("invalid public key encoding"))?;
    if raw.is_empty() || raw.len() > 8192 {
        return Err(BridgeError::new("invalid public key length"));
    }
    if algorithm == DEMO && raw.len() != 32 {
        return Err(BridgeError::new("invalid Ed25519 public key length"));
    }
    if algorithm != DEMO {
        // PQ public keys travel as PEM text (hex-encoded).
        let pem_ok = raw.starts_with(b"-----BEGIN PUBLIC KEY-----\n")
            && raw
                .iter()
                .rposition(|b| !matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c))
                .map_or(false, |end| {
                    raw[..=end].ends_with(b"-----END PUBLIC KEY-----")
                });
        if !pem_ok {
            return Err(BridgeError::new("invalid PQ public key encoding"));
        }
    }
    let mut hasher = Sha3_256::new();
    hasher.update(algorithm.as_bytes());
    hasher.update(b":");
    hasher.update(&raw);
    Ok(format!("fort1{}", &hex_encode(&hasher.finalize())[..40]))
}

/// `fortress/crypto.py::sign` for the DEMO scheme.  PQ algorithms
/// raise (see module docs); unknown algorithms reproduce the Python
/// `ValueError` text.
pub fn fortress_sign(algorithm: &str, private_hex: &str, message: &[u8]) -> Result<String> {
    if algorithm == PQC || algorithm == SLH {
        return Err(BridgeError::new(PQ_UNSUPPORTED));
    }
    if algorithm != DEMO {
        return Err(BridgeError::new("unsupported signature algorithm"));
    }
    let private = hex_decode(private_hex)
        .map_err(|_| BridgeError::new("invalid private key encoding"))?;
    if private.len() != 32 {
        return Err(BridgeError::new("invalid Ed25519 private key"));
    }
    let seed: [u8; 32] = private.try_into().unwrap();
    let signing = SigningKey::from_bytes(&seed);
    Ok(hex_encode(&signing.sign(message).to_bytes()))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifyOutcome {
    Valid,
    Invalid,
    /// The scheme needs a PQ engine this port does not carry.
    Unsupported,
}

/// `fortress/crypto.py::verify`, three-valued: the Python function
/// returns a bool, where the PQ branch is answered by the PQ engines.
/// DEMO reproduces the Python guards exactly (key/signature lengths,
/// 2 MB message cap, any decoding failure is `Invalid`, mirroring
/// Python's catch-all `return False`).  Unknown algorithms are
/// `Invalid`, as in Python (no branch matches, falls through to
/// `return False`).
pub fn fortress_verify(
    algorithm: &str,
    public_hex: &str,
    message: &[u8],
    signature_hex: &str,
) -> VerifyOutcome {
    if algorithm == PQC || algorithm == SLH {
        return VerifyOutcome::Unsupported;
    }
    if algorithm != DEMO {
        return VerifyOutcome::Invalid;
    }
    let (Ok(public), Ok(signature)) = (hex_decode(public_hex), hex_decode(signature_hex)) else {
        return VerifyOutcome::Invalid;
    };
    if public.len() != 32 || signature.len() != 64 || message.len() > 2_000_000 {
        return VerifyOutcome::Invalid;
    }
    let pubkey: [u8; 32] = public.try_into().unwrap();
    let sig: [u8; 64] = signature.try_into().unwrap();
    let verifying = match VerifyingKey::from_bytes(&pubkey) {
        Ok(v) => v,
        Err(_) => return VerifyOutcome::Invalid,
    };
    let signature = ed25519_dalek::Signature::from_bytes(&sig);
    match verifying.verify(message, &signature) {
        Ok(()) => VerifyOutcome::Valid,
        Err(_) => VerifyOutcome::Invalid,
    }
}

/// Ed25519 public key (raw bytes) for a 32-byte seed.
pub fn ed25519_public_from_seed(seed: &[u8; 32]) -> [u8; 32] {
    SigningKey::from_bytes(seed).verifying_key().to_bytes()
}

/// Plain Ed25519 sign with a seed; returns the 64-byte signature.
pub fn ed25519_sign(seed: &[u8; 32], message: &[u8]) -> [u8; 64] {
    SigningKey::from_bytes(seed).sign(message).to_bytes()
}

/// Plain Ed25519 verify (the `cryptography` library call the Python
/// bridge modules use directly).
pub fn ed25519_verify(public: &[u8; 32], message: &[u8], signature: &[u8; 64]) -> bool {
    let verifying = match VerifyingKey::from_bytes(public) {
        Ok(v) => v,
        Err(_) => return false,
    };
    let signature = ed25519_dalek::Signature::from_bytes(signature);
    verifying.verify(message, &signature).is_ok()
}
