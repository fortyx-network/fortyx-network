//! Deterministic core of the internal bridge (`fortress/bridge.py`):
//! lock-id derivation, attestation messages and the gateway EVM
//! addresses the two external legs use as their internal destination.
//!
//! The state-transition engine (`apply_bridge`) is consensus code and
//! is NOT part of this port; it lives with the chain implementation.

use crate::canonical::{digest, Json};
use crate::{BridgeError, Result};

/// `fortress/bridge.py`: `DOMAIN_BRIDGE`.
pub const DOMAIN_BRIDGE: &[u8] = b"FORTRESS/BRIDGE-ATTEST/V1\0";

/// `fortress/bridge.py::lock_id_for` -- deterministic lock id bound to
/// the lock transaction's sender+nonce (`genesis` may be None/null).
pub fn lock_id_for(genesis_hash: Option<&str>, sender: &str, nonce: i128) -> String {
    digest(&Json::Object(vec![
        ("bridge".into(), Json::from("lock-v1")),
        (
            "genesis".into(),
            genesis_hash.map_or(Json::Null, Json::from),
        ),
        ("sender".into(), Json::from(sender)),
        ("nonce".into(), Json::Int(nonce)),
    ]))
}

/// The fields of a lock record the attestation message binds
/// (`lock["id"]`, `lock["amount"]`, `lock["owner"]`, `lock["dest_evm"]`).
pub struct LockRef<'a> {
    pub id: &'a str,
    pub amount: u64,
    pub owner: &'a str,
    pub dest_evm: &'a str,
}

/// `fortress/bridge.py::attestation_message`.
pub fn attestation_message(
    genesis_hash: Option<&str>,
    action: &str,
    lock: &LockRef<'_>,
) -> Result<Vec<u8>> {
    if action != "mint" && action != "release" {
        return Err(BridgeError::new("unknown bridge attestation action"));
    }
    let body = crate::canonical::canonical(&Json::Object(vec![
        (
            "genesis".into(),
            genesis_hash.map_or(Json::Null, Json::from),
        ),
        ("action".into(), Json::from(action)),
        ("lock_id".into(), Json::from(lock.id)),
        ("amount".into(), Json::from(lock.amount)),
        ("owner".into(), Json::from(lock.owner)),
        ("dest_evm".into(), Json::from(lock.dest_evm)),
    ]));
    let mut out = Vec::with_capacity(DOMAIN_BRIDGE.len() + body.len());
    out.extend_from_slice(DOMAIN_BRIDGE);
    out.extend_from_slice(&body);
    Ok(out)
}

/// One internal bridge attestation record (`bridge.attest` output:
/// `{"algorithm", "public_key", "signature"}`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InternalAttestation {
    pub algorithm: String,
    pub public_key: String,
    pub signature: String,
}

impl InternalAttestation {
    pub fn to_json(&self) -> crate::canonical::Json {
        crate::canonical::Json::Object(vec![
            ("algorithm".into(), self.algorithm.clone().into()),
            ("public_key".into(), self.public_key.clone().into()),
            ("signature".into(), self.signature.clone().into()),
        ])
    }
}

/// The release-policy package both coordinators return from
/// `build_release_policy`: `{"lock_id", "attestations"}`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleasePolicy {
    pub lock_id: String,
    pub attestations: Vec<InternalAttestation>,
}

/// `fortress/bridge.py::attest` -- validator-side helper: sign a
/// bridge attestation for a lock record.  DEMO wallets sign exactly
/// like Python; PQ wallets need the chain's PQ engines (see
/// [`crate::wallet`]) and raise here.
pub fn attest(
    wallet: &crate::wallet::Wallet,
    genesis_hash: Option<&str>,
    action: &str,
    lock: &LockRef<'_>,
) -> Result<InternalAttestation> {
    let message = attestation_message(genesis_hash, action, lock)?;
    let signature = crate::wallet::fortress_sign(&wallet.algorithm, &wallet.private_key, &message)?;
    Ok(InternalAttestation {
        algorithm: wallet.algorithm.clone(),
        public_key: wallet.public_key.clone(),
        signature,
    })
}

fn gateway_evm_address(tag: &str) -> String {
    let d = digest(&Json::Object(vec![("bridge".into(), Json::from(tag))]));
    format!("0x{}", &d[..40])
}

/// `fortress/solana_bridge.py`: `GATEWAY_EVM_ADDRESS`.
pub fn solana_gateway_evm_address() -> String {
    gateway_evm_address("fortyx-solana-gateway-v1")
}

/// `fortress/near_bridge.py`: `GATEWAY_EVM_ADDRESS`.
pub fn near_gateway_evm_address() -> String {
    gateway_evm_address("fortyx-near-gateway-v1")
}
