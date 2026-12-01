//! FORTYX-side lab chain: a wETH ledger plus lock records whose
//! attestation semantics mirror `fortress/bridge.py` (see
//! rust-port/bridge-tools/src/internal.rs):
//!
//!   message = "FORTRESS/BRIDGE-ATTEST/V1\0" ||
//!             canonical_json({genesis, action, lock_id, amount,
//!                             owner, dest_evm})
//!
//! with canonical_json = CPython json.dumps(sort_keys=True,
//! separators=(",", ":"), ensure_ascii=True). Validators are DEMO
//! Ed25519 keys in the lab (production: ML-DSA-65; the threshold
//! check below is algorithm-agnostic in shape — it counts distinct
//! registered signers with valid signatures).

use std::collections::BTreeMap;

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};

use crate::eth::hex_encode;

pub const DOMAIN_BRIDGE: &[u8] = b"FORTRESS/BRIDGE-ATTEST/V1\0";
pub const LAB_GENESIS: &str = "fortyx-sepolia-lab-genesis-v1";

/// CPython-compatible canonical JSON for the flat attestation object.
pub fn canonical_attestation_json(
    genesis: &str,
    action: &str,
    lock_id: &str,
    amount: u128,
    owner: &str,
    dest_evm: &str,
) -> Vec<u8> {
    // Keys sorted alphabetically: action, amount, dest_evm, genesis,
    // lock_id, owner.
    let mut out = Vec::new();
    out.extend_from_slice(b"{\"action\":");
    escape_json_string(&mut out, action);
    out.extend_from_slice(b",\"amount\":");
    out.extend_from_slice(amount.to_string().as_bytes());
    out.extend_from_slice(b",\"dest_evm\":");
    escape_json_string(&mut out, dest_evm);
    out.extend_from_slice(b",\"genesis\":");
    escape_json_string(&mut out, genesis);
    out.extend_from_slice(b",\"lock_id\":");
    escape_json_string(&mut out, lock_id);
    out.extend_from_slice(b",\"owner\":");
    escape_json_string(&mut out, owner);
    out.push(b'}');
    out
}

fn escape_json_string(out: &mut Vec<u8>, s: &str) {
    out.push(b'"');
    for c in s.chars() {
        match c {
            '"' => out.extend_from_slice(b"\\\""),
            '\\' => out.extend_from_slice(b"\\\\"),
            '\n' => out.extend_from_slice(b"\\n"),
            '\r' => out.extend_from_slice(b"\\r"),
            '\t' => out.extend_from_slice(b"\\t"),
            '\u{08}' => out.extend_from_slice(b"\\b"),
            '\u{0c}' => out.extend_from_slice(b"\\f"),
            c if (' '..='~').contains(&c) => out.push(c as u8),
            c => {
                let n = c as u32;
                if n <= 0xFFFF {
                    out.extend_from_slice(format!("\\u{n:04x}").as_bytes());
                } else {
                    let v = n - 0x1_0000;
                    let hi = 0xD800 + (v >> 10);
                    let lo = 0xDC00 + (v & 0x3FF);
                    out.extend_from_slice(format!("\\u{hi:04x}\\u{lo:04x}").as_bytes());
                }
            }
        }
    }
    out.push(b'"');
}

pub fn sha3_256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(data);
    let out = h.finalize();
    let mut b = [0u8; 32];
    b.copy_from_slice(&out);
    b
}

/// The lock fields an attestation binds (mirrors LockRef).
#[derive(Debug, Clone)]
pub struct LockRef {
    pub lock_id: String, // 0x-prefixed hex of the Sepolia lock id
    pub amount: u128,
    pub owner: String,    // FORTYX-side account
    pub dest_evm: String, // 0x-prefixed EVM address bound to the action
}

pub fn attestation_message(genesis: &str, action: &str, lock: &LockRef) -> Vec<u8> {
    let mut out = DOMAIN_BRIDGE.to_vec();
    out.extend_from_slice(&canonical_attestation_json(
        genesis,
        action,
        &lock.lock_id,
        lock.amount,
        &lock.owner,
        &lock.dest_evm,
    ));
    out
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Attestation {
    pub public_key: String, // hex, 32 bytes
    pub signature: String,  // hex, 64 bytes
}

pub fn attest(key: &SigningKey, genesis: &str, action: &str, lock: &LockRef) -> Attestation {
    let msg = attestation_message(genesis, action, lock);
    let sig: Signature = key.sign(&msg);
    Attestation {
        public_key: hex_encode(key.verifying_key().as_bytes()),
        signature: hex_encode(&sig.to_bytes()),
    }
}

/// Count distinct registered validators with a valid signature;
/// Ok(()) iff the count reaches `threshold`.
pub fn verify_attestations(
    validators: &[VerifyingKey],
    threshold: usize,
    genesis: &str,
    action: &str,
    lock: &LockRef,
    attestations: &[Attestation],
) -> Result<usize, String> {
    let msg = attestation_message(genesis, action, lock);
    let mut seen: Vec<String> = Vec::new();
    let mut valid = 0usize;
    for att in attestations {
        let pk_bytes = crate::eth::hex_decode(&att.public_key)?;
        if pk_bytes.len() != 32 {
            return Err("attestation public key must be 32 bytes".into());
        }
        let mut pk = [0u8; 32];
        pk.copy_from_slice(&pk_bytes);
        let vk = VerifyingKey::from_bytes(&pk).map_err(|e| format!("bad pubkey: {e}"))?;
        if !validators.iter().any(|v| v.as_bytes() == &pk) {
            return Err("attestation from unregistered validator".into());
        }
        if seen.contains(&att.public_key) {
            return Err("duplicate attestation".into());
        }
        let sig_bytes = crate::eth::hex_decode(&att.signature)?;
        if sig_bytes.len() != 64 {
            return Err("attestation signature must be 64 bytes".into());
        }
        let mut sb = [0u8; 64];
        sb.copy_from_slice(&sig_bytes);
        let sig = Signature::from_bytes(&sb);
        vk.verify(&msg, &sig)
            .map_err(|_| "attestation signature invalid".to_string())?;
        seen.push(att.public_key.clone());
        valid += 1;
    }
    if valid < threshold {
        return Err(format!(
            "attestation threshold not met: {valid} < {threshold}"
        ));
    }
    Ok(valid)
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum LockStatus {
    Observed,
    Minted,
    Burned,
    Released,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LabLock {
    pub lock_id: String,        // 0x hex of Sepolia lock id
    #[serde(with = "crate::u128s")]
    pub amount: u128, // wei
    pub owner: String,          // FORTYX-side account that receives wETH
    pub sepolia_sender: String, // 0x address that locked (release recipient)
    pub dest_fortyx_hash: String, // bytes32 supplied at lock time
    pub source_tx: String,      // Sepolia lock tx hash
    pub status: LockStatus,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LabChain {
    pub balances: BTreeMap<String, String>, // account -> wei (decimal string)
    pub locks: BTreeMap<String, LabLock>,   // lock_id -> record
    #[serde(with = "crate::u128s")]
    pub total_minted: u128,
    #[serde(with = "crate::u128s")]
    pub total_burned: u128,
}

impl LabChain {
    pub fn balance(&self, account: &str) -> u128 {
        self.balances
            .get(account)
            .map(|s| s.parse::<u128>().unwrap_or(0))
            .unwrap_or(0)
    }

    fn set_balance(&mut self, account: &str, value: u128) {
        self.balances.insert(account.to_string(), value.to_string());
    }

    /// Register an observed Sepolia lock. Idempotent at the record
    /// level is NOT assumed: registering the same lock twice is an
    /// error so coordinator bugs surface loudly.
    pub fn register_lock(&mut self, lock: LabLock) -> Result<(), String> {
        if self.locks.contains_key(&lock.lock_id) {
            return Err(format!("lock already registered: {}", lock.lock_id));
        }
        self.locks.insert(lock.lock_id.clone(), lock);
        Ok(())
    }

    pub fn mint(
        &mut self,
        lock_id: &str,
        validators: &[VerifyingKey],
        threshold: usize,
        gateway_evm: &str,
        attestations: &[Attestation],
    ) -> Result<(), String> {
        let lock = self
            .locks
            .get(lock_id)
            .ok_or_else(|| format!("unknown lock: {lock_id}"))?;
        if lock.status != LockStatus::Observed {
            return Err(format!("lock not in Observed state: {lock_id}"));
        }
        let lref = LockRef {
            lock_id: lock.lock_id.clone(),
            amount: lock.amount,
            owner: lock.owner.clone(),
            dest_evm: gateway_evm.to_string(),
        };
        verify_attestations(validators, threshold, LAB_GENESIS, "mint", &lref, attestations)?;
        let amount = lock.amount;
        let owner = lock.owner.clone();
        let new_balance = self.balance(&owner) + amount;
        self.set_balance(&owner, new_balance);
        self.total_minted += amount;
        self.locks.get_mut(lock_id).unwrap().status = LockStatus::Minted;
        Ok(())
    }

    pub fn burn(&mut self, lock_id: &str, owner: &str) -> Result<(), String> {
        let lock = self
            .locks
            .get(lock_id)
            .ok_or_else(|| format!("unknown lock: {lock_id}"))?;
        if lock.status != LockStatus::Minted {
            return Err(format!("lock not in Minted state: {lock_id}"));
        }
        if lock.owner != owner {
            return Err("burn by non-owner".into());
        }
        let amount = lock.amount;
        let bal = self.balance(owner);
        if bal < amount {
            return Err("insufficient wETH balance to burn".into());
        }
        self.set_balance(owner, bal - amount);
        self.total_burned += amount;
        self.locks.get_mut(lock_id).unwrap().status = LockStatus::Burned;
        Ok(())
    }

    pub fn mark_released(
        &mut self,
        lock_id: &str,
        validators: &[VerifyingKey],
        threshold: usize,
        attestations: &[Attestation],
    ) -> Result<(), String> {
        let lock = self
            .locks
            .get(lock_id)
            .ok_or_else(|| format!("unknown lock: {lock_id}"))?;
        if lock.status != LockStatus::Burned {
            return Err(format!("lock not in Burned state: {lock_id}"));
        }
        let lref = LockRef {
            lock_id: lock.lock_id.clone(),
            amount: lock.amount,
            owner: lock.owner.clone(),
            dest_evm: lock.sepolia_sender.clone(),
        };
        verify_attestations(validators, threshold, LAB_GENESIS, "release", &lref, attestations)?;
        self.locks.get_mut(lock_id).unwrap().status = LockStatus::Released;
        Ok(())
    }

    /// Escrow accounting invariants:
    /// - circulating supply == minted - burned
    /// - every lock's state is consistent with the totals it implies
    pub fn verify_invariants(&self) -> Result<(), String> {
        let supply: u128 = self.balances.values().map(|s| s.parse::<u128>().unwrap_or(0)).sum();
        if supply != self.total_minted - self.total_burned {
            return Err(format!(
                "supply mismatch: balances sum {supply} != minted {} - burned {}",
                self.total_minted, self.total_burned
            ));
        }
        let mut minted_sum = 0u128;
        let mut burned_sum = 0u128;
        for lock in self.locks.values() {
            match lock.status {
                LockStatus::Minted => minted_sum += lock.amount,
                LockStatus::Burned | LockStatus::Released => {
                    minted_sum += lock.amount;
                    burned_sum += lock.amount;
                }
                LockStatus::Observed => {}
            }
        }
        if minted_sum != self.total_minted || burned_sum != self.total_burned {
            return Err("lock-state totals disagree with ledger totals".into());
        }
        Ok(())
    }
}
