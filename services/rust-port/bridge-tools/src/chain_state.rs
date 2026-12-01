//! A read-only view over the FORTYX chain-state fields the bridge
//! coordinators consume: the validator `registry` (for attester-set
//! construction) and the `bridge_locks` table.
//!
//! The Python coordinators receive the live chain-state dict and read
//! these fields out of it.  This view deliberately models *only* the
//! fields the bridge tools touch, in the state's own terms (registry
//! members keep insertion order, exactly like the Python dict); the
//! chain's own state representation stays with the chain port.  Build
//! it from a JSON document of the same shape as the Python state dict
//! with [`ChainStateView::from_state_json`].

use serde_json::Value;

use crate::{BridgeError, Result};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistryMember {
    pub algorithm: String,
    pub public_key: String,
}

/// One `bridge_locks` record (the shape `fortress/bridge.py` writes:
/// `{id, owner, dest_evm, amount, status, height}`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BridgeLock {
    pub id: String,
    pub owner: String,
    pub dest_evm: String,
    pub amount: u64,
    pub status: String,
    pub height: Option<i128>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ChainStateView {
    /// `(address, member)` pairs in registry insertion order.
    pub registry: Vec<(String, RegistryMember)>,
    /// `(lock_id, lock)` pairs.
    pub bridge_locks: Vec<(String, BridgeLock)>,
    /// `state["genesis_hash"]` (the NEAR coordinator's
    /// `expected_lock_id` reads it from the state).
    pub genesis_hash: Option<String>,
}

impl ChainStateView {
    pub fn get_lock(&self, lock_id: &str) -> Option<&BridgeLock> {
        self.bridge_locks
            .iter()
            .find(|(id, _)| id == lock_id)
            .map(|(_, lock)| lock)
    }

    /// Insert or replace a lock (test/scenario construction; mirrors
    /// assigning `state["bridge_locks"][lock_id] = lock`).
    pub fn set_lock(&mut self, lock: BridgeLock) {
        if let Some(slot) = self.bridge_locks.iter_mut().find(|(id, _)| *id == lock.id) {
            slot.1 = lock;
        } else {
            let id = lock.id.clone();
            self.bridge_locks.push((id, lock));
        }
    }

    /// Build the view from a JSON document shaped like the Python
    /// chain-state dict.  Missing `registry` / `bridge_locks` read as
    /// empty, like the Python `.get(...) or {}` idiom.
    pub fn from_state_json(state: &Value) -> Result<Self> {
        let mut view = ChainStateView::default();
        if let Some(registry) = state.get("registry").and_then(Value::as_object) {
            for (address, member) in registry {
                let algorithm = member
                    .get("algorithm")
                    .and_then(Value::as_str)
                    .ok_or_else(|| BridgeError::new("registry member missing algorithm"))?;
                let public_key = member
                    .get("public_key")
                    .and_then(Value::as_str)
                    .ok_or_else(|| BridgeError::new("registry member missing public_key"))?;
                view.registry.push((
                    address.clone(),
                    RegistryMember {
                        algorithm: algorithm.to_string(),
                        public_key: public_key.to_string(),
                    },
                ));
            }
        }
        if let Some(locks) = state.get("bridge_locks").and_then(Value::as_object) {
            for (lock_id, lock) in locks {
                let get_str = |key: &str| -> Result<String> {
                    lock.get(key)
                        .and_then(Value::as_str)
                        .map(str::to_string)
                        .ok_or_else(|| BridgeError::new(format!("bridge lock missing {key}")))
                };
                let amount = lock
                    .get("amount")
                    .and_then(Value::as_i64)
                    .ok_or_else(|| BridgeError::new("bridge lock missing amount"))?;
                view.bridge_locks.push((
                    lock_id.clone(),
                    BridgeLock {
                        id: get_str("id").unwrap_or_else(|_| lock_id.clone()),
                        owner: get_str("owner")?,
                        dest_evm: get_str("dest_evm")?,
                        amount: amount as u64,
                        status: get_str("status")?,
                        height: lock.get("height").and_then(Value::as_i64).map(i128::from),
                    },
                ));
            }
        }
        view.genesis_hash = state
            .get("genesis_hash")
            .and_then(Value::as_str)
            .map(str::to_string);
        Ok(view)
    }
}
