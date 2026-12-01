//! Chain access boundary.
//!
//! The runtime only ever talks to this trait, which keeps AI inference and
//! agent logic fully separated from consensus resources: a production
//! deployment would back this with the node RPC (Phase 2+); Phase 1 ships
//! exactly one implementation — an *in-process isolated testnet* driven by
//! fortress-core itself (`make_genesis` / `local_finalize` / `apply_tx`), so
//! capability, nonce and call-graph checks in tests are the chain's real
//! checks, not a mock's opinion. There is deliberately **no** implementation
//! that can reach the resident network in Phase 1.

use crate::capability::GrantView;
use crate::error::{FapError, FapResult};
use fortress_core::json::Json as CJson;
use std::sync::Mutex;

pub struct SubmitOutcome {
    pub height: i64,
    pub block_hash: String,
    /// Hash of the submitted tx (canonical digest), for idempotency records.
    pub tx_hash: String,
}

/// One committed transaction touching an address (Phase 2 wallet history).
#[derive(Debug, Clone, serde::Serialize)]
pub struct TxHistoryEntry {
    pub height: i64,
    pub tx_hash: String,
    pub kind: String,
    pub sender: String,
    pub recipient: String,
    pub amount: i64,
    /// Direction relative to the queried address: "out", "in" or "self".
    pub direction: String,
}

/// Aggregate chain statistics (Phase 2 network monitoring).
#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct ChainStats {
    pub height: i64,
    pub total_blocks: i64,
    pub total_txs: i64,
    pub validators: Option<i64>,
    pub contracts: i64,
    pub grants: i64,
}

pub trait ChainClient: Send + Sync {
    fn height(&self) -> FapResult<i64>;
    fn state_snapshot(&self) -> FapResult<CJson>;
    fn balance(&self, address: &str) -> FapResult<i64> {
        let state = self.state_snapshot()?;
        Ok(state
            .get("balances")
            .and_then(|b| b.get(address))
            .and_then(|v| v.as_int())
            .unwrap_or(0) as i64)
    }
    /// The nonce the *next* transaction from this account must carry.
    /// Chain convention: stored nonce starts at 0 and a tx is valid iff
    /// `tx.nonce == stored + 1`, so this returns stored + 1.
    fn nonce(&self, address: &str) -> FapResult<i64> {
        let state = self.state_snapshot()?;
        let stored = state
            .get("nonces")
            .and_then(|b| b.get(address))
            .and_then(|v| v.as_int())
            .unwrap_or(0) as i64;
        Ok(stored + 1)
    }
    fn grant(&self, owner: &str) -> FapResult<Option<GrantView>> {
        let state = self.state_snapshot()?;
        GrantView::from_state(&state, owner)
    }
    fn contracts_snapshot(&self) -> FapResult<CJson> {
        let state = self.state_snapshot()?;
        Ok(state.get("contracts").cloned().unwrap_or(CJson::Null))
    }
    /// Dry-run a tx against a cloned state at the next height. No mutation.
    fn simulate(&self, tx: &CJson) -> FapResult<()>;
    /// Locate a previously submitted tx by its canonical digest. Used by
    /// restart recovery to reconcile in-flight steps instead of
    /// re-executing them. Default: unknown.
    fn find_tx(&self, _tx_hash: &str) -> FapResult<Option<i64>> {
        Ok(None)
    }
    /// Committed transactions involving `address` (as sender or
    /// recipient), newest first, capped at `limit`. Default: unsupported
    /// (empty) — read-only chain views may not retain full history.
    fn tx_history(&self, _address: &str, _limit: usize) -> FapResult<Vec<TxHistoryEntry>> {
        Ok(vec![])
    }
    /// Aggregate statistics for monitoring. The default derives what it
    /// can from height + state; full implementations override.
    fn chain_stats(&self) -> FapResult<ChainStats> {
        let state = self.state_snapshot()?;
        let count = |k: &str| {
            state.get(k).and_then(|m| m.as_map()).map(|m| m.len() as i64).unwrap_or(0)
        };
        Ok(ChainStats {
            height: self.height()?,
            total_blocks: self.height()?,
            total_txs: 0,
            validators: None,
            contracts: count("contracts"),
            grants: count("agents"),
        })
    }
    /// Submit a tx as its own block (local testnet semantics).
    fn submit(&self, tx: &CJson) -> FapResult<SubmitOutcome>;
    /// Compact, LLM-safe context summary (public data only).
    fn context_summary(&self, owner: &str) -> FapResult<serde_json::Value> {
        let state = self.state_snapshot()?;
        let height = self.height()?;
        let grant = GrantView::from_state(&state, owner)?;
        let contracts: Vec<serde_json::Value> = state
            .get("contracts")
            .and_then(|c| c.as_map())
            .map(|m| {
                m.iter()
                    .map(|(addr, obj)| {
                        serde_json::json!({
                            "address": addr,
                            "name": obj.get("program").and_then(|p| p.get("name")).and_then(|n| n.as_str()).unwrap_or(""),
                            "storage": crate::convert::to_serde(obj.get("storage").unwrap_or(&CJson::Null)),
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();
        Ok(serde_json::json!({
            "height": height,
            "state_root": fortress_core::core::state_root(&state),
            "owner": owner,
            "owner_balance": self.balance(owner)?,
            "grant": grant.as_ref().map(|g| serde_json::json!({
                "agent_address": g.agent_address,
                "max_transfer": g.max_transfer,
                "max_total": g.max_total,
                "expires_height": g.expires_height,
                "calls_used": g.calls_used,
                "remaining_calls": g.remaining_calls(),
                "spent": g.spent,
                "allowed_calls": g.raw.get("allowed_calls").cloned().unwrap_or(serde_json::Value::Null),
            })),
            "contracts": contracts,
        }))
    }
}

/// In-process isolated testnet backed by fortress-core.
pub struct LocalChainClient {
    inner: Mutex<LocalInner>,
}

struct LocalInner {
    chain: CJson,
    validators: Vec<CJson>,
    genesis_hash: String,
}

impl LocalChainClient {
    /// Create a fresh chain. `owner` is the funded genesis account wallet;
    /// `validators` are 4 (or 7) full wallet records used by local_finalize.
    pub fn new(owner_wallet: &CJson, validators: Vec<CJson>, supply: i64) -> FapResult<Self> {
        let owner_address = owner_wallet
            .get("address")
            .and_then(|v| v.as_str())
            .ok_or_else(|| FapError::Invalid("owner wallet missing address".into()))?
            .to_string();
        let validator_ids: Vec<CJson> = validators
            .iter()
            .map(|w| {
                let mut m = std::collections::BTreeMap::new();
                m.insert(
                    "algorithm".into(),
                    CJson::Str(w.get("algorithm").and_then(|v| v.as_str()).unwrap_or("").to_string()),
                );
                m.insert(
                    "public_key".into(),
                    CJson::Str(w.get("public_key").and_then(|v| v.as_str()).unwrap_or("").to_string()),
                );
                CJson::Object(m)
            })
            .collect();
        let mut chain = fortress_core::core::make_genesis(
            &owner_address,
            &validator_ids,
            supply as i128,
            None,
            Some("slim-v2"),
        )?;
        // `origin` is what verify_chain anchors on; persistence layers add it.
        if let Some(map) = chain.as_map_mut() {
            let mut origin = std::collections::BTreeMap::new();
            origin.insert("initial_address".into(), CJson::Str(owner_address));
            origin.insert("supply".into(), CJson::Int(supply as i128));
            map.insert("origin".into(), CJson::Object(origin));
        }
        let genesis_hash = chain
            .get("genesis")
            .and_then(|g| g.get("hash"))
            .and_then(|h| h.as_str())
            .unwrap_or("")
            .to_string();
        Ok(Self { inner: Mutex::new(LocalInner { chain, validators, genesis_hash }) })
    }

    pub fn genesis_hash(&self) -> String {
        self.inner.lock().unwrap().genesis_hash.clone()
    }

    /// Full-chain replay verification (fortress-core `verify_chain`).
    pub fn verify_chain(&self) -> FapResult<()> {
        let inner = self.inner.lock().unwrap();
        Ok(fortress_core::core::verify_chain(&inner.chain)?)
    }
}

impl ChainClient for LocalChainClient {
    fn height(&self) -> FapResult<i64> {
        let inner = self.inner.lock().unwrap();
        Ok(inner.chain.get("blocks").and_then(|b| b.as_list()).map(|l| l.len() as i64).unwrap_or(0))
    }

    fn state_snapshot(&self) -> FapResult<CJson> {
        let inner = self.inner.lock().unwrap();
        Ok(inner.chain.get("state").cloned().unwrap_or(CJson::Null))
    }

    fn simulate(&self, tx: &CJson) -> FapResult<()> {
        let inner = self.inner.lock().unwrap();
        let mut state = inner.chain.get("state").cloned().unwrap_or(CJson::Null);
        let height = inner.chain.get("blocks").and_then(|b| b.as_list()).map(|l| l.len() as i128).unwrap_or(0) + 1;
        fortress_core::core::apply_tx(&mut state, tx, height, Some(&inner.genesis_hash))
            .map_err(FapError::from)?;
        Ok(())
    }

    fn find_tx(&self, tx_hash: &str) -> FapResult<Option<i64>> {
        let inner = self.inner.lock().unwrap();
        let blocks = inner.chain.get("blocks").and_then(|b| b.as_list()).cloned().unwrap_or_default();
        for (idx, block) in blocks.iter().enumerate() {
            if let Some(txs) = block.get("transactions").and_then(|t| t.as_list()) {
                for tx in txs {
                    if fortress_core::json::digest(tx) == tx_hash {
                        return Ok(Some(idx as i64 + 1));
                    }
                }
            }
        }
        Ok(None)
    }

    fn submit(&self, tx: &CJson) -> FapResult<SubmitOutcome> {
        let mut inner = self.inner.lock().unwrap();
        let tx_hash = fortress_core::json::digest(tx);
        let validators = inner.validators.clone();
        let block = fortress_core::core::local_finalize(&mut inner.chain, std::slice::from_ref(tx), &validators)
            .map_err(FapError::from)?;
        let height = inner.chain.get("blocks").and_then(|b| b.as_list()).map(|l| l.len() as i64).unwrap_or(0);
        let block_hash = block.get("hash").and_then(|h| h.as_str()).unwrap_or("").to_string();
        Ok(SubmitOutcome { height, block_hash, tx_hash })
    }

    fn tx_history(&self, address: &str, limit: usize) -> FapResult<Vec<TxHistoryEntry>> {
        let inner = self.inner.lock().unwrap();
        let blocks = inner.chain.get("blocks").and_then(|b| b.as_list()).cloned().unwrap_or_default();
        let mut out = vec![];
        for (idx, block) in blocks.iter().enumerate() {
            let Some(txs) = block.get("transactions").and_then(|t| t.as_list()) else {
                continue;
            };
            for tx in txs {
                let sender = tx.get("sender").and_then(|v| v.as_str()).unwrap_or("");
                let recipient = tx.get("recipient").and_then(|v| v.as_str()).unwrap_or("");
                if sender != address && recipient != address {
                    continue;
                }
                let direction = if sender == address && recipient == address {
                    "self"
                } else if sender == address {
                    "out"
                } else {
                    "in"
                };
                out.push(TxHistoryEntry {
                    height: idx as i64 + 1,
                    tx_hash: fortress_core::json::digest(tx),
                    kind: tx.get("kind").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                    sender: sender.to_string(),
                    recipient: recipient.to_string(),
                    amount: tx.get("amount").and_then(|v| v.as_int()).unwrap_or(0) as i64,
                    direction: direction.to_string(),
                });
            }
        }
        out.reverse(); // newest first
        out.truncate(limit);
        Ok(out)
    }

    fn chain_stats(&self) -> FapResult<ChainStats> {
        let inner = self.inner.lock().unwrap();
        let blocks = inner.chain.get("blocks").and_then(|b| b.as_list()).cloned().unwrap_or_default();
        let total_txs: i64 = blocks
            .iter()
            .map(|b| b.get("transactions").and_then(|t| t.as_list()).map(|l| l.len() as i64).unwrap_or(0))
            .sum();
        let validators = inner
            .chain
            .get("genesis")
            .and_then(|g| g.get("validator_set"))
            .and_then(|v| v.as_list())
            .map(|l| l.len() as i64);
        let state = inner.chain.get("state").cloned().unwrap_or(CJson::Null);
        let count = |k: &str| state.get(k).and_then(|m| m.as_map()).map(|m| m.len() as i64).unwrap_or(0);
        Ok(ChainStats {
            height: blocks.len() as i64,
            total_blocks: blocks.len() as i64,
            total_txs,
            validators,
            contracts: count("contracts"),
            grants: count("agents"),
        })
    }
}

#[cfg(test)]
pub mod testutil {
    use super::*;
    use crate::keystore;

    /// Owner (ML-DSA-65) + 4 ed25519-demo validators + fresh local chain.
    pub fn test_chain(supply: i64) -> (LocalChainClient, CJson, Vec<CJson>) {
        let owner = keystore::new_wallet(keystore::ALG_ML_DSA).unwrap();
        let validators: Vec<CJson> = (0..4)
            .map(|_| keystore::new_wallet(keystore::ALG_ED25519_DEMO).unwrap())
            .collect();
        let chain = LocalChainClient::new(&owner, validators.clone(), supply).unwrap();
        (chain, owner, validators)
    }
}

#[cfg(test)]
mod tests {
    use super::testutil::*;
    use super::*;

    #[test]
    fn genesis_state_is_queryable() {
        let (chain, owner, _) = test_chain(1_000_000);
        let addr = owner.get("address").and_then(|v| v.as_str()).unwrap().to_string();
        assert_eq!(chain.height().unwrap(), 0);
        assert_eq!(chain.balance(&addr).unwrap(), 1_000_000);
        assert!(chain.grant(&addr).unwrap().is_none());
    }
}
