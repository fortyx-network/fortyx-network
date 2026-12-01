//! FAP capability layer.
//!
//! The on-chain grant is the source of truth and its checks are *not*
//! re-implemented: contract-call authorisation delegates to fortress-core's
//! `AgentCallScope` (the byte-compatible Rust port of
//! `fortress/agent_capability.py`), and transfer checks mirror core's
//! `agent_transfer` validation order with the chain's exact error strings.
//! FAP adds its own layer on top: a per-agent daily spend cap, a local
//! revocation latch, and budget accounting keyed by agent ID.

use crate::error::{FapError, FapResult};
use fortress_core::capability::AgentCallScope;
use fortress_core::json::Json as CJson;
use serde::{Deserialize, Serialize};

/// A snapshot of one owner's on-chain agent grant.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GrantView {
    pub owner: String,
    pub algorithm: String,
    pub public_key: String,
    /// Address derived from the agent key (the agent's on-chain identity).
    pub agent_address: String,
    pub max_transfer: i64,
    #[serde(default)]
    pub max_total: Option<i64>,
    #[serde(default)]
    pub allow_recipients: Vec<String>,
    pub expires_height: i64,
    #[serde(default)]
    pub calls_used: i64,
    /// Cumulative FYX spent under this grant (state `agent_spent`).
    #[serde(default)]
    pub spent: i64,
    #[serde(default)]
    pub max_calls: Option<i64>,
    #[serde(default)]
    pub max_call_gas: Option<i64>,
    /// Raw grant JSON (serde form) for audit/debugging; contains no secrets.
    pub raw: serde_json::Value,
    #[serde(skip)]
    pub scope: Option<AgentCallScope>,
}

impl GrantView {
    /// Read the grant for `owner` out of a chain state snapshot.
    /// Returns None when no grant exists (never granted, or revoked —
    /// revocation deletes the entry on-chain).
    pub fn from_state(state: &CJson, owner: &str) -> FapResult<Option<GrantView>> {
        let Some(grant) = state.get("agents").and_then(|a| a.get(owner)) else {
            return Ok(None);
        };
        let scope = AgentCallScope::from_grant(grant).map_err(FapError::from)?;
        let s = |k: &str| grant.get(k).and_then(|v| v.as_str()).unwrap_or("").to_string();
        let i = |k: &str| grant.get(k).and_then(|v| v.as_int()).unwrap_or(0);
        let opt_i = |k: &str| grant.get(k).and_then(|v| v.as_int()).map(|n| n as i64);
        let allow_recipients = grant
            .get("allow_recipients")
            .and_then(|v| v.as_list())
            .map(|items| {
                items
                    .iter()
                    .filter_map(|x| x.as_str().map(|s| s.to_string()))
                    .collect()
            })
            .unwrap_or_default();
        let agent_address = fortress_core::crypto::address(&s("algorithm"), &s("public_key"))?;
        let spent = state
            .get("agent_spent")
            .and_then(|m| m.get(owner))
            .and_then(|v| v.as_int())
            .unwrap_or(0);
        Ok(Some(GrantView {
            owner: owner.to_string(),
            algorithm: s("algorithm"),
            public_key: s("public_key"),
            agent_address,
            max_transfer: i("max_transfer") as i64,
            max_total: opt_i("max_total"),
            allow_recipients,
            expires_height: i("expires_height") as i64,
            calls_used: i("calls_used") as i64,
            spent: spent as i64,
            max_calls: opt_i("max_calls"),
            max_call_gas: opt_i("max_call_gas"),
            raw: crate::convert::to_serde(grant),
            scope,
        }))
    }

    pub fn expired_at(&self, height: i64) -> bool {
        height > self.expires_height
    }

    pub fn remaining_calls(&self) -> Option<i64> {
        self.max_calls.map(|m| (m - self.calls_used).max(0))
    }
}

/// FAP-level capability: on-chain grant + local extensions.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FapCapability {
    /// Per-UTC-day FYX spend cap for this agent (None = no FAP-level cap;
    /// the on-chain max_total still applies).
    #[serde(default)]
    pub daily_spend_cap: Option<i64>,
    /// Local revocation latch. Set when the operator revokes locally or the
    /// on-chain grant disappears; once set, everything is denied until the
    /// operator explicitly clears it after re-checking the chain.
    #[serde(default)]
    pub locally_revoked: bool,
}

impl Default for FapCapability {
    fn default() -> Self {
        Self { daily_spend_cap: None, locally_revoked: false }
    }
}

impl FapCapability {
    /// Transfer authorisation, mirroring core's check order and strings,
    /// then the FAP daily cap.
    pub fn authorize_transfer(
        &self,
        grant: &GrantView,
        height: i64,
        recipient: &str,
        amount: i64,
        spent_today: i64,
    ) -> FapResult<()> {
        if self.locally_revoked {
            return Err(FapError::Denied("AI agent delegation revoked".into()));
        }
        if grant.expired_at(height) {
            return Err(FapError::Denied("AI agent delegation expired".into()));
        }
        if amount <= 0 {
            return Err(FapError::Denied("invalid transfer payload".into()));
        }
        if amount > grant.max_transfer {
            return Err(FapError::Denied("AI agent transfer limit exceeded".into()));
        }
        if !grant.allow_recipients.is_empty() && !grant.allow_recipients.iter().any(|r| r == recipient) {
            return Err(FapError::Denied("AI agent recipient not allowed".into()));
        }
        if let Some(cap) = grant.max_total {
            if grant.spent + amount > cap {
                return Err(FapError::Denied("AI agent cumulative limit exceeded".into()));
            }
        }
        if let Some(daily) = self.daily_spend_cap {
            if spent_today + amount > daily {
                return Err(FapError::Denied("AI agent daily spend limit exceeded".into()));
            }
        }
        Ok(())
    }

    /// Contract-call authorisation via the chain's own scope implementation,
    /// including the conservative nested-INVOKE call-graph walk.
    pub fn authorize_call(
        &self,
        grant: &GrantView,
        height: i64,
        contracts_state: &CJson,
        contract: &str,
        method: &str,
        gas_limit: i64,
    ) -> FapResult<()> {
        if self.locally_revoked {
            return Err(FapError::Denied("AI agent delegation revoked".into()));
        }
        if grant.expired_at(height) {
            return Err(FapError::Denied("AI agent delegation expired".into()));
        }
        let scope = grant
            .scope
            .as_ref()
            .ok_or_else(|| FapError::Denied("AI contract calls not enabled".into()))?;
        scope
            .authorize(contract, method, &CJson::Int(gas_limit as i128), &CJson::Int(grant.calls_used as i128))
            .map_err(|e| FapError::Denied(e.0.clone()))?;
        scope
            .authorize_call_graph(contracts_state, contract, method)
            .map_err(|e| FapError::Denied(e.0))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::convert::to_core;

    fn grant_json() -> serde_json::Value {
        serde_json::json!({
            "algorithm": "ed25519-demo",
            "public_key": "00".repeat(32),
            "max_transfer": 5,
            "max_total": 10,
            "expires_height": 30,
            "allow_recipients": [],
            "allowed_calls": [{"contract": "fort1aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "methods": ["add"]}],
            "max_calls": 2,
            "max_call_gas": 300,
            "calls_used": 0
        })
    }

    fn state_with(grant: serde_json::Value) -> CJson {
        to_core(&serde_json::json!({
            "agents": {"fort1bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb": grant},
            "agent_spent": {"fort1bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb": 0},
            "contracts": {}
        }))
        .unwrap()
    }

    #[test]
    fn partial_grant_is_rejected_like_python() {
        let mut g = grant_json();
        g.as_object_mut().unwrap().remove("max_calls");
        let state = state_with(g);
        let err = GrantView::from_state(&state, "fort1bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb").unwrap_err();
        assert!(err.to_string().contains("requires allowed_calls, max_calls and max_call_gas"), "{err}");
    }

    #[test]
    fn transfer_limits_enforced_in_order() {
        let state = state_with(grant_json());
        let grant = GrantView::from_state(&state, "fort1bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
            .unwrap()
            .unwrap();
        let cap = FapCapability::default();
        assert!(cap.authorize_transfer(&grant, 10, "fort1cccccccccccccccccccccccccccccccccccccccc", 5, 0).is_ok());
        let e = cap.authorize_transfer(&grant, 10, "fort1cccccccccccccccccccccccccccccccccccccccc", 6, 0).unwrap_err();
        assert!(e.to_string().contains("transfer limit exceeded"));
        let e = cap.authorize_transfer(&grant, 31, "fort1cccccccccccccccccccccccccccccccccccccccc", 1, 0).unwrap_err();
        assert!(e.to_string().contains("expired"));
    }

    #[test]
    fn daily_cap_is_fap_layer() {
        let state = state_with(grant_json());
        let grant = GrantView::from_state(&state, "fort1bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
            .unwrap()
            .unwrap();
        let cap = FapCapability { daily_spend_cap: Some(7), locally_revoked: false };
        let e = cap
            .authorize_transfer(&grant, 10, "fort1cccccccccccccccccccccccccccccccccccccccc", 5, 3)
            .unwrap_err();
        assert!(e.to_string().contains("daily spend limit"));
    }
}
