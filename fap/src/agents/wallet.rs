//! Wallet Agent support: deterministic wallet analysis.
//!
//! Transfers themselves are *not* implemented here — a Wallet Agent moves
//! funds only through the shared task pipeline (`transfer` plan steps,
//! which are capability-checked and always human-approval-gated). This
//! module is the analysis half: balances, grant exposure and committed
//! transaction history, all read-only.

use crate::chain::{ChainClient, TxHistoryEntry};
use crate::error::FapResult;
use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct WalletAnalysis {
    pub address: String,
    pub balance: i64,
    /// Next valid nonce for this account (chain convention: stored + 1).
    pub next_nonce: i64,
    /// True when this address owns an on-chain agent grant.
    pub has_agent_grant: bool,
    /// Cumulative FYX spent by this owner's agent (state `agent_spent`).
    pub agent_spent: i64,
    /// Contract calls consumed under the grant, if any.
    pub agent_calls_used: Option<i64>,
    pub agent_calls_remaining: Option<i64>,
    /// Grant expiry height, if a grant exists.
    pub grant_expires_height: Option<i64>,
    pub history: Vec<TxHistoryEntry>,
    pub totals: WalletTotals,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct WalletTotals {
    /// All committed txs touching the address (within the history window).
    pub tx_count: usize,
    /// Sum of `amount` over outgoing value-bearing txs in the window.
    pub sent_total: i64,
    /// Sum of `amount` over incoming value-bearing txs in the window.
    pub received_total: i64,
    /// Distinct counterparties in the window.
    pub counterparties: usize,
}

/// Analyse a wallet from committed chain state only. `history_limit`
/// bounds the history scan (and therefore the totals window).
pub fn analyze_wallet(
    chain: &dyn ChainClient,
    address: &str,
    history_limit: usize,
) -> FapResult<WalletAnalysis> {
    let balance = chain.balance(address)?;
    let next_nonce = chain.nonce(address)?;
    let grant = chain.grant(address)?;
    let history = chain.tx_history(address, history_limit)?;
    let mut totals = WalletTotals { tx_count: history.len(), ..Default::default() };
    let mut counterparties = std::collections::BTreeSet::new();
    for e in &history {
        match e.direction.as_str() {
            "out" => {
                totals.sent_total += e.amount;
                counterparties.insert(e.recipient.clone());
            }
            "in" => {
                totals.received_total += e.amount;
                counterparties.insert(e.sender.clone());
            }
            _ => {}
        }
    }
    totals.counterparties = counterparties.len();
    Ok(WalletAnalysis {
        address: address.to_string(),
        balance,
        next_nonce,
        has_agent_grant: grant.is_some(),
        agent_spent: grant.as_ref().map(|g| g.spent).unwrap_or(0),
        agent_calls_used: grant.as_ref().map(|g| g.calls_used),
        agent_calls_remaining: grant.as_ref().and_then(|g| g.remaining_calls()),
        grant_expires_height: grant.as_ref().map(|g| g.expires_height),
        history,
        totals,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chain::testutil::test_chain;

    #[test]
    fn genesis_wallet_analysis() {
        let (chain, owner, _) = test_chain(500_000);
        let addr = owner.get("address").and_then(|v| v.as_str()).unwrap().to_string();
        let a = analyze_wallet(&chain, &addr, 10).unwrap();
        assert_eq!(a.balance, 500_000);
        assert_eq!(a.next_nonce, 1);
        assert!(!a.has_agent_grant);
        assert_eq!(a.totals.tx_count, 0);
    }
}
