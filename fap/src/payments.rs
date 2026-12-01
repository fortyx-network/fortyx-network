//! FYX service payments / escrow.
//!
//! Phase 1 shipped the data model and the rail interface with a
//! disabled implementation. Phase 4 adds [`TestnetPaymentRail`]: a
//! working rail over the *isolated in-process testnet only* (the
//! `ChainClient` boundary has no resident-network implementation, so
//! this rail cannot reach the production chain by construction).
//!
//! Escrow design (custodial, daemon-held — see the Phase 4 report for
//! the honest trust discussion):
//! - Funds are locked in a dedicated custodian account whose key lives
//!   in the same encrypted keystore as agent keys. The custodian is not
//!   an agent and its key is only ever used by this rail, for exactly
//!   the release/refund transfers of the escrow state machine.
//! - Every movement is a plain on-chain `transfer` signed by the
//!   holder's own key (sender == signer), so the chain's own balance /
//!   nonce / signature checks apply unchanged.
//! - Exactly-once: before submitting, the rail persists an in-flight
//!   marker (pending op + the tx hash, which is a pure function of the
//!   signed tx). On restart, `reconcile` resolves every pending marker
//!   against the chain: a landed tx completes the transition, a
//!   missing tx clears the marker so the op can be retried. Terminal
//!   states (Released / Refunded) make repeat calls no-ops, so a
//!   duplicated release or refund request can never move funds twice.

use crate::chain::ChainClient;
use crate::error::{FapError, FapResult};
use crate::keystore::Keystore;
use crate::store::CommerceStore;
use fortress_core::json::Json as CJson;
use serde::{Deserialize, Serialize};
use std::sync::{Arc, Mutex};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EscrowState {
    Created,
    Funded,
    Released,
    Refunded,
    Cancelled,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EscrowRecord {
    pub escrow_id: String,
    /// Agent paying for the service (agent_id = its fort1 address).
    pub payer_agent: String,
    /// Agent providing the service.
    pub payee_agent: String,
    /// FYX amount locked for the task.
    pub amount_fyx: i64,
    /// Task this escrow settles.
    pub task_id: String,
    pub state: EscrowState,
    pub created_at: u64,
    #[serde(default)]
    pub settled_tx_hash: Option<String>,
    /// Tx that moved funds payer → custodian.
    #[serde(default)]
    pub funding_tx_hash: Option<String>,
    /// In-flight operation ("fund" | "release" | "refund") whose tx was
    /// built (and possibly submitted) but whose completion was not yet
    /// persisted. Resolved by `reconcile` after a crash.
    #[serde(default)]
    pub pending_op: Option<String>,
    #[serde(default)]
    pub pending_tx_hash: Option<String>,
}

/// Settlement rail interface.
pub trait PaymentRail: Send + Sync {
    fn create_escrow(&self, record: &EscrowRecord) -> FapResult<()>;
    fn release(&self, escrow_id: &str) -> FapResult<()>;
    fn refund(&self, escrow_id: &str) -> FapResult<()>;
}

/// Phase 1 rail: present in the type system, disabled in behaviour.
pub struct DisabledPaymentRail;

impl PaymentRail for DisabledPaymentRail {
    fn create_escrow(&self, _record: &EscrowRecord) -> FapResult<()> {
        Err(FapError::NotEnabled("FYX escrow payments are disabled on this rail".into()))
    }
    fn release(&self, _id: &str) -> FapResult<()> {
        Err(FapError::NotEnabled("FYX escrow payments are disabled on this rail".into()))
    }
    fn refund(&self, _id: &str) -> FapResult<()> {
        Err(FapError::NotEnabled("FYX escrow payments are disabled on this rail".into()))
    }
}

/// Chain fee reserve held inside the escrow on top of the service
/// amount: the chain deducts `amount + MIN_FEE` (MIN_FEE = 1) from the
/// sender of every transfer, so funding locks `amount + FEE_RESERVE`
/// and the release pays the provider exactly `amount` (its fee comes
/// out of the reserve); a refund likewise returns exactly `amount`.
pub const FEE_RESERVE: i64 = 1;

/// Working escrow rail over the isolated testnet.
pub struct TestnetPaymentRail {
    chain: Arc<dyn ChainClient>,
    keystore: Arc<Keystore>,
    custodian: String,
    store: Arc<CommerceStore>,
    /// Serialises all escrow movements (the custodian's nonce is a
    /// single sequence; concurrent releases would race it).
    lock: Mutex<()>,
}

impl TestnetPaymentRail {
    pub fn new(
        chain: Arc<dyn ChainClient>,
        keystore: Arc<Keystore>,
        custodian: String,
        store: Arc<CommerceStore>,
    ) -> Self {
        Self { chain, keystore, custodian, store, lock: Mutex::new(()) }
    }

    pub fn custodian(&self) -> &str {
        &self.custodian
    }

    pub fn get(&self, escrow_id: &str) -> FapResult<Option<EscrowRecord>> {
        Ok(self.store.load_escrows()?.into_iter().find(|e| e.escrow_id == escrow_id))
    }

    fn load(&self, escrow_id: &str) -> FapResult<EscrowRecord> {
        self.get(escrow_id)?
            .ok_or_else(|| FapError::NotFound(format!("escrow {escrow_id}")))
    }

    fn upsert(&self, record: &EscrowRecord) -> FapResult<()> {
        let mut all = self.store.load_escrows()?;
        if let Some(existing) = all.iter_mut().find(|e| e.escrow_id == record.escrow_id) {
            *existing = record.clone();
        } else {
            all.push(record.clone());
        }
        self.store.save_escrows(&all)
    }

    /// Execute one funds movement for `record` under the in-flight
    /// marker protocol. `op` is "fund" | "release" | "refund";
    /// `signer` is the account whose key signs (sender == signer) and
    /// `amount` is the transfer amount (the recipient receives exactly
    /// this; the chain fee comes on top from the signer's balance).
    /// On success `complete` sets the terminal fields.
    fn move_funds(
        &self,
        record: &mut EscrowRecord,
        op: &str,
        signer: &str,
        recipient: &str,
        amount: i64,
        complete: EscrowState,
    ) -> FapResult<()> {
        // Resolve a stale in-flight marker from a previous crash first.
        if record.pending_tx_hash.is_some() {
            self.resolve_pending(record)?;
            if record.state == complete {
                return Ok(());
            }
        }
        let balance = self.chain.balance(signer)?;
        if balance < amount + 1 {
            return Err(FapError::Denied(format!(
                "escrow {op}: insufficient funds in {signer} (balance {balance}, need {} incl. fee)",
                amount + 1
            )));
        }
        let nonce = self.chain.nonce(signer)?;
        let handle = self.keystore.unlock(signer)?;
        let tx = handle.sign_tx_v2(recipient, amount as i128, nonce as i128, "transfer", CJson::obj(), None, true)?;
        let tx_hash = fortress_core::json::digest(&tx);
        record.pending_op = Some(op.to_string());
        record.pending_tx_hash = Some(tx_hash.clone());
        self.upsert(record)?;
        // Simulate the exact signed tx before submitting (fail-closed).
        if let Err(e) = self.chain.simulate(&tx) {
            record.pending_op = None;
            record.pending_tx_hash = None;
            self.upsert(record)?;
            return Err(e);
        }
        match self.chain.submit(&tx) {
            Ok(outcome) => {
                record.pending_op = None;
                record.pending_tx_hash = None;
                match op {
                    "fund" => record.funding_tx_hash = Some(outcome.tx_hash),
                    _ => record.settled_tx_hash = Some(outcome.tx_hash),
                }
                record.state = complete;
                self.upsert(record)?;
                Ok(())
            }
            Err(e) => {
                // If the tx landed despite the error, finish the
                // transition; otherwise clear the marker for a retry.
                if self.chain.find_tx(&tx_hash)?.is_some() {
                    record.pending_op = None;
                    record.pending_tx_hash = None;
                    match op {
                        "fund" => record.funding_tx_hash = Some(tx_hash),
                        _ => record.settled_tx_hash = Some(tx_hash),
                    }
                    record.state = complete;
                    self.upsert(record)?;
                    Ok(())
                } else {
                    record.pending_op = None;
                    record.pending_tx_hash = None;
                    self.upsert(record)?;
                    Err(e)
                }
            }
        }
    }

    /// Resolve one record's in-flight marker against the chain.
    /// Returns true when the record changed.
    fn resolve_pending(&self, record: &mut EscrowRecord) -> FapResult<bool> {
        let (Some(op), Some(tx_hash)) = (record.pending_op.clone(), record.pending_tx_hash.clone()) else {
            return Ok(false);
        };
        let landed = self.chain.find_tx(&tx_hash)?.is_some();
        record.pending_op = None;
        record.pending_tx_hash = None;
        if landed {
            match op.as_str() {
                "fund" => {
                    record.funding_tx_hash = Some(tx_hash);
                    record.state = EscrowState::Funded;
                }
                "release" => {
                    record.settled_tx_hash = Some(tx_hash);
                    record.state = EscrowState::Released;
                }
                "refund" => {
                    record.settled_tx_hash = Some(tx_hash);
                    record.state = EscrowState::Refunded;
                }
                _ => {}
            }
        }
        self.upsert(record)?;
        Ok(true)
    }

    /// Cancel a never-funded escrow (bookkeeping only; refuses once
    /// funds are locked or settled).
    pub fn cancel(&self, escrow_id: &str) -> FapResult<()> {
        let _g = self.lock.lock().unwrap();
        let mut rec = self.load(escrow_id)?;
        if rec.pending_tx_hash.is_some() {
            self.resolve_pending(&mut rec)?;
        }
        match rec.state {
            EscrowState::Created => {
                rec.state = EscrowState::Cancelled;
                self.upsert(&rec)?;
                Ok(())
            }
            EscrowState::Cancelled => Ok(()),
            other => Err(FapError::Denied(format!(
                "escrow cancel refused: escrow is {other:?}, only an unfunded escrow can be cancelled"
            ))),
        }
    }

    /// Startup reconciliation: resolve every in-flight marker. A landed
    /// tx completes its transition exactly once; a missing tx leaves
    /// the escrow in its pre-op state, ready for a retry.
    pub fn reconcile(&self) -> FapResult<usize> {
        let _g = self.lock.lock().unwrap();
        let mut changed = 0;
        for mut rec in self.store.load_escrows()? {
            if rec.pending_tx_hash.is_some() {
                if self.resolve_pending(&mut rec)? {
                    changed += 1;
                }
            }
        }
        Ok(changed)
    }
}

impl PaymentRail for TestnetPaymentRail {
    fn create_escrow(&self, record: &EscrowRecord) -> FapResult<()> {
        let _g = self.lock.lock().unwrap();
        if let Some(mut existing) = self.get(&record.escrow_id)? {
            // Idempotent: an already-funded (or settled) escrow is not
            // funded twice.
            if existing.pending_tx_hash.is_some() {
                self.resolve_pending(&mut existing)?;
            }
            if existing.state != EscrowState::Created {
                return Ok(());
            }
            let payer = existing.payer_agent.clone();
            let amount = existing.amount_fyx + FEE_RESERVE;
            return self.move_funds(&mut existing, "fund", &payer, &self.custodian.clone(), amount, EscrowState::Funded);
        }
        let mut rec = record.clone();
        rec.state = EscrowState::Created;
        self.upsert(&rec)?;
        if rec.amount_fyx == 0 {
            rec.state = EscrowState::Funded;
            self.upsert(&rec)?;
            return Ok(());
        }
        let payer = rec.payer_agent.clone();
        let amount = rec.amount_fyx + FEE_RESERVE;
        self.move_funds(&mut rec, "fund", &payer, &self.custodian.clone(), amount, EscrowState::Funded)
    }

    fn release(&self, escrow_id: &str) -> FapResult<()> {
        let _g = self.lock.lock().unwrap();
        let mut rec = self.load(escrow_id)?;
        if rec.pending_tx_hash.is_some() {
            self.resolve_pending(&mut rec)?;
        }
        match rec.state {
            EscrowState::Released => Ok(()), // idempotent: never pays twice
            EscrowState::Funded => {
                let payee = rec.payee_agent.clone();
                let amount = rec.amount_fyx;
                self.move_funds(&mut rec, "release", &self.custodian.clone(), &payee, amount, EscrowState::Released)
            }
            other => Err(FapError::Denied(format!(
                "escrow release refused: escrow is {other:?}, only a funded escrow can be released"
            ))),
        }
    }

    fn refund(&self, escrow_id: &str) -> FapResult<()> {
        let _g = self.lock.lock().unwrap();
        let mut rec = self.load(escrow_id)?;
        if rec.pending_tx_hash.is_some() {
            self.resolve_pending(&mut rec)?;
        }
        match rec.state {
            EscrowState::Refunded => Ok(()), // idempotent
            EscrowState::Created | EscrowState::Cancelled => {
                // Nothing was ever locked: refund is a bookkeeping
                // transition, no funds move.
                rec.state = EscrowState::Refunded;
                self.upsert(&rec)?;
                Ok(())
            }
            EscrowState::Funded => {
                let payer = rec.payer_agent.clone();
                let amount = rec.amount_fyx;
                self.move_funds(&mut rec, "refund", &self.custodian.clone(), &payer, amount, EscrowState::Refunded)
            }
            other => Err(FapError::Denied(format!(
                "escrow refund refused: escrow is {other:?}, already settled"
            ))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rail_is_disabled() {
        let rail = DisabledPaymentRail;
        let rec = EscrowRecord {
            escrow_id: "esc-1".into(),
            payer_agent: "fort1a".into(),
            payee_agent: "fort1b".into(),
            amount_fyx: 10,
            task_id: "task-1".into(),
            state: EscrowState::Created,
            created_at: 0,
            settled_tx_hash: None,
            funding_tx_hash: None,
            pending_op: None,
            pending_tx_hash: None,
        };
        assert!(matches!(rail.create_escrow(&rec), Err(FapError::NotEnabled(_))));
    }
}
