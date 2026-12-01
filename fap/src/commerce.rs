//! Phase 4: the agent economy — service tasks, escrow settlement and
//! reputation.
//!
//! Lifecycle: offer → accept / decline → (escrow funded) → work →
//! completion proof submitted → requester verifies mechanically →
//! escrow released (settled) — or proof rejected (back to work), task
//! failed / cancelled / deadline expired (escrow refunded).
//!
//! Safety properties, mirroring the Phase 3 instruction-integrity
//! rules:
//! - Terms are immutable once offered: every record carries
//!   `terms_hash` (domain-separated SHA3-256 over the canonical
//!   terms), the provider's acceptance is a *signed A2A message over
//!   that exact hash*, and the engine re-verifies the hash on every
//!   load and transition. A changed reward / counterparty / deadline
//!   without a fresh agreement is detected and refused — the only way
//!   to change terms is a new offer and a new acceptance.
//! - Money moves exactly once per escrow (see `payments.rs` for the
//!   in-flight marker protocol). Duplicate accept / release / refund
//!   requests are refused or no-op without moving funds.
//! - A completion proof is bound to (commerce id, terms hash,
//!   deliverable hash): replaying a proof into another task, or
//!   re-submitting it after settlement, is refused.
//! - Ratings are accepted only for settled tasks, only from a party
//!   to that task, only about the *other* party, only once per party.
//!
//! Every transition is audit-logged into both parties' hash-chained
//! audit logs, and every protocol step emits a signed A2A message (see
//! `a2a.rs`) as its evidence artefact.

use crate::a2a;
use crate::error::{FapError, FapResult};
use crate::model::{now_unix, AgentMessageKind};
use crate::payments::{EscrowRecord, EscrowState, PaymentRail, TestnetPaymentRail};
use crate::policy::RuntimeMode;
use crate::runtime::Shared;
use crate::store::CommerceStore;
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};
use std::sync::Arc;

// ============================================================================
// Types
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CommerceTerms {
    /// Payer agent (agent_id = fort1 address).
    pub requester: String,
    /// Service provider agent.
    pub provider: String,
    pub title: String,
    /// What the provider is asked to do.
    pub spec: String,
    /// What counts as the deliverable.
    pub deliverable: String,
    /// Reward locked in escrow on acceptance, in FYX.
    pub reward_fyx: i64,
    /// Work deadline (unix seconds). Expiry refunds the requester.
    pub deadline_unix: u64,
}

/// Canonical hash of the agreed terms. Both parties' signed messages
/// reference this hash; the engine re-computes it on every load.
pub fn terms_hash(terms: &CommerceTerms) -> String {
    let canonical = serde_json::to_string(terms).unwrap_or_default();
    let mut h = Sha3_256::new();
    h.update(b"fap-commerce-terms-v1\0");
    h.update(canonical.as_bytes());
    hex::encode(h.finalize())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CommerceState {
    Offered,
    Declined,
    Funded,
    Submitted,
    Settled,
    Refunded,
    Cancelled,
}

impl CommerceState {
    pub fn is_terminal(&self) -> bool {
        matches!(
            self,
            CommerceState::Declined
                | CommerceState::Settled
                | CommerceState::Refunded
                | CommerceState::Cancelled
        )
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompletionProof {
    /// SHA3-256 of the artifact bytes (domain-separated).
    pub deliverable_hash: String,
    /// The deliverable itself (text form; for contract work, a JSON
    /// descriptor of the deployed artefact).
    pub artifact: String,
    /// Machine-checkable evidence. `{"kind": "forte_contract",
    /// "contract_address": ..., "code_hash": ...}` is verified against
    /// live chain state; `{"kind": "data"}` relies on the hash binding.
    pub evidence: serde_json::Value,
    /// Binds (commerce id, terms hash, deliverable hash, evidence):
    /// a proof cannot be replayed into another task or terms version.
    pub proof_hash: String,
    pub submitted_at: u64,
}

pub fn deliverable_hash(artifact: &str) -> String {
    let mut h = Sha3_256::new();
    h.update(b"fap-deliverable-v1\0");
    h.update(artifact.as_bytes());
    hex::encode(h.finalize())
}

pub fn proof_hash(commerce_id: &str, terms_hash: &str, deliverable_hash: &str, evidence: &serde_json::Value) -> String {
    let mut h = Sha3_256::new();
    h.update(b"fap-proof-v1\0");
    h.update(commerce_id.as_bytes());
    h.update(b"\0");
    h.update(terms_hash.as_bytes());
    h.update(b"\0");
    h.update(deliverable_hash.as_bytes());
    h.update(b"\0");
    h.update(serde_json::to_string(evidence).unwrap_or_default().as_bytes());
    hex::encode(h.finalize())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommerceEvent {
    pub ts: u64,
    pub actor: String,
    pub event: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommerceTask {
    pub commerce_id: String,
    pub terms: CommerceTerms,
    pub terms_hash: String,
    pub state: CommerceState,
    #[serde(default)]
    pub escrow_id: Option<String>,
    #[serde(default)]
    pub proof: Option<CompletionProof>,
    /// Terminal outcome note (failure / cancellation / expiry reason).
    #[serde(default)]
    pub outcome: Option<String>,
    pub history: Vec<CommerceEvent>,
    pub created_at: u64,
    pub updated_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RatingRecord {
    pub rating_id: String,
    pub commerce_id: String,
    pub rater: String,
    pub ratee: String,
    pub score: u8,
    pub comment: String,
    pub created_at: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct TrustScore {
    pub agent_id: String,
    pub ratings: usize,
    /// Plain mean of received scores (0 when unrated).
    pub average: f64,
    /// Bayesian-smoothed score: prior mean 3.0 with weight 3, so a
    /// single 5-star rating yields 3.5, not 5.0 — new agents start at
    /// neutral and must accumulate settled work to move the score.
    pub trust_score: f64,
}

// ============================================================================
// Engine
// ============================================================================

pub struct CommerceEngine {
    shared: Arc<Shared>,
    store: Arc<CommerceStore>,
    rail: std::sync::Mutex<Option<Arc<TestnetPaymentRail>>>,
    /// Serialises commerce state transitions inside the daemon.
    lock: tokio::sync::Mutex<()>,
}

impl CommerceEngine {
    pub fn new(shared: Arc<Shared>) -> FapResult<Arc<Self>> {
        let store = Arc::new(CommerceStore::open(shared.store.root())?);
        Ok(Arc::new(Self { shared, store, rail: std::sync::Mutex::new(None), lock: tokio::sync::Mutex::new(()) }))
    }

    pub fn store(&self) -> Arc<CommerceStore> {
        self.store.clone()
    }

    /// The escrow rail, creating the custodian account on first use.
    /// The custodian key is generated into the daemon keystore (ML-DSA-65)
    /// and its address persisted; it is not an agent.
    pub fn rail(&self) -> FapResult<Arc<TestnetPaymentRail>> {
        let mut slot = self.rail.lock().unwrap();
        if let Some(r) = &*slot {
            return Ok(r.clone());
        }
        let custodian = match self.store.load_custodian()? {
            Some(addr) => addr,
            None => {
                let public = self.shared.keystore.create_key(crate::keystore::ALG_ML_DSA)?;
                self.store.save_custodian(&public.address)?;
                public.address
            }
        };
        let rail = Arc::new(TestnetPaymentRail::new(
            self.shared.chain.clone(),
            self.shared.keystore.clone(),
            custodian,
            self.store.clone(),
        ));
        *slot = Some(rail.clone());
        Ok(rail)
    }

    pub fn custodian_address(&self) -> FapResult<Option<String>> {
        self.store.load_custodian()
    }

    /// Startup reconciliation: resolve in-flight escrow markers against
    /// the chain, then align task states with their escrows.
    pub async fn reconcile(&self) -> FapResult<()> {
        if self.store.load_custodian()?.is_none() {
            return Ok(()); // no custodian => no escrow ever existed
        }
        let rail = self.rail()?;
        rail.reconcile()?;
        let _g = self.lock.lock().await;
        let escrows = self.store.load_escrows()?;
        let mut tasks = self.store.load_tasks()?;
        let mut changed = false;
        for task in tasks.iter_mut() {
            let Some(esc_id) = &task.escrow_id else { continue };
            let Some(esc) = escrows.iter().find(|e| &e.escrow_id == esc_id) else { continue };
            match (task.state, esc.state) {
                (CommerceState::Offered, EscrowState::Funded) => {
                    task.state = CommerceState::Funded;
                    task.history.push(CommerceEvent {
                        ts: now_unix(),
                        actor: "runtime".into(),
                        event: "reconciled_funded".into(),
                        detail: "escrow funding landed before the crash; task aligned".into(),
                    });
                    changed = true;
                }
                (CommerceState::Funded | CommerceState::Submitted, EscrowState::Released) => {
                    task.state = CommerceState::Settled;
                    task.history.push(CommerceEvent {
                        ts: now_unix(),
                        actor: "runtime".into(),
                        event: "reconciled_settled".into(),
                        detail: "escrow release landed before the crash; task aligned".into(),
                    });
                    changed = true;
                }
                (CommerceState::Funded | CommerceState::Submitted, EscrowState::Refunded) => {
                    task.state = CommerceState::Refunded;
                    task.history.push(CommerceEvent {
                        ts: now_unix(),
                        actor: "runtime".into(),
                        event: "reconciled_refunded".into(),
                        detail: "escrow refund landed before the crash; task aligned".into(),
                    });
                    changed = true;
                }
                _ => {}
            }
            if changed {
                task.updated_at = now_unix();
            }
        }
        if changed {
            self.store.save_tasks(&tasks)?;
        }
        Ok(())
    }

    // -- helpers ---------------------------------------------------------

    fn agent_exists(&self, agent_id: &str) -> FapResult<bool> {
        Ok(self.shared.store.agent_store(agent_id)?.load_agent()?.is_some())
    }

    fn audit_both(&self, task: &CommerceTask, event: &str, details: serde_json::Value) {
        for agent in [&task.terms.requester, &task.terms.provider] {
            if let Ok(store) = self.shared.store.agent_store(agent) {
                let _ = store.audit(event, details.clone());
            }
        }
    }

    /// Load a task and verify the stored terms still hash to the
    /// recorded terms_hash. Any drift (file tampering, partial write)
    /// freezes the task: no transition is allowed on unverifiable terms.
    fn load_task_checked(&self, commerce_id: &str) -> FapResult<CommerceTask> {
        let tasks = self.store.load_tasks()?;
        let task = tasks
            .into_iter()
            .find(|t| t.commerce_id == commerce_id)
            .ok_or_else(|| FapError::NotFound(format!("commerce task {commerce_id}")))?;
        if terms_hash(&task.terms) != task.terms_hash {
            self.audit_both(
                &task,
                "commerce_terms_tamper_detected",
                serde_json::json!({"commerce_id": commerce_id}),
            );
            return Err(FapError::Denied(format!(
                "commerce: stored terms for {commerce_id} do not match its terms_hash; task frozen (terms cannot be changed without a new agreement)"
            )));
        }
        Ok(task)
    }

    fn save_task(&self, task: &CommerceTask) -> FapResult<()> {
        let mut tasks = self.store.load_tasks()?;
        if let Some(existing) = tasks.iter_mut().find(|t| t.commerce_id == task.commerce_id) {
            *existing = task.clone();
        } else {
            tasks.push(task.clone());
        }
        self.store.save_tasks(&tasks)
    }

    fn transition(&self, task: &mut CommerceTask, actor: &str, event: &str, detail: &str, new_state: CommerceState) {
        task.state = new_state;
        task.updated_at = now_unix();
        task.history.push(CommerceEvent {
            ts: now_unix(),
            actor: actor.to_string(),
            event: event.to_string(),
            detail: detail.to_string(),
        });
    }

    /// Deterministic gates that must hold before any FYX moves.
    async fn check_money_gates(&self, payer: &str, amount: i64) -> FapResult<()> {
        let cfg = self.shared.config.read().await.clone();
        if RuntimeMode::parse(&cfg.mode) != RuntimeMode::TestnetWrite {
            return Err(FapError::Denied(
                "commerce: payments require testnet_write mode (read_only mode moves no funds)".into(),
            ));
        }
        if cfg.global_emergency_stop {
            return Err(FapError::EmergencyStopped);
        }
        let store = self.shared.store.agent_store(payer)?;
        let capability = store.load_capability()?;
        if capability.locally_revoked {
            return Err(FapError::Denied(format!("commerce: payer {payer} is locally revoked")));
        }
        if let Some(cap) = capability.daily_spend_cap {
            let usage = store.load_usage()?;
            if usage.fyx_spent + amount > cap {
                return Err(FapError::BudgetExceeded(format!(
                    "commerce: funding {amount} FYX would exceed the payer's daily cap {cap} (already spent {})",
                    usage.fyx_spent
                )));
            }
        }
        Ok(())
    }

    async fn record_spend(&self, payer: &str, amount: i64) -> FapResult<()> {
        let store = self.shared.store.agent_store(payer)?;
        let mut usage = store.load_usage()?;
        usage.fyx_spent += amount;
        store.save_usage(&usage)
    }

    // -- lifecycle ---------------------------------------------------------

    /// Create an offer and deliver the signed TaskOffer message to the
    /// provider. No funds move at this stage.
    pub async fn offer(&self, terms: CommerceTerms) -> FapResult<CommerceTask> {
        let _g = self.lock.lock().await;
        if terms.requester == terms.provider {
            return Err(FapError::Invalid("commerce: requester and provider must differ".into()));
        }
        if terms.reward_fyx <= 0 {
            return Err(FapError::Invalid("commerce: reward must be positive".into()));
        }
        if terms.deadline_unix <= now_unix() {
            return Err(FapError::Invalid("commerce: deadline must be in the future".into()));
        }
        if !self.agent_exists(&terms.requester)? {
            return Err(FapError::NotFound(format!("commerce: requester {} is not a registered agent", terms.requester)));
        }
        if !self.agent_exists(&terms.provider)? {
            return Err(FapError::NotFound(format!("commerce: provider {} is not a registered agent", terms.provider)));
        }
        // Courtesy pre-check: the requester must plausibly fund this
        // (reward + escrow fee reserve + the funding tx's own fee).
        let balance = self.shared.chain.balance(&terms.requester)?;
        if balance < terms.reward_fyx + crate::payments::FEE_RESERVE + 1 {
            return Err(FapError::Denied(format!(
                "commerce: requester balance {balance} cannot fund a {} FYX escrow (incl. fee reserve and funding fee)",
                terms.reward_fyx
            )));
        }
        let hash = terms_hash(&terms);
        let mut task = CommerceTask {
            commerce_id: crate::model::make_id("commerce", &format!("{}:{}", terms.requester, terms.provider)),
            terms: terms.clone(),
            terms_hash: hash.clone(),
            state: CommerceState::Offered,
            escrow_id: None,
            proof: None,
            outcome: None,
            history: vec![],
            created_at: now_unix(),
            updated_at: now_unix(),
        };
        task.history.push(CommerceEvent {
            ts: now_unix(),
            actor: terms.requester.clone(),
            event: "offered".into(),
            detail: format!("terms_hash {hash}"),
        });
        self.save_task(&task)?;
        a2a::send(
            &self.shared,
            &terms.requester,
            &terms.provider,
            AgentMessageKind::TaskOffer,
            serde_json::json!({
                "commerce_id": task.commerce_id, "terms_hash": hash,
                "terms": serde_json::to_value(&terms).unwrap_or_default(),
            }),
        )
        .await?;
        self.audit_both(
            &task,
            "commerce_offered",
            serde_json::json!({"commerce_id": task.commerce_id, "terms_hash": hash, "reward_fyx": terms.reward_fyx}),
        );
        Ok(task)
    }

    /// Provider accepts the exact offered terms (signed over the terms
    /// hash) and the requester's escrow is funded. If funding fails,
    /// the task is cancelled with the reason recorded — the agreement
    /// existed, but no funds moved.
    pub async fn accept(&self, actor: &str, commerce_id: &str) -> FapResult<CommerceTask> {
        let _g = self.lock.lock().await;
        let mut task = self.load_task_checked(commerce_id)?;
        if actor != task.terms.provider {
            return Err(FapError::Denied("commerce: only the provider can accept an offer".into()));
        }
        if task.state != CommerceState::Offered {
            return Err(FapError::Denied(format!(
                "commerce: accept refused in state {:?} (duplicate accept never funds twice)",
                task.state
            )));
        }
        // The provider's signed agreement to the exact terms hash.
        a2a::send(
            &self.shared,
            &task.terms.provider,
            &task.terms.requester,
            AgentMessageKind::OfferAccepted,
            serde_json::json!({"commerce_id": commerce_id, "terms_hash": task.terms_hash}),
        )
        .await?;
        // Fund the escrow. Any failure in this sequence (money gates
        // or the rail) cancels the task with the reason recorded: the
        // agreement existed, but no funds moved.
        let rail = match self.rail() {
            Ok(r) => r,
            Err(e) => {
                task.outcome = Some(format!("funding failed: {e}"));
                self.transition(&mut task, actor, "funding_failed", &e.to_string(), CommerceState::Cancelled);
                self.save_task(&task)?;
                return Err(e);
            }
        };
        let escrow = EscrowRecord {
            escrow_id: crate::model::make_id("esc", commerce_id),
            payer_agent: task.terms.requester.clone(),
            payee_agent: task.terms.provider.clone(),
            amount_fyx: task.terms.reward_fyx,
            task_id: commerce_id.to_string(),
            state: EscrowState::Created,
            created_at: now_unix(),
            settled_tx_hash: None,
            funding_tx_hash: None,
            pending_op: None,
            pending_tx_hash: None,
        };
        task.escrow_id = Some(escrow.escrow_id.clone());
        let funded = self
            .check_money_gates(&task.terms.requester, task.terms.reward_fyx)
            .await
            .and_then(|()| rail.create_escrow(&escrow));
        match funded {
            Ok(()) => {
                self.record_spend(&task.terms.requester, task.terms.reward_fyx).await?;
                self.transition(&mut task, actor, "accepted_and_funded", "escrow funded", CommerceState::Funded);
                self.save_task(&task)?;
                self.audit_both(
                    &task,
                    "commerce_funded",
                    serde_json::json!({"commerce_id": commerce_id, "escrow_id": escrow.escrow_id, "amount_fyx": task.terms.reward_fyx}),
                );
                Ok(task)
            }
            Err(e) => {
                let _ = rail.cancel(&escrow.escrow_id);
                task.outcome = Some(format!("funding failed: {e}"));
                self.transition(&mut task, actor, "funding_failed", &e.to_string(), CommerceState::Cancelled);
                self.save_task(&task)?;
                self.audit_both(
                    &task,
                    "commerce_funding_failed",
                    serde_json::json!({"commerce_id": commerce_id, "error": e.to_string()}),
                );
                Err(e)
            }
        }
    }

    /// Provider declines the offer. Terminal; no funds ever moved.
    pub async fn decline(&self, actor: &str, commerce_id: &str) -> FapResult<CommerceTask> {
        let _g = self.lock.lock().await;
        let mut task = self.load_task_checked(commerce_id)?;
        if actor != task.terms.provider {
            return Err(FapError::Denied("commerce: only the provider can decline an offer".into()));
        }
        if task.state != CommerceState::Offered {
            return Err(FapError::Denied(format!("commerce: decline refused in state {:?}", task.state)));
        }
        a2a::send(
            &self.shared,
            &task.terms.provider,
            &task.terms.requester,
            AgentMessageKind::OfferDeclined,
            serde_json::json!({"commerce_id": commerce_id, "terms_hash": task.terms_hash}),
        )
        .await?;
        self.transition(&mut task, actor, "declined", "", CommerceState::Declined);
        self.save_task(&task)?;
        self.audit_both(&task, "commerce_declined", serde_json::json!({"commerce_id": commerce_id}));
        Ok(task)
    }

    /// Provider submits the completion proof. The proof is bound to
    /// this task and its terms; the artifact itself is the deliverable.
    pub async fn submit_work(
        &self,
        actor: &str,
        commerce_id: &str,
        artifact: String,
        evidence: serde_json::Value,
    ) -> FapResult<CommerceTask> {
        let _g = self.lock.lock().await;
        let mut task = self.load_task_checked(commerce_id)?;
        if actor != task.terms.provider {
            return Err(FapError::Denied("commerce: only the provider can submit work".into()));
        }
        if task.state != CommerceState::Funded {
            return Err(FapError::Denied(format!(
                "commerce: work submission refused in state {:?} (a settled or refunded task accepts no proof; a submitted proof must be reviewed before replacement)",
                task.state
            )));
        }
        let dhash = deliverable_hash(&artifact);
        let phash = proof_hash(commerce_id, &task.terms_hash, &dhash, &evidence);
        task.proof = Some(CompletionProof {
            deliverable_hash: dhash.clone(),
            artifact,
            evidence,
            proof_hash: phash.clone(),
            submitted_at: now_unix(),
        });
        self.transition(&mut task, actor, "work_submitted", &format!("proof_hash {phash}"), CommerceState::Submitted);
        self.save_task(&task)?;
        a2a::send(
            &self.shared,
            &task.terms.provider,
            &task.terms.requester,
            AgentMessageKind::WorkSubmitted,
            serde_json::json!({
                "commerce_id": commerce_id, "terms_hash": task.terms_hash,
                "proof_hash": phash, "deliverable_hash": dhash,
            }),
        )
        .await?;
        self.audit_both(
            &task,
            "commerce_work_submitted",
            serde_json::json!({"commerce_id": commerce_id, "proof_hash": phash}),
        );
        Ok(task)
    }

    /// Mechanical proof verification, run by the requester side before
    /// any release: hash bindings plus, for contract deliverables, a
    /// live on-chain existence + code-hash check.
    pub fn verify_proof(&self, task: &CommerceTask) -> FapResult<()> {
        let Some(proof) = &task.proof else {
            return Err(FapError::Denied("commerce: no proof submitted".into()));
        };
        if deliverable_hash(&proof.artifact) != proof.deliverable_hash {
            return Err(FapError::Denied(
                "commerce: proof artifact does not hash to the committed deliverable hash".into(),
            ));
        }
        let expect = proof_hash(&task.commerce_id, &task.terms_hash, &proof.deliverable_hash, &proof.evidence);
        if expect != proof.proof_hash {
            return Err(FapError::Denied(
                "commerce: proof hash mismatch (proof is not bound to this task and terms — replay or tampering)".into(),
            ));
        }
        if proof.evidence.get("kind").and_then(|v| v.as_str()) == Some("forte_contract") {
            let address = proof
                .evidence
                .get("contract_address")
                .and_then(|v| v.as_str())
                .ok_or_else(|| FapError::Denied("commerce: forte_contract evidence lacks contract_address".into()))?;
            let expect_hash = proof
                .evidence
                .get("code_hash")
                .and_then(|v| v.as_str())
                .ok_or_else(|| FapError::Denied("commerce: forte_contract evidence lacks code_hash".into()))?;
            let contracts = self.shared.chain.contracts_snapshot()?;
            let Some(obj) = contracts.get(address) else {
                return Err(FapError::Denied(format!(
                    "commerce: claimed contract {address} does not exist on the testnet"
                )));
            };
            let onchain_hash = obj
                .get("program")
                .and_then(|p| p.get("code_hash"))
                .and_then(|h| h.as_str())
                .unwrap_or("");
            if onchain_hash != expect_hash {
                return Err(FapError::Denied(format!(
                    "commerce: on-chain code_hash {onchain_hash} does not match the proof's {expect_hash}"
                )));
            }
        }
        Ok(())
    }

    /// Requester accepts the completion: proof is mechanically
    /// verified, then the escrow is released to the provider.
    pub async fn accept_completion(&self, actor: &str, commerce_id: &str) -> FapResult<CommerceTask> {
        let _g = self.lock.lock().await;
        let mut task = self.load_task_checked(commerce_id)?;
        if actor != task.terms.requester {
            return Err(FapError::Denied("commerce: only the requester can accept completion".into()));
        }
        if task.state != CommerceState::Submitted {
            return Err(FapError::Denied(format!(
                "commerce: completion acceptance refused in state {:?} (settlement happens exactly once)",
                task.state
            )));
        }
        self.verify_proof(&task)?;
        let proof_h = task.proof.as_ref().map(|p| p.proof_hash.clone()).unwrap_or_default();
        a2a::send(
            &self.shared,
            &task.terms.requester,
            &task.terms.provider,
            AgentMessageKind::CompletionAccepted,
            serde_json::json!({"commerce_id": commerce_id, "proof_hash": proof_h}),
        )
        .await?;
        let rail = self.rail()?;
        let escrow_id = task.escrow_id.clone().ok_or_else(|| FapError::Invalid("commerce: settled task without escrow".into()))?;
        rail.release(&escrow_id)?;
        let settled_tx = rail.get(&escrow_id)?.and_then(|e| e.settled_tx_hash);
        self.transition(&mut task, actor, "settled", "escrow released to provider", CommerceState::Settled);
        self.save_task(&task)?;
        a2a::send(
            &self.shared,
            &task.terms.requester,
            &task.terms.provider,
            AgentMessageKind::TaskSettled,
            serde_json::json!({"commerce_id": commerce_id, "escrow_id": escrow_id, "settled_tx_hash": settled_tx}),
        )
        .await?;
        self.audit_both(
            &task,
            "commerce_settled",
            serde_json::json!({"commerce_id": commerce_id, "escrow_id": escrow_id, "settled_tx_hash": settled_tx}),
        );
        Ok(task)
    }

    /// Requester rejects the submitted proof: the task returns to the
    /// funded/working state and the provider may resubmit. Funds stay
    /// locked in escrow.
    pub async fn reject_completion(&self, actor: &str, commerce_id: &str, reason: &str) -> FapResult<CommerceTask> {
        let _g = self.lock.lock().await;
        let mut task = self.load_task_checked(commerce_id)?;
        if actor != task.terms.requester {
            return Err(FapError::Denied("commerce: only the requester can reject completion".into()));
        }
        if task.state != CommerceState::Submitted {
            return Err(FapError::Denied(format!("commerce: rejection refused in state {:?}", task.state)));
        }
        task.proof = None;
        self.transition(&mut task, actor, "completion_rejected", reason, CommerceState::Funded);
        self.save_task(&task)?;
        a2a::send(
            &self.shared,
            &task.terms.requester,
            &task.terms.provider,
            AgentMessageKind::CompletionRejected,
            serde_json::json!({"commerce_id": commerce_id, "reason": reason}),
        )
        .await?;
        self.audit_both(
            &task,
            "commerce_completion_rejected",
            serde_json::json!({"commerce_id": commerce_id, "reason": reason}),
        );
        Ok(task)
    }

    /// A party declares the task failed, or cancels it. Before funding
    /// this is a plain cancellation; after funding the escrow is
    /// refunded to the requester in full.
    pub async fn abort(&self, actor: &str, commerce_id: &str, outcome: &str) -> FapResult<CommerceTask> {
        let _g = self.lock.lock().await;
        let mut task = self.load_task_checked(commerce_id)?;
        if actor != task.terms.requester && actor != task.terms.provider {
            return Err(FapError::Denied("commerce: only a party to the task can abort it".into()));
        }
        match task.state {
            CommerceState::Offered => {
                task.outcome = Some(outcome.to_string());
                self.transition(&mut task, actor, "cancelled", outcome, CommerceState::Cancelled);
                self.save_task(&task)?;
                self.audit_both(&task, "commerce_cancelled", serde_json::json!({"commerce_id": commerce_id, "outcome": outcome}));
                Ok(task)
            }
            CommerceState::Funded | CommerceState::Submitted => {
                self.check_money_gates(&task.terms.requester, 0).await?;
                let rail = self.rail()?;
                let escrow_id = task.escrow_id.clone().ok_or_else(|| FapError::Invalid("commerce: funded task without escrow".into()))?;
                rail.refund(&escrow_id)?;
                task.outcome = Some(outcome.to_string());
                self.transition(&mut task, actor, "refunded", outcome, CommerceState::Refunded);
                self.save_task(&task)?;
                a2a::send(
                    &self.shared,
                    actor,
                    if actor == task.terms.requester { &task.terms.provider } else { &task.terms.requester },
                    AgentMessageKind::TaskRefunded,
                    serde_json::json!({"commerce_id": commerce_id, "outcome": outcome}),
                )
                .await?;
                self.audit_both(&task, "commerce_refunded", serde_json::json!({"commerce_id": commerce_id, "outcome": outcome}));
                Ok(task)
            }
            other => Err(FapError::Denied(format!("commerce: abort refused in terminal state {other:?}"))),
        }
    }

    /// Refund every funded task whose deadline has passed without a
    /// submission. Returns how many tasks were refunded.
    pub async fn sweep_expired_at(&self, now: u64) -> FapResult<usize> {
        let ids: Vec<String> = {
            let _g = self.lock.lock().await;
            self.store
                .load_tasks()?
                .iter()
                .filter(|t| t.state == CommerceState::Funded && t.terms.deadline_unix < now)
                .map(|t| t.commerce_id.clone())
                .collect()
        };
        let mut refunded = 0;
        for id in ids {
            let task = self.load_task_checked(&id)?;
            if self.abort(&task.terms.requester, &id, "deadline expired without submission").await.is_ok() {
                refunded += 1;
            }
        }
        Ok(refunded)
    }

    pub async fn sweep_expired(&self) -> FapResult<usize> {
        self.sweep_expired_at(now_unix()).await
    }

    // -- ratings -----------------------------------------------------------

    /// Rate the counterparty of a *settled* task. One rating per party
    /// per task; self-rating and ratings by non-parties are refused;
    /// ratings on unsettled tasks are refused (no reputation without
    /// completed settlement).
    pub async fn rate(&self, rater: &str, commerce_id: &str, score: u8, comment: &str) -> FapResult<RatingRecord> {
        let _g = self.lock.lock().await;
        let task = self.load_task_checked(commerce_id)?;
        if task.state != CommerceState::Settled {
            return Err(FapError::Denied(format!(
                "commerce: ratings require a settled task (state is {:?})",
                task.state
            )));
        }
        let ratee = if rater == task.terms.requester {
            task.terms.provider.clone()
        } else if rater == task.terms.provider {
            task.terms.requester.clone()
        } else {
            return Err(FapError::Denied("commerce: only a party to the task can rate it".into()));
        };
        if !(1..=5).contains(&score) {
            return Err(FapError::Invalid("commerce: score must be 1..=5".into()));
        }
        let mut ratings = self.store.load_ratings()?;
        if ratings.iter().any(|r| r.commerce_id == commerce_id && r.rater == rater) {
            return Err(FapError::Denied("commerce: duplicate rating for this task refused".into()));
        }
        let record = RatingRecord {
            rating_id: crate::model::make_id("rating", &format!("{commerce_id}:{rater}")),
            commerce_id: commerce_id.to_string(),
            rater: rater.to_string(),
            ratee: ratee.clone(),
            score,
            comment: comment.to_string(),
            created_at: now_unix(),
        };
        ratings.push(record.clone());
        self.store.save_ratings(&ratings)?;
        a2a::send(
            &self.shared,
            rater,
            &ratee,
            AgentMessageKind::RatingSubmitted,
            serde_json::json!({"commerce_id": commerce_id, "score": score}),
        )
        .await?;
        self.audit_both(
            &task,
            "commerce_rated",
            serde_json::json!({"commerce_id": commerce_id, "rater": rater, "ratee": ratee, "score": score}),
        );
        Ok(record)
    }

    pub fn trust_score(&self, agent_id: &str) -> FapResult<TrustScore> {
        let ratings = self.store.load_ratings()?;
        let mine: Vec<&RatingRecord> = ratings.iter().filter(|r| r.ratee == agent_id).collect();
        let count = mine.len();
        let sum: u64 = mine.iter().map(|r| r.score as u64).sum();
        let average = if count == 0 { 0.0 } else { sum as f64 / count as f64 };
        let trust = (sum as f64 + 9.0) / (count as f64 + 3.0);
        Ok(TrustScore { agent_id: agent_id.to_string(), ratings: count, average, trust_score: trust })
    }

    pub fn list_tasks(&self) -> FapResult<Vec<CommerceTask>> {
        self.store.load_tasks()
    }

    pub fn get_task(&self, commerce_id: &str) -> FapResult<CommerceTask> {
        self.load_task_checked(commerce_id)
    }

    pub fn get_escrow(&self, escrow_id: &str) -> FapResult<Option<EscrowRecord>> {
        Ok(self.store.load_escrows()?.into_iter().find(|e| e.escrow_id == escrow_id))
    }
}
