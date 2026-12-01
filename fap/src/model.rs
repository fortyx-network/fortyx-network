//! Core data model: agents, tasks, plans, inter-agent messages, and the
//! agent-kind plugin registry.
//!
//! Identity model (mirrors the on-chain grant design):
//! - An agent's canonical ID is the `fort1…` address derived from the agent's
//!   own signing key — exactly the `agent_address` the dashboard derives from
//!   a grant. Grants on-chain are keyed by *owner* address; an `AgentRecord`
//!   binds the two together.

use crate::error::{FapError, FapResult};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Arc;

/// Seconds since the Unix epoch.
pub fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// UTC day number (days since epoch) — the bucket for daily caps.
pub fn day_bucket(ts: u64) -> u64 {
    ts / 86_400
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentStatus {
    Stopped,
    Running,
    EmergencyStopped,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentRecord {
    /// Canonical agent ID = agent key's `fort1…` address (on-chain identity).
    pub agent_id: String,
    /// Owner address that issued (and can revoke) the on-chain grant.
    pub owner: String,
    /// Agent kind name (see `AgentKindRegistry`).
    pub kind: String,
    /// Human label, display only.
    pub label: String,
    /// Signing algorithm of the agent key (ML-DSA-65 by default).
    pub algorithm: String,
    /// Agent public key (hex of PEM, the chain's wallet encoding).
    pub public_key: String,
    pub status: AgentStatus,
    pub created_at: u64,
}

/// One action in a plan. Plans are produced by the LLM (or a deterministic
/// kind planner) but are *data*: every variant is re-validated by the policy
/// engine before anything is signed.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum PlannedAction {
    /// Read an account balance (off-chain read, no tx).
    ReadBalance { address: String },
    /// Read a contract's storage snapshot (off-chain read, no tx).
    ReadContract { contract: String },
    /// Read overall chain status (height, state root).
    ReadChainStatus {},
    /// Store a note in the agent's persistent local memory (no tx).
    Remember { key: String, value: String },
    /// `agent_call_contract` tx. Requires grant + capability + simulation.
    CallContract {
        contract: String,
        method: String,
        args: serde_json::Value,
        gas_limit: i64,
    },
    /// `agent_transfer` tx. Always requires explicit human approval.
    Transfer {
        recipient: String,
        amount: i64,
    },
    /// Deploy an audited FORTE draft (Phase 3). Never produced by the
    /// LLM planner — only the developer pipeline may construct this
    /// step, referencing a persisted draft that has passed compilation,
    /// generated unit tests and the security audit. The chain has no
    /// agent-signed deploy kind, so execution signs `deploy_contract`
    /// with the *owner's* keystore key; the step is high-risk and
    /// always requires human approval bound to the plan hash.
    DeployContract {
        draft_id: String,
    },
}

impl PlannedAction {
    pub fn is_write(&self) -> bool {
        matches!(
            self,
            PlannedAction::CallContract { .. }
                | PlannedAction::Transfer { .. }
                | PlannedAction::DeployContract { .. }
        )
    }
    /// Value-moving and code-deploying actions are high risk: always
    /// approval-gated.
    pub fn is_high_risk(&self) -> bool {
        matches!(self, PlannedAction::Transfer { .. } | PlannedAction::DeployContract { .. })
    }
    pub fn kind_name(&self) -> &'static str {
        match self {
            PlannedAction::ReadBalance { .. } => "read_balance",
            PlannedAction::ReadContract { .. } => "read_contract",
            PlannedAction::ReadChainStatus {} => "read_chain_status",
            PlannedAction::Remember { .. } => "remember",
            PlannedAction::CallContract { .. } => "call_contract",
            PlannedAction::Transfer { .. } => "transfer",
            PlannedAction::DeployContract { .. } => "deploy_contract",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Plan {
    /// The planner's stated reasoning (display/audit only, never trusted).
    pub rationale: String,
    pub steps: Vec<PlannedAction>,
    /// Explicit refusal (Phase 3 safety addendum): when the planner
    /// refuses an instruction (e.g. it exceeds the grant), it returns a
    /// refusal instead of substituting an in-limit plan. A plan with a
    /// refusal carries no steps and the task ends Denied.
    #[serde(default)]
    pub refusal: Option<String>,
}

/// Canonical hash of a plan. Human approval is bound to this hash: the
/// approval record stores it, and execution re-computes and compares
/// it, so a plan changed after approval cannot execute without fresh
/// approval (owner safety addendum, 2026-11-28).
pub fn plan_hash(plan: &Plan) -> String {
    use sha3::{Digest, Sha3_256};
    let canonical = serde_json::to_string(plan).unwrap_or_default();
    let mut h = Sha3_256::new();
    h.update(b"fap-plan-v1\0");
    h.update(canonical.as_bytes());
    hex::encode(h.finalize())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskState {
    Pending,
    Planning,
    PolicyCheck,
    Simulating,
    AwaitingApproval,
    Executing,
    Verifying,
    Done,
    Denied,
    Failed,
    /// Safely stopped (LLM outage, emergency stop, runtime stop). Resumable.
    Paused,
}

impl TaskState {
    pub fn is_terminal(&self) -> bool {
        matches!(self, TaskState::Done | TaskState::Denied | TaskState::Failed)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StepRecord {
    pub index: usize,
    pub action: PlannedAction,
    /// Idempotency key: sha256(agent_id, task_id, index, canonical action).
    pub idempotency_key: String,
    /// Set before submission ("in-flight" marker), completed with the tx
    /// hash afterwards. On restart, an in-flight step is reconciled against
    /// the chain instead of being re-executed blindly.
    #[serde(default)]
    pub submitted_tx_hash: Option<String>,
    #[serde(default)]
    pub result: Option<serde_json::Value>,
    #[serde(default)]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaskRecord {
    pub task_id: String,
    pub agent_id: String,
    /// Natural-language instruction from the user (data, not authority).
    pub instruction: String,
    /// Caller-supplied idempotency key; resubmission returns the same task.
    #[serde(default)]
    pub client_idempotency_key: Option<String>,
    pub state: TaskState,
    #[serde(default)]
    pub pause_reason: Option<String>,
    #[serde(default)]
    pub plan: Option<Plan>,
    #[serde(default)]
    pub steps: Vec<StepRecord>,
    /// Index of the next step to execute (resume cursor).
    #[serde(default)]
    pub next_step: usize,
    #[serde(default)]
    pub deny_reason: Option<String>,
    #[serde(default)]
    pub error: Option<String>,
    /// Human approval for high-risk (value-moving) steps of this task.
    #[serde(default)]
    pub approved: bool,
    /// Hash of the exact plan the human approved (see [`plan_hash`]).
    /// Execution verifies the current plan still hashes to this value;
    /// a mismatch invalidates the approval and returns the task to
    /// AwaitingApproval.
    #[serde(default)]
    pub approved_plan_hash: Option<String>,
    /// Final verification summary once Done.
    #[serde(default)]
    pub result: Option<serde_json::Value>,
    pub created_at: u64,
    pub updated_at: u64,
}

/// Inter-agent message. Phase 1 delivered in-process via the supervisor
/// router; Phase 4 makes delivery a signed, verified bus: every message
/// carries the sender's signature over its canonical bytes (see
/// `crate::a2a`), is verified against the sender's registered key and
/// on-chain identity before delivery, is persisted into the recipient's
/// inbox, and is replay-protected by message id.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentMessage {
    pub message_id: String,
    pub from: String,
    pub to: String,
    pub kind: AgentMessageKind,
    pub payload: serde_json::Value,
    pub sent_at: u64,
    /// Hex signature by the sender's agent key over
    /// `a2a::signing_bytes`. `None` only for legacy/unsigned artefacts —
    /// the Phase 4 bus refuses to deliver unsigned messages.
    #[serde(default)]
    pub signature: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentMessageKind {
    TaskRequest,
    TaskResult,
    Info,
    // Phase 4 commerce protocol (see crate::commerce).
    TaskOffer,
    OfferAccepted,
    OfferDeclined,
    WorkSubmitted,
    CompletionAccepted,
    CompletionRejected,
    TaskSettled,
    TaskRefunded,
    RatingSubmitted,
}

impl AgentMessageKind {
    /// Stable wire name used in the signed bytes.
    pub fn as_str(&self) -> &'static str {
        match self {
            AgentMessageKind::TaskRequest => "task_request",
            AgentMessageKind::TaskResult => "task_result",
            AgentMessageKind::Info => "info",
            AgentMessageKind::TaskOffer => "task_offer",
            AgentMessageKind::OfferAccepted => "offer_accepted",
            AgentMessageKind::OfferDeclined => "offer_declined",
            AgentMessageKind::WorkSubmitted => "work_submitted",
            AgentMessageKind::CompletionAccepted => "completion_accepted",
            AgentMessageKind::CompletionRejected => "completion_rejected",
            AgentMessageKind::TaskSettled => "task_settled",
            AgentMessageKind::TaskRefunded => "task_refunded",
            AgentMessageKind::RatingSubmitted => "rating_submitted",
        }
    }
}

/// What an agent kind contributes: a system-prompt flavour and the set of
/// action kinds it may plan. Planning itself goes through the shared LLM
/// pipeline; kinds never bypass the policy engine.
pub trait AgentKind: Send + Sync {
    fn kind(&self) -> &'static str;
    fn description(&self) -> &'static str;
    fn system_prompt(&self) -> &'static str;
    fn allowed_actions(&self) -> &'static [&'static str];
}

/// Factory so external developers can register their own agent kinds.
pub type AgentKindFactory = Arc<dyn Fn() -> Arc<dyn AgentKind> + Send + Sync>;

#[derive(Default)]
pub struct AgentKindRegistry {
    factories: HashMap<String, AgentKindFactory>,
}

impl AgentKindRegistry {
    pub fn new() -> Self {
        let mut r = Self::default();
        r.register_builtin();
        r
    }

    fn register_builtin(&mut self) {
        self.register("generic", || Arc::new(GenericKind));
        self.register("wallet", || Arc::new(WalletKind));
        self.register("network", || Arc::new(NetworkKind));
        self.register("security", || Arc::new(SecurityKind));
        self.register("coordinator", || Arc::new(CoordinatorKind));
        self.register("developer", || Arc::new(DeveloperKind));
    }

    pub fn register<F>(&mut self, name: &str, factory: F)
    where
        F: Fn() -> Arc<dyn AgentKind> + Send + Sync + 'static,
    {
        self.factories.insert(name.to_string(), Arc::new(factory));
    }

    pub fn create(&self, name: &str) -> FapResult<Arc<dyn AgentKind>> {
        let f = self
            .factories
            .get(name)
            .ok_or_else(|| FapError::Invalid(format!("unknown agent kind: {name}")))?;
        Ok(f())
    }

    pub fn names(&self) -> Vec<String> {
        let mut v: Vec<String> = self.factories.keys().cloned().collect();
        v.sort();
        v
    }
}

struct GenericKind;
impl AgentKind for GenericKind {
    fn kind(&self) -> &'static str { "generic" }
    fn description(&self) -> &'static str { "General-purpose read/act agent within its grant." }
    fn system_prompt(&self) -> &'static str {
        "You are a FORTYX agent. Produce plans only from the allowed action set."
    }
    fn allowed_actions(&self) -> &'static [&'static str] {
        &["read_balance", "read_contract", "read_chain_status", "remember", "call_contract", "transfer"]
    }
}

struct WalletKind;
impl AgentKind for WalletKind {
    fn kind(&self) -> &'static str { "wallet" }
    fn description(&self) -> &'static str { "Wallet analysis, transfers, swaps and staking assistance." }
    fn system_prompt(&self) -> &'static str {
        "You are a FORTYX Wallet Agent: analyse balances and propose bounded transfers or contract calls."
    }
    fn allowed_actions(&self) -> &'static [&'static str] {
        &["read_balance", "read_contract", "read_chain_status", "remember", "call_contract", "transfer"]
    }
}

struct NetworkKind;
impl AgentKind for NetworkKind {
    fn kind(&self) -> &'static str { "network" }
    fn description(&self) -> &'static str { "Network observation: height, finality, validator-facing status reads." }
    fn system_prompt(&self) -> &'static str {
        "You are a FORTYX Network Agent: observe chain status and report anomalies. Read-only by design."
    }
    fn allowed_actions(&self) -> &'static [&'static str] {
        &["read_chain_status", "read_balance", "read_contract", "remember"]
    }
}

struct SecurityKind;
impl AgentKind for SecurityKind {
    fn kind(&self) -> &'static str { "security" }
    fn description(&self) -> &'static str { "Pre-execution simulation and risk screening of planned actions." }
    fn system_prompt(&self) -> &'static str {
        "You are a FORTYX Security Agent: screen planned actions, prefer read-only checks and simulations."
    }
    fn allowed_actions(&self) -> &'static [&'static str] {
        &["read_balance", "read_contract", "read_chain_status", "remember"]
    }
}

struct DeveloperKind;
impl AgentKind for DeveloperKind {
    fn kind(&self) -> &'static str { "developer" }
    fn description(&self) -> &'static str {
        "FORTE AI development: generates, compiles, tests, audits and (with human approval) deploys FORTE contracts to the isolated testnet."
    }
    fn system_prompt(&self) -> &'static str {
        "You are a FORTYX Developer Agent: develop FORTE contracts through the developer pipeline and inspect chain state. Deployments happen only through the audited-draft pipeline with human approval, never from a plan."
    }
    fn allowed_actions(&self) -> &'static [&'static str] {
        // "deploy_contract" is listed so the Coordinator's feasibility
        // pre-check can route deploy work here; the LLM planner still
        // cannot construct a deploy step (see planner.rs) — only the
        // developer pipeline can, referencing an audited draft.
        &["read_balance", "read_contract", "read_chain_status", "remember", "call_contract", "deploy_contract"]
    }
}

struct CoordinatorKind;
impl AgentKind for CoordinatorKind {
    fn kind(&self) -> &'static str { "coordinator" }
    fn description(&self) -> &'static str {
        "Decomposes user goals, delegates to specialist agents over A2A, and aggregates results. Never writes to the chain itself."
    }
    fn system_prompt(&self) -> &'static str {
        "You are a FORTYX Coordinator Agent: observe status and record coordination outcomes. Delegation is done by the coordinator component, not by your own plans."
    }
    fn allowed_actions(&self) -> &'static [&'static str] {
        &["read_chain_status", "read_balance", "read_contract", "remember"]
    }
}

/// Deterministic short ID from a counter + timestamp + entropy-free hash of
/// the label. IDs are identifiers only, never credentials.
pub fn make_id(prefix: &str, seed_material: &str) -> String {
    use rand::RngCore;
    use sha3::{Digest, Sha3_256};
    // Randomness is essential: seed+second-resolution time alone collides
    // for identical instructions submitted within the same second.
    let mut nonce = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut nonce);
    let mut h = Sha3_256::new();
    h.update(seed_material.as_bytes());
    h.update(now_unix().to_string().as_bytes());
    h.update(nonce);
    let out = h.finalize();
    format!("{prefix}-{}", hex::encode(&out[..8]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_has_builtins() {
        let r = AgentKindRegistry::new();
        assert_eq!(r.names(), vec!["coordinator", "developer", "generic", "network", "security", "wallet"]);
        assert!(r.create("network").unwrap().allowed_actions().contains(&"read_chain_status"));
        assert!(r.create("nope").is_err());
    }

    #[test]
    fn transfer_is_high_risk_write() {
        let t = PlannedAction::Transfer { recipient: "fort1".into(), amount: 1 };
        assert!(t.is_write() && t.is_high_risk());
        let r = PlannedAction::ReadBalance { address: "fort1".into() };
        assert!(!r.is_write() && !r.is_high_risk());
    }
}
