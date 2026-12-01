//! Coordinator Agent: classification, delegation and aggregation.
//!
//! The Coordinator decomposes a user instruction into specialist
//! assignments and delegates over the Phase 1 A2A interface
//! (`Runtime::send_message` with `TaskRequest`, which auto-creates a
//! task on the receiving agent). Specialists then run the *unchanged*
//! Phase 1 pipeline — the Coordinator cannot make a specialist do
//! anything its own kind restrictions, grant and the policy engine
//! would not allow, and the Coordinator pre-checks exactly that:
//!
//! - Write-intent instructions (transfer / contract call) are only
//!   delegated to kinds whose allowed-action set contains the action.
//!   Delegating a value-moving task to a read-only kind is refused
//!   up-front and recorded, never attempted.
//! - A specialist that is not running is not assigned work.
//!
//! Classification is deterministic (keyword rules over EN/JA terms) so
//! routing is auditable and testable; an LLM may *propose* a routing in
//! a plan, but this component's decision is the one that executes.

use crate::error::FapResult;
use crate::model::{AgentMessageKind, AgentStatus, TaskState};
use crate::runtime::Runtime;
use serde::Serialize;
use std::sync::Arc;
use std::time::Duration;

#[derive(Debug, Clone, Serialize)]
pub struct DelegationOutcome {
    pub kind: String,
    pub agent_id: String,
    pub task_id: String,
    /// Final task state (e.g. "Done", "AwaitingApproval", "Denied").
    pub state: String,
    pub result: Option<serde_json::Value>,
    pub deny_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CoordinatorReport {
    pub instruction: String,
    /// Kinds the classifier selected, in routing order.
    pub routed_kinds: Vec<String>,
    pub assignments: Vec<DelegationOutcome>,
    /// Delegations that were refused before any task was created.
    pub refusals: Vec<String>,
}

const WALLET_TERMS: &[&str] = &[
    "balance", "wallet", "history", "asset", "transfer", "send", "pay",
    "残高", "ウォレット", "履歴", "資産", "送金", "振込", "支払",
];
const SECURITY_TERMS: &[&str] = &[
    "risk", "danger", "simulate", "simulation", "screen", "audit", "vulnerab",
    "危険", "安全", "シミュレーション", "監査", "脆弱", "リスク",
];
const NETWORK_TERMS: &[&str] = &[
    "tps", "validator", "network", "height", "block", "health", "status", "finality",
    "バリデータ", "ネットワーク", "ブロック", "障害", "状態", "高さ",
];
const CONTRACT_TERMS: &[&str] = &["contract", "コントラクト", "契約"];
const DEVELOP_TERMS: &[&str] = &[
    "develop", "generate a contract", "create a contract", "write a contract",
    "new contract", "deploy", "build a contract",
    "開発", "コントラクトを作成", "コントラクトを作", "デプロイ", "生成して",
];

/// Does the instruction ask for contract development (Phase 3)?
/// Development is routed to the Developer Agent's pipeline directly —
/// it is not an A2A planning task.
pub fn wants_development(instruction: &str) -> bool {
    let s = instruction.to_lowercase();
    DEVELOP_TERMS.iter().any(|t| s.contains(t))
}

/// Does the instruction ask for a value transfer?
pub fn wants_transfer(instruction: &str) -> bool {
    let s = instruction.to_lowercase();
    ["transfer", "send ", "send\t", "pay ", "送金", "振込", "支払"]
        .iter()
        .any(|t| s.contains(t))
}

/// Does the instruction ask for a contract call?
pub fn wants_contract_call(instruction: &str) -> bool {
    let s = instruction.to_lowercase();
    ["call the", "call contract", "invoke", "呼び出", "実行して"].iter().any(|t| s.contains(t))
}

/// Classify an instruction into specialist kinds (routing order:
/// security screening first when a contract is involved, then wallet,
/// then network). Falls back to `network` (read-only status) when no
/// term matches — the safest default.
pub fn classify(instruction: &str) -> Vec<String> {
    let s = instruction.to_lowercase();
    let has = |terms: &[&str]| terms.iter().any(|t| s.contains(t));
    // Development intent takes precedence: it is a pipeline run, not
    // a planning task, and only the Developer Agent may run it.
    if wants_development(instruction) {
        return vec!["developer".to_string()];
    }
    let mut kinds: Vec<String> = vec![];
    if has(SECURITY_TERMS) || (has(CONTRACT_TERMS) && (has(SECURITY_TERMS) || s.contains("check") || s.contains("調べ"))) {
        kinds.push("security".to_string());
    }
    if has(WALLET_TERMS) {
        kinds.push("wallet".to_string());
    }
    if has(NETWORK_TERMS) {
        kinds.push("network".to_string());
    }
    if has(CONTRACT_TERMS) && !kinds.iter().any(|k| k == "wallet") && !kinds.iter().any(|k| k == "security") {
        kinds.push("wallet".to_string());
    }
    if kinds.is_empty() {
        kinds.push("network".to_string());
    }
    kinds
}

pub struct Coordinator {
    runtime: Arc<Runtime>,
}

impl Coordinator {
    pub fn new(runtime: Arc<Runtime>) -> Self {
        Self { runtime }
    }

    /// Phase 4: the user → Coordinator → provider path. The user asks
    /// the Coordinator to commission work; the Coordinator becomes the
    /// requester of a commerce task (its own funds are escrowed on
    /// acceptance) and the provider is a registered specialist agent.
    /// The full lifecycle then runs through the commerce engine —
    /// escrow funding, proof verification, settlement, rating — with
    /// the Coordinator as the accepting/verifying party.
    pub async fn offer_service_task(
        &self,
        coordinator_id: &str,
        provider_id: &str,
        title: &str,
        spec: &str,
        deliverable: &str,
        reward_fyx: i64,
        deadline_unix: u64,
    ) -> FapResult<crate::commerce::CommerceTask> {
        self.runtime
            .commerce_offer(crate::commerce::CommerceTerms {
                requester: coordinator_id.to_string(),
                provider: provider_id.to_string(),
                title: title.to_string(),
                spec: spec.to_string(),
                deliverable: deliverable.to_string(),
                reward_fyx,
                deadline_unix,
            })
            .await
    }

    /// Route `instruction` from the coordinator agent to specialists,
    /// wait for each delegated task, and aggregate the outcomes. The
    /// aggregated report is also persisted into the coordinator agent's
    /// memory (`last_coordination`) and audit log.
    pub async fn dispatch(
        &self,
        coordinator_id: &str,
        instruction: &str,
        timeout: Duration,
    ) -> FapResult<CoordinatorReport> {
        let routed = classify(instruction);
        let agents = self.runtime.list_agents().await;
        let mut report = CoordinatorReport {
            instruction: instruction.to_string(),
            routed_kinds: routed.clone(),
            assignments: vec![],
            refusals: vec![],
        };

        // Actions this instruction would require of a specialist.
        let mut required: Vec<&str> = vec![];
        if wants_transfer(instruction) {
            required.push("transfer");
        }
        if wants_contract_call(instruction) {
            required.push("call_contract");
        }

        for kind in &routed {
            let Some(specialist) = agents
                .iter()
                .find(|a| &a.kind == kind && a.agent_id != coordinator_id)
            else {
                report.refusals.push(format!("no {kind} specialist registered"));
                continue;
            };
            if specialist.status != AgentStatus::Running {
                report.refusals.push(format!("{kind} specialist is not running"));
                continue;
            }
            // Developer Agent: run the Phase 3 pipeline directly. The
            // outcome is a draft, never a deployment — deploying stays
            // a separate human-approved task.
            if kind == "developer" {
                match self
                    .runtime
                    .develop_contract(
                        &specialist.agent_id,
                        instruction,
                        crate::agents::developer::DEFAULT_MAX_ATTEMPTS,
                    )
                    .await
                {
                    Ok(draft) => {
                        report.assignments.push(DelegationOutcome {
                            kind: kind.clone(),
                            agent_id: specialist.agent_id.clone(),
                            task_id: draft.draft_id.clone(),
                            state: format!("{:?}", draft.status),
                            result: Some(serde_json::json!({
                                "draft_id": draft.draft_id,
                                "status": format!("{:?}", draft.status),
                                "program": draft.program_name,
                                "code_hash": draft.code_hash,
                                "generations": draft.generations,
                                "audit_verdict": draft.audit.as_ref().map(|a| a.verdict.clone()),
                                "tests_passed": draft.test_results.iter().filter(|r| r.passed).count(),
                                "tests_total": draft.test_results.len(),
                            })),
                            deny_reason: draft.failure_reason.clone(),
                        });
                    }
                    Err(e) => report
                        .refusals
                        .push(format!("developer pipeline failed: {e}")),
                }
                continue;
            }
            // Pre-check: never delegate work the target kind cannot
            // legally plan. This is a refusal, not a failed task.
            if let Some(allowed) = self.runtime.allowed_actions_for(kind) {
                let mut blocked = false;
                for action in &required {
                    if !allowed.iter().any(|a| a == action) {
                        report.refusals.push(format!(
                            "{kind} specialist cannot perform '{action}' (kind is restricted to: {})",
                            allowed.join(", ")
                        ));
                        blocked = true;
                    }
                }
                if blocked {
                    continue;
                }
            }
            let msg = self
                .runtime
                .send_message(
                    coordinator_id,
                    &specialist.agent_id,
                    AgentMessageKind::TaskRequest,
                    serde_json::json!({"instruction": instruction, "via": "coordinator", "kind": kind}),
                )
                .await?;
            // The delegated task carries this message's idempotency key.
            let key = format!("a2a:{}", msg.message_id);
            let tasks = self.runtime.list_tasks(&specialist.agent_id).await?;
            let Some(task) = tasks.iter().find(|t| t.client_idempotency_key.as_ref() == Some(&key)) else {
                report.refusals.push(format!("{kind} specialist did not accept the task"));
                continue;
            };
            let done = self.runtime.wait_task(&specialist.agent_id, &task.task_id, timeout).await?;
            report.assignments.push(DelegationOutcome {
                kind: kind.clone(),
                agent_id: specialist.agent_id.clone(),
                task_id: done.task_id.clone(),
                state: format!("{:?}", done.state),
                result: done.result.clone(),
                deny_reason: done.deny_reason.clone(),
            });
            let _ = done.state == TaskState::Done; // state is reported verbatim; aggregation is below
        }

        let summary = serde_json::json!({
            "instruction": instruction,
            "routed_kinds": report.routed_kinds,
            "assignments": report.assignments.iter().map(|a| serde_json::json!({
                "kind": a.kind, "agent_id": a.agent_id, "task_id": a.task_id, "state": a.state,
            })).collect::<Vec<_>>(),
            "refusals": report.refusals,
        });
        self.runtime
            .record_memory(coordinator_id, "last_coordination", &summary.to_string())
            .await?;
        Ok(report)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classification_routes_by_terms() {
        assert_eq!(classify("check the network height and validator status"), vec!["network"]);
        assert!(classify("show my wallet balance and history").contains(&"wallet".to_string()));
        assert!(classify("残高を教えて").contains(&"wallet".to_string()));
        assert!(classify("simulate and audit the risk of this contract").contains(&"security".to_string()));
        assert_eq!(classify("hello"), vec!["network"]); // safe read-only default
    }

    #[test]
    fn development_routes_to_developer() {
        assert_eq!(classify("develop a new contract for a loyalty counter"), vec!["developer"]);
        assert_eq!(classify("コントラクトを作成して"), vec!["developer"]);
        assert!(wants_development("please generate a contract that counts votes"));
        // Plain contract questions are not development.
        assert!(!wants_development("simulate and audit the risk of this contract"));
    }

    #[test]
    fn intent_detection() {
        assert!(wants_transfer("please transfer 3 FYX"));
        assert!(wants_transfer("3 FYX送金して"));
        assert!(!wants_transfer("check the height"));
        assert!(wants_contract_call("call the counter contract"));
        assert!(!wants_contract_call("check the height"));
    }
}
