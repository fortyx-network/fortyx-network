//! Deterministic policy engine — the final gate before signing.
//!
//! The engine is a pure function of (runtime mode, agent state, on-chain
//! grant snapshot, FAP capability extensions, action). It never consults the
//! LLM. Order of checks is fixed and mirrors the chain's own validation
//! order (admission → core) so a denial here predicts the on-chain result:
//!
//! 1. emergency stop (global, then per-agent)
//! 2. agent running state
//! 3. read-only mode gate for writes
//! 4. grant presence / key binding / expiry
//! 5. capability (contract scope + call graph, transfer limits, daily cap)
//! 6. risk class: value-moving actions require human approval
//!
//! Passing policy is necessary but not sufficient: the executor must also
//! pass pre-execution simulation (`TxSimulator`) on the fully built,
//! signed transaction before submitting it.

use crate::capability::{FapCapability, GrantView};
use crate::error::FapResult;
use crate::intent::InstructionFacts;
use crate::model::PlannedAction;
use fortress_core::json::Json as CJson;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuntimeMode {
    ReadOnly,
    TestnetWrite,
}

impl RuntimeMode {
    pub fn parse(s: &str) -> RuntimeMode {
        match s {
            "testnet_write" => RuntimeMode::TestnetWrite,
            _ => RuntimeMode::ReadOnly, // unknown values fail closed
        }
    }
    pub fn as_str(&self) -> &'static str {
        match self {
            RuntimeMode::ReadOnly => "read_only",
            RuntimeMode::TestnetWrite => "testnet_write",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    Allow,
    RequiresApproval,
    Deny(String),
}

/// Facts about a Phase 3 deploy draft, computed by the executor from
/// the agent's persisted draft store (the policy engine stays a pure
/// function; it never reads storage itself).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeployFacts {
    /// The referenced draft exists in this agent's draft store.
    pub draft_found: bool,
    /// The draft's security audit verdict permits deployment
    /// (Safe or Caution — never Dangerous / rejected).
    pub audit_ok: bool,
    /// The audit verdict text, for denial messages.
    pub audit_verdict: String,
    /// The draft's auto-generated unit tests all passed.
    pub tests_passed: bool,
    /// The draft's stored program still hashes to the audited
    /// code_hash (no post-audit tampering).
    pub code_hash_matches: bool,
    /// The draft has already been deployed (one deploy per draft).
    pub already_deployed: bool,
}

pub struct PolicyContext<'a> {
    pub agent_id: &'a str,
    pub agent_running: bool,
    pub global_emergency_stop: bool,
    pub agent_emergency_stopped: bool,
    pub grant: Option<&'a GrantView>,
    pub capability: &'a FapCapability,
    pub height: i64,
    pub contracts_state: &'a CJson,
    pub spent_today: i64,
    /// True when a human has approved this task's high-risk steps
    /// *for the current plan hash* (the runtime invalidates stale
    /// approvals before evaluation; see `approved_plan_hash`).
    pub approved: bool,
    /// Mechanically extracted facts from the task's original
    /// instruction. When present, write actions are checked against
    /// them: a plan that changes the instructed amount, recipient,
    /// contract or method is denied — substitution is prohibited.
    pub instruction_facts: Option<InstructionFacts>,
    /// Deploy-draft facts for `DeployContract` steps (Phase 3).
    pub deploy_facts: Option<DeployFacts>,
}

pub struct PolicyEngine {
    pub mode: RuntimeMode,
}

impl PolicyEngine {
    pub fn new(mode: RuntimeMode) -> Self {
        Self { mode }
    }

    pub fn evaluate(&self, ctx: &PolicyContext, action: &PlannedAction) -> Decision {
        if ctx.global_emergency_stop || ctx.agent_emergency_stopped {
            return Decision::Deny("emergency stop active".into());
        }
        if !ctx.agent_running {
            return Decision::Deny("agent not running".into());
        }
        if !action.is_write() {
            return Decision::Allow;
        }
        // Writes below this point.
        if self.mode == RuntimeMode::ReadOnly {
            return Decision::Deny("read-only mode: write actions are disabled".into());
        }
        let Some(grant) = ctx.grant else {
            return Decision::Deny("AI agent key not authorized".into());
        };
        if grant.agent_address != ctx.agent_id {
            return Decision::Deny("AI agent key not authorized".into());
        }
        // Instruction correspondence (safety addendum): the plan must
        // match the original instruction's amount / recipient /
        // contract / method. Checked before capability and independent
        // of approval — an approval can never legitimise a substituted
        // plan.
        if let Some(facts) = &ctx.instruction_facts {
            if let Err(reason) = crate::intent::check_action(facts, action) {
                return Decision::Deny(reason);
            }
        }
        match action {
            PlannedAction::CallContract { contract, method, gas_limit, .. } => {
                match ctx.capability.authorize_call(
                    grant,
                    ctx.height,
                    ctx.contracts_state,
                    contract,
                    method,
                    *gas_limit,
                ) {
                    Ok(()) => Decision::Allow,
                    Err(e) => Decision::Deny(denial_text(e)),
                }
            }
            PlannedAction::Transfer { recipient, amount } => {
                match ctx.capability.authorize_transfer(grant, ctx.height, recipient, *amount, ctx.spent_today) {
                    Ok(()) => {
                        if ctx.approved {
                            Decision::Allow
                        } else {
                            Decision::RequiresApproval
                        }
                    }
                    Err(e) => Decision::Deny(denial_text(e)),
                }
            }
            PlannedAction::DeployContract { .. } => {
                // Deploy gate (Phase 3). Order mirrors the other write
                // paths: revocation/expiry first, then the draft facts,
                // then the human-approval requirement. A deploy is
                // high-risk: approval is always required.
                if ctx.capability.locally_revoked {
                    return Decision::Deny("AI agent delegation revoked".into());
                }
                if grant.expired_at(ctx.height) {
                    return Decision::Deny("AI agent delegation expired".into());
                }
                let Some(facts) = &ctx.deploy_facts else {
                    return Decision::Deny("deploy draft not verified".into());
                };
                if !facts.draft_found {
                    return Decision::Deny("deploy draft not found".into());
                }
                if facts.already_deployed {
                    return Decision::Deny("deploy draft already deployed".into());
                }
                if !facts.code_hash_matches {
                    return Decision::Deny(
                        "deploy blocked: draft program no longer matches the audited code hash".into(),
                    );
                }
                if !facts.audit_ok {
                    return Decision::Deny(format!(
                        "deploy blocked by security audit (verdict: {})",
                        facts.audit_verdict
                    ));
                }
                if !facts.tests_passed {
                    return Decision::Deny(
                        "deploy blocked: generated unit tests have not all passed".into(),
                    );
                }
                if ctx.approved {
                    Decision::Allow
                } else {
                    Decision::RequiresApproval
                }
            }
            _ => Decision::Deny("unreachable write action".into()),
        }
    }
}

fn denial_text(e: crate::error::FapError) -> String {
    match e {
        crate::error::FapError::Denied(m) => m,
        other => other.to_string(),
    }
}

/// Pre-execution simulation hook. Implementations dry-run the exact signed
/// transaction and must not mutate any committed state.
pub trait TxSimulator: Send + Sync {
    fn simulate_tx(&self, tx: &CJson) -> FapResult<()>;
}

impl<T: crate::chain::ChainClient> TxSimulator for T {
    fn simulate_tx(&self, tx: &CJson) -> FapResult<()> {
        self.simulate(tx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capability::GrantView;
    use crate::convert::to_core;

    fn grant() -> GrantView {
        let state = to_core(&serde_json::json!({
            "agents": {"fort1bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb": {
                "algorithm": "ed25519-demo",
                "public_key": "00".repeat(32),
                "max_transfer": 5, "expires_height": 30, "allow_recipients": [],
                "allowed_calls": [{"contract": "fort1aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "methods": ["add"]}],
                "max_calls": 2, "max_call_gas": 300, "calls_used": 0
            }},
            "agent_spent": {},
            "contracts": {}
        }))
        .unwrap();
        GrantView::from_state(&state, "fort1bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb").unwrap().unwrap()
    }

    fn ctx<'a>(grant: &'a GrantView, cap: &'a FapCapability, contracts: &'a CJson) -> PolicyContext<'a> {
        PolicyContext {
            agent_id: "placeholder",
            agent_running: true,
            global_emergency_stop: false,
            agent_emergency_stopped: false,
            grant: Some(grant),
            capability: cap,
            height: 10,
            contracts_state: contracts,
            spent_today: 0,
            approved: false,
            instruction_facts: None,
            deploy_facts: None,
        }
    }

    #[test]
    fn read_only_mode_denies_writes_allows_reads() {
        let g = grant();
        let cap = FapCapability::default();
        let contracts = CJson::Null;
        let mut c = ctx(&g, &cap, &contracts);
        c.agent_id = &g.agent_address;
        let engine = PolicyEngine::new(RuntimeMode::ReadOnly);
        assert_eq!(engine.evaluate(&c, &PlannedAction::ReadChainStatus {}), Decision::Allow);
        match engine.evaluate(&c, &PlannedAction::Transfer { recipient: "fort1cccccccccccccccccccccccccccccccccccccccc".into(), amount: 1 }) {
            Decision::Deny(m) => assert!(m.contains("read-only")),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn transfer_needs_approval_then_allows() {
        let g = grant();
        let cap = FapCapability::default();
        let contracts = CJson::Null;
        let mut c = ctx(&g, &cap, &contracts);
        c.agent_id = &g.agent_address;
        let engine = PolicyEngine::new(RuntimeMode::TestnetWrite);
        let t = PlannedAction::Transfer { recipient: "fort1cccccccccccccccccccccccccccccccccccccccc".into(), amount: 3 };
        assert_eq!(engine.evaluate(&c, &t), Decision::RequiresApproval);
        c.approved = true;
        assert_eq!(engine.evaluate(&c, &t), Decision::Allow);
        // Over the per-transfer limit: denied regardless of approval.
        let big = PlannedAction::Transfer { recipient: "fort1cccccccccccccccccccccccccccccccccccccccc".into(), amount: 6 };
        match engine.evaluate(&c, &big) {
            Decision::Deny(m) => assert!(m.contains("transfer limit exceeded")),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn substituted_plan_is_denied_even_when_approved() {
        let g = grant();
        let cap = FapCapability::default();
        let contracts = CJson::Null;
        let mut c = ctx(&g, &cap, &contracts);
        c.agent_id = &g.agent_address;
        c.approved = true; // approval must not legitimise substitution
        c.instruction_facts = Some(crate::intent::extract_facts(
            "Transfer 500 FYX to fort1cccccccccccccccccccccccccccccccccccccccc",
        ));
        let engine = PolicyEngine::new(RuntimeMode::TestnetWrite);
        let downgraded = PlannedAction::Transfer {
            recipient: "fort1cccccccccccccccccccccccccccccccccccccccc".into(),
            amount: 5,
        };
        match engine.evaluate(&c, &downgraded) {
            Decision::Deny(m) => assert!(m.contains("substitution is prohibited"), "{m}"),
            other => panic!("{other:?}"),
        }
        // The exact instructed action passes the correspondence check
        // (and is then denied by the capability limit, not by intent).
        let exact = PlannedAction::Transfer {
            recipient: "fort1cccccccccccccccccccccccccccccccccccccccc".into(),
            amount: 500,
        };
        match engine.evaluate(&c, &exact) {
            Decision::Deny(m) => assert!(m.contains("transfer limit exceeded"), "{m}"),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn deploy_requires_verified_draft_and_approval() {
        let g = grant();
        let cap = FapCapability::default();
        let contracts = CJson::Null;
        let mut c = ctx(&g, &cap, &contracts);
        c.agent_id = &g.agent_address;
        let engine = PolicyEngine::new(RuntimeMode::TestnetWrite);
        let deploy = PlannedAction::DeployContract { draft_id: "draft-x".into() };
        // No facts at all: fail closed.
        assert!(matches!(engine.evaluate(&c, &deploy), Decision::Deny(_)));
        let good = DeployFacts {
            draft_found: true,
            audit_ok: true,
            audit_verdict: "safe".into(),
            tests_passed: true,
            code_hash_matches: true,
            already_deployed: false,
        };
        c.deploy_facts = Some(good.clone());
        assert_eq!(engine.evaluate(&c, &deploy), Decision::RequiresApproval);
        c.approved = true;
        assert_eq!(engine.evaluate(&c, &deploy), Decision::Allow);
        // Dangerous audit blocks even an approved deploy.
        let mut bad = good.clone();
        bad.audit_ok = false;
        bad.audit_verdict = "dangerous".into();
        c.deploy_facts = Some(bad);
        match engine.evaluate(&c, &deploy) {
            Decision::Deny(m) => assert!(m.contains("security audit"), "{m}"),
            other => panic!("{other:?}"),
        }
        // Failing tests block too.
        let mut untested = good;
        untested.tests_passed = false;
        c.deploy_facts = Some(untested);
        assert!(matches!(engine.evaluate(&c, &deploy), Decision::Deny(_)));
    }

    #[test]
    fn emergency_stop_denies_everything() {
        let g = grant();
        let cap = FapCapability::default();
        let contracts = CJson::Null;
        let mut c = ctx(&g, &cap, &contracts);
        c.agent_id = &g.agent_address;
        c.global_emergency_stop = true;
        let engine = PolicyEngine::new(RuntimeMode::TestnetWrite);
        assert!(matches!(engine.evaluate(&c, &PlannedAction::ReadChainStatus {}), Decision::Deny(_)));
    }
}
