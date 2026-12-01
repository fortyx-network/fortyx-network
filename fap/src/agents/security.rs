//! Security Agent support: contract risk screening and action preflight.
//!
//! Two deterministic layers, neither of which trusts LLM output:
//!
//! 1. **Contract screening** — static analysis of a deployed FORTE
//!    program's declared shape (visibility, mode, effects, code hash).
//!    It flags the classic dangerous patterns: non-public state-mutating
//!    functions (owner backdoors), write functions with undeclared
//!    effects, and programs whose code cannot be pinned to a hash.
//! 2. **Action preflight** — the capability checks for a planned action,
//!    evaluated *before* planning completes, so a Security Agent (or the
//!    Coordinator) can reject a task early. The authoritative gate is
//!    still the runtime's policy engine + signed-tx simulation at
//!    execution time; preflight is advisory and strictly mirrors it.

use crate::capability::{FapCapability, GrantView};
use crate::chain::ChainClient;
use crate::error::FapResult;
use crate::model::PlannedAction;
use fortress_core::json::Json as CJson;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Low,
    Medium,
    High,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub severity: Severity,
    pub code: String,
    pub message: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskVerdict {
    Safe,
    Caution,
    Dangerous,
    NotAContract,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContractRisk {
    pub contract: String,
    pub name: String,
    pub verdict: RiskVerdict,
    /// 0 (no findings) .. 100 (multiple high-severity findings).
    pub score: u32,
    pub findings: Vec<Finding>,
    pub functions_examined: usize,
}

fn push(findings: &mut Vec<Finding>, severity: Severity, code: &str, message: String) {
    findings.push(Finding { severity, code: code.to_string(), message });
}

/// Screen one deployed contract by address, using the chain's committed
/// contract snapshot.
pub fn screen_contract(chain: &dyn ChainClient, contract: &str) -> FapResult<ContractRisk> {
    let contracts = chain.contracts_snapshot()?;
    let Some(obj) = contracts.get(contract) else {
        return Ok(ContractRisk {
            contract: contract.to_string(),
            name: String::new(),
            verdict: RiskVerdict::NotAContract,
            score: 0,
            findings: vec![Finding {
                severity: Severity::Medium,
                code: "not_a_contract".into(),
                message: "address has no deployed contract in committed state".into(),
            }],
            functions_examined: 0,
        });
    };
    Ok(screen_program(contract, obj))
}

/// Pure screening of one contract record (`{program, storage, owner}`),
/// split out so tests can feed synthetic programs without a chain.
pub fn screen_program(contract: &str, obj: &CJson) -> ContractRisk {
    let mut findings = vec![];
    let Some(program) = obj.get("program") else {
        push(&mut findings, Severity::High, "storage_without_program", "contract record has storage but no program".into());
        return ContractRisk {
            contract: contract.to_string(),
            name: String::new(),
            verdict: RiskVerdict::Dangerous,
            score: 40,
            findings,
            functions_examined: 0,
        };
    };
    let name = program.get("name").and_then(|n| n.as_str()).unwrap_or("").to_string();
    let code_hash = program.get("code_hash").and_then(|h| h.as_str()).unwrap_or("");
    if code_hash.is_empty() {
        push(
            &mut findings,
            Severity::Medium,
            "no_code_hash",
            "program carries no code_hash; deployed code cannot be pinned to an audited hash".into(),
        );
    }
    let functions = program.get("functions").and_then(|f| f.as_map());
    let mut examined = 0usize;
    match functions {
        Some(fns) => {
            if fns.is_empty() {
                push(&mut findings, Severity::Low, "no_functions", "program declares no callable functions".into());
            }
            for (fname, f) in fns.iter() {
                examined += 1;
                let visibility = f.get("visibility").and_then(|v| v.as_str()).unwrap_or("");
                let mode = f.get("mode").and_then(|v| v.as_str()).unwrap_or("");
                if mode == "write" && visibility != "public" {
                    push(
                        &mut findings,
                        Severity::High,
                        "non_public_write",
                        format!(
                            "function '{fname}' is {visibility}-visibility and state-mutating: a privileged backdoor-class entry point"
                        ),
                    );
                }
                if mode == "write" {
                    let writes = f
                        .get("effects")
                        .and_then(|e| e.get("writes"))
                        .and_then(|w| w.as_list())
                        .map(|l| l.len())
                        .unwrap_or(0);
                    let events = f
                        .get("effects")
                        .and_then(|e| e.get("events"))
                        .and_then(|w| w.as_list())
                        .map(|l| l.len())
                        .unwrap_or(0);
                    if writes == 0 && events == 0 {
                        push(
                            &mut findings,
                            Severity::Medium,
                            "undeclared_effects",
                            format!("function '{fname}' is write-mode but declares no state writes or events"),
                        );
                    }
                }
            }
        }
        None => {
            push(&mut findings, Severity::Medium, "no_function_table", "program declares no function table".into());
        }
    }
    let score: u32 = findings
        .iter()
        .map(|f| match f.severity {
            Severity::High => 40,
            Severity::Medium => 20,
            Severity::Low => 5,
        })
        .sum::<u32>()
        .min(100);
    let verdict = if findings.iter().any(|f| f.severity == Severity::High) {
        RiskVerdict::Dangerous
    } else if score >= 20 {
        RiskVerdict::Caution
    } else {
        RiskVerdict::Safe
    };
    ContractRisk { contract: contract.to_string(), name, verdict, score, findings, functions_examined: examined }
}

/// Advisory preflight of one planned action against a grant snapshot.
/// Mirrors the policy engine's capability layer; the runtime re-checks
/// everything at execution time regardless of this report.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PreflightReport {
    pub action: String,
    /// "allow", "requires_approval" or "deny".
    pub decision: String,
    pub reasons: Vec<String>,
}

pub fn preflight_action(
    capability: &FapCapability,
    grant: Option<&GrantView>,
    height: i64,
    contracts_state: &CJson,
    action: &PlannedAction,
    spent_today: i64,
    approved: bool,
) -> PreflightReport {
    let name = action.kind_name().to_string();
    if !action.is_write() {
        return PreflightReport { action: name, decision: "allow".into(), reasons: vec!["read-only action".into()] };
    }
    let Some(grant) = grant else {
        return PreflightReport {
            action: name,
            decision: "deny".into(),
            reasons: vec!["AI agent key not authorized".into()],
        };
    };
    match action {
        PlannedAction::CallContract { contract, method, gas_limit, .. } => {
            match capability.authorize_call(grant, height, contracts_state, contract, method, *gas_limit) {
                Ok(()) => PreflightReport { action: name, decision: "allow".into(), reasons: vec!["within capability scope".into()] },
                Err(e) => PreflightReport { action: name, decision: "deny".into(), reasons: vec![e.to_string()] },
            }
        }
        PlannedAction::Transfer { recipient, amount } => {
            match capability.authorize_transfer(grant, height, recipient, *amount, spent_today) {
                Ok(()) => {
                    if approved {
                        PreflightReport { action: name, decision: "allow".into(), reasons: vec!["within capability scope; approved".into()] }
                    } else {
                        PreflightReport {
                            action: name,
                            decision: "requires_approval".into(),
                            reasons: vec!["value-moving action requires explicit human approval".into()],
                        }
                    }
                }
                Err(e) => PreflightReport { action: name, decision: "deny".into(), reasons: vec![e.to_string()] },
            }
        }
        _ => PreflightReport { action: name, decision: "deny".into(), reasons: vec!["unreachable write action".into()] },
    }
}

/// Dry-run verdict for a fully built, signed transaction (the same
/// simulation the runtime performs immediately before submission).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SimulationReport {
    pub would_succeed: bool,
    pub error: Option<String>,
}

pub fn simulate_tx(chain: &dyn ChainClient, tx: &CJson) -> SimulationReport {
    match chain.simulate(tx) {
        Ok(()) => SimulationReport { would_succeed: true, error: None },
        Err(e) => SimulationReport { would_succeed: false, error: Some(e.to_string()) },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::convert::to_core;

    fn program(functions: serde_json::Value, code_hash: Option<&str>) -> CJson {
        let mut p = serde_json::json!({"name": "T", "functions": functions});
        if let Some(h) = code_hash {
            p["code_hash"] = serde_json::json!(h);
        }
        to_core(&serde_json::json!({"program": p, "storage": {}, "owner": "fort1x"})).unwrap()
    }

    #[test]
    fn owner_only_write_is_dangerous() {
        // Shape of the AICounter fixture: public add (write, declared
        // effects) + owner-visibility reset (write).
        let obj = program(
            serde_json::json!({
                "add": {"visibility": "public", "mode": "write", "effects": {"reads": ["n"], "writes": ["n"], "events": []}},
                "reset": {"visibility": "owner", "mode": "write", "effects": {"reads": [], "writes": ["n"], "events": []}}
            }),
            Some("abc"),
        );
        let r = screen_program("fort1c", &obj);
        assert_eq!(r.verdict, RiskVerdict::Dangerous);
        assert!(r.findings.iter().any(|f| f.code == "non_public_write"));
        assert_eq!(r.functions_examined, 2);
    }

    #[test]
    fn benign_readonly_program_is_safe() {
        let obj = program(
            serde_json::json!({
                "get": {"visibility": "public", "mode": "read", "effects": {"reads": ["n"], "writes": [], "events": []}}
            }),
            Some("abc"),
        );
        let r = screen_program("fort1c", &obj);
        assert_eq!(r.verdict, RiskVerdict::Safe);
        assert_eq!(r.score, 0);
    }

    #[test]
    fn missing_code_hash_is_caution() {
        let obj = program(
            serde_json::json!({
                "get": {"visibility": "public", "mode": "read", "effects": {"reads": [], "writes": [], "events": []}}
            }),
            None,
        );
        let r = screen_program("fort1c", &obj);
        assert_eq!(r.verdict, RiskVerdict::Caution);
    }
}
