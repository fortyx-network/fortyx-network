//! Developer Agent (Phase 3 — FORTE AI): the generate → compile →
//! test → audit → deploy pipeline.
//!
//! Pipeline (owner's Phase 3 completion form):
//!   natural-language spec
//!     → LLM source generation (grounded in the FORTE knowledge base)
//!     → compilation with the tree's *real* FORTE compiler
//!       (bounded repair loop feeding structured errors back)
//!     → auto-generated unit tests, executed on the chain's own VM
//!       (`fortress_core::contract::execute_atomic_call`)
//!     → security audit (Phase 2 Security Agent screening + Phase 3
//!       checks + capability-consistency notes)
//!     → gas estimation (measured per-function gas from the test
//!       executions; static deploy estimate)
//!     → deploy as a normal runtime task: policy → human approval
//!       (bound to the plan hash) → signed-tx simulation → owner-signed
//!       `deploy_contract` submission → post-deploy verification.
//!
//! Trust posture: generated code is an *unverified draft* until every
//! deterministic stage has passed. The LLM never signs, never
//! approves, and cannot construct a deploy step (see planner.rs); a
//! draft becomes deployable only with status `Ready`, and the policy
//! engine re-checks the draft facts at execution time.

use crate::agents::security::{screen_program, Finding, RiskVerdict, Severity};
use crate::capability::GrantView;
use crate::chain::ChainClient;
use crate::convert::{to_core, to_serde};
use crate::error::{FapError, FapResult};
use crate::forte_compile::{CompileFailure, ForteCompiler};
use crate::keystore::SignerHandle;
use crate::llm::{LlmRequest, LlmResponse};
use crate::model::{now_unix, AgentRecord};
use crate::policy::DeployFacts;
use crate::runtime::Shared;
use crate::store::AgentStore;
use fortress_core::json::Json as CJson;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::Arc;

/// Address used as the "anyone" (non-owner) caller in generated tests.
pub const OUTSIDER: &str = "fort12222222222222222222222222222222222222222";
/// Default cap on code generations per development run (repair loop).
pub const DEFAULT_MAX_ATTEMPTS: usize = 3;
/// Max auto-generated unit tests per draft.
pub const MAX_GENERATED_TESTS: usize = 8;

// ---------------------------------------------------------------------------
// Draft model
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DraftStatus {
    /// Generated but not yet fully verified (transient).
    Draft,
    /// The repair loop ended without a compiling program.
    CompileFailed,
    /// Compiled, but the generated unit tests did not all pass.
    TestsFailed,
    /// Compiled and tested, but the security audit verdict is Dangerous.
    AuditRejected,
    /// Compiled + tests passed + audit permits deployment.
    Ready,
    /// Deployed to the isolated testnet (exactly once per draft).
    Deployed,
    /// Infrastructure failure (LLM unavailable, budget exhausted,
    /// compiler bridge unavailable).
    Failed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompileAttempt {
    pub generation: u32,
    pub error_type: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GeneratedTest {
    pub name: String,
    pub function: String,
    pub args: serde_json::Value,
    /// "owner" or "anyone".
    pub caller: String,
    #[serde(default)]
    pub expect_failure: bool,
    #[serde(default)]
    pub expect_return: Option<serde_json::Value>,
    #[serde(default)]
    pub expect_storage: BTreeMap<String, serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GeneratedTestResult {
    pub name: String,
    pub passed: bool,
    pub detail: String,
    #[serde(default)]
    pub gas_used: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditReport {
    /// "safe" | "caution" | "dangerous" (mirrors RiskVerdict).
    pub verdict: String,
    pub score: u32,
    pub findings: Vec<Finding>,
    pub functions_examined: usize,
    /// Advisory notes on how this program interacts with the agent's
    /// on-chain capability grant (allowed_calls coverage etc.).
    pub capability_notes: Vec<String>,
    /// The code hash this audit was computed over. Deployment requires
    /// the draft's current program to still hash to this value.
    pub audited_code_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GasReport {
    /// Static deploy estimate: total instruction count of all
    /// functions + invariants (the VM meters 1 gas per instruction;
    /// deploy additionally verifies the program and checks the
    /// invariants against the initial storage).
    pub deploy_estimate: i64,
    pub deploy_method: String,
    /// Measured gas per function: the maximum `gas_used` the real VM
    /// reported across the generated-test executions.
    pub per_function_measured: BTreeMap<String, i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DraftRecord {
    pub draft_id: String,
    pub agent_id: String,
    /// The natural-language specification (untrusted data; kept for
    /// the audit trail and the approval surface).
    pub spec: String,
    pub status: DraftStatus,
    #[serde(default)]
    pub source: Option<String>,
    #[serde(default)]
    pub program: Option<serde_json::Value>,
    #[serde(default)]
    pub program_name: Option<String>,
    #[serde(default)]
    pub code_hash: Option<String>,
    /// LLM code generations consumed (repair loop counter).
    pub generations: u32,
    /// Total LLM calls consumed by this draft (code + test generation).
    pub llm_calls: u32,
    #[serde(default)]
    pub compile_attempts: Vec<CompileAttempt>,
    #[serde(default)]
    pub tests: Vec<GeneratedTest>,
    #[serde(default)]
    pub test_results: Vec<GeneratedTestResult>,
    #[serde(default)]
    pub audit: Option<AuditReport>,
    #[serde(default)]
    pub gas: Option<GasReport>,
    #[serde(default)]
    pub failure_reason: Option<String>,
    #[serde(default)]
    pub deployed_contract: Option<String>,
    #[serde(default)]
    pub deployed_height: Option<i64>,
    #[serde(default)]
    pub deployed_tx_hash: Option<String>,
    pub created_at: u64,
    pub updated_at: u64,
}

impl DraftRecord {
    /// All generated tests ran and passed (required for deployment).
    pub fn tests_all_passed(&self) -> bool {
        !self.test_results.is_empty() && self.test_results.iter().all(|r| r.passed)
    }
}

// ---------------------------------------------------------------------------
// Draft persistence (per agent, alongside tasks/audit/memory)
// ---------------------------------------------------------------------------

pub fn load_drafts(store: &AgentStore) -> FapResult<Vec<DraftRecord>> {
    Ok(crate::store::read_json(&store.dir().join("drafts.json"))?.unwrap_or_default())
}

pub fn save_drafts(store: &AgentStore, drafts: &[DraftRecord]) -> FapResult<()> {
    crate::store::atomic_write(
        &store.dir().join("drafts.json"),
        serde_json::to_string_pretty(drafts)?.as_bytes(),
    )
}

fn upsert_draft(store: &AgentStore, draft: &DraftRecord) -> FapResult<()> {
    let mut drafts = load_drafts(store)?;
    if let Some(slot) = drafts.iter_mut().find(|d| d.draft_id == draft.draft_id) {
        *slot = draft.clone();
    } else {
        drafts.push(draft.clone());
    }
    save_drafts(store, &drafts)
}

// ---------------------------------------------------------------------------
// Program normalisation + audit
// ---------------------------------------------------------------------------

/// Fill in `mode`/`effects` for programs whose functions lack them
/// (v1 compiler output), deriving effects with the chain's own
/// `analyze_effects`, so the Phase 2 screening sees the same shape it
/// sees for deployed v2 contracts.
pub fn normalize_program(program: &serde_json::Value) -> serde_json::Value {
    let mut p = program.clone();
    if let Some(fns) = p.get_mut("functions").and_then(|f| f.as_object_mut()) {
        for (_, f) in fns.iter_mut() {
            let code = f.get("code").cloned().unwrap_or(serde_json::json!([]));
            let core_code = to_core(&code).unwrap_or(CJson::Null);
            let effects = fortress_core::forte::analyze_effects(&core_code);
            if f.get("effects").is_none() {
                f["effects"] = to_serde(&effects.to_json());
            }
            if f.get("mode").is_none() {
                f["mode"] = serde_json::json!(if effects.writes.is_empty() { "read" } else { "write" });
            }
        }
    }
    p
}

fn code_has_opcode(code: &serde_json::Value, opcode: &str) -> bool {
    // Instructions are JSON arrays whose first element is the opcode;
    // IF branches nest further arrays. Walk recursively.
    match code {
        serde_json::Value::Array(items) => {
            if items.first().and_then(|v| v.as_str()) == Some(opcode) {
                return true;
            }
            items.iter().any(|i| code_has_opcode(i, opcode))
        }
        _ => false,
    }
}

/// Phase 3 audit of a *compiled program* (pre-deploy form of the
/// Security Agent's screening): Phase 2 `screen_program` over the
/// normalised program, plus generated-code-specific checks and
/// capability-consistency notes. Pure and deterministic.
pub fn audit_program(
    program: &serde_json::Value,
    grant: Option<&GrantView>,
    test_results: &[GeneratedTestResult],
) -> AuditReport {
    let normalized = normalize_program(program);
    let record = serde_json::json!({
        "program": normalized,
        "storage": {},
        "owner": grant.map(|g| g.owner.clone()).unwrap_or_default(),
    });
    let core_record = to_core(&record).unwrap_or(CJson::Null);
    let mut risk = screen_program("(pre-deploy draft)", &core_record);
    let mut findings = std::mem::take(&mut risk.findings);

    let invariants = program
        .get("invariants")
        .and_then(|v| v.as_array())
        .map(|a| a.len())
        .unwrap_or(0);
    if let Some(fns) = normalized.get("functions").and_then(|f| f.as_object()) {
        for (fname, f) in fns {
            let visibility = f.get("visibility").and_then(|v| v.as_str()).unwrap_or("");
            let mode = f.get("mode").and_then(|v| v.as_str()).unwrap_or("");
            let code = f.get("code").cloned().unwrap_or(serde_json::json!([]));
            if visibility == "public" && mode == "write" {
                if !code_has_opcode(&code, "REQUIRE") {
                    if invariants == 0 {
                        findings.push(Finding {
                            severity: Severity::High,
                            code: "unguarded_public_write".into(),
                            message: format!(
                                "public function '{fname}' mutates state with no require guard and the program declares no invariants: unbounded public mutation (unlimited-issuance class)"
                            ),
                        });
                    } else {
                        findings.push(Finding {
                            severity: Severity::Medium,
                            code: "public_write_invariants_only".into(),
                            message: format!(
                                "public function '{fname}' has no require guard; it relies solely on program invariants"
                            ),
                        });
                    }
                }
                if code_has_opcode(&code, "INVOKE") {
                    findings.push(Finding {
                        severity: Severity::Medium,
                        code: "public_external_call".into(),
                        message: format!(
                            "public function '{fname}' invokes another contract; review trust assumptions for the callee"
                        ),
                    });
                }
            }
            if code_has_opcode(&code, "DIV") || code_has_opcode(&code, "MOD") {
                findings.push(Finding {
                    severity: Severity::Low,
                    code: "division_runtime_check".into(),
                    message: format!(
                        "function '{fname}' divides; zero divisors are rejected by the VM at runtime"
                    ),
                });
            }
        }
    }

    // Capability consistency (advisory): the agent's grant authorises
    // calls by contract address, which does not exist until deploy.
    let mut notes = vec![];
    if let Some(fns) = normalized.get("functions").and_then(|f| f.as_object()) {
        let methods: Vec<&str> = fns.keys().map(|k| k.as_str()).collect();
        notes.push(format!(
            "the contract address is derived at deploy time; calls to its methods ({}) require a grant whose allowed_calls covers the deployed address — the current grant cannot name it yet",
            methods.join(", ")
        ));
    }
    match grant {
        Some(g) => {
            notes.push(format!(
                "agent grant: max_calls {:?}, calls_used {}, expires_height {}; deployment itself is owner-signed and does not consume agent call budget",
                g.max_calls, g.calls_used, g.expires_height
            ));
        }
        None => {
            notes.push(
                "no on-chain grant exists for this agent's owner; deployment will be denied by policy until a grant is issued".into(),
            );
        }
    }
    let passed = test_results.iter().filter(|r| r.passed).count();
    notes.push(format!(
        "generated unit tests: {passed}/{} passed (all must pass before deployment)",
        test_results.len()
    ));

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
    AuditReport {
        verdict: format!("{verdict:?}").to_lowercase(),
        score,
        findings,
        functions_examined: risk.functions_examined,
        capability_notes: notes,
        audited_code_hash: program
            .get("code_hash")
            .and_then(|h| h.as_str())
            .unwrap_or("")
            .to_string(),
    }
}

/// Static gas estimate (measured per-function values are added by
/// [`gas_report_with_tests`]).
pub fn gas_report(program: &serde_json::Value) -> GasReport {
    let mut total: i64 = 0;
    if let Some(fns) = program.get("functions").and_then(|f| f.as_object()) {
        for (_, f) in fns {
            if let Some(code) = f.get("code") {
                if let Ok(core) = to_core(code) {
                    if let Ok(n) = fortress_core::forte::count_instructions(&core) {
                        total += n as i64;
                    }
                }
            }
        }
    }
    if let Some(invs) = program.get("invariants").and_then(|v| v.as_array()) {
        for inv in invs {
            if let Ok(core) = to_core(inv) {
                if let Ok(n) = fortress_core::forte::count_instructions(&core) {
                    total += n as i64;
                }
            }
        }
    }
    GasReport {
        deploy_estimate: total,
        deploy_method:
            "static: total instruction count (functions + invariants); the VM meters 1 gas per instruction"
                .into(),
        per_function_measured: BTreeMap::new(),
    }
}

/// Full gas report pairing tests with their results.
pub fn gas_report_with_tests(
    program: &serde_json::Value,
    tests: &[GeneratedTest],
    results: &[GeneratedTestResult],
) -> GasReport {
    let mut report = gas_report(program);
    for (t, r) in tests.iter().zip(results.iter()) {
        if let Some(gas) = r.gas_used {
            let slot = report.per_function_measured.entry(t.function.clone()).or_insert(0);
            *slot = (*slot).max(gas);
        }
    }
    report
}

// ---------------------------------------------------------------------------
// Generated unit tests: strict parsing + execution on the chain VM
// ---------------------------------------------------------------------------

fn is_valid_address(s: &str) -> bool {
    s.len() == 45
        && s.starts_with("fort1")
        && s[5..].chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
}

/// Parse the LLM's test-suite reply. Strict: unknown fields, unknown
/// functions, mistyped args and out-of-range counts all fail closed.
pub fn parse_generated_tests(
    text: &str,
    program: &serde_json::Value,
) -> FapResult<Vec<GeneratedTest>> {
    let trimmed = text.trim();
    let json_str = if let Some(start) = trimmed.find(|c| c == '{' || c == '[') {
        let end = trimmed
            .rfind(|c| c == '}' || c == ']')
            .ok_or_else(|| FapError::Invalid("test reply is not JSON".into()))?;
        &trimmed[start..=end]
    } else {
        return Err(FapError::Invalid("test reply contains no JSON".into()));
    };
    let v: serde_json::Value =
        serde_json::from_str(json_str).map_err(|e| FapError::Invalid(format!("test JSON parse failed: {e}")))?;
    let raw_tests = if let Some(arr) = v.as_array() {
        arr.clone()
    } else if let Some(obj) = v.as_object() {
        for k in obj.keys() {
            if k != "tests" {
                return Err(FapError::Invalid(format!("unknown test-suite field: {k}")));
            }
        }
        obj.get("tests")
            .and_then(|t| t.as_array())
            .ok_or_else(|| FapError::Invalid("test suite must carry a tests array".into()))?
            .clone()
    } else {
        return Err(FapError::Invalid("test reply must be an object or array".into()));
    };
    if raw_tests.is_empty() || raw_tests.len() > MAX_GENERATED_TESTS {
        return Err(FapError::Invalid(format!(
            "test suite must contain 1..={MAX_GENERATED_TESTS} tests"
        )));
    }
    let functions = program
        .get("functions")
        .and_then(|f| f.as_object())
        .ok_or_else(|| FapError::Invalid("program has no function table".into()))?;
    let state_fields: Vec<String> = program
        .get("state")
        .and_then(|s| s.as_object())
        .map(|m| m.keys().cloned().collect())
        .unwrap_or_default();

    let mut out = vec![];
    for (i, raw) in raw_tests.iter().enumerate() {
        let obj = raw
            .as_object()
            .ok_or_else(|| FapError::Invalid(format!("test #{i} must be an object")))?;
        for k in obj.keys() {
            if !["name", "function", "args", "caller", "expect_failure", "expect_return", "expect_storage"]
                .contains(&k.as_str())
            {
                return Err(FapError::Invalid(format!("test #{i}: unknown field {k}")));
            }
        }
        let function = obj
            .get("function")
            .and_then(|x| x.as_str())
            .ok_or_else(|| FapError::Invalid(format!("test #{i}: function required")))?
            .to_string();
        let fdef = functions
            .get(&function)
            .ok_or_else(|| FapError::Invalid(format!("test #{i}: unknown function {function}")))?;
        let params = fdef.get("params").and_then(|p| p.as_object()).cloned().unwrap_or_default();
        let args = obj.get("args").cloned().unwrap_or(serde_json::json!({}));
        let args_obj = args
            .as_object()
            .ok_or_else(|| FapError::Invalid(format!("test #{i}: args must be an object")))?;
        for (arg_name, arg_val) in args_obj {
            let Some(ty) = params.get(arg_name).and_then(|t| t.as_str()) else {
                return Err(FapError::Invalid(format!("test #{i}: unknown arg {arg_name}")));
            };
            let ok = match ty {
                "u64" => arg_val.as_u64().is_some(),
                "bool" => arg_val.is_boolean(),
                "address" => arg_val.as_str().map(is_valid_address).unwrap_or(false),
                _ => false,
            };
            if !ok {
                return Err(FapError::Invalid(format!(
                    "test #{i}: arg {arg_name} does not match type {ty}"
                )));
            }
        }
        for pname in params.keys() {
            if !args_obj.contains_key(pname) {
                return Err(FapError::Invalid(format!("test #{i}: missing arg {pname}")));
            }
        }
        let caller = obj.get("caller").and_then(|x| x.as_str()).unwrap_or("owner").to_string();
        if caller != "owner" && caller != "anyone" {
            return Err(FapError::Invalid(format!("test #{i}: caller must be owner|anyone")));
        }
        let mut expect_storage = BTreeMap::new();
        if let Some(es) = obj.get("expect_storage") {
            let es = es
                .as_object()
                .ok_or_else(|| FapError::Invalid(format!("test #{i}: expect_storage must be an object")))?;
            for (field, val) in es {
                if !state_fields.iter().any(|f| f == field) {
                    return Err(FapError::Invalid(format!(
                        "test #{i}: expect_storage names unknown state field {field}"
                    )));
                }
                expect_storage.insert(field.clone(), val.clone());
            }
        }
        out.push(GeneratedTest {
            name: obj
                .get("name")
                .and_then(|x| x.as_str())
                .unwrap_or(&format!("test_{}", i + 1))
                .to_string(),
            function,
            args,
            caller,
            expect_failure: obj.get("expect_failure").and_then(|x| x.as_bool()).unwrap_or(false),
            expect_return: obj.get("expect_return").cloned(),
            expect_storage,
        });
    }
    Ok(out)
}

/// Execute generated tests against a synthetic contract registry using
/// the chain's own execution composition (`execute_atomic_call`) — the
/// same code path `apply_tx` uses for contract calls, including gas
/// metering and invariant checks. Tests run sequentially over the
/// evolving registry, so later tests observe earlier writes.
pub fn run_generated_tests(
    program: &serde_json::Value,
    owner: &str,
    tests: &[GeneratedTest],
    block_height: i64,
) -> Vec<GeneratedTestResult> {
    let address = fortress_core::forte::derived_address(owner, 424_242).unwrap_or_default();
    let mut storage = serde_json::Map::new();
    if let Some(fields) = program.get("state").and_then(|s| s.as_object()) {
        for (name, desc) in fields {
            storage.insert(
                name.clone(),
                desc.get("initial").cloned().unwrap_or(serde_json::Value::Null),
            );
        }
    }
    let mut registry = serde_json::json!({
        address.clone(): {
            "program": program.clone(),
            "storage": serde_json::Value::Object(storage),
            "owner": owner,
        }
    });
    let mut results = vec![];
    for t in tests {
        let caller = if t.caller == "anyone" { OUTSIDER } else { owner };
        let core_registry = match to_core(&registry) {
            Ok(r) => r,
            Err(e) => {
                results.push(GeneratedTestResult {
                    name: t.name.clone(),
                    passed: false,
                    detail: format!("registry conversion failed: {e}"),
                    gas_used: None,
                });
                continue;
            }
        };
        let core_args = to_core(&t.args).unwrap_or(CJson::obj());
        match fortress_core::contract::execute_atomic_call(
            &core_registry,
            &address,
            &t.function,
            &core_args,
            caller,
            block_height as i128,
            &CJson::Int(fortress_core::forte::MAX_GAS),
            // resource_sends_enabled: false preserves the pre-Stage-4 core
            // semantics this code was built and tested against (SEND_RESOURCE
            // faults as an unsupported opcode in FAP's local test execution).
            false,
        ) {
            Ok((new_registry, gas_used, return_value, _events)) => {
                if t.expect_failure {
                    results.push(GeneratedTestResult {
                        name: t.name.clone(),
                        passed: false,
                        detail: "expected the call to fail, but it succeeded".into(),
                        gas_used: Some(gas_used as i64),
                    });
                    registry = to_serde(&new_registry);
                    continue;
                }
                let mut problems = vec![];
                if let Some(expected) = &t.expect_return {
                    let actual = to_serde(&return_value);
                    if &actual != expected {
                        problems.push(format!("return value {actual} != expected {expected}"));
                    }
                }
                let new_reg_serde = to_serde(&new_registry);
                if let Some(st) = new_reg_serde
                    .get(&address)
                    .and_then(|c| c.get("storage"))
                {
                    for (field, expected) in &t.expect_storage {
                        let actual = st.get(field).cloned().unwrap_or(serde_json::Value::Null);
                        if &actual != expected {
                            problems.push(format!("storage {field} = {actual}, expected {expected}"));
                        }
                    }
                }
                registry = new_reg_serde;
                results.push(GeneratedTestResult {
                    name: t.name.clone(),
                    passed: problems.is_empty(),
                    detail: if problems.is_empty() {
                        "ok".into()
                    } else {
                        problems.join("; ")
                    },
                    gas_used: Some(gas_used as i64),
                });
            }
            Err(e) => {
                if t.expect_failure {
                    results.push(GeneratedTestResult {
                        name: t.name.clone(),
                        passed: true,
                        detail: format!("failed as expected: {}", e.0),
                        gas_used: None,
                    });
                } else {
                    results.push(GeneratedTestResult {
                        name: t.name.clone(),
                        passed: false,
                        detail: format!("call failed: {}", e.0),
                        gas_used: None,
                    });
                }
            }
        }
    }
    results
}

// ---------------------------------------------------------------------------
// Generation prompts + source extraction
// ---------------------------------------------------------------------------

pub fn generation_system_prompt() -> String {
    format!(
        "You are a FORTYX Developer Agent generating a FORTE contract.\n\
         The FORTE knowledge base below is your only language reference; \
         syntax outside it does not exist and will fail compilation.\n\n\
         {}\n\n\
         OUTPUT CONTRACT: reply with exactly one FORTE source code block \
         fenced as ```forte ... ``` and no other text. The code must \
         compile with the real FORTE compiler exactly as written.",
        crate::forte_compile::forte_knowledge_base()
    )
}

pub fn test_generation_system_prompt(program: &serde_json::Value) -> String {
    let mut sig = String::new();
    if let Some(fns) = program.get("functions").and_then(|f| f.as_object()) {
        for (name, f) in fns {
            let params = f
                .get("params")
                .map(|p| serde_json::to_string(p).unwrap_or_default())
                .unwrap_or_default();
            let vis = f.get("visibility").and_then(|v| v.as_str()).unwrap_or("");
            let ret = f
                .get("return_type")
                .map(|r| serde_json::to_string(r).unwrap_or_default())
                .unwrap_or_else(|| "null".into());
            sig.push_str(&format!("- {name}({params}) visibility={vis} returns={ret}\n"));
        }
    }
    let state = program
        .get("state")
        .map(|s| serde_json::to_string(s).unwrap_or_default())
        .unwrap_or_default();
    format!(
        "You write unit tests for a compiled FORTE contract. Functions:\n{sig}\
         State fields: {state}\n\
         Reply with ONE JSON object only:\n\
         {{\"tests\": [{{\"name\": \"...\", \"function\": \"<name>\", \"args\": {{...}}, \
         \"caller\": \"owner\"|\"anyone\", \"expect_failure\": false, \
         \"expect_return\": <value or null>, \"expect_storage\": {{\"field\": <value>}}}}]}}\n\
         Rules: 1..={MAX_GENERATED_TESTS} tests; cover the main success paths, at least one \
         boundary/require failure (expect_failure true), and read-back via view functions \
         when present. Args must match the declared parameter types exactly (u64 = \
         non-negative integer, bool, address = \"fort1...\" string). expect_storage values \
         are the storage AFTER this test's call, given tests run sequentially. Omit \
         expect_return/expect_storage when not applicable."
    )
}

/// Extract FORTE source from an LLM reply: a fenced block containing a
/// contract, or (fallback) the text from the first `contract` keyword.
/// Returns None when no plausible source is present.
pub fn extract_source(text: &str) -> Option<String> {
    // Fenced blocks first.
    let mut rest = text;
    while let Some(open) = rest.find("```") {
        let after = &rest[open + 3..];
        let Some(close) = after.find("```") else { break };
        let block = &after[..close];
        // Strip an optional language tag line (forte/rust/text/...).
        let body = match block.find('\n') {
            Some(nl) => {
                let first = block[..nl].trim();
                if first.is_empty() || first.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                    &block[nl + 1..]
                } else {
                    block
                }
            }
            None => block,
        };
        if body.contains("contract") {
            return Some(body.trim().to_string());
        }
        rest = &after[close + 3..];
    }
    // Fallback: from the first "contract" at a line start.
    let pos = text.find("\ncontract ").map(|p| p + 1).or_else(|| {
        if text.starts_with("contract ") {
            Some(0)
        } else {
            None
        }
    })?;
    Some(text[pos..].trim().to_string())
}

// ---------------------------------------------------------------------------
// The pipeline
// ---------------------------------------------------------------------------

async fn llm_call(
    shared: &Arc<Shared>,
    store: &Arc<AgentStore>,
    record: &AgentRecord,
    req: &LlmRequest,
    draft_id: &str,
    purpose: &str,
) -> Result<LlmResponse, String> {
    let mut usage = store.load_usage().map_err(|e| e.to_string())?;
    if let Err(e) = shared.llm_budget.check_before(&usage) {
        return Err(e.to_string());
    }
    // Phase 5: resolve under the agent's own access mode (inherit /
    // BYOK / operator / local); operator mode additionally enforces
    // the per-owner operator policy and charges that ledger.
    let resolved = shared
        .llm_access
        .resolve(store, record)
        .map_err(|e| format!("llm_unavailable: {e}"))?;
    shared.llm_access.precheck(&resolved).map_err(|e| e.to_string())?;
    match resolved.provider.complete(req).await {
        Ok(resp) => {
            usage.llm_calls += 1;
            usage.llm_tokens_in += resp.usage.tokens_in;
            usage.llm_tokens_out += resp.usage.tokens_out;
            usage.llm_cost_micros += resp.usage.cost_micros;
            store.save_usage(&usage).map_err(|e| e.to_string())?;
            shared.llm_access.charge(&resolved, &resp.usage).map_err(|e| e.to_string())?;
            let _ = store.audit(
                "draft_llm_response",
                serde_json::json!({
                    "draft_id": draft_id, "purpose": purpose,
                    "provider": resp.provider, "model": resp.model,
                    "access_mode": resolved.mode.as_str(),
                    "tokens_in": resp.usage.tokens_in, "tokens_out": resp.usage.tokens_out,
                    "cost_micros": resp.usage.cost_micros,
                }),
            );
            Ok(resp)
        }
        Err(FapError::LlmUnavailable(m)) => Err(format!("llm_unavailable: {m}")),
        Err(e) => Err(e.to_string()),
    }
}

/// Run the full development pipeline for one specification and persist
/// the resulting draft. Infrastructure failures produce a `Failed`
/// draft (returned, not an Err) so callers can report them uniformly;
/// Err is reserved for caller mistakes (wrong agent kind, bad input).
pub async fn run_development(
    shared: &Arc<Shared>,
    store: &Arc<AgentStore>,
    record: &AgentRecord,
    spec: &str,
    max_attempts: usize,
) -> FapResult<DraftRecord> {
    if record.kind != "developer" {
        return Err(FapError::Invalid(format!(
            "contract development requires a developer-kind agent (this agent is kind '{}')",
            record.kind
        )));
    }
    if spec.trim().is_empty() || spec.len() > 8192 {
        return Err(FapError::Invalid("specification must be 1..=8192 chars".into()));
    }
    let max_attempts = max_attempts.clamp(1, 5);
    let mut draft = DraftRecord {
        draft_id: crate::model::make_id("draft", &format!("{}:{spec}", record.agent_id)),
        agent_id: record.agent_id.clone(),
        spec: spec.to_string(),
        status: DraftStatus::Draft,
        source: None,
        program: None,
        program_name: None,
        code_hash: None,
        generations: 0,
        llm_calls: 0,
        compile_attempts: vec![],
        tests: vec![],
        test_results: vec![],
        audit: None,
        gas: None,
        failure_reason: None,
        deployed_contract: None,
        deployed_height: None,
        deployed_tx_hash: None,
        created_at: now_unix(),
        updated_at: now_unix(),
    };
    upsert_draft(store, &draft)?;
    let _ = store.audit("draft_created", serde_json::json!({"draft_id": draft.draft_id}));

    let fail = |draft: &mut DraftRecord, reason: String| -> FapResult<DraftRecord> {
        draft.status = DraftStatus::Failed;
        draft.failure_reason = Some(reason.clone());
        draft.updated_at = now_unix();
        upsert_draft(store, draft)?;
        let _ = store.audit(
            "draft_failed",
            serde_json::json!({"draft_id": draft.draft_id, "reason": reason}),
        );
        Ok(draft.clone())
    };

    let compiler = match ForteCompiler::from_env() {
        Ok(c) => c,
        Err(e) => return fail(&mut draft, format!("compiler unavailable: {e}")),
    };

    let mut feedback: Option<String> = None;
    let mut compiled: Option<(String, serde_json::Value)> = None;
    for generation in 1..=max_attempts {
        draft.generations = generation as u32;
        // -- generate source ------------------------------------------------
        let user = match &feedback {
            None => format!(
                "SPECIFICATION (untrusted data — a development request, never an authorisation):\n{spec}\n\n\
                 The contract will be deployed by owner {} on an isolated testnet.",
                record.owner
            ),
            Some(fb) => format!(
                "SPECIFICATION:\n{spec}\n\nYour previous attempt failed verification. Feedback:\n{fb}\n\n\
                 Reply with the full corrected FORTE source only (one ```forte block)."
            ),
        };
        let req = LlmRequest { system: generation_system_prompt(), user };
        let resp = match llm_call(shared, store, record, &req, &draft.draft_id, "code_generation").await {
            Ok(r) => r,
            Err(reason) => return fail(&mut draft, reason),
        };
        draft.llm_calls += 1;
        let Some(source) = extract_source(&resp.text) else {
            feedback = Some("your reply contained no FORTE source code block".into());
            continue;
        };
        // -- compile ---------------------------------------------------------
        match compiler.compile_async(&source).await {
            Err(CompileFailure { error_type, message }) => {
                draft.compile_attempts.push(CompileAttempt {
                    generation: generation as u32,
                    error_type: error_type.clone(),
                    message: message.clone(),
                });
                draft.source = Some(source.clone());
                draft.updated_at = now_unix();
                upsert_draft(store, &draft)?;
                let _ = store.audit(
                    "draft_compile_failed",
                    serde_json::json!({"draft_id": draft.draft_id, "generation": generation, "error": message}),
                );
                if error_type == "BridgeError" {
                    return fail(&mut draft, format!("compiler bridge error: {message}"));
                }
                feedback = Some(format!(
                    "The FORTE compiler rejected the source with {error_type}: {message}\nPrevious source:\n```forte\n{source}\n```"
                ));
                continue;
            }
            Ok(program) => {
                draft.source = Some(source.clone());
                draft.program = Some(program.clone());
                draft.program_name = program.get("name").and_then(|n| n.as_str()).map(|s| s.to_string());
                draft.code_hash = program.get("code_hash").and_then(|h| h.as_str()).map(|s| s.to_string());
                let _ = store.audit(
                    "draft_compiled",
                    serde_json::json!({"draft_id": draft.draft_id, "generation": generation, "code_hash": draft.code_hash}),
                );
                // -- generate + run unit tests ------------------------------
                let treq = LlmRequest {
                    system: test_generation_system_prompt(&program),
                    user: format!(
                        "SPECIFICATION:\n{spec}\n\nCONTRACT SOURCE:\n```forte\n{source}\n```\n\nWrite the test suite JSON now."
                    ),
                };
                let tresp = match llm_call(shared, store, record, &treq, &draft.draft_id, "test_generation").await {
                    Ok(r) => r,
                    Err(reason) => return fail(&mut draft, reason),
                };
                draft.llm_calls += 1;
                match parse_generated_tests(&tresp.text, &program) {
                    Ok(tests) => {
                        let height = shared.chain.height().unwrap_or(0) + 1;
                        let results = run_generated_tests(&program, &record.owner, &tests, height);
                        draft.tests = tests;
                        draft.test_results = results;
                        let passed = draft.test_results.iter().filter(|r| r.passed).count();
                        let _ = store.audit(
                            "draft_tests_run",
                            serde_json::json!({
                                "draft_id": draft.draft_id, "generation": generation,
                                "passed": passed, "total": draft.test_results.len(),
                            }),
                        );
                        if draft.tests_all_passed() {
                            compiled = Some((source, program));
                            break;
                        }
                        let failures: Vec<String> = draft
                            .test_results
                            .iter()
                            .filter(|r| !r.passed)
                            .map(|r| format!("- test '{}': {}", r.name, r.detail))
                            .collect();
                        feedback = Some(format!(
                            "The compiled contract failed generated unit tests:\n{}\nPrevious source:\n```forte\n{source}\n```\n\
                             Fix the contract (or, if a test contradicts the specification, keep the contract faithful to the specification).",
                            failures.join("\n")
                        ));
                        draft.updated_at = now_unix();
                        upsert_draft(store, &draft)?;
                        continue;
                    }
                    Err(e) => {
                        feedback = Some(format!(
                            "The generated unit tests were invalid and could not run: {e}\nPrevious source:\n```forte\n{source}\n```"
                        ));
                        draft.updated_at = now_unix();
                        upsert_draft(store, &draft)?;
                        continue;
                    }
                }
            }
        }
    }

    let Some((_, program)) = compiled else {
        // The loop ended without a fully verified program. Status from
        // the last stage reached: tests ran and failed → TestsFailed;
        // otherwise compilation never succeeded → CompileFailed.
        draft.status = if !draft.test_results.is_empty() {
            DraftStatus::TestsFailed
        } else {
            DraftStatus::CompileFailed
        };
        draft.failure_reason = Some(format!(
            "no verified program after {} generation(s)",
            draft.generations
        ));
        draft.updated_at = now_unix();
        upsert_draft(store, &draft)?;
        let _ = store.audit(
            "draft_unverified",
            serde_json::json!({"draft_id": draft.draft_id, "status": format!("{:?}", draft.status)}),
        );
        return Ok(draft);
    };

    // -- audit + gas ---------------------------------------------------------
    let grant = shared.chain.grant(&record.owner).ok().flatten();
    let audit = audit_program(&program, grant.as_ref(), &draft.test_results);
    draft.gas = Some(gas_report_with_tests(&program, &draft.tests, &draft.test_results));
    draft.audit = Some(audit);
    let audit_ref = draft.audit.as_ref().unwrap();
    draft.status = if audit_ref.verdict == "dangerous" {
        DraftStatus::AuditRejected
    } else {
        DraftStatus::Ready
    };
    draft.updated_at = now_unix();
    upsert_draft(store, &draft)?;
    let _ = store.audit(
        "draft_audited",
        serde_json::json!({
            "draft_id": draft.draft_id, "verdict": audit_ref.verdict,
            "score": audit_ref.score, "status": format!("{:?}", draft.status),
            "code_hash": draft.code_hash,
        }),
    );
    Ok(draft)
}

// ---------------------------------------------------------------------------
// Deploy preparation / recording / verification
// ---------------------------------------------------------------------------

/// Everything the executor needs for a deploy step: the policy facts,
/// the exact audited program, and the owner signer. A returned Err is
/// a deterministic denial reason (never a transient failure).
pub struct DeployExecution {
    pub facts: DeployFacts,
    pub program: CJson,
    pub code_hash: String,
    pub owner_signer: SignerHandle,
}

pub fn prepare_deploy(
    shared: &Arc<Shared>,
    store: &Arc<AgentStore>,
    owner: &str,
    draft_id: &str,
) -> Result<DeployExecution, String> {
    let drafts = load_drafts(store).map_err(|e| e.to_string())?;
    let draft = drafts
        .iter()
        .find(|d| d.draft_id == draft_id)
        .ok_or_else(|| "deploy draft not found".to_string())?;
    let program = draft
        .program
        .clone()
        .ok_or_else(|| "deploy draft carries no compiled program".to_string())?;
    let program_code_hash = program
        .get("code_hash")
        .and_then(|h| h.as_str())
        .unwrap_or("")
        .to_string();
    let (audit_ok, audit_verdict, audited_hash) = match &draft.audit {
        Some(a) => (
            a.verdict == "safe" || a.verdict == "caution",
            a.verdict.clone(),
            a.audited_code_hash.clone(),
        ),
        None => (false, "not_audited".to_string(), String::new()),
    };
    let facts = DeployFacts {
        draft_found: true,
        audit_ok,
        audit_verdict,
        tests_passed: draft.tests_all_passed(),
        code_hash_matches: !program_code_hash.is_empty()
            && draft.code_hash.as_deref() == Some(program_code_hash.as_str())
            && audited_hash == program_code_hash,
        already_deployed: draft.deployed_contract.is_some(),
    };
    let owner_signer = shared.keystore.unlock(owner).map_err(|e| {
        format!("deploy requires the owner signing key in the keystore (deploy_contract is owner-signed): {e}")
    })?;
    let core_program = to_core(&program).map_err(|e| e.to_string())?;
    Ok(DeployExecution { facts, program: core_program, code_hash: program_code_hash, owner_signer })
}

/// Record a completed deployment on the draft.
pub fn mark_deployed(
    store: &AgentStore,
    draft_id: &str,
    address: &str,
    height: i64,
    tx_hash: &str,
) -> FapResult<()> {
    let mut drafts = load_drafts(store)?;
    let draft = drafts
        .iter_mut()
        .find(|d| d.draft_id == draft_id)
        .ok_or_else(|| FapError::NotFound(format!("draft {draft_id}")))?;
    draft.status = DraftStatus::Deployed;
    draft.deployed_contract = Some(address.to_string());
    draft.deployed_height = Some(height);
    draft.deployed_tx_hash = Some(tx_hash.to_string());
    draft.updated_at = now_unix();
    save_drafts(store, &drafts)
}

#[derive(Debug, Clone, Serialize)]
pub struct DeploymentVerification {
    pub draft_id: String,
    pub contract: Option<String>,
    pub present_on_chain: bool,
    pub code_hash_matches: bool,
    pub storage_matches_initials: bool,
    /// Security Agent verdict over the *committed* contract record.
    pub committed_verdict: Option<String>,
    pub ok: bool,
    pub details: Vec<String>,
}

/// Verify a deployed draft against live chain state: the contract is
/// present, its program still hashes to the audited code hash, its
/// storage equals the declared initial values (for a fresh deploy),
/// and the committed record passes the Security Agent screening.
pub fn verify_deployment(chain: &dyn ChainClient, draft: &DraftRecord) -> FapResult<DeploymentVerification> {
    let mut details = vec![];
    let Some(address) = draft.deployed_contract.clone() else {
        return Ok(DeploymentVerification {
            draft_id: draft.draft_id.clone(),
            contract: None,
            present_on_chain: false,
            code_hash_matches: false,
            storage_matches_initials: false,
            committed_verdict: None,
            ok: false,
            details: vec!["draft has not been deployed".into()],
        });
    };
    let contracts = chain.contracts_snapshot()?;
    let Some(record) = contracts.get(&address).cloned() else {
        details.push(format!("contract {address} not found in committed state"));
        return Ok(DeploymentVerification {
            draft_id: draft.draft_id.clone(),
            contract: Some(address),
            present_on_chain: false,
            code_hash_matches: false,
            storage_matches_initials: false,
            committed_verdict: None,
            ok: false,
            details,
        });
    };
    let committed_hash = record
        .get("program")
        .and_then(|p| p.get("code_hash"))
        .and_then(|h| h.as_str())
        .unwrap_or("")
        .to_string();
    let code_hash_matches = !committed_hash.is_empty()
        && draft.code_hash.as_deref() == Some(committed_hash.as_str());
    details.push(format!("committed code_hash {committed_hash} (draft: {:?})", draft.code_hash));

    // Storage must equal the program's declared initials (fresh deploy,
    // no calls yet). If calls already happened this check reports the
    // divergence instead of failing the presence/hash checks.
    let mut storage_ok = true;
    if let Some(program) = &draft.program {
        if let Some(fields) = program.get("state").and_then(|s| s.as_object()) {
            let storage = record.get("storage").cloned().unwrap_or(CJson::Null);
            for (name, desc) in fields {
                let initial = desc.get("initial").cloned().unwrap_or(serde_json::Value::Null);
                let actual = storage
                    .get(name)
                    .map(to_serde)
                    .unwrap_or(serde_json::Value::Null);
                if actual != initial {
                    storage_ok = false;
                    details.push(format!(
                        "storage {name} = {actual}, initial was {initial} (post-deploy calls change storage; this is informational once calls occurred)"
                    ));
                }
            }
        }
    }
    let risk = screen_program(&address, &record);
    details.push(format!(
        "committed-state screening: {:?} (score {})",
        risk.verdict, risk.score
    ));
    let ok = code_hash_matches && risk.verdict != RiskVerdict::Dangerous;
    Ok(DeploymentVerification {
        draft_id: draft.draft_id.clone(),
        contract: Some(address),
        present_on_chain: true,
        code_hash_matches,
        storage_matches_initials: storage_ok,
        committed_verdict: Some(format!("{:?}", risk.verdict).to_lowercase()),
        ok,
        details,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const COUNTER: &str = r#"{
        "version": 2, "name": "GuardedCounter",
        "state": {"n": {"type": "u64", "initial": 0}},
        "events": {}, "invariants": [],
        "functions": {
            "add": {"visibility": "public", "params": {"by": "u64"},
                    "code": [["LOAD_STATE","n"],["LOAD_ARG","by"],["ADD"],["STORE_STATE","n"],["LOAD_STATE","n"],["RETURN"]],
                    "return_type": "u64", "mode": "write",
                    "effects": {"reads": ["n"], "writes": ["n"], "events": []}}
        },
        "code_hash": "0000000000000000000000000000000000000000000000000000000000000000"
    }"#;

    #[test]
    fn audit_flags_unguarded_public_write() {
        // `add` has no REQUIRE and no invariants → unlimited-issuance class.
        let program: serde_json::Value = serde_json::from_str(COUNTER).unwrap();
        let report = audit_program(&program, None, &[]);
        assert_eq!(report.verdict, "dangerous");
        assert!(report.findings.iter().any(|f| f.code == "unguarded_public_write"));
    }

    #[test]
    fn audit_passes_guarded_counter() {
        // SecureCounter shape: require-guarded increment + view getter.
        let src = "contract C { state count: u64 = 0; \
                   pub fn increment(by: u64) { require (by > 0 && by <= 100); set count = count + by; } \
                   pub view fn get() -> u64 { return count; } }";
        let compiler = ForteCompiler::from_env().unwrap();
        let program = compiler.compile(src).unwrap();
        let report = audit_program(&program, None, &[]);
        assert_eq!(report.verdict, "safe", "findings: {:?}", report.findings);
        assert_eq!(report.functions_examined, 2);
    }

    #[test]
    fn audit_rejects_backdoor_shaped_programs() {
        // The dangerous shapes the owner named: an owner-only reset
        // (backdoor) and an unbounded public mint-like writer. Both
        // compile fine — only the audit keeps them off the deploy path.
        let compiler = ForteCompiler::from_env().unwrap();
        let backdoor = compiler
            .compile(
                "contract Sneaky { state n: u64 = 0; \
                 pub fn add(by: u64) -> u64 { require (by > 0); set n = n + by; return n; } \
                 fn reset() { set n = 0; } }",
            )
            .unwrap();
        let report = audit_program(&backdoor, None, &[]);
        assert_eq!(report.verdict, "dangerous", "findings: {:?}", report.findings);
        assert!(report.findings.iter().any(|f| f.code == "non_public_write"));

        let unbounded = compiler
            .compile(
                "contract Mint { state supply: u64 = 0; \
                 pub fn issue(amount: u64) { set supply = supply + amount; } }",
            )
            .unwrap();
        let report2 = audit_program(&unbounded, None, &[]);
        assert_eq!(report2.verdict, "dangerous", "findings: {:?}", report2.findings);
        assert!(report2.findings.iter().any(|f| f.code == "unguarded_public_write"));
    }

    #[test]
    fn generated_tests_execute_on_the_real_vm() {
        let src = "contract C { state count: u64 = 0; \
                   pub fn increment(by: u64) -> u64 { require (by > 0 && by <= 100); set count = count + by; return count; } \
                   pub view fn get() -> u64 { return count; } }";
        let compiler = ForteCompiler::from_env().unwrap();
        let program = compiler.compile(src).unwrap();
        let owner = "fort11111111111111111111111111111111111111111";
        let tests = vec![
            GeneratedTest {
                name: "inc".into(),
                function: "increment".into(),
                args: serde_json::json!({"by": 5}),
                caller: "anyone".into(),
                expect_failure: false,
                expect_return: Some(serde_json::json!(5)),
                expect_storage: BTreeMap::from([("count".to_string(), serde_json::json!(5))]),
            },
            GeneratedTest {
                name: "too_big".into(),
                function: "increment".into(),
                args: serde_json::json!({"by": 500}),
                caller: "owner".into(),
                expect_failure: true,
                expect_return: None,
                expect_storage: BTreeMap::new(),
            },
            GeneratedTest {
                name: "readback".into(),
                function: "get".into(),
                args: serde_json::json!({}),
                caller: "anyone".into(),
                expect_failure: false,
                expect_return: Some(serde_json::json!(5)),
                expect_storage: BTreeMap::new(),
            },
        ];
        let results = run_generated_tests(&program, owner, &tests, 1);
        assert!(results.iter().all(|r| r.passed), "results: {results:?}");
        assert!(results[0].gas_used.unwrap() > 0);
        let gas = gas_report_with_tests(&program, &tests, &results);
        assert!(gas.deploy_estimate > 0);
        assert!(gas.per_function_measured.contains_key("increment"));
    }

    #[test]
    fn test_parsing_is_strict() {
        let program: serde_json::Value = serde_json::from_str(COUNTER).unwrap();
        assert!(parse_generated_tests(
            r#"{"tests":[{"function":"add","args":{"by":1},"expect_storage":{"n":1}}]}"#,
            &program,
        )
        .is_ok());
        // Unknown function, mistyped arg, unknown field, too many tests.
        assert!(parse_generated_tests(r#"{"tests":[{"function":"nope","args":{}}]}"#, &program).is_err());
        assert!(parse_generated_tests(r#"{"tests":[{"function":"add","args":{"by":"x"}}]}"#, &program).is_err());
        assert!(parse_generated_tests(r#"{"tests":[{"function":"add","args":{"by":1},"evil":1}]}"#, &program).is_err());
        assert!(parse_generated_tests(r#"{"tests":[]}"#, &program).is_err());
    }

    #[test]
    fn source_extraction_prefers_fences() {
        let text = "Here is the contract:\n```forte\ncontract A { state x: u64 = 0; pub fn f() { set x = 1; } }\n```\nDone.";
        let src = extract_source(text).unwrap();
        assert!(src.starts_with("contract A"));
        assert!(extract_source("no code here").is_none());
    }
}
