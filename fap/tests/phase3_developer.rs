//! Phase 3 end-to-end with the mock LLM: spec → FORTE generation →
//! real compilation → generated tests on the real VM → audit →
//! approved deploy to the isolated testnet → post-deploy verification
//! (presence, code hash, storage, and a live call through a fresh
//! grant). Also covers the compile-error repair loop, the
//! no-approval-no-deploy rule, and developer-kind enforcement.

mod common;

use common::{owner_tx, temp_dir};
use fortress_fap::agents::developer::DraftStatus;
use fortress_fap::chain::{ChainClient, LocalChainClient};
use fortress_fap::convert::core_obj;
use fortress_fap::keystore::{self, Keystore, SignerHandle};
use fortress_fap::llm::LlmBudget;
use fortress_fap::model::{AgentRecord, TaskState};
use fortress_fap::runtime::Runtime;
use fortress_core::json::Json as CJson;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

const TIMEOUT: Duration = Duration::from_secs(120);

struct DevScenario {
    dir: PathBuf,
    chain: Arc<LocalChainClient>,
    owner: SignerHandle,
    owner_address: String,
    runtime: Arc<Runtime>,
    agent: AgentRecord,
}

fn grant_for(agent: &AgentRecord, allowed_calls: serde_json::Value) -> CJson {
    fortress_fap::convert::to_core(&serde_json::json!({
        "algorithm": agent.algorithm,
        "public_key": agent.public_key,
        "max_transfer": 5,
        "max_total": 10,
        "expires_height": 100,
        "allow_recipients": [],
        "allowed_calls": allowed_calls,
        "max_calls": 10,
        "max_call_gas": 300
    }))
    .unwrap()
}

async fn setup(tag: &str) -> DevScenario {
    let dir = temp_dir(tag);
    let keystore = Keystore::open(&dir.join("keys"), "test-passphrase".into()).unwrap();
    let owner_pub = keystore.create_key(keystore::ALG_ML_DSA).unwrap();
    let owner_address = owner_pub.address.clone();
    let owner_wallet = core_obj(vec![
        ("algorithm", CJson::Str(owner_pub.algorithm.clone())),
        ("public_key", CJson::Str(owner_pub.public_key.clone())),
        ("address", CJson::Str(owner_pub.address.clone())),
    ]);
    let validators: Vec<CJson> = (0..4)
        .map(|_| keystore::new_wallet(keystore::ALG_ED25519_DEMO).unwrap())
        .collect();
    let chain = Arc::new(LocalChainClient::new(&owner_wallet, validators, 1_000_000).unwrap());
    let owner = keystore.unlock(&owner_address).unwrap();
    let runtime = Runtime::open(&dir, chain.clone(), "test-passphrase".into(), LlmBudget::default())
        .await
        .unwrap();
    let agent = runtime
        .create_agent(&owner_address, "developer", "dev-agent", keystore::ALG_ML_DSA)
        .await
        .unwrap();
    // Grant bound to the developer agent's key. The chain requires
    // 1..=8 allowlisted contracts, so a placeholder entry stands in
    // until the developed contract exists and the grant is re-issued.
    let grant = grant_for(
        &agent,
        serde_json::json!([{"contract": "fort13333333333333333333333333333333333333333", "methods": ["increment"]}]),
    );
    owner_tx(&chain, &owner, "grant_agent", &owner_address, 0, grant);
    assert!(chain.grant(&owner_address).unwrap().is_some());
    runtime.set_mode(fortress_fap::policy::RuntimeMode::TestnetWrite).await.unwrap();
    runtime.start_agent(&agent.agent_id).await.unwrap();
    DevScenario { dir, chain, owner, owner_address, runtime, agent }
}

const SPEC: &str = "A simple counter contract: a public increment(by) that adds between 1 and 100 and returns the new count, plus a public view get() that returns the count.";

#[tokio::test]
async fn mock_pipeline_develops_audits_and_deploys_with_approval() {
    let sc = setup("p3-full").await;

    // 1) Development: generate → compile (real compiler) → tests → audit.
    let draft = sc.runtime.develop_contract(&sc.agent.agent_id, SPEC, 3).await.unwrap();
    assert_eq!(draft.status, DraftStatus::Ready, "failure: {:?}", draft.failure_reason);
    assert_eq!(draft.program_name.as_deref(), Some("MockCounter"));
    assert!(draft.code_hash.is_some());
    assert_eq!(draft.generations, 1);
    assert_eq!(draft.test_results.len(), 3);
    assert!(draft.test_results.iter().all(|r| r.passed), "results: {:?}", draft.test_results);
    let audit = draft.audit.as_ref().unwrap();
    assert_eq!(audit.verdict, "safe", "findings: {:?}", audit.findings);
    let gas = draft.gas.as_ref().unwrap();
    assert!(gas.deploy_estimate > 0);
    assert!(gas.per_function_measured.contains_key("increment"));

    // 2) Deploy task: stops at the approval gate; nothing deploys.
    let count_contracts = |sc: &DevScenario| {
        sc.chain
            .contracts_snapshot()
            .unwrap()
            .as_map()
            .map(|m| m.len())
            .unwrap_or(0)
    };
    let contracts_before = count_contracts(&sc);
    let task = sc.runtime.submit_deploy_task(&sc.agent.agent_id, &draft.draft_id).await.unwrap();
    let waiting = sc.runtime.wait_task(&sc.agent.agent_id, &task.task_id, TIMEOUT).await.unwrap();
    assert_eq!(waiting.state, TaskState::AwaitingApproval);
    assert_eq!(count_contracts(&sc), contracts_before);
    let still = sc.runtime.get_draft(&sc.agent.agent_id, &draft.draft_id).await.unwrap();
    assert_eq!(still.status, DraftStatus::Ready);

    // 3) Approve → owner-signed deploy executes → draft marked deployed.
    sc.runtime.approve_task(&sc.agent.agent_id, &task.task_id).await.unwrap();
    let done = sc.runtime.wait_terminal(&sc.agent.agent_id, &task.task_id, TIMEOUT).await.unwrap();
    assert_eq!(done.state, TaskState::Done, "deny: {:?} error: {:?}", done.deny_reason, done.error);
    let deployed = sc.runtime.get_draft(&sc.agent.agent_id, &draft.draft_id).await.unwrap();
    assert_eq!(deployed.status, DraftStatus::Deployed);
    let address = deployed.deployed_contract.clone().unwrap();
    assert!(sc.chain.contracts_snapshot().unwrap().get(&address).is_some());

    // 4) Post-deploy verification against live chain state.
    let v = sc.runtime.verify_deployment(&sc.agent.agent_id, &draft.draft_id).await.unwrap();
    assert!(v.ok, "details: {:?}", v.details);
    assert!(v.present_on_chain && v.code_hash_matches && v.storage_matches_initials);

    // 5) Live behaviour: re-grant including the new contract, then call
    // increment through the normal agent pipeline and read the result.
    let grant = grant_for(
        &sc.agent,
        serde_json::json!([{"contract": address, "methods": ["increment", "get"]}]),
    );
    owner_tx(&sc.chain, &sc.owner, "grant_agent", &sc.owner_address, 0, grant);
    let instr = common::plan_instruction(serde_json::json!({
        "rationale": "exercise the deployed contract",
        "steps": [
            {"action": "call_contract", "contract": address, "method": "increment", "args": {"by": 7}, "gas_limit": 300},
            {"action": "read_contract", "contract": address}
        ]
    }));
    let call_task = sc.runtime.submit_task(&sc.agent.agent_id, &instr, None).await.unwrap();
    let call_done = sc.runtime.wait_task(&sc.agent.agent_id, &call_task.task_id, TIMEOUT).await.unwrap();
    assert_eq!(call_done.state, TaskState::Done, "deny: {:?}", call_done.deny_reason);
    let readback = call_done.steps[1].result.clone().unwrap();
    assert_eq!(readback["storage"]["count"], 7);
    sc.chain.verify_chain().unwrap();
    let _ = std::fs::remove_dir_all(&sc.dir);
}

#[tokio::test]
async fn mock_pipeline_repairs_a_compile_error() {
    let sc = setup("p3-repair").await;
    let spec = format!("{SPEC} MOCK_BROKEN_ONCE");
    let draft = sc.runtime.develop_contract(&sc.agent.agent_id, &spec, 3).await.unwrap();
    assert_eq!(draft.status, DraftStatus::Ready, "failure: {:?}", draft.failure_reason);
    assert_eq!(draft.generations, 2, "one broken generation + one repaired generation");
    assert_eq!(draft.compile_attempts.len(), 1);
    assert_eq!(draft.compile_attempts[0].error_type, "CompileError");
    let _ = std::fs::remove_dir_all(&sc.dir);
}

#[tokio::test]
async fn development_is_refused_for_non_developer_kinds() {
    let sc = setup("p3-kind").await;
    let generic = sc
        .runtime
        .create_agent(&sc.owner_address, "generic", "plain", keystore::ALG_ML_DSA)
        .await
        .unwrap();
    let err = sc.runtime.develop_contract(&generic.agent_id, SPEC, 1).await.unwrap_err();
    assert!(err.to_string().contains("developer"), "error: {err}");
    let _ = std::fs::remove_dir_all(&sc.dir);
}

#[tokio::test]
async fn unready_drafts_cannot_be_deployed() {
    let sc = setup("p3-unready").await;
    // A spec the mock cannot satisfy within one generation: the broken
    // source consumes the only attempt, leaving a CompileFailed draft.
    let spec = format!("{SPEC} MOCK_BROKEN_ONCE");
    let draft = sc.runtime.develop_contract(&sc.agent.agent_id, &spec, 1).await.unwrap();
    assert_eq!(draft.status, DraftStatus::CompileFailed);
    let err = sc.runtime.submit_deploy_task(&sc.agent.agent_id, &draft.draft_id).await.unwrap_err();
    assert!(err.to_string().contains("not deployable"), "error: {err}");
    let _ = std::fs::remove_dir_all(&sc.dir);
}
