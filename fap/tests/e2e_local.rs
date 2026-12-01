//! Phase 1 end-to-end: instruction → plan (mock LLM) → policy → simulation
//! → testnet execution → verification, on the real fortress-core.

mod common;

use common::{plan_instruction, Scenario};
use fortress_fap::chain::ChainClient;
use fortress_fap::model::TaskState;
use std::time::Duration;

const TIMEOUT: Duration = Duration::from_secs(60);

#[tokio::test]
async fn read_only_task_flows_end_to_end() {
    let sc = Scenario::setup("readonly", 2).await;
    let instr = plan_instruction(serde_json::json!({
        "rationale": "observe",
        "steps": [
            {"action": "read_chain_status"},
            {"action": "read_balance", "address": "OWNER"},
            {"action": "read_contract", "contract": sc.contract},
            {"action": "remember", "key": "last_check", "value": "done"}
        ]
    }));
    let task = sc.runtime.submit_task(&sc.agent.agent_id, &instr, None).await.unwrap();
    let done = sc.runtime.wait_task(&sc.agent.agent_id, &task.task_id, TIMEOUT).await.unwrap();
    assert_eq!(done.state, TaskState::Done, "error: {:?}", done.error);
    assert_eq!(done.steps.len(), 4);
    assert!(done.steps.iter().all(|s| s.result.is_some()));
    // Contract storage readback shows n=0, owner balance is the genesis supply minus fees.
    let contract_step = &done.steps[2].result.clone().unwrap();
    assert_eq!(contract_step["storage"]["n"], 0);
    assert!(done.result.is_some());
    sc.cleanup();
}

#[tokio::test]
async fn contract_call_executes_on_testnet_and_is_verified() {
    let sc = Scenario::setup("call", 2).await;
    let instr = plan_instruction(serde_json::json!({
        "rationale": "increment the counter",
        "steps": [
            {"action": "call_contract", "contract": sc.contract, "method": "add", "args": {"by": 2}, "gas_limit": 300}
        ]
    }));
    let task = sc.runtime.submit_task(&sc.agent.agent_id, &instr, None).await.unwrap();
    let done = sc.runtime.wait_task(&sc.agent.agent_id, &task.task_id, TIMEOUT).await.unwrap();
    assert_eq!(done.state, TaskState::Done, "error: {:?} deny: {:?}", done.error, done.deny_reason);
    // On-chain effect is real: storage moved and the grant consumed one call.
    assert_eq!(sc.counter_value(), 2);
    let grant = sc.chain.grant(&sc.owner_address).unwrap().unwrap();
    assert_eq!(grant.calls_used, 1);
    assert_eq!(grant.remaining_calls(), Some(1));
    // The step carries the tx hash and the whole chain still verifies.
    assert!(done.steps[0].result.as_ref().unwrap()["tx_hash"].is_string());
    sc.chain.verify_chain().unwrap();
    // Audit trail is intact.
    let store = fortress_fap::store::RuntimeStore::open(&sc.dir).unwrap();
    let agent_store = store.agent_store(&sc.agent.agent_id).unwrap();
    assert!(agent_store.verify_audit_chain().unwrap());
    let events: Vec<String> = agent_store.read_audit(100).unwrap().iter().map(|e| e.event.clone()).collect();
    for expected in ["task_submitted", "task_started", "llm_response", "plan_created", "step_executed", "task_done"] {
        assert!(events.iter().any(|e| e == expected), "missing audit event {expected}: {events:?}");
    }
    sc.cleanup();
}

#[tokio::test]
async fn transfer_requires_approval_then_executes() {
    let sc = Scenario::setup("transfer", 2).await;
    let instr = plan_instruction(serde_json::json!({
        "rationale": "pay the recipient",
        "steps": [
            {"action": "transfer", "recipient": sc.recipient, "amount": 3}
        ]
    }));
    let task = sc.runtime.submit_task(&sc.agent.agent_id, &instr, None).await.unwrap();
    let waiting = sc.runtime.wait_task(&sc.agent.agent_id, &task.task_id, TIMEOUT).await.unwrap();
    assert_eq!(waiting.state, TaskState::AwaitingApproval);
    // Nothing moved before approval.
    assert_eq!(sc.chain.balance(&sc.recipient).unwrap(), 0);

    sc.runtime.approve_task(&sc.agent.agent_id, &task.task_id).await.unwrap();
    let done = sc.runtime.wait_terminal(&sc.agent.agent_id, &task.task_id, TIMEOUT).await.unwrap();
    assert_eq!(done.state, TaskState::Done, "error: {:?} deny: {:?}", done.error, done.deny_reason);
    assert_eq!(sc.chain.balance(&sc.recipient).unwrap(), 3);
    let grant = sc.chain.grant(&sc.owner_address).unwrap().unwrap();
    assert_eq!(grant.spent, 3);
    sc.cleanup();
}

#[tokio::test]
async fn default_mock_behaviour_is_read_only() {
    let sc = Scenario::setup("mockdefault", 2).await;
    // No PLAN marker: the mock falls back to observation only.
    let task = sc
        .runtime
        .submit_task(&sc.agent.agent_id, "Please check the chain and report back.", None)
        .await
        .unwrap();
    let done = sc.runtime.wait_task(&sc.agent.agent_id, &task.task_id, TIMEOUT).await.unwrap();
    assert_eq!(done.state, TaskState::Done);
    assert_eq!(sc.counter_value(), 0);
    let grant = sc.chain.grant(&sc.owner_address).unwrap().unwrap();
    assert_eq!(grant.calls_used, 0);
    assert_eq!(grant.spent, 0);
    sc.cleanup();
}

#[tokio::test]
async fn agent_to_agent_task_request() {
    let sc = Scenario::setup("a2a", 2).await;
    let other = sc
        .runtime
        .create_agent(&sc.owner_address, "network", "observer", fortress_fap::keystore::ALG_ED25519_DEMO)
        .await
        .unwrap();
    sc.runtime.start_agent(&other.agent_id).await.unwrap();
    let instr = plan_instruction(serde_json::json!({
        "rationale": "delegated observation",
        "steps": [{"action": "read_chain_status"}]
    }));
    sc.runtime
        .send_message(
            &sc.agent.agent_id,
            &other.agent_id,
            fortress_fap::model::AgentMessageKind::TaskRequest,
            serde_json::json!({"instruction": instr}),
        )
        .await
        .unwrap();
    // The receiving agent got a task and completed it.
    let tasks = sc.runtime.list_tasks(&other.agent_id).await.unwrap();
    assert_eq!(tasks.len(), 1);
    let done = sc.runtime.wait_task(&other.agent_id, &tasks[0].task_id, TIMEOUT).await.unwrap();
    assert_eq!(done.state, TaskState::Done);
    sc.cleanup();
}
