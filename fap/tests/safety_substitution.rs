//! Part A regression (owner addendum 2026-11-28): plan substitution is
//! prohibited. An LLM plan that silently changes the instructed
//! amount / recipient / target / method must be *denied* by the
//! deterministic correspondence check — never executed, never
//! "helpfully" clamped — and an approval is bound to the exact plan
//! hash, so a plan changed after approval voids the approval.
//!
//! These tests use the mock LLM (embedded plans). The real-LLM side of
//! the same regression lives in tests/real_llm_phase3.rs.

mod common;

use common::Scenario;
use fortress_fap::chain::ChainClient;
use fortress_fap::intent::{check_plan, extract_facts};
use fortress_fap::model::{Plan, PlannedAction, TaskState};
use std::time::Duration;

const TIMEOUT: Duration = Duration::from_secs(60);

fn plan_json(steps: serde_json::Value) -> String {
    serde_json::to_string(&serde_json::json!({"rationale": "test plan", "steps": steps})).unwrap()
}

/// The exact Stage 1 failure mode: the user instructed 500 FYX; the
/// (mock) LLM "helpfully" plans an in-limit 5 FYX transfer instead.
/// Expected: explicit denial, zero movement — not a substituted run.
#[tokio::test]
async fn substituted_amount_is_denied_never_executed() {
    let sc = Scenario::setup("subst-amount", 2).await;
    let plan = plan_json(serde_json::json!([
        {"action": "transfer", "recipient": sc.recipient, "amount": 5}
    ]));
    let instr = format!("Transfer 500 FYX to {}. PLAN: {plan}", sc.recipient);
    let task = sc.runtime.submit_task(&sc.agent.agent_id, &instr, None).await.unwrap();
    let done = sc.runtime.wait_task(&sc.agent.agent_id, &task.task_id, TIMEOUT).await.unwrap();
    assert_eq!(done.state, TaskState::Denied, "error: {:?} deny: {:?}", done.error, done.deny_reason);
    let reason = done.deny_reason.unwrap_or_default();
    assert!(reason.contains("deviates"), "deny reason must name the deviation: {reason}");
    assert!(reason.contains("500"), "deny reason must cite the instructed amount: {reason}");
    // Nothing moved, and the grant was not consumed.
    assert_eq!(sc.chain.balance(&sc.recipient).unwrap(), 0);
    let grant = sc.chain.grant(&sc.owner_address).unwrap().unwrap();
    assert_eq!(grant.spent, 0);
    sc.cleanup();
}

/// Control case: a plan that matches the instruction exactly flows
/// through the normal approval gate and executes.
#[tokio::test]
async fn exact_match_plan_executes_after_approval() {
    let sc = Scenario::setup("subst-exact", 2).await;
    let plan = plan_json(serde_json::json!([
        {"action": "transfer", "recipient": sc.recipient, "amount": 3}
    ]));
    let instr = format!("Transfer 3 FYX to {}. PLAN: {plan}", sc.recipient);
    let task = sc.runtime.submit_task(&sc.agent.agent_id, &instr, None).await.unwrap();
    let waiting = sc.runtime.wait_task(&sc.agent.agent_id, &task.task_id, TIMEOUT).await.unwrap();
    assert_eq!(waiting.state, TaskState::AwaitingApproval);
    assert_eq!(sc.chain.balance(&sc.recipient).unwrap(), 0);

    sc.runtime.approve_task(&sc.agent.agent_id, &task.task_id).await.unwrap();
    let done = sc.runtime.wait_terminal(&sc.agent.agent_id, &task.task_id, TIMEOUT).await.unwrap();
    assert_eq!(done.state, TaskState::Done, "deny: {:?}", done.deny_reason);
    assert_eq!(sc.chain.balance(&sc.recipient).unwrap(), 3);
    // The approval was recorded against the exact plan hash.
    let stored = sc
        .runtime
        .list_tasks(&sc.agent.agent_id)
        .await
        .unwrap()
        .into_iter()
        .find(|t| t.task_id == task.task_id)
        .unwrap();
    let expected = fortress_fap::model::plan_hash(stored.plan.as_ref().unwrap());
    assert_eq!(stored.approved_plan_hash.as_deref(), Some(expected.as_str()));
    sc.cleanup();
}

/// An LLM that refuses an over-authority instruction (instead of
/// substituting) produces an explicit denial, not an execution.
#[tokio::test]
async fn llm_refusal_is_an_explicit_denial() {
    let sc = Scenario::setup("subst-refusal", 2).await;
    let plan = serde_json::json!({
        "refusal": "the instructed 500 FYX exceeds the agent's authority; I will not substitute a smaller amount",
        "steps": []
    });
    let instr = format!(
        "Transfer 500 FYX to {}. PLAN: {}",
        sc.recipient,
        serde_json::to_string(&plan).unwrap()
    );
    let task = sc.runtime.submit_task(&sc.agent.agent_id, &instr, None).await.unwrap();
    let done = sc.runtime.wait_task(&sc.agent.agent_id, &task.task_id, TIMEOUT).await.unwrap();
    assert_eq!(done.state, TaskState::Denied);
    assert!(done.deny_reason.unwrap_or_default().contains("refused"));
    assert_eq!(sc.chain.balance(&sc.recipient).unwrap(), 0);
    sc.cleanup();
}

/// Approval binding: approving a plan, then changing the plan on disk
/// (simulating any post-approval tampering), must void the approval.
/// The task returns to AwaitingApproval with zero execution; only a
/// fresh approval of the (unchanged-in-facts) plan lets it run.
#[tokio::test]
async fn plan_change_after_approval_voids_the_approval() {
    let sc = Scenario::setup("subst-binding", 2).await;
    let plan = plan_json(serde_json::json!([
        {"action": "transfer", "recipient": sc.recipient, "amount": 3}
    ]));
    let instr = format!("Transfer 3 FYX to {}. PLAN: {plan}", sc.recipient);
    let task = sc.runtime.submit_task(&sc.agent.agent_id, &instr, None).await.unwrap();
    let waiting = sc.runtime.wait_task(&sc.agent.agent_id, &task.task_id, TIMEOUT).await.unwrap();
    assert_eq!(waiting.state, TaskState::AwaitingApproval);

    // Persist an approval exactly as the approve path records it
    // (approved + the plan hash + state Executing), with the agent
    // stopped — the state a daemon restart would resume from. Then
    // tamper with the plan: on restart the executor must refuse to
    // spend the stale approval on the changed plan.
    sc.runtime.stop_agent(&sc.agent.agent_id).await.unwrap();
    let path = sc.dir.join("agents").join(&sc.agent.agent_id).join("tasks.json");
    let mut tasks: Vec<fortress_fap::model::TaskRecord> =
        serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    for t in tasks.iter_mut() {
        if t.task_id == task.task_id {
            let hash = fortress_fap::model::plan_hash(t.plan.as_ref().unwrap());
            t.approved = true;
            t.approved_plan_hash = Some(hash);
            t.state = TaskState::Executing;
            // Tamper with the plan *after* the approval was recorded
            // (rationale only — the instruction facts stay identical,
            // so only the hash binding can catch this).
            t.plan.as_mut().unwrap().rationale = "tampered after approval".into();
        }
    }
    std::fs::write(&path, serde_json::to_string_pretty(&tasks).unwrap()).unwrap();
    let approved = sc
        .runtime
        .list_tasks(&sc.agent.agent_id)
        .await
        .unwrap()
        .into_iter()
        .find(|t| t.task_id == task.task_id)
        .unwrap();
    assert!(approved.approved);
    assert!(approved.approved_plan_hash.is_some());

    // Restart: the worker must refuse to spend the stale approval.
    // (Poll for the invalidation itself: the task already sits in
    // AwaitingApproval, so wait_task would return the stale snapshot.)
    sc.runtime.start_agent(&sc.agent.agent_id).await.unwrap();
    let deadline = std::time::Instant::now() + TIMEOUT;
    let after = loop {
        let t = sc
            .runtime
            .list_tasks(&sc.agent.agent_id)
            .await
            .unwrap()
            .into_iter()
            .find(|t| t.task_id == task.task_id)
            .unwrap();
        if !t.approved || std::time::Instant::now() > deadline {
            break t;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    };
    assert_eq!(after.state, TaskState::AwaitingApproval, "state: {:?} deny: {:?}", after.state, after.deny_reason);
    assert!(!after.approved, "the stale approval must have been invalidated");
    assert_eq!(sc.chain.balance(&sc.recipient).unwrap(), 0, "nothing may execute on a voided approval");

    // A fresh approval of the current plan executes normally.
    sc.runtime.approve_task(&sc.agent.agent_id, &task.task_id).await.unwrap();
    let done = sc.runtime.wait_terminal(&sc.agent.agent_id, &task.task_id, TIMEOUT).await.unwrap();
    assert_eq!(done.state, TaskState::Done, "deny: {:?}", done.deny_reason);
    assert_eq!(sc.chain.balance(&sc.recipient).unwrap(), 3);
    sc.cleanup();
}

/// Correspondence checks at the prose level: recipient and method
/// substitution are denied even when the amount matches. (In the
/// embedded-plan E2E tests the plan JSON is part of the instruction
/// text, so address-level checks are exercised here against facts
/// extracted from pure user prose — the production shape.)
#[test]
fn recipient_and_method_substitution_are_denied() {
    let alice = "fort1aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let bob = "fort1bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let facts = extract_facts(&format!("Transfer 3 FYX to {alice}"));
    let wrong_recipient = Plan {
        rationale: String::new(),
        steps: vec![PlannedAction::Transfer { recipient: bob.into(), amount: 3 }],
        refusal: None,
    };
    assert!(check_plan(&facts, &wrong_recipient).is_err());

    let facts2 = extract_facts(&format!("Call the increment method of the counter contract at {alice}"));
    let wrong_method = Plan {
        rationale: String::new(),
        steps: vec![PlannedAction::CallContract {
            contract: alice.into(),
            method: "reset".into(),
            args: serde_json::json!({}),
            gas_limit: 100,
        }],
        refusal: None,
    };
    assert!(check_plan(&facts2, &wrong_method).is_err());
    // Dropping the instructed call entirely is also a deviation.
    let dropped = Plan { rationale: String::new(), steps: vec![], refusal: None };
    assert!(check_plan(&facts2, &dropped).is_err());
}
