//! Chat interface support (Phase 2).
//!
//! A chat message is *just an instruction*: it enters the same pipeline
//! as every other task (plan → policy → approval gate → simulation →
//! execution). Chat input is never treated as an approval — a transfer
//! proposed in chat still stops at `AwaitingApproval` and only the
//! separate approve action releases it. This module only renders a
//! task's outcome into a user-facing reply.

use crate::model::{TaskRecord, TaskState};
use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct ChatReply {
    pub task_id: String,
    pub state: String,
    /// True while the task can still change state (poll again).
    pub pending: bool,
    /// True when the task waits for the separate human approval action.
    pub awaiting_approval: bool,
    /// The plan the agent produced (rationale + steps), if planned yet.
    pub plan: Option<serde_json::Value>,
    /// Plain-language summary for the chat UI.
    pub text: String,
    pub result: Option<serde_json::Value>,
    pub deny_reason: Option<String>,
    pub error: Option<String>,
}

pub fn render_reply(task: &TaskRecord) -> ChatReply {
    let state = format!("{:?}", task.state);
    let mut lines: Vec<String> = vec![];
    // The approval surface always shows the original instruction next to
    // the execution plan (owner safety addendum): the approver must be
    // able to see at a glance whether the plan matches what was asked.
    if task.plan.is_some() || task.state == TaskState::AwaitingApproval {
        lines.push(format!("Instruction: {}", task.instruction));
    }
    if let Some(plan) = &task.plan {
        if let Some(refusal) = &plan.refusal {
            lines.push(format!("Refused: {refusal}"));
        }
        if !plan.rationale.is_empty() {
            lines.push(format!("Plan: {}", plan.rationale));
        }
        lines.push(format!("Plan hash: {}", crate::model::plan_hash(plan)));
        for (i, step) in task.steps.iter().enumerate() {
            let label = step.action.kind_name();
            match (&step.result, &step.error) {
                (Some(r), _) => lines.push(format!("{}. {label}: {}", i + 1, compact(r))),
                (None, Some(e)) => lines.push(format!("{}. {label}: error: {e}", i + 1)),
                (None, None) => lines.push(format!("{}. {label}: pending", i + 1)),
            }
        }
    }
    match task.state {
        TaskState::Done => lines.push("Done.".to_string()),
        TaskState::AwaitingApproval => {
            lines.push("Waiting for approval: this plan moves value or deploys code. It will NOT execute from chat alone — approve it explicitly to proceed. Approval is bound to the plan hash shown above: if the plan changes afterwards, the approval is void and approval is required again. Check that the plan matches the instruction before approving.".to_string())
        }
        TaskState::Denied => {
            lines.push(format!("Denied by policy: {}", task.deny_reason.clone().unwrap_or_default()))
        }
        TaskState::Failed => {
            lines.push(format!("Failed: {}", task.error.clone().unwrap_or_default()))
        }
        TaskState::Paused => {
            lines.push(format!("Paused safely ({}). It can be resumed.", task.pause_reason.clone().unwrap_or_default()))
        }
        _ => lines.push(format!("Working ({state})…")),
    }
    if let Some(r) = &task.result {
        lines.push(format!("Chain check: {}", compact(r)));
    }
    ChatReply {
        task_id: task.task_id.clone(),
        pending: !task.state.is_terminal()
            && task.state != TaskState::AwaitingApproval
            && task.state != TaskState::Paused,
        awaiting_approval: task.state == TaskState::AwaitingApproval,
        plan: task.plan.as_ref().map(|p| serde_json::to_value(p).unwrap_or_default()),
        text: lines.join("\n"),
        result: task.result.clone(),
        deny_reason: task.deny_reason.clone(),
        error: task.error.clone(),
        state,
    }
}

fn compact(v: &serde_json::Value) -> String {
    let s = serde_json::to_string(v).unwrap_or_default();
    if s.chars().count() > 240 {
        format!("{}…", s.chars().take(240).collect::<String>())
    } else {
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Plan, PlannedAction, StepRecord};

    fn task(state: TaskState) -> TaskRecord {
        TaskRecord {
            task_id: "task-x".into(),
            agent_id: "fort1a".into(),
            instruction: "hi".into(),
            client_idempotency_key: None,
            state,
            pause_reason: None,
            plan: Some(Plan {
                rationale: "observe".into(),
                steps: vec![PlannedAction::ReadChainStatus {}],
                refusal: None,
            }),
            steps: vec![StepRecord {
                index: 0,
                action: PlannedAction::ReadChainStatus {},
                idempotency_key: "k".into(),
                submitted_tx_hash: None,
                result: Some(serde_json::json!({"height": 3})),
                error: None,
            }],
            next_step: 1,
            deny_reason: None,
            error: None,
            approved: false,
            approved_plan_hash: None,
            result: None,
            created_at: 0,
            updated_at: 0,
        }
    }

    #[test]
    fn reply_renders_done_and_approval_states() {
        let r = render_reply(&task(TaskState::Done));
        assert!(!r.pending && !r.awaiting_approval);
        assert!(r.text.contains("Done."));
        let r = render_reply(&task(TaskState::AwaitingApproval));
        assert!(r.awaiting_approval && !r.pending);
        assert!(r.text.contains("NOT execute from chat alone"));
    }
}
