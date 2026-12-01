//! The service-agent loop: accept marketplace orders addressed to
//! your agent, do the work, submit the deliverable, get paid.
//!
//! Implement [`ServiceWork`] with your business logic and let
//! [`ServiceRunner`] drive the Phase 4 commerce lifecycle around it:
//!
//! ```text
//! order (offered) → accept (escrow funded) → your work → submit
//! → buyer verifies → escrow released (settled) → ratings
//! ```
//!
//! The runner never invents terms: acceptance is the daemon's signed
//! agreement to the exact terms the buyer offered, and the artifact
//! you return is hash-bound into the completion proof.

use crate::{CommerceTask, FapClient, SdkResult, WorkFuture};

/// Your service's business logic. Receives the accepted (funded)
/// task; returns the deliverable artifact as text. Returning an
/// error leaves the task in the funded state — the runner reports
/// the failure and a later poll can retry, or the task can be
/// aborted/refunded through the normal lifecycle.
pub trait ServiceWork: Send + Sync {
    fn execute<'a>(&'a self, client: &'a FapClient, agent_id: &'a str, task: &'a CommerceTask) -> WorkFuture<'a>;

    /// Evidence attached to the completion proof. Default:
    /// `{"kind": "data"}` — the artifact is bound by its hash.
    fn evidence(&self, _task: &CommerceTask) -> serde_json::Value {
        serde_json::json!({"kind": "data"})
    }
}

/// Drives one agent's incoming marketplace orders.
pub struct ServiceRunner {
    client: FapClient,
    agent_id: String,
}

impl ServiceRunner {
    pub fn new(client: FapClient, agent_id: impl Into<String>) -> Self {
        Self { client, agent_id: agent_id.into() }
    }

    pub fn agent_id(&self) -> &str {
        &self.agent_id
    }

    /// The oldest offered task addressed to this agent, if any.
    pub async fn next_offer(&self) -> SdkResult<Option<CommerceTask>> {
        let tasks = self.client.commerce_list().await?;
        Ok(tasks
            .into_iter()
            .filter(|t| t.terms.provider == self.agent_id && t.state == "offered")
            .min_by_key(|t| t.created_at))
    }

    /// Handle at most one offered task end-to-end (accept → work →
    /// submit). Returns the commerce id when a task was submitted.
    /// Buyer-side verification/acceptance is the buyer's step and is
    /// intentionally not done here.
    pub async fn poll_once<W: ServiceWork>(&self, work: &W) -> SdkResult<Option<String>> {
        let Some(task) = self.next_offer().await? else {
            return Ok(None);
        };
        let funded = self.client.commerce_accept(&self.agent_id, &task.commerce_id).await?;
        let artifact = work.execute(&self.client, &self.agent_id, &funded).await?;
        let evidence = work.evidence(&funded);
        let submitted = self
            .client
            .commerce_submit_work(&self.agent_id, &task.commerce_id, &artifact, evidence)
            .await?;
        Ok(Some(submitted.commerce_id))
    }

    /// Poll forever (with a sleep between rounds). Suitable for the
    /// example binary; production services should add their own
    /// supervision/backoff policy around `poll_once`.
    pub async fn run<W: ServiceWork>(&self, work: &W, poll_interval: std::time::Duration) -> SdkResult<()> {
        loop {
            match self.poll_once(work).await {
                Ok(Some(id)) => eprintln!("[fap-sdk] submitted work for {id}"),
                Ok(None) => {}
                Err(e) => eprintln!("[fap-sdk] poll error: {e}"),
            }
            tokio::time::sleep(poll_interval).await;
        }
    }
}
