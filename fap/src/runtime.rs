//! Agent runtime: a supervisor plus one Tokio worker per agent.
//!
//! - Agents run in parallel; steps within one agent run sequentially
//!   (the on-chain nonce is the owner's, so intra-agent serialisation is a
//!   correctness requirement, not a limitation).
//! - The worker pipeline is: plan (LLM, off-chain) → deterministic policy →
//!   build & sign (keystore boundary) → simulate the exact signed tx →
//!   submit → verify against fresh chain state. Every transition is
//!   persisted and audit-logged, so a crash at any point is recoverable.
//! - LLM outages pause tasks (`Paused`), never fail them and never spin.
//! - Emergency stop (global or per-agent) is checked before *every* step.

use crate::capability::FapCapability;
use crate::chain::ChainClient;
use crate::error::{FapError, FapResult};
use crate::keystore::Keystore;
use crate::llm::{LlmBudget, ProviderRegistry};
use crate::model::{
    now_unix, AgentKindRegistry, AgentMessage, AgentMessageKind, AgentRecord, AgentStatus,
    PlannedAction, StepRecord, TaskRecord, TaskState,
};
use crate::planner;
use crate::policy::{PolicyContext, PolicyEngine, RuntimeMode};
use crate::store::{AgentStore, RuntimeConfig, RuntimeStore};
use fortress_core::json::Json as CJson;
use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use tokio::sync::{mpsc, RwLock};

pub struct Shared {
    pub store: Arc<RuntimeStore>,
    pub config: RwLock<RuntimeConfig>,
    pub chain: Arc<dyn ChainClient>,
    pub providers: Arc<ProviderRegistry>,
    pub kinds: Arc<AgentKindRegistry>,
    pub keystore: Arc<Keystore>,
    pub llm_budget: LlmBudget,
    /// Phase 5: per-agent LLM access modes (BYOK / operator / local /
    /// inherit) with per-owner key vaults and operator budgets.
    pub llm_access: Arc<crate::llm_access::LlmAccessManager>,
}

enum AgentCmd {
    Wake,
    Approve(String),
    Resume(String),
}

struct AgentHandle {
    record: Arc<RwLock<AgentRecord>>,
    store: Arc<AgentStore>,
    cmd: mpsc::Sender<AgentCmd>,
}

pub struct Runtime {
    shared: Arc<Shared>,
    agents: RwLock<HashMap<String, Arc<AgentHandle>>>,
    /// Phase 4 agent economy (service tasks, escrow, ratings).
    commerce: Arc<crate::commerce::CommerceEngine>,
    /// Phase 5 marketplace (catalogue over the Phase 4 economy).
    marketplace: Arc<crate::marketplace::Marketplace>,
}

impl Runtime {
    /// Open (or create) a runtime data root, restore agents, reconcile
    /// interrupted tasks against the chain, and spawn workers.
    pub async fn open(
        root: impl AsRef<Path>,
        chain: Arc<dyn ChainClient>,
        keystore_passphrase: String,
        llm_budget: LlmBudget,
    ) -> FapResult<Arc<Runtime>> {
        Self::open_with_providers(root, chain, keystore_passphrase, llm_budget, Arc::new(ProviderRegistry::new())).await
    }

    /// Same as `open` but with an injected provider registry (tests, and
    /// deployments that pre-configure providers).
    pub async fn open_with_providers(
        root: impl AsRef<Path>,
        chain: Arc<dyn ChainClient>,
        keystore_passphrase: String,
        llm_budget: LlmBudget,
        providers: Arc<ProviderRegistry>,
    ) -> FapResult<Arc<Runtime>> {
        let store = Arc::new(RuntimeStore::open(root)?);
        let config = store.config()?;
        let llm_access = Arc::new(crate::llm_access::LlmAccessManager::new(
            store.root().to_path_buf(),
            keystore_passphrase.clone(),
            providers.clone(),
        ));
        let keystore = Arc::new(Keystore::open(store.keys_dir(), keystore_passphrase)?);
        if config.llm_provider != "mock" {
            let _ = providers.switch(&config.llm_provider);
        }
        let shared = Arc::new(Shared {
            store,
            config: RwLock::new(config),
            chain,
            providers,
            kinds: Arc::new(AgentKindRegistry::new()),
            keystore,
            llm_budget,
            llm_access,
        });
        let commerce = crate::commerce::CommerceEngine::new(shared.clone())?;
        let marketplace = crate::marketplace::Marketplace::new(shared.clone(), commerce.clone())?;
        let runtime = Arc::new(Runtime { shared, agents: RwLock::new(HashMap::new()), commerce, marketplace });
        for agent_id in runtime.shared.store.list_agent_ids()? {
            runtime.restore_agent(&agent_id).await?;
        }
        // Phase 4: resolve any escrow movement that was in flight when
        // the daemon last stopped, and align commerce task states.
        runtime.commerce.reconcile().await?;
        Ok(runtime)
    }

    async fn restore_agent(&self, agent_id: &str) -> FapResult<()> {
        let store = Arc::new(self.shared.store.agent_store(agent_id)?);
        let Some(record) = store.load_agent()? else {
            return Ok(());
        };
        // Reconcile in-flight steps against the chain before anything runs.
        let mut tasks = store.load_tasks()?;
        let mut changed = false;
        for task in tasks.iter_mut() {
            for (i, step) in task.steps.iter_mut().enumerate() {
                if step.result.is_none() {
                    if let Some(tx_hash) = &step.submitted_tx_hash {
                        if let Some(height) = self.shared.chain.find_tx(tx_hash)? {
                            step.result = Some(serde_json::json!({
                                "recovered_from_chain": true, "height": height, "tx_hash": tx_hash,
                            }));
                            if task.next_step <= i {
                                task.next_step = i + 1;
                            }
                            changed = true;
                        } else {
                            // Marked but never landed: safe to rebuild.
                            step.submitted_tx_hash = None;
                            changed = true;
                        }
                    }
                }
            }
            if matches!(
                task.state,
                TaskState::Planning
                    | TaskState::PolicyCheck
                    | TaskState::Simulating
                    | TaskState::Executing
                    | TaskState::Verifying
            ) {
                task.state = TaskState::Paused;
                task.pause_reason = Some("interrupted by restart; reconciled against chain".into());
                task.updated_at = now_unix();
                changed = true;
            }
        }
        if changed {
            store.save_tasks(&tasks)?;
            store.audit("runtime_recovered", serde_json::json!({}))?;
        }
        let (tx, rx) = mpsc::channel::<AgentCmd>(32);
        let handle = Arc::new(AgentHandle {
            record: Arc::new(RwLock::new(record)),
            store,
            cmd: tx,
        });
        let was_running = handle.record.read().await.status == AgentStatus::Running;
        self.agents.write().await.insert(agent_id.to_string(), handle.clone());
        tokio::spawn(worker_loop(self.shared.clone(), handle.clone(), rx));
        if was_running {
            let _ = handle.cmd.send(AgentCmd::Wake).await;
        }
        Ok(())
    }

    // -- agent lifecycle ----------------------------------------------------

    pub async fn create_agent(
        &self,
        owner: &str,
        kind: &str,
        label: &str,
        algorithm: &str,
    ) -> FapResult<AgentRecord> {
        self.shared.kinds.create(kind)?; // validate kind exists
        let public = self.shared.keystore.create_key(algorithm)?;
        let record = AgentRecord {
            agent_id: public.address.clone(),
            owner: owner.to_string(),
            kind: kind.to_string(),
            label: label.to_string(),
            algorithm: public.algorithm.clone(),
            public_key: public.public_key.clone(),
            status: AgentStatus::Stopped,
            created_at: now_unix(),
        };
        let store = Arc::new(self.shared.store.agent_store(&record.agent_id)?);
        store.save_agent(&record)?;
        store.audit(
            "agent_created",
            serde_json::json!({"owner": owner, "kind": kind, "algorithm": public.algorithm}),
        )?;
        let (tx, rx) = mpsc::channel::<AgentCmd>(32);
        let handle = Arc::new(AgentHandle {
            record: Arc::new(RwLock::new(record.clone())),
            store,
            cmd: tx,
        });
        self.agents.write().await.insert(record.agent_id.clone(), handle.clone());
        tokio::spawn(worker_loop(self.shared.clone(), handle, rx));
        Ok(record)
    }

    async fn handle(&self, agent_id: &str) -> FapResult<Arc<AgentHandle>> {
        self.agents
            .read()
            .await
            .get(agent_id)
            .cloned()
            .ok_or_else(|| FapError::NotFound(format!("agent {agent_id}")))
    }

    pub async fn get_agent(&self, agent_id: &str) -> FapResult<AgentRecord> {
        let h = self.handle(agent_id).await?;
        let rec = h.record.read().await.clone();
        Ok(rec)
    }

    pub async fn list_agents(&self) -> Vec<AgentRecord> {
        let mut out = vec![];
        for h in self.agents.read().await.values() {
            out.push(h.record.read().await.clone());
        }
        out.sort_by(|a, b| a.agent_id.cmp(&b.agent_id));
        out
    }

    async fn set_status(&self, agent_id: &str, status: AgentStatus, event: &str) -> FapResult<AgentRecord> {
        let h = self.handle(agent_id).await?;
        {
            let mut rec = h.record.write().await;
            rec.status = status;
            h.store.save_agent(&rec)?;
        }
        h.store.audit(event, serde_json::json!({"status": format!("{status:?}")}))?;
        if status == AgentStatus::Running {
            let _ = h.cmd.send(AgentCmd::Wake).await;
        }
        let rec = h.record.read().await.clone();
        Ok(rec)
    }

    pub async fn start_agent(&self, agent_id: &str) -> FapResult<AgentRecord> {
        self.set_status(agent_id, AgentStatus::Running, "agent_started").await
    }

    pub async fn stop_agent(&self, agent_id: &str) -> FapResult<AgentRecord> {
        self.set_status(agent_id, AgentStatus::Stopped, "agent_stopped").await
    }

    pub async fn emergency_stop_agent(&self, agent_id: &str) -> FapResult<AgentRecord> {
        self.set_status(agent_id, AgentStatus::EmergencyStopped, "agent_emergency_stopped").await
    }

    // -- runtime-wide controls ----------------------------------------------

    pub async fn set_mode(&self, mode: RuntimeMode) -> FapResult<RuntimeConfig> {
        let mut cfg = self.shared.config.write().await;
        cfg.mode = mode.as_str().to_string();
        self.shared.store.save_config(&cfg)?;
        Ok(cfg.clone())
    }

    pub async fn set_global_emergency_stop(&self, on: bool) -> FapResult<RuntimeConfig> {
        let mut cfg = self.shared.config.write().await;
        cfg.global_emergency_stop = on;
        self.shared.store.save_config(&cfg)?;
        Ok(cfg.clone())
    }

    pub async fn switch_provider(&self, name: &str) -> FapResult<RuntimeConfig> {
        self.shared.providers.switch(name)?;
        let mut cfg = self.shared.config.write().await;
        cfg.llm_provider = name.to_string();
        self.shared.store.save_config(&cfg)?;
        Ok(cfg.clone())
    }

    pub async fn config(&self) -> RuntimeConfig {
        self.shared.config.read().await.clone()
    }

    pub fn providers_available(&self) -> Vec<String> {
        self.shared.providers.available()
    }

    /// The chain client (Phase 2 read-only analysis endpoints).
    pub fn chain(&self) -> Arc<dyn ChainClient> {
        self.shared.chain.clone()
    }

    // -- tasks ----------------------------------------------------------------

    pub async fn submit_task(
        &self,
        agent_id: &str,
        instruction: &str,
        client_idempotency_key: Option<String>,
    ) -> FapResult<TaskRecord> {
        let h = self.handle(agent_id).await?;
        let mut tasks = h.store.load_tasks()?;
        if let Some(key) = &client_idempotency_key {
            if let Some(existing) = tasks.iter().find(|t| t.client_idempotency_key.as_ref() == Some(key)) {
                return Ok(existing.clone());
            }
        }
        let task = TaskRecord {
            task_id: crate::model::make_id("task", &format!("{agent_id}:{instruction}")),
            agent_id: agent_id.to_string(),
            instruction: instruction.to_string(),
            client_idempotency_key: client_idempotency_key,
            state: TaskState::Pending,
            pause_reason: None,
            plan: None,
            steps: vec![],
            next_step: 0,
            deny_reason: None,
            error: None,
            approved: false,
            approved_plan_hash: None,
            result: None,
            created_at: now_unix(),
            updated_at: now_unix(),
        };
        tasks.push(task.clone());
        h.store.save_tasks(&tasks)?;
        h.store.audit("task_submitted", serde_json::json!({"task_id": task.task_id}))?;
        let _ = h.cmd.send(AgentCmd::Wake).await;
        Ok(task)
    }

    pub async fn get_task(&self, agent_id: &str, task_id: &str) -> FapResult<TaskRecord> {
        let h = self.handle(agent_id).await?;
        h.store
            .load_tasks()?
            .into_iter()
            .find(|t| t.task_id == task_id)
            .ok_or_else(|| FapError::NotFound(format!("task {task_id}")))
    }

    pub async fn list_tasks(&self, agent_id: &str) -> FapResult<Vec<TaskRecord>> {
        Ok(self.handle(agent_id).await?.store.load_tasks()?)
    }

    pub async fn approve_task(&self, agent_id: &str, task_id: &str) -> FapResult<TaskRecord> {
        let h = self.handle(agent_id).await?;
        let _ = h.cmd.send(AgentCmd::Approve(task_id.to_string())).await;
        // The worker updates asynchronously; return the current snapshot.
        self.get_task(agent_id, task_id).await
    }

    pub async fn resume_task(&self, agent_id: &str, task_id: &str) -> FapResult<TaskRecord> {
        let h = self.handle(agent_id).await?;
        let _ = h.cmd.send(AgentCmd::Resume(task_id.to_string())).await;
        self.get_task(agent_id, task_id).await
    }

    /// Poll until a task reaches a terminal state (tests / CLI).
    pub async fn wait_task(&self, agent_id: &str, task_id: &str, timeout: std::time::Duration) -> FapResult<TaskRecord> {
        let deadline = std::time::Instant::now() + timeout;
        loop {
            let t = self.get_task(agent_id, task_id).await?;
            if t.state.is_terminal() || t.state == TaskState::AwaitingApproval || t.state == TaskState::Paused {
                return Ok(t);
            }
            if std::time::Instant::now() > deadline {
                return Ok(t);
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
    }

    /// Poll until a task reaches a *terminal* state (Done/Failed/Denied/
    /// Cancelled). Unlike `wait_task`, intermediate AwaitingApproval/Paused
    /// states do not end the wait — use this after approve/resume.
    pub async fn wait_terminal(&self, agent_id: &str, task_id: &str, timeout: std::time::Duration) -> FapResult<TaskRecord> {
        let deadline = std::time::Instant::now() + timeout;
        loop {
            let t = self.get_task(agent_id, task_id).await?;
            if t.state.is_terminal() || std::time::Instant::now() > deadline {
                return Ok(t);
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
    }

    // -- views ------------------------------------------------------------------

    pub async fn capability_view(&self, agent_id: &str) -> FapResult<serde_json::Value> {
        let h = self.handle(agent_id).await?;
        let rec = h.record.read().await.clone();
        let grant = self.shared.chain.grant(&rec.owner)?;
        let fap = h.store.load_capability()?;
        Ok(serde_json::json!({
            "agent_id": agent_id,
            "owner": rec.owner,
            "fap_extensions": serde_json::to_value(&fap).unwrap_or_default(),
            "on_chain_grant": grant.map(|g| serde_json::json!({
                "agent_address": g.agent_address,
                "algorithm": g.algorithm,
                "max_transfer": g.max_transfer,
                "max_total": g.max_total,
                "allow_recipients": g.allow_recipients,
                "expires_height": g.expires_height,
                "calls_used": g.calls_used,
                "remaining_calls": g.remaining_calls(),
                "spent": g.spent,
                "max_call_gas": g.max_call_gas,
            })),
        }))
    }

    pub async fn set_daily_cap(&self, agent_id: &str, cap: Option<i64>) -> FapResult<FapCapability> {
        let h = self.handle(agent_id).await?;
        let mut c = h.store.load_capability()?;
        c.daily_spend_cap = cap;
        h.store.save_capability(&c)?;
        h.store.audit("capability_updated", serde_json::json!({"daily_spend_cap": cap}))?;
        Ok(c)
    }

    pub async fn set_local_revocation(&self, agent_id: &str, revoked: bool) -> FapResult<FapCapability> {
        let h = self.handle(agent_id).await?;
        let mut c = h.store.load_capability()?;
        c.locally_revoked = revoked;
        h.store.save_capability(&c)?;
        h.store.audit("capability_updated", serde_json::json!({"locally_revoked": revoked}))?;
        Ok(c)
    }

    pub async fn audit(&self, agent_id: &str, limit: usize) -> FapResult<Vec<crate::store::AuditEntry>> {
        Ok(self.handle(agent_id).await?.store.read_audit(limit)?)
    }

    /// Action names a registered agent kind may plan (Phase 2 coordinator
    /// uses this to refuse delegations a specialist could never execute).
    pub fn allowed_actions_for(&self, kind: &str) -> Option<Vec<String>> {
        self.shared
            .kinds
            .create(kind)
            .ok()
            .map(|k| k.allowed_actions().iter().map(|s| s.to_string()).collect())
    }

    /// Write one entry into an agent's persistent memory, with an audit
    /// record. Used by deterministic components (e.g. the Coordinator) to
    /// persist outcomes; LLM plans use the `remember` action instead.
    pub async fn record_memory(&self, agent_id: &str, key: &str, value: &str) -> FapResult<()> {
        let h = self.handle(agent_id).await?;
        let mut mem = h.store.load_memory()?;
        mem.insert(key.to_string(), value.to_string());
        h.store.save_memory(&mem)?;
        h.store.audit("memory_recorded", serde_json::json!({"key": key}))?;
        Ok(())
    }

    pub async fn memory(&self, agent_id: &str) -> FapResult<std::collections::BTreeMap<String, String>> {
        Ok(self.handle(agent_id).await?.store.load_memory()?)
    }

    pub async fn usage(&self, agent_id: &str) -> FapResult<crate::store::UsageCounters> {
        Ok(self.handle(agent_id).await?.store.load_usage()?)
    }

    // -- Phase 3: FORTE AI developer pipeline --------------------------------

    /// Run the developer pipeline for one agent: natural-language spec →
    /// LLM source generation → real FORTE compilation (with a bounded
    /// repair loop) → auto-generated unit tests executed on the chain
    /// VM → security audit → persisted draft. The draft is *unverified*
    /// until every stage passes; deployment is a separate, approved
    /// task (see `submit_deploy_task`). LLM usage is accounted against
    /// the agent's persisted budget exactly like planning calls.
    pub async fn develop_contract(
        &self,
        agent_id: &str,
        spec: &str,
        max_attempts: usize,
    ) -> FapResult<crate::agents::developer::DraftRecord> {
        let h = self.handle(agent_id).await?;
        let record = h.record.read().await.clone();
        crate::agents::developer::run_development(
            &self.shared,
            &h.store,
            &record,
            spec,
            max_attempts,
        )
        .await
    }

    pub async fn list_drafts(
        &self,
        agent_id: &str,
    ) -> FapResult<Vec<crate::agents::developer::DraftRecord>> {
        let h = self.handle(agent_id).await?;
        crate::agents::developer::load_drafts(&h.store)
    }

    pub async fn get_draft(
        &self,
        agent_id: &str,
        draft_id: &str,
    ) -> FapResult<crate::agents::developer::DraftRecord> {
        let h = self.handle(agent_id).await?;
        crate::agents::developer::load_drafts(&h.store)?
            .into_iter()
            .find(|d| d.draft_id == draft_id)
            .ok_or_else(|| FapError::NotFound(format!("draft {draft_id}")))
    }

    /// Create the (single-step) deploy task for an audited draft. The
    /// task runs through the standard worker pipeline: policy →
    /// approval gate → signed-tx simulation → owner-signed submit.
    /// Nothing deploys without a human approving this exact task.
    pub async fn submit_deploy_task(
        &self,
        agent_id: &str,
        draft_id: &str,
    ) -> FapResult<TaskRecord> {
        let h = self.handle(agent_id).await?;
        let draft = crate::agents::developer::load_drafts(&h.store)?
            .into_iter()
            .find(|d| d.draft_id == draft_id)
            .ok_or_else(|| FapError::NotFound(format!("draft {draft_id}")))?;
        if draft.status != crate::agents::developer::DraftStatus::Ready {
            return Err(FapError::Denied(format!(
                "draft is not deployable (status: {:?}); only drafts that passed compilation, generated tests and the security audit can be deployed",
                draft.status
            )));
        }
        let action = PlannedAction::DeployContract { draft_id: draft_id.to_string() };
        let plan = crate::model::Plan {
            rationale: format!(
                "Deploy audited FORTE draft {} (contract {}, code_hash {}) to the isolated testnet. Gas estimate: deploy ≈ {} (static), per-function measured gas in the draft audit.",
                draft.draft_id,
                draft.program_name.clone().unwrap_or_default(),
                draft.code_hash.clone().unwrap_or_default(),
                draft.gas.as_ref().map(|g| g.deploy_estimate).unwrap_or(0),
            ),
            steps: vec![action.clone()],
            refusal: None,
        };
        let task = TaskRecord {
            task_id: crate::model::make_id("task", &format!("{agent_id}:deploy:{draft_id}")),
            agent_id: agent_id.to_string(),
            instruction: format!(
                "Deploy audited FORTE draft {draft_id} (code_hash {})",
                draft.code_hash.clone().unwrap_or_default()
            ),
            client_idempotency_key: None,
            state: TaskState::Pending,
            pause_reason: None,
            plan: Some(plan.clone()),
            steps: vec![StepRecord {
                index: 0,
                action: action.clone(),
                idempotency_key: crate::store::step_idempotency_key(agent_id, "", 0, &action),
                submitted_tx_hash: None,
                result: None,
                error: None,
            }],
            next_step: 0,
            deny_reason: None,
            error: None,
            approved: false,
            approved_plan_hash: None,
            result: None,
            created_at: now_unix(),
            updated_at: now_unix(),
        };
        // Fix the step idempotency key now that the task id exists.
        let mut task = task;
        task.steps[0].idempotency_key =
            crate::store::step_idempotency_key(agent_id, &task.task_id, 0, &action);
        let mut tasks = h.store.load_tasks()?;
        tasks.push(task.clone());
        h.store.save_tasks(&tasks)?;
        h.store.audit(
            "deploy_task_submitted",
            serde_json::json!({"task_id": task.task_id, "draft_id": draft_id, "plan_hash": crate::model::plan_hash(&plan)}),
        )?;
        let _ = h.cmd.send(AgentCmd::Wake).await;
        Ok(task)
    }

    /// Post-deployment verification of a deployed draft against live
    /// chain state (presence, code hash, initial storage, re-screening).
    pub async fn verify_deployment(
        &self,
        agent_id: &str,
        draft_id: &str,
    ) -> FapResult<crate::agents::developer::DeploymentVerification> {
        let h = self.handle(agent_id).await?;
        let draft = crate::agents::developer::load_drafts(&h.store)?
            .into_iter()
            .find(|d| d.draft_id == draft_id)
            .ok_or_else(|| FapError::NotFound(format!("draft {draft_id}")))?;
        crate::agents::developer::verify_deployment(self.shared.chain.as_ref(), &draft)
    }

    pub async fn agent_summary(&self, agent_id: &str) -> FapResult<serde_json::Value> {
        let rec = self.get_agent(agent_id).await?;
        let tasks = self.list_tasks(agent_id).await?;
        let usage = self.usage(agent_id).await?;
        Ok(serde_json::json!({
            "agent_id": rec.agent_id,
            "owner": rec.owner,
            "kind": rec.kind,
            "label": rec.label,
            "algorithm": rec.algorithm,
            "status": format!("{:?}", rec.status),
            "owner_balance": self.shared.chain.balance(&rec.owner).unwrap_or(0),
            "agent_balance": self.shared.chain.balance(&rec.agent_id).unwrap_or(0),
            "chain_height": self.shared.chain.height().unwrap_or(0),
            "tasks": {"total": tasks.len(),
                      "done": tasks.iter().filter(|t| t.state == TaskState::Done).count(),
                      "active": tasks.iter().filter(|t| !t.state.is_terminal()).count()},
            "usage_today": serde_json::to_value(&usage).unwrap_or_default(),
        }))
    }

    // -- agent-to-agent -----------------------------------------------------------
    //
    // Phase 4: every message is signed by the sender's key and verified
    // by the bus before delivery (see crate::a2a). `send_message` is the
    // internal path (the daemon signs for its own agents);
    // `deliver_message` is the raw entry point — an externally supplied
    // envelope is verified exactly the same way, and forgeries,
    // tampering and replays are refused there.

    pub async fn send_message(
        &self,
        from: &str,
        to: &str,
        kind: AgentMessageKind,
        payload: serde_json::Value,
    ) -> FapResult<AgentMessage> {
        self.handle(from).await?;
        self.handle(to).await?;
        let msg = crate::a2a::build_signed(&self.shared, from, to, kind, payload)?;
        self.deliver_message(&msg).await
    }

    /// Verify and deliver an externally constructed envelope. A
    /// verified TaskRequest still creates the recipient task (the
    /// Phase 1 behaviour, now behind signature verification).
    pub async fn deliver_message(&self, msg: &AgentMessage) -> FapResult<AgentMessage> {
        match crate::a2a::deliver(&self.shared, msg).await? {
            crate::a2a::DeliveryEffect::CreateTask { instruction } => {
                self.submit_task(&msg.to, &instruction, Some(format!("a2a:{}", msg.message_id))).await?;
            }
            crate::a2a::DeliveryEffect::None => {}
        }
        Ok(msg.clone())
    }

    /// Delivered, verified messages in an agent's inbox.
    pub async fn inbox(&self, agent_id: &str) -> FapResult<Vec<AgentMessage>> {
        Ok(self.handle(agent_id).await?.store.load_inbox()?)
    }

    // -- Phase 4: agent economy ------------------------------------------------

    pub fn commerce(&self) -> Arc<crate::commerce::CommerceEngine> {
        self.commerce.clone()
    }

    pub async fn commerce_offer(&self, terms: crate::commerce::CommerceTerms) -> FapResult<crate::commerce::CommerceTask> {
        self.commerce.offer(terms).await
    }

    pub async fn commerce_accept(&self, actor: &str, commerce_id: &str) -> FapResult<crate::commerce::CommerceTask> {
        self.commerce.accept(actor, commerce_id).await
    }

    pub async fn commerce_decline(&self, actor: &str, commerce_id: &str) -> FapResult<crate::commerce::CommerceTask> {
        self.commerce.decline(actor, commerce_id).await
    }

    pub async fn commerce_submit_work(
        &self,
        actor: &str,
        commerce_id: &str,
        artifact: String,
        evidence: serde_json::Value,
    ) -> FapResult<crate::commerce::CommerceTask> {
        self.commerce.submit_work(actor, commerce_id, artifact, evidence).await
    }

    pub async fn commerce_accept_completion(&self, actor: &str, commerce_id: &str) -> FapResult<crate::commerce::CommerceTask> {
        self.commerce.accept_completion(actor, commerce_id).await
    }

    pub async fn commerce_reject_completion(
        &self,
        actor: &str,
        commerce_id: &str,
        reason: &str,
    ) -> FapResult<crate::commerce::CommerceTask> {
        self.commerce.reject_completion(actor, commerce_id, reason).await
    }

    pub async fn commerce_abort(&self, actor: &str, commerce_id: &str, outcome: &str) -> FapResult<crate::commerce::CommerceTask> {
        self.commerce.abort(actor, commerce_id, outcome).await
    }

    pub async fn commerce_sweep_expired(&self) -> FapResult<usize> {
        self.commerce.sweep_expired().await
    }

    pub async fn commerce_rate(
        &self,
        rater: &str,
        commerce_id: &str,
        score: u8,
        comment: &str,
    ) -> FapResult<crate::commerce::RatingRecord> {
        self.commerce.rate(rater, commerce_id, score, comment).await
    }

    pub async fn commerce_list(&self) -> FapResult<Vec<crate::commerce::CommerceTask>> {
        self.commerce.list_tasks()
    }

    pub async fn commerce_get(&self, commerce_id: &str) -> FapResult<crate::commerce::CommerceTask> {
        self.commerce.get_task(commerce_id)
    }

    pub fn trust_score(&self, agent_id: &str) -> FapResult<crate::commerce::TrustScore> {
        self.commerce.trust_score(agent_id)
    }

    // -- Phase 5: marketplace ------------------------------------------------

    pub fn marketplace(&self) -> Arc<crate::marketplace::Marketplace> {
        self.marketplace.clone()
    }

    pub async fn marketplace_publish(
        &self,
        actor: &str,
        input: crate::marketplace::ListingInput,
    ) -> FapResult<crate::marketplace::ServiceListing> {
        self.marketplace.publish(actor, input).await
    }

    pub async fn marketplace_unlist(&self, actor: &str, listing_id: &str) -> FapResult<crate::marketplace::ServiceListing> {
        self.marketplace.unlist(actor, listing_id).await
    }

    pub async fn marketplace_remove(&self, actor: &str, listing_id: &str) -> FapResult<()> {
        self.marketplace.remove(actor, listing_id).await
    }

    pub fn marketplace_get(&self, listing_id: &str) -> FapResult<crate::marketplace::ServiceListing> {
        self.marketplace.get(listing_id)
    }

    pub fn marketplace_list_for_agent(&self, agent_id: &str) -> FapResult<Vec<crate::marketplace::ServiceListing>> {
        self.marketplace.list_for_agent(agent_id)
    }

    pub fn marketplace_search(
        &self,
        search: &crate::marketplace::ListingSearch,
    ) -> FapResult<Vec<crate::marketplace::ListingView>> {
        self.marketplace.search(search)
    }

    pub async fn marketplace_order(
        &self,
        requester: &str,
        listing_id: &str,
        spec: &str,
        deadline_unix: u64,
    ) -> FapResult<crate::commerce::CommerceTask> {
        self.marketplace.order(requester, listing_id, spec, deadline_unix).await
    }

    // -- Phase 5: LLM access modes --------------------------------------------

    pub fn llm_access(&self) -> Arc<crate::llm_access::LlmAccessManager> {
        self.shared.llm_access.clone()
    }

    pub async fn agent_llm_config(&self, agent_id: &str) -> FapResult<crate::llm_access::AgentLlmConfig> {
        let h = self.handle(agent_id).await?;
        self.shared.llm_access.agent_config(&h.store)
    }

    pub async fn set_agent_llm_config(
        &self,
        agent_id: &str,
        cfg: crate::llm_access::AgentLlmConfig,
    ) -> FapResult<crate::llm_access::AgentLlmConfig> {
        let h = self.handle(agent_id).await?;
        self.shared.llm_access.save_agent_config(&h.store, &cfg)?;
        h.store.audit(
            "llm_config_updated",
            serde_json::json!({"mode": cfg.mode.as_str(), "provider": cfg.provider, "model": cfg.model}),
        )?;
        Ok(cfg)
    }

    /// Register a user's own API key (BYOK). Returns the key's
    /// one-way fingerprint; the key itself is never returned, logged
    /// or stored in plaintext.
    pub fn register_byok_key(&self, owner: &str, provider: &str, api_key: &str) -> FapResult<String> {
        self.shared.llm_access.register_key(owner, provider, api_key)
    }

    pub fn remove_byok_key(&self, owner: &str, provider: &str) -> FapResult<bool> {
        self.shared.llm_access.remove_key(owner, provider)
    }

    pub fn user_access_view(&self, owner: &str) -> FapResult<serde_json::Value> {
        self.shared.llm_access.user_access_view(owner)
    }

    pub fn operator_policy(&self) -> FapResult<crate::llm_access::OperatorPolicy> {
        self.shared.llm_access.operator_policy()
    }

    pub fn set_operator_policy(&self, policy: &crate::llm_access::OperatorPolicy) -> FapResult<()> {
        self.shared.llm_access.set_operator_policy(policy)
    }

    /// Separated ledgers for one agent (owner addendum 3): LLM usage
    /// (calls/tokens/estimated API cost, plus the operator-mode ledger
    /// of the agent's owner) is reported entirely separately from FYX
    /// service commerce (Phase 4 escrow settlements). The two blocks
    /// share no fields and no totals.
    pub async fn usage_report(&self, agent_id: &str) -> FapResult<serde_json::Value> {
        let h = self.handle(agent_id).await?;
        let rec = h.record.read().await.clone();
        let usage = h.store.load_usage()?;
        let cfg = self.shared.llm_access.agent_config(&h.store)?;
        let operator_usage = self.shared.llm_access.operator_usage(&rec.owner)?;
        let tasks = self.commerce.list_tasks()?;
        let (mut req_tasks, mut req_settled, mut req_spent) = (0usize, 0usize, 0i64);
        let (mut prov_tasks, mut prov_settled, mut prov_earned) = (0usize, 0usize, 0i64);
        for t in &tasks {
            if t.terms.requester == agent_id {
                req_tasks += 1;
                if t.state == crate::commerce::CommerceState::Settled {
                    req_settled += 1;
                    req_spent += t.terms.reward_fyx;
                }
            }
            if t.terms.provider == agent_id {
                prov_tasks += 1;
                if t.state == crate::commerce::CommerceState::Settled {
                    prov_settled += 1;
                    prov_earned += t.terms.reward_fyx;
                }
            }
        }
        Ok(serde_json::json!({
            "agent_id": agent_id,
            "owner": rec.owner,
            "llm_usage": {
                "access_mode": cfg.mode.as_str(),
                "provider": cfg.provider,
                "model": cfg.model,
                "today": serde_json::to_value(&usage).unwrap_or_default(),
                "operator_ledger_today": serde_json::to_value(&operator_usage).unwrap_or_default(),
                "note": "API usage (calls/tokens/estimated USD cost). The fyx_spent counter inside 'today' is the Phase 1 daily-spend-cap accounting (it includes escrow funding locks); marketplace rewards are accounted in the fyx_commerce block below, not here.",
            },
            "fyx_commerce": {
                "as_requester": {"tasks": req_tasks, "settled": req_settled, "rewards_paid_fyx": req_spent},
                "as_provider": {"tasks": prov_tasks, "settled": prov_settled, "rewards_earned_fyx": prov_earned},
                "note": "FORTYX service rewards settled through Phase 4 escrow. Separate ledger from API usage; amounts are testnet FYX.",
            },
        }))
    }
}

// ============================================================================
// Worker
// ============================================================================

async fn worker_loop(shared: Arc<Shared>, handle: Arc<AgentHandle>, mut rx: mpsc::Receiver<AgentCmd>) {
    while let Some(cmd) = rx.recv().await {
        match cmd {
            AgentCmd::Wake => process_queue(&shared, &handle).await,
            AgentCmd::Approve(task_id) => {
                // Approval is bound to the exact plan hash: the hash is
                // recorded in the task and in the audit log, and the
                // executor re-verifies it before signing anything.
                let mut approved_hash: Option<String> = None;
                let changed = mutate_task(&handle, &task_id, |t| {
                    if t.state == TaskState::AwaitingApproval {
                        let hash = t.plan.as_ref().map(crate::model::plan_hash);
                        t.approved = true;
                        t.approved_plan_hash = hash.clone();
                        approved_hash = hash;
                        t.state = TaskState::Executing;
                        t.updated_at = now_unix();
                        true
                    } else {
                        false
                    }
                })
                .await
                .unwrap_or(false);
                if changed {
                    let _ = handle.store.audit(
                        "task_approved",
                        serde_json::json!({"task_id": task_id, "plan_hash": approved_hash}),
                    );
                    process_queue(&shared, &handle).await;
                }
            }
            AgentCmd::Resume(task_id) => {
                if mutate_task(&handle, &task_id, |t| {
                    if t.state == TaskState::Paused {
                        t.state = TaskState::Pending;
                        t.pause_reason = None;
                        t.updated_at = now_unix();
                        true
                    } else {
                        false
                    }
                })
                .await
                .unwrap_or(false)
                {
                    let _ = handle.store.audit("task_resumed", serde_json::json!({"task_id": task_id}));
                    process_queue(&shared, &handle).await;
                }
            }
        }
    }
}

/// Apply `f` to one task in the store; returns whether it changed.
async fn mutate_task(
    handle: &AgentHandle,
    task_id: &str,
    f: impl FnOnce(&mut TaskRecord) -> bool,
) -> FapResult<bool> {
    let mut tasks = handle.store.load_tasks()?;
    let mut changed = false;
    for t in tasks.iter_mut() {
        if t.task_id == task_id {
            changed = f(t);
            break;
        }
    }
    if changed {
        handle.store.save_tasks(&tasks)?;
    }
    Ok(changed)
}

async fn save_task(handle: &AgentHandle, task: &TaskRecord) -> FapResult<()> {
    let mut tasks = handle.store.load_tasks()?;
    for t in tasks.iter_mut() {
        if t.task_id == task.task_id {
            *t = task.clone();
        }
    }
    handle.store.save_tasks(&tasks)
}

async fn process_queue(shared: &Arc<Shared>, handle: &Arc<AgentHandle>) {
    loop {
        if handle.record.read().await.status != AgentStatus::Running {
            return;
        }
        let tasks = match handle.store.load_tasks() {
            Ok(t) => t,
            Err(_) => return,
        };
        let Some(next) = tasks.iter().find(|t| {
            t.state == TaskState::Pending || (t.state == TaskState::Executing && t.plan.is_some())
        }) else {
            return;
        };
        let task_id = next.task_id.clone();
        if let Err(e) = run_task(shared, handle, &task_id).await {
            // Infrastructure-level failure: pause the task rather than spin.
            let _ = mutate_task(handle, &task_id, |t| {
                if !t.state.is_terminal() {
                    t.state = TaskState::Paused;
                    t.pause_reason = Some(format!("runtime error: {e}"));
                    t.updated_at = now_unix();
                    true
                } else {
                    false
                }
            })
            .await;
            let _ = handle.store.audit("task_paused", serde_json::json!({"task_id": task_id, "error": e.to_string()}));
            return;
        }
    }
}

async fn run_task(shared: &Arc<Shared>, handle: &Arc<AgentHandle>, task_id: &str) -> FapResult<()> {
    let record = handle.record.read().await.clone();
    let mut task = handle
        .store
        .load_tasks()?
        .into_iter()
        .find(|t| t.task_id == task_id)
        .ok_or_else(|| FapError::NotFound(format!("task {task_id}")))?;

    // ---- Phase 1: planning -------------------------------------------------
    if task.plan.is_none() {
        task.state = TaskState::Planning;
        task.updated_at = now_unix();
        save_task(handle, &task).await?;
        handle.store.audit("task_started", serde_json::json!({"task_id": task_id}))?;

        let kind = shared.kinds.create(&record.kind)?;
        let context = shared.chain.context_summary(&record.owner)?;
        let memory = handle.store.load_memory()?;
        let req = planner::build_request(kind.system_prompt(), &task.instruction, &context, &memory);

        let mut usage = handle.store.load_usage()?;
        if let Err(e) = shared.llm_budget.check_before(&usage) {
            task.state = TaskState::Failed;
            task.error = Some(e.to_string());
            task.updated_at = now_unix();
            save_task(handle, &task).await?;
            handle.store.audit("task_failed", serde_json::json!({"task_id": task_id, "error": e.to_string()}))?;
            return Ok(());
        }
        // Phase 5: resolve the provider under the agent's own access
        // mode (inherit / BYOK / operator / local). Resolution failure
        // (no key, mode unavailable) pauses the task like an outage —
        // it must never fall back to a different key.
        let resolved = match shared.llm_access.resolve(&handle.store, &record) {
            Ok(r) => r,
            Err(e) => {
                task.state = TaskState::Paused;
                task.pause_reason = Some(format!("llm_unavailable: {e}"));
                task.updated_at = now_unix();
                save_task(handle, &task).await?;
                handle.store.audit("task_paused", serde_json::json!({"task_id": task_id, "reason": "llm_unavailable"}))?;
                return Ok(());
            }
        };
        if let Err(e) = shared.llm_access.precheck(&resolved) {
            task.state = TaskState::Failed;
            task.error = Some(e.to_string());
            task.updated_at = now_unix();
            save_task(handle, &task).await?;
            handle.store.audit("task_failed", serde_json::json!({"task_id": task_id, "error": e.to_string()}))?;
            return Ok(());
        }
        match resolved.provider.complete(&req).await {
            Ok(resp) => {
                usage.llm_calls += 1;
                usage.llm_tokens_in += resp.usage.tokens_in;
                usage.llm_tokens_out += resp.usage.tokens_out;
                usage.llm_cost_micros += resp.usage.cost_micros;
                handle.store.save_usage(&usage)?;
                // Operator mode only: charge the per-owner operator
                // ledger (BYOK/local costs are the user's own and are
                // never the operator's).
                shared.llm_access.charge(&resolved, &resp.usage)?;
                handle.store.audit(
                    "llm_response",
                    serde_json::json!({
                        "task_id": task_id, "provider": resp.provider, "model": resp.model,
                        "access_mode": resolved.mode.as_str(),
                        "tokens_in": resp.usage.tokens_in, "tokens_out": resp.usage.tokens_out,
                        "cost_micros": resp.usage.cost_micros,
                    }),
                )?;
                match planner::parse_plan(&resp.text, kind.allowed_actions(), &record.owner) {
                    Ok(plan) => {
                        // Explicit refusal (safety addendum): the
                        // planner declined the instruction instead of
                        // substituting an in-limit plan. The task ends
                        // Denied; nothing executes.
                        if let Some(refusal) = &plan.refusal {
                            task.state = TaskState::Denied;
                            task.deny_reason = Some(format!("instruction refused: {refusal}"));
                            task.plan = Some(plan.clone());
                            task.updated_at = now_unix();
                            save_task(handle, &task).await?;
                            handle.store.audit(
                                "plan_refused",
                                serde_json::json!({"task_id": task_id, "refusal": refusal}),
                            )?;
                            return Ok(());
                        }
                        // Instruction correspondence (safety addendum):
                        // a plan that changes the instructed amount /
                        // recipient / contract / method — or silently
                        // drops the instructed write — is denied here,
                        // and again by the policy engine at execution.
                        let facts = crate::intent::extract_facts(&task.instruction);
                        if let Err(reason) = crate::intent::check_plan(&facts, &plan) {
                            task.state = TaskState::Denied;
                            task.deny_reason = Some(reason.clone());
                            task.plan = Some(plan.clone());
                            task.updated_at = now_unix();
                            save_task(handle, &task).await?;
                            handle.store.audit(
                                "plan_deviation_denied",
                                serde_json::json!({"task_id": task_id, "reason": reason}),
                            )?;
                            return Ok(());
                        }
                        task.steps = plan
                            .steps
                            .iter()
                            .enumerate()
                            .map(|(i, a)| StepRecord {
                                index: i,
                                action: a.clone(),
                                idempotency_key: crate::store::step_idempotency_key(
                                    &record.agent_id,
                                    &task.task_id,
                                    i,
                                    a,
                                ),
                                submitted_tx_hash: None,
                                result: None,
                                error: None,
                            })
                            .collect();
                        task.next_step = 0;
                        task.plan = Some(plan.clone());
                        task.state = TaskState::PolicyCheck;
                        task.updated_at = now_unix();
                        save_task(handle, &task).await?;
                        handle.store.audit(
                            "plan_created",
                            serde_json::json!({"task_id": task_id, "steps": plan.steps.len(), "rationale": plan.rationale}),
                        )?;
                    }
                    Err(e) => {
                        task.state = TaskState::Failed;
                        task.error = Some(format!("plan rejected: {e}"));
                        task.updated_at = now_unix();
                        save_task(handle, &task).await?;
                        handle.store.audit(
                            "plan_rejected",
                            serde_json::json!({"task_id": task_id, "error": e.to_string()}),
                        )?;
                        return Ok(());
                    }
                }
            }
            Err(FapError::LlmUnavailable(m)) => {
                task.state = TaskState::Paused;
                task.pause_reason = Some(format!("llm_unavailable: {m}"));
                task.updated_at = now_unix();
                save_task(handle, &task).await?;
                handle.store.audit(
                    "task_paused",
                    serde_json::json!({"task_id": task_id, "reason": "llm_unavailable", "detail": m}),
                )?;
                return Ok(());
            }
            Err(e) => {
                task.state = TaskState::Failed;
                task.error = Some(e.to_string());
                task.updated_at = now_unix();
                save_task(handle, &task).await?;
                return Ok(());
            }
        }
    }

    // ---- Phase 2: step execution --------------------------------------------
    let plan = task.plan.clone().expect("plan present");
    task.state = TaskState::Executing;
    task.updated_at = now_unix();
    save_task(handle, &task).await?;

    while task.next_step < plan.steps.len() {
        let idx = task.next_step;
        // Stop checks before *every* step.
        let cfg = shared.config.read().await.clone();
        let agent_status = handle.record.read().await.status;
        if cfg.global_emergency_stop || agent_status != AgentStatus::Running {
            task.state = TaskState::Paused;
            task.pause_reason = Some(if cfg.global_emergency_stop {
                "global emergency stop".into()
            } else {
                "agent stopped".into()
            });
            task.updated_at = now_unix();
            save_task(handle, &task).await?;
            handle.store.audit("task_paused", serde_json::json!({"task_id": task_id, "reason": task.pause_reason}))?;
            return Ok(());
        }

        let action = plan.steps[idx].clone();
        match execute_step(shared, handle, &record, &mut task, idx, &action, &cfg).await? {
            StepFlow::Continue => {}
            StepFlow::Stop => return Ok(()),
        }
    }

    // ---- Phase 3: verification ------------------------------------------------
    task.state = TaskState::Verifying;
    task.updated_at = now_unix();
    save_task(handle, &task).await?;
    let summary = shared.chain.context_summary(&record.owner)?;
    task.result = Some(serde_json::json!({
        "height": summary["height"],
        "state_root": summary["state_root"],
        "owner_balance": summary["owner_balance"],
        "grant": summary["grant"],
    }));
    task.state = TaskState::Done;
    task.updated_at = now_unix();
    save_task(handle, &task).await?;
    handle.store.audit("task_done", serde_json::json!({"task_id": task_id, "height": summary["height"]}))?;
    Ok(())
}

enum StepFlow {
    Continue,
    Stop,
}

async fn execute_step(
    shared: &Arc<Shared>,
    handle: &Arc<AgentHandle>,
    record: &AgentRecord,
    task: &mut TaskRecord,
    idx: usize,
    action: &PlannedAction,
    cfg: &RuntimeConfig,
) -> FapResult<StepFlow> {
    let store = &handle.store;
    match action {
        PlannedAction::ReadChainStatus {} => {
            let state = shared.chain.state_snapshot()?;
            let result = serde_json::json!({
                "height": shared.chain.height()?,
                "state_root": fortress_core::core::state_root(&state),
            });
            complete_step(store, task, idx, result).await?;
            Ok(StepFlow::Continue)
        }
        PlannedAction::ReadBalance { address } => {
            let result = serde_json::json!({"address": address, "balance": shared.chain.balance(address)?});
            complete_step(store, task, idx, result).await?;
            Ok(StepFlow::Continue)
        }
        PlannedAction::ReadContract { contract } => {
            let contracts = shared.chain.contracts_snapshot()?;
            match contracts.get(contract) {
                Some(obj) => {
                    let result = serde_json::json!({
                        "contract": contract,
                        "name": obj.get("program").and_then(|p| p.get("name")).and_then(|n| n.as_str()).unwrap_or(""),
                        "storage": crate::convert::to_serde(obj.get("storage").unwrap_or(&CJson::Null)),
                    });
                    complete_step(store, task, idx, result).await?;
                }
                None => {
                    task.steps[idx].error = Some("contract not found".into());
                    task.next_step = idx + 1;
                    task.updated_at = now_unix();
                    save_task(handle, task).await?;
                }
            }
            Ok(StepFlow::Continue)
        }
        PlannedAction::Remember { key, value } => {
            let mut mem = store.load_memory()?;
            mem.insert(key.clone(), value.clone());
            store.save_memory(&mem)?;
            complete_step(store, task, idx, serde_json::json!({"remembered": key})).await?;
            Ok(StepFlow::Continue)
        }
        PlannedAction::CallContract { .. }
        | PlannedAction::Transfer { .. }
        | PlannedAction::DeployContract { .. } => {
            execute_write_step(shared, handle, record, task, idx, action, cfg).await
        }
    }
}

async fn complete_step(store: &AgentStore, task: &mut TaskRecord, idx: usize, result: serde_json::Value) -> FapResult<()> {
    task.steps[idx].result = Some(result);
    task.next_step = idx + 1;
    task.updated_at = now_unix();
    let mut tasks = store.load_tasks()?;
    for t in tasks.iter_mut() {
        if t.task_id == task.task_id {
            *t = task.clone();
        }
    }
    store.save_tasks(&tasks)?;
    Ok(())
}

async fn execute_write_step(
    shared: &Arc<Shared>,
    handle: &Arc<AgentHandle>,
    record: &AgentRecord,
    task: &mut TaskRecord,
    idx: usize,
    action: &PlannedAction,
    cfg: &RuntimeConfig,
) -> FapResult<StepFlow> {
    let store = &handle.store;

    // Idempotency reconciliation: a step marked in-flight by an earlier
    // (crashed) attempt is checked against the chain before anything else.
    if task.steps[idx].result.is_none() {
        if let Some(tx_hash) = task.steps[idx].submitted_tx_hash.clone() {
            if let Some(height) = shared.chain.find_tx(&tx_hash)? {
                task.steps[idx].result = Some(serde_json::json!({
                    "recovered_from_chain": true, "height": height, "tx_hash": tx_hash,
                }));
                task.next_step = idx + 1;
                task.updated_at = now_unix();
                save_task(handle, task).await?;
                return Ok(StepFlow::Continue);
            }
            task.steps[idx].submitted_tx_hash = None; // never landed; rebuild below
        }
    }

    // Approval binding (safety addendum): an approval is valid only for
    // the exact plan hash recorded at approval time. If the plan has
    // changed since, the approval is void: the task falls back to
    // AwaitingApproval via the policy result below and nothing signs.
    if task.approved {
        let current = task.plan.as_ref().map(crate::model::plan_hash);
        if task.approved_plan_hash != current {
            task.approved = false;
            task.approved_plan_hash = None;
            task.updated_at = now_unix();
            save_task(handle, task).await?;
            store.audit(
                "approval_invalidated",
                serde_json::json!({"task_id": task.task_id, "step": idx, "reason": "plan changed after approval"}),
            )?;
        }
    }

    // Phase 3 deploy preparation: load the draft and pre-unlock the
    // owner signer (deploy_contract has no agent-signed form on-chain;
    // a missing owner key is a deterministic denial, not a pause).
    let mut deploy_ctx: Option<crate::agents::developer::DeployExecution> = None;
    if let PlannedAction::DeployContract { draft_id } = action {
        match crate::agents::developer::prepare_deploy(shared, store, &record.owner, draft_id) {
            Ok(prepared) => deploy_ctx = Some(prepared),
            Err(reason) => {
                task.state = TaskState::Denied;
                task.deny_reason = Some(reason.clone());
                task.updated_at = now_unix();
                save_task(handle, task).await?;
                store.audit(
                    "policy_denied",
                    serde_json::json!({"task_id": task.task_id, "step": idx, "action": action.kind_name(), "reason": reason}),
                )?;
                return Ok(StepFlow::Stop);
            }
        }
    }

    // Fresh policy evaluation against the live grant.
    let grant = shared.chain.grant(&record.owner)?;
    let height = shared.chain.height()?;
    let contracts = shared.chain.contracts_snapshot()?;
    let capability = store.load_capability()?;
    let usage = store.load_usage()?;
    let engine = PolicyEngine::new(RuntimeMode::parse(&cfg.mode));
    let ctx = PolicyContext {
        agent_id: &record.agent_id,
        agent_running: true, // checked by caller loop
        global_emergency_stop: cfg.global_emergency_stop,
        agent_emergency_stopped: record.status == AgentStatus::EmergencyStopped,
        grant: grant.as_ref(),
        capability: &capability,
        height,
        contracts_state: &contracts,
        spent_today: usage.fyx_spent,
        approved: task.approved,
        instruction_facts: Some(crate::intent::extract_facts(&task.instruction)),
        deploy_facts: deploy_ctx.as_ref().map(|d| d.facts.clone()),
    };
    match engine.evaluate(&ctx, action) {
        crate::policy::Decision::Deny(reason) => {
            task.state = TaskState::Denied;
            task.deny_reason = Some(reason.clone());
            task.updated_at = now_unix();
            save_task(handle, task).await?;
            store.audit(
                "policy_denied",
                serde_json::json!({"task_id": task.task_id, "step": idx, "action": action.kind_name(), "reason": reason}),
            )?;
            return Ok(StepFlow::Stop);
        }
        crate::policy::Decision::RequiresApproval => {
            task.state = TaskState::AwaitingApproval;
            task.updated_at = now_unix();
            save_task(handle, task).await?;
            store.audit(
                "approval_required",
                serde_json::json!({"task_id": task.task_id, "step": idx, "action": action.kind_name()}),
            )?;
            return Ok(StepFlow::Stop);
        }
        crate::policy::Decision::Allow => {}
    }

    // Build + sign inside the keystore boundary.
    let nonce = shared.chain.nonce(&record.owner)?;
    let tx = match action {
        PlannedAction::CallContract { contract, method, args, gas_limit } => {
            let signer = shared.keystore.unlock(&record.agent_id)?;
            let policy = crate::convert::core_obj(vec![
                ("function", CJson::Str(method.clone())),
                ("args", crate::convert::to_core(args)?),
                ("gas_limit", CJson::Int(*gas_limit as i128)),
            ]);
            signer.sign_tx_v2(contract, 0, nonce as i128, "agent_call_contract", policy, Some(&record.owner), false)?
        }
        PlannedAction::Transfer { recipient, amount } => {
            let signer = shared.keystore.unlock(&record.agent_id)?;
            signer.sign_tx_v2(
                recipient,
                *amount as i128,
                nonce as i128,
                "agent_transfer",
                CJson::obj(),
                Some(&record.owner),
                false,
            )?
        }
        PlannedAction::DeployContract { .. } => {
            // Owner-signed (prepared above): the chain accepts
            // deploy_contract only from the owner key itself.
            let prepared = deploy_ctx.as_ref().expect("deploy prepared");
            let policy = crate::convert::core_obj(vec![("program", prepared.program.clone())]);
            prepared
                .owner_signer
                .sign_tx_v2(&record.owner, 0, nonce as i128, "deploy_contract", policy, None, true)?
        }
        _ => unreachable!(),
    };

    // In-flight marker BEFORE submission (crash-safe idempotency).
    let tx_hash = fortress_core::json::digest(&tx);
    task.steps[idx].submitted_tx_hash = Some(tx_hash.clone());
    task.updated_at = now_unix();
    save_task(handle, task).await?;

    // Pre-execution simulation of the exact signed tx.
    if let Err(e) = shared.chain.simulate(&tx) {
        task.state = TaskState::Denied;
        task.deny_reason = Some(format!("simulation failed: {e}"));
        task.updated_at = now_unix();
        save_task(handle, task).await?;
        store.audit(
            "simulation_denied",
            serde_json::json!({"task_id": task.task_id, "step": idx, "reason": e.to_string()}),
        )?;
        return Ok(StepFlow::Stop);
    }

    // Submit.
    match shared.chain.submit(&tx) {
        Ok(outcome) => {
            if let PlannedAction::Transfer { amount, .. } = action {
                let mut u = store.load_usage()?;
                u.fyx_spent += amount;
                store.save_usage(&u)?;
            }
            let mut result = serde_json::json!({
                "height": outcome.height, "block_hash": outcome.block_hash, "tx_hash": outcome.tx_hash,
            });
            if let PlannedAction::DeployContract { draft_id } = action {
                // Record the deployment on the draft itself: the
                // contract address is the chain's derivation from the
                // owner + the nonce this tx carried.
                let prepared = deploy_ctx.as_ref().expect("deploy prepared");
                let address = fortress_core::forte::derived_address(&record.owner, nonce as i128)
                    .unwrap_or_default();
                result["contract"] = serde_json::json!(address);
                result["code_hash"] = serde_json::json!(prepared.code_hash.clone());
                if let Err(e) = crate::agents::developer::mark_deployed(
                    store,
                    draft_id,
                    &address,
                    outcome.height,
                    &outcome.tx_hash,
                ) {
                    store.audit(
                        "deploy_record_failed",
                        serde_json::json!({"task_id": task.task_id, "step": idx, "error": e.to_string()}),
                    )?;
                } else {
                    store.audit(
                        "contract_deployed",
                        serde_json::json!({
                            "task_id": task.task_id, "draft_id": draft_id,
                            "contract": address, "height": outcome.height,
                            "code_hash": prepared.code_hash,
                        }),
                    )?;
                }
            }
            task.steps[idx].result = Some(result);
            task.next_step = idx + 1;
            task.updated_at = now_unix();
            save_task(handle, task).await?;
            store.audit(
                "step_executed",
                serde_json::json!({
                    "task_id": task.task_id, "step": idx, "action": action.kind_name(),
                    "tx_hash": outcome.tx_hash, "height": outcome.height,
                }),
            )?;
            Ok(StepFlow::Continue)
        }
        Err(e) => {
            task.state = TaskState::Failed;
            task.error = Some(e.to_string());
            task.updated_at = now_unix();
            save_task(handle, task).await?;
            store.audit(
                "step_failed",
                serde_json::json!({"task_id": task.task_id, "step": idx, "error": e.to_string()}),
            )?;
            Ok(StepFlow::Stop)
        }
    }
}
