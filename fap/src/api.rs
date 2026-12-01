//! HTTP API for the dashboard's AI-agent screen (and operators).
//!
//! Bound to 127.0.0.1 only — the same trust model as the existing dashboard
//! (tailnet/loopback membership is the barrier; the chain dashboard itself
//! documents this). Endpoints expose *runtime* state; the on-chain grant
//! truth remains the chain dashboard's `/api/agents`.
//!
//! Nothing here returns private keys or LLM credentials. Fields that are
//! not implemented in Phase 1 are reported as such, never faked.

use crate::error::{FapError, FapResult};
use crate::model::AgentMessageKind;
use crate::policy::RuntimeMode;
use crate::runtime::Runtime;
use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    routing::{get, post},
    Json, Router,
};
use serde::Deserialize;
use std::sync::Arc;

pub struct ApiState {
    pub runtime: Arc<Runtime>,
}

fn err(e: FapError) -> (StatusCode, Json<serde_json::Value>) {
    let code = match &e {
        FapError::NotFound(_) => StatusCode::NOT_FOUND,
        FapError::NotEnabled(_) => StatusCode::NOT_IMPLEMENTED,
        FapError::Denied(_) | FapError::EmergencyStopped => StatusCode::FORBIDDEN,
        FapError::Invalid(_) => StatusCode::BAD_REQUEST,
        _ => StatusCode::INTERNAL_SERVER_ERROR,
    };
    (code, Json(serde_json::json!({"error": e.to_string()})))
}

pub fn router(runtime: Arc<Runtime>) -> Router {
    let state = Arc::new(ApiState { runtime });
    Router::new()
        .route("/api/fap/status", get(status))
        .route("/api/fap/mode", post(set_mode))
        .route("/api/fap/provider", post(set_provider))
        .route("/api/fap/emergency-stop", post(global_emergency))
        .route("/api/fap/agents", get(list_agents).post(create_agent))
        .route("/api/fap/agents/{id}", get(get_agent))
        .route("/api/fap/agents/{id}/start", post(start_agent))
        .route("/api/fap/agents/{id}/stop", post(stop_agent))
        .route("/api/fap/agents/{id}/emergency-stop", post(emergency_agent))
        .route("/api/fap/agents/{id}/capability", get(get_capability))
        .route("/api/fap/agents/{id}/capability/daily-cap", post(set_daily_cap))
        .route("/api/fap/agents/{id}/capability/revoke-local", post(set_revocation))
        .route("/api/fap/agents/{id}/tasks", get(list_tasks).post(submit_task))
        .route("/api/fap/agents/{id}/tasks/{task_id}", get(get_task))
        .route("/api/fap/agents/{id}/tasks/{task_id}/approve", post(approve_task))
        .route("/api/fap/agents/{id}/tasks/{task_id}/resume", post(resume_task))
        .route("/api/fap/agents/{id}/audit", get(get_audit))
        .route("/api/fap/agents/{id}/messages", post(send_message))
        // Phase 2: chat interface + specialist endpoints.
        .route("/api/fap/agents/{id}/chat", post(chat_submit))
        .route("/api/fap/agents/{id}/chat/{task_id}", get(chat_poll))
        .route("/api/fap/agents/{id}/wallet-analysis", get(wallet_analysis))
        .route("/api/fap/agents/{id}/coordinate", post(coordinate))
        .route("/api/fap/agents/{id}/develop", post(develop))
        .route("/api/fap/agents/{id}/drafts", get(list_drafts))
        .route("/api/fap/agents/{id}/drafts/{draft_id}", get(get_draft))
        .route("/api/fap/agents/{id}/drafts/{draft_id}/deploy", post(deploy_draft))
        .route("/api/fap/agents/{id}/drafts/{draft_id}/verify", get(verify_draft))
        .route("/api/fap/security/screen/{contract}", get(security_screen))
        .route("/api/fap/network/snapshot", get(network_snapshot))
        // Phase 4: agent economy (service tasks, escrow, ratings).
        .route("/api/fap/commerce/tasks", get(list_commerce).post(create_offer))
        .route("/api/fap/commerce/tasks/{id}", get(get_commerce))
        .route("/api/fap/commerce/tasks/{id}/accept", post(commerce_accept))
        .route("/api/fap/commerce/tasks/{id}/decline", post(commerce_decline))
        .route("/api/fap/commerce/tasks/{id}/submit", post(commerce_submit))
        .route("/api/fap/commerce/tasks/{id}/accept-completion", post(commerce_accept_completion))
        .route("/api/fap/commerce/tasks/{id}/reject-completion", post(commerce_reject_completion))
        .route("/api/fap/commerce/tasks/{id}/abort", post(commerce_abort))
        .route("/api/fap/commerce/tasks/{id}/rate", post(commerce_rate))
        .route("/api/fap/commerce/sweep-expired", post(commerce_sweep))
        .route("/api/fap/agents/{id}/trust", get(get_trust))
        .route("/api/fap/agents/{id}/inbox", get(get_inbox))
        // Phase 5: marketplace (catalogue over the Phase 4 economy).
        .route("/api/fap/marketplace/listings", get(search_listings).post(publish_listing))
        .route("/api/fap/marketplace/listings/{id}", get(get_listing))
        .route("/api/fap/marketplace/listings/{id}/unlist", post(unlist_listing))
        .route("/api/fap/marketplace/listings/{id}/remove", post(remove_listing))
        .route("/api/fap/marketplace/listings/{id}/order", post(order_listing))
        .route("/api/fap/agents/{id}/listings", get(agent_listings))
        // Phase 5: LLM access modes (BYOK / operator / local / inherit).
        .route("/api/fap/agents/{id}/llm-config", get(get_llm_config).post(set_llm_config))
        .route("/api/fap/agents/{id}/usage-report", get(usage_report))
        .route("/api/fap/users/{owner}/llm-key", post(register_byok_key))
        .route("/api/fap/users/{owner}/llm-key/remove", post(remove_byok_key))
        .route("/api/fap/users/{owner}/llm-access", get(user_access))
        .route("/api/fap/operator/policy", get(get_operator_policy).post(set_operator_policy))
        .with_state(state)
}

async fn status(State(s): State<Arc<ApiState>>) -> Json<serde_json::Value> {
    let cfg = s.runtime.config().await;
    let agents = s.runtime.list_agents().await;
    let mut summaries = vec![];
    for a in &agents {
        if let Ok(sum) = s.runtime.agent_summary(&a.agent_id).await {
            summaries.push(sum);
        }
    }
    let commerce_tasks = s.runtime.commerce_list().await.unwrap_or_default();
    let settled = commerce_tasks.iter().filter(|t| t.state == crate::commerce::CommerceState::Settled).count();
    let listings = s.runtime.marketplace_search(&crate::marketplace::ListingSearch::default()).unwrap_or_default();
    Json(serde_json::json!({
        "service": "fortress-fap",
        "phase": 5,
        "mode": cfg.mode,
        "global_emergency_stop": cfg.global_emergency_stop,
        "llm_provider": cfg.llm_provider,
        "llm_providers_available": s.runtime.providers_available(),
        "agents": summaries,
        "specialists": "wallet analysis / security screening / network monitoring / coordinator delegation (Phase 2) / developer: FORTE generate-compile-test-audit-deploy pipeline (Phase 3)",
        "chat": "enabled: POST /api/fap/agents/{id}/chat (instructions only; never an approval)",
        "developer": "POST /api/fap/agents/{id}/develop -> draft; drafts deploy only via an approved task (POST /drafts/{draft_id}/deploy then task approval)",
        "a2a": "signed message bus: every envelope is signed by the sender's key, verified against the registered key + on-chain grant identity, persisted to the recipient inbox, replay-protected",
        "payments": "enabled on the isolated testnet only (Phase 4): service tasks with FYX escrow — offer/accept/fund/submit/verify/release or refund; resident network not connected",
        "commerce": {"tasks": commerce_tasks.len(), "settled": settled},
        "marketplace": {"published_listings": listings.len(), "note": "agents publish services with FYX prices; ordering a listing creates a Phase 4 commerce task (escrow settlement); search filters by capability, price and trust score"},
        "llm_access": "per-agent access modes: inherit (daemon default) / byok (user's own key, encrypted per-owner vault, fully isolated) / operator (operator key under a per-owner daily budget, fail-closed at the cap) / local (Ollama, no external API). Default posture: byok or local; operator cost is bounded by per-user caps. API usage and FYX rewards are separate ledgers (GET /api/fap/agents/{id}/usage-report)",
        "sdk": "fap-sdk crate (sdk/): external developers build agents against this HTTP API; the bundled sample service agent registers, publishes, accepts, works and settles using only the SDK",
        "chain_client": "local in-process testnet; resident network not connected",
    }))
}

#[derive(Deserialize)]
struct ModeReq {
    mode: String,
}

async fn set_mode(State(s): State<Arc<ApiState>>, Json(req): Json<ModeReq>) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let mode = RuntimeMode::parse(&req.mode);
    if req.mode != mode.as_str() {
        return Err(err(FapError::Invalid(format!("unknown mode: {}", req.mode))));
    }
    let cfg = s.runtime.set_mode(mode).await.map_err(err)?;
    Ok(Json(serde_json::json!({"mode": cfg.mode})))
}

#[derive(Deserialize)]
struct ProviderReq {
    provider: String,
}

async fn set_provider(State(s): State<Arc<ApiState>>, Json(req): Json<ProviderReq>) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let cfg = s.runtime.switch_provider(&req.provider).await.map_err(err)?;
    Ok(Json(serde_json::json!({"llm_provider": cfg.llm_provider})))
}

#[derive(Deserialize)]
struct EmergencyReq {
    on: bool,
}

async fn global_emergency(State(s): State<Arc<ApiState>>, Json(req): Json<EmergencyReq>) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let cfg = s.runtime.set_global_emergency_stop(req.on).await.map_err(err)?;
    Ok(Json(serde_json::json!({"global_emergency_stop": cfg.global_emergency_stop})))
}

async fn list_agents(State(s): State<Arc<ApiState>>) -> Json<serde_json::Value> {
    let agents = s.runtime.list_agents().await;
    let mut items = vec![];
    for a in &agents {
        if let Ok(sum) = s.runtime.agent_summary(&a.agent_id).await {
            items.push(sum);
        }
    }
    Json(serde_json::json!({"items": items, "count": items.len()}))
}

#[derive(Deserialize)]
struct CreateAgentReq {
    owner: String,
    #[serde(default = "default_kind")]
    kind: String,
    #[serde(default)]
    label: String,
    #[serde(default = "default_alg")]
    algorithm: String,
}

fn default_kind() -> String {
    "generic".into()
}
fn default_alg() -> String {
    "ML-DSA-65".into()
}

async fn create_agent(State(s): State<Arc<ApiState>>, Json(req): Json<CreateAgentReq>) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let rec = s
        .runtime
        .create_agent(&req.owner, &req.kind, &req.label, &req.algorithm)
        .await
        .map_err(err)?;
    Ok(Json(serde_json::to_value(&rec).unwrap_or_default()))
}

async fn get_agent(State(s): State<Arc<ApiState>>, Path(id): Path<String>) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let sum = s.runtime.agent_summary(&id).await.map_err(err)?;
    Ok(Json(sum))
}

async fn start_agent(State(s): State<Arc<ApiState>>, Path(id): Path<String>) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let rec = s.runtime.start_agent(&id).await.map_err(err)?;
    Ok(Json(serde_json::to_value(&rec).unwrap_or_default()))
}

async fn stop_agent(State(s): State<Arc<ApiState>>, Path(id): Path<String>) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let rec = s.runtime.stop_agent(&id).await.map_err(err)?;
    Ok(Json(serde_json::to_value(&rec).unwrap_or_default()))
}

async fn emergency_agent(State(s): State<Arc<ApiState>>, Path(id): Path<String>) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let rec = s.runtime.emergency_stop_agent(&id).await.map_err(err)?;
    Ok(Json(serde_json::to_value(&rec).unwrap_or_default()))
}

async fn get_capability(State(s): State<Arc<ApiState>>, Path(id): Path<String>) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    Ok(Json(s.runtime.capability_view(&id).await.map_err(err)?))
}

#[derive(Deserialize)]
struct DailyCapReq {
    daily_spend_cap: Option<i64>,
}

async fn set_daily_cap(State(s): State<Arc<ApiState>>, Path(id): Path<String>, Json(req): Json<DailyCapReq>) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let cap = s.runtime.set_daily_cap(&id, req.daily_spend_cap).await.map_err(err)?;
    Ok(Json(serde_json::to_value(&cap).unwrap_or_default()))
}

#[derive(Deserialize)]
struct RevokeReq {
    revoked: bool,
}

async fn set_revocation(State(s): State<Arc<ApiState>>, Path(id): Path<String>, Json(req): Json<RevokeReq>) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let cap = s.runtime.set_local_revocation(&id, req.revoked).await.map_err(err)?;
    Ok(Json(serde_json::to_value(&cap).unwrap_or_default()))
}

async fn list_tasks(State(s): State<Arc<ApiState>>, Path(id): Path<String>) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let tasks = s.runtime.list_tasks(&id).await.map_err(err)?;
    Ok(Json(serde_json::json!({"items": tasks, "count": tasks.len()})))
}

#[derive(Deserialize)]
struct SubmitTaskReq {
    instruction: String,
    #[serde(default)]
    idempotency_key: Option<String>,
}

async fn submit_task(State(s): State<Arc<ApiState>>, Path(id): Path<String>, Json(req): Json<SubmitTaskReq>) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let task = s.runtime.submit_task(&id, &req.instruction, req.idempotency_key).await.map_err(err)?;
    Ok(Json(serde_json::to_value(&task).unwrap_or_default()))
}

async fn get_task(State(s): State<Arc<ApiState>>, Path((id, task_id)): Path<(String, String)>) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let task = s.runtime.get_task(&id, &task_id).await.map_err(err)?;
    Ok(Json(serde_json::to_value(&task).unwrap_or_default()))
}

async fn approve_task(State(s): State<Arc<ApiState>>, Path((id, task_id)): Path<(String, String)>) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let task = s.runtime.approve_task(&id, &task_id).await.map_err(err)?;
    Ok(Json(serde_json::to_value(&task).unwrap_or_default()))
}

async fn resume_task(State(s): State<Arc<ApiState>>, Path((id, task_id)): Path<(String, String)>) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let task = s.runtime.resume_task(&id, &task_id).await.map_err(err)?;
    Ok(Json(serde_json::to_value(&task).unwrap_or_default()))
}

#[derive(Deserialize)]
struct AuditQuery {
    #[serde(default = "default_limit")]
    limit: usize,
}

fn default_limit() -> usize {
    100
}

async fn get_audit(State(s): State<Arc<ApiState>>, Path(id): Path<String>, Query(q): Query<AuditQuery>) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let entries = s.runtime.audit(&id, q.limit).await.map_err(err)?;
    Ok(Json(serde_json::json!({"items": entries, "count": entries.len()})))
}

#[derive(Deserialize)]
struct MessageReq {
    to: String,
    #[serde(default = "default_msg_kind")]
    kind: String,
    #[serde(default)]
    payload: serde_json::Value,
}

fn default_msg_kind() -> String {
    "info".into()
}

async fn send_message(State(s): State<Arc<ApiState>>, Path(id): Path<String>, Json(req): Json<MessageReq>) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let kind = match req.kind.as_str() {
        "task_request" => AgentMessageKind::TaskRequest,
        "task_result" => AgentMessageKind::TaskResult,
        _ => AgentMessageKind::Info,
    };
    let msg = s.runtime.send_message(&id, &req.to, kind, req.payload).await.map_err(err)?;
    Ok(Json(serde_json::to_value(&msg).unwrap_or_default()))
}

// -- Phase 2: chat + specialists ---------------------------------------------

#[derive(Deserialize)]
struct ChatReq {
    message: String,
    #[serde(default)]
    idempotency_key: Option<String>,
}

/// Submit a natural-language instruction. The message is *data*: it goes
/// through the standard pipeline and is never an approval.
async fn chat_submit(State(s): State<Arc<ApiState>>, Path(id): Path<String>, Json(req): Json<ChatReq>) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    if req.message.trim().is_empty() {
        return Err(err(FapError::Invalid("chat message must not be empty".into())));
    }
    let task = s.runtime.submit_task(&id, &req.message, req.idempotency_key).await.map_err(err)?;
    let reply = crate::chat::render_reply(&task);
    Ok(Json(serde_json::to_value(&reply).unwrap_or_default()))
}

async fn chat_poll(State(s): State<Arc<ApiState>>, Path((id, task_id)): Path<(String, String)>) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let task = s.runtime.get_task(&id, &task_id).await.map_err(err)?;
    let reply = crate::chat::render_reply(&task);
    Ok(Json(serde_json::to_value(&reply).unwrap_or_default()))
}

#[derive(Deserialize)]
struct WalletQuery {
    /// Address to analyse; defaults to the agent's owner.
    #[serde(default)]
    address: Option<String>,
    #[serde(default = "default_history_limit")]
    limit: usize,
}

fn default_history_limit() -> usize {
    50
}

async fn wallet_analysis(State(s): State<Arc<ApiState>>, Path(id): Path<String>, Query(q): Query<WalletQuery>) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let rec = s.runtime.get_agent(&id).await.map_err(err)?;
    let address = q.address.unwrap_or(rec.owner.clone());
    let analysis = crate::agents::wallet::analyze_wallet(s.runtime.chain().as_ref(), &address, q.limit).map_err(err)?;
    Ok(Json(serde_json::to_value(&analysis).unwrap_or_default()))
}

#[derive(Deserialize)]
struct CoordinateReq {
    instruction: String,
}

async fn coordinate(State(s): State<Arc<ApiState>>, Path(id): Path<String>, Json(req): Json<CoordinateReq>) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let coordinator = crate::agents::coordinator::Coordinator::new(s.runtime.clone());
    let report = coordinator
        .dispatch(&id, &req.instruction, std::time::Duration::from_secs(120))
        .await
        .map_err(err)?;
    Ok(Json(serde_json::to_value(&report).unwrap_or_default()))
}

// -- Phase 3: developer pipeline -------------------------------------------

#[derive(Deserialize)]
struct DevelopReq {
    spec: String,
    #[serde(default)]
    max_attempts: Option<usize>,
}

/// Run the FORTE AI pipeline for a developer-kind agent. Returns the
/// persisted draft (compiled + tested + audited, or the stage at which
/// verification failed). Development never deploys anything.
async fn develop(State(s): State<Arc<ApiState>>, Path(id): Path<String>, Json(req): Json<DevelopReq>) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let draft = s
        .runtime
        .develop_contract(&id, &req.spec, req.max_attempts.unwrap_or(crate::agents::developer::DEFAULT_MAX_ATTEMPTS))
        .await
        .map_err(err)?;
    Ok(Json(serde_json::to_value(&draft).unwrap_or_default()))
}

async fn list_drafts(State(s): State<Arc<ApiState>>, Path(id): Path<String>) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let drafts = s.runtime.list_drafts(&id).await.map_err(err)?;
    Ok(Json(serde_json::to_value(&drafts).unwrap_or_default()))
}

async fn get_draft(State(s): State<Arc<ApiState>>, Path((id, draft_id)): Path<(String, String)>) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let draft = s.runtime.get_draft(&id, &draft_id).await.map_err(err)?;
    Ok(Json(serde_json::to_value(&draft).unwrap_or_default()))
}

/// Create the deploy task for an audited draft. The task still needs a
/// human approval (bound to the plan hash) before anything executes.
async fn deploy_draft(State(s): State<Arc<ApiState>>, Path((id, draft_id)): Path<(String, String)>) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let task = s.runtime.submit_deploy_task(&id, &draft_id).await.map_err(err)?;
    Ok(Json(serde_json::to_value(&task).unwrap_or_default()))
}

async fn verify_draft(State(s): State<Arc<ApiState>>, Path((id, draft_id)): Path<(String, String)>) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let v = s.runtime.verify_deployment(&id, &draft_id).await.map_err(err)?;
    Ok(Json(serde_json::to_value(&v).unwrap_or_default()))
}

async fn security_screen(State(s): State<Arc<ApiState>>, Path(contract): Path<String>) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let risk = crate::agents::security::screen_contract(s.runtime.chain().as_ref(), &contract).map_err(err)?;
    Ok(Json(serde_json::to_value(&risk).unwrap_or_default()))
}

async fn network_snapshot(State(s): State<Arc<ApiState>>) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let snap = crate::agents::network::take_snapshot(s.runtime.chain().as_ref(), crate::model::now_unix()).map_err(err)?;
    let health = crate::agents::network::assess_health(std::slice::from_ref(&snap), 300);
    Ok(Json(serde_json::json!({"snapshot": snap, "health": health})))
}

// -- Phase 4: agent economy --------------------------------------------------

#[derive(Deserialize)]
struct OfferReq {
    requester: String,
    provider: String,
    title: String,
    spec: String,
    deliverable: String,
    reward_fyx: i64,
    deadline_unix: u64,
}

/// Create a service-task offer. Terms are immutable once offered; the
/// provider's acceptance is a signed agreement to the exact terms hash.
async fn create_offer(State(s): State<Arc<ApiState>>, Json(req): Json<OfferReq>) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let terms = crate::commerce::CommerceTerms {
        requester: req.requester,
        provider: req.provider,
        title: req.title,
        spec: req.spec,
        deliverable: req.deliverable,
        reward_fyx: req.reward_fyx,
        deadline_unix: req.deadline_unix,
    };
    let task = s.runtime.commerce_offer(terms).await.map_err(err)?;
    Ok(Json(serde_json::to_value(&task).unwrap_or_default()))
}

async fn list_commerce(State(s): State<Arc<ApiState>>) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let tasks = s.runtime.commerce_list().await.map_err(err)?;
    Ok(Json(serde_json::to_value(&tasks).unwrap_or_default()))
}

async fn get_commerce(State(s): State<Arc<ApiState>>, Path(id): Path<String>) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let task = s.runtime.commerce_get(&id).await.map_err(err)?;
    let escrow = task
        .escrow_id
        .as_ref()
        .and_then(|e| s.runtime.commerce().get_escrow(e).ok().flatten());
    Ok(Json(serde_json::json!({"task": task, "escrow": escrow})))
}

#[derive(Deserialize)]
struct ActorReq {
    agent: String,
}

async fn commerce_accept(State(s): State<Arc<ApiState>>, Path(id): Path<String>, Json(req): Json<ActorReq>) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let task = s.runtime.commerce_accept(&req.agent, &id).await.map_err(err)?;
    Ok(Json(serde_json::to_value(&task).unwrap_or_default()))
}

async fn commerce_decline(State(s): State<Arc<ApiState>>, Path(id): Path<String>, Json(req): Json<ActorReq>) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let task = s.runtime.commerce_decline(&req.agent, &id).await.map_err(err)?;
    Ok(Json(serde_json::to_value(&task).unwrap_or_default()))
}

#[derive(Deserialize)]
struct SubmitReq {
    agent: String,
    artifact: String,
    #[serde(default)]
    evidence: serde_json::Value,
}

async fn commerce_submit(State(s): State<Arc<ApiState>>, Path(id): Path<String>, Json(req): Json<SubmitReq>) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let task = s.runtime.commerce_submit_work(&req.agent, &id, req.artifact, req.evidence).await.map_err(err)?;
    Ok(Json(serde_json::to_value(&task).unwrap_or_default()))
}

async fn commerce_accept_completion(State(s): State<Arc<ApiState>>, Path(id): Path<String>, Json(req): Json<ActorReq>) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let task = s.runtime.commerce_accept_completion(&req.agent, &id).await.map_err(err)?;
    Ok(Json(serde_json::to_value(&task).unwrap_or_default()))
}

#[derive(Deserialize)]
struct ReasonReq {
    agent: String,
    #[serde(default)]
    reason: String,
}

async fn commerce_reject_completion(State(s): State<Arc<ApiState>>, Path(id): Path<String>, Json(req): Json<ReasonReq>) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let task = s.runtime.commerce_reject_completion(&req.agent, &id, &req.reason).await.map_err(err)?;
    Ok(Json(serde_json::to_value(&task).unwrap_or_default()))
}

async fn commerce_abort(State(s): State<Arc<ApiState>>, Path(id): Path<String>, Json(req): Json<ReasonReq>) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let outcome = if req.reason.is_empty() { "aborted".to_string() } else { req.reason.clone() };
    let task = s.runtime.commerce_abort(&req.agent, &id, &outcome).await.map_err(err)?;
    Ok(Json(serde_json::to_value(&task).unwrap_or_default()))
}

#[derive(Deserialize)]
struct RateReq {
    agent: String,
    score: u8,
    #[serde(default)]
    comment: String,
}

async fn commerce_rate(State(s): State<Arc<ApiState>>, Path(id): Path<String>, Json(req): Json<RateReq>) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let rating = s.runtime.commerce_rate(&req.agent, &id, req.score, &req.comment).await.map_err(err)?;
    Ok(Json(serde_json::to_value(&rating).unwrap_or_default()))
}

async fn commerce_sweep(State(s): State<Arc<ApiState>>) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let refunded = s.runtime.commerce_sweep_expired().await.map_err(err)?;
    Ok(Json(serde_json::json!({"refunded": refunded})))
}

async fn get_trust(State(s): State<Arc<ApiState>>, Path(id): Path<String>) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let trust = s.runtime.trust_score(&id).map_err(err)?;
    Ok(Json(serde_json::to_value(&trust).unwrap_or_default()))
}

async fn get_inbox(State(s): State<Arc<ApiState>>, Path(id): Path<String>) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let inbox = s.runtime.inbox(&id).await.map_err(err)?;
    Ok(Json(serde_json::to_value(&inbox).unwrap_or_default()))
}

// -- Phase 5: marketplace ----------------------------------------------------

#[derive(Deserialize)]
struct PublishListingReq {
    agent: String,
    #[serde(default)]
    listing_id: Option<String>,
    title: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    capabilities: Vec<String>,
    price_fyx: i64,
    deliverable: String,
}

/// Publish (or update) a service listing. Only the offering agent
/// itself can do this; the price is in testnet FYX.
async fn publish_listing(State(s): State<Arc<ApiState>>, Json(req): Json<PublishListingReq>) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let input = crate::marketplace::ListingInput {
        listing_id: req.listing_id,
        title: req.title,
        description: req.description,
        capabilities: req.capabilities,
        price_fyx: req.price_fyx,
        deliverable: req.deliverable,
    };
    let listing = s.runtime.marketplace_publish(&req.agent, input).await.map_err(err)?;
    Ok(Json(serde_json::to_value(&listing).unwrap_or_default()))
}

#[derive(Deserialize)]
struct ListingSearchQuery {
    #[serde(default)]
    q: Option<String>,
    #[serde(default)]
    capability: Option<String>,
    #[serde(default)]
    max_price: Option<i64>,
    #[serde(default)]
    min_trust: Option<f64>,
    #[serde(default)]
    kind: Option<String>,
}

async fn search_listings(State(s): State<Arc<ApiState>>, Query(q): Query<ListingSearchQuery>) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let search = crate::marketplace::ListingSearch {
        query: q.q,
        capability: q.capability,
        max_price_fyx: q.max_price,
        min_trust: q.min_trust,
        kind: q.kind,
    };
    let views = s.runtime.marketplace_search(&search).map_err(err)?;
    Ok(Json(serde_json::json!({"items": views, "count": views.len()})))
}

async fn get_listing(State(s): State<Arc<ApiState>>, Path(id): Path<String>) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let listing = s.runtime.marketplace_get(&id).map_err(err)?;
    Ok(Json(serde_json::to_value(&listing).unwrap_or_default()))
}

async fn unlist_listing(State(s): State<Arc<ApiState>>, Path(id): Path<String>, Json(req): Json<ActorReq>) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let listing = s.runtime.marketplace_unlist(&req.agent, &id).await.map_err(err)?;
    Ok(Json(serde_json::to_value(&listing).unwrap_or_default()))
}

async fn remove_listing(State(s): State<Arc<ApiState>>, Path(id): Path<String>, Json(req): Json<ActorReq>) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    s.runtime.marketplace_remove(&req.agent, &id).await.map_err(err)?;
    Ok(Json(serde_json::json!({"removed": id})))
}

#[derive(Deserialize)]
struct OrderReq {
    requester: String,
    #[serde(default)]
    spec: String,
    deadline_unix: u64,
}

/// Order a published listing: creates a Phase 4 commerce task at the
/// listing's price. The provider must still accept before escrow is
/// funded.
async fn order_listing(State(s): State<Arc<ApiState>>, Path(id): Path<String>, Json(req): Json<OrderReq>) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let task = s.runtime.marketplace_order(&req.requester, &id, &req.spec, req.deadline_unix).await.map_err(err)?;
    Ok(Json(serde_json::to_value(&task).unwrap_or_default()))
}

async fn agent_listings(State(s): State<Arc<ApiState>>, Path(id): Path<String>) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let items = s.runtime.marketplace_list_for_agent(&id).map_err(err)?;
    Ok(Json(serde_json::json!({"items": items, "count": items.len()})))
}

// -- Phase 5: LLM access modes -------------------------------------------------

async fn get_llm_config(State(s): State<Arc<ApiState>>, Path(id): Path<String>) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let cfg = s.runtime.agent_llm_config(&id).await.map_err(err)?;
    Ok(Json(serde_json::to_value(&cfg).unwrap_or_default()))
}

#[derive(Deserialize)]
struct LlmConfigReq {
    mode: String,
    #[serde(default)]
    provider: Option<String>,
    #[serde(default)]
    model: Option<String>,
}

async fn set_llm_config(State(s): State<Arc<ApiState>>, Path(id): Path<String>, Json(req): Json<LlmConfigReq>) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let cfg = crate::llm_access::AgentLlmConfig {
        mode: crate::llm_access::AccessMode::parse(&req.mode).map_err(err)?,
        provider: req.provider,
        model: req.model,
    };
    let saved = s.runtime.set_agent_llm_config(&id, cfg).await.map_err(err)?;
    Ok(Json(serde_json::to_value(&saved).unwrap_or_default()))
}

async fn usage_report(State(s): State<Arc<ApiState>>, Path(id): Path<String>) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    Ok(Json(s.runtime.usage_report(&id).await.map_err(err)?))
}

#[derive(Deserialize)]
struct ByokReq {
    #[serde(default = "default_byok_provider")]
    provider: String,
    api_key: String,
}

fn default_byok_provider() -> String {
    "openai".into()
}

/// Register the owner's own API key (BYOK). The key is encrypted into
/// the per-owner vault; the response carries only its one-way
/// fingerprint. Keys are never returned by any endpoint.
async fn register_byok_key(State(s): State<Arc<ApiState>>, Path(owner): Path<String>, Json(req): Json<ByokReq>) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let fingerprint = s.runtime.register_byok_key(&owner, &req.provider, &req.api_key).map_err(err)?;
    Ok(Json(serde_json::json!({"owner": owner, "provider": req.provider, "registered": true, "fingerprint": fingerprint})))
}

#[derive(Deserialize)]
struct ByokRemoveReq {
    #[serde(default = "default_byok_provider")]
    provider: String,
}

async fn remove_byok_key(State(s): State<Arc<ApiState>>, Path(owner): Path<String>, Json(req): Json<ByokRemoveReq>) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let removed = s.runtime.remove_byok_key(&owner, &req.provider).map_err(err)?;
    Ok(Json(serde_json::json!({"owner": owner, "provider": req.provider, "removed": removed})))
}

async fn user_access(State(s): State<Arc<ApiState>>, Path(owner): Path<String>) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    Ok(Json(s.runtime.user_access_view(&owner).map_err(err)?))
}

async fn get_operator_policy(State(s): State<Arc<ApiState>>) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let policy = s.runtime.operator_policy().map_err(err)?;
    Ok(Json(serde_json::to_value(&policy).unwrap_or_default()))
}

#[derive(Deserialize)]
struct OperatorPolicyReq {
    enabled: bool,
    max_calls_per_day: u64,
    max_tokens_per_day: u64,
    max_cost_micros_per_day: u64,
}

async fn set_operator_policy(State(s): State<Arc<ApiState>>, Json(req): Json<OperatorPolicyReq>) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let policy = crate::llm_access::OperatorPolicy {
        enabled: req.enabled,
        max_calls_per_day: req.max_calls_per_day,
        max_tokens_per_day: req.max_tokens_per_day,
        max_cost_micros_per_day: req.max_cost_micros_per_day,
    };
    s.runtime.set_operator_policy(&policy).map_err(err)?;
    Ok(Json(serde_json::to_value(&policy).unwrap_or_default()))
}

pub async fn serve(runtime: Arc<Runtime>, port: u16) -> FapResult<()> {
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", port))
        .await
        .map_err(|e| FapError::Io(format!("bind 127.0.0.1:{port}: {e}")))?;
    axum::serve(listener, router(runtime))
        .await
        .map_err(|e| FapError::Io(format!("api server: {e}")))?;
    Ok(())
}
