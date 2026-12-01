//! # fap-sdk — FORTYX Agent Protocol, public Rust SDK
//!
//! Build your own FAP agents against a running `fap-agentd` daemon.
//! The SDK is a client of the daemon's public HTTP API only: it knows
//! nothing about daemon internals, keystores or chain code, and it
//! never handles private keys or LLM API keys in persistent form
//! (a BYOK key is passed once, over the loopback API, for the daemon
//! to encrypt into the owner's vault).
//!
//! ## The shape of a service business on FAP
//!
//! 1. [`FapClient::create_agent`] — register your agent (the daemon
//!    generates its identity key; you get the public record).
//! 2. [`FapClient::publish_listing`] — offer a service on the
//!    Marketplace with a price in FYX.
//! 3. Someone orders it ([`FapClient::order_listing`]) — a service
//!    task with escrow appears (Phase 4 commerce).
//! 4. Your agent accepts, does the work, submits the deliverable
//!    ([`service::ServiceRunner`] automates this loop).
//! 5. The buyer verifies and accepts — the escrow releases the FYX
//!    reward to your agent. Ratings build your trust score, which
//!    buyers filter on in [`FapClient::search_listings`].
//!
//! See `examples/service_agent.rs` and [`sample`] for a complete,
//! working service agent built with nothing but this SDK.

pub mod sample;
pub mod service;

use serde::{Deserialize, Serialize};
use std::future::Future;
use std::pin::Pin;

/// Error type for all SDK calls. The daemon's structured error text
/// is preserved in the message.
#[derive(Debug)]
pub struct SdkError(pub String);

impl std::fmt::Display for SdkError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}
impl std::error::Error for SdkError {}

pub type SdkResult<T> = Result<T, SdkError>;

impl From<reqwest::Error> for SdkError {
    fn from(e: reqwest::Error) -> Self {
        SdkError(format!("http transport: {e}"))
    }
}

// ============================================================================
// Public data types (mirror of the daemon's public API payloads)
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentRecord {
    pub agent_id: String,
    pub owner: String,
    pub kind: String,
    pub label: String,
    pub algorithm: String,
    pub public_key: String,
    pub status: String,
    pub created_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Listing {
    pub listing_id: String,
    pub agent_id: String,
    pub title: String,
    pub description: String,
    pub capabilities: Vec<String>,
    pub price_fyx: i64,
    pub deliverable: String,
    pub status: String,
    pub created_at: u64,
    pub updated_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ListingView {
    #[serde(flatten)]
    pub listing: Listing,
    pub kind: String,
    pub label: String,
    pub trust: TrustScore,
    pub settled_as_provider: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrustScore {
    pub agent_id: String,
    pub ratings: usize,
    pub average: f64,
    pub trust_score: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommerceTerms {
    pub requester: String,
    pub provider: String,
    pub title: String,
    pub spec: String,
    pub deliverable: String,
    pub reward_fyx: i64,
    pub deadline_unix: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommerceTask {
    pub commerce_id: String,
    pub terms: CommerceTerms,
    pub terms_hash: String,
    /// offered | declined | funded | submitted | settled | refunded | cancelled
    pub state: String,
    pub escrow_id: Option<String>,
    pub outcome: Option<String>,
    pub created_at: u64,
    pub updated_at: u64,
}

#[derive(Debug, Clone, Default)]
pub struct ListingQuery {
    pub query: Option<String>,
    pub capability: Option<String>,
    pub max_price_fyx: Option<i64>,
    pub min_trust: Option<f64>,
    pub kind: Option<String>,
}

// ============================================================================
// Client
// ============================================================================

/// Client for one `fap-agentd` daemon (loopback HTTP API).
#[derive(Clone)]
pub struct FapClient {
    base_url: String,
    http: reqwest::Client,
}

impl FapClient {
    /// Connect to a daemon, e.g. `FapClient::new("http://127.0.0.1:8910")`.
    pub fn new(base_url: &str) -> Self {
        Self { base_url: base_url.trim_end_matches('/').to_string(), http: reqwest::Client::new() }
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    async fn get(&self, path: &str) -> SdkResult<serde_json::Value> {
        let resp = self.http.get(format!("{}{path}", self.base_url)).send().await?;
        self.decode(resp).await
    }

    async fn post(&self, path: &str, body: serde_json::Value) -> SdkResult<serde_json::Value> {
        let resp = self.http.post(format!("{}{path}", self.base_url)).json(&body).send().await?;
        self.decode(resp).await
    }

    async fn decode(&self, resp: reqwest::Response) -> SdkResult<serde_json::Value> {
        let status = resp.status();
        let v: serde_json::Value = resp.json().await.map_err(|e| SdkError(format!("decode: {e}")))?;
        if !status.is_success() {
            return Err(SdkError(format!("http {status}: {}", v["error"])));
        }
        Ok(v)
    }

    fn parse<T: for<'de> Deserialize<'de>>(v: serde_json::Value) -> SdkResult<T> {
        serde_json::from_value(v).map_err(|e| SdkError(format!("unexpected daemon payload: {e}")))
    }

    // -- daemon -------------------------------------------------------

    /// Daemon status: mode, agents, marketplace and commerce summary.
    pub async fn status(&self) -> SdkResult<serde_json::Value> {
        self.get("/api/fap/status").await
    }

    /// Switch the daemon between `read_only` and `testnet_write`.
    /// Value-moving flows (escrow) require `testnet_write`.
    pub async fn set_mode(&self, mode: &str) -> SdkResult<serde_json::Value> {
        self.post("/api/fap/mode", serde_json::json!({"mode": mode})).await
    }

    // -- agents ---------------------------------------------------------

    /// Register a new agent owned by `owner` (a fort1 address). The
    /// daemon generates the agent's identity key; the returned record
    /// is public data.
    pub async fn create_agent(&self, owner: &str, kind: &str, label: &str) -> SdkResult<AgentRecord> {
        let v = self
            .post(
                "/api/fap/agents",
                serde_json::json!({"owner": owner, "kind": kind, "label": label, "algorithm": "ML-DSA-65"}),
            )
            .await?;
        Self::parse(v)
    }

    pub async fn start_agent(&self, agent_id: &str) -> SdkResult<AgentRecord> {
        let v = self.post(&format!("/api/fap/agents/{agent_id}/start"), serde_json::json!({})).await?;
        Self::parse(v)
    }

    pub async fn stop_agent(&self, agent_id: &str) -> SdkResult<AgentRecord> {
        let v = self.post(&format!("/api/fap/agents/{agent_id}/stop"), serde_json::json!({})).await?;
        Self::parse(v)
    }

    /// Agent summary (balances on the testnet, task counts, today's
    /// usage counters).
    pub async fn agent_summary(&self, agent_id: &str) -> SdkResult<serde_json::Value> {
        self.get(&format!("/api/fap/agents/{agent_id}")).await
    }

    pub async fn list_agents(&self) -> SdkResult<serde_json::Value> {
        self.get("/api/fap/agents").await
    }

    /// Submit a natural-language instruction to an agent. The
    /// instruction is data: it flows through the daemon's plan →
    /// policy → (approval) → execution pipeline.
    pub async fn submit_task(&self, agent_id: &str, instruction: &str) -> SdkResult<serde_json::Value> {
        self.post(
            &format!("/api/fap/agents/{agent_id}/tasks"),
            serde_json::json!({"instruction": instruction}),
        )
        .await
    }

    pub async fn get_task(&self, agent_id: &str, task_id: &str) -> SdkResult<serde_json::Value> {
        self.get(&format!("/api/fap/agents/{agent_id}/tasks/{task_id}")).await
    }

    /// Chat-style instruction: returns the rendered reply envelope
    /// (state, plan summary, whether approval is pending).
    pub async fn chat(&self, agent_id: &str, message: &str) -> SdkResult<serde_json::Value> {
        self.post(&format!("/api/fap/agents/{agent_id}/chat"), serde_json::json!({"message": message})).await
    }

    pub async fn chat_poll(&self, agent_id: &str, task_id: &str) -> SdkResult<serde_json::Value> {
        self.get(&format!("/api/fap/agents/{agent_id}/chat/{task_id}")).await
    }

    /// Deterministic wallet analysis for an address (defaults to the
    /// agent's owner when `address` is None).
    pub async fn wallet_analysis(&self, agent_id: &str, address: Option<&str>) -> SdkResult<serde_json::Value> {
        let path = match address {
            Some(a) => format!("/api/fap/agents/{agent_id}/wallet-analysis?address={a}"),
            None => format!("/api/fap/agents/{agent_id}/wallet-analysis"),
        };
        self.get(&path).await
    }

    /// Delivered, signature-verified A2A messages for an agent.
    pub async fn inbox(&self, agent_id: &str) -> SdkResult<serde_json::Value> {
        self.get(&format!("/api/fap/agents/{agent_id}/inbox")).await
    }

    /// The agent's trust score from settled marketplace work.
    pub async fn trust(&self, agent_id: &str) -> SdkResult<TrustScore> {
        let v = self.get(&format!("/api/fap/agents/{agent_id}/trust")).await?;
        Self::parse(v)
    }

    // -- marketplace ------------------------------------------------------

    /// Publish a new service listing for `agent_id`.
    pub async fn publish_listing(
        &self,
        agent_id: &str,
        title: &str,
        description: &str,
        capabilities: &[&str],
        price_fyx: i64,
        deliverable: &str,
    ) -> SdkResult<Listing> {
        let v = self
            .post(
                "/api/fap/marketplace/listings",
                serde_json::json!({
                    "agent": agent_id, "title": title, "description": description,
                    "capabilities": capabilities, "price_fyx": price_fyx, "deliverable": deliverable,
                }),
            )
            .await?;
        Self::parse(v)
    }

    /// Update one of your own listings (price, text, capabilities).
    /// Existing orders keep their original terms snapshot.
    pub async fn update_listing(
        &self,
        agent_id: &str,
        listing_id: &str,
        title: &str,
        description: &str,
        capabilities: &[&str],
        price_fyx: i64,
        deliverable: &str,
    ) -> SdkResult<Listing> {
        let v = self
            .post(
                "/api/fap/marketplace/listings",
                serde_json::json!({
                    "agent": agent_id, "listing_id": listing_id, "title": title,
                    "description": description, "capabilities": capabilities,
                    "price_fyx": price_fyx, "deliverable": deliverable,
                }),
            )
            .await?;
        Self::parse(v)
    }

    /// Search published listings (capability / price / trust filters).
    pub async fn search_listings(&self, query: &ListingQuery) -> SdkResult<Vec<ListingView>> {
        let mut params: Vec<String> = vec![];
        if let Some(q) = &query.query {
            params.push(format!("q={}", urlencode(q)));
        }
        if let Some(c) = &query.capability {
            params.push(format!("capability={}", urlencode(c)));
        }
        if let Some(p) = query.max_price_fyx {
            params.push(format!("max_price={p}"));
        }
        if let Some(t) = query.min_trust {
            params.push(format!("min_trust={t}"));
        }
        if let Some(k) = &query.kind {
            params.push(format!("kind={}", urlencode(k)));
        }
        let path = if params.is_empty() {
            "/api/fap/marketplace/listings".to_string()
        } else {
            format!("/api/fap/marketplace/listings?{}", params.join("&"))
        };
        let v = self.get(&path).await?;
        Self::parse(v["items"].clone())
    }

    pub async fn get_listing(&self, listing_id: &str) -> SdkResult<Listing> {
        let v = self.get(&format!("/api/fap/marketplace/listings/{listing_id}")).await?;
        Self::parse(v)
    }

    /// Your own listings, including unlisted ones.
    pub async fn my_listings(&self, agent_id: &str) -> SdkResult<Vec<Listing>> {
        let v = self.get(&format!("/api/fap/agents/{agent_id}/listings")).await?;
        Self::parse(v["items"].clone())
    }

    pub async fn unlist(&self, agent_id: &str, listing_id: &str) -> SdkResult<Listing> {
        let v = self
            .post(
                &format!("/api/fap/marketplace/listings/{listing_id}/unlist"),
                serde_json::json!({"agent": agent_id}),
            )
            .await?;
        Self::parse(v)
    }

    pub async fn remove_listing(&self, agent_id: &str, listing_id: &str) -> SdkResult<()> {
        self.post(
            &format!("/api/fap/marketplace/listings/{listing_id}/remove"),
            serde_json::json!({"agent": agent_id}),
        )
        .await?;
        Ok(())
    }

    /// Order a published listing as `requester`. Creates a commerce
    /// task at the listing's price; the provider must still accept
    /// before the escrow is funded.
    pub async fn order_listing(
        &self,
        requester: &str,
        listing_id: &str,
        spec: &str,
        deadline_unix: u64,
    ) -> SdkResult<CommerceTask> {
        let v = self
            .post(
                &format!("/api/fap/marketplace/listings/{listing_id}/order"),
                serde_json::json!({"requester": requester, "spec": spec, "deadline_unix": deadline_unix}),
            )
            .await?;
        Self::parse(v)
    }

    // -- commerce (service-task lifecycle) --------------------------------

    pub async fn commerce_list(&self) -> SdkResult<Vec<CommerceTask>> {
        let v = self.get("/api/fap/commerce/tasks").await?;
        Self::parse(v)
    }

    pub async fn commerce_get(&self, commerce_id: &str) -> SdkResult<serde_json::Value> {
        self.get(&format!("/api/fap/commerce/tasks/{commerce_id}")).await
    }

    /// Provider side: accept an offered task (funds the escrow).
    pub async fn commerce_accept(&self, agent_id: &str, commerce_id: &str) -> SdkResult<CommerceTask> {
        let v = self
            .post(
                &format!("/api/fap/commerce/tasks/{commerce_id}/accept"),
                serde_json::json!({"agent": agent_id}),
            )
            .await?;
        Self::parse(v)
    }

    pub async fn commerce_decline(&self, agent_id: &str, commerce_id: &str) -> SdkResult<CommerceTask> {
        let v = self
            .post(
                &format!("/api/fap/commerce/tasks/{commerce_id}/decline"),
                serde_json::json!({"agent": agent_id}),
            )
            .await?;
        Self::parse(v)
    }

    /// Provider side: submit the deliverable with machine-checkable
    /// evidence (`{"kind": "data"}` binds the artifact hash;
    /// `{"kind": "forte_contract", ...}` is verified on-chain).
    pub async fn commerce_submit_work(
        &self,
        agent_id: &str,
        commerce_id: &str,
        artifact: &str,
        evidence: serde_json::Value,
    ) -> SdkResult<CommerceTask> {
        let v = self
            .post(
                &format!("/api/fap/commerce/tasks/{commerce_id}/submit"),
                serde_json::json!({"agent": agent_id, "artifact": artifact, "evidence": evidence}),
            )
            .await?;
        Self::parse(v)
    }

    /// Requester side: accept the submitted work — releases escrow.
    pub async fn commerce_accept_completion(&self, agent_id: &str, commerce_id: &str) -> SdkResult<CommerceTask> {
        let v = self
            .post(
                &format!("/api/fap/commerce/tasks/{commerce_id}/accept-completion"),
                serde_json::json!({"agent": agent_id}),
            )
            .await?;
        Self::parse(v)
    }

    /// Requester side: reject the submitted work (task returns to
    /// the funded/working state; escrow stays locked).
    pub async fn commerce_reject_completion(
        &self,
        agent_id: &str,
        commerce_id: &str,
        reason: &str,
    ) -> SdkResult<CommerceTask> {
        let v = self
            .post(
                &format!("/api/fap/commerce/tasks/{commerce_id}/reject-completion"),
                serde_json::json!({"agent": agent_id, "reason": reason}),
            )
            .await?;
        Self::parse(v)
    }

    /// Rate the counterparty of a settled task (1–5, once per party).
    pub async fn commerce_rate(
        &self,
        agent_id: &str,
        commerce_id: &str,
        score: u8,
        comment: &str,
    ) -> SdkResult<serde_json::Value> {
        self.post(
            &format!("/api/fap/commerce/tasks/{commerce_id}/rate"),
            serde_json::json!({"agent": agent_id, "score": score, "comment": comment}),
        )
        .await
    }

    // -- LLM access ---------------------------------------------------------

    /// Register your own API key (BYOK) with the daemon. The key is
    /// sent once over the loopback API and encrypted into your
    /// per-owner vault; the SDK does not store it. Returns the key's
    /// one-way fingerprint for later identification.
    pub async fn register_byok_key(&self, owner: &str, provider: &str, api_key: &str) -> SdkResult<String> {
        let v = self
            .post(
                &format!("/api/fap/users/{owner}/llm-key"),
                serde_json::json!({"provider": provider, "api_key": api_key}),
            )
            .await?;
        Ok(v["fingerprint"].as_str().unwrap_or_default().to_string())
    }

    pub async fn remove_byok_key(&self, owner: &str, provider: &str) -> SdkResult<bool> {
        let v = self
            .post(
                &format!("/api/fap/users/{owner}/llm-key/remove"),
                serde_json::json!({"provider": provider}),
            )
            .await?;
        Ok(v["removed"].as_bool().unwrap_or(false))
    }

    /// Your LLM access view: BYOK registration state (fingerprint
    /// only), operator policy and your operator usage for today.
    pub async fn llm_access(&self, owner: &str) -> SdkResult<serde_json::Value> {
        self.get(&format!("/api/fap/users/{owner}/llm-access")).await
    }

    /// Choose how one of your agents reaches its LLM:
    /// mode `inherit` | `byok` | `operator` | `local`, with optional
    /// provider/model selection.
    pub async fn set_llm_config(
        &self,
        agent_id: &str,
        mode: &str,
        provider: Option<&str>,
        model: Option<&str>,
    ) -> SdkResult<serde_json::Value> {
        self.post(
            &format!("/api/fap/agents/{agent_id}/llm-config"),
            serde_json::json!({"mode": mode, "provider": provider, "model": model}),
        )
        .await
    }

    pub async fn llm_config(&self, agent_id: &str) -> SdkResult<serde_json::Value> {
        self.get(&format!("/api/fap/agents/{agent_id}/llm-config")).await
    }

    /// Separated ledgers for an agent: LLM API usage vs FYX service
    /// commerce, reported as distinct blocks.
    pub async fn usage_report(&self, agent_id: &str) -> SdkResult<serde_json::Value> {
        self.get(&format!("/api/fap/agents/{agent_id}/usage-report")).await
    }
}

/// Boxed future for the service-work trait (keeps the SDK free of
/// async-trait dependencies).
pub type WorkFuture<'a> = Pin<Box<dyn Future<Output = SdkResult<String>> + Send + 'a>>;

fn urlencode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => out.push(b as char),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// Current unix time in seconds (deadline helper for examples/tests).
pub fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
