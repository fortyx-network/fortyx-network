//! Phase 5: LLM access modes (owner addendum 3) — BYOK with
//! per-owner encrypted key vaults and complete isolation, operator
//! mode under a per-owner budget, local mode, per-agent model
//! selection, and the separation of the API-usage ledger from the
//! FYX commerce ledger.
//!
//! BYOK isolation is proven against a local recording HTTP server
//! standing in for the OpenAI endpoint: it captures the exact
//! Authorization header and model of every call, so the test shows
//! which owner's key each agent's call actually carried.

use fortress_fap::chain::{ChainClient, LocalChainClient};
use fortress_fap::convert::core_obj;
use fortress_fap::keystore::{self, Keystore};
use fortress_fap::llm::{LlmBudget, LlmFuture, LlmProvider, LlmRequest, LlmResponse, MockProvider, ProviderRegistry};
use fortress_fap::llm_access::{AccessMode, AgentLlmConfig, LlmAccessManager, OperatorPolicy};
use fortress_fap::model::{AgentRecord, AgentStatus, TaskState};
use fortress_fap::runtime::Runtime;
use fortress_fap::store::RuntimeStore;
use fortress_core::json::Json as CJson;
use std::io::{Read, Write};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

// ============================================================================
// Recording stand-in for the OpenAI endpoint
// ============================================================================

#[derive(Debug, Clone)]
struct Recorded {
    auth: String,
    model: String,
}

fn start_recorder() -> (String, Arc<Mutex<Vec<Recorded>>>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let records = Arc::new(Mutex::new(Vec::new()));
    let sink = records.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut sock) = stream else { continue };
            let sink = sink.clone();
            std::thread::spawn(move || {
                let _ = sock.set_read_timeout(Some(Duration::from_secs(10)));
                let mut buf: Vec<u8> = vec![];
                let mut chunk = [0u8; 8192];
                let mut body_start = None;
                let mut content_len = 0usize;
                loop {
                    match sock.read(&mut chunk) {
                        Ok(0) => break,
                        Ok(n) => {
                            buf.extend_from_slice(&chunk[..n]);
                            if body_start.is_none() {
                                if let Some(pos) = find(&buf, b"\r\n\r\n") {
                                    body_start = Some(pos + 4);
                                    let head = String::from_utf8_lossy(&buf[..pos]).to_lowercase();
                                    for line in head.lines() {
                                        if let Some(v) = line.strip_prefix("content-length:") {
                                            content_len = v.trim().parse().unwrap_or(0);
                                        }
                                    }
                                }
                            }
                            if let Some(bs) = body_start {
                                if buf.len() >= bs + content_len {
                                    break;
                                }
                            }
                        }
                        Err(_) => break,
                    }
                }
                let text = String::from_utf8_lossy(&buf).to_string();
                let auth = text
                    .lines()
                    .find_map(|l| {
                        if l.to_lowercase().starts_with("authorization:") {
                            l.split_once(':').map(|(_, v)| v.trim().to_string())
                        } else {
                            None
                        }
                    })
                    .unwrap_or_default();
                let body = body_start.map(|bs| &text[bs..]).unwrap_or("");
                let model = serde_json::from_str::<serde_json::Value>(body)
                    .ok()
                    .and_then(|v| v["model"].as_str().map(|s| s.to_string()))
                    .unwrap_or_default();
                sink.lock().unwrap().push(Recorded { auth, model });
                let plan = serde_json::json!({
                    "rationale": "recorded plan",
                    "steps": [{"action": "read_chain_status"}]
                })
                .to_string();
                let payload = serde_json::json!({
                    "choices": [{"message": {"content": plan}}],
                    "usage": {"prompt_tokens": 10, "completion_tokens": 5}
                })
                .to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                    payload.len(),
                    payload
                );
                let _ = sock.write_all(resp.as_bytes());
            });
        }
    });
    (format!("http://127.0.0.1:{port}/v1"), records)
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

// ============================================================================
// World helpers
// ============================================================================

fn temp_dir(tag: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("fap-p5a-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).unwrap();
    p
}

fn fresh_chain() -> (Arc<LocalChainClient>, String) {
    let (chain, _owner, address) = fresh_chain_with_owner();
    (chain, address)
}

/// Same as `fresh_chain` but also returns the genesis funder's signer
/// (for tests that need to move testnet FYX).
fn fresh_chain_with_owner() -> (Arc<LocalChainClient>, fortress_fap::keystore::SignerHandle, String) {
    let ks = Keystore::open(temp_dir("chainkeys"), "test-passphrase".into()).unwrap();
    let owner_pub = ks.create_key(keystore::ALG_ML_DSA).unwrap();
    let owner_wallet = core_obj(vec![
        ("algorithm", CJson::Str(owner_pub.algorithm.clone())),
        ("public_key", CJson::Str(owner_pub.public_key.clone())),
        ("address", CJson::Str(owner_pub.address.clone())),
    ]);
    let validators: Vec<CJson> = (0..4)
        .map(|_| keystore::new_wallet(keystore::ALG_ED25519_DEMO).unwrap())
        .collect();
    let chain = Arc::new(LocalChainClient::new(&owner_wallet, validators, 1_000_000).unwrap());
    let owner = ks.unlock(&owner_pub.address).unwrap();
    (chain, owner, owner_pub.address)
}

fn owner_address(tag: &str) -> String {
    let ks = Keystore::open(temp_dir(tag), "test-passphrase".into()).unwrap();
    ks.create_key(keystore::ALG_ML_DSA).unwrap().address
}

// ============================================================================
// BYOK: per-owner keys, complete isolation, per-agent model choice
// ============================================================================

#[tokio::test]
async fn byok_isolation_and_model_selection() {
    let (base_url, records) = start_recorder();
    std::env::set_var("FAP_OPENAI_BASE_URL", &base_url);

    let dir = temp_dir("byok");
    let (chain, funder) = fresh_chain();
    let registry = Arc::new(ProviderRegistry::with_providers(vec![Arc::new(MockProvider::new())], "mock"));
    let runtime = Runtime::open_with_providers(&dir, chain, "test-passphrase".into(), LlmBudget::default(), registry)
        .await
        .unwrap();

    let owner_a = owner_address("ownera");
    let owner_b = owner_address("ownerb");
    let owner_c = owner_address("ownerc");

    // Two owners register different dummy keys.
    let fp_a = runtime.register_byok_key(&owner_a, "openai", "sk-dummy-A").unwrap();
    runtime.register_byok_key(&owner_b, "openai", "sk-dummy-B").unwrap();
    // Registration returns a fingerprint, never the key; the access
    // view shows registration state only.
    let view_a = runtime.user_access_view(&owner_a).unwrap();
    assert_eq!(view_a["byok"]["openai"]["registered"], true);
    assert_eq!(view_a["byok"]["openai"]["fingerprint"], fp_a);
    assert!(!view_a.to_string().contains("sk-dummy-A"), "no key material in the access view");

    let mk = |owner: &str, label: &str| {
        let runtime = runtime.clone();
        let owner = owner.to_string();
        let label = label.to_string();
        async move { runtime.create_agent(&owner, "generic", &label, keystore::ALG_ML_DSA).await.unwrap() }
    };
    let agent_a = mk(&owner_a, "a").await;
    let agent_b = mk(&owner_b, "b").await;
    let agent_c = mk(&owner_c, "c").await;
    for a in [&agent_a, &agent_b, &agent_c] {
        runtime.start_agent(&a.agent_id).await.unwrap();
    }
    // Each agent uses its owner's BYOK key; A and B pick different models.
    runtime
        .set_agent_llm_config(&agent_a.agent_id, AgentLlmConfig { mode: AccessMode::Byok, provider: Some("openai".into()), model: Some("gpt-5-nano".into()) })
        .await
        .unwrap();
    runtime
        .set_agent_llm_config(&agent_b.agent_id, AgentLlmConfig { mode: AccessMode::Byok, provider: Some("openai".into()), model: Some("gpt-4.1-nano".into()) })
        .await
        .unwrap();
    runtime
        .set_agent_llm_config(&agent_c.agent_id, AgentLlmConfig { mode: AccessMode::Byok, provider: Some("openai".into()), model: None })
        .await
        .unwrap();

    let ta = runtime.submit_task(&agent_a.agent_id, "Check the chain status.", None).await.unwrap();
    let done_a = runtime.wait_task(&agent_a.agent_id, &ta.task_id, Duration::from_secs(60)).await.unwrap();
    assert_eq!(done_a.state, TaskState::Done, "A's BYOK task completes: {:?}", done_a.error);
    let tb = runtime.submit_task(&agent_b.agent_id, "Check the chain status.", None).await.unwrap();
    let done_b = runtime.wait_task(&agent_b.agent_id, &tb.task_id, Duration::from_secs(60)).await.unwrap();
    assert_eq!(done_b.state, TaskState::Done);

    // Owner C registered no key: resolution fails closed (Paused),
    // and crucially no call is made with anyone else's key.
    let tc = runtime.submit_task(&agent_c.agent_id, "Check the chain status.", None).await.unwrap();
    let paused_c = runtime.wait_task(&agent_c.agent_id, &tc.task_id, Duration::from_secs(60)).await.unwrap();
    assert_eq!(paused_c.state, TaskState::Paused);
    assert!(paused_c.pause_reason.as_deref().unwrap_or("").contains("no BYOK key"), "reason: {:?}", paused_c.pause_reason);

    // The recording server saw exactly two calls: A's key + A's model,
    // B's key + B's model. No cross-use, no third call.
    let recs = records.lock().unwrap().clone();
    assert_eq!(recs.len(), 2, "recorded calls: {recs:?}");
    assert!(recs.iter().any(|r| r.auth == "Bearer sk-dummy-A" && r.model == "gpt-5-nano"), "{recs:?}");
    assert!(recs.iter().any(|r| r.auth == "Bearer sk-dummy-B" && r.model == "gpt-4.1-nano"), "{recs:?}");

    // BYOK usage is charged to the agent ledger only — the operator
    // ledger stays at zero for both owners.
    assert_eq!(runtime.usage(&agent_a.agent_id).await.unwrap().llm_calls, 1);
    assert!(runtime.usage(&agent_a.agent_id).await.unwrap().llm_cost_micros > 0);
    let view_b = runtime.user_access_view(&owner_b).unwrap();
    assert_eq!(view_b["operator"]["usage_today"]["llm_calls"], 0);

    std::env::remove_var("FAP_OPENAI_BASE_URL");
    let _ = funder;
    let _ = std::fs::remove_dir_all(&dir);
}

// ============================================================================
// Operator mode: per-owner budget, fail-closed at the cap
// ============================================================================

struct CountingProvider {
    calls: Arc<std::sync::atomic::AtomicU64>,
}

impl LlmProvider for CountingProvider {
    fn name(&self) -> &str {
        "openai"
    }
    fn model(&self) -> &str {
        "gpt-5-nano"
    }
    fn complete<'a>(&'a self, _req: &'a LlmRequest) -> LlmFuture<'a> {
        self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Box::pin(async move {
            Ok(LlmResponse {
                text: serde_json::json!({"rationale": "counted", "steps": [{"action": "read_chain_status"}]}).to_string(),
                usage: fortress_fap::llm::LlmUsage { tokens_in: 10, tokens_out: 5, cost_micros: 100 },
                provider: "openai".into(),
                model: "gpt-5-nano".into(),
            })
        })
    }
}

#[tokio::test]
async fn operator_mode_enforces_per_owner_cap() {
    let dir = temp_dir("operator");
    let (chain, _funder) = fresh_chain();
    let calls = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let counting = Arc::new(CountingProvider { calls: calls.clone() });
    let registry = Arc::new(ProviderRegistry::with_providers(
        vec![counting, Arc::new(MockProvider::new())],
        "mock",
    ));
    let runtime = Runtime::open_with_providers(&dir, chain, "test-passphrase".into(), LlmBudget::default(), registry)
        .await
        .unwrap();
    // Operator policy: one call per owner per day.
    runtime
        .set_operator_policy(&OperatorPolicy { enabled: true, max_calls_per_day: 1, max_tokens_per_day: 1_000_000, max_cost_micros_per_day: 1_000_000 })
        .unwrap();

    let owner = owner_address("opowner");
    let agent = runtime.create_agent(&owner, "generic", "op-agent", keystore::ALG_ML_DSA).await.unwrap();
    runtime.start_agent(&agent.agent_id).await.unwrap();
    runtime
        .set_agent_llm_config(&agent.agent_id, AgentLlmConfig { mode: AccessMode::Operator, provider: None, model: None })
        .await
        .unwrap();

    let t1 = runtime.submit_task(&agent.agent_id, "Check the chain status.", None).await.unwrap();
    let d1 = runtime.wait_task(&agent.agent_id, &t1.task_id, Duration::from_secs(60)).await.unwrap();
    assert_eq!(d1.state, TaskState::Done);
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    // The operator ledger for this owner recorded the call + cost.
    let view = runtime.user_access_view(&owner).unwrap();
    assert_eq!(view["operator"]["usage_today"]["llm_calls"], 1);
    assert_eq!(view["operator"]["usage_today"]["llm_cost_micros"], 100);

    // Second call today: fail-closed at the per-owner cap.
    let t2 = runtime.submit_task(&agent.agent_id, "Check the chain status again.", None).await.unwrap();
    let d2 = runtime.wait_task(&agent.agent_id, &t2.task_id, Duration::from_secs(60)).await.unwrap();
    assert_eq!(d2.state, TaskState::Failed, "cap must fail closed: {:?}", d2);
    assert!(d2.error.as_deref().unwrap_or("").contains("cap"), "error: {:?}", d2.error);
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1, "no second operator call was placed");

    // An inherit-mode agent of the same owner is unaffected and does
    // not touch the operator ledger.
    let agent2 = runtime.create_agent(&owner, "generic", "plain", keystore::ALG_ML_DSA).await.unwrap();
    runtime.start_agent(&agent2.agent_id).await.unwrap();
    let t3 = runtime.submit_task(&agent2.agent_id, "Check the chain status.", None).await.unwrap();
    let d3 = runtime.wait_task(&agent2.agent_id, &t3.task_id, Duration::from_secs(60)).await.unwrap();
    assert_eq!(d3.state, TaskState::Done);
    let view2 = runtime.user_access_view(&owner).unwrap();
    assert_eq!(view2["operator"]["usage_today"]["llm_calls"], 1, "inherit calls never charge the operator");
    let _ = std::fs::remove_dir_all(&dir);
}

// ============================================================================
// Local mode resolution + manager-level guarantees
// ============================================================================

#[test]
fn local_mode_resolves_ollama_with_agent_model() {
    let dir = temp_dir("local");
    let store = RuntimeStore::open(&dir).unwrap();
    let registry = Arc::new(ProviderRegistry::with_providers(
        vec![
            Arc::new(MockProvider::new()),
            Arc::new(fortress_fap::llm::OllamaProvider::from_env()),
        ],
        "mock",
    ));
    let manager = LlmAccessManager::new(dir.clone(), "test-passphrase".into(), registry);
    let agent_store = store.agent_store("fort1agent").unwrap();
    let record = AgentRecord {
        agent_id: "fort1agent".into(),
        owner: "fort1owner".into(),
        kind: "generic".into(),
        label: "x".into(),
        algorithm: "ML-DSA-65".into(),
        public_key: "x".into(),
        status: AgentStatus::Stopped,
        created_at: 0,
    };
    // Default: inherit → the registry's current provider (mock).
    let resolved = manager.resolve(&agent_store, &record).unwrap();
    assert_eq!(resolved.provider.name(), "mock");
    assert_eq!(resolved.mode, AccessMode::Inherit);
    // Local: ollama, with the agent's own model choice applied.
    manager
        .save_agent_config(
            &agent_store,
            &AgentLlmConfig { mode: AccessMode::Local, provider: None, model: Some("qwen3:0.6b".into()) },
        )
        .unwrap();
    let resolved = manager.resolve(&agent_store, &record).unwrap();
    assert_eq!(resolved.provider.name(), "ollama");
    assert_eq!(resolved.provider.model(), "qwen3:0.6b");
    assert_eq!(resolved.mode, AccessMode::Local);
    let _ = std::fs::remove_dir_all(&dir);
}

// ============================================================================
// Ledger separation: API usage vs FYX commerce in the usage report
// ============================================================================

#[tokio::test]
async fn usage_report_separates_llm_and_fyx_ledgers() {
    let dir = temp_dir("ledgers");
    let (chain, owner, funder) = fresh_chain_with_owner();
    let runtime = Runtime::open(&dir, chain.clone(), "test-passphrase".into(), LlmBudget::default()).await.unwrap();
    runtime.set_mode(fortress_fap::policy::RuntimeMode::TestnetWrite).await.unwrap();
    let buyer = runtime.create_agent(&funder, "coordinator", "buyer", keystore::ALG_ML_DSA).await.unwrap();
    let seller = runtime.create_agent(&funder, "wallet", "seller", keystore::ALG_ML_DSA).await.unwrap();
    runtime.start_agent(&buyer.agent_id).await.unwrap();
    runtime.start_agent(&seller.agent_id).await.unwrap();
    // Fund the buyer with testnet FYX from the genesis funder.
    let nonce = chain.nonce(owner.address()).unwrap();
    let tx = owner.sign_tx_v2(&buyer.agent_id, 500, nonce as i128, "transfer", CJson::obj(), None, true).unwrap();
    chain.submit(&tx).unwrap();

    // One settled marketplace trade at 25 FYX…
    let listing = runtime
        .marketplace_publish(
            &seller.agent_id,
            fortress_fap::marketplace::ListingInput {
                listing_id: None,
                title: "Wallet report".into(),
                description: "A wallet report.".into(),
                capabilities: vec!["wallet-analysis".into()],
                price_fyx: 25,
                deliverable: "A report.".into(),
            },
        )
        .await
        .unwrap();
    let task = runtime.marketplace_order(&buyer.agent_id, &listing.listing_id, "Report please.", fortress_fap::model::now_unix() + 3600).await.unwrap();
    runtime.commerce_accept(&seller.agent_id, &task.commerce_id).await.unwrap();
    runtime.commerce_submit_work(&seller.agent_id, &task.commerce_id, "report body".to_string(), serde_json::json!({"kind": "data"})).await.unwrap();
    runtime.commerce_accept_completion(&buyer.agent_id, &task.commerce_id).await.unwrap();

    // …and one (mock) LLM call by the seller.
    let t = runtime.submit_task(&seller.agent_id, "Check the chain status.", None).await.unwrap();
    let done = runtime.wait_task(&seller.agent_id, &t.task_id, Duration::from_secs(60)).await.unwrap();
    assert_eq!(done.state, TaskState::Done);

    let report = runtime.usage_report(&seller.agent_id).await.unwrap();
    // LLM side: the seller's API usage lives in the llm block only.
    assert_eq!(report["llm_usage"]["today"]["llm_calls"], 1);
    assert_eq!(report["llm_usage"]["access_mode"], "inherit");
    // FYX side: the settled reward lives in the commerce block only.
    assert_eq!(report["fyx_commerce"]["as_provider"]["settled"], 1);
    assert_eq!(report["fyx_commerce"]["as_provider"]["rewards_earned_fyx"], 25);
    assert_eq!(report["fyx_commerce"]["as_requester"]["rewards_paid_fyx"], 0);
    // The blocks are structurally separate (no cross-contamination).
    assert!(report["llm_usage"].get("fyx_commerce").is_none());
    assert!(report["fyx_commerce"].get("llm_usage").is_none());
    assert!(report["llm_usage"]["today"].get("rewards_earned_fyx").is_none());

    let buyer_report = runtime.usage_report(&buyer.agent_id).await.unwrap();
    assert_eq!(buyer_report["fyx_commerce"]["as_requester"]["rewards_paid_fyx"], 25);
    assert_eq!(buyer_report["fyx_commerce"]["as_provider"]["rewards_earned_fyx"], 0);
    let _ = std::fs::remove_dir_all(&dir);
}
