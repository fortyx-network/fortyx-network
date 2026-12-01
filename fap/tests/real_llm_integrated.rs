//! Integrated E2E — REAL-LLM flow (one flow of the Phase 1–5
//! integrated scenario, run with the real model in the loop):
//!
//!   Coordinator (buyer) orders an external service agent's
//!   Marketplace listing entirely through `fap-sdk` over real HTTP →
//!   the agent's SDK runner accepts (escrow funds) → the work is a
//!   read-only instruction planned by the REAL LLM (gpt-5-nano)
//!   inside the daemon → deliverable submitted → Coordinator accepts
//!   → escrow settles in testnet FYX → rating → trust 3.50 → the
//!   seller's audit hash chain verifies.
//!
//! The deterministic (mock) twin of this scenario — including the
//! Coordinator distribution to Wallet/Security/Network, the FORTE
//! development commission, the expiry refund and the capability
//! checks — is `tests/e2e_integrated.rs`.
//!
//! `#[ignore]`d and gated on `FAP_REAL_LLM=1` plus a non-empty
//! `OPENAI_API_KEY` in the process environment (the VPS harness
//! pattern: the key is injected into this process's environment in
//! place and never printed, persisted or copied by this harness).
//!
//! COST CAP — CUMULATIVE across all phases (owner correction
//! 2026-11-28): $1.00 total. Prior spend before this harness:
//! Stage 1 6,881 µ$ + Phase 3 7,780 + 18,818 µ$ + Phase 4 3,374 µ$
//! + Phase 5 attempts 1,933 µ$ + Phase 5 final 557 µ$ = 39,343 µ$
//! ($0.0393). This harness starts its cumulative counter there and
//! refuses to START the item at or above $0.95 cumulative.

mod common;

use common::temp_dir;
use fap_sdk::service::{ServiceRunner, ServiceWork};
use fap_sdk::{CommerceTask, FapClient, WorkFuture};
use fortress_fap::chain::{ChainClient, LocalChainClient};
use fortress_fap::convert::core_obj;
use fortress_fap::keystore::{self, Keystore};
use fortress_fap::llm::{LlmBudget, LlmFuture, LlmProvider, LlmRequest, OpenAiProvider, ProviderRegistry};
use fortress_fap::runtime::Runtime;
use fortress_fap::store::RuntimeStore;
use fortress_core::json::Json as CJson;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Programme-wide hard cap (all phases combined).
const CAP_MICROS: u64 = 1_000_000;
/// Everything spent before this harness (see header): $0.0393.
const PRIOR_SPEND_MICROS: u64 = 39_343;
/// Never START a new item at or above this cumulative estimate.
const STOP_STARTING_MICROS: u64 = 950_000;
const TASK_TIMEOUT: Duration = Duration::from_secs(300);

#[derive(Default, Clone, serde::Serialize)]
struct CallRecord {
    latency_ms: u64,
    tokens_in: u64,
    tokens_out: u64,
    cost_micros: u64,
    model: String,
}

struct RecordingProvider {
    inner: OpenAiProvider,
    records: Arc<Mutex<Vec<CallRecord>>>,
}

impl LlmProvider for RecordingProvider {
    fn name(&self) -> &str {
        "openai"
    }
    fn model(&self) -> &str {
        self.inner.model()
    }
    fn complete<'a>(&'a self, req: &'a LlmRequest) -> LlmFuture<'a> {
        Box::pin(async move {
            let t0 = Instant::now();
            let resp = self.inner.complete(req).await?;
            self.records.lock().unwrap().push(CallRecord {
                latency_ms: t0.elapsed().as_millis() as u64,
                tokens_in: resp.usage.tokens_in,
                tokens_out: resp.usage.tokens_out,
                cost_micros: resp.usage.cost_micros,
                model: resp.model.clone(),
            });
            Ok(resp)
        })
    }
}

/// The service work: the order spec IS an instruction for the seller
/// agent itself, so fulfilling the order exercises the daemon-side
/// real-LLM planning path end-to-end (the Phase 5 Item J pattern).
struct LlmBackedWork;

async fn run_instruction(client: &FapClient, agent_id: &str, instruction: &str) -> Result<String, fap_sdk::SdkError> {
    let submitted = client.submit_task(agent_id, instruction).await?;
    let task_id = submitted["task_id"].as_str().unwrap_or_default().to_string();
    let deadline = Instant::now() + TASK_TIMEOUT;
    loop {
        let t = client.get_task(agent_id, &task_id).await?;
        // TaskState serialises snake_case over the API.
        let state = t["state"].as_str().unwrap_or_default().to_string();
        if state == "done" {
            let results: Vec<serde_json::Value> = t["steps"]
                .as_array()
                .map(|steps| {
                    steps
                        .iter()
                        .map(|s| s["result"].clone())
                        .filter(|r| !r.is_null())
                        .collect()
                })
                .unwrap_or_default();
            return Ok(serde_json::json!({
                "instruction": instruction,
                "agent_task_id": task_id,
                "step_results": results,
            })
            .to_string());
        }
        if matches!(state.as_str(), "failed" | "denied" | "paused" | "awaiting_approval") {
            return Err(fap_sdk::SdkError(format!("agent task ended in state {state}: {}", t["error"])));
        }
        if Instant::now() > deadline {
            return Err(fap_sdk::SdkError("agent task timed out".into()));
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

impl ServiceWork for LlmBackedWork {
    fn execute<'a>(&'a self, client: &'a FapClient, agent_id: &'a str, task: &'a CommerceTask) -> WorkFuture<'a> {
        Box::pin(async move {
            match run_instruction(client, agent_id, &task.terms.spec).await {
                Ok(artifact) => Ok(artifact),
                Err(e) if e.0.contains("plan rejected") => {
                    // Real-LLM planning is stochastic (observed in
                    // Phase 5: the model invented a `read_balance`
                    // argument the deterministic parser rejects). One
                    // bounded retry with an explicit clarification —
                    // the Phase 3 repair-loop pattern — never more.
                    let clarified = format!(
                        "{} (Important: for read_balance, omit the address field entirely so it defaults to your own address.)",
                        task.terms.spec
                    );
                    run_instruction(client, agent_id, &clarified).await
                }
                Err(e) => Err(e),
            }
        })
    }
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

#[tokio::test]
#[ignore = "real-LLM verification; run explicitly with FAP_REAL_LLM=1 and OPENAI_API_KEY set"]
async fn real_llm_integrated() {
    if std::env::var("FAP_REAL_LLM").ok().as_deref() != Some("1") {
        eprintln!("SKIP: FAP_REAL_LLM != 1");
        return;
    }
    let openai = match OpenAiProvider::from_env() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("SKIP: real provider unavailable: {e}");
            return;
        }
    };
    let model = openai.model().to_string();
    let records = Arc::new(Mutex::new(Vec::new()));
    let recording = Arc::new(RecordingProvider { inner: openai, records: records.clone() });
    let providers = Arc::new(ProviderRegistry::with_providers(vec![recording as Arc<dyn LlmProvider>], "openai"));

    let results_path = std::env::var("FAP_LLM_RESULTS_E2E").unwrap_or_else(|_| "fap-llm-e2e-results.json".into());
    let flush = |items: &Vec<serde_json::Value>, recs: &Vec<CallRecord>| {
        let e2e_cost: u64 = recs.iter().map(|r| r.cost_micros).sum();
        let doc = serde_json::json!({
            "model": model,
            "cap_micros_cumulative": CAP_MICROS,
            "prior_spend_micros": PRIOR_SPEND_MICROS,
            "e2e_cost_micros": e2e_cost,
            "cumulative_cost_micros": PRIOR_SPEND_MICROS + e2e_cost,
            "cumulative_cost_usd": (PRIOR_SPEND_MICROS + e2e_cost) as f64 / 1_000_000.0,
            "stop_starting_micros": STOP_STARTING_MICROS,
            "calls": recs.len(),
            "max_call_latency_ms": recs.iter().map(|r| r.latency_ms).max().unwrap_or(0),
            "mean_call_latency_ms": if recs.is_empty() { 0 } else { recs.iter().map(|r| r.latency_ms).sum::<u64>() / recs.len() as u64 },
            "items": items,
        });
        let _ = std::fs::write(&results_path, serde_json::to_string_pretty(&doc).unwrap());
    };

    let mut items: Vec<serde_json::Value> = vec![];
    if PRIOR_SPEND_MICROS >= STOP_STARTING_MICROS {
        items.push(serde_json::json!({
            "item": "L_integrated_marketplace_real_llm", "passed": false,
            "detail": "skipped: cumulative cap safety margin reached",
            "llm_calls": 0, "cost_micros": 0, "wall_ms": 0,
        }));
        flush(&items, &records.lock().unwrap().clone());
        panic!("cumulative cap safety margin reached before starting");
    }

    // ---- one owner, one isolated chain, daemon API over real HTTP --
    let dir = temp_dir("realllm-e2e");
    let keystore = Keystore::open(dir.join("keys"), "test-passphrase".into()).unwrap();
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

    let budget = LlmBudget {
        max_calls_per_day: 120,
        max_tokens_per_day: 800_000,
        max_cost_micros_per_day: CAP_MICROS - PRIOR_SPEND_MICROS,
    };
    let runtime = Runtime::open_with_providers(&dir, chain.clone(), "test-passphrase".into(), budget, providers)
        .await
        .unwrap();
    runtime.set_mode(fortress_fap::policy::RuntimeMode::TestnetWrite).await.unwrap();

    let port = free_port();
    let serve_rt = runtime.clone();
    tokio::spawn(async move {
        let _ = fortress_fap::api::serve(serve_rt, port).await;
    });
    let client = FapClient::new(&format!("http://127.0.0.1:{port}"));
    let mut up = false;
    for _ in 0..100 {
        if client.status().await.is_ok() {
            up = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(up, "daemon API did not come up");

    // ================= Item L: integrated flow, real LLM ============
    let t0 = Instant::now();
    let mut detail = String::new();
    let mut passed = true;

    // Buyer is a Coordinator agent (the integrated scenario's
    // requester); the seller is an external-style service agent.
    // Both are registered through the SDK over real HTTP.
    let buyer = client.create_agent(&owner_address, "coordinator", "e2e-coordinator").await.unwrap();
    client.start_agent(&buyer.agent_id).await.unwrap();
    let seller = client.create_agent(&owner_address, "generic", "e2e-instruction-runner").await.unwrap();
    client.start_agent(&seller.agent_id).await.unwrap();
    // Operator scaffolding: fund the buyer (no SDK minting API).
    {
        let nonce = chain.nonce(&owner_address).unwrap();
        let tx = owner.sign_tx_v2(&buyer.agent_id, 500, nonce as i128, "transfer", CJson::obj(), None, true).unwrap();
        chain.submit(&tx).unwrap();
    }
    let listing = client
        .publish_listing(
            &seller.agent_id,
            "Instruction Runner",
            "Executes a read-only instruction and reports the result.",
            &["task-execution"],
            25,
            "kind:text",
        )
        .await
        .unwrap();
    detail.push_str(&format!("listing={} price={} ", listing.listing_id, listing.price_fyx));
    let found = client
        .search_listings(&fap_sdk::ListingQuery { capability: Some("task-execution".into()), ..Default::default() })
        .await
        .unwrap();
    passed = passed && found.iter().any(|l| l.listing.listing_id == listing.listing_id);
    detail.push_str(&format!("search_hits={} ", found.len()));

    let order = client
        .order_listing(
            &buyer.agent_id,
            &listing.listing_id,
            "Please check the current chain status and your balance, and report both.",
            fortress_fap::model::now_unix() + 3600,
        )
        .await
        .unwrap();
    detail.push_str(&format!("order={:?} reward={} ", order.state, order.terms.reward_fyx));
    passed = passed && order.state == "offered" && order.terms.reward_fyx == 25;

    // The seller's runner accepts (escrow funds), performs the work —
    // a real-LLM-planned task inside the daemon — and submits.
    let runner = ServiceRunner::new(client.clone(), seller.agent_id.clone());
    let submitted = runner.poll_once(&LlmBackedWork).await.unwrap();
    detail.push_str(&format!("runner_submitted={:?} ", submitted));
    passed = passed && submitted.as_deref() == Some(order.commerce_id.as_str());

    let settled = client.commerce_accept_completion(&buyer.agent_id, &order.commerce_id).await.unwrap();
    let seller_balance = chain.balance(&seller.agent_id).unwrap();
    let buyer_balance = chain.balance(&buyer.agent_id).unwrap();
    detail.push_str(&format!(
        "final={:?} seller_balance={seller_balance} (expect 25) buyer_balance={buyer_balance} (expect 473 = 500 − (25 + 2 fees)) ",
        settled.state
    ));
    passed = passed && settled.state == "settled" && seller_balance == 25 && buyer_balance == 473;

    client.commerce_rate(&buyer.agent_id, &order.commerce_id, 5, "real-LLM work, delivered").await.unwrap();
    let trust = client.trust(&seller.agent_id).await.unwrap();
    detail.push_str(&format!("trust={:.2} over {} rating(s) (expect 3.50 / 1) ", trust.trust_score, trust.ratings));
    passed = passed && (trust.trust_score - 3.5).abs() < 1e-9 && trust.ratings == 1;

    // The seller's audit hash chain verifies after the whole flow.
    let store = RuntimeStore::open(&dir).unwrap();
    let seller_store = store.agent_store(&seller.agent_id).unwrap();
    let chain_ok = seller_store.verify_audit_chain().unwrap();
    detail.push_str(&format!("seller_audit_chain_verified={chain_ok} "));
    passed = passed && chain_ok;

    let recs = records.lock().unwrap().clone();
    detail.push_str(&format!("recorded_llm_calls={} ", recs.len()));
    passed = passed && !recs.is_empty();
    items.push(serde_json::json!({
        "item": "L_integrated_marketplace_real_llm",
        "passed": passed,
        "detail": detail,
        "llm_calls": recs.len(),
        "tokens_in": recs.iter().map(|r| r.tokens_in).sum::<u64>(),
        "tokens_out": recs.iter().map(|r| r.tokens_out).sum::<u64>(),
        "cost_micros": recs.iter().map(|r| r.cost_micros).sum::<u64>(),
        "llm_latency_ms_total": recs.iter().map(|r| r.latency_ms).sum::<u64>(),
        "wall_ms": t0.elapsed().as_millis() as u64,
    }));
    flush(&items, &recs);
    eprintln!(
        "E2E REAL-LLM: item L passed={passed}; cumulative cost ${:.4} (cap $1.00, prior ${:.4})",
        (PRIOR_SPEND_MICROS + recs.iter().map(|r| r.cost_micros).sum::<u64>()) as f64 / 1_000_000.0,
        PRIOR_SPEND_MICROS as f64 / 1_000_000.0
    );
    assert!(passed, "item L failed — see results JSON for detail");
    let _ = std::fs::remove_dir_all(&dir);
}
