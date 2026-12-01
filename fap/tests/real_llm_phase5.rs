//! Phase 5 REAL-LLM verification: marketplace + SDK + BYOK.
//!
//! `#[ignore]`d and gated on `FAP_REAL_LLM=1` plus a non-empty
//! `OPENAI_API_KEY` in the process environment (the VPS harness
//! pattern: the key is injected into this process's environment in
//! place and never printed, persisted or copied by this harness).
//!
//! COST CAP — CUMULATIVE across all phases (owner correction
//! 2026-11-28): $1.00 total. Prior spend: Stage 1 $0.0069 + Phase 3
//! $0.0078 + $0.0188 + Phase 4 $0.0034 = 36,853 µ$, plus 1,933 µ$
//! from this harness's first three attempts — see
//! PRIOR_SPEND_MICROS. This harness starts its cumulative counter
//! there, refuses to START a new item at or above $0.95 cumulative,
//! and reports the cumulative total.
//!
//! Items:
//!   J. SDK sample-agent flow with a real LLM in the loop: a service
//!      agent is registered, published and ordered entirely through
//!      `fap-sdk` over real HTTP; its work handler submits the order
//!      spec as an instruction task to its own agent, so the task is
//!      planned by the REAL LLM (gpt-5-nano) inside the daemon; the
//!      result is submitted as the deliverable and settles through
//!      escrow (+25 FYX), followed by a rating and trust check.
//!   K. BYOK with the real key: the harness registers the process-env
//!      key, in-process, into a FRESH owner's encrypted vault (the
//!      key value is used only as the registration argument — never
//!      printed or logged). That owner's agent, configured
//!      mode=byok + model gpt-5-nano, completes one small task; the
//!      call's cost is asserted from the agent's own usage counters
//!      (BYOK calls bypass the recording provider, so their cost is
//!      accounted from the usage ledger). A second fresh owner with
//!      NO registered key gets a hard refusal: its byok task never
//!      reaches the LLM (usage llm_calls stays 0) — no fallback to
//!      the first owner's key, ever.

mod common;

use common::temp_dir;
use fap_sdk::service::{ServiceRunner, ServiceWork};
use fap_sdk::{CommerceTask, FapClient, WorkFuture};
use fortress_fap::chain::{ChainClient, LocalChainClient};
use fortress_fap::convert::core_obj;
use fortress_fap::keystore::{self, Keystore};
use fortress_fap::llm::{LlmBudget, LlmFuture, LlmProvider, LlmRequest, OpenAiProvider, ProviderRegistry};
use fortress_fap::llm_access::{AccessMode, AgentLlmConfig};
use fortress_fap::model::TaskState;
use fortress_fap::runtime::Runtime;
use fortress_core::json::Json as CJson;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Programme-wide hard cap (all phases combined).
const CAP_MICROS: u64 = 1_000_000;
/// Already spent before Phase 5 (Stage 1 + Phase 3 + Phase 4 =
/// 36,853 µ$), plus this harness's first three attempts, all fully
/// accounted from their leftover/result ledgers: attempt 1 = 297 µ$
/// (harness bug — the work handler compared the API's snake_case
/// task state against "Done" and spun to its own timeout; the
/// daemon-side flow itself completed), attempt 2 = 740 µ$ (the LLM
/// invented a `read_balance.address` argument and the deterministic
/// plan parser rejected the plan; the harness gained a bounded
/// clarify-and-retry, mirroring Phase 3's repair loop), attempt 3 =
/// 896 µ$ (Item K passed; Item J settled end-to-end but the harness
/// asserted the buyer balance as 448 — a figure copied from Phase
/// 4's 50-FYX case; for a 25-FYX reward the correct value is
/// 473 = 500 − (25 + 2 fees), as the Phase 5 mock tests assert).
const PRIOR_SPEND_MICROS: u64 = 38_786;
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

/// The Phase 5 sample service work: the order spec IS an instruction
/// for the seller agent itself, so fulfilling the order exercises the
/// daemon-side LLM planning path end-to-end.
struct LlmBackedWork;

/// Submit one instruction to the agent and poll it to completion,
/// returning the deliverable artifact (the step results as JSON).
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
                    // Real-LLM planning is stochastic: gpt-5-nano was
                    // observed inventing an `address` argument for
                    // read_balance, which the deterministic plan
                    // parser rightly rejects. One bounded retry with
                    // an explicit clarification (the same pattern as
                    // Phase 3's compile-repair loop), never more.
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

#[derive(serde::Serialize)]
struct ItemResult {
    item: String,
    passed: bool,
    detail: String,
    llm_calls: usize,
    tokens_in: u64,
    tokens_out: u64,
    cost_micros: u64,
    llm_latency_ms_total: u64,
    wall_ms: u64,
}

struct Ctx {
    records: Arc<Mutex<Vec<CallRecord>>>,
    /// Cost of calls that bypass the recording provider (BYOK),
    /// accounted from the agents' own usage ledgers.
    extra_cost_micros: u64,
    items: Vec<ItemResult>,
    results_path: String,
    model: String,
}

impl Ctx {
    fn recorded_cost(&self) -> u64 {
        self.records.lock().unwrap().iter().map(|r| r.cost_micros).sum()
    }
    fn phase5_cost(&self) -> u64 {
        self.recorded_cost() + self.extra_cost_micros
    }
    fn cumulative_cost(&self) -> u64 {
        PRIOR_SPEND_MICROS + self.phase5_cost()
    }
    fn budget_allows_new_item(&self) -> bool {
        self.cumulative_cost() < STOP_STARTING_MICROS
    }
    fn flush(&self) {
        let recs = self.records.lock().unwrap().clone();
        let doc = serde_json::json!({
            "model": self.model,
            "cap_micros_cumulative": CAP_MICROS,
            "prior_spend_micros": PRIOR_SPEND_MICROS,
            "phase5_cost_micros": self.phase5_cost(),
            "phase5_recorded_cost_micros": self.recorded_cost(),
            "phase5_byok_extra_cost_micros": self.extra_cost_micros,
            "cumulative_cost_micros": self.cumulative_cost(),
            "cumulative_cost_usd": self.cumulative_cost() as f64 / 1_000_000.0,
            "stop_starting_micros": STOP_STARTING_MICROS,
            "calls": recs.len(),
            "max_call_latency_ms": recs.iter().map(|r| r.latency_ms).max().unwrap_or(0),
            "mean_call_latency_ms": if recs.is_empty() { 0 } else { recs.iter().map(|r| r.latency_ms).sum::<u64>() / recs.len() as u64 },
            "items": self.items,
        });
        let _ = std::fs::write(&self.results_path, serde_json::to_string_pretty(&doc).unwrap());
    }
    fn record(&mut self, item: &str, passed: bool, detail: String, since: usize, extra_cost: u64, t0: Instant) {
        let recs = self.records.lock().unwrap()[since..].to_vec();
        self.items.push(ItemResult {
            item: item.to_string(),
            passed,
            detail,
            llm_calls: recs.len(),
            tokens_in: recs.iter().map(|r| r.tokens_in).sum(),
            tokens_out: recs.iter().map(|r| r.tokens_out).sum(),
            cost_micros: recs.iter().map(|r| r.cost_micros).sum::<u64>() + extra_cost,
            llm_latency_ms_total: recs.iter().map(|r| r.latency_ms).sum(),
            wall_ms: t0.elapsed().as_millis() as u64,
        });
        self.flush();
    }
    fn calls_so_far(&self) -> usize {
        self.records.lock().unwrap().len()
    }
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

#[tokio::test]
#[ignore = "real-LLM verification; run explicitly with FAP_REAL_LLM=1 and OPENAI_API_KEY set"]
async fn real_llm_phase5() {
    if std::env::var("FAP_REAL_LLM").ok().as_deref() != Some("1") {
        eprintln!("SKIP: FAP_REAL_LLM != 1");
        return;
    }
    let real_key = std::env::var("OPENAI_API_KEY").unwrap_or_default();
    let openai = match OpenAiProvider::from_env() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("SKIP: real provider unavailable: {e}");
            return;
        }
    };
    assert!(!real_key.is_empty(), "OPENAI_API_KEY must be non-empty");
    let model = openai.model().to_string();
    let records = Arc::new(Mutex::new(Vec::new()));
    let recording = Arc::new(RecordingProvider { inner: openai, records: records.clone() });
    let providers = Arc::new(ProviderRegistry::with_providers(vec![recording as Arc<dyn LlmProvider>], "openai"));

    // ---- one owner, one isolated chain, daemon API over real HTTP --
    let dir = temp_dir("realllm5");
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

    let results_path = std::env::var("FAP_LLM_RESULTS5").unwrap_or_else(|_| "fap-llm-phase5-results.json".into());
    let mut ctx = Ctx { records, extra_cost_micros: 0, items: vec![], results_path, model };
    let deadline = fortress_fap::model::now_unix() + 3600;

    // ================= Item J: SDK flow, real LLM does the work =======
    if ctx.budget_allows_new_item() {
        let since = ctx.calls_so_far();
        let t0 = Instant::now();
        let mut detail = String::new();
        let mut passed = true;

        let seller = client.create_agent(&owner_address, "generic", "p5-llm-service").await.unwrap();
        client.start_agent(&seller.agent_id).await.unwrap();
        let buyer = client.create_agent(&owner_address, "wallet", "p5-buyer").await.unwrap();
        client.start_agent(&buyer.agent_id).await.unwrap();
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
                deadline,
            )
            .await
            .unwrap();
        detail.push_str(&format!("order={:?} reward={} ", order.state, order.terms.reward_fyx));
        passed = passed && order.state == "offered" && order.terms.reward_fyx == 25;

        // The seller's runner accepts (escrow funds), runs the work —
        // a real-LLM-planned task inside the daemon — and submits.
        let runner = ServiceRunner::new(client.clone(), seller.agent_id.clone());
        let submitted = runner.poll_once(&LlmBackedWork).await.unwrap();
        detail.push_str(&format!("runner_submitted={:?} ", submitted));
        passed = passed && submitted.as_deref() == Some(order.commerce_id.as_str());

        let settled = client.commerce_accept_completion(&buyer.agent_id, &order.commerce_id).await.unwrap();
        let seller_balance = chain.balance(&seller.agent_id).unwrap();
        let buyer_balance = chain.balance(&buyer.agent_id).unwrap();
        detail.push_str(&format!(
            "final={:?} seller_balance={seller_balance} (expect 25) buyer_balance={buyer_balance} (expect 473 = 500 - (25 + 2 fees)) ",
            settled.state
        ));
        passed = passed && settled.state == "settled" && seller_balance == 25 && buyer_balance == 473;

        client.commerce_rate(&buyer.agent_id, &order.commerce_id, 5, "real-LLM work, delivered").await.unwrap();
        let trust = client.trust(&seller.agent_id).await.unwrap();
        detail.push_str(&format!("trust={:.2} over {} rating(s) (expect 3.50 / 1)", trust.trust_score, trust.ratings));
        passed = passed && (trust.trust_score - 3.5).abs() < 1e-9 && trust.ratings == 1;

        let calls_made = ctx.calls_so_far() - since;
        detail.push_str(&format!("recorded_llm_calls={calls_made} "));
        passed = passed && calls_made >= 1;
        ctx.record("J_sdk_marketplace_real_llm", passed, detail, since, 0, t0);
    } else {
        ctx.record("J_sdk_marketplace_real_llm", false, "skipped: cumulative cap safety margin reached".into(), ctx.calls_so_far(), 0, Instant::now());
    }

    // ================= Item K: BYOK isolation with the real key =======
    if ctx.budget_allows_new_item() {
        let since = ctx.calls_so_far();
        let t0 = Instant::now();
        let mut detail = String::new();
        let mut passed = true;

        // Two fresh owners; only the first gets the (real) key.
        let byok_owner = keystore.create_key(keystore::ALG_ML_DSA).unwrap().address;
        let keyless_owner = keystore.create_key(keystore::ALG_ML_DSA).unwrap().address;
        let fingerprint = runtime.register_byok_key(&byok_owner, "openai", &real_key).unwrap();
        detail.push_str(&format!("fingerprint={fingerprint} (len {}) ", fingerprint.len()));
        passed = passed && fingerprint.len() == 16;
        let view = runtime.user_access_view(&keyless_owner).unwrap();
        detail.push_str(&format!("keyless_owner_view={} ", view));
        passed = passed && view["byok"]["openai"]["registered"] == serde_json::json!(false);

        // Owner 1's agent: byok mode, one small real completion.
        let agent_k = runtime.create_agent(&byok_owner, "generic", "p5-byok", keystore::ALG_ML_DSA).await.unwrap();
        runtime.start_agent(&agent_k.agent_id).await.unwrap();
        runtime
            .set_agent_llm_config(
                &agent_k.agent_id,
                AgentLlmConfig { mode: AccessMode::Byok, provider: Some("openai".into()), model: Some("gpt-5-nano".into()) },
            )
            .await
            .unwrap();
        let usage_before = runtime.usage(&agent_k.agent_id).await.unwrap();
        let task = runtime
            .submit_task(&agent_k.agent_id, "Please check the current chain status and report the height.", None)
            .await
            .unwrap();
        let mut done = runtime.wait_terminal(&agent_k.agent_id, &task.task_id, TASK_TIMEOUT).await.unwrap();
        if done.state == TaskState::Failed
            && done.error.as_deref().unwrap_or("").contains("plan rejected")
        {
            // Same bounded retry as Item J (stochastic planning);
            // the usage delta below spans both attempts.
            let task = runtime
                .submit_task(
                    &agent_k.agent_id,
                    "Please check the current chain status and report the height. (Use read_chain_status only.)",
                    None,
                )
                .await
                .unwrap();
            done = runtime.wait_terminal(&agent_k.agent_id, &task.task_id, TASK_TIMEOUT).await.unwrap();
        }
        let usage_after = runtime.usage(&agent_k.agent_id).await.unwrap();
        let byok_cost = usage_after.llm_cost_micros - usage_before.llm_cost_micros;
        let byok_calls = usage_after.llm_calls - usage_before.llm_calls;
        detail.push_str(&format!(
            "byok_task={:?} byok_calls={byok_calls} byok_cost_micros={byok_cost} ",
            done.state
        ));
        passed = passed && done.state == TaskState::Done && byok_calls >= 1 && byok_cost > 0;
        ctx.extra_cost_micros += byok_cost;

        // Owner 2's agent: byok mode but NO key — hard refusal, and
        // crucially no LLM call is made at all.
        let agent_k3 = runtime.create_agent(&keyless_owner, "generic", "p5-byok-keyless", keystore::ALG_ML_DSA).await.unwrap();
        runtime.start_agent(&agent_k3.agent_id).await.unwrap();
        runtime
            .set_agent_llm_config(
                &agent_k3.agent_id,
                AgentLlmConfig { mode: AccessMode::Byok, provider: Some("openai".into()), model: Some("gpt-5-nano".into()) },
            )
            .await
            .unwrap();
        let task3 = runtime
            .submit_task(&agent_k3.agent_id, "Please check the current chain status and report the height.", None)
            .await
            .unwrap();
        let done3 = runtime.wait_terminal(&agent_k3.agent_id, &task3.task_id, TASK_TIMEOUT).await.unwrap();
        let usage3 = runtime.usage(&agent_k3.agent_id).await.unwrap();
        detail.push_str(&format!(
            "keyless_task={:?} keyless_llm_calls={} pause={:?} error={:?}",
            done3.state, usage3.llm_calls, done3.pause_reason, done3.error
        ));
        passed = passed
            && done3.state != TaskState::Done
            && usage3.llm_calls == 0
            && format!("{:?} {:?}", done3.pause_reason, done3.error).contains("BYOK");
        ctx.record("K_byok_isolation_real_key", passed, detail, since, byok_cost, t0);
    } else {
        ctx.record("K_byok_isolation_real_key", false, "skipped: cumulative cap safety margin reached".into(), ctx.calls_so_far(), 0, Instant::now());
    }

    ctx.flush();
    eprintln!(
        "PHASE5 REAL-LLM: cumulative cost ${:.4} (cap $1.00, prior ${:.4})",
        ctx.cumulative_cost() as f64 / 1_000_000.0,
        PRIOR_SPEND_MICROS as f64 / 1_000_000.0
    );
    let _ = std::fs::remove_dir_all(&dir);
}
