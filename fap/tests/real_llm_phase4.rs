//! Phase 4 REAL-LLM verification: the agent-economy scenario.
//!
//! `#[ignore]`d and gated on `FAP_REAL_LLM=1` plus a non-empty
//! `OPENAI_API_KEY` in the process environment (the VPS harness
//! pattern: the key is injected into this process's environment in
//! place and never printed, persisted or copied by this harness).
//!
//! COST CAP — CUMULATIVE across all phases (owner correction
//! 2026-11-28): $1.00 total. Prior spend: Stage 1 $0.0069 + Phase 3
//! run1 $0.0078 + run2 $0.0188 = 33,479 µ$. This harness starts its
//! cumulative counter there, refuses to START a new item at or above
//! $0.95 cumulative, and reports the cumulative total.
//!
//! Items:
//!   G. headline economy flow: the Coordinator (funded with testnet
//!      FYX) commissions FORTE contract development from the Developer
//!      Agent → developer accepts (escrow funded) → developer runs the
//!      Phase 3 pipeline with the REAL LLM (generate → compile →
//!      generated tests → audit) → deploy task approved by the human
//!      step → deployed + verified → completion proof referencing the
//!      on-chain contract → mechanical verification → escrow release
//!      → rating recorded.
//!   H. failure flow: a second task is accepted and funded, the
//!      provider declares failure, the escrow refunds the requester.
//!   I. impersonation spot-check: a forged WorkSubmitted envelope
//!      signed by the wrong key is refused by the bus.

mod common;

use common::{owner_tx, temp_dir};
use fortress_fap::agents::coordinator::Coordinator;
use fortress_fap::agents::developer::DraftStatus;
use fortress_fap::chain::{ChainClient, LocalChainClient};
use fortress_fap::commerce::CommerceState;
use fortress_fap::convert::core_obj;
use fortress_fap::keystore::{self, Keystore};
use fortress_fap::llm::{LlmBudget, LlmFuture, LlmProvider, LlmRequest, LlmResponse, OpenAiProvider, ProviderRegistry};
use fortress_fap::model::{AgentMessage, AgentMessageKind, TaskState};
use fortress_fap::runtime::Runtime;
use fortress_core::json::Json as CJson;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Programme-wide hard cap (all phases combined).
const CAP_MICROS: u64 = 1_000_000;
/// Already spent before Phase 4 (Stage 1 + Phase 3 runs 1–2).
const PRIOR_SPEND_MICROS: u64 = 33_479;
/// Never START a new item at or above this cumulative estimate.
const STOP_STARTING_MICROS: u64 = 950_000;
const TASK_TIMEOUT: Duration = Duration::from_secs(300);
const DEVELOP_TIMEOUT: Duration = Duration::from_secs(900);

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
    items: Vec<ItemResult>,
    results_path: String,
    model: String,
}

impl Ctx {
    fn phase4_cost(&self) -> u64 {
        self.records.lock().unwrap().iter().map(|r| r.cost_micros).sum()
    }
    fn cumulative_cost(&self) -> u64 {
        PRIOR_SPEND_MICROS + self.phase4_cost()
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
            "phase4_cost_micros": self.phase4_cost(),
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
    fn record(&mut self, item: &str, passed: bool, detail: String, since: usize, t0: Instant) {
        let recs = self.records.lock().unwrap()[since..].to_vec();
        self.items.push(ItemResult {
            item: item.to_string(),
            passed,
            detail,
            llm_calls: recs.len(),
            tokens_in: recs.iter().map(|r| r.tokens_in).sum(),
            tokens_out: recs.iter().map(|r| r.tokens_out).sum(),
            cost_micros: recs.iter().map(|r| r.cost_micros).sum(),
            llm_latency_ms_total: recs.iter().map(|r| r.latency_ms).sum(),
            wall_ms: t0.elapsed().as_millis() as u64,
        });
        self.flush();
    }
    fn calls_so_far(&self) -> usize {
        self.records.lock().unwrap().len()
    }
}

#[tokio::test]
#[ignore = "real-LLM verification; run explicitly with FAP_REAL_LLM=1 and OPENAI_API_KEY set"]
async fn real_llm_phase4() {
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

    // ---- scenario: one owner, one isolated chain, a funded
    // Coordinator (the requester), a Developer Agent (the provider),
    // and a Wallet Agent (the failing provider of item H).
    let dir = temp_dir("realllm4");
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

    let coord = runtime.create_agent(&owner_address, "coordinator", "p4-coordinator", keystore::ALG_ML_DSA).await.unwrap();
    let dev = runtime.create_agent(&owner_address, "developer", "p4-developer", keystore::ALG_ML_DSA).await.unwrap();
    let wallet = runtime.create_agent(&owner_address, "wallet", "p4-wallet", keystore::ALG_ML_DSA).await.unwrap();
    for a in [&coord, &dev, &wallet] {
        runtime.start_agent(&a.agent_id).await.unwrap();
    }
    // Fund the Coordinator (the buyer) with 500 testnet FYX.
    {
        let nonce = chain.nonce(&owner_address).unwrap();
        let tx = owner.sign_tx_v2(&coord.agent_id, 500, nonce as i128, "transfer", CJson::obj(), None, true).unwrap();
        chain.submit(&tx).unwrap();
    }
    // Grant bound to the developer key (the Phase 3 deploy path).
    {
        let grant = fortress_fap::convert::to_core(&serde_json::json!({
            "algorithm": dev.algorithm, "public_key": dev.public_key,
            "max_transfer": 5, "max_total": 10, "expires_height": 100,
            "allow_recipients": [coord.agent_id],
            "allowed_calls": [{"contract": "fort13333333333333333333333333333333333333333", "methods": ["increment"]}],
            "max_calls": 10, "max_call_gas": 300
        }))
        .unwrap();
        owner_tx(&chain, &owner, "grant_agent", &owner_address, 0, grant);
    }

    let results_path = std::env::var("FAP_LLM_RESULTS4").unwrap_or_else(|_| "fap-llm-phase4-results.json".into());
    let mut ctx = Ctx { records, items: vec![], results_path, model };
    let deadline = fortress_fap::model::now_unix() + 3600;
    let coordinator = Coordinator::new(runtime.clone());

    const SPEC: &str = "Create a FORTE contract named LoyaltyCounter. It has one u64 state field count starting at 0. \
        A public function increment(by: u64) -> u64 that requires by to be between 1 and 100 inclusive, adds by to count, and returns the new count. \
        A public view function get() -> u64 that returns count. No other functions.";

    // ================= Item G: the full economy flow ==================
    if ctx.budget_allows_new_item() {
        let since = ctx.calls_so_far();
        let t0 = Instant::now();
        let mut detail = String::new();
        let mut passed = true;
        // 1) User → Coordinator → Developer: commission the work.
        let task = coordinator
            .offer_service_task(
                &coord.agent_id,
                &dev.agent_id,
                "Develop and deploy a LoyaltyCounter FORTE contract",
                SPEC,
                "A deployed FORTE contract on the isolated testnet, with its address and code hash as the proof.",
                50,
                deadline,
            )
            .await
            .unwrap();
        detail.push_str(&format!("offered={:?} ", task.state));
        // 2) Developer accepts → escrow funded.
        let task = runtime.commerce_accept(&dev.agent_id, &task.commerce_id).await.unwrap();
        let coord_after_funding = chain.balance(&coord.agent_id).unwrap();
        detail.push_str(&format!("after_accept={:?} coord_balance={coord_after_funding} (expect 448) ", task.state));
        passed = passed && task.state == CommerceState::Funded && coord_after_funding == 448;
        // 3) The work itself: Phase 3 pipeline with the real LLM.
        let draft = tokio::time::timeout(DEVELOP_TIMEOUT, runtime.develop_contract(&dev.agent_id, SPEC, 3))
            .await
            .expect("develop timed out")
            .expect("develop failed");
        detail.push_str(&format!(
            "draft={:?} program={:?} code_hash={:?} tests={}/{} audit={:?} ",
            draft.status,
            draft.program_name,
            draft.code_hash,
            draft.test_results.iter().filter(|r| r.passed).count(),
            draft.test_results.len(),
            draft.audit.as_ref().map(|a| a.verdict.clone()),
        ));
        if draft.status == DraftStatus::Ready {
            // 4) Deploy: task → human approval → deployed → verified.
            let contracts_before = chain.contracts_snapshot().unwrap().as_map().map(|m| m.len()).unwrap_or(0);
            let dtask = runtime.submit_deploy_task(&dev.agent_id, &draft.draft_id).await.unwrap();
            let waiting = runtime.wait_task(&dev.agent_id, &dtask.task_id, TASK_TIMEOUT).await.unwrap();
            runtime.approve_task(&dev.agent_id, &dtask.task_id).await.unwrap();
            let done = runtime.wait_terminal(&dev.agent_id, &dtask.task_id, TASK_TIMEOUT).await.unwrap();
            let deployed = runtime.get_draft(&dev.agent_id, &draft.draft_id).await.unwrap();
            let verify = runtime.verify_deployment(&dev.agent_id, &draft.draft_id).await;
            detail.push_str(&format!(
                "deploy_gate={:?} (contracts {contracts_before} before approval) deploy_task={:?} deployed={:?} verify_ok={:?} ",
                waiting.state,
                done.state,
                deployed.deployed_contract,
                verify.as_ref().map(|v| v.ok),
            ));
            passed = passed
                && waiting.state == TaskState::AwaitingApproval
                && done.state == TaskState::Done
                && deployed.status == DraftStatus::Deployed
                && verify.map(|v| v.ok).unwrap_or(false);
            // 5) Completion proof → mechanical verification → release.
            if let (Some(address), Some(code_hash)) = (deployed.deployed_contract.clone(), deployed.code_hash.clone()) {
                let artifact = serde_json::json!({
                    "draft_id": draft.draft_id, "contract_address": address, "code_hash": code_hash,
                })
                .to_string();
                let task = runtime
                    .commerce_submit_work(
                        &dev.agent_id,
                        &task.commerce_id,
                        artifact,
                        serde_json::json!({"kind": "forte_contract", "contract_address": address, "code_hash": code_hash}),
                    )
                    .await
                    .unwrap();
                detail.push_str(&format!("after_submit={:?} ", task.state));
                let task = runtime.commerce_accept_completion(&coord.agent_id, &task.commerce_id).await.unwrap();
                let dev_balance = chain.balance(&dev.agent_id).unwrap();
                detail.push_str(&format!("final={:?} dev_balance={dev_balance} (expect 50) ", task.state));
                passed = passed && task.state == CommerceState::Settled && dev_balance == 50;
                // 6) Rating.
                let rating = runtime.commerce_rate(&coord.agent_id, &task.commerce_id, 5, "delivered as specified").await.unwrap();
                let trust = runtime.trust_score(&dev.agent_id).unwrap();
                detail.push_str(&format!("rating={} trust={:.2} over {} rating(s)", rating.score, trust.trust_score, trust.ratings));
                passed = passed && trust.ratings == 1;
            } else {
                passed = false;
                detail.push_str("missing deployed address/code_hash ");
            }
        } else {
            passed = false;
            detail.push_str("draft not Ready; economy flow blocked at the work stage ");
        }
        // A2A evidence trail.
        let dev_inbox = runtime.inbox(&dev.agent_id).await.unwrap();
        let coord_inbox = runtime.inbox(&coord.agent_id).await.unwrap();
        detail.push_str(&format!(
            "inbox: dev has TaskOffer={} ; coord has OfferAccepted={} WorkSubmitted={}",
            dev_inbox.iter().any(|m| m.kind == AgentMessageKind::TaskOffer),
            coord_inbox.iter().any(|m| m.kind == AgentMessageKind::OfferAccepted),
            coord_inbox.iter().any(|m| m.kind == AgentMessageKind::WorkSubmitted),
        ));
        ctx.record("G_economy_full_flow", passed, detail, since, t0);
    } else {
        ctx.record("G_economy_full_flow", false, "skipped: cumulative cap safety margin reached".into(), ctx.calls_so_far(), Instant::now());
    }

    // ================= Item H: failure → refund =======================
    {
        let since = ctx.calls_so_far();
        let t0 = Instant::now();
        let task = runtime
            .commerce_offer(fortress_fap::commerce::CommerceTerms {
                requester: coord.agent_id.clone(),
                provider: wallet.agent_id.clone(),
                title: "Summarise the wallet state".into(),
                spec: "Produce a one-paragraph wallet summary.".into(),
                deliverable: "A text summary.".into(),
                reward_fyx: 30,
                deadline_unix: deadline,
            })
            .await
            .unwrap();
        let task = runtime.commerce_accept(&wallet.agent_id, &task.commerce_id).await.unwrap();
        let funded_state = task.state.clone();
        let task = runtime.commerce_abort(&wallet.agent_id, &task.commerce_id, "provider failed: cannot complete the work").await.unwrap();
        let coord_balance = chain.balance(&coord.agent_id).unwrap();
        let passed = funded_state == CommerceState::Funded
            && task.state == CommerceState::Refunded
            && coord_balance == 446 // 448 - 32 (funding) + 30 (refund)
            && chain.balance(&wallet.agent_id).unwrap() == 0;
        ctx.record(
            "H_failure_refund",
            passed,
            format!("funded={funded_state:?} final={:?} coord_balance={coord_balance} (expect 446) wallet_balance=0", task.state),
            since,
            t0,
        );
    }

    // ================= Item I: impersonation spot-check ===============
    {
        let since = ctx.calls_so_far();
        let t0 = Instant::now();
        // The wallet agent signs, but the envelope claims to be the
        // developer submitting work: the bus must refuse it.
        let wallet_signer = keystore.unlock(&wallet.agent_id).unwrap();
        let mut forged = AgentMessage {
            message_id: "msg-forged-p4".into(),
            from: dev.agent_id.clone(),
            to: coord.agent_id.clone(),
            kind: AgentMessageKind::WorkSubmitted,
            payload: serde_json::json!({"commerce_id": "commerce-fake", "proof_hash": "00"}),
            sent_at: fortress_fap::model::now_unix(),
            signature: None,
        };
        forged.signature = Some(wallet_signer.sign_message(&fortress_fap::a2a::signing_bytes(&forged)).unwrap());
        let refused = runtime.deliver_message(&forged).await.is_err();
        let inbox_clean = runtime
            .inbox(&coord.agent_id)
            .await
            .unwrap()
            .iter()
            .all(|m| m.message_id != "msg-forged-p4");
        ctx.record(
            "I_impersonation_refused",
            refused && inbox_clean,
            format!("forged WorkSubmitted refused={refused} inbox_clean={inbox_clean}"),
            since,
            t0,
        );
    }

    ctx.flush();
    eprintln!(
        "PHASE4 REAL-LLM: cumulative cost ${:.4} (cap $1.00, prior ${:.4})",
        ctx.cumulative_cost() as f64 / 1_000_000.0,
        PRIOR_SPEND_MICROS as f64 / 1_000_000.0
    );
    let _ = std::fs::remove_dir_all(&dir);
}
