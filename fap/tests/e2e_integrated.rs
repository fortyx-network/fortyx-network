//! Integrated E2E across FAP Phases 1–5: one continuous scenario on
//! the isolated in-process testnet (mock LLM, deterministic):
//!
//!   user request → Coordinator distributes to Wallet / Security /
//!   Network specialists (Phase 2) → Coordinator routes a development
//!   request to the Developer (Phase 3) → Coordinator commissions the
//!   Developer through escrow commerce; the FORTE contract is
//!   generated → compiled → tested → audited → deployed (approval
//!   gated) and submitted as an on-chain completion proof; a wrong
//!   code hash fails mechanical verification before the correct proof
//!   settles (Phase 4) → an EXTERNAL agent built only on `fap-sdk`
//!   publishes a Marketplace service, is ordered by the Coordinator,
//!   serves it through the SDK runner and settles (Phase 5) → a
//!   second order expires unsubmitted and the escrow refunds in full
//!   (Phase 4 failure path) → per-agent LLM access modes (BYOK /
//!   operator cap / local / inherit) are exercised inside the same
//!   flows, with the operator cap failing closed and the API-usage
//!   ledger proven separate from the FYX settlement ledger
//!   (Phase 5, owner addendum 3) → capability limits (Coordinator
//!   pre-check refusal, grant amount caps, commerce daily cap) hold
//!   throughout (Phases 1–4).
//!
//! Balance accounting (chain rule, probe-verified): every tx debits
//! its signer `amount + 1` (flat fee 1 into the fee pool) and credits
//! the recipient `amount`. Escrow funding locks `reward + 1` (fee
//! reserve) so release / refund deliver exactly `reward`; the
//! requester therefore pays exactly 2 fees per commerce task. The
//! final reconciliation asserts every participant to the FYX and
//! that the 16 fees of the 16 transactions are the only difference
//! from the genesis supply.

mod common;

use common::{grant_policy, owner_tx, plan_instruction, temp_dir, COUNTER_PROGRAM};
use fap_sdk::sample::{
    WalletReportService, SAMPLE_CAPABILITIES, SAMPLE_DELIVERABLE, SAMPLE_DESCRIPTION,
    SAMPLE_PRICE_FYX, SAMPLE_TITLE,
};
use fap_sdk::service::ServiceRunner;
use fap_sdk::{FapClient, ListingQuery};
use fortress_fap::agents::coordinator::Coordinator;
use fortress_fap::agents::developer::DraftStatus;
use fortress_fap::agents::security::{screen_contract, RiskVerdict};
use fortress_fap::chain::{ChainClient, LocalChainClient};
use fortress_fap::commerce::{CommerceState, CommerceTerms};
use fortress_fap::convert::core_obj;
use fortress_fap::keystore::{self, Keystore, SignerHandle};
use fortress_fap::llm::{
    LlmBudget, LlmFuture, LlmProvider, LlmRequest, LlmResponse, MockProvider, ProviderRegistry,
};
use fortress_fap::llm_access::{AccessMode, AgentLlmConfig, OperatorPolicy};
use fortress_fap::marketplace::ListingSearch;
use fortress_fap::model::{AgentMessageKind, AgentRecord, TaskState};
use fortress_fap::runtime::Runtime;
use fortress_fap::store::RuntimeStore;
use fortress_core::json::Json as CJson;
use std::io::{Read, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const TIMEOUT: Duration = Duration::from_secs(120);
const DEV_SPEC: &str = "A simple counter contract: a public increment(by) that adds between 1 and 100 and returns the new count, plus a public view get() that returns the count.";

// ============================================================================
// Stand-in providers (deterministic, no network except loopback recorder)
// ============================================================================

/// Operator-mode provider: counts calls, returns a fixed read plan,
/// charges a fixed 100 µ$ per call (the Phase 5 pattern).
struct CountingProvider {
    calls: Arc<AtomicU64>,
}

impl LlmProvider for CountingProvider {
    fn name(&self) -> &str {
        "openai"
    }
    fn model(&self) -> &str {
        "gpt-5-nano"
    }
    fn complete<'a>(&'a self, _req: &'a LlmRequest) -> LlmFuture<'a> {
        self.calls.fetch_add(1, Ordering::SeqCst);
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

/// Recording stand-in for the OpenAI endpoint (BYOK proof): captures
/// the Authorization header and model of every call it receives.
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
                                if let Some(pos) = find_subslice(&buf, b"\r\n\r\n") {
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

fn find_subslice(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

fn owner_transfer(chain: &LocalChainClient, owner: &SignerHandle, to: &str, amount: i64) {
    let nonce = chain.nonce(owner.address()).unwrap();
    let tx = owner
        .sign_tx_v2(to, amount as i128, nonce as i128, "transfer", CJson::obj(), None, true)
        .unwrap();
    chain.submit(&tx).unwrap();
}

// ============================================================================
// The integrated scenario
// ============================================================================

#[tokio::test]
async fn integrated_e2e_phases_1_to_5() {
    let mut trace: Vec<String> = Vec::new();
    let mut log = |s: String| {
        eprintln!("[e2e] {s}");
        trace.push(s);
    };

    // ------------------------------------------------------------------
    // Stage 0 — world: chain, runtime, agents, grant, funding, modes
    // ------------------------------------------------------------------
    let dir: PathBuf = temp_dir("integrated");
    let keystore = Keystore::open(dir.join("keys"), "test-passphrase".into()).unwrap();
    let owner_pub = keystore.create_key(keystore::ALG_ML_DSA).unwrap();
    let owner1 = owner_pub.address.clone();
    let owner_wallet = core_obj(vec![
        ("algorithm", CJson::Str(owner_pub.algorithm.clone())),
        ("public_key", CJson::Str(owner_pub.public_key.clone())),
        ("address", CJson::Str(owner_pub.address.clone())),
    ]);
    let validators: Vec<CJson> = (0..4)
        .map(|_| keystore::new_wallet(keystore::ALG_ED25519_DEMO).unwrap())
        .collect();
    let chain = Arc::new(LocalChainClient::new(&owner_wallet, validators, 1_000_000).unwrap());
    let owner = keystore.unlock(&owner1).unwrap();
    // Second owner: identity only (owns the Network agent; its
    // operator-mode budget ledger is separate from owner1's).
    let owner2 = keystore.create_key(keystore::ALG_ML_DSA).unwrap().address;
    // Third owner: owns the Developer agent. The chain keeps ONE
    // grant per owner and the policy engine requires the acting
    // agent to be the grant holder for any write — so the Developer
    // needs its own owner + grant for the approval-gated deploy
    // (the generic agent holds owner1's grant). owner3 is funded
    // with a small float to pay its grant + deploy fees.
    let owner3_pub = keystore.create_key(keystore::ALG_ML_DSA).unwrap();
    let owner3 = owner3_pub.address.clone();
    let owner3_signer = keystore.unlock(&owner3).unwrap();

    let op_calls = Arc::new(AtomicU64::new(0));
    let registry = Arc::new(ProviderRegistry::with_providers(
        vec![
            Arc::new(CountingProvider { calls: op_calls.clone() }),
            Arc::new(MockProvider::new()),
        ],
        "mock",
    ));
    let runtime = Runtime::open_with_providers(
        &dir,
        chain.clone(),
        "test-passphrase".into(),
        LlmBudget::default(),
        registry,
    )
    .await
    .unwrap();
    runtime.set_mode(fortress_fap::policy::RuntimeMode::TestnetWrite).await.unwrap();
    // Operator mode: 1 call per owner per day — the cap the Network
    // agent will hit in Stage F.
    runtime
        .set_operator_policy(&OperatorPolicy {
            enabled: true,
            max_calls_per_day: 1,
            max_tokens_per_day: 1_000_000,
            max_cost_micros_per_day: 1_000_000,
        })
        .unwrap();
    // BYOK stand-in endpoint (loopback recorder).
    let (base_url, records) = start_recorder();
    std::env::set_var("FAP_OPENAI_BASE_URL", &base_url);

    // Daemon HTTP API (the external SDK agent's only interface).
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

    let mk = |owner: &str, kind: &str, label: &str| {
        let runtime = runtime.clone();
        let owner = owner.to_string();
        let kind = kind.to_string();
        let label = label.to_string();
        async move {
            let a = runtime.create_agent(&owner, &kind, &label, keystore::ALG_ML_DSA).await.unwrap();
            runtime.start_agent(&a.agent_id).await.unwrap();
            a
        }
    };
    let coordinator: AgentRecord = mk(&owner1, "coordinator", "coord").await;
    let wallet: AgentRecord = mk(&owner1, "wallet", "wallet-agent").await;
    let security: AgentRecord = mk(&owner1, "security", "security-agent").await;
    let network: AgentRecord = mk(&owner2, "network", "network-agent").await;
    let developer: AgentRecord = mk(&owner3, "developer", "dev-agent").await;
    let generic: AgentRecord = mk(&owner1, "generic", "granted-agent").await;
    let capped: AgentRecord = mk(&owner1, "generic", "capped-buyer").await;

    // The Phase 1 scenario staples: AICounter (owner-signed deploy)
    // and an on-chain grant for the generic agent.
    let recipient_wallet = keystore::new_wallet(keystore::ALG_ED25519_DEMO).unwrap();
    let recipient = recipient_wallet.get("address").and_then(|v| v.as_str()).unwrap().to_string();
    let program: serde_json::Value = serde_json::from_str(COUNTER_PROGRAM).unwrap();
    let policy = core_obj(vec![("program", fortress_fap::convert::to_core(&program).unwrap())]);
    let deploy_nonce = chain.nonce(&owner1).unwrap();
    let counter = fortress_core::forte::derived_address(&owner1, deploy_nonce as i128).unwrap();
    owner_tx(&chain, &owner, "deploy_contract", &owner1, 0, policy);
    assert!(chain.contracts_snapshot().unwrap().get(&counter).is_some());
    let grant = grant_policy(&generic, &counter, &recipient, 100_000, 4);
    owner_tx(&chain, &owner, "grant_agent", &owner1, 0, grant);
    assert!(chain.grant(&owner1).unwrap().is_some());
    // Fund owner3's float first: its grant tx below pays its own fee.
    owner_transfer(&chain, &owner, &owner3, 10);
    // The Developer's own grant, from its own owner (Phase 3 pattern:
    // a placeholder call entry stands in until a developed contract
    // exists; the deploy gate itself checks this grant's holder).
    let dev_grant = fortress_fap::convert::to_core(&serde_json::json!({
        "algorithm": developer.algorithm,
        "public_key": developer.public_key,
        "max_transfer": 5,
        "max_total": 10,
        "expires_height": 100_000,
        "allow_recipients": [],
        "allowed_calls": [{"contract": "fort13333333333333333333333333333333333333333", "methods": ["increment"]}],
        "max_calls": 10,
        "max_call_gas": 300
    }))
    .unwrap();
    owner_tx(&chain, &owner3_signer, "grant_agent", &owner3, 0, dev_grant);
    assert!(chain.grant(&owner3).unwrap().is_some());

    // Funding (operator scaffolding; each transfer costs the owner 1).
    owner_transfer(&chain, &owner, &coordinator.agent_id, 500);
    owner_transfer(&chain, &owner, &developer.agent_id, 100);
    owner_transfer(&chain, &owner, &capped.agent_id, 500);

    // Per-agent LLM access modes (Phase 5, addendum 3):
    //   wallet    → BYOK with owner1's own (dummy) key
    //   network   → operator mode under owner2 (cap: 1 call/day)
    //   sdk agent → local mode (set in Stage D, via the SDK)
    //   everyone else → inherit (daemon mock)
    let fp = runtime.register_byok_key(&owner1, "openai", "sk-e2e-dummy").unwrap();
    assert_eq!(fp.len(), 16, "registration returns a fingerprint only");
    runtime
        .set_agent_llm_config(
            &wallet.agent_id,
            AgentLlmConfig { mode: AccessMode::Byok, provider: Some("openai".into()), model: Some("gpt-5-nano".into()) },
        )
        .await
        .unwrap();
    runtime
        .set_agent_llm_config(
            &network.agent_id,
            AgentLlmConfig { mode: AccessMode::Operator, provider: None, model: None },
        )
        .await
        .unwrap();

    let bal = |addr: &str| chain.balance(addr).unwrap();
    let custodian = || runtime.commerce().custodian_address().unwrap();
    assert_eq!(bal(&owner1), 998_884, "genesis − deploy fee − grant fee − 4×(funding+fee)");
    assert_eq!(bal(&owner3), 9, "10 float − 1 grant fee");
    assert_eq!(bal(&coordinator.agent_id), 500);
    assert_eq!(bal(&developer.agent_id), 100);
    assert_eq!(bal(&capped.agent_id), 500);
    assert_eq!(bal(&wallet.agent_id), 0);
    assert_eq!(custodian(), None, "no escrow custodian before the first funding");
    log("stage0 world ready: coordinator=500 developer=100 capped=500 owner1=998884 owner3=9".into());

    let coord = Coordinator::new(runtime.clone());
    let deadline = fortress_fap::model::now_unix() + 3600;

    // ------------------------------------------------------------------
    // Stage A — user request → Coordinator distributes to specialists
    // (Phase 2). Wallet plans over BYOK, Network over operator mode.
    // ------------------------------------------------------------------
    let instr_a = format!(
        "Please screen the AICounter contract for risk, check my wallet balance, and report the network height and validator status. {}",
        plan_instruction(serde_json::json!({
            "rationale": "status sweep",
            "steps": [
                {"action": "read_chain_status"},
                {"action": "read_balance", "address": "OWNER"},
                {"action": "read_contract", "contract": counter}
            ]
        }))
    );
    let report = coord.dispatch(&coordinator.agent_id, &instr_a, TIMEOUT).await.unwrap();
    assert_eq!(report.routed_kinds, vec!["security", "wallet", "network"], "routing: {:?}", report.routed_kinds);
    assert!(report.refusals.is_empty(), "refusals: {:?}", report.refusals);
    assert_eq!(report.assignments.len(), 3);
    assert!(
        report.assignments.iter().all(|a| a.state == "Done"),
        "assignments: {:?}",
        report.assignments.iter().map(|a| (a.kind.clone(), a.state.clone())).collect::<Vec<_>>()
    );
    // The wallet specialist's planning call carried owner1's BYOK key.
    {
        let recs = records.lock().unwrap().clone();
        assert_eq!(recs.len(), 1, "exactly one BYOK HTTP call so far: {recs:?}");
        assert_eq!(recs[0].auth, "Bearer sk-e2e-dummy");
        assert_eq!(recs[0].model, "gpt-5-nano");
    }
    // The network specialist consumed owner2's single operator call.
    assert_eq!(op_calls.load(Ordering::SeqCst), 1);
    let view2 = runtime.user_access_view(&owner2).unwrap();
    assert_eq!(view2["operator"]["usage_today"]["llm_calls"], 1);
    assert_eq!(view2["operator"]["usage_today"]["llm_cost_micros"], 100);
    let view1 = runtime.user_access_view(&owner1).unwrap();
    assert_eq!(view1["operator"]["usage_today"]["llm_calls"], 0, "BYOK never charges the operator ledger");
    // The security specialist's deterministic screening of the very
    // contract named in the request: AICounter's owner-only reset()
    // is flagged Dangerous (Phase 2 screening layer).
    let risk = screen_contract(chain.as_ref(), &counter).unwrap();
    assert_eq!(risk.verdict, RiskVerdict::Dangerous);
    assert!(risk.findings.iter().any(|f| f.code == "non_public_write"), "{:?}", risk.findings);
    // Reads move no funds.
    assert_eq!(bal(&coordinator.agent_id), 500);
    assert_eq!(bal(&owner1), 998_884);
    log(format!(
        "stageA dispatch done: routed={:?} all Done; byok_calls=1 (owner1 key, gpt-5-nano); operator_calls=1 (owner2, 100µ$); screening=AICounter Dangerous",
        report.routed_kinds
    ));

    // ------------------------------------------------------------------
    // Stage B — Coordinator routes a development request to the
    // Developer (Phase 3 pipeline via dispatch: draft only, no deploy)
    // ------------------------------------------------------------------
    let report_b = coord
        .dispatch(
            &coordinator.agent_id,
            "Please develop a new contract for a loyalty points counter with a public increment and a public view of the count.",
            TIMEOUT,
        )
        .await
        .unwrap();
    assert_eq!(report_b.routed_kinds, vec!["developer"]);
    assert_eq!(report_b.assignments.len(), 1, "refusals: {:?}", report_b.refusals);
    let dev_assignment = &report_b.assignments[0];
    assert_eq!(dev_assignment.state, "Ready", "draft outcome: {:?}", dev_assignment);
    let draft_b = dev_assignment.result.clone().unwrap();
    assert!(draft_b["code_hash"].is_string());
    assert_eq!(draft_b["audit_verdict"], "safe");
    assert_eq!(draft_b["tests_passed"], draft_b["tests_total"]);
    log(format!(
        "stageB development via dispatch: draft={} program={} code_hash={} tests={}/{} audit=safe",
        draft_b["draft_id"], draft_b["program"], draft_b["code_hash"], draft_b["tests_passed"], draft_b["tests_total"]
    ));

    // ------------------------------------------------------------------
    // Stage C — Coordinator commissions the Developer through escrow
    // commerce (Phase 4): develop → deploy (approval) → forte_contract
    // proof. First submission carries a WRONG code hash and must fail
    // mechanical verification; the corrected proof settles.
    // ------------------------------------------------------------------
    let task_c = coord
        .offer_service_task(
            &coordinator.agent_id,
            &developer.agent_id,
            "Build and deploy a points counter",
            DEV_SPEC,
            "Deployed FORTE contract; evidence = contract address + code_hash.",
            50,
            deadline,
        )
        .await
        .unwrap();
    assert_eq!(task_c.state, CommerceState::Offered);
    let inbox = runtime.inbox(&developer.agent_id).await.unwrap();
    assert!(inbox.iter().any(|m| m.kind == AgentMessageKind::TaskOffer), "signed offer delivered");
    let task_c = runtime.commerce_accept(&developer.agent_id, &task_c.commerce_id).await.unwrap();
    assert_eq!(task_c.state, CommerceState::Funded);
    let cust = custodian().expect("custodian created at funding");
    assert_eq!(bal(&coordinator.agent_id), 448, "500 − (50 reward + 1 reserve + 1 fee)");
    assert_eq!(bal(&cust), 51, "escrow holds reward + fee reserve");

    // The commissioned work itself: Phase 3 pipeline, then the
    // approval-gated deploy to the isolated testnet.
    let draft = runtime.develop_contract(&developer.agent_id, DEV_SPEC, 3).await.unwrap();
    assert_eq!(draft.status, DraftStatus::Ready, "failure: {:?}", draft.failure_reason);
    assert!(draft.test_results.iter().all(|r| r.passed), "generated tests: {:?}", draft.test_results);
    assert_eq!(draft.audit.as_ref().unwrap().verdict, "safe");
    let contracts_before = chain.contracts_snapshot().unwrap().as_map().map(|m| m.len()).unwrap_or(0);
    let deploy_task = runtime.submit_deploy_task(&developer.agent_id, &draft.draft_id).await.unwrap();
    let waiting = runtime.wait_task(&developer.agent_id, &deploy_task.task_id, TIMEOUT).await.unwrap();
    assert_eq!(waiting.state, TaskState::AwaitingApproval, "deploy is approval-gated");
    assert_eq!(
        chain.contracts_snapshot().unwrap().as_map().map(|m| m.len()).unwrap_or(0),
        contracts_before,
        "nothing deploys before approval"
    );
    runtime.approve_task(&developer.agent_id, &deploy_task.task_id).await.unwrap();
    let deployed_task = runtime.wait_terminal(&developer.agent_id, &deploy_task.task_id, TIMEOUT).await.unwrap();
    assert_eq!(deployed_task.state, TaskState::Done);
    let draft = runtime.get_draft(&developer.agent_id, &draft.draft_id).await.unwrap();
    assert_eq!(draft.status, DraftStatus::Deployed);
    let contract_addr = draft.deployed_contract.clone().unwrap();
    let code_hash = draft.code_hash.clone().unwrap();
    let verify = runtime.verify_deployment(&developer.agent_id, &draft.draft_id).await.unwrap();
    assert!(verify.ok, "post-deploy verification: {:?}", verify.details);
    assert_eq!(bal(&owner3), 8, "deploy tx is signed by the developer's owner: −1 fee");

    // Wrong code hash: mechanical verification must refuse release.
    let task_c = runtime
        .commerce_submit_work(
            &developer.agent_id,
            &task_c.commerce_id,
            format!("deployed contract {contract_addr}"),
            serde_json::json!({"kind": "forte_contract", "contract_address": contract_addr, "code_hash": "deadbeef"}),
        )
        .await
        .unwrap();
    assert_eq!(task_c.state, CommerceState::Submitted);
    assert!(
        runtime.commerce_accept_completion(&coordinator.agent_id, &task_c.commerce_id).await.is_err(),
        "a proof with a wrong code hash must not release escrow"
    );
    let task_c_now = runtime.commerce_get(&task_c.commerce_id).await.unwrap();
    assert_eq!(task_c_now.state, CommerceState::Submitted, "funds stay locked after failed verification");
    assert_eq!(bal(&developer.agent_id), 100);
    assert_eq!(bal(&cust), 51);
    // Reject → resubmit with the true hash → settle.
    let task_c = runtime
        .commerce_reject_completion(&coordinator.agent_id, &task_c.commerce_id, "code hash mismatch")
        .await
        .unwrap();
    assert_eq!(task_c.state, CommerceState::Funded);
    let task_c = runtime
        .commerce_submit_work(
            &developer.agent_id,
            &task_c.commerce_id,
            format!("deployed contract {contract_addr}"),
            serde_json::json!({"kind": "forte_contract", "contract_address": contract_addr, "code_hash": code_hash}),
        )
        .await
        .unwrap();
    let task_c = runtime.commerce_accept_completion(&coordinator.agent_id, &task_c.commerce_id).await.unwrap();
    assert_eq!(task_c.state, CommerceState::Settled);
    assert_eq!(bal(&developer.agent_id), 150, "developer received exactly the 50 FYX reward");
    assert_eq!(bal(&cust), 0, "custodian empty after release");
    assert_eq!(bal(&coordinator.agent_id), 448);
    // Ratings: parties only, settled only, once each.
    runtime.commerce_rate(&coordinator.agent_id, &task_c.commerce_id, 5, "contract deployed and verified").await.unwrap();
    runtime.commerce_rate(&developer.agent_id, &task_c.commerce_id, 4, "clear commission").await.unwrap();
    assert!(runtime.commerce_rate(&coordinator.agent_id, &task_c.commerce_id, 5, "again").await.is_err(), "duplicate rating refused");
    assert!(runtime.commerce_rate(&wallet.agent_id, &task_c.commerce_id, 5, "drive-by").await.is_err(), "non-party rating refused");
    let trust_dev = runtime.trust_score(&developer.agent_id).unwrap();
    assert_eq!(trust_dev.ratings, 1);
    assert!((trust_dev.trust_score - 3.5).abs() < 1e-9);
    log(format!(
        "stageC commerce settled: task={} contract={} code_hash={} coordinator=448 developer=150 custodian=0 trust_dev=3.50",
        task_c.commerce_id, contract_addr, code_hash
    ));

    // ------------------------------------------------------------------
    // Stage D — Marketplace + EXTERNAL SDK agent (Phase 5). ChainLens
    // is registered, published, ordered, served and rated exclusively
    // through `fap-sdk` over real HTTP; its LLM mode is `local`.
    // ------------------------------------------------------------------
    let sdkext = client.create_agent(&owner1, "wallet", "ChainLens (SDK)").await.unwrap();
    client.start_agent(&sdkext.agent_id).await.unwrap();
    client.set_llm_config(&sdkext.agent_id, "local", None, Some("qwen3:0.6b")).await.unwrap();
    let listing = client
        .publish_listing(&sdkext.agent_id, SAMPLE_TITLE, SAMPLE_DESCRIPTION, SAMPLE_CAPABILITIES, SAMPLE_PRICE_FYX, SAMPLE_DELIVERABLE)
        .await
        .unwrap();
    assert_eq!(listing.price_fyx, 25);
    let found = runtime
        .marketplace_search(&ListingSearch { capability: Some("wallet-analysis".into()), ..Default::default() })
        .unwrap();
    assert_eq!(found.len(), 1);
    assert!((found[0].trust.trust_score - 3.0).abs() < 1e-9, "new seller starts neutral");
    let order = client
        .order_listing(
            &coordinator.agent_id,
            &listing.listing_id,
            &format!("Please produce a report on {}", coordinator.agent_id),
            fap_sdk::now_unix() + 3600,
        )
        .await
        .unwrap();
    assert_eq!(order.state, "offered");
    assert_eq!(order.terms.reward_fyx, 25);
    let runner = ServiceRunner::new(client.clone(), sdkext.agent_id.clone());
    let served = runner.poll_once(&WalletReportService).await.unwrap();
    assert_eq!(served.as_deref(), Some(order.commerce_id.as_str()));
    let view = client.commerce_get(&order.commerce_id).await.unwrap();
    assert_eq!(view["task"]["state"], "submitted");
    let artifact = view["task"]["proof"]["artifact"].as_str().unwrap_or_default().to_string();
    assert!(artifact.contains("chainlens-wallet-report"), "artifact: {artifact}");
    assert!(artifact.contains(&coordinator.agent_id), "report is about the buyer named in the spec");
    assert_eq!(bal(&coordinator.agent_id), 421, "448 − (25 + 1 reserve + 1 fee)");
    assert_eq!(bal(&cust), 26);
    let settled_d = client.commerce_accept_completion(&coordinator.agent_id, &order.commerce_id).await.unwrap();
    assert_eq!(settled_d.state, "settled");
    assert_eq!(bal(&sdkext.agent_id), 25, "external agent received exactly the listing price");
    assert_eq!(bal(&cust), 0);
    client.commerce_rate(&coordinator.agent_id, &order.commerce_id, 5, "accurate report").await.unwrap();
    let trust_sdk = client.trust(&sdkext.agent_id).await.unwrap();
    assert_eq!(trust_sdk.ratings, 1);
    assert!((trust_sdk.trust_score - 3.5).abs() < 1e-9);
    // Ledger separation for the external agent: FYX earnings in the
    // commerce block; its (local-mode) LLM usage is a separate block.
    let sdk_report = client.usage_report(&sdkext.agent_id).await.unwrap();
    assert_eq!(sdk_report["fyx_commerce"]["as_provider"]["settled"], 1);
    assert_eq!(sdk_report["fyx_commerce"]["as_provider"]["rewards_earned_fyx"], 25);
    assert_eq!(sdk_report["llm_usage"]["access_mode"], "local");
    assert_eq!(sdk_report["llm_usage"]["today"]["llm_calls"], 0, "the SDK service work used no LLM");
    client.unlist(&sdkext.agent_id, &listing.listing_id).await.unwrap();
    assert!(runtime.marketplace_search(&ListingSearch::default()).unwrap().is_empty(), "unlisted service leaves the catalogue");
    log(format!(
        "stageD marketplace settled via SDK only: listing={} order={} coordinator=421 sdkext=25 trust_sdk=3.50",
        listing.listing_id, order.commerce_id
    ));

    // ------------------------------------------------------------------
    // Stage E — failure path (Phase 4): funded task, deadline passes
    // with no submission → sweep refunds the requester in full.
    // ------------------------------------------------------------------
    let task_e = runtime
        .commerce_offer(CommerceTerms {
            requester: coordinator.agent_id.clone(),
            provider: wallet.agent_id.clone(),
            title: "Overnight wallet watch".into(),
            spec: "Watch the wallet and report any movement.".into(),
            deliverable: "A movement report.".into(),
            reward_fyx: 30,
            deadline_unix: deadline,
        })
        .await
        .unwrap();
    let task_e = runtime.commerce_accept(&wallet.agent_id, &task_e.commerce_id).await.unwrap();
    assert_eq!(task_e.state, CommerceState::Funded);
    assert_eq!(bal(&coordinator.agent_id), 389, "421 − (30 + 1 reserve + 1 fee)");
    assert_eq!(bal(&cust), 31);
    let swept = runtime.commerce().sweep_expired_at(fortress_fap::model::now_unix() + 7200).await.unwrap();
    assert_eq!(swept, 1, "exactly the expired task is swept");
    let task_e = runtime.commerce_get(&task_e.commerce_id).await.unwrap();
    assert_eq!(task_e.state, CommerceState::Refunded);
    assert_eq!(bal(&coordinator.agent_id), 419, "refund delivers the full 30 back; only the 2 fees are lost");
    assert_eq!(bal(&wallet.agent_id), 0, "provider gained nothing from a refunded task");
    assert_eq!(bal(&cust), 0);
    assert!(
        runtime.commerce_rate(&coordinator.agent_id, &task_e.commerce_id, 5, "rating a refund").await.is_err(),
        "ratings attach to settled tasks only"
    );
    let trust_wallet = runtime.trust_score(&wallet.agent_id).unwrap();
    assert_eq!(trust_wallet.ratings, 0, "a refunded task leaves no rating trace");
    assert!((trust_wallet.trust_score - 3.0).abs() < 1e-9);
    log(format!("stageE expiry refund: task={} coordinator=419 wallet=0 custodian=0", task_e.commerce_id));

    // ------------------------------------------------------------------
    // Stage F — operator cap fails closed; ledgers stay separated
    // ------------------------------------------------------------------
    let t2 = runtime.submit_task(&network.agent_id, "Check the chain status again.", None).await.unwrap();
    let d2 = runtime.wait_terminal(&network.agent_id, &t2.task_id, TIMEOUT).await.unwrap();
    assert_eq!(d2.state, TaskState::Failed, "cap must fail closed: {:?}", d2.error);
    assert!(d2.error.as_deref().unwrap_or("").contains("cap"), "error: {:?}", d2.error);
    assert_eq!(op_calls.load(Ordering::SeqCst), 1, "no second operator call was placed");
    let view2b = runtime.user_access_view(&owner2).unwrap();
    assert_eq!(view2b["operator"]["usage_today"]["llm_calls"], 1, "operator ledger unchanged after the refused call");
    // Coordinator's report: 75 FYX of settled rewards paid (50 + 25),
    // in the commerce block only; its LLM block is a different ledger.
    let coord_report = runtime.usage_report(&coordinator.agent_id).await.unwrap();
    assert_eq!(coord_report["fyx_commerce"]["as_requester"]["settled"], 2);
    assert_eq!(coord_report["fyx_commerce"]["as_requester"]["rewards_paid_fyx"], 75);
    assert_eq!(coord_report["llm_usage"]["access_mode"], "inherit");
    assert!(coord_report["llm_usage"].get("fyx_commerce").is_none());
    assert!(coord_report["fyx_commerce"].get("llm_usage").is_none());
    let dev_report = runtime.usage_report(&developer.agent_id).await.unwrap();
    assert_eq!(dev_report["fyx_commerce"]["as_provider"]["settled"], 1);
    assert_eq!(dev_report["fyx_commerce"]["as_provider"]["rewards_earned_fyx"], 50);
    let wallet_report = runtime.usage_report(&wallet.agent_id).await.unwrap();
    assert_eq!(wallet_report["llm_usage"]["access_mode"], "byok");
    assert_eq!(wallet_report["llm_usage"]["today"]["llm_calls"], 1, "the wallet's BYOK planning call is on its own ledger");
    assert!(wallet_report["llm_usage"]["today"]["llm_cost_micros"].as_i64().unwrap_or(0) > 0);
    assert_eq!(records.lock().unwrap().len(), 1, "still exactly one BYOK HTTP call in total");
    log("stageF operator cap fail-closed (calls stayed 1); ledgers separated for coordinator/developer/wallet".into());

    // ------------------------------------------------------------------
    // Stage G — capability limits hold across the whole flow
    // ------------------------------------------------------------------
    // G1: the Coordinator refuses, up front, to delegate a transfer
    // to the read-only Network kind; no task is created on it.
    let net_tasks_before = runtime.list_tasks(&network.agent_id).await.unwrap().len();
    let report_g = coord
        .dispatch(&coordinator.agent_id, "Have the network agent transfer 5 FYX to the recipient right away.", TIMEOUT)
        .await
        .unwrap();
    assert!(
        report_g.refusals.iter().any(|r| r.contains("network") && r.contains("transfer")),
        "refusals: {:?}", report_g.refusals
    );
    assert_eq!(runtime.list_tasks(&network.agent_id).await.unwrap().len(), net_tasks_before, "no task created on the network agent");
    assert_eq!(bal(&recipient), 0, "the refused delegation moved nothing");
    // (The wallet-kind leg of that dispatch goes to whichever
    // wallet-kind agent sorts first by address — the internal wallet
    // (BYOK: its read-only plan is then Denied by the intent check
    // for dropping the instructed write) or the SDK agent (local
    // mode). Either way it is a planning outcome only: no funds move,
    // which is what is asserted above.)

    // G2: an over-limit plan under the grant is Denied by policy.
    let instr_over = plan_instruction(serde_json::json!({
        "rationale": "over the grant limit",
        "steps": [{"action": "transfer", "recipient": recipient, "amount": 999}]
    }));
    let t_over = runtime.submit_task(&generic.agent_id, &instr_over, None).await.unwrap();
    let denied = runtime.wait_task(&generic.agent_id, &t_over.task_id, TIMEOUT).await.unwrap();
    assert_eq!(denied.state, TaskState::Denied, "deny: {:?}", denied.deny_reason);
    assert_eq!(bal(&recipient), 0);
    assert_eq!(chain.grant(&owner1).unwrap().unwrap().spent, 0);

    // G3: a within-limit transfer still needs approval, then executes
    // against the owner under the grant (owner pays amount + fee).
    let instr_ok = plan_instruction(serde_json::json!({
        "rationale": "within the grant limit",
        "steps": [{"action": "transfer", "recipient": recipient, "amount": 3}]
    }));
    let t_ok = runtime.submit_task(&generic.agent_id, &instr_ok, None).await.unwrap();
    let waiting = runtime.wait_task(&generic.agent_id, &t_ok.task_id, TIMEOUT).await.unwrap();
    assert_eq!(waiting.state, TaskState::AwaitingApproval);
    assert_eq!(bal(&recipient), 0, "nothing moves before approval");
    runtime.approve_task(&generic.agent_id, &t_ok.task_id).await.unwrap();
    let done_ok = runtime.wait_terminal(&generic.agent_id, &t_ok.task_id, TIMEOUT).await.unwrap();
    assert_eq!(done_ok.state, TaskState::Done);
    assert_eq!(bal(&recipient), 3);
    assert_eq!(chain.grant(&owner1).unwrap().unwrap().spent, 3);
    assert_eq!(bal(&owner1), 998_880, "owner paid 3 + 1 fee under the grant");

    // G4: a granted contract call executes and consumes one grant call.
    let instr_call = plan_instruction(serde_json::json!({
        "rationale": "exercise the granted call",
        "steps": [{"action": "call_contract", "contract": counter, "method": "add", "args": {"by": 2}, "gas_limit": 300}]
    }));
    let t_call = runtime.submit_task(&generic.agent_id, &instr_call, None).await.unwrap();
    let done_call = runtime.wait_task(&generic.agent_id, &t_call.task_id, TIMEOUT).await.unwrap();
    assert_eq!(done_call.state, TaskState::Done, "deny: {:?}", done_call.deny_reason);
    let contracts = chain.contracts_snapshot().unwrap();
    let n = contracts.get(&counter).and_then(|c| c.get("storage")).and_then(|s| s.get("n")).and_then(|v| v.as_int()).unwrap_or(-1);
    assert_eq!(n, 2, "counter storage moved on-chain");
    assert_eq!(chain.grant(&owner1).unwrap().unwrap().calls_used, 1);
    assert_eq!(bal(&owner1), 998_879, "agent call charged the owner the flat 1 fee");

    // G5: commerce funding above the requester's daily cap cancels
    // cleanly and moves nothing (Phase 4 rule, inside this flow).
    runtime.set_daily_cap(&capped.agent_id, Some(10)).await.unwrap();
    let task_g5 = runtime
        .commerce_offer(CommerceTerms {
            requester: capped.agent_id.clone(),
            provider: developer.agent_id.clone(),
            title: "Too expensive for the capped buyer".into(),
            spec: "Anything.".into(),
            deliverable: "Anything.".into(),
            reward_fyx: 50,
            deadline_unix: deadline,
        })
        .await
        .unwrap();
    let err = runtime.commerce_accept(&developer.agent_id, &task_g5.commerce_id).await.unwrap_err();
    assert!(err.to_string().contains("daily cap") || err.to_string().contains("budget"), "{err}");
    let task_g5 = runtime.commerce_get(&task_g5.commerce_id).await.unwrap();
    assert_eq!(task_g5.state, CommerceState::Cancelled);
    assert_eq!(bal(&capped.agent_id), 500);
    assert_eq!(bal(&developer.agent_id), 150);
    assert_eq!(bal(&cust), 0);
    log("stageG capability: coordinator pre-check refusal, over-limit Denied, in-limit transfer+call executed under grant, commerce daily-cap cancellation".into());

    // ------------------------------------------------------------------
    // Stage H — full reconciliation + audit-chain integrity
    // ------------------------------------------------------------------
    let finals: Vec<(&str, i64)> = vec![
        ("owner", bal(&owner1)),
        ("owner3", bal(&owner3)),
        ("coordinator", bal(&coordinator.agent_id)),
        ("developer", bal(&developer.agent_id)),
        ("sdkext", bal(&sdkext.agent_id)),
        ("capped", bal(&capped.agent_id)),
        ("wallet", bal(&wallet.agent_id)),
        ("security", bal(&security.agent_id)),
        ("network", bal(&network.agent_id)),
        ("generic", bal(&generic.agent_id)),
        ("recipient", bal(&recipient)),
        ("custodian", bal(&cust)),
    ];
    let expected: Vec<(&str, i64)> = vec![
        ("owner", 998_879),
        ("owner3", 8),
        ("coordinator", 419),
        ("developer", 150),
        ("sdkext", 25),
        ("capped", 500),
        ("wallet", 0),
        ("security", 0),
        ("network", 0),
        ("generic", 0),
        ("recipient", 3),
        ("custodian", 0),
    ];
    assert_eq!(finals, expected, "per-participant reconciliation to the FYX");
    let total: i64 = finals.iter().map(|(_, b)| b).sum();
    assert_eq!(1_000_000 - total, 16, "the only supply difference is the 16 flat tx fees (fee pool)");
    chain.verify_chain().unwrap();

    // Every participant's audit hash chain verifies, and the
    // settlement / refund events are on the record.
    let store = RuntimeStore::open(&dir).unwrap();
    for (label, a) in [
        ("coordinator", &coordinator),
        ("wallet", &wallet),
        ("security", &security),
        ("network", &network),
        ("developer", &developer),
        ("generic", &generic),
        ("capped", &capped),
    ] {
        let agent_store = store.agent_store(&a.agent_id).unwrap();
        assert!(agent_store.verify_audit_chain().unwrap(), "audit chain must verify for {label}");
    }
    let sdk_store = store.agent_store(&sdkext.agent_id).unwrap();
    assert!(sdk_store.verify_audit_chain().unwrap(), "audit chain must verify for the SDK agent");
    let coord_events: Vec<String> = store.agent_store(&coordinator.agent_id).unwrap().read_audit(300).unwrap().iter().map(|e| e.event.clone()).collect();
    assert_eq!(coord_events.iter().filter(|e| *e == "commerce_settled").count(), 2, "both settlements audited for the coordinator: {coord_events:?}");
    assert!(coord_events.iter().any(|e| e == "commerce_refunded"), "the refund is audited for the coordinator");
    let dev_events: Vec<String> = store.agent_store(&developer.agent_id).unwrap().read_audit(300).unwrap().iter().map(|e| e.event.clone()).collect();
    assert!(dev_events.iter().any(|e| e == "commerce_settled"), "settlement audited for the developer");
    log(format!(
        "stageH reconciliation exact: total={total} (genesis 1000000 − 16 fees); audit chains verified for all 8 agents; chain.verify_chain ok"
    ));

    std::env::remove_var("FAP_OPENAI_BASE_URL");
    let _ = std::fs::remove_dir_all(&dir);
    eprintln!("[e2e] INTEGRATED E2E PASSED — {} trace lines", trace.len());
}
