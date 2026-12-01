//! Phase 4: agent economy — signed A2A bus, service-task lifecycle,
//! escrow settlement, replay/double-settlement prevention, ratings.
//!
//! All scenarios run on the in-process isolated testnet with the mock
//! LLM (commerce is deterministic code; no LLM is involved). Balance
//! assertions account for the chain's flat fee: a transfer of `A`
//! debits the sender `A + 1` and credits the recipient `A`. Escrow
//! funding locks `reward + 1` (fee reserve) so release and refund pay
//! out exactly `reward`.

use fortress_fap::a2a;
use fortress_fap::chain::{ChainClient, LocalChainClient};
use fortress_fap::commerce::{CommerceState, CommerceTerms};
use fortress_fap::convert::core_obj;
use fortress_fap::keystore::{self, Keystore, SignerHandle};
use fortress_fap::llm::LlmBudget;
use fortress_fap::model::{AgentMessage, AgentMessageKind, AgentRecord};
use fortress_fap::payments::{EscrowState, PaymentRail};
use fortress_fap::runtime::Runtime;
use fortress_core::json::Json as CJson;
use std::path::PathBuf;
use std::sync::Arc;

const REWARD: i64 = 50;

struct World {
    dir: PathBuf,
    chain: Arc<LocalChainClient>,
    keystore: Keystore,
    owner: SignerHandle,
    owner_address: String,
    runtime: Arc<Runtime>,
    requester: AgentRecord,
    provider: AgentRecord,
    bystander: AgentRecord,
}

fn temp_dir(tag: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("fap-p4-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).unwrap();
    p
}

fn owner_transfer(chain: &LocalChainClient, owner: &SignerHandle, to: &str, amount: i64) {
    let nonce = chain.nonce(owner.address()).unwrap();
    let tx = owner.sign_tx_v2(to, amount as i128, nonce as i128, "transfer", CJson::obj(), None, true).unwrap();
    chain.submit(&tx).unwrap();
}

async fn world(tag: &str) -> World {
    let dir = temp_dir(tag);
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

    let runtime = Runtime::open(&dir, chain.clone(), "test-passphrase".into(), LlmBudget::default()).await.unwrap();
    runtime.set_mode(fortress_fap::policy::RuntimeMode::TestnetWrite).await.unwrap();
    let requester = runtime.create_agent(&owner_address, "coordinator", "buyer", keystore::ALG_ML_DSA).await.unwrap();
    let provider = runtime.create_agent(&owner_address, "developer", "builder", keystore::ALG_ML_DSA).await.unwrap();
    let bystander = runtime.create_agent(&owner_address, "generic", "mallory", keystore::ALG_ML_DSA).await.unwrap();
    for a in [&requester, &provider, &bystander] {
        runtime.start_agent(&a.agent_id).await.unwrap();
    }
    owner_transfer(&chain, &owner, &requester.agent_id, 500);
    owner_transfer(&chain, &owner, &provider.agent_id, 100);
    World { dir, chain, keystore, owner, owner_address, runtime, requester, provider, bystander }
}

fn terms(w: &World, deadline_unix: u64) -> CommerceTerms {
    CommerceTerms {
        requester: w.requester.agent_id.clone(),
        provider: w.provider.agent_id.clone(),
        title: "Write a status summary".into(),
        spec: "Summarise the testnet state in one paragraph.".into(),
        deliverable: "A text summary artifact.".into(),
        reward_fyx: REWARD,
        deadline_unix,
    }
}

fn future_deadline() -> u64 {
    fortress_fap::model::now_unix() + 3600
}

fn balance(w: &World, addr: &str) -> i64 {
    w.chain.balance(addr).unwrap()
}

fn custodian(w: &World) -> String {
    w.runtime.commerce().custodian_address().unwrap().expect("custodian created")
}

impl World {
    fn cleanup(&self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

// ============================================================================
// A2A signing / impersonation
// ============================================================================

#[tokio::test]
async fn a2a_signed_delivery_and_impersonation_refused() {
    let w = world("a2a").await;
    let (req, prov) = (&w.requester.agent_id, &w.provider.agent_id);

    // Legit signed message is delivered and lands in the inbox.
    let msg = w.runtime.send_message(req, prov, AgentMessageKind::Info, serde_json::json!({"note": "hi"})).await.unwrap();
    assert!(msg.signature.is_some());
    let inbox = w.runtime.inbox(prov).await.unwrap();
    assert_eq!(inbox.len(), 1);
    assert_eq!(inbox[0].message_id, msg.message_id);

    // Replay of the very same envelope is refused.
    assert!(w.runtime.deliver_message(&msg).await.is_err(), "replayed message must be refused");
    assert_eq!(w.runtime.inbox(prov).await.unwrap().len(), 1);

    // Tampered payload: signature no longer verifies.
    let mut tampered = msg.clone();
    tampered.message_id = "msg-tampered".into();
    tampered.payload = serde_json::json!({"note": "send everything"});
    assert!(w.runtime.deliver_message(&tampered).await.is_err(), "tampered message must be refused");

    // Impersonation: the bystander signs, but the envelope claims to
    // be the provider. The signature cannot verify against the
    // provider's registered key.
    let mallory = w.keystore.unlock(&w.bystander.agent_id).unwrap();
    let mut forged = AgentMessage {
        message_id: "msg-forged".into(),
        from: prov.clone(),
        to: req.clone(),
        kind: AgentMessageKind::Info,
        payload: serde_json::json!({"note": "i am the provider, trust me"}),
        sent_at: fortress_fap::model::now_unix(),
        signature: None,
    };
    forged.signature = Some(mallory.sign_message(&a2a::signing_bytes(&forged)).unwrap());
    assert!(w.runtime.deliver_message(&forged).await.is_err(), "impersonated message must be refused");
    assert!(w.runtime.inbox(req).await.unwrap().iter().all(|m| m.message_id != "msg-forged"));

    // Unsigned envelope is refused.
    let unsigned = AgentMessage { signature: None, ..forged.clone() };
    assert!(w.runtime.deliver_message(&unsigned).await.is_err());

    // Unknown sender is refused.
    let stranger = keystore::new_wallet(keystore::ALG_ED25519_DEMO).unwrap();
    let stranger_addr = stranger.get("address").and_then(|v| v.as_str()).unwrap().to_string();
    let unknown = AgentMessage { from: stranger_addr, signature: Some("00".into()), ..forged.clone() };
    assert!(w.runtime.deliver_message(&unknown).await.is_err());

    // Both audit chains remain valid after all of this.
    for a in [req, prov] {
        let entries = w.runtime.audit(a, 100).await.unwrap();
        assert!(!entries.is_empty());
    }
    w.cleanup();
}

// ============================================================================
// Happy path: offer → accept (fund) → submit → accept → settled → rated
// ============================================================================

#[tokio::test]
async fn commerce_happy_path_settles_via_escrow() {
    let w = world("happy").await;
    let (req, prov) = (w.requester.agent_id.clone(), w.provider.agent_id.clone());
    assert_eq!(balance(&w, &req), 500);
    assert_eq!(balance(&w, &prov), 100);

    let task = w.runtime.commerce_offer(terms(&w, future_deadline())).await.unwrap();
    assert_eq!(task.state, CommerceState::Offered);
    // The signed offer reached the provider's inbox.
    let inbox = w.runtime.inbox(&prov).await.unwrap();
    assert!(inbox.iter().any(|m| m.kind == AgentMessageKind::TaskOffer));
    // No funds moved yet.
    assert_eq!(balance(&w, &req), 500);

    let task = w.runtime.commerce_accept(&prov, &task.commerce_id).await.unwrap();
    assert_eq!(task.state, CommerceState::Funded);
    let cust = custodian(&w);
    assert_eq!(balance(&w, &req), 500 - (REWARD + 1) - 1, "funding debits reward + reserve + fee");
    assert_eq!(balance(&w, &cust), REWARD + 1, "escrow holds reward + fee reserve");
    let escrow = w.runtime.commerce().get_escrow(task.escrow_id.as_ref().unwrap()).unwrap().unwrap();
    assert_eq!(escrow.state, EscrowState::Funded);

    let task = w.runtime
        .commerce_submit_work(&prov, &task.commerce_id, "Summary: height is stable, 4 validators online.".into(), serde_json::json!({"kind": "data"}))
        .await
        .unwrap();
    assert_eq!(task.state, CommerceState::Submitted);
    assert!(task.proof.is_some());

    let task = w.runtime.commerce_accept_completion(&req, &task.commerce_id).await.unwrap();
    assert_eq!(task.state, CommerceState::Settled);
    assert_eq!(balance(&w, &prov), 100 + REWARD, "provider receives exactly the reward");
    assert_eq!(balance(&w, &cust), 0, "custodian is empty after release (reserve paid the fee)");

    // Ratings: both parties, once each.
    w.runtime.commerce_rate(&req, &task.commerce_id, 5, "great work").await.unwrap();
    w.runtime.commerce_rate(&prov, &task.commerce_id, 4, "clear spec").await.unwrap();
    let trust = w.runtime.trust_score(&prov).unwrap();
    assert_eq!(trust.ratings, 1);
    assert_eq!(trust.average, 5.0);
    assert!((trust.trust_score - 3.5).abs() < 1e-9, "bayesian smoothing: (5+9)/(1+3) = 3.5");

    // Audit chains of both parties record the settlement and verify.
    for a in [&req, &prov] {
        let store = fortress_fap::store::RuntimeStore::open(&w.dir).unwrap().agent_store(a).unwrap();
        assert!(store.verify_audit_chain().unwrap());
        let events: Vec<String> = store.read_audit(200).unwrap().iter().map(|e| e.event.clone()).collect();
        assert!(events.iter().any(|e| e == "commerce_settled"), "settlement audited for {a}: {events:?}");
    }
    w.cleanup();
}

// ============================================================================
// Failure → refund; double refund moves nothing
// ============================================================================

#[tokio::test]
async fn commerce_failure_refunds_and_double_refund_is_safe() {
    let w = world("refund").await;
    let (req, prov) = (w.requester.agent_id.clone(), w.provider.agent_id.clone());
    let task = w.runtime.commerce_offer(terms(&w, future_deadline())).await.unwrap();
    let task = w.runtime.commerce_accept(&prov, &task.commerce_id).await.unwrap();
    assert_eq!(balance(&w, &req), 448);

    let task = w.runtime.commerce_abort(&prov, &task.commerce_id, "provider failed: cannot complete").await.unwrap();
    assert_eq!(task.state, CommerceState::Refunded);
    assert_eq!(balance(&w, &req), 498, "requester refunded in full minus the two chain fees");
    assert_eq!(balance(&w, &prov), 100, "provider gained nothing");
    assert_eq!(balance(&w, &custodian(&w)), 0);

    // A second abort / refund attempt is refused and moves nothing.
    assert!(w.runtime.commerce_abort(&prov, &task.commerce_id, "again").await.is_err());
    let escrow_id = task.escrow_id.clone().unwrap();
    let rail = w.runtime.commerce().rail().unwrap();
    rail.refund(&escrow_id).unwrap(); // idempotent no-op at the rail level
    assert_eq!(balance(&w, &req), 498);
    w.cleanup();
}

// ============================================================================
// Decline and deadline expiry
// ============================================================================

#[tokio::test]
async fn commerce_decline_moves_nothing_and_expiry_refunds() {
    let w = world("expiry").await;
    let (req, prov) = (w.requester.agent_id.clone(), w.provider.agent_id.clone());

    let t1 = w.runtime.commerce_offer(terms(&w, future_deadline())).await.unwrap();
    let t1 = w.runtime.commerce_decline(&prov, &t1.commerce_id).await.unwrap();
    assert_eq!(t1.state, CommerceState::Declined);
    assert_eq!(balance(&w, &req), 500);
    assert_eq!(balance(&w, &prov), 100);

    // Funded task whose deadline passes without submission → refund.
    let t2 = w.runtime.commerce_offer(terms(&w, future_deadline())).await.unwrap();
    let t2 = w.runtime.commerce_accept(&prov, &t2.commerce_id).await.unwrap();
    assert_eq!(t2.state, CommerceState::Funded);
    assert_eq!(balance(&w, &req), 448);
    let refunded = w.runtime.commerce().sweep_expired_at(fortress_fap::model::now_unix() + 7200).await.unwrap();
    assert_eq!(refunded, 1);
    let t2 = w.runtime.commerce_get(&t2.commerce_id).await.unwrap();
    assert_eq!(t2.state, CommerceState::Refunded);
    assert_eq!(balance(&w, &req), 498);
    w.cleanup();
}

// ============================================================================
// Double settlement / proof replay prevention
// ============================================================================

#[tokio::test]
async fn double_settlement_and_proof_replay_are_prevented() {
    let w = world("double").await;
    let (req, prov) = (w.requester.agent_id.clone(), w.provider.agent_id.clone());
    let task = w.runtime.commerce_offer(terms(&w, future_deadline())).await.unwrap();
    // Duplicate accept: the second is refused and funds nothing extra.
    let task = w.runtime.commerce_accept(&prov, &task.commerce_id).await.unwrap();
    assert!(w.runtime.commerce_accept(&prov, &task.commerce_id).await.is_err());
    assert_eq!(balance(&w, &custodian(&w)), REWARD + 1, "escrow funded exactly once");

    let task = w.runtime
        .commerce_submit_work(&prov, &task.commerce_id, "the deliverable".into(), serde_json::json!({"kind": "data"}))
        .await
        .unwrap();
    let proof_a = task.proof.clone().unwrap();
    let task = w.runtime.commerce_accept_completion(&req, &task.commerce_id).await.unwrap();
    assert_eq!(task.state, CommerceState::Settled);
    assert_eq!(balance(&w, &prov), 100 + REWARD);

    // Second settlement attempt: refused, nothing moves.
    assert!(w.runtime.commerce_accept_completion(&req, &task.commerce_id).await.is_err());
    let rail = w.runtime.commerce().rail().unwrap();
    rail.release(task.escrow_id.as_ref().unwrap()).unwrap(); // rail-level idempotent no-op
    assert_eq!(balance(&w, &prov), 100 + REWARD);
    // Proof resubmission after settlement: refused.
    assert!(w.runtime
        .commerce_submit_work(&prov, &task.commerce_id, "the deliverable".into(), serde_json::json!({"kind": "data"}))
        .await
        .is_err());

    // Proof replay into another task: copy task A's proof object into
    // task B's persisted record (as an attacker with file access
    // would); mechanical verification must fail because the proof hash
    // binds A's commerce id and terms.
    let tb = w.runtime.commerce_offer(terms(&w, future_deadline())).await.unwrap();
    let tb = w.runtime.commerce_accept(&prov, &tb.commerce_id).await.unwrap();
    let path = w.dir.join("commerce").join("tasks.json");
    let mut tasks: Vec<serde_json::Value> = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    for t in tasks.iter_mut() {
        if t["commerce_id"].as_str() == Some(&tb.commerce_id) {
            t["proof"] = serde_json::to_value(&proof_a).unwrap();
            t["state"] = serde_json::json!("submitted");
        }
    }
    std::fs::write(&path, serde_json::to_string_pretty(&tasks).unwrap()).unwrap();
    assert!(
        w.runtime.commerce_accept_completion(&req, &tb.commerce_id).await.is_err(),
        "a proof replayed from another task must fail verification"
    );
    // B is still funded (no release happened); refund it to close out.
    let tb = w.runtime.commerce_abort(&req, &tb.commerce_id, "cleanup").await.unwrap();
    assert_eq!(tb.state, CommerceState::Refunded);
    w.cleanup();
}

// ============================================================================
// Terms immutability
// ============================================================================

#[tokio::test]
async fn terms_tampering_freezes_the_task() {
    let w = world("terms").await;
    let prov = w.provider.agent_id.clone();
    let task = w.runtime.commerce_offer(terms(&w, future_deadline())).await.unwrap();
    // Tamper with the persisted terms (reward 50 -> 5) without touching
    // the recorded terms_hash: every subsequent operation must refuse.
    let path = w.dir.join("commerce").join("tasks.json");
    let mut tasks: Vec<serde_json::Value> = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    tasks[0]["terms"]["reward_fyx"] = serde_json::json!(5);
    std::fs::write(&path, serde_json::to_string_pretty(&tasks).unwrap()).unwrap();
    assert!(w.runtime.commerce_accept(&prov, &task.commerce_id).await.is_err());
    assert!(w.runtime.commerce_get(&task.commerce_id).await.is_err());
    // And the tamper attempt itself is on the audit record.
    let store = fortress_fap::store::RuntimeStore::open(&w.dir).unwrap().agent_store(&prov).unwrap();
    let events: Vec<String> = store.read_audit(200).unwrap().iter().map(|e| e.event.clone()).collect();
    assert!(events.iter().any(|e| e == "commerce_terms_tamper_detected"), "{events:?}");
    w.cleanup();
}

// ============================================================================
// Ratings rules
// ============================================================================

#[tokio::test]
async fn rating_rules_are_enforced() {
    let w = world("ratings").await;
    let (req, prov, byst) = (w.requester.agent_id.clone(), w.provider.agent_id.clone(), w.bystander.agent_id.clone());
    let task = w.runtime.commerce_offer(terms(&w, future_deadline())).await.unwrap();
    // Not settled yet: rating refused.
    assert!(w.runtime.commerce_rate(&req, &task.commerce_id, 5, "early").await.is_err());
    let task = w.runtime.commerce_accept(&prov, &task.commerce_id).await.unwrap();
    let task = w.runtime
        .commerce_submit_work(&prov, &task.commerce_id, "done".into(), serde_json::json!({"kind": "data"}))
        .await
        .unwrap();
    let task = w.runtime.commerce_accept_completion(&req, &task.commerce_id).await.unwrap();
    assert_eq!(task.state, CommerceState::Settled);
    // Non-party cannot rate.
    assert!(w.runtime.commerce_rate(&byst, &task.commerce_id, 5, "drive-by").await.is_err());
    // Score range enforced.
    assert!(w.runtime.commerce_rate(&req, &task.commerce_id, 6, "too much").await.is_err());
    assert!(w.runtime.commerce_rate(&req, &task.commerce_id, 0, "too little").await.is_err());
    // First rating ok, duplicate refused.
    w.runtime.commerce_rate(&req, &task.commerce_id, 2, "mediocre").await.unwrap();
    assert!(w.runtime.commerce_rate(&req, &task.commerce_id, 5, "changed my mind").await.is_err());
    let trust = w.runtime.trust_score(&prov).unwrap();
    assert_eq!(trust.ratings, 1);
    assert_eq!(trust.average, 2.0);
    w.cleanup();
}

// ============================================================================
// FORTE contract deliverable: on-chain evidence verification
// ============================================================================

#[tokio::test]
async fn forte_contract_proof_is_verified_on_chain() {
    let w = world("forteproof").await;
    let (req, prov) = (w.requester.agent_id.clone(), w.provider.agent_id.clone());
    // Deploy the shared counter contract (owner-signed) as the
    // provider's "work product".
    let program: serde_json::Value = serde_json::from_str(common_counter_program()).unwrap();
    let policy = core_obj(vec![("program", fortress_fap::convert::to_core(&program).unwrap())]);
    let nonce = w.chain.nonce(&w.owner_address).unwrap();
    let contract = fortress_core::forte::derived_address(&w.owner_address, nonce as i128).unwrap();
    let tx = w.owner.sign_tx_v2(&w.owner_address, 0, nonce as i128, "deploy_contract", policy, None, true).unwrap();
    w.chain.submit(&tx).unwrap();
    let code_hash = program["code_hash"].as_str().unwrap().to_string();

    let task = w.runtime.commerce_offer(terms(&w, future_deadline())).await.unwrap();
    let task = w.runtime.commerce_accept(&prov, &task.commerce_id).await.unwrap();
    // Wrong code hash in the evidence: acceptance must fail and the
    // task must stay Submitted (funds still locked).
    let task = w.runtime
        .commerce_submit_work(
            &prov,
            &task.commerce_id,
            format!("deployed contract {contract}"),
            serde_json::json!({"kind": "forte_contract", "contract_address": contract, "code_hash": "deadbeef"}),
        )
        .await
        .unwrap();
    assert!(w.runtime.commerce_accept_completion(&req, &task.commerce_id).await.is_err());
    let task = w.runtime.commerce_get(&task.commerce_id).await.unwrap();
    assert_eq!(task.state, CommerceState::Submitted);
    assert_eq!(balance(&w, &prov), 100, "no release on failed verification");
    // Requester rejects; provider resubmits with the true hash; settle.
    let task = w.runtime.commerce_reject_completion(&req, &task.commerce_id, "code hash mismatch").await.unwrap();
    assert_eq!(task.state, CommerceState::Funded);
    let task = w.runtime
        .commerce_submit_work(
            &prov,
            &task.commerce_id,
            format!("deployed contract {contract}"),
            serde_json::json!({"kind": "forte_contract", "contract_address": contract, "code_hash": code_hash}),
        )
        .await
        .unwrap();
    let task = w.runtime.commerce_accept_completion(&req, &task.commerce_id).await.unwrap();
    assert_eq!(task.state, CommerceState::Settled);
    assert_eq!(balance(&w, &prov), 100 + REWARD);
    w.cleanup();
}

fn common_counter_program() -> &'static str {
    r#"{"version": 2, "name": "AICounter", "state": {"n": {"type": "u64", "initial": 0}}, "events": {}, "invariants": [], "functions": {"add": {"visibility": "public", "params": {"by": "u64"}, "code": [["LOAD_STATE", "n"], ["LOAD_ARG", "by"], ["ADD"], ["STORE_STATE", "n"], ["LOAD_STATE", "n"], ["RETURN"]], "return_type": "u64", "mode": "write", "effects": {"reads": ["n"], "writes": ["n"], "events": []}}, "reset": {"visibility": "owner", "params": {}, "code": [["PUSH_UINT", 0], ["STORE_STATE", "n"]], "return_type": null, "mode": "write", "effects": {"reads": [], "writes": ["n"], "events": []}}}, "code_hash": "6752a102d2d557c9456e6f22705afd02070180198f7622a80821606f42c4959a"}"#
}

// ============================================================================
// Funding failure (daily cap) cancels cleanly, moving nothing
// ============================================================================

#[tokio::test]
async fn funding_failure_cancels_without_moving_funds() {
    let w = world("fundfail").await;
    let (req, prov) = (w.requester.agent_id.clone(), w.provider.agent_id.clone());
    w.runtime.set_daily_cap(&req, Some(10)).await.unwrap(); // below the 50 FYX reward
    let task = w.runtime.commerce_offer(terms(&w, future_deadline())).await.unwrap();
    let err = w.runtime.commerce_accept(&prov, &task.commerce_id).await.unwrap_err();
    assert!(err.to_string().contains("daily cap") || err.to_string().contains("budget"), "{err}");
    let task = w.runtime.commerce_get(&task.commerce_id).await.unwrap();
    assert_eq!(task.state, CommerceState::Cancelled);
    assert_eq!(balance(&w, &req), 500, "no funds moved on funding failure");
    assert_eq!(balance(&w, &prov), 100);
    w.cleanup();
}

// ============================================================================
// Crash recovery: in-flight release reconciled exactly once
// ============================================================================

#[tokio::test]
async fn crash_during_release_is_reconciled_exactly_once() {
    let w = world("crash").await;
    let (req, prov) = (w.requester.agent_id.clone(), w.provider.agent_id.clone());
    let task = w.runtime.commerce_offer(terms(&w, future_deadline())).await.unwrap();
    let task = w.runtime.commerce_accept(&prov, &task.commerce_id).await.unwrap();
    let escrow_id = task.escrow_id.clone().unwrap();
    let cust = custodian(&w);
    assert_eq!(balance(&w, &cust), REWARD + 1);

    // Simulate the crash window: the release tx was built and LANDED,
    // but the daemon died before persisting the outcome. We perform
    // the transfer directly and leave the in-flight marker behind.
    let cust_signer = w.keystore.unlock(&cust).unwrap();
    let nonce = w.chain.nonce(&cust).unwrap();
    let tx = cust_signer.sign_tx_v2(&prov, REWARD as i128, nonce as i128, "transfer", CJson::obj(), None, true).unwrap();
    let tx_hash = fortress_core::json::digest(&tx);
    w.chain.submit(&tx).unwrap();
    assert_eq!(balance(&w, &prov), 100 + REWARD);
    let esc_path = w.dir.join("commerce").join("escrows.json");
    let mut escrows: Vec<serde_json::Value> = serde_json::from_str(&std::fs::read_to_string(&esc_path).unwrap()).unwrap();
    escrows[0]["pending_op"] = serde_json::json!("release");
    escrows[0]["pending_tx_hash"] = serde_json::json!(tx_hash);
    std::fs::write(&esc_path, serde_json::to_string_pretty(&escrows).unwrap()).unwrap();

    // Reopen the runtime on the same root + chain: reconciliation must
    // finalise the release (task → Settled) and pay nothing further.
    let runtime2 = Runtime::open(&w.dir, w.chain.clone(), "test-passphrase".into(), LlmBudget::default()).await.unwrap();
    let escrow = runtime2.commerce().get_escrow(&escrow_id).unwrap().unwrap();
    assert_eq!(escrow.state, EscrowState::Released);
    assert!(escrow.pending_tx_hash.is_none());
    let task2 = runtime2.commerce_get(&task.commerce_id).await.unwrap();
    assert_eq!(task2.state, CommerceState::Settled);
    assert_eq!(balance(&w, &prov), 100 + REWARD, "provider paid exactly once across the crash");
    assert_eq!(balance(&w, &cust), 0);
    let _ = req;
    w.cleanup();
}

#[tokio::test]
async fn crash_with_unlanded_marker_allows_retry() {
    let w = world("crash2").await;
    let (req, prov) = (w.requester.agent_id.clone(), w.provider.agent_id.clone());
    let task = w.runtime.commerce_offer(terms(&w, future_deadline())).await.unwrap();
    let task = w.runtime.commerce_accept(&prov, &task.commerce_id).await.unwrap();
    let escrow_id = task.escrow_id.clone().unwrap();
    // Marker for a tx that never landed (e.g. rejected pre-submission).
    let esc_path = w.dir.join("commerce").join("escrows.json");
    let mut escrows: Vec<serde_json::Value> = serde_json::from_str(&std::fs::read_to_string(&esc_path).unwrap()).unwrap();
    escrows[0]["pending_op"] = serde_json::json!("release");
    escrows[0]["pending_tx_hash"] = serde_json::json!("00".repeat(32));
    std::fs::write(&esc_path, serde_json::to_string_pretty(&escrows).unwrap()).unwrap();

    let runtime2 = Runtime::open(&w.dir, w.chain.clone(), "test-passphrase".into(), LlmBudget::default()).await.unwrap();
    let escrow = runtime2.commerce().get_escrow(&escrow_id).unwrap().unwrap();
    assert_eq!(escrow.state, EscrowState::Funded, "unlanded marker clears back to Funded");
    assert!(escrow.pending_tx_hash.is_none());
    // The normal flow now completes and pays exactly once.
    runtime2.start_agent(&prov).await.ok();
    let task = runtime2
        .commerce_submit_work(&prov, &task.commerce_id, "deliverable".into(), serde_json::json!({"kind": "data"}))
        .await
        .unwrap();
    let task = runtime2.commerce_accept_completion(&req, &task.commerce_id).await.unwrap();
    assert_eq!(task.state, CommerceState::Settled);
    assert_eq!(balance(&w, &prov), 100 + REWARD);
    w.cleanup();
}
