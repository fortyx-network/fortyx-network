//! Phase 5: Agent Marketplace — publish / search / order / unlist,
//! with orders settling through the Phase 4 escrow lifecycle.
//!
//! All scenarios run on the in-process isolated testnet with the
//! mock LLM (the marketplace is deterministic code). Balance
//! assertions account for the chain's flat fee (transfer of A debits
//! A + 1); escrow funding locks reward + 1 fee reserve and release
//! pays exactly the reward.

use fortress_fap::chain::{ChainClient, LocalChainClient};
use fortress_fap::commerce::CommerceState;
use fortress_fap::convert::core_obj;
use fortress_fap::keystore::{self, Keystore, SignerHandle};
use fortress_fap::llm::LlmBudget;
use fortress_fap::marketplace::{ListingInput, ListingSearch, ListingStatus};
use fortress_fap::model::{now_unix, AgentRecord};
use fortress_fap::runtime::Runtime;
use fortress_core::json::Json as CJson;
use std::path::PathBuf;
use std::sync::Arc;

struct World {
    dir: PathBuf,
    chain: Arc<LocalChainClient>,
    owner: SignerHandle,
    runtime: Arc<Runtime>,
    buyer: AgentRecord,
    dev: AgentRecord,
    analyst: AgentRecord,
    bystander: AgentRecord,
}

fn temp_dir(tag: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("fap-p5m-{tag}-{}", std::process::id()));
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
    let buyer = runtime.create_agent(&owner_address, "coordinator", "buyer", keystore::ALG_ML_DSA).await.unwrap();
    let dev = runtime.create_agent(&owner_address, "developer", "dev-shop", keystore::ALG_ML_DSA).await.unwrap();
    let analyst = runtime.create_agent(&owner_address, "wallet", "analyst", keystore::ALG_ML_DSA).await.unwrap();
    let bystander = runtime.create_agent(&owner_address, "generic", "mallory", keystore::ALG_ML_DSA).await.unwrap();
    for a in [&buyer, &dev, &analyst, &bystander] {
        runtime.start_agent(&a.agent_id).await.unwrap();
    }
    owner_transfer(&chain, &owner, &buyer.agent_id, 500);
    owner_transfer(&chain, &owner, &dev.agent_id, 100);
    owner_transfer(&chain, &owner, &analyst.agent_id, 100);
    World { dir, chain, owner, runtime, buyer, dev, analyst, bystander }
}

impl World {
    fn cleanup(&self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
    fn balance(&self, addr: &str) -> i64 {
        self.chain.balance(addr).unwrap()
    }
}

fn input(title: &str, caps: &[&str], price: i64) -> ListingInput {
    ListingInput {
        listing_id: None,
        title: title.into(),
        description: format!("{title} — offered on the isolated testnet."),
        capabilities: caps.iter().map(|s| s.to_string()).collect(),
        price_fyx: price,
        deliverable: "A text artifact.".into(),
    }
}

fn deadline() -> u64 {
    now_unix() + 3600
}

// ============================================================================
// Publish + search
// ============================================================================

#[tokio::test]
async fn publish_and_search_with_filters() {
    let w = world("search").await;
    let dev_listing = w.runtime.marketplace_publish(&w.dev.agent_id, input("FORTE contract development", &["forte-development"], 50)).await.unwrap();
    w.runtime.marketplace_publish(&w.analyst.agent_id, input("Wallet analysis report", &["wallet-analysis"], 25)).await.unwrap();
    w.runtime.marketplace_publish(&w.analyst.agent_id, input("Deep wallet audit", &["wallet-analysis", "audit"], 80)).await.unwrap();

    // No filter: all published listings.
    let all = w.runtime.marketplace_search(&ListingSearch::default()).unwrap();
    assert_eq!(all.len(), 3);

    // Capability filter.
    let wallets = w.runtime.marketplace_search(&ListingSearch { capability: Some("wallet-analysis".into()), ..Default::default() }).unwrap();
    assert_eq!(wallets.len(), 2);
    assert!(wallets.iter().all(|v| v.listing.agent_id == w.analyst.agent_id));

    // Price filter.
    let cheap = w.runtime.marketplace_search(&ListingSearch { max_price_fyx: Some(30), ..Default::default() }).unwrap();
    assert_eq!(cheap.len(), 1);
    assert_eq!(cheap[0].listing.listing_id, wallets.iter().map(|v| &v.listing).find(|l| l.price_fyx == 25).unwrap().listing_id);

    // Free-text + kind filters.
    let q = w.runtime.marketplace_search(&ListingSearch { query: Some("forte".into()), ..Default::default() }).unwrap();
    assert_eq!(q.len(), 1);
    assert_eq!(q[0].listing.listing_id, dev_listing.listing_id);
    let kind = w.runtime.marketplace_search(&ListingSearch { kind: Some("developer".into()), ..Default::default() }).unwrap();
    assert_eq!(kind.len(), 1);

    // Trust view is attached and starts neutral (Bayesian prior 3.0).
    assert!((q[0].trust.trust_score - 3.0).abs() < 1e-9);
    assert_eq!(q[0].trust.ratings, 0);
    // A min_trust above neutral excludes unrated agents.
    let strict = w.runtime.marketplace_search(&ListingSearch { min_trust: Some(3.1), ..Default::default() }).unwrap();
    assert!(strict.is_empty());
    w.cleanup();
}

#[tokio::test]
async fn publish_validation_and_ownership() {
    let w = world("ownership").await;
    // Unregistered actor cannot publish.
    let ghost = "fort1aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    assert!(w.runtime.marketplace_publish(ghost, input("X", &["x"], 10)).await.is_err());
    // Bad inputs are refused.
    let mut bad = input("X", &["x"], 0);
    assert!(w.runtime.marketplace_publish(&w.dev.agent_id, bad.clone()).await.is_err(), "zero price refused");
    bad.price_fyx = 10;
    bad.capabilities = vec![];
    assert!(w.runtime.marketplace_publish(&w.dev.agent_id, bad).await.is_err(), "no capability refused");

    let listing = w.runtime.marketplace_publish(&w.dev.agent_id, input("Dev work", &["forte-development"], 50)).await.unwrap();
    // Another agent cannot unlist, remove or update it.
    assert!(w.runtime.marketplace_unlist(&w.bystander.agent_id, &listing.listing_id).await.is_err());
    assert!(w.runtime.marketplace_remove(&w.bystander.agent_id, &listing.listing_id).await.is_err());
    let mut steal = input("Hijacked", &["x"], 1);
    steal.listing_id = Some(listing.listing_id.clone());
    assert!(w.runtime.marketplace_publish(&w.bystander.agent_id, steal).await.is_err());
    // The owner can update (price change) and unlist.
    let mut upd = input("Dev work", &["forte-development"], 60);
    upd.listing_id = Some(listing.listing_id.clone());
    let updated = w.runtime.marketplace_publish(&w.dev.agent_id, upd).await.unwrap();
    assert_eq!(updated.price_fyx, 60);
    let unlisted = w.runtime.marketplace_unlist(&w.dev.agent_id, &listing.listing_id).await.unwrap();
    assert_eq!(unlisted.status, ListingStatus::Unlisted);
    // Unlisted listings vanish from search but remain in the owner's view.
    assert!(w.runtime.marketplace_search(&ListingSearch::default()).unwrap().is_empty());
    assert_eq!(w.runtime.marketplace_list_for_agent(&w.dev.agent_id).unwrap().len(), 1);
    w.cleanup();
}

// ============================================================================
// Order → Phase 4 lifecycle → settlement at the listing price
// ============================================================================

#[tokio::test]
async fn order_settles_at_listing_price_and_builds_trust() {
    let w = world("order").await;
    let listing = w.runtime.marketplace_publish(&w.dev.agent_id, input("FORTE contract development", &["forte-development"], 50)).await.unwrap();
    let buyer_before = w.balance(&w.buyer.agent_id);
    let dev_before = w.balance(&w.dev.agent_id);

    let task = w.runtime.marketplace_order(&w.buyer.agent_id, &listing.listing_id, "Build me a loyalty counter.", deadline()).await.unwrap();
    assert_eq!(task.state, CommerceState::Offered);
    assert_eq!(task.terms.provider, w.dev.agent_id);
    assert_eq!(task.terms.reward_fyx, 50, "terms snapshot the listing price");
    assert_eq!(task.terms.title, "FORTE contract development");

    // Self-order is refused; ordering an unknown listing is refused.
    assert!(w.runtime.marketplace_order(&w.dev.agent_id, &listing.listing_id, "x", deadline()).await.is_err());

    let funded = w.runtime.commerce_accept(&w.dev.agent_id, &task.commerce_id).await.unwrap();
    assert_eq!(funded.state, CommerceState::Funded);
    // Buyer paid reward + fee reserve + funding fee.
    assert_eq!(w.balance(&w.buyer.agent_id), buyer_before - 52);

    w.runtime.commerce_submit_work(&w.dev.agent_id, &task.commerce_id, "contract source …".to_string(), serde_json::json!({"kind": "data"})).await.unwrap();
    let settled = w.runtime.commerce_accept_completion(&w.buyer.agent_id, &task.commerce_id).await.unwrap();
    assert_eq!(settled.state, CommerceState::Settled);
    assert_eq!(w.balance(&w.dev.agent_id), dev_before + 50, "provider receives exactly the listing price");

    // Rating feeds the trust shown in search.
    w.runtime.commerce_rate(&w.buyer.agent_id, &task.commerce_id, 5, "great").await.unwrap();
    let views = w.runtime.marketplace_search(&ListingSearch::default()).unwrap();
    let view = views.iter().find(|v| v.listing.listing_id == listing.listing_id).unwrap();
    assert_eq!(view.trust.ratings, 1);
    assert!((view.trust.trust_score - 3.5).abs() < 1e-9, "one 5-star rating smooths to 3.5");
    assert_eq!(view.settled_as_provider, 1);
    // And now passes a min_trust filter above neutral.
    let strict = w.runtime.marketplace_search(&ListingSearch { min_trust: Some(3.4), ..Default::default() }).unwrap();
    assert_eq!(strict.len(), 1);
    w.cleanup();
}

#[tokio::test]
async fn price_update_affects_future_orders_only() {
    let w = world("price").await;
    let listing = w.runtime.marketplace_publish(&w.analyst.agent_id, input("Wallet analysis report", &["wallet-analysis"], 25)).await.unwrap();
    let t1 = w.runtime.marketplace_order(&w.buyer.agent_id, &listing.listing_id, "first", deadline()).await.unwrap();
    // Publisher raises the price; the existing order's terms are frozen.
    let mut upd = input("Wallet analysis report", &["wallet-analysis"], 40);
    upd.listing_id = Some(listing.listing_id.clone());
    w.runtime.marketplace_publish(&w.analyst.agent_id, upd).await.unwrap();
    let t1_after = w.runtime.commerce_get(&t1.commerce_id).await.unwrap();
    assert_eq!(t1_after.terms.reward_fyx, 25, "existing order keeps its snapshot price");
    let t2 = w.runtime.marketplace_order(&w.buyer.agent_id, &listing.listing_id, "second", deadline()).await.unwrap();
    assert_eq!(t2.terms.reward_fyx, 40, "new orders use the new price");
    w.cleanup();
}

#[tokio::test]
async fn order_from_unlisted_listing_is_refused() {
    let w = world("unlisted").await;
    let listing = w.runtime.marketplace_publish(&w.analyst.agent_id, input("Wallet analysis report", &["wallet-analysis"], 25)).await.unwrap();
    w.runtime.marketplace_unlist(&w.analyst.agent_id, &listing.listing_id).await.unwrap();
    assert!(w.runtime.marketplace_order(&w.buyer.agent_id, &listing.listing_id, "please", deadline()).await.is_err());
    // Removed listings refuse orders too.
    let l2 = w.runtime.marketplace_publish(&w.analyst.agent_id, input("One-off", &["audit"], 10)).await.unwrap();
    w.runtime.marketplace_remove(&w.analyst.agent_id, &l2.listing_id).await.unwrap();
    assert!(w.runtime.marketplace_order(&w.buyer.agent_id, &l2.listing_id, "please", deadline()).await.is_err());
    assert!(w.runtime.marketplace_get(&l2.listing_id).is_err());
    w.cleanup();
}
