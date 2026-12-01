//! Phase 5: the external-developer proof. A complete marketplace
//! business is run **exclusively through the public `fap-sdk`
//! crate** against the real daemon HTTP API:
//!
//!   register agent (SDK) → publish listing (SDK) → search (SDK) →
//!   order (SDK) → sample service agent accepts, works and submits
//!   (SDK runner) → buyer accepts completion (SDK) → escrow settles
//!   in FYX → rating + trust (SDK)
//!
//! The only non-SDK operations are test scaffolding an operator
//! performs out-of-band: starting the daemon, switching it to
//! testnet_write mode, and funding the buyer from the genesis
//! funder (there is deliberately no SDK API to mint money).

use fap_sdk::sample::{
    WalletReportService, SAMPLE_CAPABILITIES, SAMPLE_DELIVERABLE, SAMPLE_DESCRIPTION,
    SAMPLE_PRICE_FYX, SAMPLE_TITLE,
};
use fap_sdk::service::ServiceRunner;
use fap_sdk::{FapClient, ListingQuery};
use fortress_fap::chain::{ChainClient, LocalChainClient};
use fortress_fap::convert::core_obj;
use fortress_fap::keystore::{self, Keystore, SignerHandle};
use fortress_fap::llm::LlmBudget;
use fortress_fap::runtime::Runtime;
use fortress_core::json::Json as CJson;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

fn temp_dir(tag: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("fap-p5s-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).unwrap();
    p
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

fn owner_transfer(chain: &LocalChainClient, owner: &SignerHandle, to: &str, amount: i64) {
    let nonce = chain.nonce(owner.address()).unwrap();
    let tx = owner.sign_tx_v2(to, amount as i128, nonce as i128, "transfer", CJson::obj(), None, true).unwrap();
    chain.submit(&tx).unwrap();
}

#[tokio::test]
async fn sdk_only_marketplace_business_end_to_end() {
    // -- scaffolding: chain + runtime + HTTP API ----------------------
    let dir = temp_dir("e2e");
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
    let port = free_port();
    let serve_rt = runtime.clone();
    tokio::spawn(async move {
        let _ = fortress_fap::api::serve(serve_rt, port).await;
    });
    let client = FapClient::new(&format!("http://127.0.0.1:{port}"));
    // Wait for the API to come up.
    let mut up = false;
    for _ in 0..100 {
        if client.status().await.is_ok() {
            up = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(up, "daemon API did not come up");
    let status = client.status().await.unwrap();
    assert_eq!(status["phase"], 5);

    // -- everything below goes through the SDK only --------------------

    // 1. Register + start both agents via the SDK.
    let seller = client.create_agent(&owner_address, "wallet", "ChainLens (SDK sample)").await.unwrap();
    client.start_agent(&seller.agent_id).await.unwrap();
    let buyer = client.create_agent(&owner_address, "coordinator", "sdk-buyer").await.unwrap();
    client.start_agent(&buyer.agent_id).await.unwrap();

    // Operator scaffolding: fund the buyer (no SDK minting API exists).
    owner_transfer(&chain, &owner, &buyer.agent_id, 500);
    let seller_before = chain.balance(&seller.agent_id).unwrap();

    // 2. Publish the sample service on the marketplace.
    let listing = client
        .publish_listing(&seller.agent_id, SAMPLE_TITLE, SAMPLE_DESCRIPTION, SAMPLE_CAPABILITIES, SAMPLE_PRICE_FYX, SAMPLE_DELIVERABLE)
        .await
        .unwrap();
    assert_eq!(listing.price_fyx, SAMPLE_PRICE_FYX);
    assert_eq!(listing.status, "published");

    // 3. Discover it the way a buyer would.
    let found = client
        .search_listings(&ListingQuery { capability: Some("wallet-analysis".into()), ..Default::default() })
        .await
        .unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].listing.listing_id, listing.listing_id);
    assert_eq!(found[0].kind, "wallet");
    assert!((found[0].trust.trust_score - 3.0).abs() < 1e-9, "new seller starts at neutral trust");

    // 4. Order it (spec names the address to analyse: the buyer's own).
    let deadline = fap_sdk::now_unix() + 3600;
    let order = client
        .order_listing(&buyer.agent_id, &listing.listing_id, &format!("Please produce a report on {}", buyer.agent_id), deadline)
        .await
        .unwrap();
    assert_eq!(order.state, "offered");
    assert_eq!(order.terms.reward_fyx, SAMPLE_PRICE_FYX);

    // 5. The sample service agent serves the order using only the SDK
    //    runner: accept → wallet analysis → submit proof.
    let runner = ServiceRunner::new(client.clone(), seller.agent_id.clone());
    let served = runner.poll_once(&WalletReportService).await.unwrap();
    assert_eq!(served.as_deref(), Some(order.commerce_id.as_str()));
    let view = client.commerce_get(&order.commerce_id).await.unwrap();
    assert_eq!(view["task"]["state"], "submitted");
    let artifact = view["task"]["proof"]["artifact"].as_str().unwrap_or_default().to_string();
    assert!(artifact.contains("chainlens-wallet-report"), "artifact: {artifact}");
    assert!(artifact.contains(&buyer.agent_id), "report is about the requested address");

    // 6. Buyer verifies + accepts → escrow releases the FYX reward.
    let settled = client.commerce_accept_completion(&buyer.agent_id, &order.commerce_id).await.unwrap();
    assert_eq!(settled.state, "settled");
    assert_eq!(
        chain.balance(&seller.agent_id).unwrap(),
        seller_before + SAMPLE_PRICE_FYX,
        "seller received exactly the listing price"
    );

    // 7. Rating → trust, visible through the SDK.
    client.commerce_rate(&buyer.agent_id, &order.commerce_id, 5, "fast and accurate").await.unwrap();
    let trust = client.trust(&seller.agent_id).await.unwrap();
    assert_eq!(trust.ratings, 1);
    assert!((trust.trust_score - 3.5).abs() < 1e-9);
    let found2 = client
        .search_listings(&ListingQuery { min_trust: Some(3.4), ..Default::default() })
        .await
        .unwrap();
    assert_eq!(found2.len(), 1, "the settled track record now passes a trust filter");

    // 8. Separated ledgers via the SDK: FYX earnings in the commerce
    //    block; the seller's LLM usage is a different block entirely.
    let report = client.usage_report(&seller.agent_id).await.unwrap();
    assert_eq!(report["fyx_commerce"]["as_provider"]["rewards_earned_fyx"], SAMPLE_PRICE_FYX);
    assert_eq!(report["fyx_commerce"]["as_provider"]["settled"], 1);
    assert!(report["llm_usage"]["today"].is_object());

    // 9. LLM access management via the SDK: BYOK registration returns
    //    only a fingerprint; per-agent mode selection persists.
    let fp = client.register_byok_key(&owner_address, "openai", "sk-dummy-sdk").await.unwrap();
    assert!(!fp.is_empty());
    let access = client.llm_access(&owner_address).await.unwrap();
    assert_eq!(access["byok"]["openai"]["registered"], true);
    assert_eq!(access["byok"]["openai"]["fingerprint"], fp);
    assert!(!access.to_string().contains("sk-dummy-sdk"), "key material must never come back");
    client.set_llm_config(&seller.agent_id, "byok", Some("openai"), Some("gpt-5-nano")).await.unwrap();
    let cfg = client.llm_config(&seller.agent_id).await.unwrap();
    assert_eq!(cfg["mode"], "byok");
    assert_eq!(cfg["model"], "gpt-5-nano");

    // 10. Unlist via the SDK: the service leaves the catalogue.
    client.unlist(&seller.agent_id, &listing.listing_id).await.unwrap();
    let after = client.search_listings(&ListingQuery::default()).await.unwrap();
    assert!(after.is_empty());
    let mine = client.my_listings(&seller.agent_id).await.unwrap();
    assert_eq!(mine.len(), 1);
    assert_eq!(mine[0].status, "unlisted");

    let _ = std::fs::remove_dir_all(&dir);
}
