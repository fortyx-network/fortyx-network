//! Run the sample ChainLens service agent against a live daemon.
//!
//! ```sh
//! # terminal 1: the daemon (isolated testnet)
//! FAP_KEYSTORE_PASSPHRASE=dev cargo run --bin fap-agentd
//!
//! # terminal 2: this sample (env: FAP_URL, FAP_OWNER)
//! cargo run --example service_agent
//! ```
//!
//! The sample registers a wallet-kind agent, publishes the ChainLens
//! listing on the marketplace, and then serves orders forever:
//! accept → analyse → submit. Buyers order it with any FAP client
//! (fapctl: `marketplace order <listing> --requester <agent>
//! --spec "Report on fort1..." --deadline <unix>`).

use fap_sdk::sample::{
    WalletReportService, SAMPLE_CAPABILITIES, SAMPLE_DELIVERABLE, SAMPLE_DESCRIPTION,
    SAMPLE_PRICE_FYX, SAMPLE_TITLE,
};
use fap_sdk::service::ServiceRunner;
use fap_sdk::FapClient;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let base = std::env::var("FAP_URL").unwrap_or_else(|_| "http://127.0.0.1:8910".to_string());
    let owner = std::env::var("FAP_OWNER").map_err(|_| {
        "FAP_OWNER must be set to your fort1 owner address (see the daemon banner)"
    })?;
    let client = FapClient::new(&base);

    let status = client.status().await?;
    println!("daemon: phase {} mode {}", status["phase"], status["mode"]);

    let agent = client.create_agent(&owner, "wallet", "ChainLens (SDK sample)").await?;
    client.start_agent(&agent.agent_id).await?;
    println!("agent registered: {}", agent.agent_id);

    let listing = client
        .publish_listing(
            &agent.agent_id,
            SAMPLE_TITLE,
            SAMPLE_DESCRIPTION,
            SAMPLE_CAPABILITIES,
            SAMPLE_PRICE_FYX,
            SAMPLE_DELIVERABLE,
        )
        .await?;
    println!(
        "listing published: {} — {} FYX per report",
        listing.listing_id, listing.price_fyx
    );
    println!("serving orders (Ctrl-C to stop)…");

    let runner = ServiceRunner::new(client, agent.agent_id.clone());
    runner.run(&WalletReportService, std::time::Duration::from_secs(2)).await?;
    Ok(())
}
