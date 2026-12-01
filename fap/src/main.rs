//! `fap-agentd` — FORTYX Agent Protocol Phase 1 daemon.
//!
//! Starts the agent runtime plus the loopback HTTP API. Phase 1 chain
//! access is an *in-process isolated testnet* created fresh at boot
//! (ephemeral demo keys): the daemon is a development/verification tool,
//! not a connection to the resident network — no such code path exists in
//! Phase 1. Agent/task/audit state persists under the data dir and is
//! reconciled against the (new) chain on restart, which safely pauses
//! anything that was in flight.

use fortress_fap::chain::LocalChainClient;
use fortress_fap::keystore;
use fortress_fap::llm::LlmBudget;
use fortress_fap::runtime::Runtime;
use std::sync::Arc;

fn arg(flag: &str, default: &str) -> String {
    let args: Vec<String> = std::env::args().collect();
    for i in 0..args.len() {
        if args[i] == flag && i + 1 < args.len() {
            return args[i + 1].clone();
        }
    }
    default.to_string()
}

#[tokio::main]
async fn main() {
    let data_dir = arg("--data-dir", "fap-data");
    let port: u16 = arg("--port", "8910").parse().unwrap_or(8910);
    let passphrase = std::env::var("FAP_KEYSTORE_PASSPHRASE").unwrap_or_else(|_| {
        // Dev default so the daemon runs out of the box on a local testnet.
        // Production deployments must inject a real secret.
        eprintln!("warning: FAP_KEYSTORE_PASSPHRASE not set; using dev passphrase (local testnet only)");
        "fap-dev-passphrase".to_string()
    });

    // Fresh isolated testnet: owner (ML-DSA-65) + 4 demo validators.
    let owner = keystore::new_wallet(keystore::ALG_ML_DSA).expect("owner keygen");
    let validators: Vec<fortress_core::json::Json> = (0..4)
        .map(|_| keystore::new_wallet(keystore::ALG_ED25519_DEMO).expect("validator keygen"))
        .collect();
    let chain = Arc::new(LocalChainClient::new(&owner, validators, 1_000_000).expect("genesis"));
    let owner_address = owner.get("address").and_then(|v| v.as_str()).unwrap_or("").to_string();

    let runtime = Runtime::open(&data_dir, chain, passphrase, LlmBudget::default())
        .await
        .expect("runtime open");

    println!("fap-agentd (Phase 5) listening on http://127.0.0.1:{port}");
    println!("data dir: {data_dir}");
    println!("local testnet owner (genesis funder): {owner_address}");
    println!("mode: read_only (default). Switch via POST /api/fap/mode for testnet writes.");

    let serve = fortress_fap::api::serve(runtime.clone(), port);
    tokio::select! {
        r = serve => {
            if let Err(e) = r { eprintln!("api error: {e}"); std::process::exit(1); }
        }
        _ = tokio::signal::ctrl_c() => {
            println!("shutting down");
        }
    }
}
