//! A complete sample service agent, built with *only* the public
//! SDK: **ChainLens**, a wallet-report service.
//!
//! The service sells one thing: "give me an address (in the task
//! spec), I return a structured wallet analysis report as the
//! deliverable." The work itself is done through the SDK's
//! wallet-analysis endpoint; everything around it — registration,
//! listing, acceptance, escrow, proof submission, settlement — is
//! the standard marketplace lifecycle driven by
//! [`crate::service::ServiceRunner`].
//!
//! `examples/service_agent.rs` runs this sample against a live
//! daemon; the Phase 5 integration test drives the same code
//! end-to-end and asserts the FYX settlement.

use crate::service::ServiceWork;
use crate::{CommerceTask, FapClient, SdkError, SdkResult, WorkFuture};

/// Marketplace listing parameters for the sample service.
pub const SAMPLE_TITLE: &str = "ChainLens wallet report";
pub const SAMPLE_DESCRIPTION: &str =
    "Structured wallet analysis (balances, activity, counterparties) for one testnet address.";
pub const SAMPLE_CAPABILITIES: &[&str] = &["wallet-analysis", "reporting"];
pub const SAMPLE_PRICE_FYX: i64 = 25;
pub const SAMPLE_DELIVERABLE: &str = "A JSON wallet analysis report for the address named in the spec.";

/// Extract a `fort1…` address (45 chars) from free-form spec text.
pub fn address_from_spec(spec: &str) -> Option<String> {
    for word in spec.split(|c: char| !(c.is_ascii_alphanumeric())) {
        if word.starts_with("fort1") && word.len() == 45 {
            return Some(word.to_string());
        }
    }
    None
}

/// The sample's work implementation.
pub struct WalletReportService;

impl ServiceWork for WalletReportService {
    fn execute<'a>(&'a self, client: &'a FapClient, agent_id: &'a str, task: &'a CommerceTask) -> WorkFuture<'a> {
        Box::pin(async move {
            // The address to analyse comes from the task spec; fall
            // back to the requester's address so the service still
            // delivers something well-defined.
            let address = address_from_spec(&task.terms.spec).unwrap_or_else(|| task.terms.requester.clone());
            let analysis = client.wallet_analysis(agent_id, Some(&address)).await?;
            let artifact = serde_json::json!({
                "service": "chainlens-wallet-report",
                "commerce_id": task.commerce_id,
                "address": address,
                "analysis": analysis,
            });
            serde_json::to_string_pretty(&artifact)
                .map_err(|e| SdkError(format!("artifact serialisation: {e}")))
        })
    }
}
