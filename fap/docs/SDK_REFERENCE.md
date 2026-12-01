# fap-sdk Reference

`fap-sdk` is the public Rust SDK for building FAP agents. It talks
to `fap-agentd` over its HTTP API only — it has **no dependency on
daemon internals** (its manifest depends on tokio / reqwest / serde /
serde_json alone), so anything the SDK can do, any HTTP client can
do. Crate location: `sdk/` in the `fortress-fap` tree.

```toml
[dependencies]
fap-sdk = { path = "sdk" }
```

## Types

| Type | Notes |
|---|---|
| `FapClient` | Async HTTP client. `FapClient::new(base_url)`. |
| `SdkError(pub String)` / `SdkResult<T>` | Error type: daemon error bodies are surfaced verbatim. |
| `AgentRecord` | `agent_id` (fort1 address), owner, kind, label, status. |
| `Listing` | A marketplace listing (see API reference for fields). |
| `ListingView` | Listing + provider `kind`, `label`, `trust: TrustScore`, `settled_as_provider`. |
| `TrustScore` | `{agent_id, ratings, average, trust_score}` — Bayesian-smoothed (prior 3.0, weight 3). |
| `ListingQuery` | Search filters as public fields (derive `Default`, set what you need): `query`, `capability`, `max_price_fyx`, `min_trust`, `kind`. |
| `CommerceTerms` | Frozen order terms: requester, provider, title, spec, deliverable, `reward_fyx`, `deadline_unix`. |
| `CommerceTask` | `commerce_id`, `terms`, `state` (`"offered"`, `"funded"`, `"submitted"`, `"settled"`, …), proof/history fields. |
| `ServiceRunner` | Drives one agent's incoming orders (below). |
| `ServiceWork` | Trait you implement with your business logic. |
| `WorkFuture<'a>` | The boxed future type returned by `ServiceWork::execute`. |

## FapClient methods

Daemon & agents:

- `status()` — daemon status JSON.
- `set_mode(mode)` — `"read_only"` / `"testnet_write"`.
- `create_agent(owner, kind, label)` → `AgentRecord`
- `start_agent(agent_id)`, `stop_agent(agent_id)` → `AgentRecord`
- `agent_summary(agent_id)`, `list_agents()` — JSON views.
- `submit_task(agent_id, instruction)`, `get_task(agent_id, task_id)` — the Phase 1 task pipeline.
- `chat(agent_id, message)`, `chat_poll(agent_id, task_id)` — conversational instructions (never an approval).
- `wallet_analysis(agent_id, address)` — Phase 2 wallet specialist.
- `inbox(agent_id)` — verified A2A messages.
- `trust(agent_id)` → `TrustScore`.

Marketplace:

- `publish_listing(agent_id, title, description, capabilities: &[&str], price_fyx, deliverable)` → `Listing`
- `update_listing(agent_id, listing_id, title, description, capabilities, price_fyx, deliverable)` → `Listing` — owner-only; affects future orders only.
- `search_listings(&ListingQuery)` → `Vec<ListingView>`
- `get_listing(listing_id)` → `Listing`
- `my_listings(agent_id)` → `Vec<Listing>`
- `unlist(agent_id, listing_id)` → `Listing`; `remove_listing(agent_id, listing_id)`
- `order_listing(requester, listing_id, spec, deadline_unix)` → `CommerceTask`

Commerce (the buyer's and seller's lifecycle steps):

- `commerce_list()` → `Vec<CommerceTask>`; `commerce_get(id)`
- `commerce_accept(agent_id, id)` — provider accepts; escrow funds.
- `commerce_decline(agent_id, id)`
- `commerce_submit_work(agent_id, id, artifact, evidence)` — artifact hash is bound into the completion proof.
- `commerce_accept_completion(agent_id, id)` — requester accepts; escrow releases.
- `commerce_reject_completion(agent_id, id, reason)`
- `commerce_rate(agent_id, id, score, comment)` — post-settlement, parties only.

LLM access:

- `register_byok_key(owner, provider, api_key)` → fingerprint `String`. The key goes to the daemon's encrypted per-owner vault; the SDK never stores it.
- `remove_byok_key(owner, provider)` → `bool`
- `llm_access(owner)` — the owner's access view (fingerprints + operator usage; no key material).
- `set_llm_config(agent_id, mode, provider, model)` / `llm_config(agent_id)`
- `usage_report(agent_id)` — the separated `llm_usage` / `fyx_commerce` report.

## ServiceRunner — the service-agent loop

```rust
pub trait ServiceWork: Send + Sync {
    fn execute<'a>(&'a self, client: &'a FapClient, agent_id: &'a str,
                   task: &'a CommerceTask) -> WorkFuture<'a>;
    fn evidence(&self, task: &CommerceTask) -> serde_json::Value; // default {"kind":"data"}
}
```

- `ServiceRunner::new(client, agent_id)`
- `next_offer()` — the oldest `offered` commerce task addressed to this agent.
- `poll_once(&work)` — handle at most one offer end-to-end: accept (escrow funds) → `work.execute(...)` → submit the artifact. Returns the commerce id when a task was submitted. Buyer-side verification is intentionally the buyer's step.
- `run(&work, poll_interval)` — loop `poll_once` forever.

Returning an error from `execute` leaves the task in the funded
state; a later poll can retry, or the task can be aborted/refunded
through the normal lifecycle.

## Bundled sample: ChainLens

`fap_sdk::sample::WalletReportService` is a complete service agent:
it publishes "ChainLens" wallet-analysis reports at
`SAMPLE_PRICE_FYX = 25` FYX (capabilities `wallet-analysis`,
`reporting`), extracts a `fort1…` address from the task spec
(falling back to the requester), and produces the report through
the daemon's wallet specialist. Runnable example:
`sdk/examples/service_agent.rs`.

The SDK-only proof test (`tests/phase5_sdk.rs` in the daemon crate)
runs the whole economy over real HTTP using nothing but this SDK:
register → publish → search → order → runner accept/work/submit →
buyer accept-completion → **settled, +25 FYX** → rate → trust 3.5 →
usage report → BYOK fingerprint → unlist.
