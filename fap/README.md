# FORTYX Agent Protocol (FAP) — Phase 1: Agent Core

AI agents that can *plan* off-chain but can only *act* through the chain's
own capability grants. LLM output is data, never an authorisation.

## What this is

A standalone Rust crate (`fortress-fap`) implementing Phase 1 of the FORTYX
Agent Protocol:

- **Tokio agent runtime** — supervisor + one worker per agent; agents run in
  parallel, steps within an agent are serial (owner-nonce safety).
- **Capability enforcement** — delegates to fortress-core's `AgentCallScope`
  (the byte-compatible Rust port of `fortress/agent_capability.py`) plus
  FAP-level extensions: per-agent daily FYX cap, local revocation latch,
  per-agent LLM budget.
- **Deterministic policy engine** — fixed check order (emergency stop →
  running state → read-only gate → grant/expiry → capability → approval
  class), then mandatory simulation of the exact signed tx before submit.
- **LLM providers** — `mock` (deterministic, default), `openai`
  (`OPENAI_API_KEY` env), `ollama` (local). Runtime-switchable via API.
  Per-agent daily call/token/cost caps; provider outages pause tasks
  safely instead of failing or spinning.
- **Agent identity & wallets** — agent ID = the `fort1…` address of the
  agent's own key (same derivation as on-chain grants). Keys are generated
  in the chain's wallet formats (ML-DSA-65 default) and stored encrypted
  (scrypt + AES-256-GCM). Only the executor holds a signer handle, and it
  can sign whole transactions only — never arbitrary blobs, and the
  planner/LLM never sees key material.
- **Tasks** — persisted state machine with resume cursor, caller
  idempotency keys, per-step in-flight markers reconciled against the
  chain on restart (no double execution), hash-chained audit log per agent.
- **Agent-to-agent** — typed `AgentMessage` + in-process bus; TaskRequest
  messages create tasks on the receiving agent.
- **Payments** — escrow data model + `PaymentRail` trait are in place;
  the only Phase 1 implementation is disabled (Phase 4 feature).
- **HTTP API** — loopback-only (`127.0.0.1:8910`), `/api/fap/*`: status,
  agents, start/stop/emergency-stop, capability view, tasks (+ approve /
  resume), audit, provider switching, mode switching.

## Safety defaults

- Runtime mode defaults to **read-only**: write actions are denied.
- Writes require `testnet_write` mode, a live on-chain grant, capability
  checks and simulation. Transfers additionally require human approval.
- The only chain client in Phase 1 is an in-process isolated testnet
  (fortress-core `make_genesis`/`local_finalize`). There is **no code path
  to the resident network** and no real-asset operation.

## Run

```sh
cargo run --bin fap-agentd -- --data-dir ./fap-data --port 8910
cargo run --bin fapctl -- status
cargo run --bin fapctl -- agent create --owner <fort1...> --kind wallet
```

`FAP_KEYSTORE_PASSPHRASE` sets the keystore passphrase (a dev default is
used with a warning when unset — local testnet only).

## Test

```sh
cargo test            # unit + integration + security suites
```

Integration/security suites run against the real fortress-core on an
in-process chain: grant → plan → policy → simulate → execute → verify,
plus denial cases (allowlist, gas ceiling, call budget, expiry, revoke,
replay, emergency stop, LLM budget cap, prompt injection, restart
recovery).

## Layout

```
src/model.rs       agents, tasks, plans, messages, agent-kind registry
src/keystore.rs    encrypted agent keys, signer boundary
src/capability.rs  grant view + FAP extensions over fortress-core scope
src/policy.rs      deterministic policy engine + simulation hook trait
src/chain.rs       ChainClient trait + in-process local testnet
src/llm.rs         provider trait, mock/openai/ollama, budgets
src/planner.rs     prompt build + strict (fail-closed) plan parsing
src/store.rs       per-agent persistence, hash-chained audit
src/runtime.rs     supervisor, workers, task pipeline, recovery
src/payments.rs    escrow model + disabled rail (Phase 4 placement)
src/api.rs         axum HTTP API
src/main.rs        fap-agentd daemon
src/bin/fapctl.rs  operator CLI
```

See `FAP_PHASE1_SURVEY.md` for the pre-implementation survey and
`FAP_PHASE1_REPORT.md` for results, measurements and open items.
