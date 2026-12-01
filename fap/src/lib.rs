//! FORTYX Agent Protocol (FAP) — Phases 1–5: agent core, specialists,
//! FORTE AI development, the agent economy (signed A2A, escrow
//! settlement, reputation), and the marketplace + developer platform
//! (service listings, per-agent LLM access modes, external SDK).
//!
//! An off-chain, fail-closed agent runtime. LLM output is *data only*: it is
//! never treated as a signature or an authorization. Every planned action is
//! re-validated by a deterministic policy engine against the on-chain
//! capability grant (fortress-core `AgentCallScope` semantics), simulated
//! against a cloned chain state, and only then signed — inside the keystore
//! boundary — and submitted.

pub mod a2a;
pub mod agents;
pub mod api;
pub mod capability;
pub mod commerce;
pub mod chain;
pub mod chat;
pub mod convert;
pub mod error;
pub mod forte_compile;
pub mod intent;
pub mod keystore;
pub mod llm;
pub mod llm_access;
pub mod marketplace;
pub mod model;
pub mod payments;
pub mod planner;
pub mod policy;
pub mod runtime;
pub mod store;
