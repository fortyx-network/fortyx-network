//! Phase 2 specialised agents.
//!
//! Each specialist is a *deterministic* analysis/orchestration component
//! plus an agent kind in the shared registry. Specialists never bypass
//! the Phase 1 pipeline: anything that moves value or calls a contract
//! still goes instruction → LLM plan → strict parse → policy engine →
//! simulation → signing → submission. The components here add:
//!
//! - [`wallet`]: balance / asset / history analysis for Wallet Agents.
//! - [`security`]: contract risk screening and action preflight for
//!   Security Agents (the runtime's in-pipeline simulation stays the
//!   execution-time check; this is the advisory, pre-planning layer).
//! - [`network`]: chain statistics snapshots and anomaly assessment for
//!   Network Agents (read-only).
//! - [`coordinator`]: task classification, delegation over the Phase 1
//!   A2A interface, and result aggregation for Coordinator Agents.

pub mod coordinator;
pub mod developer;
pub mod network;
pub mod security;
pub mod wallet;
