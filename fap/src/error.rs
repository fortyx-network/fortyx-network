//! FAP error type. Denial reasons that mirror on-chain checks reuse the
//! chain's exact strings (e.g. "AI contract method not allowed") so logs and
//! API responses read identically to core/admission rejections.

use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FapError {
    /// Deterministic policy/capability denial (fail-closed).
    Denied(String),
    /// The on-chain core rejected the transaction (message from fortress-core).
    ChainRejected(String),
    /// LLM provider unreachable / 5xx / timeout. Tasks pause safely on this.
    LlmUnavailable(String),
    /// LLM budget (calls / tokens / estimated cost) exhausted.
    LlmBudgetExceeded(String),
    /// FYX budget (per-task or daily cap) exhausted.
    BudgetExceeded(String),
    /// Feature intentionally not enabled in Phase 1.
    NotEnabled(String),
    /// Malformed input (plan JSON, grant JSON, request shape…).
    Invalid(String),
    /// Storage / IO failure.
    Io(String),
    /// Emergency stop is active (global or per-agent).
    EmergencyStopped,
    /// Agent or task not found.
    NotFound(String),
}

impl fmt::Display for FapError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FapError::Denied(m) => write!(f, "denied: {m}"),
            FapError::ChainRejected(m) => write!(f, "chain rejected: {m}"),
            FapError::LlmUnavailable(m) => write!(f, "llm unavailable: {m}"),
            FapError::LlmBudgetExceeded(m) => write!(f, "llm budget exceeded: {m}"),
            FapError::BudgetExceeded(m) => write!(f, "budget exceeded: {m}"),
            FapError::NotEnabled(m) => write!(f, "not enabled: {m}"),
            FapError::Invalid(m) => write!(f, "invalid: {m}"),
            FapError::Io(m) => write!(f, "io: {m}"),
            FapError::EmergencyStopped => write!(f, "emergency stop active"),
            FapError::NotFound(m) => write!(f, "not found: {m}"),
        }
    }
}

impl std::error::Error for FapError {}

impl From<std::io::Error> for FapError {
    fn from(e: std::io::Error) -> Self {
        FapError::Io(e.to_string())
    }
}

impl From<serde_json::Error> for FapError {
    fn from(e: serde_json::Error) -> Self {
        FapError::Invalid(format!("json: {e}"))
    }
}

impl From<fortress_core::Reject> for FapError {
    fn from(e: fortress_core::Reject) -> Self {
        FapError::ChainRejected(e.0)
    }
}

pub type FapResult<T> = Result<T, FapError>;
