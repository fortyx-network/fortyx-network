//! FORTYX deterministic ledger/execution core — stage-1 Rust port of the
//! Python reference implementation in `fortress/` (see
//! docs/RUST_CORE_DESIGN_20261117.md).
//!
//! The port is semantic, not structural: every consensus-visible behaviour
//! (canonical encoding, state roots, per-kind apply rules, accept/reject
//! outcomes) is byte-identical to the Python implementation, which remains
//! the reference. Networking and BFT transport are stage 2 and are NOT
//! implemented here.

pub mod bft;
pub mod amm;
pub mod bridge;
pub mod capability;
pub mod contract;
pub mod core;
pub mod crypto;
pub mod evm;
pub mod evm_contract;
pub mod forte;
pub mod json;
pub mod merkle;
pub mod policy;
pub mod rescue;
pub mod rescue_constants;
pub mod staking;
pub mod stark;
pub mod stark_v2;
pub mod starkx;
pub mod store;

/// Mirror of `fortress.core.Reject`: a consensus-level rejection. Any
/// `Reject` raised while applying a block aborts the whole block and
/// leaves the input state untouched.
#[derive(Clone, Debug, PartialEq)]
pub struct Reject(pub String);

impl Reject {
    pub fn new(message: impl Into<String>) -> Reject {
        Reject(message.into())
    }
}

impl std::fmt::Display for Reject {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Reject: {}", self.0)
    }
}

impl std::error::Error for Reject {}

pub type R<T> = Result<T, Reject>;

impl From<String> for Reject {
    fn from(message: String) -> Reject {
        Reject(message)
    }
}

impl From<&str> for Reject {
    fn from(message: &str) -> Reject {
        Reject(message.to_string())
    }
}
