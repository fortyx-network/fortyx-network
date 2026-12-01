//! fortress-p2p — FORTYX *public plane* P2P overlay, built on rust-libp2p.
//!
//! FORTYX has two network planes that must stay separated:
//!
//! * **Validator plane** (existing, untouched by this crate): BFT votes over
//!   mTLS HTTP between committee members (`fortress/network.py`,
//!   `rust/fortress-node`).
//! * **Public plane** (this crate): a libp2p overlay for general nodes —
//!   transaction and block *announcements*, peer discovery, sync assistance.
//!
//! Joining the public plane confers **zero consensus rights**. The overlay
//! carries only `tx` and `block` announcement topics; vote-shaped topics
//! are rejected by the envelope gate, and nothing received here is ever a
//! valid vote anywhere in the system.
//!
//! Announcements use signed envelopes with per-peer monotonic sequence
//! numbers and a replay window — the Rust port of the discipline in
//! `fortress/p2p_envelope_lab.py` (see [`envelope`]).

pub mod behaviour;
pub mod config;
pub mod dandelion;
pub mod envelope;
pub mod node;
pub mod privacy_light;

pub use config::{Config, DandelionParams, Mode};
pub use envelope::{Envelope, TopicKind};
pub use node::{spawn, NodeEvent, NodeHandle, Stats};
pub use privacy_light::{PlaneHealth, RelayOnlyPolicy};
