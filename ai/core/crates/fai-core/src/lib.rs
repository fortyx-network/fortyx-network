//! fai-core: the FORTYX AI Core training runtime.
//!
//! Self-contained (std-only) reverse-mode autodiff, a Transformer LM whose
//! architecture is driven by a FORTE AI specification file, AdamW, and
//! checkpoint save/resume. Deliberately separate from the on-chain FORTE
//! VM: nothing here is deterministic across platforms, and nothing here
//! touches chain state.

pub mod checkpoint;
pub mod graph;
pub mod kernels;
pub mod lang;
pub mod model;
pub mod optim;
pub mod rng;
pub mod spec;

pub use graph::Graph;
pub use model::Transformer;
pub use optim::AdamW;
pub use spec::{ModelConfig, Spec};
