//! FORTYX ZK-STARK shielded pool: spend/withdraw proofs.
//!
//! RESEARCH DEVNET — not production code, not externally audited.
//! This crate implements a Winterfell STARK that proves knowledge of
//! a shielded note opening (Merkle membership of a Rescue-Prime
//! commitment in a tree of configurable depth, pool default 20,
//! correct nullifier derivation, and 1-in/1-out conservation
//! `v_in = v_out + payout + fee` with 32-bit range checks) without
//! revealing the note secret. With `payout = 0` the statement is a
//! fully shielded spend; with `payout > 0` it is a withdraw paying a
//! public amount to a public-input-bound recipient. See
//! `docs/ZK_STARK_DESIGN_20261117.md` (design + prototype record) and
//! `docs/ZK_STARK_IMPL_20261117.md` (this implementation phase).
//!
//! The Python pool (`fortress/stark_pool.py`) drives the verifier
//! through the `stark_runner` CLI (Rust bridge, fail-closed);
//! embedding this crate as a library in a future Rust node is the
//! production direction. Core-consensus dispatch is specified as a
//! patch in the implementation doc.
//!
//! The `*_v2` modules add the pool-v2 statement additively
//! (1-in / 2-out spends with hidden transfer amounts, ported from
//! the ZERONYTH pool-v2 design; see
//! `docs/STARK_POOL_V2_20261118.md`). The v1 AIR, prover and note
//! model above are unchanged; v2 reuses their note hashing verbatim
//! and is driven by `fortress/stark_pool_v2.py`.

pub mod air;
pub mod air_v2;
pub mod note;
pub mod note_v2;
pub mod prover;
pub mod prover_v2;

pub use air::{Layout, PoolAir, SpendAir};
pub use air_v2::{LayoutV2, PoolV2Air};
pub use note::{
    build_demo_path, build_trace, commitment, demo_witness, demo_witness_at, empty_leaf,
    hash_elements, merge_digests, nullifier, out_commitment, public_inputs, root_from_path,
    sparse_single_path, validate_witness, zero_root, NoteOpening, PoolPublicInputs,
    SpendPublicInputs, Witness, MAX_DEPTH, POOL_DEPTH, TREE_DEPTH,
};
pub use note_v2::{
    build_trace_v2, change_commitment, demo_witness_v2_at, payee_commitment, public_inputs_v2,
    validate_witness_v2, PoolV2PublicInputs, WitnessV2, MODE_TRANSFER, MODE_WITHDRAW,
};
pub use prover::{default_options, prove_spend, verify_spend, SpendProver};
pub use prover_v2::{prove_spend_v2, verify_spend_v2, SpendV2Prover};
