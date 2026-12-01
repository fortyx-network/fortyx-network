//! Note model, hash helpers and execution-trace construction for the
//! FORTYX shielded-pool proof system (research devnet, unaudited).
//!
//! All in-proof hashing uses Rescue Prime (Rp64_256) over the 64-bit
//! Goldilocks field (2^64 - 2^32 + 1), exactly as implemented by
//! `winterfell::crypto::Rp64_256`. Commitments, nullifiers and Merkle
//! nodes are therefore computed with the *same* function inside and
//! outside the STARK; the AIR in `air.rs` re-derives them step by step.
//!
//! The statement (see `air.rs`) covers BOTH pool flows with one AIR:
//! a fully shielded spend is the special case `payout = 0`,
//! `recipient = 0`; a withdraw binds a public `payout` and a
//! `recipient` identifier into the public inputs and proves
//! `v_in = v_change + payout + fee` with every amount below 2^32.
//!
//! The Merkle tree depth is a public input (it selects the AIR
//! layout), with [`MAX_DEPTH`] = 20 as the pool default
//! (2^20 leaves). Depth 8 (the original prototype) remains supported.

use winterfell::{
    crypto::{hashers::Rp64_256, ElementHasher},
    math::{fields::f64::BaseElement, FieldElement, StarkField},
    TraceTable,
};

use crate::air::{
    Layout, ACC, BIT, FEE, IDX, LPAY, LSK, LVIN, LVOUT, RCPT, S, TRACE_LEN, TRACE_WIDTH, W,
};

/// Domain separator for note commitments: `commitment = H(DOM_C, sk, r, v)`.
pub const DOM_C: u64 = 0xC0DE_0001;
/// Domain separator for nullifiers: `nullifier = H(DOM_N, sk, leaf_index)`.
pub const DOM_N: u64 = 0xC0DE_0002;

/// Merkle tree depth of the original prototype pool (256 leaves).
pub const TREE_DEPTH: usize = 8;
/// Pool default Merkle depth (2^20 leaves).
pub const POOL_DEPTH: usize = 20;
/// Maximum depth whose layout fits the 512-row trace (see `Layout`).
pub const MAX_DEPTH: usize = 20;
/// Amounts are proven to be below 2^32 (range-check width in bits).
pub const AMOUNT_BITS: usize = 32;

/// Inverse S-box exponent of Rescue Prime over f64 (from the Rp64_256
/// specification; `x -> x^INV_ALPHA` is the inverse of `x -> x^7`).
const INV_ALPHA: u64 = 10540996611094048183;

pub type Digest = [BaseElement; 4];

/// A shielded note opening (private witness material).
#[derive(Clone, Debug)]
pub struct NoteOpening {
    pub sk: BaseElement,
    pub r: BaseElement,
    pub v: u64,
}

/// Full private witness for one 1-in / 1-out pool operation.
///
/// The output note always belongs to the same owner key `sk` (the AIR
/// binds the output commitment to the input owner). A shielded spend
/// has `payout = 0` and `recipient = 0`; a withdraw sets a public
/// `payout` and the `recipient` identifier it must be paid to, with
/// `v_out` becoming the change note's value.
#[derive(Clone, Debug)]
pub struct Witness {
    pub note_in: NoteOpening,
    /// Randomness of the newly created output (change) note.
    pub r_out: BaseElement,
    /// Value of the output (change) note.
    pub v_out: u64,
    /// Public fee; proven to satisfy `v_in = v_out + payout + fee`.
    pub fee: u64,
    /// Public payout amount (0 for a fully shielded spend).
    pub payout: u64,
    /// Recipient identifier the payout is bound to (0 for a spend).
    pub recipient: BaseElement,
    pub leaf_index: u32,
    /// Merkle authentication path: one sibling digest per level, leaf
    /// level first. Its length IS the tree depth of the statement.
    pub path: Vec<Digest>,
}

impl Witness {
    /// Tree depth of this witness (== authentication path length).
    pub fn depth(&self) -> usize {
        self.path.len()
    }
}

/// Public inputs of the pool statement (spend and withdraw share one
/// AIR; the pool layer distinguishes the flows by `payout` /
/// `recipient` and by the transaction kind).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PoolPublicInputs {
    pub root: Digest,
    pub nullifier: Digest,
    pub out_commitment: Digest,
    pub fee: BaseElement,
    pub payout: BaseElement,
    pub recipient: BaseElement,
    /// Tree depth the proof was made for; selects the AIR layout.
    pub depth: BaseElement,
}

/// Backwards-compatible name from the prototype phase.
pub type SpendPublicInputs = PoolPublicInputs;

impl winterfell::math::ToElements<BaseElement> for PoolPublicInputs {
    fn to_elements(&self) -> Vec<BaseElement> {
        let mut out = Vec::with_capacity(16);
        out.extend_from_slice(&self.root);
        out.extend_from_slice(&self.nullifier);
        out.extend_from_slice(&self.out_commitment);
        out.push(self.fee);
        out.push(self.payout);
        out.push(self.recipient);
        out.push(self.depth);
        out
    }
}

// HASH HELPERS (native, outside the proof)
// ===============================================================================================

/// `Rp64_256::hash_elements` returned as a 4-element digest.
pub fn hash_elements(elements: &[BaseElement]) -> Digest {
    let digest = Rp64_256::hash_elements(elements);
    let els = digest.as_elements();
    [els[0], els[1], els[2], els[3]]
}

/// Merkle node hash on two digests. The Rp64_256 documentation
/// guarantees `merge([l, r]) == hash_elements(l ++ r)`, so this is
/// exactly `Rp64_256::merge`.
pub fn merge_digests(left: Digest, right: Digest) -> Digest {
    let mut elems = [BaseElement::ZERO; 8];
    elems[..4].copy_from_slice(&left);
    elems[4..].copy_from_slice(&right);
    hash_elements(&elems)
}

/// Note commitment: `H(DOM_C, sk, r, v)`.
pub fn commitment(note: &NoteOpening) -> Digest {
    hash_elements(&[
        BaseElement::new(DOM_C),
        note.sk,
        note.r,
        BaseElement::new(note.v),
    ])
}

/// Nullifier: `H(DOM_N, sk, leaf_index)`.
pub fn nullifier(sk: BaseElement, leaf_index: u32) -> Digest {
    hash_elements(&[
        BaseElement::new(DOM_N),
        sk,
        BaseElement::new(leaf_index as u64),
    ])
}

/// Output-note commitment for a spend/withdraw creating a note of
/// `v_out` for the same owner.
pub fn out_commitment(sk: BaseElement, r_out: BaseElement, v_out: u64) -> Digest {
    hash_elements(&[
        BaseElement::new(DOM_C),
        sk,
        r_out,
        BaseElement::new(v_out),
    ])
}

/// Recompute the Merkle root from a leaf digest and an authentication
/// path (any depth; the path length defines the tree depth).
pub fn root_from_path(leaf: Digest, leaf_index: u32, path: &[Digest]) -> Digest {
    let mut current = leaf;
    for (level, sibling) in path.iter().enumerate() {
        let bit = (leaf_index >> level) & 1;
        current = if bit == 0 {
            merge_digests(current, *sibling)
        } else {
            merge_digests(*sibling, current)
        };
    }
    current
}

/// Digest occupying an empty leaf slot of the pool tree:
/// `H(0)` — domain-separated from commitments by the element count
/// the sponge injects into its capacity.
pub fn empty_leaf() -> Digest {
    hash_elements(&[BaseElement::ZERO])
}

/// Root of a completely empty subtree of the given height
/// (`zero_root(0) == empty_leaf()`).
pub fn zero_root(height: usize) -> Digest {
    let mut node = empty_leaf();
    for _ in 0..height {
        node = merge_digests(node, node);
    }
    node
}

/// Derive the public inputs for a witness (native recomputation).
pub fn public_inputs(witness: &Witness) -> PoolPublicInputs {
    let leaf = commitment(&witness.note_in);
    PoolPublicInputs {
        root: root_from_path(leaf, witness.leaf_index, &witness.path),
        nullifier: nullifier(witness.note_in.sk, witness.leaf_index),
        out_commitment: out_commitment(witness.note_in.sk, witness.r_out, witness.v_out),
        fee: BaseElement::new(witness.fee),
        payout: BaseElement::new(witness.payout),
        recipient: witness.recipient,
        depth: BaseElement::new(witness.depth() as u64),
    }
}

// RESCUE PERMUTATION, HALF-ROUND STEPPING (for trace construction)
// ===============================================================================================

fn sbox(x: BaseElement) -> BaseElement {
    let x2 = x * x;
    let x4 = x2 * x2;
    x4 * x2 * x
}

fn inv_sbox(x: BaseElement) -> BaseElement {
    // square-and-multiply by INV_ALPHA
    let mut result = BaseElement::ONE;
    let mut base = x;
    let mut e = INV_ALPHA;
    while e > 0 {
        if e & 1 == 1 {
            result *= base;
        }
        base *= base;
        e >>= 1;
    }
    result
}

fn apply_mds(state: &[BaseElement; 12]) -> [BaseElement; 12] {
    let mut out = [BaseElement::ZERO; 12];
    for i in 0..12 {
        let mut acc = BaseElement::ZERO;
        for j in 0..12 {
            acc += Rp64_256::MDS[i][j] * state[j];
        }
        out[i] = acc;
    }
    out
}

/// First half of a Rescue round: S-box, MDS, add ARK1[round].
pub fn half_round_a(state: &[BaseElement; 12], round: usize) -> [BaseElement; 12] {
    let mut s = *state;
    for x in s.iter_mut() {
        *x = sbox(*x);
    }
    let mut out = apply_mds(&s);
    for i in 0..12 {
        out[i] += Rp64_256::ARK1[round][i];
    }
    out
}

/// Second half of a Rescue round: inverse S-box, MDS, add ARK2[round].
pub fn half_round_b(state: &[BaseElement; 12], round: usize) -> [BaseElement; 12] {
    let mut s = *state;
    for x in s.iter_mut() {
        *x = inv_sbox(*x);
    }
    let mut out = apply_mds(&s);
    for i in 0..12 {
        out[i] += Rp64_256::ARK2[round][i];
    }
    out
}

/// Run one full permutation, returning the 15 states of a trace block:
/// row 0 is the input, rows 1..=14 are the states after each half round,
/// row 15 duplicates row 14 (identity step inside the block).
pub fn permutation_block(input: &[BaseElement; 12]) -> [[BaseElement; 12]; 16] {
    let mut rows = [[BaseElement::ZERO; 12]; 16];
    rows[0] = *input;
    let mut state = *input;
    for round in 0..7 {
        state = half_round_a(&state, round);
        rows[2 * round + 1] = state;
        state = half_round_b(&state, round);
        rows[2 * round + 2] = state;
    }
    rows[15] = rows[14];
    rows
}

fn digest_of(state: &[BaseElement; 12]) -> Digest {
    [state[4], state[5], state[6], state[7]]
}

fn sponge_state(length: u64, rate: &[BaseElement]) -> [BaseElement; 12] {
    let mut state = [BaseElement::ZERO; 12];
    state[0] = BaseElement::new(length);
    for (i, v) in rate.iter().enumerate() {
        state[4 + i] = *v;
    }
    state
}

// TRACE CONSTRUCTION
// ===============================================================================================

/// Build the 512-row execution trace for a witness.
///
/// Layout: 32 blocks of 16 rows. Block 0 = input commitment,
/// blocks 1..=depth = Merkle levels, block depth+1 = nullifier,
/// block depth+2 = output commitment, the remaining blocks are dummy
/// permutations under which the four 32-bit range checks (v_in,
/// v_out, fee, payout) run in the accumulator column. See
/// [`Layout`] for the exact row arithmetic.
pub fn build_trace(witness: &Witness) -> TraceTable<BaseElement> {
    let depth = witness.depth();
    let layout = Layout::new(depth).expect("witness depth must be provable");
    let mut cols: Vec<Vec<BaseElement>> =
        vec![vec![BaseElement::ZERO; TRACE_LEN]; TRACE_WIDTH];

    // --- state blocks -------------------------------------------------------
    let mut block_inputs: Vec<[BaseElement; 12]> = Vec::with_capacity(32);
    // block 0: commitment of the input note
    block_inputs.push(sponge_state(
        4,
        &[
            BaseElement::new(DOM_C),
            witness.note_in.sk,
            witness.note_in.r,
            BaseElement::new(witness.note_in.v),
        ],
    ));
    // blocks 1..=depth: Merkle levels
    let mut current_digest = digest_of(&permutation_block(&block_inputs[0])[14]);
    for level in 0..depth {
        let sibling = witness.path[level];
        let bit = (witness.leaf_index >> level) & 1;
        let (left, right) = if bit == 0 {
            (current_digest, sibling)
        } else {
            (sibling, current_digest)
        };
        let mut rate = [BaseElement::ZERO; 8];
        rate[..4].copy_from_slice(&left);
        rate[4..].copy_from_slice(&right);
        block_inputs.push(sponge_state(8, &rate));
        current_digest = digest_of(&permutation_block(block_inputs.last().unwrap())[14]);
    }
    // block depth+1: nullifier
    block_inputs.push(sponge_state(
        3,
        &[
            BaseElement::new(DOM_N),
            witness.note_in.sk,
            BaseElement::new(witness.leaf_index as u64),
        ],
    ));
    // block depth+2: output commitment
    block_inputs.push(sponge_state(
        4,
        &[
            BaseElement::new(DOM_C),
            witness.note_in.sk,
            witness.r_out,
            BaseElement::new(witness.v_out),
        ],
    ));
    // remaining blocks: dummy merge of the previous digest with itself
    for _ in (depth + 3)..32 {
        let prev = block_inputs.last().unwrap();
        let prev_out = permutation_block(prev)[14];
        let d = digest_of(&prev_out);
        let mut rate = [BaseElement::ZERO; 8];
        rate[..4].copy_from_slice(&d);
        rate[4..].copy_from_slice(&d);
        block_inputs.push(sponge_state(8, &rate));
    }
    assert_eq!(32, block_inputs.len());

    for (block, input) in block_inputs.iter().enumerate() {
        let rows = permutation_block(input);
        for (offset, state) in rows.iter().enumerate() {
            for j in 0..12 {
                cols[S + j][block * 16 + offset] = state[j];
            }
        }
    }

    // --- witness (W) column fills ------------------------------------------
    // Merkle load rows carry the sibling digest for the next level.
    for level in 0..depth {
        let row = 16 * level + 15;
        for i in 0..4 {
            cols[W + i][row] = witness.path[level][i];
        }
        cols[BIT][row] = BaseElement::new(((witness.leaf_index >> level) & 1) as u64);
    }
    // Output-commitment load row carries (r_out, v_out).
    let nf_row = layout.nf_row();
    cols[W][nf_row] = witness.r_out;
    cols[W + 1][nf_row] = BaseElement::new(witness.v_out);

    // --- range-check bits + accumulator -------------------------------------
    // Segment order: 0 = v_in, 1 = v_out, 2 = fee, 3 = payout.
    let amounts = [
        witness.note_in.v,
        witness.v_out,
        witness.fee,
        witness.payout,
    ];
    for (seg, &amount) in amounts.iter().enumerate() {
        let start = layout.seg_start(seg);
        set_amount_bits(&mut cols, start, amount);
        fill_accumulator(&mut cols, start, amount);
    }
    // After the last segment the accumulator freezes at the payout value.
    let payout_e = BaseElement::new(witness.payout);
    for row in (layout.chk_row(3) + 1)..TRACE_LEN {
        cols[ACC][row] = payout_e;
    }

    // --- leaf-index accumulator ---------------------------------------------
    let mut idx = 0u64;
    for row in 0..TRACE_LEN - 1 {
        cols[IDX][row] = BaseElement::new(idx);
        // Merkle load rows are 15, 31, ..., 16*depth-1 (level = row / 16).
        if row % 16 == 15 && row < 16 * depth {
            let level = row / 16;
            idx += ((witness.leaf_index >> level) & 1) as u64 * (1u64 << level);
        }
    }
    cols[IDX][TRACE_LEN - 1] = BaseElement::new(idx);

    // --- link columns ---------------------------------------------------------
    for row in 1..TRACE_LEN {
        cols[LSK][row] = witness.note_in.sk;
        cols[LVIN][row] = BaseElement::new(witness.note_in.v);
    }
    for row in (layout.out_block_start() + 1)..TRACE_LEN {
        cols[LVOUT][row] = BaseElement::new(witness.v_out);
    }

    // --- constant columns -----------------------------------------------------
    for row in 0..TRACE_LEN {
        cols[FEE][row] = BaseElement::new(witness.fee);
        cols[LPAY][row] = BaseElement::new(witness.payout);
        cols[RCPT][row] = witness.recipient;
    }

    TraceTable::init(cols)
}

/// Place the 32 bits of `value` (MSB first) into the BIT column starting
/// at row `start` (bit at row `start + k` is consumed by the transition
/// into row `start + k + 1`).
fn set_amount_bits(cols: &mut [Vec<BaseElement>], start: usize, value: u64) {
    for k in 0..AMOUNT_BITS {
        let bit = (value >> (AMOUNT_BITS - 1 - k)) & 1;
        cols[BIT][start + k] = BaseElement::new(bit);
    }
}

/// Fill the ACC column for one range-check segment: ACC[start] = 0 and
/// ACC[start + k + 1] = 2 * ACC[start + k] + bit[start + k], so that
/// ACC[start + 32] = value.
fn fill_accumulator(cols: &mut [Vec<BaseElement>], start: usize, value: u64) {
    let mut acc = BaseElement::ZERO;
    cols[ACC][start] = acc;
    for k in 0..AMOUNT_BITS {
        let bit = (value >> (AMOUNT_BITS - 1 - k)) & 1;
        acc = acc * BaseElement::new(2) + BaseElement::new(bit);
        cols[ACC][start + k + 1] = acc;
    }
}

/// Build a deterministic authentication path for `leaf` at `leaf_index`
/// in a depth-`depth` tree whose other leaves are fixed filler digests
/// (`H(77_000 + k)`). Only practical for small depths (it materializes
/// the whole leaf level); used by the depth-8 demo/tests.
pub fn build_demo_path(leaf: Digest, leaf_index: u32, depth: usize) -> Vec<Digest> {
    assert!(depth <= 16, "demo path materializes 2^depth leaves");
    let n = 1usize << depth;
    let mut level: Vec<Digest> = (0..n)
        .map(|k| hash_elements(&[BaseElement::new(77_000 + k as u64)]))
        .collect();
    level[leaf_index as usize] = leaf;
    let mut path = Vec::with_capacity(depth);
    let mut idx = leaf_index as usize;
    for _ in 0..depth {
        path.push(if idx % 2 == 0 { level[idx + 1] } else { level[idx - 1] });
        let mut next = Vec::with_capacity(level.len() / 2);
        for pair in level.chunks_exact(2) {
            next.push(merge_digests(pair[0], pair[1]));
        }
        level = next;
        idx /= 2;
    }
    path
}

/// Authentication path for `leaf_index` in a tree of the given depth
/// that contains ONLY that one leaf (all other slots empty). Every
/// sibling subtree is empty, so each path element is `zero_root(level)`.
/// Used for large-depth demos/benchmarks where materializing the tree
/// is impractical.
pub fn sparse_single_path(depth: usize) -> Vec<Digest> {
    (0..depth).map(zero_root).collect()
}

/// A fixed, fully deterministic example witness at depth 8 (used by
/// tests and the CLI `bench` op; values are arbitrary but range-valid).
pub fn demo_witness() -> Witness {
    demo_witness_at(TREE_DEPTH, 0)
}

/// Deterministic example witness at an arbitrary depth, optionally a
/// withdraw (`payout > 0`, paying the fixed demo recipient id 424242).
/// The input note sits alone in an otherwise empty tree at index 5
/// (depth 8 uses the materialized demo tree, larger depths the sparse
/// single-leaf tree).
pub fn demo_witness_at(depth: usize, payout: u64) -> Witness {
    let note_in = NoteOpening {
        sk: BaseElement::new(123_456_789),
        r: BaseElement::new(987_654_321),
        v: 1_000_000,
    };
    let leaf_index = 5;
    let leaf = commitment(&note_in);
    let path = if depth <= 12 {
        build_demo_path(leaf, leaf_index, depth)
    } else {
        sparse_single_path(depth)
    };
    let fee = 1_000u64;
    Witness {
        note_in,
        r_out: BaseElement::new(55_555),
        v_out: 1_000_000 - fee - payout,
        fee,
        payout,
        recipient: if payout > 0 {
            BaseElement::new(424_242)
        } else {
            BaseElement::ZERO
        },
        leaf_index,
        path,
    }
}

/// Validate witness ranges before proving (the AIR enforces the same
/// bounds, but failing fast gives a usable error message).
pub fn validate_witness(witness: &Witness) -> Result<(), String> {
    let depth = witness.depth();
    Layout::new(depth)?;
    let modulus = BaseElement::MODULUS;
    for (name, x) in [
        ("sk", witness.note_in.sk.as_int()),
        ("r_in", witness.note_in.r.as_int()),
        ("r_out", witness.r_out.as_int()),
        ("recipient", witness.recipient.as_int()),
    ] {
        if x >= modulus {
            return Err(format!("{name} is not a valid field element"));
        }
    }
    for (name, v) in [
        ("v_in", witness.note_in.v),
        ("v_out", witness.v_out),
        ("fee", witness.fee),
        ("payout", witness.payout),
    ] {
        if v >= (1u64 << AMOUNT_BITS) {
            return Err(format!("{name} = {v} does not fit in {AMOUNT_BITS} bits"));
        }
    }
    if (witness.leaf_index as u64) >= (1u64 << depth) {
        return Err(format!(
            "leaf_index {} out of range for depth {}",
            witness.leaf_index, depth
        ));
    }
    let total = witness
        .v_out
        .checked_add(witness.payout)
        .and_then(|s| s.checked_add(witness.fee));
    if total != Some(witness.note_in.v) {
        return Err(format!(
            "conservation violated: v_in {} != v_out {} + payout {} + fee {}",
            witness.note_in.v, witness.v_out, witness.payout, witness.fee
        ));
    }
    if witness.payout == 0 && witness.recipient != BaseElement::ZERO {
        return Err("a shielded spend (payout = 0) must have recipient = 0".to_string());
    }
    Ok(())
}
