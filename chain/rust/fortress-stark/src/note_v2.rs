//! Note model and execution-trace construction for the v2
//! (1-in / 2-out, hidden-amount) pool statement. Research devnet,
//! unaudited. The v1 model in `note.rs` is untouched; v2 reuses its
//! note hashing verbatim:
//!
//! * commitment `C = H(DOM_C, sk, r, v)` (Rescue Prime Rp64_256),
//! * nullifier `nf = H(DOM_N, sk, leaf_index)`,
//! * the same Merkle tree (depth is a public input, pool default 20).
//!
//! A v2 spend consumes one note and creates two (payee + change).
//! In transfer mode (mode 1) both output amounts are hidden — the
//! public outputs carry only the two commitments. In withdraw mode
//! (mode 2) the spent note's full value becomes the public
//! `out_amount` paid to the bound recipient, and no output note is
//! created (the in-trace output commitments are discarded by the
//! mode mux; the prover conventionally sets `amt_payee = v_in`,
//! `amt_change = 0`, exactly as in the reference design).
//!
//! There is no in-proof fee in v2: conservation is the exact
//! identity `v_in = amt_payee + amt_change` (v1's public proof fee
//! is a v1-only feature; the ledger-level `MIN_FEE` still applies
//! to v2 transactions at the pool layer, paid from the sender's
//! public balance, never from note value).

use winterfell::{
    math::{fields::f64::BaseElement, FieldElement, StarkField},
    TraceTable,
};

use crate::air_v2::{
    LayoutV2, ACCA, ACCB, ACCV, BIT, BITB, BITV, CARRY, IDX, LA1, LA2, LCHANGE, LPAYEE,
    LSK, LVIN, OUTC, RCPT, S, TCOL, TRACE_LEN, TRACE_WIDTH, W,
};
use crate::note::{
    build_demo_path, commitment, nullifier, permutation_block, root_from_path,
    sparse_single_path, Digest, NoteOpening, DOM_C,
};

/// Transfer mode (hidden amounts, two output notes).
pub const MODE_TRANSFER: u64 = 1;
/// Withdraw mode (public full-amount payout, no output notes).
pub const MODE_WITHDRAW: u64 = 2;

/// Full private witness for one v2 operation.
#[derive(Clone, Debug)]
pub struct WitnessV2 {
    /// 1 = transfer, 2 = withdraw.
    pub mode: u64,
    pub note_in: NoteOpening,
    /// Payee note opening (owner key may differ from the spender's).
    pub sk_payee: BaseElement,
    pub r_payee: BaseElement,
    pub amt_payee: u64,
    /// Change note opening (conventionally the spender's own key).
    pub sk_change: BaseElement,
    pub r_change: BaseElement,
    pub amt_change: u64,
    /// Recipient identifier the withdraw payout is bound to
    /// (0 for a transfer).
    pub recipient: BaseElement,
    pub leaf_index: u32,
    /// Merkle authentication path; its length IS the tree depth.
    pub path: Vec<Digest>,
}

impl WitnessV2 {
    pub fn depth(&self) -> usize {
        self.path.len()
    }

    /// The mode mux value `t = 2 - mode` (1 = transfer, 0 = withdraw).
    pub fn t(&self) -> u64 {
        2 - self.mode
    }

    /// Public payout: the full note value in withdraw mode, else 0.
    pub fn out_amount(&self) -> u64 {
        if self.mode == MODE_WITHDRAW {
            self.note_in.v
        } else {
            0
        }
    }
}

/// Public inputs of the v2 statement, following the reference
/// design's six-output discipline `(mode, root, nf, out_amount,
/// aux1, aux2)`, plus this codebase's `recipient` and `depth`
/// conventions (compare v1's `PoolPublicInputs`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PoolV2PublicInputs {
    pub mode: BaseElement,
    pub root: Digest,
    pub nullifier: Digest,
    /// 0 in transfer mode; the full spent amount in withdraw mode.
    pub out_amount: BaseElement,
    /// Transfer: payee commitment. Withdraw: `(recipient, 0, 0, 0)`.
    pub aux1: Digest,
    /// Transfer: change commitment. Withdraw: the zero digest.
    pub aux2: Digest,
    /// Recipient identifier (withdraw); 0 in transfer mode.
    pub recipient: BaseElement,
    /// Tree depth the proof was made for; selects the AIR layout.
    pub depth: BaseElement,
}

impl winterfell::math::ToElements<BaseElement> for PoolV2PublicInputs {
    fn to_elements(&self) -> Vec<BaseElement> {
        let mut out = Vec::with_capacity(20);
        out.push(self.mode);
        out.extend_from_slice(&self.root);
        out.extend_from_slice(&self.nullifier);
        out.push(self.out_amount);
        out.extend_from_slice(&self.aux1);
        out.extend_from_slice(&self.aux2);
        out.push(self.recipient);
        out.push(self.depth);
        out
    }
}

// DERIVED VALUES (native, outside the proof)
// ===============================================================================================

/// Payee-note commitment for a v2 witness.
pub fn payee_commitment(w: &WitnessV2) -> Digest {
    commitment(&NoteOpening {
        sk: w.sk_payee,
        r: w.r_payee,
        v: w.amt_payee,
    })
}

/// Change-note commitment for a v2 witness.
pub fn change_commitment(w: &WitnessV2) -> Digest {
    commitment(&NoteOpening {
        sk: w.sk_change,
        r: w.r_change,
        v: w.amt_change,
    })
}

/// Derive the public inputs for a witness (native recomputation,
/// applying the mode mux exactly as the AIR enforces it).
pub fn public_inputs_v2(w: &WitnessV2) -> PoolV2PublicInputs {
    let leaf = commitment(&w.note_in);
    let (aux1, aux2) = if w.mode == MODE_WITHDRAW {
        ([w.recipient, BaseElement::ZERO, BaseElement::ZERO, BaseElement::ZERO],
         [BaseElement::ZERO; 4])
    } else {
        (payee_commitment(w), change_commitment(w))
    };
    PoolV2PublicInputs {
        mode: BaseElement::new(w.mode),
        root: root_from_path(leaf, w.leaf_index, &w.path),
        nullifier: nullifier(w.note_in.sk, w.leaf_index),
        out_amount: BaseElement::new(w.out_amount()),
        aux1,
        aux2,
        recipient: w.recipient,
        depth: BaseElement::new(w.depth() as u64),
    }
}

// TRACE CONSTRUCTION
// ===============================================================================================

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

/// Build the 512-row execution trace for a v2 witness.
///
/// Layout: 32 blocks of 16 rows. Block 0 = input commitment,
/// blocks 1..=depth = Merkle levels, block depth+1 = nullifier,
/// block depth+2 = payee commitment, block depth+3 = change
/// commitment, the remaining blocks are dummy permutations under
/// which the 64-row adder segment runs. See [`LayoutV2`].
pub fn build_trace_v2(w: &WitnessV2) -> TraceTable<BaseElement> {
    let depth = w.depth();
    let layout = LayoutV2::new(depth).expect("witness depth must be provable");
    let mut cols: Vec<Vec<BaseElement>> =
        vec![vec![BaseElement::ZERO; TRACE_LEN]; TRACE_WIDTH];

    // --- state blocks -------------------------------------------------------
    let mut block_inputs: Vec<[BaseElement; 12]> = Vec::with_capacity(32);
    // block 0: commitment of the input note
    block_inputs.push(sponge_state(
        4,
        &[
            BaseElement::new(DOM_C),
            w.note_in.sk,
            w.note_in.r,
            BaseElement::new(w.note_in.v),
        ],
    ));
    // blocks 1..=depth: Merkle levels
    let mut current_digest = digest_of(&permutation_block(&block_inputs[0])[14]);
    for level in 0..depth {
        let sibling = w.path[level];
        let bit = (w.leaf_index >> level) & 1;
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
            BaseElement::new(crate::note::DOM_N),
            w.note_in.sk,
            BaseElement::new(w.leaf_index as u64),
        ],
    ));
    // block depth+2: payee commitment
    block_inputs.push(sponge_state(
        4,
        &[
            BaseElement::new(DOM_C),
            w.sk_payee,
            w.r_payee,
            BaseElement::new(w.amt_payee),
        ],
    ));
    // block depth+3: change commitment
    block_inputs.push(sponge_state(
        4,
        &[
            BaseElement::new(DOM_C),
            w.sk_change,
            w.r_change,
            BaseElement::new(w.amt_change),
        ],
    ));
    // remaining blocks: dummy merge of the previous digest with itself
    for _ in (depth + 4)..32 {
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
            cols[W + i][row] = w.path[level][i];
        }
        cols[BIT][row] = BaseElement::new(((w.leaf_index >> level) & 1) as u64);
    }
    // Nullifier load row carries the payee note opening (sk, r, amount).
    let nf_row = layout.nf_row();
    cols[W][nf_row] = w.sk_payee;
    cols[W + 1][nf_row] = w.r_payee;
    cols[W + 2][nf_row] = BaseElement::new(w.amt_payee);
    // Payee load row carries the change note opening (sk, r, amount).
    let payee_row = layout.payee_row();
    cols[W][payee_row] = w.sk_change;
    cols[W + 1][payee_row] = w.r_change;
    cols[W + 2][payee_row] = BaseElement::new(w.amt_change);

    // --- adder segment: bits, weighted accumulators, carry chain ------------
    let seg = layout.seg_start();
    let mut acc_a = BaseElement::ZERO;
    let mut acc_b = BaseElement::ZERO;
    let mut acc_v = BaseElement::ZERO;
    let mut carry = 0u64;
    for j in 0..64 {
        let a = (w.amt_payee >> j) & 1;
        let b = (w.amt_change >> j) & 1;
        let v = (w.note_in.v >> j) & 1;
        cols[BIT][seg + j] = BaseElement::new(a);
        cols[BITB][seg + j] = BaseElement::new(b);
        cols[BITV][seg + j] = BaseElement::new(v);
        cols[CARRY][seg + j] = BaseElement::new(carry);
        acc_a += BaseElement::new(a * (1u64 << j));
        acc_b += BaseElement::new(b * (1u64 << j));
        acc_v += BaseElement::new(v * (1u64 << j));
        cols[ACCA][seg + j + 1] = acc_a;
        cols[ACCB][seg + j + 1] = acc_b;
        cols[ACCV][seg + j + 1] = acc_v;
        carry = (a + b + carry - v) / 2;
    }
    cols[CARRY][seg + 64] = BaseElement::new(carry);
    // Accumulators hold their final values after the segment.
    for row in (seg + 65)..TRACE_LEN {
        cols[ACCA][row] = acc_a;
        cols[ACCB][row] = acc_b;
        cols[ACCV][row] = acc_v;
    }

    // --- leaf-index accumulator ---------------------------------------------
    let mut idx = 0u64;
    for row in 0..TRACE_LEN - 1 {
        cols[IDX][row] = BaseElement::new(idx);
        if row % 16 == 15 && row < 16 * depth {
            let level = row / 16;
            idx += ((w.leaf_index >> level) & 1) as u64 * (1u64 << level);
        }
    }
    cols[IDX][TRACE_LEN - 1] = BaseElement::new(idx);

    // --- link columns ---------------------------------------------------------
    for row in 1..TRACE_LEN {
        cols[LSK][row] = w.note_in.sk;
        cols[LVIN][row] = BaseElement::new(w.note_in.v);
    }
    for row in (layout.payee_block_start() + 1)..TRACE_LEN {
        cols[LPAYEE][row] = BaseElement::new(w.amt_payee);
    }
    for row in (layout.change_block_start() + 1)..TRACE_LEN {
        cols[LCHANGE][row] = BaseElement::new(w.amt_change);
    }

    // --- muxed aux link columns ----------------------------------------------
    let pi = public_inputs_v2(w);
    for row in (layout.payee_row() + 1)..TRACE_LEN {
        for i in 0..4 {
            cols[LA1 + i][row] = pi.aux1[i];
        }
    }
    for row in (layout.change_row() + 1)..TRACE_LEN {
        for i in 0..4 {
            cols[LA2 + i][row] = pi.aux2[i];
        }
    }

    // --- constant columns -----------------------------------------------------
    for row in 0..TRACE_LEN {
        cols[TCOL][row] = BaseElement::new(w.t());
        cols[OUTC][row] = BaseElement::new(w.out_amount());
        cols[RCPT][row] = w.recipient;
    }

    TraceTable::init(cols)
}

/// Validate a v2 witness before proving (the AIR enforces the same
/// statement, but failing fast gives a usable error message).
pub fn validate_witness_v2(w: &WitnessV2) -> Result<(), String> {
    let depth = w.depth();
    LayoutV2::new(depth)?;
    if w.mode != MODE_TRANSFER && w.mode != MODE_WITHDRAW {
        return Err(format!("invalid mode {} (must be 1 or 2)", w.mode));
    }
    let modulus = BaseElement::MODULUS;
    for (name, x) in [
        ("sk", w.note_in.sk.as_int()),
        ("r_in", w.note_in.r.as_int()),
        ("sk_payee", w.sk_payee.as_int()),
        ("r_payee", w.r_payee.as_int()),
        ("sk_change", w.sk_change.as_int()),
        ("r_change", w.r_change.as_int()),
        ("recipient", w.recipient.as_int()),
    ] {
        if x >= modulus {
            return Err(format!("{name} is not a valid field element"));
        }
    }
    // Amounts are field elements in the commitments, so each must be
    // below the modulus (its canonical representative); the adder
    // then proves integer conservation over those representatives.
    for (name, v) in [
        ("v_in", w.note_in.v),
        ("amt_payee", w.amt_payee),
        ("amt_change", w.amt_change),
    ] {
        if v >= modulus {
            return Err(format!(
                "{name} = {v} is not a field element (>= modulus); note amounts must be < 2^64 - 2^32 + 1"
            ));
        }
    }
    if (w.leaf_index as u64) >= (1u64 << depth) {
        return Err(format!(
            "leaf_index {} out of range for depth {}",
            w.leaf_index, depth
        ));
    }
    let total = w.amt_payee.checked_add(w.amt_change);
    if total != Some(w.note_in.v) {
        return Err(format!(
            "conservation violated: amt_payee {} + amt_change {} != v_in {}",
            w.amt_payee, w.amt_change, w.note_in.v
        ));
    }
    if w.mode == MODE_TRANSFER && w.recipient != BaseElement::ZERO {
        return Err("a transfer (mode 1) must have recipient = 0".to_string());
    }
    Ok(())
}

/// A fixed, fully deterministic example v2 witness at the given
/// depth. Transfer mode pays 600_000 of the 1_000_000 note to a
/// different owner key and returns 400_000 change to the spender;
/// withdraw mode pays the full 1_000_000 to the fixed demo recipient
/// id 424242. The input note sits alone in an otherwise empty tree
/// at index 5 (depth <= 12 uses the materialized demo tree, larger
/// depths the sparse single-leaf tree), mirroring v1's demo.
pub fn demo_witness_v2_at(depth: usize, mode: u64) -> WitnessV2 {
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
    if mode == MODE_WITHDRAW {
        WitnessV2 {
            mode,
            sk_payee: note_in.sk,
            r_payee: BaseElement::new(55_555),
            amt_payee: note_in.v,
            sk_change: note_in.sk,
            r_change: BaseElement::new(66_666),
            amt_change: 0,
            recipient: BaseElement::new(424_242),
            note_in,
            leaf_index,
            path,
        }
    } else {
        WitnessV2 {
            mode: MODE_TRANSFER,
            sk_payee: BaseElement::new(777_001),
            r_payee: BaseElement::new(888_001),
            amt_payee: 600_000,
            sk_change: note_in.sk,
            r_change: BaseElement::new(55_555),
            amt_change: 400_000,
            recipient: BaseElement::ZERO,
            note_in,
            leaf_index,
            path,
        }
    }
}
