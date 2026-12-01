//! AIR for the FORTYX shielded-pool **v2** statement (research
//! devnet, unaudited): 1-in / 2-out spends with hidden transfer
//! amounts, ported from the ZERONYTH pool-v2 design
//! (`POOL-V2-DESIGN.md`) to this crate's Rescue-Prime / Winterfell
//! stack. The v1 AIR in `air.rs` is untouched; v2 is a sibling.
//!
//! One AIR, two modes, selected by the public input `mode`:
//!
//! * **Transfer (mode 1)** — the public `out_amount` is 0 and the
//!   public aux outputs are the two new note commitments
//!   (`aux1 = C_payee`, `aux2 = C_change`). No amount is public.
//! * **Withdraw (mode 2)** — the public `out_amount` equals the spent
//!   note's full value, `aux1 = (recipient, 0, 0, 0)` binds the
//!   payout recipient, and `aux2` is pinned to the zero digest, so a
//!   withdraw can never smuggle out a second note.
//!
//! Statement proven (public inputs: mode, Merkle root, nullifier,
//! out_amount, aux1, aux2, recipient, tree depth):
//!
//! * the prover knows a note opening `(sk, r_in, v_in)` whose Rescue
//!   commitment `H(DOM_C, sk, r_in, v_in)` is a leaf of the Merkle
//!   tree with the public root (depth = the public `depth`, 1..=20),
//!   and the public nullifier equals `H(DOM_N, sk, leaf_index)`;
//! * both output commitments are computed unconditionally in-trace:
//!   `C_payee = H(DOM_C, sk_payee, r_payee, amt_payee)` and
//!   `C_change = H(DOM_C, sk_change, r_change, amt_change)` for
//!   prover-chosen owner keys (a transfer can pay a *different*
//!   owner, unlike v1); the mode mux `t = 2 - mode` then selects
//!   what the public aux outputs must equal;
//! * **conservation over the integers**: `v_in = amt_payee +
//!   amt_change`, proven by a ripple-carry adder over the 64-bit
//!   decompositions of the three amounts (see below);
//! * `out_amount = v_in * (1 - t)`: 0 for a transfer, the full note
//!   value for a withdraw.
//!
//! WHY A RIPPLE-CARRY ADDER (the range-check adaptation): the
//! reference design range-checks both output amounts to `< 2^64`
//! and concludes the sum is `< 2^65 << p`, so field equality is
//! integer equality. That argument is field-dependent: it holds in
//! the reference's ~2^251 field but NOT in this crate's Goldilocks
//! field (`p = 2^64 - 2^32 + 1 < 2^64`), where two sub-2^64
//! summands can wrap by exactly `p` (`A + B = V + p`), which would
//! mint value. Bit decompositions alone cannot exclude the wrap
//! (every Goldilocks element has a 64-bit decomposition). The adder
//! segment therefore decomposes all three amounts bit by bit
//! (LSB-first, weighted accumulators against a cycle-64 power-of-two
//! periodic column) AND chains a carry column through
//! `a_j + b_j + carry_j = v_j + 2 * carry_{j+1}` with `carry_0 = 0`
//! and the final carry-out asserted to 0 — which is exactly integer
//! equality `A + B = V` for the canonical representatives. Amounts
//! are field elements, hence `< p < 2^64` by construction; the
//! economically binding bound is far lower (FYX supply is 500M).
//!
//! The trace keeps v1's 512-row shape: block 0 = input commitment,
//! blocks 1..=depth = Merkle levels, block depth+1 = nullifier,
//! block depth+2 = payee commitment, block depth+3 = change
//! commitment, remaining blocks are dummy permutations under which
//! the 64-row adder segment runs.
//!
//! What the proof does NOT cover (same as v1): nullifier freshness
//! and root freshness are pool-state checks on the public values.

use winterfell::{
    crypto::hashers::Rp64_256,
    math::{fields::f64::BaseElement, FieldElement},
    Air, AirContext, Assertion, EvaluationFrame, ProofOptions, TraceInfo,
    TransitionConstraintDegree,
};

use crate::note::{DOM_C, DOM_N, MAX_DEPTH};
use crate::note_v2::PoolV2PublicInputs;

// TRACE LAYOUT
// ===============================================================================================

pub const S: usize = 0; // Rescue state, 12 columns: S..S+12
pub const W: usize = 12; // witness/load data, 4 columns: W..W+4
pub const BIT: usize = 16; // path bit / adder bit of amt_payee
pub const BITB: usize = 17; // adder bit of amt_change
pub const BITV: usize = 18; // adder bit of v_in
pub const ACCA: usize = 19; // weighted accumulator for amt_payee
pub const ACCB: usize = 20; // weighted accumulator for amt_change
pub const ACCV: usize = 21; // weighted accumulator for v_in
pub const CARRY: usize = 22; // adder carry chain
pub const IDX: usize = 23; // leaf-index accumulator
pub const LSK: usize = 24; // link column carrying sk (input note)
pub const LVIN: usize = 25; // link column carrying v_in
pub const LPAYEE: usize = 26; // link column carrying amt_payee
pub const LCHANGE: usize = 27; // link column carrying amt_change
pub const TCOL: usize = 28; // constant column carrying t = 2 - mode
pub const OUTC: usize = 29; // constant column carrying out_amount
pub const RCPT: usize = 30; // constant column carrying recipient
pub const LA1: usize = 31; // muxed aux1 digest, 4 columns: LA1..LA1+4
pub const LA2: usize = 35; // muxed aux2 digest, 4 columns: LA2..LA2+4

pub const TRACE_WIDTH: usize = 39;
pub const TRACE_LEN: usize = 512;

pub const NUM_ASSERTIONS: usize = 34;
pub const NUM_CONSTRAINTS: usize = 37;

// PERIODIC COLUMN INDICES
// ===============================================================================================

// cycle-16 columns (block-phase selectors and round constants)
const P_SEL_A: usize = 0;
const P_SEL_B: usize = 1;
const P_SEL_ID: usize = 2;
const P_ARK: usize = 3; // 12 columns: P_ARK..P_ARK+12

// cycle-512 columns (program-position selectors)
const P_LD_MERKLE: usize = 15;
const P_LD_NULL: usize = 16;
const P_LD_PAYEE: usize = 17;
const P_LD_CHANGE: usize = 18;
const P_LD_DUMMY: usize = 19;
const P_COEF: usize = 20;
const P_ADD_ACT: usize = 21;
const P_CHK_A: usize = 22;
const P_CHK_B: usize = 23;
const P_CHK_V: usize = 24;
const P_CONS: usize = 25;
const P_OUTAMT: usize = 26;
const P_LSK_LD: usize = 27;
const P_LVIN_LD: usize = 28;
const P_LPAYEE_LD: usize = 29;
const P_LCHANGE_LD: usize = 30;
const P_LD_AUX1: usize = 31;
const P_LD_AUX2: usize = 32;

// cycle-64 column (adder bit weights)
const P_POW2: usize = 33;

const NUM_PERIODIC: usize = 34;

// ROW LAYOUT (a function of the tree depth)
// ===============================================================================================

/// Row arithmetic of the v2 trace program for a given tree depth.
///
/// Blocks are 16 rows: block 0 = input commitment, blocks 1..=depth
/// = Merkle levels, block depth+1 = nullifier, block depth+2 =
/// payee commitment, block depth+3 = change commitment, blocks
/// depth+4..=31 = dummies. The 64-row adder segment starts at the
/// first 64-aligned row at or after the first dummy block (the
/// alignment lets the cycle-64 power-of-two column read `2^j` at
/// segment row `j`); its three accumulator checks, the conservation
/// check and the out-amount check each sit on their OWN row after
/// the segment, so each is forced individually.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LayoutV2 {
    pub depth: usize,
}

impl LayoutV2 {
    pub fn new(depth: usize) -> Result<LayoutV2, String> {
        if depth == 0 || depth > MAX_DEPTH {
            return Err(format!(
                "unsupported tree depth {depth} (must be 1..={MAX_DEPTH})"
            ));
        }
        let layout = LayoutV2 { depth };
        if layout.outamt_row() + 1 >= TRACE_LEN {
            return Err(format!("tree depth {depth} does not fit the trace"));
        }
        Ok(layout)
    }

    /// Last row of the last Merkle block: the public root sits here.
    pub fn root_row(&self) -> usize {
        16 * self.depth + 15
    }

    /// Last row of the nullifier block: the public nullifier sits here.
    pub fn nf_row(&self) -> usize {
        16 * (self.depth + 1) + 15
    }

    /// First row of the payee-commitment block.
    pub fn payee_block_start(&self) -> usize {
        16 * (self.depth + 2)
    }

    /// Last row of the payee-commitment block.
    pub fn payee_row(&self) -> usize {
        16 * (self.depth + 2) + 15
    }

    /// First row of the change-commitment block.
    pub fn change_block_start(&self) -> usize {
        16 * (self.depth + 3)
    }

    /// Last row of the change-commitment block.
    pub fn change_row(&self) -> usize {
        16 * (self.depth + 3) + 15
    }

    /// First row of the adder segment (64-aligned; see type docs).
    pub fn seg_start(&self) -> usize {
        let first_dummy = 16 * (self.depth + 4);
        first_dummy.div_ceil(64) * 64
    }

    /// Row at which the amt_payee accumulator is checked.
    pub fn chk_a_row(&self) -> usize {
        self.seg_start() + 64
    }

    /// Row at which the amt_change accumulator is checked.
    pub fn chk_b_row(&self) -> usize {
        self.seg_start() + 65
    }

    /// Row at which the v_in accumulator is checked.
    pub fn chk_v_row(&self) -> usize {
        self.seg_start() + 66
    }

    /// Row of the conservation check (its own row).
    pub fn cons_row(&self) -> usize {
        self.seg_start() + 67
    }

    /// Row of the out-amount (mode mux) check (its own row).
    pub fn outamt_row(&self) -> usize {
        self.seg_start() + 68
    }
}

// AIR
// ===============================================================================================

pub struct PoolV2Air {
    context: AirContext<BaseElement>,
    pub_inputs: PoolV2PublicInputs,
    layout: LayoutV2,
    periodic_columns: Vec<Vec<BaseElement>>,
}

impl Air for PoolV2Air {
    type BaseField = BaseElement;
    type PublicInputs = PoolV2PublicInputs;

    fn new(trace_info: TraceInfo, pub_inputs: Self::PublicInputs, options: ProofOptions) -> Self {
        assert_eq!(TRACE_WIDTH, trace_info.width(), "unexpected trace width");
        assert_eq!(TRACE_LEN, trace_info.length(), "unexpected trace length");
        let depth = pub_inputs.depth.as_int() as usize;
        let layout = LayoutV2::new(depth).expect("public-input depth must be supported");

        let mut degrees = Vec::with_capacity(NUM_CONSTRAINTS);
        // state columns: degree-7 S-box terms gated by cycle-16 selectors,
        // with cycle-16 round constants and cycle-512 load selectors.
        for _ in 0..12 {
            degrees.push(TransitionConstraintDegree::with_cycles(7, vec![16, 16, 512]));
        }
        degrees.push(TransitionConstraintDegree::new(2)); // BIT boolean
        degrees.push(TransitionConstraintDegree::new(2)); // BITB boolean
        degrees.push(TransitionConstraintDegree::new(2)); // BITV boolean
        // weighted accumulators: act(512) * pow2(64) * bit terms
        for _ in 0..3 {
            degrees.push(TransitionConstraintDegree::with_cycles(2, vec![512, 64]));
        }
        degrees.push(TransitionConstraintDegree::with_cycles(2, vec![512])); // CARRY
        degrees.push(TransitionConstraintDegree::with_cycles(1, vec![512])); // IDX
        degrees.push(TransitionConstraintDegree::with_cycles(1, vec![512])); // LSK
        degrees.push(TransitionConstraintDegree::with_cycles(1, vec![512])); // LVIN
        degrees.push(TransitionConstraintDegree::with_cycles(1, vec![512])); // LPAYEE
        degrees.push(TransitionConstraintDegree::with_cycles(1, vec![512])); // LCHANGE
        degrees.push(TransitionConstraintDegree::new(1)); // TCOL constant
        degrees.push(TransitionConstraintDegree::new(2)); // TCOL boolean
        degrees.push(TransitionConstraintDegree::new(1)); // OUTC constant
        degrees.push(TransitionConstraintDegree::new(1)); // RCPT constant
        // muxed aux links: selector(512) * (t * state) terms, degree 2 in trace
        for _ in 0..8 {
            degrees.push(TransitionConstraintDegree::with_cycles(2, vec![512]));
        }
        degrees.push(TransitionConstraintDegree::with_cycles(2, vec![512])); // checks
        assert_eq!(NUM_CONSTRAINTS, degrees.len());

        PoolV2Air {
            context: AirContext::new(trace_info, degrees, NUM_ASSERTIONS, options),
            pub_inputs,
            layout,
            periodic_columns: build_periodic_columns(layout),
        }
    }

    fn context(&self) -> &AirContext<Self::BaseField> {
        &self.context
    }

    fn evaluate_transition<E: FieldElement + From<Self::BaseField>>(
        &self,
        frame: &EvaluationFrame<E>,
        periodic_values: &[E],
        result: &mut [E],
    ) {
        let cur = frame.current();
        let nxt = frame.next();
        let p = periodic_values;
        assert_eq!(NUM_PERIODIC, p.len());

        let sel_a = p[P_SEL_A];
        let sel_b = p[P_SEL_B];
        let sel_id = p[P_SEL_ID];
        let mut ark = [E::ZERO; 12];
        for j in 0..12 {
            ark[j] = p[P_ARK + j];
        }
        let bit = cur[BIT];
        let t = cur[TCOL];

        // S-box of the current state (x^7).
        let mut sb = [E::ZERO; 12];
        for k in 0..12 {
            sb[k] = pow7(cur[S + k]);
        }

        for j in 0..12 {
            // half round A: next = MDS * sbox(cur) + ARK
            let mut a = ark[j];
            for k in 0..12 {
                a += E::from(Rp64_256::MDS[j][k]) * sb[k];
            }
            // half round B, checked inversely: with z = INV_MDS * (next - ARK),
            // require z^7 = cur (avoids the huge inverse-S-box exponent).
            let mut z = E::ZERO;
            for k in 0..12 {
                z += E::from(Rp64_256::INV_MDS[j][k]) * (nxt[S + k] - ark[k]);
            }
            let b = pow7(z) - cur[S + j];

            let lm = load_merkle(j, cur, nxt, bit);
            let ln = load_null(j, cur, nxt);
            let lp = load_out_note(j, cur, nxt);
            let lc = load_out_note(j, cur, nxt);
            let ld = load_dummy(j, cur, nxt);

            result[j] = sel_a * (nxt[S + j] - a)
                + sel_b * b
                + sel_id * (nxt[S + j] - cur[S + j])
                + p[P_LD_MERKLE] * lm
                + p[P_LD_NULL] * ln
                + p[P_LD_PAYEE] * lp
                + p[P_LD_CHANGE] * lc
                + p[P_LD_DUMMY] * ld;
        }

        // BIT columns must be boolean everywhere.
        result[12] = bit * (bit - E::ONE);
        result[13] = cur[BITB] * (cur[BITB] - E::ONE);
        result[14] = cur[BITV] * (cur[BITV] - E::ONE);

        // Weighted accumulators (LSB-first): acc' = acc + bit * 2^row
        // while the adder segment is active; the value holds otherwise.
        let act = p[P_ADD_ACT];
        let pow2 = p[P_POW2];
        result[15] = nxt[ACCA] - cur[ACCA] - act * pow2 * bit;
        result[16] = nxt[ACCB] - cur[ACCB] - act * pow2 * cur[BITB];
        result[17] = nxt[ACCV] - cur[ACCV] - act * pow2 * cur[BITV];

        // Carry chain: a_j + b_j + carry_j = v_j + 2 * carry_{j+1}
        // while active; the carry holds (at 0) outside the segment.
        // Together with the carry-in / carry-out assertions this is
        // integer equality amt_payee + amt_change = v_in.
        result[18] = act
            * (bit + cur[BITB] + cur[CARRY] - cur[BITV] - nxt[CARRY] - nxt[CARRY])
            + (E::ONE - act) * (nxt[CARRY] - cur[CARRY]);

        // IDX: accumulate path bits into the leaf index.
        result[19] = nxt[IDX] - cur[IDX] - bit * p[P_COEF];

        // Link columns: load once from the state, then hold constant.
        result[20] = nxt[LSK] - cur[LSK] - p[P_LSK_LD] * (cur[S + 5] - cur[LSK]);
        result[21] = nxt[LVIN] - cur[LVIN] - p[P_LVIN_LD] * (cur[S + 7] - cur[LVIN]);
        result[22] = nxt[LPAYEE] - cur[LPAYEE] - p[P_LPAYEE_LD] * (cur[S + 7] - cur[LPAYEE]);
        result[23] = nxt[LCHANGE] - cur[LCHANGE] - p[P_LCHANGE_LD] * (cur[S + 7] - cur[LCHANGE]);

        // Mode / public-scalar columns: constant; t boolean.
        result[24] = nxt[TCOL] - cur[TCOL];
        result[25] = t * (t - E::ONE);
        result[26] = nxt[OUTC] - cur[OUTC];
        result[27] = nxt[RCPT] - cur[RCPT];

        // Muxed aux links. LA1 loads at the payee block's last row:
        // transfer -> the payee commitment digest just computed;
        // withdraw -> (recipient, 0, 0, 0). LA2 loads at the change
        // block's last row: transfer -> the change commitment digest;
        // withdraw -> the zero digest (pinned shape).
        for i in 0..4 {
            let rcpt_i = if i == 0 { cur[RCPT] } else { E::ZERO };
            let sel1 = t * cur[S + 4 + i] + (E::ONE - t) * rcpt_i;
            result[28 + i] = nxt[LA1 + i] - cur[LA1 + i]
                - p[P_LD_AUX1] * (sel1 - cur[LA1 + i]);
            let sel2 = t * cur[S + 4 + i];
            result[32 + i] = nxt[LA2 + i] - cur[LA2 + i]
                - p[P_LD_AUX2] * (sel2 - cur[LA2 + i]);
        }

        // Accumulator checks, conservation, and the out-amount mux.
        // Every selector is 1 on a DISTINCT row, so each term is
        // forced individually.
        result[36] = p[P_CHK_A] * (cur[ACCA] - cur[LPAYEE])
            + p[P_CHK_B] * (cur[ACCB] - cur[LCHANGE])
            + p[P_CHK_V] * (cur[ACCV] - cur[LVIN])
            + p[P_CONS] * (cur[LVIN] - cur[LPAYEE] - cur[LCHANGE])
            + p[P_OUTAMT] * (cur[OUTC] - cur[LVIN] * (E::ONE - t));
    }

    fn get_assertions(&self) -> Vec<Assertion<Self::BaseField>> {
        let pi = &self.pub_inputs;
        let layout = self.layout;
        let z = BaseElement::ZERO;
        let mut assertions = vec![
            // Block 0 input format: sponge state for hash_elements of 4 items
            // with the commitment domain separator; sk / r / v slots stay free.
            Assertion::single(S, 0, BaseElement::new(4)),
            Assertion::single(S + 1, 0, z),
            Assertion::single(S + 2, 0, z),
            Assertion::single(S + 3, 0, z),
            Assertion::single(S + 4, 0, BaseElement::new(DOM_C)),
            Assertion::single(S + 8, 0, z),
            Assertion::single(S + 9, 0, z),
            Assertion::single(S + 10, 0, z),
            Assertion::single(S + 11, 0, z),
            // Public scalars are bound into their constant columns;
            // TCOL is pinned to t = 2 - mode (field subtraction; the
            // booleanity constraint then forces mode into {1, 2}).
            Assertion::single(TCOL, 0, BaseElement::new(2) - pi.mode),
            Assertion::single(OUTC, 0, pi.out_amount),
            Assertion::single(RCPT, 0, pi.recipient),
            // Leaf index starts at zero.
            Assertion::single(IDX, 0, z),
            // Adder segment starts clean; the final carry-out is 0.
            Assertion::single(ACCA, layout.seg_start(), z),
            Assertion::single(ACCB, layout.seg_start(), z),
            Assertion::single(ACCV, layout.seg_start(), z),
            Assertion::single(CARRY, layout.seg_start(), z),
            Assertion::single(CARRY, layout.chk_a_row(), z),
        ];
        for i in 0..4 {
            assertions.push(Assertion::single(S + 4 + i, layout.root_row(), pi.root[i]));
            assertions.push(Assertion::single(S + 4 + i, layout.nf_row(), pi.nullifier[i]));
            assertions.push(Assertion::single(LA1 + i, TRACE_LEN - 1, pi.aux1[i]));
            assertions.push(Assertion::single(LA2 + i, TRACE_LEN - 1, pi.aux2[i]));
        }
        assert_eq!(NUM_ASSERTIONS, assertions.len());
        assertions
    }

    fn get_periodic_column_values(&self) -> Vec<Vec<Self::BaseField>> {
        self.periodic_columns.clone()
    }
}

// LOAD EXPRESSIONS (transition into the next block's first row)
// ===============================================================================================

fn load_merkle<E: FieldElement + From<BaseElement>>(j: usize, cur: &[E], nxt: &[E], bit: E) -> E {
    match j {
        0 => nxt[S] - E::from(BaseElement::new(8)),
        1..=3 => nxt[S + j],
        4..=7 => {
            let i = j - 4;
            nxt[S + j] - (bit * cur[W + i] + (E::ONE - bit) * cur[S + j])
        },
        _ => {
            let i = j - 8;
            nxt[S + j] - (bit * cur[S + j - 4] + (E::ONE - bit) * cur[W + i])
        },
    }
}

fn load_null<E: FieldElement + From<BaseElement>>(j: usize, cur: &[E], nxt: &[E]) -> E {
    match j {
        0 => nxt[S] - E::from(BaseElement::new(3)),
        1..=3 => nxt[S + j],
        4 => nxt[S + 4] - E::from(BaseElement::new(DOM_N)),
        5 => nxt[S + 5] - cur[LSK],
        6 => nxt[S + 6] - cur[IDX],
        7 => nxt[S + 7],
        _ => nxt[S + j],
    }
}

/// Load of an output-note commitment block (payee or change; the two
/// loads are identical in shape — the note's `(sk, r, amount)` triple
/// is carried in `W[0..3]` of the previous block's last row).
fn load_out_note<E: FieldElement + From<BaseElement>>(j: usize, cur: &[E], nxt: &[E]) -> E {
    match j {
        0 => nxt[S] - E::from(BaseElement::new(4)),
        1..=3 => nxt[S + j],
        4 => nxt[S + 4] - E::from(BaseElement::new(DOM_C)),
        5 => nxt[S + 5] - cur[W],
        6 => nxt[S + 6] - cur[W + 1],
        7 => nxt[S + 7] - cur[W + 2],
        _ => nxt[S + j],
    }
}

fn load_dummy<E: FieldElement + From<BaseElement>>(j: usize, cur: &[E], nxt: &[E]) -> E {
    match j {
        0 => nxt[S] - E::from(BaseElement::new(8)),
        1..=3 => nxt[S + j],
        4..=7 => nxt[S + j] - cur[S + j],
        _ => nxt[S + j] - cur[S + j - 4],
    }
}

fn pow7<E: FieldElement>(x: E) -> E {
    let x2 = x * x;
    let x4 = x2 * x2;
    x4 * x2 * x
}

// PERIODIC COLUMNS
// ===============================================================================================

fn build_periodic_columns(layout: LayoutV2) -> Vec<Vec<BaseElement>> {
    let depth = layout.depth;
    let one = BaseElement::ONE;
    let zero = BaseElement::ZERO;

    // --- cycle-16 columns ---------------------------------------------------
    let mut sel_a = vec![zero; 16];
    let mut sel_b = vec![zero; 16];
    let mut sel_id = vec![zero; 16];
    let mut ark: Vec<Vec<BaseElement>> = vec![vec![zero; 16]; 12];
    for m in 0..16 {
        match m {
            0 | 2 | 4 | 6 | 8 | 10 | 12 => {
                sel_a[m] = one;
                for j in 0..12 {
                    ark[j][m] = Rp64_256::ARK1[m / 2][j];
                }
            },
            1 | 3 | 5 | 7 | 9 | 11 | 13 => {
                sel_b[m] = one;
                for j in 0..12 {
                    ark[j][m] = Rp64_256::ARK2[m / 2][j];
                }
            },
            14 => sel_id[m] = one,
            _ => {},
        }
    }

    // --- cycle-512 columns --------------------------------------------------
    let mk = || vec![zero; TRACE_LEN];
    let mut ld_merkle = mk();
    let mut ld_null = mk();
    let mut ld_payee = mk();
    let mut ld_change = mk();
    let mut ld_dummy = mk();
    let mut coef = mk();
    let mut add_act = mk();
    let mut chk_a = mk();
    let mut chk_b = mk();
    let mut chk_v = mk();
    let mut cons = mk();
    let mut outamt = mk();
    let mut lsk_ld = mk();
    let mut lvin_ld = mk();
    let mut lpayee_ld = mk();
    let mut lchange_ld = mk();
    let mut ld_aux1 = mk();
    let mut ld_aux2 = mk();

    for level in 0..depth {
        let row = 16 * level + 15;
        ld_merkle[row] = one;
        coef[row] = BaseElement::new(1u64 << level);
    }
    ld_null[layout.root_row()] = one;
    ld_payee[layout.nf_row()] = one;
    ld_change[layout.payee_row()] = one;
    for k in (depth + 3)..=30 {
        ld_dummy[16 * k + 15] = one;
    }
    for row in layout.seg_start()..(layout.seg_start() + 64) {
        add_act[row] = one;
    }
    chk_a[layout.chk_a_row()] = one;
    chk_b[layout.chk_b_row()] = one;
    chk_v[layout.chk_v_row()] = one;
    cons[layout.cons_row()] = one;
    outamt[layout.outamt_row()] = one;
    lsk_ld[0] = one;
    lvin_ld[0] = one;
    lpayee_ld[layout.payee_block_start()] = one;
    lchange_ld[layout.change_block_start()] = one;
    ld_aux1[layout.payee_row()] = one;
    ld_aux2[layout.change_row()] = one;

    // --- cycle-64 column: adder bit weights ---------------------------------
    let pow2: Vec<BaseElement> = (0..64).map(|i| BaseElement::new(1u64 << i)).collect();

    let mut columns = vec![sel_a, sel_b, sel_id];
    columns.extend(ark);
    columns.extend([
        ld_merkle, ld_null, ld_payee, ld_change, ld_dummy, coef, add_act, chk_a, chk_b,
        chk_v, cons, outamt, lsk_ld, lvin_ld, lpayee_ld, lchange_ld, ld_aux1, ld_aux2,
    ]);
    columns.push(pow2);
    assert_eq!(NUM_PERIODIC, columns.len());
    columns
}
