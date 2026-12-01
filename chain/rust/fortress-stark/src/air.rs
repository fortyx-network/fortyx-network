//! AIR for the FORTYX shielded-pool statement (research devnet,
//! unaudited). One AIR covers both pool flows:
//!
//! * **Shielded spend** — public inputs have `payout = 0`,
//!   `recipient = 0`; value moves from one note to a fresh note of the
//!   same owner, minus the public fee.
//! * **Withdraw** — public inputs bind a public `payout` and the
//!   `recipient` identifier it must be paid to; the remainder stays
//!   shielded as a change note.
//!
//! Statement proven (public inputs: Merkle root, nullifier, output
//! commitment, fee, payout, recipient, tree depth):
//!
//! * the prover knows a note opening `(sk, r_in, v_in)` whose Rescue
//!   commitment `H(DOM_C, sk, r_in, v_in)` is a leaf of the Merkle tree
//!   with the public root (Rp64_256 `merge` nodes, depth = the public
//!   `depth`, 1..=20);
//! * the public nullifier equals `H(DOM_N, sk, leaf_index)` for the
//!   same `sk` and the leaf position used in the Merkle path;
//! * the public output commitment equals `H(DOM_C, sk, r_out, v_out)`
//!   for a fresh randomness `r_out` and the same owner key `sk`;
//! * `v_in`, `v_out`, `fee` and `payout` are each below 2^32 and
//!   `v_in = v_out + payout + fee` over the integers (each amount has
//!   its own 32-bit decomposition segment, and every segment-end
//!   check plus the conservation check sits on its OWN row of the
//!   combined check constraint, so each is forced individually).
//!
//! The trace is a fixed 512-row program of 32 Rescue-permutation
//! blocks (16 rows each): block 0 = input commitment,
//! blocks 1..=depth = Merkle levels, block depth+1 = nullifier,
//! block depth+2 = output commitment, the remaining blocks are dummy
//! permutations under which the four range checks execute.
//!
//! What the proof does NOT cover: that the nullifier was never used
//! before (double-spend exclusion is a state check on the public
//! nullifier, enforced by the pool), and that the Merkle root is a
//! *current* pool root (the pool checks root freshness against its
//! known-roots window).

use winterfell::{
    crypto::hashers::Rp64_256,
    math::{fields::f64::BaseElement, FieldElement},
    Air, AirContext, Assertion, EvaluationFrame, ProofOptions, TraceInfo,
    TransitionConstraintDegree,
};

use crate::note::{PoolPublicInputs, DOM_C, DOM_N, MAX_DEPTH};

// TRACE LAYOUT
// ===============================================================================================

pub const S: usize = 0; // Rescue state, 12 columns: S..S+12
pub const W: usize = 12; // witness/load data, 4 columns: W..W+4
pub const BIT: usize = 16; // path bit / range-check bit
pub const ACC: usize = 17; // range-check accumulator
pub const IDX: usize = 18; // leaf-index accumulator
pub const LSK: usize = 19; // link column carrying sk
pub const LVIN: usize = 20; // link column carrying v_in
pub const LVOUT: usize = 21; // link column carrying v_out (change value)
pub const FEE: usize = 22; // fee column (constant, tied to the public input)
pub const LPAY: usize = 23; // payout column (constant, tied to the public input)
pub const RCPT: usize = 24; // recipient column (constant, tied to the public input)

pub const TRACE_WIDTH: usize = 25;
pub const TRACE_LEN: usize = 512;

pub const NUM_ASSERTIONS: usize = 29;
pub const NUM_CONSTRAINTS: usize = 22;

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
const P_LD_OUT: usize = 17;
const P_LD_DUMMY: usize = 18;
const P_COEF: usize = 19;
const P_RG_ACT: usize = 20;
const P_RG_RESET: usize = 21;
const P_CHK1: usize = 22;
const P_CHK2: usize = 23;
const P_CHK3: usize = 24;
const P_CHK4: usize = 25;
const P_CONS: usize = 26;
const P_LSK_LD: usize = 27;
const P_LVIN_LD: usize = 28;
const P_LVOUT_LD: usize = 29;

const NUM_PERIODIC: usize = 30;

// ROW LAYOUT (a function of the tree depth)
// ===============================================================================================

/// Row arithmetic of the trace program for a given tree depth.
///
/// Blocks are 16 rows: block 0 = input commitment, blocks 1..=depth =
/// Merkle levels, block depth+1 = nullifier, block depth+2 = output
/// commitment, blocks depth+3..=31 = dummies carrying the range
/// checks. The four range segments (v_in, v_out, fee, payout) are
/// packed back to back starting at the first dummy row; each segment
/// is 33 rows (32 bit rows + the value/check row). Depth 20 is the
/// maximum that fits: segments end at row 499 of 512.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Layout {
    pub depth: usize,
}

impl Layout {
    pub fn new(depth: usize) -> Result<Layout, String> {
        if depth == 0 || depth > MAX_DEPTH {
            return Err(format!(
                "unsupported tree depth {depth} (must be 1..={MAX_DEPTH})"
            ));
        }
        let layout = Layout { depth };
        if layout.chk_row(3) + 1 >= TRACE_LEN {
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

    /// Last row of the output-commitment block.
    pub fn out_row(&self) -> usize {
        16 * (self.depth + 2) + 15
    }

    /// First row of the output-commitment block (its input state row).
    pub fn out_block_start(&self) -> usize {
        16 * (self.depth + 2)
    }

    /// First row of range segment `seg` (0=v_in, 1=v_out, 2=fee, 3=payout).
    pub fn seg_start(&self, seg: usize) -> usize {
        16 * (self.depth + 3) + 33 * seg
    }

    /// Row at which segment `seg`'s accumulated value is checked.
    pub fn chk_row(&self, seg: usize) -> usize {
        self.seg_start(seg) + 32
    }

    /// Row of the conservation check (its own row, after the last
    /// segment check, so it is forced individually).
    pub fn cons_row(&self) -> usize {
        self.chk_row(3) + 1
    }
}

// AIR
// ===============================================================================================

pub struct PoolAir {
    context: AirContext<BaseElement>,
    pub_inputs: PoolPublicInputs,
    layout: Layout,
    periodic_columns: Vec<Vec<BaseElement>>,
}

/// Backwards-compatible name from the prototype phase.
pub type SpendAir = PoolAir;

impl Air for PoolAir {
    type BaseField = BaseElement;
    type PublicInputs = PoolPublicInputs;

    fn new(trace_info: TraceInfo, pub_inputs: Self::PublicInputs, options: ProofOptions) -> Self {
        assert_eq!(TRACE_WIDTH, trace_info.width(), "unexpected trace width");
        assert_eq!(TRACE_LEN, trace_info.length(), "unexpected trace length");
        let depth = pub_inputs.depth.as_int() as usize;
        let layout = Layout::new(depth).expect("public-input depth must be supported");

        let mut degrees = Vec::with_capacity(NUM_CONSTRAINTS);
        // state columns: degree-7 S-box terms gated by cycle-16 selectors,
        // with cycle-16 round constants and cycle-512 load selectors.
        for _ in 0..12 {
            degrees.push(TransitionConstraintDegree::with_cycles(7, vec![16, 16, 512]));
        }
        degrees.push(TransitionConstraintDegree::new(2)); // BIT boolean
        degrees.push(TransitionConstraintDegree::with_cycles(2, vec![512, 512])); // ACC
        degrees.push(TransitionConstraintDegree::with_cycles(1, vec![512])); // IDX
        degrees.push(TransitionConstraintDegree::with_cycles(1, vec![512])); // LSK
        degrees.push(TransitionConstraintDegree::with_cycles(1, vec![512])); // LVIN
        degrees.push(TransitionConstraintDegree::with_cycles(1, vec![512])); // LVOUT
        degrees.push(TransitionConstraintDegree::new(1)); // FEE constant
        degrees.push(TransitionConstraintDegree::new(1)); // LPAY constant
        degrees.push(TransitionConstraintDegree::new(1)); // RCPT constant
        degrees.push(TransitionConstraintDegree::with_cycles(1, vec![512])); // checks
        assert_eq!(NUM_CONSTRAINTS, degrees.len());

        PoolAir {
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
            let lo = load_out(j, cur, nxt);
            let ld = load_dummy(j, cur, nxt);

            result[j] = sel_a * (nxt[S + j] - a)
                + sel_b * b
                + sel_id * (nxt[S + j] - cur[S + j])
                + p[P_LD_MERKLE] * lm
                + p[P_LD_NULL] * ln
                + p[P_LD_OUT] * lo
                + p[P_LD_DUMMY] * ld;
        }

        // BIT must be boolean everywhere.
        result[12] = bit * (bit - E::ONE);

        // ACC: range-check accumulator.
        let acc = cur[ACC];
        let acc_next = nxt[ACC];
        let rg_act = p[P_RG_ACT];
        let rg_reset = p[P_RG_RESET];
        result[13] = (E::ONE - rg_reset) * (acc_next - acc - rg_act * (acc + bit))
            + rg_reset * acc_next;

        // IDX: accumulate path bits into the leaf index.
        result[14] = nxt[IDX] - cur[IDX] - bit * p[P_COEF];

        // Link columns: load once from the state, then hold constant.
        result[15] = nxt[LSK] - cur[LSK] - p[P_LSK_LD] * (cur[S + 5] - cur[LSK]);
        result[16] = nxt[LVIN] - cur[LVIN] - p[P_LVIN_LD] * (cur[S + 7] - cur[LVIN]);
        result[17] = nxt[LVOUT] - cur[LVOUT] - p[P_LVOUT_LD] * (cur[S + 7] - cur[LVOUT]);

        // Constant columns (each tied to a public input by an assertion).
        result[18] = nxt[FEE] - cur[FEE];
        result[19] = nxt[LPAY] - cur[LPAY];
        result[20] = nxt[RCPT] - cur[RCPT];

        // Segment-end checks and conservation. Every selector below is
        // 1 on a DISTINCT row, so each term is forced individually
        // (in particular the conservation check does not share its row
        // with any segment check).
        result[21] = p[P_CHK1] * (acc - cur[LVIN])
            + p[P_CHK2] * (acc - cur[LVOUT])
            + p[P_CHK3] * (acc - cur[FEE])
            + p[P_CHK4] * (acc - cur[LPAY])
            + p[P_CONS] * (cur[LVIN] - cur[LVOUT] - cur[LPAY] - cur[FEE]);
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
            // Public scalars are bound into their constant columns.
            Assertion::single(FEE, 0, pi.fee),
            Assertion::single(LPAY, 0, pi.payout),
            Assertion::single(RCPT, 0, pi.recipient),
            // Leaf index starts at zero.
            Assertion::single(IDX, 0, z),
        ];
        // Range-check segments start from zero.
        for seg in 0..4 {
            assertions.push(Assertion::single(ACC, layout.seg_start(seg), z));
        }
        for i in 0..4 {
            assertions.push(Assertion::single(S + 4 + i, layout.root_row(), pi.root[i]));
            assertions.push(Assertion::single(S + 4 + i, layout.nf_row(), pi.nullifier[i]));
            assertions.push(Assertion::single(
                S + 4 + i,
                layout.out_row(),
                pi.out_commitment[i],
            ));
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

fn load_out<E: FieldElement + From<BaseElement>>(j: usize, cur: &[E], nxt: &[E]) -> E {
    match j {
        0 => nxt[S] - E::from(BaseElement::new(4)),
        1..=3 => nxt[S + j],
        4 => nxt[S + 4] - E::from(BaseElement::new(DOM_C)),
        5 => nxt[S + 5] - cur[LSK],
        6 => nxt[S + 6] - cur[W],
        7 => nxt[S + 7] - cur[W + 1],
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

fn build_periodic_columns(layout: Layout) -> Vec<Vec<BaseElement>> {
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
    let mut ld_out = mk();
    let mut ld_dummy = mk();
    let mut coef = mk();
    let mut rg_act = mk();
    let mut rg_reset = mk();
    let mut chk1 = mk();
    let mut chk2 = mk();
    let mut chk3 = mk();
    let mut chk4 = mk();
    let mut cons = mk();
    let mut lsk_ld = mk();
    let mut lvin_ld = mk();
    let mut lvout_ld = mk();

    for level in 0..depth {
        let row = 16 * level + 15;
        ld_merkle[row] = one;
        coef[row] = BaseElement::new(1u64 << level);
    }
    ld_null[layout.root_row()] = one;
    ld_out[layout.nf_row()] = one;
    for k in (depth + 2)..=30 {
        ld_dummy[16 * k + 15] = one;
    }
    for seg in 0..4 {
        let start = layout.seg_start(seg);
        for row in start..=(start + 31) {
            rg_act[row] = one;
        }
        if seg > 0 {
            // The transition into a segment start forces ACC back to 0.
            rg_reset[start - 1] = one;
        }
    }
    chk1[layout.chk_row(0)] = one;
    chk2[layout.chk_row(1)] = one;
    chk3[layout.chk_row(2)] = one;
    chk4[layout.chk_row(3)] = one;
    cons[layout.cons_row()] = one;
    lsk_ld[0] = one;
    lvin_ld[0] = one;
    lvout_ld[layout.out_block_start()] = one;

    let mut columns = vec![sel_a, sel_b, sel_id];
    columns.extend(ark);
    columns.extend([
        ld_merkle, ld_null, ld_out, ld_dummy, coef, rg_act, rg_reset, chk1, chk2, chk3, chk4,
        cons, lsk_ld, lvin_ld, lvout_ld,
    ]);
    assert_eq!(NUM_PERIODIC, columns.len());
    columns
}
