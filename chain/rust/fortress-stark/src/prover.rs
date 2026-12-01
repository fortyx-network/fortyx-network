//! Prover for the shielded-pool statement, plus the shared
//! prove/verify entry points used by the CLI and the Python side.
//! The statement covers both the shielded spend (`payout = 0`) and
//! the withdraw (public payout + recipient binding); see `air.rs`.

use winterfell::{
    crypto::{hashers::Blake3_256, DefaultRandomCoin, MerkleTree},
    math::{fields::f64::BaseElement, FieldElement},
    matrix::ColMatrix,
    AcceptableOptions, AuxRandElements, BatchingMethod, CompositionPoly, CompositionPolyTrace,
    ConstraintCompositionCoefficients, DefaultConstraintCommitment, DefaultConstraintEvaluator,
    DefaultTraceLde, FieldExtension, PartitionOptions, Proof, ProofOptions, Prover, StarkDomain,
    TracePolyTable, TraceTable,
};

use crate::{
    air::PoolAir,
    note::{build_trace, public_inputs, validate_witness, PoolPublicInputs, Witness},
};

pub type HashFn = Blake3_256<BaseElement>;
pub type RandomCoin = DefaultRandomCoin<HashFn>;
pub type Vc = MerkleTree<HashFn>;

/// Default STARK parameters.
///
/// Field: f64 base with a quadratic extension for the challenge field.
/// FRI: blowup 16 (the degree-7 S-box constraints gated by selectors
/// require at least this; Winterfell enforces it), folding factor 8,
/// remainder degree bound 31. Queries: 48. The Fiat-Shamir coin and
/// the FRI/Merkle layers use Blake3-256; the statement hash is Rescue
/// Prime. No elliptic curves and no trusted setup anywhere.
pub fn default_options() -> ProofOptions {
    ProofOptions::new(
        48, // number of queries
        16, // blowup factor
        0,  // grinding factor
        FieldExtension::Quadratic,
        8,  // FRI folding factor
        31, // FRI remainder max degree
        BatchingMethod::Linear,
        BatchingMethod::Linear,
    )
}

/// Minimum conjectured security (bits) accepted by `verify_spend`.
pub const MIN_CONJECTURED_SECURITY: u32 = 95;

pub struct SpendProver {
    options: ProofOptions,
    pub_inputs: PoolPublicInputs,
}

impl SpendProver {
    pub fn new(options: ProofOptions, pub_inputs: PoolPublicInputs) -> Self {
        Self { options, pub_inputs }
    }
}

impl Prover for SpendProver {
    type BaseField = BaseElement;
    type Air = PoolAir;
    type Trace = TraceTable<Self::BaseField>;
    type HashFn = HashFn;
    type VC = Vc;
    type RandomCoin = RandomCoin;
    type TraceLde<E: FieldElement<BaseField = Self::BaseField>> =
        DefaultTraceLde<E, Self::HashFn, Self::VC>;
    type ConstraintCommitment<E: FieldElement<BaseField = Self::BaseField>> =
        DefaultConstraintCommitment<E, Self::HashFn, Self::VC>;
    type ConstraintEvaluator<'a, E: FieldElement<BaseField = Self::BaseField>> =
        DefaultConstraintEvaluator<'a, Self::Air, E>;

    fn get_pub_inputs(&self, _trace: &Self::Trace) -> PoolPublicInputs {
        self.pub_inputs.clone()
    }

    fn options(&self) -> &ProofOptions {
        &self.options
    }

    fn new_trace_lde<E: FieldElement<BaseField = Self::BaseField>>(
        &self,
        trace_info: &winterfell::TraceInfo,
        main_trace: &ColMatrix<Self::BaseField>,
        domain: &StarkDomain<Self::BaseField>,
        partition_option: PartitionOptions,
    ) -> (Self::TraceLde<E>, TracePolyTable<E>) {
        DefaultTraceLde::new(trace_info, main_trace, domain, partition_option)
    }

    fn build_constraint_commitment<E: FieldElement<BaseField = Self::BaseField>>(
        &self,
        composition_poly_trace: CompositionPolyTrace<E>,
        num_constraint_composition_columns: usize,
        domain: &StarkDomain<Self::BaseField>,
        partition_options: PartitionOptions,
    ) -> (Self::ConstraintCommitment<E>, CompositionPoly<E>) {
        DefaultConstraintCommitment::new(
            composition_poly_trace,
            num_constraint_composition_columns,
            domain,
            partition_options,
        )
    }

    fn new_evaluator<'a, E: FieldElement<BaseField = Self::BaseField>>(
        &self,
        air: &'a Self::Air,
        aux_rand_elements: Option<AuxRandElements<E>>,
        composition_coefficients: ConstraintCompositionCoefficients<E>,
    ) -> Self::ConstraintEvaluator<'a, E> {
        DefaultConstraintEvaluator::new(air, aux_rand_elements, composition_coefficients)
    }
}

/// Prove a pool witness (shielded spend or withdraw, depending on
/// `witness.payout`). Returns the proof and its public inputs.
pub fn prove_spend(witness: &Witness) -> Result<(Proof, PoolPublicInputs), String> {
    validate_witness(witness)?;
    let pub_inputs = public_inputs(witness);
    let trace = build_trace(witness);
    let prover = SpendProver::new(default_options(), pub_inputs.clone());
    let proof = prover
        .prove(trace)
        .map_err(|e| format!("proving failed: {e:?}"))?;
    Ok((proof, pub_inputs))
}

/// Verify a pool proof against claimed public inputs. The public
/// inputs carry the tree depth, so a proof made for one depth cannot
/// verify under another depth's AIR layout.
pub fn verify_spend(proof: Proof, pub_inputs: PoolPublicInputs) -> Result<(), String> {
    let acceptable = AcceptableOptions::MinConjecturedSecurity(MIN_CONJECTURED_SECURITY);
    winterfell::verify::<PoolAir, HashFn, RandomCoin, Vc>(proof, pub_inputs, &acceptable)
        .map_err(|e| format!("verification failed: {e:?}"))
}
