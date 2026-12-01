//! Prover / verifier for the v2 (1-in / 2-out, hidden-amount) pool
//! statement. Mirrors `prover.rs` (v1) — same proof options, hash
//! function and random coin — so v1/v2 cost comparisons are
//! apples-to-apples. Research devnet, unaudited.

use winterfell::{
    math::{fields::f64::BaseElement, FieldElement},
    matrix::ColMatrix,
    AcceptableOptions, AuxRandElements, CompositionPoly, CompositionPolyTrace,
    ConstraintCompositionCoefficients, DefaultConstraintCommitment, DefaultConstraintEvaluator,
    DefaultTraceLde, PartitionOptions, Proof, ProofOptions, Prover, StarkDomain, TracePolyTable,
    TraceTable,
};

use crate::{
    air_v2::PoolV2Air,
    note_v2::{build_trace_v2, public_inputs_v2, validate_witness_v2, PoolV2PublicInputs, WitnessV2},
    prover::{default_options, HashFn, RandomCoin, Vc, MIN_CONJECTURED_SECURITY},
};

pub struct SpendV2Prover {
    options: ProofOptions,
    pub_inputs: PoolV2PublicInputs,
}

impl SpendV2Prover {
    pub fn new(options: ProofOptions, pub_inputs: PoolV2PublicInputs) -> Self {
        Self { options, pub_inputs }
    }
}

impl Prover for SpendV2Prover {
    type BaseField = BaseElement;
    type Air = PoolV2Air;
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

    fn get_pub_inputs(&self, _trace: &Self::Trace) -> PoolV2PublicInputs {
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

/// Prove a v2 spend (transfer or withdraw, depending on
/// `witness.mode`). Returns the proof and its public inputs.
pub fn prove_spend_v2(witness: &WitnessV2) -> Result<(Proof, PoolV2PublicInputs), String> {
    validate_witness_v2(witness)?;
    let pub_inputs = public_inputs_v2(witness);
    let trace = build_trace_v2(witness);
    let prover = SpendV2Prover::new(default_options(), pub_inputs.clone());
    let proof = prover
        .prove(trace)
        .map_err(|e| format!("v2 proving failed: {e:?}"))?;
    Ok((proof, pub_inputs))
}

/// Verify a v2 proof against claimed public inputs. The public
/// inputs carry the mode and the tree depth, so a proof made for one
/// mode/depth cannot verify under another's.
pub fn verify_spend_v2(proof: Proof, pub_inputs: PoolV2PublicInputs) -> Result<(), String> {
    let acceptable = AcceptableOptions::MinConjecturedSecurity(MIN_CONJECTURED_SECURITY);
    winterfell::verify::<PoolV2Air, HashFn, RandomCoin, Vc>(proof, pub_inputs, &acceptable)
        .map_err(|e| format!("verification failed: {e:?}"))
}
