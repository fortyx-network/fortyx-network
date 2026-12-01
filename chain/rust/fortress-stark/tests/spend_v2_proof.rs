//! Integration tests for the FORTYX STARK pool **v2** proofs
//! (1-in / 2-out, hidden-amount transfers): valid transfer and
//! withdraw proofs verify at depth 8 and at the pool depth 20;
//! tampered, mode-confused and unbalanced variants are rejected.
//! Research devnet, unaudited.

use std::panic::{catch_unwind, AssertUnwindSafe};

use winterfell::math::{fields::f64::BaseElement, FieldElement, StarkField};

use fortress_stark::air_v2::{LayoutV2, LA1, LA2};
use fortress_stark::{
    build_trace_v2, change_commitment, demo_witness_v2_at, payee_commitment, prove_spend_v2,
    public_inputs_v2, validate_witness_v2, verify_spend_v2, PoolV2PublicInputs, MODE_TRANSFER,
    MODE_WITHDRAW,
};

// POSITIVE PATHS
// ===============================================================================================

#[test]
fn transfer_proves_and_verifies_depth_8_and_20() {
    for depth in [8usize, 20] {
        let witness = demo_witness_v2_at(depth, MODE_TRANSFER);
        let (proof, pi) = prove_spend_v2(&witness).expect("transfer proving must succeed");
        assert_eq!(BaseElement::new(MODE_TRANSFER), pi.mode);
        assert_eq!(BaseElement::ZERO, pi.out_amount, "transfer hides the amount");
        assert_eq!(payee_commitment(&witness), pi.aux1);
        assert_eq!(change_commitment(&witness), pi.aux2);
        verify_spend_v2(proof, pi).expect("transfer proof must verify");
    }
}

#[test]
fn withdraw_proves_and_verifies_depth_8_and_20() {
    for depth in [8usize, 20] {
        let witness = demo_witness_v2_at(depth, MODE_WITHDRAW);
        let (proof, pi) = prove_spend_v2(&witness).expect("withdraw proving must succeed");
        assert_eq!(BaseElement::new(MODE_WITHDRAW), pi.mode);
        assert_eq!(BaseElement::new(witness.note_in.v), pi.out_amount);
        assert_eq!(
            [witness.recipient, BaseElement::ZERO, BaseElement::ZERO, BaseElement::ZERO],
            pi.aux1,
            "withdraw aux1 binds the recipient"
        );
        assert_eq!([BaseElement::ZERO; 4], pi.aux2, "withdraw aux2 is pinned to zero");
        verify_spend_v2(proof, pi).expect("withdraw proof must verify");
    }
}

#[test]
fn trace_v2_public_cells_match_native_public_inputs() {
    let witness = demo_witness_v2_at(8, MODE_TRANSFER);
    let layout = LayoutV2::new(8).unwrap();
    let trace = build_trace_v2(&witness);
    let pi = public_inputs_v2(&witness);
    for i in 0..4 {
        assert_eq!(pi.root[i], trace.get(4 + i, layout.root_row()), "root cell {i}");
        assert_eq!(pi.nullifier[i], trace.get(4 + i, layout.nf_row()), "nf cell {i}");
        assert_eq!(pi.aux1[i], trace.get(LA1 + i, 511), "aux1 cell {i}");
        assert_eq!(pi.aux2[i], trace.get(LA2 + i, 511), "aux2 cell {i}");
    }
}

// NEGATIVE PATHS
// ===============================================================================================

fn verify_guarded(pi: PoolV2PublicInputs, proof: winterfell::Proof) -> bool {
    catch_unwind(AssertUnwindSafe(|| verify_spend_v2(proof, pi))).is_ok_and(|r| r.is_ok())
}

#[test]
fn tampered_public_inputs_are_rejected() {
    let witness = demo_witness_v2_at(8, MODE_TRANSFER);
    let (proof, pi) = prove_spend_v2(&witness).unwrap();

    let mut bad = pi.clone();
    bad.aux1[0] += BaseElement::ONE;
    assert!(!verify_guarded(bad, proof.clone()), "tampered aux1 must fail");

    let mut bad = pi.clone();
    bad.aux2[3] += BaseElement::ONE;
    assert!(!verify_guarded(bad, proof.clone()), "tampered aux2 must fail");

    let mut bad = pi.clone();
    bad.out_amount = BaseElement::new(1);
    assert!(!verify_guarded(bad, proof.clone()), "nonzero transfer out_amount must fail");

    let mut bad = pi.clone();
    bad.recipient = BaseElement::new(7);
    assert!(!verify_guarded(bad, proof), "transfer with a recipient must fail");
}

#[test]
fn mode_confusion_is_rejected() {
    // A transfer proof presented as a withdraw (mode flipped in the
    // public inputs) must not verify: the mode is bound into the AIR
    // through the mux column.
    let witness = demo_witness_v2_at(8, MODE_TRANSFER);
    let (proof, pi) = prove_spend_v2(&witness).unwrap();
    let mut confused = pi.clone();
    confused.mode = BaseElement::new(MODE_WITHDRAW);
    confused.out_amount = BaseElement::new(witness.note_in.v);
    assert!(!verify_guarded(confused, proof));

    // And the reverse: a withdraw proof presented as a transfer.
    let witness = demo_witness_v2_at(8, MODE_WITHDRAW);
    let (proof, pi) = prove_spend_v2(&witness).unwrap();
    let mut confused = pi.clone();
    confused.mode = BaseElement::new(MODE_TRANSFER);
    confused.out_amount = BaseElement::ZERO;
    assert!(!verify_guarded(confused, proof));
}

#[test]
fn unbalanced_split_cannot_produce_a_verifying_proof() {
    // payee + change = v_in + 1: rejected up front by validation...
    let mut witness = demo_witness_v2_at(8, MODE_TRANSFER);
    witness.amt_change += 1;
    let err = validate_witness_v2(&witness).expect_err("unbalanced witness must be rejected");
    assert!(err.contains("conservation"), "unexpected error: {err}");
    assert!(prove_spend_v2(&witness).is_err());

    // ...and bypassing validation (building the trace directly and
    // proving) still yields no verifying proof: the in-AIR
    // ripple-carry adder enforces integer conservation.
    let pi = public_inputs_v2(&witness);
    let attempt = catch_unwind(AssertUnwindSafe(|| {
        let trace = build_trace_v2(&witness);
        let prover = fortress_stark::SpendV2Prover::new(
            fortress_stark::default_options(),
            pi.clone(),
        );
        use winterfell::Prover;
        prover.prove(trace)
    }));
    match attempt {
        Ok(Ok(proof)) => {
            assert!(
                !verify_guarded(pi, proof),
                "an unbalanced split must never verify"
            );
        },
        Ok(Err(_)) | Err(_) => {
            // Prover-side rejection is equally acceptable.
        },
    }
}

#[test]
fn wraparound_split_cannot_produce_a_verifying_proof() {
    // The Goldilocks wraparound attack the adder exists to stop:
    // amt_payee + amt_change = v_in + p (field-equal, integer-false).
    // The summands' canonical representatives sum past v_in, so the
    // carry chain cannot close with carry-out 0.
    let p = BaseElement::MODULUS;
    let mut witness = demo_witness_v2_at(8, MODE_TRANSFER);
    witness.amt_payee = p - 500_000; // huge "payee" amount, still a field element
    // Set the change amount so the INTEGER sum is exactly v_in + p:
    // field equality amt_payee + amt_change == v_in (mod p) holds,
    // integer equality does not — the classic wraparound mint.
    witness.amt_change = witness.note_in.v + p - witness.amt_payee;
    assert_eq!(
        witness.amt_payee + witness.amt_change,
        witness.note_in.v + p,
        "test setup: integer sum must be v_in + p"
    );
    assert!(validate_witness_v2(&witness).is_err());
    let pi = public_inputs_v2(&witness);
    let attempt = catch_unwind(AssertUnwindSafe(|| {
        let trace = build_trace_v2(&witness);
        let prover = fortress_stark::SpendV2Prover::new(
            fortress_stark::default_options(),
            pi.clone(),
        );
        use winterfell::Prover;
        prover.prove(trace)
    }));
    match attempt {
        Ok(Ok(proof)) => {
            assert!(
                !verify_guarded(pi, proof),
                "a wraparound split must never verify"
            );
        },
        Ok(Err(_)) | Err(_) => {},
    }
}

#[test]
fn out_of_field_amounts_are_rejected_by_validation() {
    let mut witness = demo_witness_v2_at(8, MODE_TRANSFER);
    witness.amt_payee = u64::MAX; // >= 2^64, hence >= modulus
    witness.amt_change = 0;
    let err = validate_witness_v2(&witness).expect_err("out-of-field amount must be rejected");
    assert!(err.contains("modulus") || err.contains("conservation"), "unexpected: {err}");
    assert!(prove_spend_v2(&witness).is_err());
}
