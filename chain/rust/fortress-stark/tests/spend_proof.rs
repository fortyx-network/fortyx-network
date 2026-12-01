//! Integration tests for the FORTYX STARK pool proofs:
//! valid spend/withdraw proofs verify at depth 8 and at the pool
//! depth 20, and tampered/mismatched variants are rejected.

use winterfell::{
    crypto::{hashers::Rp64_256, ElementHasher},
    math::{fields::f64::BaseElement, FieldElement},
    Trace,
};
use winter_utils::{Deserializable, Serializable, SliceReader};

use fortress_stark::{
    build_trace, commitment, demo_witness, demo_witness_at, nullifier, out_commitment,
    prove_spend, public_inputs, root_from_path, verify_spend, Layout, PoolPublicInputs,
};
use fortress_stark::note::half_round_a;
use fortress_stark::note::half_round_b;

// CONSISTENCY OF THE HAND-STEPPED PERMUTATION WITH Rp64_256
// ===============================================================================================

#[test]
fn half_round_stepping_matches_rp64_256_permutation() {
    let mut state = [BaseElement::ZERO; 12];
    for i in 0..12 {
        state[i] = BaseElement::new(1000 + 37 * i as u64);
    }
    let mut expected = state;
    Rp64_256::apply_permutation(&mut expected);

    let mut actual = state;
    for round in 0..7 {
        actual = half_round_a(&actual, round);
        actual = half_round_b(&actual, round);
    }
    assert_eq!(expected, actual);
}

#[test]
fn hash_helpers_match_rp64_256() {
    let elems = [
        BaseElement::new(11),
        BaseElement::new(22),
        BaseElement::new(33),
        BaseElement::new(44),
    ];
    let native = Rp64_256::hash_elements(&elems);
    let mine = fortress_stark::note::hash_elements(&elems);
    assert_eq!(native.as_elements(), &mine[..]);
    // Merkle merge consistency (merge == hash_elements of the two
    // concatenated digests) is exercised end-to-end by the Merkle path
    // in `trace_public_cells_match_native_public_inputs` and by every
    // proof test below.
}

#[test]
fn trace_public_cells_match_native_public_inputs() {
    let witness = demo_witness();
    let layout = Layout::new(witness.depth()).unwrap();
    // Depth 8 must keep the prototype's public-cell rows.
    assert_eq!(143, layout.root_row());
    assert_eq!(159, layout.nf_row());
    assert_eq!(175, layout.out_row());
    let trace = build_trace(&witness);
    let pi = public_inputs(&witness);
    for i in 0..4 {
        assert_eq!(pi.root[i], trace.get(4 + i, layout.root_row()), "root cell {i}");
        assert_eq!(pi.nullifier[i], trace.get(4 + i, layout.nf_row()), "nullifier cell {i}");
        assert_eq!(pi.out_commitment[i], trace.get(4 + i, layout.out_row()), "out cell {i}");
    }
    // And the pieces agree with the standalone helpers.
    assert_eq!(pi.root, root_from_path(commitment(&witness.note_in), 5, &witness.path));
    assert_eq!(pi.nullifier, nullifier(witness.note_in.sk, 5));
    assert_eq!(
        pi.out_commitment,
        out_commitment(witness.note_in.sk, witness.r_out, witness.v_out)
    );
    assert_eq!(pi.payout, BaseElement::ZERO);
    assert_eq!(pi.depth, BaseElement::new(8));
}

// PROVE / VERIFY: SPEND (depth 8 prototype + pool depth 20)
// ===============================================================================================

#[test]
fn valid_proof_verifies() {
    let witness = demo_witness();
    let (proof, pub_inputs) = prove_spend(&witness).expect("proving must succeed");
    verify_spend(proof, pub_inputs).expect("valid proof must verify");
}

#[test]
fn valid_proof_verifies_at_depth_20() {
    let witness = demo_witness_at(20, 0);
    assert_eq!(20, witness.depth());
    let (proof, pub_inputs) = prove_spend(&witness).expect("depth-20 proving must succeed");
    assert_eq!(pub_inputs.depth, BaseElement::new(20));
    verify_spend(proof, pub_inputs).expect("depth-20 proof must verify");
}

#[test]
fn wrong_root_is_rejected() {
    let witness = demo_witness();
    let (proof, mut pub_inputs) = prove_spend(&witness).expect("proving must succeed");
    pub_inputs.root[0] += BaseElement::ONE;
    assert!(verify_spend(proof, pub_inputs).is_err());
}

#[test]
fn wrong_nullifier_is_rejected() {
    let witness = demo_witness();
    let (proof, mut pub_inputs) = prove_spend(&witness).expect("proving must succeed");
    pub_inputs.nullifier[3] += BaseElement::ONE;
    assert!(verify_spend(proof, pub_inputs).is_err());
}

#[test]
fn mismatched_fee_is_rejected() {
    let witness = demo_witness();
    let (proof, mut pub_inputs) = prove_spend(&witness).expect("proving must succeed");
    pub_inputs.fee += BaseElement::ONE;
    assert!(verify_spend(proof, pub_inputs).is_err());
}

#[test]
fn wrong_out_commitment_is_rejected() {
    let witness = demo_witness();
    let (proof, mut pub_inputs) = prove_spend(&witness).expect("proving must succeed");
    pub_inputs.out_commitment[1] += BaseElement::ONE;
    assert!(verify_spend(proof, pub_inputs).is_err());
}

#[test]
fn wrong_depth_is_rejected() {
    // A proof made at depth 8 must not verify when the claimed public
    // inputs say depth 20 (the verifier builds a different AIR layout).
    let witness = demo_witness();
    let (proof, mut pub_inputs) = prove_spend(&witness).expect("proving must succeed");
    pub_inputs.depth = BaseElement::new(20);
    let attempt = std::panic::catch_unwind(move || verify_spend(proof, pub_inputs));
    assert!(attempt.unwrap_or(Err("panic".into())).is_err());
}

#[test]
fn tampered_proof_bytes_are_rejected() {
    let witness = demo_witness();
    let (proof, pub_inputs) = prove_spend(&witness).expect("proving must succeed");
    let mut bytes = Vec::new();
    proof.write_into(&mut bytes);
    assert!(bytes.len() > 1000);
    // Flip bytes at several positions; deserialization or verification
    // must fail for every tampered variant.
    for pos in [0usize, 17, bytes.len() / 3, bytes.len() / 2, bytes.len() - 5] {
        let mut tampered = bytes.clone();
        tampered[pos] ^= 0x5A;
        let pi: PoolPublicInputs = pub_inputs.clone();
        // A tampered proof may corrupt metadata badly enough that parsing
        // or AIR construction panics inside Winterfell; a panic is also a
        // rejection (the CLI maps it to valid:false via catch_unwind).
        let attempt = std::panic::catch_unwind(move || {
            match winterfell::Proof::read_from(&mut SliceReader::new(&tampered)) {
                Err(_) => true, // rejection at parse time
                Ok(p) => verify_spend(p, pi).is_err(),
            }
        });
        let rejected = attempt.unwrap_or(true);
        assert!(rejected, "tampered proof at byte {pos} must not verify");
    }
}

#[test]
fn conservation_breaking_witness_is_rejected_before_proving() {
    let mut witness = demo_witness();
    witness.v_out += 1; // v_in != v_out + payout + fee now
    assert!(prove_spend(&witness).is_err());
}

// PROVE / VERIFY: WITHDRAW (public payout + recipient binding)
// ===============================================================================================

#[test]
fn valid_withdraw_proof_verifies() {
    let witness = demo_witness_at(8, 400_000);
    assert_eq!(witness.payout, 400_000);
    assert_eq!(witness.recipient, BaseElement::new(424_242));
    let (proof, pub_inputs) = prove_spend(&witness).expect("withdraw proving must succeed");
    assert_eq!(pub_inputs.payout, BaseElement::new(400_000));
    verify_spend(proof, pub_inputs).expect("valid withdraw proof must verify");
}

#[test]
fn valid_withdraw_proof_verifies_at_depth_20() {
    let witness = demo_witness_at(20, 123_456);
    let (proof, pub_inputs) = prove_spend(&witness).expect("depth-20 withdraw must prove");
    verify_spend(proof, pub_inputs).expect("depth-20 withdraw proof must verify");
}

#[test]
fn tampered_payout_is_rejected() {
    let witness = demo_witness_at(8, 400_000);
    let (proof, mut pub_inputs) = prove_spend(&witness).expect("proving must succeed");
    pub_inputs.payout += BaseElement::ONE;
    assert!(verify_spend(proof, pub_inputs).is_err());
}

#[test]
fn tampered_recipient_is_rejected() {
    let witness = demo_witness_at(8, 400_000);
    let (proof, mut pub_inputs) = prove_spend(&witness).expect("proving must succeed");
    pub_inputs.recipient += BaseElement::ONE;
    assert!(verify_spend(proof, pub_inputs).is_err());
}

#[test]
fn withdraw_conservation_breaking_witness_is_rejected_before_proving() {
    let mut witness = demo_witness_at(8, 400_000);
    witness.payout += 1; // v_in != v_out + payout + fee now
    assert!(prove_spend(&witness).is_err());
}

#[test]
fn spend_with_recipient_is_rejected_before_proving() {
    let mut witness = demo_witness();
    witness.recipient = BaseElement::new(7); // payout = 0 but recipient set
    assert!(prove_spend(&witness).is_err());
}
