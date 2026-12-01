//! Mock E2E: the full bridge round trip against the in-process mock
//! chain, plus the negative cases (replay, tampering, thresholds,
//! unknown destinations, endpoint disagreement).

use ed25519_dalek::SigningKey as EdSigningKey;
use fortyx_sepolia_bridge::coord::{
    attempt_replay_release, deploy_gateway, execute_release, run_inbound, setup_attesters,
    submit_lock, CoordState, Keys, ATTESTER_THRESHOLD, SEPOLIA_CHAIN_ID, VALIDATOR_THRESHOLD,
};
use fortyx_sepolia_bridge::eth::{
    address_of_key, hex_decode, keccak256, LegacyTx,
};
use fortyx_sepolia_bridge::gateway;
use fortyx_sepolia_bridge::lab::{attest, LabChain, LockRef, LockStatus, LAB_GENESIS};
use fortyx_sepolia_bridge::mock::MockEthRpc;
use fortyx_sepolia_bridge::rpc::EthRpc;
use k256::ecdsa::SigningKey;

const USER: &str = "fort1cd180fa4274d9f5e313bb8543671834d0d5d9275";
const LOCK_WEI: u128 = 10_000_000_000_000_000; // 0.01 ETH

fn test_keys() -> Keys {
    let deployer = SigningKey::from_slice(&[0x42; 32]).unwrap();
    let validators = (0..4u8)
        .map(|i| EdSigningKey::from_bytes(&[0xA0 + i; 32]))
        .collect();
    let attesters = (0..3u8)
        .map(|i| SigningKey::from_slice(&[0x50 + i; 32]).unwrap())
        .collect();
    Keys {
        deployer,
        validators,
        attesters,
    }
}

struct Fixture {
    rpc: MockEthRpc,
    keys: Keys,
    gateway: [u8; 20],
    lab: LabChain,
    state: CoordState,
}

fn fixture() -> Fixture {
    let rpc = MockEthRpc::new();
    let keys = test_keys();
    let deployer = address_of_key(&keys.deployer);
    rpc.chain.lock().unwrap().fund(deployer, 1_000_000_000_000_000_000);
    let (addr, _, _) = deploy_gateway(&rpc, &keys, SEPOLIA_CHAIN_ID, &[0x60, 0x80])
        .expect("mock deploy");
    let gateway = fortyx_sepolia_bridge::eth::parse_address(&addr).unwrap();
    setup_attesters(&rpc, &keys, SEPOLIA_CHAIN_ID, &gateway).expect("mock setup");
    Fixture {
        rpc,
        keys,
        gateway,
        lab: LabChain::default(),
        state: CoordState::default(),
    }
}

fn lock_and_mint(f: &mut Fixture) -> String {
    let (lock_id, _, _) = submit_lock(
        &f.rpc,
        &f.keys,
        SEPOLIA_CHAIN_ID,
        &f.gateway,
        LOCK_WEI,
        USER,
        &mut f.state,
    )
    .expect("lock");
    let outcome = run_inbound(
        &f.rpc,
        &f.rpc,
        &f.keys,
        &f.gateway,
        &mut f.lab,
        &mut f.state,
    )
    .expect("inbound");
    assert_eq!(outcome.minted, vec![lock_id.clone()]);
    lock_id
}

#[test]
fn full_round_trip() {
    let mut f = fixture();
    let deployer = address_of_key(&f.keys.deployer);
    let start_balance = f.rpc.get_balance(&deployer).unwrap();

    let lock_id = lock_and_mint(&mut f);
    assert_eq!(f.lab.balance(USER), LOCK_WEI);
    assert_eq!(f.rpc.get_balance(&f.gateway).unwrap(), LOCK_WEI);
    assert_eq!(f.lab.locks[&lock_id].status, LockStatus::Minted);

    // Inbound again: the same lock must never mint twice.
    let outcome = run_inbound(
        &f.rpc,
        &f.rpc,
        &f.keys,
        &f.gateway,
        &mut f.lab,
        &mut f.state,
    )
    .expect("inbound replay");
    assert!(outcome.minted.is_empty());
    assert_eq!(outcome.already_known, vec![lock_id.clone()]);
    assert_eq!(f.lab.balance(USER), LOCK_WEI);

    f.lab.burn(&lock_id, USER).expect("burn");
    assert_eq!(f.lab.balance(USER), 0);

    let (_, receipt) = execute_release(
        &f.rpc,
        &f.keys,
        SEPOLIA_CHAIN_ID,
        &f.gateway,
        &mut f.lab,
        &mut f.state,
        &lock_id,
    )
    .expect("release");
    assert!(fortyx_sepolia_bridge::rpc::receipt_succeeded(&receipt));
    assert_eq!(f.lab.locks[&lock_id].status, LockStatus::Released);
    assert_eq!(f.rpc.get_balance(&f.gateway).unwrap(), 0);

    // Net deployer loss is gas only (deploy + setup + lock + release).
    let end_balance = f.rpc.get_balance(&deployer).unwrap();
    let gas_spent = start_balance - end_balance;
    assert!(gas_spent > 0 && gas_spent < LOCK_WEI, "gas spent {gas_spent}");

    // On-chain replay of the same release must revert.
    let (_, replay) = attempt_replay_release(
        &f.rpc,
        &f.keys,
        SEPOLIA_CHAIN_ID,
        &f.gateway,
        &f.lab,
        &lock_id,
    )
    .expect("replay attempt");
    assert!(!fortyx_sepolia_bridge::rpc::receipt_succeeded(&replay));
    assert_eq!(f.rpc.get_balance(&f.gateway).unwrap(), 0);
    f.lab.verify_invariants().unwrap();
}

#[test]
fn mint_requires_threshold_and_registered_validators() {
    let mut f = fixture();
    let (lock_id, _, _) = submit_lock(
        &f.rpc,
        &f.keys,
        SEPOLIA_CHAIN_ID,
        &f.gateway,
        LOCK_WEI,
        USER,
        &mut f.state,
    )
    .unwrap();
    // Register the lock in the lab without going through inbound.
    let ev_lock = f.state.lock_txs.keys().next().unwrap().clone();
    assert_eq!(ev_lock, lock_id);
    f.lab
        .register_lock(fortyx_sepolia_bridge::lab::LabLock {
            lock_id: lock_id.clone(),
            amount: LOCK_WEI,
            owner: USER.to_string(),
            sepolia_sender: fortyx_sepolia_bridge::eth::eip55(&address_of_key(&f.keys.deployer)),
            dest_fortyx_hash: String::new(),
            source_tx: String::new(),
            status: LockStatus::Observed,
        })
        .unwrap();
    let gw = fortyx_sepolia_bridge::eth::eip55(&f.gateway);
    let lref = LockRef {
        lock_id: lock_id.clone(),
        amount: LOCK_WEI,
        owner: USER.to_string(),
        dest_evm: gw.clone(),
    };
    // Only 2 of 4 validators: below the 3-of-4 threshold.
    let few: Vec<_> = f.keys.validators[..2]
        .iter()
        .map(|v| attest(v, LAB_GENESIS, "mint", &lref))
        .collect();
    assert!(f
        .lab
        .mint(&lock_id, &f.keys.validator_pubkeys(), VALIDATOR_THRESHOLD, &gw, &few)
        .is_err());
    // An unregistered signer must be rejected outright.
    let rogue = EdSigningKey::from_bytes(&[0xEE; 32]);
    let mut mixed: Vec<_> = f.keys.validators[..2]
        .iter()
        .map(|v| attest(v, LAB_GENESIS, "mint", &lref))
        .collect();
    mixed.push(attest(&rogue, LAB_GENESIS, "mint", &lref));
    assert!(f
        .lab
        .mint(&lock_id, &f.keys.validator_pubkeys(), VALIDATOR_THRESHOLD, &gw, &mixed)
        .is_err());
    // Tampered amount in the signed message: signatures no longer match.
    let tampered_ref = LockRef {
        amount: LOCK_WEI + 1,
        ..lref.clone()
    };
    let tampered: Vec<_> = f
        .keys
        .validators
        .iter()
        .map(|v| attest(v, LAB_GENESIS, "mint", &tampered_ref))
        .collect();
    assert!(f
        .lab
        .mint(&lock_id, &f.keys.validator_pubkeys(), VALIDATOR_THRESHOLD, &gw, &tampered)
        .is_err());
    assert_eq!(f.lab.balance(USER), 0);
}

#[test]
fn release_rejected_below_attester_threshold_and_for_strangers() {
    let mut f = fixture();
    let lock_id = lock_and_mint(&mut f);
    f.lab.burn(&lock_id, USER).unwrap();

    let lock_id_bytes = {
        let raw = hex_decode(&lock_id).unwrap();
        let mut b = [0u8; 32];
        b.copy_from_slice(&raw);
        b
    };
    let recipient = address_of_key(&f.keys.deployer);
    let deployer = recipient;

    // Only one attester signature (threshold is 2): the gateway must
    // revert; submit it as a raw release call from the deployer.
    let one_sig = fortyx_sepolia_bridge::coord::collect_release_signatures(
        &f.keys,
        SEPOLIA_CHAIN_ID,
        &f.gateway,
        &lock_id_bytes,
        &recipient,
        LOCK_WEI,
    )[..1]
        .to_vec();
    let nonce = f.rpc.transaction_count(&deployer).unwrap();
    let tx = LegacyTx {
        nonce,
        gas_price: 1_000_000_000,
        gas_limit: 200_000,
        to: Some(f.gateway),
        value: 0,
        data: gateway::encode_release(&lock_id_bytes, &one_sig),
    };
    let (_, receipt) =
        fortyx_sepolia_bridge::coord::send_and_wait(&f.rpc, &f.keys.deployer, SEPOLIA_CHAIN_ID, tx, 1)
            .unwrap();
    assert!(!fortyx_sepolia_bridge::rpc::receipt_succeeded(&receipt));
    assert_eq!(f.rpc.get_balance(&f.gateway).unwrap(), LOCK_WEI);

    // Two signatures but one from a non-attester key.
    let stranger = SigningKey::from_slice(&[0x99; 32]).unwrap();
    let digest = gateway::release_digest(
        SEPOLIA_CHAIN_ID,
        &f.gateway,
        &lock_id_bytes,
        &recipient,
        LOCK_WEI,
    );
    let (r, s, v) = fortyx_sepolia_bridge::eth::sign_digest(&stranger, &digest);
    let mut stranger_sig = Vec::new();
    stranger_sig.extend_from_slice(&r);
    stranger_sig.extend_from_slice(&s);
    stranger_sig.push(v);
    let mut sigs = fortyx_sepolia_bridge::coord::collect_release_signatures(
        &f.keys,
        SEPOLIA_CHAIN_ID,
        &f.gateway,
        &lock_id_bytes,
        &recipient,
        LOCK_WEI,
    )[..1]
        .to_vec();
    sigs.push(stranger_sig);
    let nonce = f.rpc.transaction_count(&deployer).unwrap();
    let tx = LegacyTx {
        nonce,
        gas_price: 1_000_000_000,
        gas_limit: 200_000,
        to: Some(f.gateway),
        value: 0,
        data: gateway::encode_release(&lock_id_bytes, &sigs),
    };
    let (_, receipt) =
        fortyx_sepolia_bridge::coord::send_and_wait(&f.rpc, &f.keys.deployer, SEPOLIA_CHAIN_ID, tx, 1)
            .unwrap();
    assert!(!fortyx_sepolia_bridge::rpc::receipt_succeeded(&receipt));
    assert_eq!(f.rpc.get_balance(&f.gateway).unwrap(), LOCK_WEI);
    // The lab state is untouched by the failed on-chain attempts.
    assert_eq!(f.lab.locks[&lock_id].status, LockStatus::Burned);
    assert_eq!(ATTESTER_THRESHOLD, 2);
}

#[test]
fn unknown_dest_lock_is_skipped_not_minted() {
    let mut f = fixture();
    // A second user locks with a dest the coordinator never created.
    let stranger = SigningKey::from_slice(&[0x77; 32]).unwrap();
    let stranger_addr = address_of_key(&stranger);
    f.rpc
        .chain
        .lock()
        .unwrap()
        .fund(stranger_addr, 1_000_000_000_000_000_000);
    let dest = keccak256(b"fort1someoneelse");
    let nonce = f.rpc.transaction_count(&stranger_addr).unwrap();
    let tx = LegacyTx {
        nonce,
        gas_price: 1_000_000_000,
        gas_limit: 120_000,
        to: Some(f.gateway),
        value: LOCK_WEI,
        data: gateway::encode_lock(&dest),
    };
    let raw = tx.sign(&stranger, SEPOLIA_CHAIN_ID);
    f.rpc.send_raw_transaction(&raw).unwrap();

    let outcome = run_inbound(
        &f.rpc,
        &f.rpc,
        &f.keys,
        &f.gateway,
        &mut f.lab,
        &mut f.state,
    )
    .unwrap();
    assert!(outcome.minted.is_empty());
    assert_eq!(outcome.skipped_unknown_dest.len(), 1);
    assert!(f.lab.locks.is_empty());
}

#[test]
fn endpoint_disagreement_blocks_inbound() {
    let mut f = fixture();
    submit_lock(
        &f.rpc,
        &f.keys,
        SEPOLIA_CHAIN_ID,
        &f.gateway,
        LOCK_WEI,
        USER,
        &mut f.state,
    )
    .unwrap();
    // A second endpoint with a different view of the chain (different
    // salt -> different finalized hash at the same height).
    let other = MockEthRpc::with_salt("other");
    let result = run_inbound(
        &f.rpc,
        &other,
        &f.keys,
        &f.gateway,
        &mut f.lab,
        &mut f.state,
    );
    assert!(result.is_err());
    assert!(f.lab.locks.is_empty());
}
