//! Activation-height gating for the EVM fee schedule (deployment
//! rollout, `evm::EVM_FEE_ACTIVATION_HEIGHT`): below the activation
//! height the legacy fee (gas × price) is charged, at and above it
//! the schedule applies — so replay of pre-activation history is
//! byte-identical to the pre-schedule code.
//!
//! The test is constant-aware: it exercises whichever configuration
//! the current build carries. With the source-tree value (`None`)
//! the schedule applies at every height; a deployment build setting
//! `Some(h)` is checked on both sides of the boundary.
use fortress_core::core::{self, make_genesis_ext};
use fortress_core::crypto;
use fortress_core::evm::EVM_FEE_ACTIVATION_HEIGHT;
use fortress_core::evm_contract::{self, EVM_MODE_V1};
use fortress_core::json::Json;
use fortress_evm::{sign, Address};
use std::collections::BTreeMap;

const CHAIN: u64 = 913_702;

fn ed_wallet(seed: u8) -> Json {
    use ed25519_dalek::SigningKey;
    let sk = SigningKey::from_bytes(&[seed; 32]);
    let public = hex::encode(sk.verifying_key().to_bytes());
    let mut w = BTreeMap::new();
    w.insert("algorithm".into(), Json::Str(crypto::DEMO.to_string()));
    w.insert("public_key".into(), Json::Str(public.clone()));
    w.insert("private_key".into(), Json::Str(hex::encode([seed; 32])));
    w.insert("address".into(), Json::Str(crypto::address(crypto::DEMO, &public).unwrap()));
    Json::Object(w)
}

fn s(j: &Json, k: &str) -> String {
    j.get(k).and_then(|v| v.as_str()).unwrap().to_string()
}

fn identity(w: &Json) -> Json {
    let mut m = BTreeMap::new();
    m.insert("algorithm".into(), Json::Str(s(w, "algorithm")));
    m.insert("public_key".into(), Json::Str(s(w, "public_key")));
    Json::Object(m)
}

struct Net {
    chain: Json,
    validators: Vec<Json>,
    faucet: Json,
}

fn new_net() -> Net {
    let validators: Vec<Json> = (0..4).map(|i| ed_wallet(40 + i)).collect();
    let ids: Vec<Json> = validators.iter().map(identity).collect();
    let faucet = ed_wallet(9);
    let mut chain = make_genesis_ext(&s(&faucet, "address"), &ids, 1_000_000, None, Some("slim-v2"),
                                     Some(EVM_MODE_V1), None, None).unwrap();
    let mut origin = BTreeMap::new();
    origin.insert("initial_address".into(), Json::Str(s(&faucet, "address")));
    origin.insert("supply".into(), Json::Int(1_000_000));
    chain.as_map_mut().unwrap().insert("origin".into(), Json::Object(origin));
    Net { chain, validators, faucet }
}

fn envelope(kind: &str, raw: &[u8]) -> Json {
    let mut m = BTreeMap::new();
    m.insert("chain_id".into(), Json::Str(core::CHAIN_ID.to_string()));
    m.insert("kind".into(), Json::Str(kind.to_string()));
    m.insert("raw".into(), Json::Str(format!("0x{}", hex::encode(raw))));
    Json::Object(m)
}

fn fund(net: &Net, evm_addr: &Address, amount: i128, nonce: i128) -> Json {
    let mut policy = BTreeMap::new();
    policy.insert("evm_address".into(), Json::Str(evm_contract::hex_addr(evm_addr)));
    core::create_signed_tx_v2(&net.faucet, &s(&net.faucet, "address"), amount, nonce, "evm_fund",
                              Json::Object(policy), None, None, nonce == 1).unwrap()
}

fn finalize(net: &mut Net, txs: &[Json]) -> Json {
    let validators = net.validators.clone();
    core::local_finalize(&mut net.chain, txs, &validators).unwrap()
}

fn blocks_len(chain: &Json) -> i128 {
    chain.get("blocks").and_then(|b| b.as_list()).map(|l| l.len() as i128).unwrap_or(0)
}

fn evm_bal(chain: &Json, a: &Address) -> i128 {
    chain.get("state").unwrap().get("evm_balances")
        .and_then(|m| m.get(&evm_contract::hex_addr(a))).and_then(|v| v.as_int()).unwrap_or(0)
}

fn receipt_fee(r: &Json) -> i128 {
    r.get("fee").unwrap().as_int().unwrap()
}

#[test]
fn fee_switches_at_activation_height() {
    let mut net = new_net();
    let secret = [0x22u8; 32];
    let alice = sign::address_of(&secret).unwrap();
    let bob = Address::repeat_byte(0xb0);
    let f1 = fund(&net, &alice, 900_000, 1);
    finalize(&mut net, &[f1]);
    assert_eq!(evm_bal(&net.chain, &alice), 900_000);

    match EVM_FEE_ACTIVATION_HEIGHT {
        Some(h) if h >= 3 => {
            // Drive empty blocks until the next block is h-1.
            while blocks_len(&net.chain) < h - 2 {
                finalize(&mut net, &[]);
            }
            // Block h-1: the legacy fee (21,000 × 2 = 42,000).
            let pay1 = sign::sign_1559(&secret, CHAIN, 0, 1, 2, 21_000, Some(bob), 1_000, &[]).unwrap();
            let (_, _, r1) = core::proposal_with_receipts(
                &net.chain, &[envelope("evm_raw_transfer", &pay1)]).unwrap();
            assert_eq!(receipt_fee(&r1[0]), 42_000, "height {} must charge the legacy fee", h - 1);
            finalize(&mut net, &[envelope("evm_raw_transfer", &pay1)]);
            assert_eq!(evm_bal(&net.chain, &alice), 900_000 - 1_000 - 42_000);
            assert_eq!(evm_bal(&net.chain, &bob), 1_000);
            // Block h: the schedule fee (exactly 1).
            let pay2 = sign::sign_1559(&secret, CHAIN, 1, 1, 2, 21_000, Some(bob), 1_000, &[]).unwrap();
            let (_, _, r2) = core::proposal_with_receipts(
                &net.chain, &[envelope("evm_raw_transfer", &pay2)]).unwrap();
            assert_eq!(receipt_fee(&r2[0]), 1, "height {} must charge the schedule fee", h);
            finalize(&mut net, &[envelope("evm_raw_transfer", &pay2)]);
            assert_eq!(evm_bal(&net.chain, &alice), 900_000 - 2_000 - 42_000 - 1);
            assert_eq!(evm_bal(&net.chain, &bob), 2_000);
            // Full replay across the boundary reproduces every root.
            core::verify_chain(&net.chain).unwrap();
        }
        _ => {
            // None (schedule at every height) or an activation at
            // height <= 2 (every block this test can still produce is
            // at or above it): the schedule side is what remains
            // reachable — assert it directly.
            let pay = sign::sign_1559(&secret, CHAIN, 0, 1, 2, 21_000, Some(bob), 1_000, &[]).unwrap();
            let (_, _, receipts) = core::proposal_with_receipts(
                &net.chain, &[envelope("evm_raw_transfer", &pay)]).unwrap();
            assert_eq!(receipt_fee(&receipts[0]), 1);
            finalize(&mut net, &[envelope("evm_raw_transfer", &pay)]);
            assert_eq!(evm_bal(&net.chain, &alice), 900_000 - 1_000 - 1);
            core::verify_chain(&net.chain).unwrap();
        }
    }
}
