//! EVM fee schedule fix (owner spec 2026-12-01): acceptance tests for
//! the decoupled FYX fee, through the consensus path on a test genesis
//! (slim-v2 + evm-cancun-v1), mirroring the evm_v180 harness.
//!
//! The schedule (fortress_core::evm::evm_fee_fyx):
//!   legacy = gas_used * effective_price
//!   fee    = max(MIN_FEE, min(ceil(legacy / 42_000), legacy))
//! At the reference price 2 a plain 21,000-gas transfer costs exactly
//! 1 FYX — the native MIN_FEE. Before the fix the same transfer charged
//! 42,000, a FortyxStore deploy 414,582 and a set() call 60,788
//! (measured on the unmodified tree with these very probes).
use fortress_core::core::{self, make_genesis_ext};
use fortress_core::crypto;
use fortress_core::evm::evm_fee_fyx;
use fortress_core::evm_contract::{self, EVM_MODE_V1};
use fortress_core::json::Json;
use fortress_evm::{keccak256, sign, Address, U256};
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

fn artifact() -> (Vec<u8>, String) {
    let text = include_str!("fixtures/FortyxStore.json");
    let v: serde_json::Value = serde_json::from_str(text).unwrap();
    let code = hex::decode(v["bytecode"].as_str().unwrap().trim_start_matches("0x")).unwrap();
    (code, v["deployedBytecode"].as_str().unwrap().to_string())
}

fn selector(sig: &str) -> Vec<u8> {
    keccak256(sig.as_bytes())[..4].to_vec()
}

fn word(v: u64) -> Vec<u8> {
    U256::from(v).to_be_bytes::<32>().to_vec()
}

/// The dashboard's EVM claim path, at the chain level: an `evm_fund`
/// native tx crediting `amount` to the account's EVM subledger balance.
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

/// When a deployment build sets `EVM_FEE_ACTIVATION_HEIGHT`, drive the
/// net with empty blocks until the next proposal lands exactly at the
/// activation height, so the schedule-side assertions in this file
/// hold in every build configuration. No-op when the constant is
/// `None` (the source-tree state: the schedule applies at every
/// height, which is how the measurements in this file were taken).
fn drive_to_activation(net: &mut Net) {
    let Some(h) = fortress_core::evm::EVM_FEE_ACTIVATION_HEIGHT else { return };
    while blocks_len(&net.chain) < h - 1 {
        finalize(net, &[]);
    }
}

fn fee_pool(chain: &Json) -> i128 {
    chain.get("state").unwrap().get("fee_pool").and_then(|v| v.as_int()).unwrap_or(0)
}

fn evm_bal(chain: &Json, a: &Address) -> i128 {
    chain.get("state").unwrap().get("evm_balances")
        .and_then(|m| m.get(&evm_contract::hex_addr(a))).and_then(|v| v.as_int()).unwrap_or(0)
}

fn native_bal(chain: &Json, addr: &str) -> i128 {
    chain.get("state").unwrap().get("balances")
        .and_then(|m| m.get(addr)).and_then(|v| v.as_int()).unwrap_or(0)
}

fn receipt_fee(r: &Json) -> i128 {
    r.get("fee").unwrap().as_int().unwrap()
}

// ---------------------------------------------------------------------------
// The three measured cases (before -> after the fix):
//   native transfer fee:        1 -> 1 (unchanged, the alignment target)
//   EVM plain transfer fee:     42,000 -> 1
//   contract deploy (207,291 gas @ price 2): 414,582 -> 10
//   contract call set (30,394 gas @ price 2): 60,788 -> 2
// ---------------------------------------------------------------------------

#[test]
fn native_transfer_fee_is_one() {
    let mut net = new_net();
    let recip = s(&net.validators[0], "address");
    let pool0 = fee_pool(&net.chain);
    let faucet0 = native_bal(&net.chain, &s(&net.faucet, "address"));
    let tx = core::create_signed_tx_v2(&net.faucet, &recip, 1_000, 1, "transfer",
                                       Json::obj(), None, None, true).unwrap();
    finalize(&mut net, &[tx]);
    assert_eq!(native_bal(&net.chain, &recip), 1_000);
    assert_eq!(faucet0 - native_bal(&net.chain, &s(&net.faucet, "address")), 1_001);
    assert_eq!(fee_pool(&net.chain) - pool0, 1);
}

#[test]
fn evm_transfer_fee_is_one_fyx() {
    let mut net = new_net();
    drive_to_activation(&mut net);
    let secret = [0x22u8; 32];
    let alice = sign::address_of(&secret).unwrap();
    let bob = Address::repeat_byte(0xb0);
    let f1 = fund(&net, &alice, 900_000, 1);
    finalize(&mut net, &[f1]);
    let pool0 = fee_pool(&net.chain);
    // tip 1, cap 2 -> effective price = min(2, 1 + 1) = 2.
    let pay = sign::sign_1559(&secret, CHAIN, 0, 1, 2, 21_000, Some(bob), 1_000, &[]).unwrap();
    let (_, _, receipts) = core::proposal_with_receipts(&net.chain, &[envelope("evm_raw_transfer", &pay)]).unwrap();
    finalize(&mut net, &[envelope("evm_raw_transfer", &pay)]);
    let r = &receipts[0];
    assert_eq!(r.get("status").unwrap().as_int().unwrap(), 1);
    assert_eq!(r.get("gas_used").unwrap().as_int().unwrap(), 21_000);
    assert_eq!(receipt_fee(r), 1);
    assert_eq!(receipt_fee(r), evm_fee_fyx(21_000, 2) as i128);
    assert_eq!(evm_bal(&net.chain, &alice), 900_000 - 1_000 - 1);
    assert_eq!(evm_bal(&net.chain, &bob), 1_000);
    assert_eq!(fee_pool(&net.chain) - pool0, 1);
    core::verify_chain(&net.chain).unwrap();
}

#[test]
fn contract_fees_follow_the_schedule() {
    let mut net = new_net();
    drive_to_activation(&mut net);
    let secret = [0x22u8; 32];
    let alice = sign::address_of(&secret).unwrap();
    let f1 = fund(&net, &alice, 900_000, 1);
    finalize(&mut net, &[f1]);
    let (code, _) = artifact();
    let mut init = code.clone();
    init.extend(word(5));
    // Deploy: gas_used is execution-determined (207,291 with revm
    // Cancun, identical before and after the fix — gas logic is
    // untouched); only the conversion to a fee changed.
    let pool0 = fee_pool(&net.chain);
    let deploy = sign::sign_1559(&secret, CHAIN, 0, 1, 2, 250_000, None, 0, &init).unwrap();
    let (_, _, r) = core::proposal_with_receipts(&net.chain, &[envelope("evm_raw_contract", &deploy)]).unwrap();
    finalize(&mut net, &[envelope("evm_raw_contract", &deploy)]);
    let gas_deploy = r[0].get("gas_used").unwrap().as_int().unwrap() as u64;
    assert_eq!(receipt_fee(&r[0]), evm_fee_fyx(gas_deploy, 2) as i128);
    assert_eq!(receipt_fee(&r[0]), 10);
    assert_eq!(evm_bal(&net.chain, &alice), 900_000 - 10);
    assert_eq!(fee_pool(&net.chain) - pool0, 10);
    // set(42) call.
    let mut set42 = selector("set(uint256)");
    set42.extend(word(42));
    let to = Some(alice.create(0));
    let pool1 = fee_pool(&net.chain);
    let call = sign::sign_1559(&secret, CHAIN, 1, 1, 2, 100_000, to, 0, &set42).unwrap();
    let (_, _, r2) = core::proposal_with_receipts(&net.chain, &[envelope("evm_raw_contract", &call)]).unwrap();
    finalize(&mut net, &[envelope("evm_raw_contract", &call)]);
    let gas_call = r2[0].get("gas_used").unwrap().as_int().unwrap() as u64;
    assert_eq!(r2[0].get("status").unwrap().as_int().unwrap(), 1);
    assert_eq!(receipt_fee(&r2[0]), evm_fee_fyx(gas_call, 2) as i128);
    assert_eq!(receipt_fee(&r2[0]), 2);
    assert_eq!(fee_pool(&net.chain) - pool1, 2);
    core::verify_chain(&net.chain).unwrap();
}

/// A plain transfer routed through the contract path (evm_raw_contract
/// to an EOA at exactly 21,000 gas) also pays exactly 1 FYX.
#[test]
fn contract_path_plain_transfer_at_21000() {
    let mut net = new_net();
    drive_to_activation(&mut net);
    let secret = [0x22u8; 32];
    let alice = sign::address_of(&secret).unwrap();
    let bob = Address::repeat_byte(0xb0);
    let f1 = fund(&net, &alice, 900_000, 1);
    finalize(&mut net, &[f1]);
    let pay = sign::sign_1559(&secret, CHAIN, 0, 1, 2, 21_000, Some(bob), 1_000, &[]).unwrap();
    let (_, _, r) = core::proposal_with_receipts(&net.chain, &[envelope("evm_raw_contract", &pay)]).unwrap();
    finalize(&mut net, &[envelope("evm_raw_contract", &pay)]);
    assert_eq!(r[0].get("status").unwrap().as_int().unwrap(), 1);
    assert_eq!(r[0].get("gas_used").unwrap().as_int().unwrap(), 21_000);
    assert_eq!(receipt_fee(&r[0]), 1);
    assert_eq!(evm_bal(&net.chain, &alice), 900_000 - 1_000 - 1);
    assert_eq!(evm_bal(&net.chain, &bob), 1_000);
}

/// Owner's acceptance test for the combined change (fee fix + EVM
/// faucet 100,000 -> 10, same deploy): a 10-unit EVM claim must fund a
/// working plain transfer under the new fee. Under the legacy fee the
/// claim could not pay even one transfer fee (42,000), so this exact
/// flow was rejected with insufficient funds.
#[test]
fn faucet_10_claim_then_transfer() {
    let mut net = new_net();
    drive_to_activation(&mut net);
    let secret = [0x22u8; 32];
    let alice = sign::address_of(&secret).unwrap();
    let bob = Address::repeat_byte(0xb0);
    let f1 = fund(&net, &alice, 10, 1);
    finalize(&mut net, &[f1]);
    assert_eq!(evm_bal(&net.chain, &alice), 10);
    let pool0 = fee_pool(&net.chain);
    let pay = sign::sign_1559(&secret, CHAIN, 0, 1, 2, 21_000, Some(bob), 5, &[]).unwrap();
    let (_, _, receipts) = core::proposal_with_receipts(&net.chain, &[envelope("evm_raw_transfer", &pay)]).unwrap();
    finalize(&mut net, &[envelope("evm_raw_transfer", &pay)]);
    assert_eq!(receipts[0].get("status").unwrap().as_int().unwrap(), 1);
    assert_eq!(receipt_fee(&receipts[0]), 1);
    assert_eq!(evm_bal(&net.chain, &alice), 10 - 5 - 1);
    assert_eq!(evm_bal(&net.chain, &bob), 5);
    assert_eq!(fee_pool(&net.chain) - pool0, 1);
    core::verify_chain(&net.chain).unwrap();
}

/// The up-front balance check follows the schedule, not the legacy
/// product: with a balance of 100, a contract tx with gas_limit
/// 1,000,000 at cap 2 (legacy up-front 2,000,000) is admissible,
/// because the most it can be charged is the schedule's bound (48).
#[test]
fn contract_upfront_uses_fee_bound() {
    let mut net = new_net();
    drive_to_activation(&mut net);
    let secret = [0x22u8; 32];
    let alice = sign::address_of(&secret).unwrap();
    let f1 = fund(&net, &alice, 100, 1);
    finalize(&mut net, &[f1]);
    let (code, _) = artifact();
    let mut init = code.clone();
    init.extend(word(5));
    let deploy = sign::sign_1559(&secret, CHAIN, 0, 1, 2, 1_000_000, None, 0, &init).unwrap();
    let (_, _, r) = core::proposal_with_receipts(&net.chain, &[envelope("evm_raw_contract", &deploy)]).unwrap();
    finalize(&mut net, &[envelope("evm_raw_contract", &deploy)]);
    assert_eq!(r[0].get("status").unwrap().as_int().unwrap(), 1);
    assert_eq!(receipt_fee(&r[0]), 10);
    assert_eq!(evm_bal(&net.chain, &alice), 100 - 10);
}

/// Boundary: an absurd price (tip = cap = u128::MAX) still rejects at
/// the protocol-bounds gate, exactly as before the fix.
#[test]
fn huge_price_rejected_by_bounds() {
    let mut net = new_net();
    let secret = [0x22u8; 32];
    let alice = sign::address_of(&secret).unwrap();
    let bob = Address::repeat_byte(0xb0);
    let f1 = fund(&net, &alice, 900_000, 1);
    finalize(&mut net, &[f1]);
    let pay = sign::sign_1559(&secret, CHAIN, 0, u128::MAX, u128::MAX, 21_000, Some(bob), 1_000, &[]).unwrap();
    let e = core::proposal(&net.chain, &[envelope("evm_raw_transfer", &pay)]).unwrap_err();
    assert!(e.0.contains("exceeds protocol bounds"), "{}", e.0);
}

/// Boundary: a zero-price legacy contract tx is invalid (fee cap below
/// the base fee) — a zero fee can never be charged.
#[test]
fn zero_price_legacy_rejected() {
    let mut net = new_net();
    let secret = [0x22u8; 32];
    let alice = sign::address_of(&secret).unwrap();
    let bob = Address::repeat_byte(0xb0);
    let f1 = fund(&net, &alice, 900_000, 1);
    finalize(&mut net, &[f1]);
    let pay = sign::sign_legacy(&secret, CHAIN, 0, 0, 100_000, Some(bob), 0, &[]).unwrap();
    let e = core::proposal(&net.chain, &[envelope("evm_raw_contract", &pay)]).unwrap_err();
    assert!(e.0.contains("fee cap below base fee"), "{}", e.0);
}
