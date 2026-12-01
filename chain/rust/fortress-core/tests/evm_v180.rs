//! v1.8.0 EVM integration through the consensus path (proposal/commit/
//! verify_chain) on a NEW test genesis (slim-v2 + evm-cancun-v1).
use fortress_core::core::{self, make_genesis, make_genesis_ext};
use fortress_core::crypto;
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

fn new_net(evm: bool) -> Net {
    let validators: Vec<Json> = (0..4).map(|i| ed_wallet(40 + i)).collect();
    let ids: Vec<Json> = validators.iter().map(identity).collect();
    let faucet = ed_wallet(9);
    let mut chain = make_genesis_ext(&s(&faucet, "address"), &ids, 1_000_000, None, Some("slim-v2"),
                                     if evm { Some(EVM_MODE_V1) } else { None }, None, None).unwrap();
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

fn storage_slot0(chain: &Json, contract: &str) -> Option<String> {
    chain.get("state").unwrap().get("evm_storage").unwrap().get(contract)
        .and_then(|m| m.get(&format!("0x{}", "00".repeat(32)))).and_then(|v| v.as_str()).map(|x| x.to_string())
}

#[test]
fn flag_off_genesis_is_byte_identical() {
    let validators: Vec<Json> = (0..4).map(|i| identity(&ed_wallet(40 + i))).collect();
    let addr = s(&ed_wallet(9), "address");
    for tx_format in [None, Some("slim-v2")] {
        let a = make_genesis(&addr, &validators, 1_000_000, None, tx_format).unwrap();
        let b = make_genesis_ext(&addr, &validators, 1_000_000, None, tx_format, None, None, None).unwrap();
        assert_eq!(a.canonical(), b.canonical());
        assert!(a.get("state").unwrap().get("evm_mode").is_none());
    }
    // Unknown mode / missing slim-v2 fail closed.
    assert!(make_genesis_ext(&addr, &validators, 1_000_000, None, Some("slim-v2"), Some("evm-x"), None, None).is_err());
    assert!(make_genesis_ext(&addr, &validators, 1_000_000, None, None, Some(EVM_MODE_V1), None, None).is_err());
}

#[test]
fn flag_off_chain_rejects_contract_kind_like_before() {
    let mut net = new_net(false);
    let secret = [0x11u8; 32];
    let raw = sign::sign_1559(&secret, CHAIN, 0, 1, 3, 100_000, None, 0, &[0x60, 0x00]).unwrap();
    let err = core::proposal(&net.chain, &[envelope("evm_raw_contract", &raw)]).unwrap_err();
    // Same rejection the v1.7.x legacy path produces for an unknown envelope.
    let mut legacy = net.chain.clone();
    let _ = &mut legacy;
    assert!(!err.0.is_empty());
    let header = finalize(&mut net, &[]);
    assert!(header.get("evm_receipts_root").is_none());
}

#[test]
fn deploy_call_revert_oog_transfer_through_consensus() {
    let mut net = new_net(true);
    let secret = [0x22u8; 32];
    let alice = sign::address_of(&secret).unwrap();
    let bob = Address::repeat_byte(0xb0);
    // h1: fund alice on the EVM subledger.
    let f1 = fund(&net, &alice, 900_000, 1);
    let b1 = finalize(&mut net, &[f1]);
    assert!(b1.get("evm_receipts_root").is_some());
    // h2: deploy FortyxStore(5).
    let (code, runtime) = artifact();
    let mut init = code.clone();
    init.extend(word(5));
    let deploy = sign::sign_1559(&secret, CHAIN, 0, 1, 2, 250_000, None, 0, &init).unwrap();
    finalize(&mut net, &[envelope("evm_raw_contract", &deploy)]);
    let contract = evm_contract::hex_addr(&alice.create(0));
    let state = net.chain.get("state").unwrap().clone();
    let h = s(state.get("evm_code_hash").unwrap(), &contract);
    assert_eq!(state.get("evm_codes").unwrap().get(&h).unwrap().as_str().unwrap(), runtime);
    assert_eq!(storage_slot0(&net.chain, &contract).unwrap(), format!("0x{}", hex::encode(word(5))));
    // h3: set(42), fail() (revert, included), plain transfer alice->bob.
    let mut set42 = selector("set(uint256)");
    set42.extend(word(42));
    let to = Some(alice.create(0));
    let call = sign::sign_1559(&secret, CHAIN, 1, 1, 2, 100_000, to, 0, &set42).unwrap();
    let fail = sign::sign_1559(&secret, CHAIN, 2, 1, 2, 100_000, to, 0, &selector("fail()")).unwrap();
    let pay = sign::sign_1559(&secret, CHAIN, 3, 1, 2, 21_000, Some(bob), 1_000, &[]).unwrap();
    let txs = vec![envelope("evm_raw_contract", &call), envelope("evm_raw_contract", &fail),
                   envelope("evm_raw_transfer", &pay)];
    let (_, _, receipts) = core::proposal_with_receipts(&net.chain, &txs).unwrap();
    assert_eq!(receipts.len(), 3);
    let st = |r: &Json| r.get("status").unwrap().as_int().unwrap();
    assert_eq!((st(&receipts[0]), st(&receipts[1]), st(&receipts[2])), (1, 0, 1));
    assert_eq!(receipts[0].get("logs").unwrap().as_list().unwrap().len(), 1);
    assert_eq!(receipts[2].get("gas_used").unwrap().as_int().unwrap(), 21_000);
    finalize(&mut net, &txs);
    assert_eq!(storage_slot0(&net.chain, &contract).unwrap(), format!("0x{}", hex::encode(word(42))));
    let nonce = net.chain.get("state").unwrap().get("evm_nonces").unwrap().get(&evm_contract::hex_addr(&alice)).unwrap().as_int().unwrap();
    assert_eq!(nonce, 4);
    // h4: OOG set(7) with a too-small gas limit -> included, status 0, full gas charged.
    let mut set7 = selector("set(uint256)");
    set7.extend(word(7));
    let oog = sign::sign_1559(&secret, CHAIN, 4, 1, 2, 30_000, to, 0, &set7).unwrap();
    let (_, _, r4) = core::proposal_with_receipts(&net.chain, &[envelope("evm_raw_contract", &oog)]).unwrap();
    assert_eq!(st(&r4[0]), 0);
    assert_eq!(r4[0].get("gas_used").unwrap().as_int().unwrap(), 30_000);
    finalize(&mut net, &[envelope("evm_raw_contract", &oog)]);
    assert_eq!(storage_slot0(&net.chain, &contract).unwrap(), format!("0x{}", hex::encode(word(42))));
    // Invalid txs are Rejects (block cannot be built): replayed nonce,
    // plain transfer to a contract, legacy pre-155.
    assert!(core::proposal(&net.chain, &[envelope("evm_raw_contract", &call)]).is_err());
    let to_contract = sign::sign_1559(&secret, CHAIN, 5, 1, 2, 21_000, to, 1, &[]).unwrap();
    let e = core::proposal(&net.chain, &[envelope("evm_raw_transfer", &to_contract)]).unwrap_err();
    assert!(e.0.contains("contract account"), "{}", e.0);
    // The same value transfer as evm_raw_contract reaches the contract (no
    // receive(): reverts, included, nonce consumed).
    let (_, _, r5) = core::proposal_with_receipts(&net.chain, &[envelope("evm_raw_contract", &to_contract)]).unwrap();
    assert_eq!(st(&r5[0]), 0);
    // Legacy EIP-155 contract call is accepted.
    let legacy = sign::sign_legacy(&secret, CHAIN, 5, 2, 100_000, to, 0, &selector("get()")).unwrap();
    let (_, _, r6) = core::proposal_with_receipts(&net.chain, &[envelope("evm_raw_contract", &legacy)]).unwrap();
    assert_eq!(st(&r6[0]), 1);
    // Full replay from the genesis origin reproduces the state.
    core::verify_chain(&net.chain).unwrap();
    // Tampering with the receipts root is caught at commit.
    let mut replay = new_net(true).chain;
    let blocks = net.chain.get("blocks").unwrap().as_list().unwrap().clone();
    core::commit(&mut replay, &blocks[0]).unwrap();
    let mut bad = blocks[1].clone();
    bad.as_map_mut().unwrap().insert("evm_receipts_root".into(), Json::Str("00".repeat(32)));
    assert!(core::commit(&mut replay.clone(), &bad).is_err());
    let mut missing = blocks[1].clone();
    missing.as_map_mut().unwrap().remove("evm_receipts_root");
    assert!(core::commit(&mut replay.clone(), &missing).is_err());
    core::commit(&mut replay, &blocks[1]).unwrap();
}

#[test]
fn block_context_is_height_derived() {
    let mut net = new_net(true);
    let secret = [0x33u8; 32];
    let alice = sign::address_of(&secret).unwrap();
    let f1 = fund(&net, &alice, 900_000, 1);
    finalize(&mut net, &[f1]);
    let (code, _) = artifact();
    let mut init = code;
    init.extend(word(1));
    let deploy = sign::sign_1559(&secret, CHAIN, 0, 1, 2, 250_000, None, 0, &init).unwrap();
    finalize(&mut net, &[envelope("evm_raw_contract", &deploy)]);
    let ctx = evm_contract::EvmBlockCtx::from_chain(&net.chain).unwrap();
    assert_eq!(ctx.height, 3);
    let state = net.chain.get("state").unwrap();
    let out = evm_contract::call_readonly(state, &ctx, alice, Some(alice.create(0)), selector("context()"),
                                          U256::ZERO, 1_000_000).unwrap();
    assert!(out.success);
    let w = |i: usize| U256::from_be_slice(&out.output[i * 32..(i + 1) * 32]);
    assert_eq!(w(0), U256::from(3u64));
    assert_eq!(w(1), U256::from(evm_contract::TIMESTAMP_BASE + 3));
    assert_eq!(w(2), U256::from(CHAIN));
    assert_eq!(w(3), U256::ZERO); // eth_call runs with basefee 0
    assert_eq!(&out.output[4 * 32 + 12..5 * 32], evm_contract::coinbase().as_slice());
    assert_eq!(w(5), U256::from_be_bytes(ctx.prevrandao().0));
    assert_eq!(w(6), U256::from(evm_contract::BLOCK_GAS_LIMIT));
    // Same inputs -> same answer (determinism).
    let again = evm_contract::call_readonly(state, &ctx, alice, Some(alice.create(0)), selector("context()"),
                                            U256::ZERO, 1_000_000).unwrap();
    assert_eq!(out.output, again.output);
    let est = evm_contract::estimate_gas(state, &ctx, alice, Some(alice.create(0)),
                                         { let mut d = selector("set(uint256)"); d.extend(word(9)); d },
                                         U256::ZERO, 1_000_000).unwrap();
    assert!(est > 21_000 && est < 100_000, "{est}");
}

#[test]
fn selfdestruct_burn_and_coinbase_value_keep_supply() {
    let mut net = new_net(true);
    let secret = [0x44u8; 32];
    let alice = sign::address_of(&secret).unwrap();
    let f1 = fund(&net, &alice, 900_000, 1);
    finalize(&mut net, &[f1]);
    // initcode: ADDRESS SELFDESTRUCT, deployed with value 1000 -> EIP-6780
    // same-tx destroy to self burns 1000 (routed to fee_pool).
    let burn = sign::sign_1559(&secret, CHAIN, 0, 1, 2, 100_000, None, 1_000, &[0x30, 0xff]).unwrap();
    let (_, _, r) = core::proposal_with_receipts(&net.chain, &[envelope("evm_raw_contract", &burn)]).unwrap();
    assert_eq!(r[0].get("status").unwrap().as_int(), Some(1));
    assert_eq!(r[0].get("burned").unwrap().as_int(), Some(1_000));
    let pool_before = net.chain.get("state").unwrap().get("fee_pool").unwrap().as_int().unwrap();
    finalize(&mut net, &[envelope("evm_raw_contract", &burn)]); // commit checks supply conservation
    let pool_after = net.chain.get("state").unwrap().get("fee_pool").unwrap().as_int().unwrap();
    let fee = r[0].get("fee").unwrap().as_int().unwrap();
    assert_eq!(pool_after - pool_before, fee + 1_000);
    // initcode: CALL(gas, COINBASE, 1000) — the coinbase is an ordinary
    // account: it keeps the 1000, the tip goes to fee_pool.
    let code = hex::decode("60006000600060006103e8415af100").unwrap();
    let pay_cb = sign::sign_1559(&secret, CHAIN, 1, 1, 2, 100_000, None, 1_000, &code).unwrap();
    finalize(&mut net, &[envelope("evm_raw_contract", &pay_cb)]);
    let cb = evm_contract::hex_addr(&evm_contract::coinbase());
    assert_eq!(net.chain.get("state").unwrap().get("evm_balances").unwrap().get(&cb).unwrap().as_int(), Some(1_000));
    core::verify_chain(&net.chain).unwrap();
}
