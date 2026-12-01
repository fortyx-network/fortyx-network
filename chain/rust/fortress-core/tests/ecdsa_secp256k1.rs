//! Native ECDSA (secp256k1) behind the genesis flag `ecdsa_mode`
//! ("ecdsa-secp256k1-v1"), design: docs/NATIVE_ECDSA_DESIGN_20261128.md.
//! Flagless geneses reject ECDSA identities at exactly the points (and
//! with exactly the errors) they failed at before the scheme existed;
//! flagged geneses admit ECDSA accounts through the ordinary v1/v2
//! auth heads — registration, registry binding, staking and the AMM
//! included — with scheme separation enforced by the address
//! derivation (the algorithm tag is inside the hash preimage) and by
//! the registry algorithm-match check.
use fortress_core::core::{self, make_genesis, make_genesis_ext, ECDSA_MODE_V1};
use fortress_core::crypto;
use fortress_core::json::Json;
use std::collections::BTreeMap;

// Fixed test vector (design doc §9; a throwaway test key, NOT a
// production key). The signature is the Rust RFC 6979 deterministic
// signature over the message; the Python signature is one Python
// `cryptography` signature over the same message (randomised k), kept
// here to prove cross-implementation verification in both directions.
const TEST_PRIV: &str = "3b6a27bcceb6a42d62a3a8d02a6f0d73653215771de243a63ac048a18b59da29";
const TEST_PUB: &str = "027255034fc045bd2f2629c515c63bcb0c721c825410ff1e7d18a959d42cbf4797";
const TEST_ADDR: &str = "fort17eca40f6adff864012ecaf3c2c3cf1f67a748363";
const VECTOR_MSG: &[u8] = b"FORTYX ECDSA FIXED VECTOR V1";
const RUST_SIG: &str = "0197532be5493ddcc83547a93f8606d415c9c056f486b5c8fd7a7af6a43f09840a6b35823427e8488d289b103843fe93d8bc4db22251c8d74a7487348e0235ee";
const PY_SIG: &str = "01e50c780ec182e33665d2a4ffd51698cdb072b425b99c19c27026a98629df346ba6ab932987832440d8e89afa859a450de062b18a78b0d57a45b2a871544143";
const EVM_ADDR: &str = "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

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

fn ecdsa_wallet(priv_hex: &str) -> Json {
    let public = hex::encode(crypto::ecdsa_public_key(&hex::decode(priv_hex).unwrap()).unwrap());
    let mut w = BTreeMap::new();
    w.insert("algorithm".into(), Json::Str(crypto::ECDSA.to_string()));
    w.insert("public_key".into(), Json::Str(public.clone()));
    w.insert("private_key".into(), Json::Str(priv_hex.to_string()));
    w.insert("address".into(), Json::Str(crypto::address(crypto::ECDSA, &public).unwrap()));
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

fn validators() -> Vec<Json> {
    (0..4).map(|i| identity(&ed_wallet(40 + i))).collect()
}

struct Net {
    chain: Json,
    faucet: Json,
}

/// slim-v2 net (the resident format) with the ECDSA flag on or off.
fn new_net(ecdsa: bool) -> Net {
    let faucet = ed_wallet(9);
    let chain = make_genesis_ext(
        &s(&faucet, "address"),
        &validators(),
        1_000_000,
        None,
        Some("slim-v2"),
        None,
        None,
        if ecdsa { Some(ECDSA_MODE_V1) } else { None },
    )
    .unwrap();
    Net { chain, faucet }
}

fn apply(net: &mut Net, tx: &Json) -> Result<(), String> {
    apply_h(net, tx, 1)
}

fn apply_h(net: &mut Net, tx: &Json, height: i128) -> Result<(), String> {
    let mut state = net.chain.get("state").unwrap().clone();
    match core::apply_tx(&mut state, tx, height, None) {
        Ok(()) => {
            net.chain.as_map_mut().unwrap().insert("state".into(), state);
            Ok(())
        }
        Err(e) => Err(e.0),
    }
}

fn state<'a>(net: &'a Net) -> &'a Json {
    net.chain.get("state").unwrap()
}

fn balance(net: &Net, addr: &str) -> i128 {
    state(net).get("balances").and_then(|b| b.get(addr)).and_then(|v| v.as_int()).unwrap_or(0)
}

fn tx_v2(wallet: &Json, recipient: &str, amount: i128, nonce: i128, kind: &str, policy: Json, carry: bool) -> Json {
    core::create_signed_tx_v2(wallet, recipient, amount, nonce, kind, policy, None, None, carry).unwrap()
}

#[test]
fn fixed_vector_and_cross_implementation_signatures() {
    // Public key + address derivation match the Python implementation.
    let derived_pub = hex::encode(crypto::ecdsa_public_key(&hex::decode(TEST_PRIV).unwrap()).unwrap());
    assert_eq!(derived_pub, TEST_PUB);
    assert_eq!(crypto::address(crypto::ECDSA, TEST_PUB).unwrap(), TEST_ADDR);
    // Rust signing is deterministic (RFC 6979) and reproduces the vector.
    assert_eq!(crypto::sign(crypto::ECDSA, TEST_PRIV, VECTOR_MSG).unwrap(), RUST_SIG);
    // Both implementations verify each other's signatures.
    assert!(crypto::verify(crypto::ECDSA, TEST_PUB, VECTOR_MSG, RUST_SIG));
    assert!(crypto::verify(crypto::ECDSA, TEST_PUB, VECTOR_MSG, PY_SIG));
    // Wrong message / wrong key fail.
    assert!(!crypto::verify(crypto::ECDSA, TEST_PUB, b"other", RUST_SIG));
    let other = ecdsa_wallet(&hex::encode([7u8; 32]));
    assert!(!crypto::verify(crypto::ECDSA, &s(&other, "public_key"), VECTOR_MSG, RUST_SIG));
    // The high-s malleable twin is rejected.
    let mut raw = hex::decode(RUST_SIG).unwrap();
    let n: [u8; 32] = [
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFE, 0xBA, 0xAE, 0xDC, 0xE6, 0xAF, 0x48, 0xA0, 0x3B, 0xBF, 0xD2, 0x5E, 0x8C, 0xD0, 0x36,
        0x41, 0x41,
    ];
    let mut s_val = [0u8; 32];
    s_val.copy_from_slice(&raw[32..]);
    // s' = n - s (big-number subtraction on byte arrays).
    let mut borrow = 0i16;
    for i in (0..32).rev() {
        let d = n[i] as i16 - s_val[i] as i16 - borrow;
        if d < 0 {
            raw[32 + i] = (d + 256) as u8;
            borrow = 1;
        } else {
            raw[32 + i] = d as u8;
            borrow = 0;
        }
    }
    assert!(!crypto::verify(crypto::ECDSA, TEST_PUB, VECTOR_MSG, &hex::encode(&raw)));
    // Only the compressed form is a valid public key encoding.
    let mut uncompressed = vec![0x04u8];
    uncompressed.extend_from_slice(&hex::decode(&TEST_PUB[2..]).unwrap());
    uncompressed.extend_from_slice(&[9u8; 32]);
    assert_eq!(uncompressed.len(), 65);
    assert!(crypto::address(crypto::ECDSA, &hex::encode(&uncompressed)).is_err());
    assert!(!crypto::verify(crypto::ECDSA, &hex::encode(&uncompressed), VECTOR_MSG, RUST_SIG));
    // Scheme separation: the same 32 secret bytes under another scheme
    // derive a different address (the tag is in the preimage).
    let ed = ed_wallet(0x3b);
    assert_ne!(s(&ed, "address"), TEST_ADDR);
}

#[test]
fn flag_off_genesis_is_byte_identical_and_unknown_mode_fails_closed() {
    let addr = s(&ed_wallet(9), "address");
    for tx_format in [None, Some("slim-v2")] {
        let a = make_genesis(&addr, &validators(), 1_000_000, None, tx_format).unwrap();
        let b = make_genesis_ext(&addr, &validators(), 1_000_000, None, tx_format, None, None, None).unwrap();
        assert_eq!(a.canonical(), b.canonical());
        assert!(a.get("genesis").unwrap().get("ecdsa_mode").is_none());
        assert!(a.get("state").unwrap().get("ecdsa_mode").is_none());
        let c = make_genesis_ext(&addr, &validators(), 1_000_000, None, tx_format, None, None, Some(ECDSA_MODE_V1)).unwrap();
        assert_eq!(c.get("genesis").unwrap().get("ecdsa_mode").and_then(|v| v.as_str()), Some(ECDSA_MODE_V1));
        assert_eq!(c.get("state").unwrap().get("ecdsa_mode").and_then(|v| v.as_str()), Some(ECDSA_MODE_V1));
        // A flagged chain replays through the verify_chain rebuild path.
        let mut flagged = c;
        let mut origin = BTreeMap::new();
        origin.insert("initial_address".into(), Json::Str(addr.clone()));
        origin.insert("supply".into(), Json::Int(1_000_000));
        flagged.as_map_mut().unwrap().insert("origin".into(), Json::Object(origin));
        core::verify_chain(&flagged).unwrap();
    }
    let err = make_genesis_ext(&addr, &validators(), 1_000_000, None, None, None, None, Some("ecdsa-x"))
        .unwrap_err();
    assert_eq!(err.0, "unknown ecdsa mode");
}

#[test]
fn flag_off_rejects_ecdsa_transactions_like_before() {
    // v2 (resident format): the carried-key head rejects with the
    // pre-scheme error.
    let mut net = new_net(false);
    let ec = ecdsa_wallet(TEST_PRIV);
    let fund = tx_v2(&net.faucet.clone(), TEST_ADDR, 10_000, 1, "transfer", Json::obj(), true);
    apply(&mut net, &fund).unwrap();
    let tx = tx_v2(&ec, &s(&ed_wallet(3), "address"), 100, 1, "transfer", Json::obj(), true);
    assert_eq!(apply(&mut net, &tx).unwrap_err(), "invalid sender/public key");
    assert_eq!(balance(&net, TEST_ADDR), 10_000);
    assert!(state(&net).get("keys").and_then(|k| k.get(TEST_ADDR)).is_none());

    // v1 format: same rejection through the v1 head.
    let faucet = ed_wallet(9);
    let mut chain = make_genesis_ext(&s(&faucet, "address"), &validators(), 1_000_000, None, None, None, None, None).unwrap();
    let fund = core::create_signed_tx(&faucet, TEST_ADDR, 10_000, 1, "transfer", Json::obj(), None, None).unwrap();
    let mut st = chain.get("state").unwrap().clone();
    core::apply_tx(&mut st, &fund, 1, None).unwrap();
    chain.as_map_mut().unwrap().insert("state".into(), st);
    let mut net1 = Net { chain, faucet };
    let tx1 = core::create_signed_tx(&ec, &s(&ed_wallet(3), "address"), 100, 1, "transfer", Json::obj(), None, None).unwrap();
    assert_eq!(apply(&mut net1, &tx1).unwrap_err(), "invalid sender/public key");
}

#[test]
fn flag_on_v1_chain_admits_ecdsa_transfer() {
    // The flag does not require slim-v2 (forte_resources precedent).
    let faucet = ed_wallet(9);
    let chain = make_genesis_ext(&s(&faucet, "address"), &validators(), 1_000_000, None, None, None, None, Some(ECDSA_MODE_V1)).unwrap();
    let mut net = Net { chain, faucet };
    let ec = ecdsa_wallet(TEST_PRIV);
    let fund = core::create_signed_tx(&net.faucet.clone(), TEST_ADDR, 10_000, 1, "transfer", Json::obj(), None, None).unwrap();
    apply(&mut net, &fund).unwrap();
    let tx = core::create_signed_tx(&ec, &s(&ed_wallet(3), "address"), 100, 1, "transfer", Json::obj(), None, None).unwrap();
    apply(&mut net, &tx).unwrap();
    assert_eq!(balance(&net, TEST_ADDR), 10_000 - 100 - 1);
}

#[test]
fn flag_on_register_transfer_stake_and_amm() {
    let mut net = new_net(true);
    let ec = ecdsa_wallet(TEST_PRIV);
    let dst = s(&ed_wallet(3), "address");
    let fund = tx_v2(&net.faucet.clone(), TEST_ADDR, 10_000, 1, "transfer", Json::obj(), true);
    apply(&mut net, &fund).unwrap();

    // First ECDSA tx carries the key and registers it.
    let tx = tx_v2(&ec, &dst, 100, 1, "transfer", Json::obj(), true);
    apply(&mut net, &tx).unwrap();
    let entry = state(&net).get("keys").and_then(|k| k.get(TEST_ADDR)).unwrap();
    assert_eq!(entry.get("algorithm").and_then(|v| v.as_str()), Some(crypto::ECDSA));
    assert_eq!(entry.get("public_key").and_then(|v| v.as_str()), Some(TEST_PUB));
    assert_eq!(balance(&net, TEST_ADDR), 10_000 - 100 - 1);

    // Later txs resolve through the registry (no key carried).
    let tx = tx_v2(&ec, &dst, 50, 2, "transfer", Json::obj(), false);
    apply(&mut net, &tx).unwrap();
    assert_eq!(balance(&net, TEST_ADDR), 10_000 - 150 - 2);

    // Staking: stake, unstake, withdraw after the unbonding period.
    let tx = tx_v2(&ec, TEST_ADDR, 1_000, 3, "stake", Json::obj(), false);
    apply(&mut net, &tx).unwrap();
    assert_eq!(
        state(&net).get("stakes").and_then(|m| m.get(TEST_ADDR)).and_then(|v| v.as_int()),
        Some(1_000)
    );
    let tx = tx_v2(&ec, TEST_ADDR, 400, 4, "unstake", Json::obj(), false);
    apply(&mut net, &tx).unwrap();
    let tx = tx_v2(&ec, TEST_ADDR, 0, 5, "withdraw_stake", Json::obj(), false);
    apply_h(&mut net, &tx, 20).unwrap();
    assert_eq!(
        state(&net).get("stakes").and_then(|m| m.get(TEST_ADDR)).and_then(|v| v.as_int()),
        Some(600)
    );

    // AMM path: fund the EVM side (WFYX), open a FYX/WFYX pool and
    // add liquidity — all signed by the ECDSA account.
    let mut p = BTreeMap::new();
    p.insert("evm_address".into(), Json::Str(EVM_ADDR.to_string()));
    let tx = tx_v2(&ec, TEST_ADDR, 3_000, 6, "evm_fund", Json::Object(p), false);
    apply(&mut net, &tx).unwrap();
    let mut p = BTreeMap::new();
    p.insert("asset_a".into(), Json::Str("FYX".to_string()));
    p.insert("asset_b".into(), Json::Str("WFYX".to_string()));
    let tx = tx_v2(&ec, TEST_ADDR, 0, 7, "amm_create_pool", Json::Object(p), false);
    apply(&mut net, &tx).unwrap();
    let pools = state(&net).get("amm_pools").unwrap();
    let pid = pools.keys().unwrap().into_iter().next().unwrap();
    let mut p = BTreeMap::new();
    p.insert("pool_id".into(), Json::Str(pid.clone()));
    p.insert("amount_b".into(), Json::Int(2_000));
    p.insert("min_shares".into(), Json::Int(0));
    p.insert("evm_address".into(), Json::Str(EVM_ADDR.to_string()));
    let tx = tx_v2(&ec, TEST_ADDR, 2_000, 8, "amm_add_liquidity", Json::Object(p), false);
    apply(&mut net, &tx).unwrap();
    let shares = state(&net)
        .get("amm_pools")
        .and_then(|pools| pools.get(&pid))
        .and_then(|pool| pool.get("shares"))
        .and_then(|sh| sh.get(TEST_ADDR))
        .and_then(|v| v.as_int())
        .unwrap_or(0);
    assert!(shares > 0, "ECDSA account holds LP shares");
}

#[test]
fn cross_scheme_binding_is_enforced() {
    let mut net = new_net(true);
    let ec = ecdsa_wallet(TEST_PRIV);
    let other_ec = ecdsa_wallet(&hex::encode([7u8; 32]));
    let fund = tx_v2(&net.faucet.clone(), TEST_ADDR, 10_000, 1, "transfer", Json::obj(), true);
    apply(&mut net, &fund).unwrap();
    let tx = tx_v2(&ec, &s(&ed_wallet(3), "address"), 100, 1, "transfer", Json::obj(), true);
    apply(&mut net, &tx).unwrap();

    // A different ECDSA key cannot operate the registered account
    // (registry resolution + signature check, no recovery fallback).
    let tx = tx_v2(&other_ec, &s(&ed_wallet(3), "address"), 10, 2, "transfer", Json::obj(), false);
    // create_signed_tx_v2 signs as other_ec but the sender is its own
    // address; retarget the sender to the victim account.
    let mut forged = tx.as_map().unwrap().clone();
    forged.insert("sender".into(), Json::Str(TEST_ADDR.to_string()));
    let tx = Json::Object(forged);
    assert_eq!(apply(&mut net, &tx).unwrap_err(), "invalid signature");

    // An Ed25519 key cannot operate the ECDSA account: the derived
    // address of the carried key is a different account.
    let tx = tx_v2(&ed_wallet(5), &s(&ed_wallet(3), "address"), 10, 2, "transfer", Json::obj(), true);
    let mut forged = tx.as_map().unwrap().clone();
    forged.insert("sender".into(), Json::Str(TEST_ADDR.to_string()));
    let tx = Json::Object(forged);
    assert_eq!(apply(&mut net, &tx).unwrap_err(), "public key does not own sender address");

    // An ECDSA auth cannot operate an Ed25519-registered account
    // (registry algorithm binding).
    let tx = tx_v2(&ec, &s(&ed_wallet(3), "address"), 10, 2, "transfer", Json::obj(), false);
    let mut forged = tx.as_map().unwrap().clone();
    forged.insert("sender".into(), Json::Str(s(&net.faucet, "address")));
    let tx = Json::Object(forged);
    assert_eq!(apply(&mut net, &tx).unwrap_err(), "algorithm does not match registered key");

    // Relabelling a valid ECDSA auth as another scheme fails: the
    // 33-byte key is not a valid Ed25519 key, so resolution dies at
    // the same point as any malformed key.
    let tx = tx_v2(&ec, &s(&ed_wallet(3), "address"), 10, 2, "transfer", Json::obj(), true);
    let mut forged = tx.as_map().unwrap().clone();
    let mut auth = forged.get("auth").unwrap().as_map().unwrap().clone();
    auth.insert("algorithm".into(), Json::Str(crypto::DEMO.to_string()));
    forged.insert("auth".into(), Json::Object(auth));
    let tx = Json::Object(forged);
    assert_eq!(apply(&mut net, &tx).unwrap_err(), "invalid sender/public key");
}

#[test]
fn domain_separation_and_high_s_fail_at_apply() {
    let mut net = new_net(true);
    let ec = ecdsa_wallet(TEST_PRIV);
    let fund = tx_v2(&net.faucet.clone(), TEST_ADDR, 10_000, 1, "transfer", Json::obj(), true);
    apply(&mut net, &fund).unwrap();

    // A signature over the bare payload (no FORTYX domain prefix)
    // does not verify as a native tx signature: native signatures
    // cannot be replayed from, or into, foreign signing contexts
    // (an EVM signature is over a keccak RLP preimage, which the
    // native path never produces or accepts).
    let mut unsigned = BTreeMap::new();
    unsigned.insert("chain_id".into(), Json::Str(core::CHAIN_ID.to_string()));
    unsigned.insert("kind".into(), Json::Str("transfer".to_string()));
    unsigned.insert("sender".into(), Json::Str(TEST_ADDR.to_string()));
    unsigned.insert("recipient".into(), Json::Str(s(&ed_wallet(3), "address")));
    unsigned.insert("amount".into(), Json::Int(10));
    unsigned.insert("nonce".into(), Json::Int(1));
    unsigned.insert("fee".into(), Json::Int(1));
    unsigned.insert("policy".into(), Json::obj());
    let payload = Json::Object(unsigned.clone()).canonical();
    let bare_sig = crypto::sign(crypto::ECDSA, TEST_PRIV, &payload).unwrap();
    let mut auth = BTreeMap::new();
    auth.insert("algorithm".into(), Json::Str(crypto::ECDSA.to_string()));
    auth.insert("public_key".into(), Json::Str(TEST_PUB.to_string()));
    auth.insert("signature".into(), Json::Str(bare_sig));
    unsigned.insert("auth".into(), Json::Object(auth));
    let tx = Json::Object(unsigned);
    assert_eq!(apply(&mut net, &tx).unwrap_err(), "invalid signature");

    // The high-s twin of a valid native signature is rejected.
    let tx = tx_v2(&ec, &s(&ed_wallet(3), "address"), 10, 1, "transfer", Json::obj(), true);
    let mut forged = tx.as_map().unwrap().clone();
    let mut auth = forged.get("auth").unwrap().as_map().unwrap().clone();
    let sig = auth.get("signature").unwrap().as_str().unwrap().to_string();
    let mut raw = hex::decode(&sig).unwrap();
    let n: [u8; 32] = [
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFE, 0xBA, 0xAE, 0xDC, 0xE6, 0xAF, 0x48, 0xA0, 0x3B, 0xBF, 0xD2, 0x5E, 0x8C, 0xD0, 0x36,
        0x41, 0x41,
    ];
    let mut borrow = 0i16;
    for i in (0..32).rev() {
        let d = n[i] as i16 - raw[32 + i] as i16 - borrow;
        if d < 0 {
            raw[32 + i] = (d + 256) as u8;
            borrow = 1;
        } else {
            raw[32 + i] = d as u8;
            borrow = 0;
        }
    }
    auth.insert("signature".into(), Json::Str(hex::encode(&raw)));
    forged.insert("auth".into(), Json::Object(auth));
    let tx = Json::Object(forged);
    assert_eq!(apply(&mut net, &tx).unwrap_err(), "invalid signature");
    assert_eq!(balance(&net, TEST_ADDR), 10_000);
}
