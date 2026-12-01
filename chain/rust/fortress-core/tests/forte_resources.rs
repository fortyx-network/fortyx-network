//! Stage 4 production gate: FORTE resource sends behind the genesis
//! flag `forte_resources` ("send-resource-v1"), mirroring the v1.8.0
//! evm_mode genesis tests in evm_v180.rs. Flagless geneses keep the
//! v1.8.2 deploy rule and fault SEND_RESOURCE as an unsupported opcode;
//! flagged geneses admit signed `asset_policy` deployments and settle.
//!
//! The two programs are the Stage 4 fixtures from
//! scripts/check_forte_send_resource.py, compiled with the FORTE SDK:
//! Source holds 10 units of a resource and `pay` sends some to
//! Receiver's `vault` (the receiver address fort1222… is compiled in).
use fortress_core::contract;
use fortress_core::core::{self, make_genesis, make_genesis_ext, FORTE_RESOURCES_V1};
use fortress_core::crypto;
use fortress_core::forte;
use fortress_core::json::Json;
use std::collections::BTreeMap;

const SOURCE_PROGRAM: &str = r#"{"version": 3, "name": "Source", "state": {"vault": {"type": "resource", "initial": 10}}, "events": {"Sent": [["amount", "u64"]]}, "invariants": [], "functions": {"pay": {"visibility": "owner", "params": {"amount": "u64"}, "code": [["LOAD_ARG", "amount"], ["SEND_RESOURCE", "vault", "fort12222222222222222222222222222222222222222", "vault"], ["LOAD_ARG", "amount"], ["EMIT", "Sent", 1], ["LOAD_RESOURCE_BALANCE", "vault"], ["RETURN"]], "return_type": "u64", "mode": "write", "effects": {"reads": ["vault"], "writes": ["@external:fort12222222222222222222222222222222222222222", "vault"], "events": ["Sent"]}}}, "code_hash": "12629acf3705763055e7f6319436919ff0366ea1f45588beaf18747056d52a77"}"#;

const RECEIVER_PROGRAM: &str = r#"{"version": 2, "name": "Receiver", "state": {"vault": {"type": "resource", "initial": 0}}, "events": {}, "invariants": [[["LOAD_RESOURCE_BALANCE", "vault"], ["PUSH_UINT", 10], ["LE"], ["REQUIRE"]]], "functions": {"confirm": {"visibility": "public", "params": {"expected": "u64"}, "code": [["LOAD_RESOURCE_BALANCE", "vault"], ["LOAD_ARG", "expected"], ["EQ"], ["REQUIRE"]], "return_type": null, "mode": "write", "effects": {"reads": ["vault"], "writes": [], "events": []}}}, "code_hash": "4caec73eaa62be3c935781aefaadd9c87f2c3d29bd427943c4e43e0a33fb9d8e"}"#;

const SRC: &str = "fort11111111111111111111111111111111111111111";
const DST: &str = "fort12222222222222222222222222222222222222222";
const OWNER: &str = "fort13333333333333333333333333333333333333333";
const OTHER: &str = "fort14444444444444444444444444444444444444444";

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

fn validators() -> Vec<Json> {
    (0..4).map(|i| identity(&ed_wallet(40 + i))).collect()
}

fn program(text: &str) -> Json {
    Json::parse(text).unwrap()
}

fn asset_policy() -> Json {
    let mut p = BTreeMap::new();
    p.insert("asset".into(), Json::Str("Gold".to_string()));
    p.insert("accept_from".into(), Json::List(Vec::new()));
    Json::Object(p)
}

struct Net {
    chain: Json,
    faucet: Json,
}

fn new_net(flag: bool) -> Net {
    let faucet = ed_wallet(9);
    let chain = make_genesis_ext(
        &s(&faucet, "address"),
        &validators(),
        1_000_000,
        None,
        None,
        None,
        if flag { Some(FORTE_RESOURCES_V1) } else { None }, None
    )
    .unwrap();
    Net { chain, faucet }
}

fn deploy(net: &Net, prog: Json, policy: Option<Json>, nonce: i128) -> Json {
    let mut p = BTreeMap::new();
    p.insert("program".into(), prog);
    if let Some(policy) = policy {
        p.insert("asset_policy".into(), policy);
    }
    core::create_signed_tx(
        &net.faucet,
        &s(&net.faucet, "address"),
        0,
        nonce,
        "deploy_contract",
        Json::Object(p),
        None,
        None,
    )
    .unwrap()
}

fn apply(net: &mut Net, tx: &Json) -> Result<(), String> {
    let mut state = net.chain.get("state").unwrap().clone();
    match core::apply_tx(&mut state, tx, 1, None) {
        Ok(()) => {
            net.chain.as_map_mut().unwrap().insert("state".into(), state);
            Ok(())
        }
        Err(e) => Err(e.0),
    }
}

fn contract_record<'a>(net: &'a Net, nonce: i128) -> &'a Json {
    let addr = forte::derived_address(&s(&net.faucet, "address"), nonce).unwrap();
    net.chain
        .get("state")
        .unwrap()
        .get("contracts")
        .unwrap()
        .get(&addr)
        .unwrap()
}

#[test]
fn flag_off_genesis_is_byte_identical_and_flag_on_marks_both() {
    let validators = validators();
    let addr = s(&ed_wallet(9), "address");
    for tx_format in [None, Some("slim-v2")] {
        let a = make_genesis(&addr, &validators, 1_000_000, None, tx_format).unwrap();
        let b = make_genesis_ext(&addr, &validators, 1_000_000, None, tx_format, None, None, None).unwrap();
        assert_eq!(a.canonical(), b.canonical());
        assert!(a.get("genesis").unwrap().get("forte_resources").is_none());
        assert!(a.get("state").unwrap().get("forte_resources").is_none());
        // The flag does NOT require slim-v2 (the isolated genesis has
        // no tx_format): it must work on a plain v1 genesis too.
        let c = make_genesis_ext(
            &addr,
            &validators,
            1_000_000,
            None,
            tx_format,
            None,
            Some(FORTE_RESOURCES_V1), None
        )
        .unwrap();
        assert_eq!(
            c.get("genesis").unwrap().get("forte_resources").and_then(|v| v.as_str()),
            Some(FORTE_RESOURCES_V1)
        );
        assert_eq!(
            c.get("state").unwrap().get("forte_resources").and_then(|v| v.as_str()),
            Some(FORTE_RESOURCES_V1)
        );
        // A flagged chain replays through the verify_chain rebuild path.
        let mut flagged = c;
        let mut origin = BTreeMap::new();
        origin.insert("initial_address".into(), Json::Str(addr.clone()));
        origin.insert("supply".into(), Json::Int(1_000_000));
        flagged.as_map_mut().unwrap().insert("origin".into(), Json::Object(origin));
        core::verify_chain(&flagged).unwrap();
    }
    // Unknown flag value fails closed at genesis construction.
    let err = make_genesis_ext(&addr, &validators, 1_000_000, None, None, None, Some("send-resource-v9"), None)
        .unwrap_err();
    assert_eq!(err.0, "unknown forte resources mode");
}

#[test]
fn unknown_flag_value_in_state_fails_closed() {
    let mut net = new_net(false);
    net.chain
        .as_map_mut()
        .unwrap()
        .get_mut("state")
        .unwrap()
        .as_map_mut()
        .unwrap()
        .insert("forte_resources".into(), Json::Str("bogus-v9".to_string()));
    let bob = ed_wallet(10);
    let tx = core::create_signed_tx(&net.faucet, &s(&bob, "address"), 10, 1, "transfer", Json::obj(), None, None)
        .unwrap();
    let err = apply(&mut net, &tx).unwrap_err();
    assert_eq!(err, "unknown forte resources mode");
}

#[test]
fn asset_policy_deploy_rejected_flagless_accepted_flagged() {
    // Flagless: the v1.8.2 payload rule (exactly ["program"]) rejects
    // the extra asset_policy member.
    let mut net = new_net(false);
    let tx = deploy(&net, program(SOURCE_PROGRAM), Some(asset_policy()), 1);
    let err = apply(&mut net, &tx).unwrap_err();
    assert!(err.contains("invalid FORTE deployment payload"), "{err}");

    // Flagged: the same deploy is accepted and the authenticated policy
    // is recorded on the contract record.
    let mut net = new_net(true);
    let tx = deploy(&net, program(SOURCE_PROGRAM), Some(asset_policy()), 1);
    apply(&mut net, &tx).unwrap();
    let record = contract_record(&net, 1);
    assert_eq!(
        record.get("asset_policy").unwrap().get("asset").and_then(|v| v.as_str()),
        Some("Gold")
    );
    assert_eq!(record.get("storage").unwrap().get("vault"), Some(&Json::Int(10)));
}

#[test]
fn send_program_without_policy_rejected_on_flagged_genesis() {
    let mut net = new_net(true);
    let tx = deploy(&net, program(SOURCE_PROGRAM), None, 1);
    let err = apply(&mut net, &tx).unwrap_err();
    assert!(
        err.contains("resource send contract requires a signed asset policy"),
        "{err}"
    );
}

#[test]
fn send_program_deploys_plain_on_flagless_genesis() {
    // v1.8.2 behaviour: no asset_policy logic runs at deploy time; the
    // send only faults if the program is ever called.
    let mut net = new_net(false);
    let tx = deploy(&net, program(SOURCE_PROGRAM), None, 1);
    apply(&mut net, &tx).unwrap();
    let record = contract_record(&net, 1);
    assert!(record.get("asset_policy").is_none());
}

#[test]
fn engine_send_resource_faults_when_disabled_and_settles_when_enabled() {
    let record = |prog: &str, vault: i128, owner: &str, policy: Option<Json>| {
        let mut r = BTreeMap::new();
        r.insert("program".into(), program(prog));
        r.insert("owner".into(), Json::Str(owner.to_string()));
        let mut storage = BTreeMap::new();
        storage.insert("vault".into(), Json::Int(vault));
        r.insert("storage".into(), Json::Object(storage));
        if let Some(policy) = policy {
            r.insert("asset_policy".into(), policy);
        }
        Json::Object(r)
    };
    let policy = |accept_from: Vec<Json>| {
        let mut p = BTreeMap::new();
        p.insert("asset".into(), Json::Str("Gold".to_string()));
        p.insert("accept_from".into(), Json::List(accept_from));
        Json::Object(p)
    };
    let mut contracts = BTreeMap::new();
    contracts.insert(
        SRC.to_string(),
        record(SOURCE_PROGRAM, 10, OWNER, Some(policy(Vec::new()))),
    );
    contracts.insert(
        DST.to_string(),
        record(
            RECEIVER_PROGRAM,
            0,
            OTHER,
            Some(policy(vec![Json::Str(SRC.to_string())])),
        ),
    );
    let contracts = Json::Object(contracts);
    let mut args = BTreeMap::new();
    args.insert("amount".into(), Json::Int(3));
    let args = Json::Object(args);
    let gas = Json::Int(200);

    // Disabled: the SEND_RESOURCE instruction faults exactly like an
    // unknown opcode did before Stage 3.
    let err = contract::execute_atomic_call(&contracts, SRC, "pay", &args, OWNER, 1, &gas, false)
        .unwrap_err();
    assert!(err.0.contains("unsupported opcode: SEND_RESOURCE"), "{}", err.0);

    // Enabled: the send settles atomically (10 -> 7, 0 -> 3).
    let (after, _used, returned, events) =
        contract::execute_atomic_call(&contracts, SRC, "pay", &args, OWNER, 1, &gas, true).unwrap();
    assert_eq!(
        after.get(SRC).unwrap().get("storage").unwrap().get("vault"),
        Some(&Json::Int(7))
    );
    assert_eq!(
        after.get(DST).unwrap().get("storage").unwrap().get("vault"),
        Some(&Json::Int(3))
    );
    assert_eq!(returned, Json::Int(7));
    assert_eq!(events.len(), 1);
}
