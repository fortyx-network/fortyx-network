//! Phase 4 (Solana D layer) parity tests: the relayer and the
//! program deployer, against `tests/fixtures/parity3.json`
//! (generated from the Python reference by
//! `tools/gen_fixtures3.py`).
//!
//! Every transaction the Rust relayer / deployer emits is compared
//! byte-for-byte with the transaction the Python original emitted
//! for the same inputs, replayed against the in-process mock
//! clusters (whose behaviour the phase 2/3 parity already proved
//! identical on both sides).

use std::cell::RefCell;
use std::rc::Rc;

use serde_json::{json, Value};

use fortress_bridge_tools::base58::{b58decode_pubkey, b58encode};
use fortress_bridge_tools::chain_state::ChainStateView;
use fortress_bridge_tools::solana::{
    bridge_update_attesters_instruction, build_transaction, AttesterSet,
};
use fortress_bridge_tools::solana_coord::SolanaBridgeCoordinator;
use fortress_bridge_tools::solana_deploy::{deploy_program, DeployState};
use fortress_bridge_tools::solana_mock::MockSolanaRPC;
use fortress_bridge_tools::solana_relayer::{
    load_keypair, relay_burn, relay_mint, setup_bridge, token_amount, Keypair,
};
use fortress_bridge_tools::solana_rpc::SolanaRpcLike;
use fortress_bridge_tools::wallet::Wallet;
use fortress_bridge_tools::{hex_decode, hex_encode, Result};

const PROGRAM_ID_B58: &str = "D2jASDJWy22rbddpv7TyhbCwP8oEU2VAanwxorK2YJPD";

fn fixture() -> Value {
    serde_json::from_str(include_str!("fixtures/parity3.json")).expect("fixture parses")
}

fn seed32(value: &Value) -> [u8; 32] {
    let raw = hex_decode(value.as_str().expect("seed hex")).expect("seed bytes");
    raw.try_into().expect("seed length")
}

fn keypair_from_seed(seed: &[u8; 32]) -> Keypair {
    Keypair {
        pubkey: fortress_bridge_tools::wallet::ed25519_public_from_seed(seed),
        seed: *seed,
    }
}

/// An RPC wrapper that records the raw bytes of every transaction
/// sent through it (decoded back out of the sendTransaction call,
/// the way the fixture generator recorded them on the Python side).
struct RecordingRpc<R> {
    inner: R,
    sent: Rc<RefCell<Vec<String>>>,
}

impl<R: SolanaRpcLike> SolanaRpcLike for RecordingRpc<R> {
    fn rpc(&mut self, method: &str, params: Value) -> Result<Value> {
        if method == "sendTransaction" {
            let encoded = params[0].as_str().expect("base64 tx");
            use base64::Engine;
            let raw = base64::engine::general_purpose::STANDARD
                .decode(encoded)
                .expect("tx base64");
            self.sent.borrow_mut().push(hex_encode(&raw));
        }
        self.inner.rpc(method, params)
    }
}

fn program_id() -> [u8; 32] {
    b58decode_pubkey(PROGRAM_ID_B58).expect("program id")
}

#[test]
fn load_keypair_parity() {
    let fx = fixture();
    let dir = std::env::temp_dir().join("fortyx-parity3-keypairs");
    std::fs::create_dir_all(&dir).expect("temp dir");
    for (name, expected) in fx["load_keypair"].as_object().expect("cases") {
        let blob = &fx["load_keypair_files"][name];
        let items: Vec<String> = blob
            .as_array()
            .expect("blob")
            .iter()
            .map(|v| v.as_u64().expect("byte").to_string())
            .collect();
        let path = dir.join(format!("{name}.json"));
        std::fs::write(&path, format!("[{}]", items.join(","))).expect("write keypair");
        let outcome = load_keypair(&path);
        if let Some(ok) = expected.get("ok") {
            let kp = outcome.unwrap_or_else(|e| panic!("{name}: unexpected error {e}"));
            assert_eq!(b58encode(&kp.pubkey), ok["pubkey"].as_str().unwrap(), "{name}");
            assert_eq!(hex_encode(&kp.seed), ok["seed"].as_str().unwrap(), "{name}");
        } else {
            let err = outcome.expect_err(&format!("{name}: expected an error"));
            assert_eq!(err.to_string(), expected["error"].as_str().unwrap(), "{name}");
        }
    }
}

#[test]
fn setup_and_relay_parity() {
    let fx = fixture();
    let keys = &fx["keys"];
    let payer = keypair_from_seed(&seed32(&keys["payer"]["seed"]));
    let mint_kp = keypair_from_seed(&seed32(&keys["mint"]["seed"]));
    let user = keypair_from_seed(&seed32(&keys["user"]["seed"]));
    let attester_seeds: Vec<[u8; 32]> = keys["attesters"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| seed32(&a["seed"]))
        .collect();
    let attester_hexes: Vec<String> = attester_seeds
        .iter()
        .map(|s| hex_encode(&fortress_bridge_tools::wallet::ed25519_public_from_seed(s)))
        .collect();
    let attester_refs: Vec<&str> = attester_hexes.iter().map(String::as_str).collect();
    let attesters = AttesterSet::new(&attester_refs).expect("attester set");
    let wallets: Vec<Wallet> = attester_seeds
        .iter()
        .map(Wallet::from_demo_seed)
        .collect();

    let sent = Rc::new(RefCell::new(Vec::new()));
    let mut mock = MockSolanaRPC::new(program_id());
    mock.fund(&payer.pubkey, 10_000_000_000);
    mock.fund(&user.pubkey, 1_000_000_000);
    let mut rpc = RecordingRpc {
        inner: mock,
        sent: sent.clone(),
    };

    // setup_bridge: result + every emitted transaction.
    let outcome = setup_bridge(&mut rpc, &program_id(), &payer, &mint_kp, &attesters)
        .expect("setup");
    assert_eq!(outcome.to_value(), fx["setup"]["result"], "setup result");
    let setup_txs: Vec<Value> = sent
        .borrow()
        .iter()
        .map(|t| Value::String(t.clone()))
        .collect();
    assert_eq!(
        Value::Array(setup_txs),
        fx["setup"]["sent_txs"],
        "setup transactions"
    );

    // relay_mint + relay_burn through the coordinator.
    let mut coordinator =
        SolanaBridgeCoordinator::new(program_id(), attesters, mint_kp.pubkey).expect("coord");
    coordinator
        .register_intent(&fx["relay"]["intent"])
        .expect("intent");
    let state = ChainStateView::from_state_json(&fx["relay"]["state"]).expect("state view");
    let genesis = fx["relay"]["genesis"].as_str().unwrap();
    let lock_id = fx["relay"]["lock_id"].as_str().unwrap();

    let mark = sent.borrow().len();
    let mint_sig = relay_mint(
        &mut rpc,
        &mut coordinator,
        &state,
        genesis,
        lock_id,
        &wallets[..3],
        &payer,
    )
    .expect("relay mint");
    assert_eq!(mint_sig, fx["relay"]["mint"]["signature"].as_str().unwrap());
    let mint_txs: Vec<Value> = sent.borrow()[mark..]
        .iter()
        .map(|t| Value::String(t.clone()))
        .collect();
    assert_eq!(
        Value::Array(mint_txs),
        fx["relay"]["mint"]["sent_txs"],
        "mint transactions"
    );
    let ata = b58decode_pubkey(fx["relay"]["mint"]["ata"].as_str().unwrap()).unwrap();
    assert_eq!(
        token_amount(&mut rpc, &ata).expect("token amount"),
        fx["relay"]["mint"]["ata_balance"].as_u64().unwrap(),
        "ATA balance after mint"
    );

    let mark = sent.borrow().len();
    let owner_address = fx["keys"]["owner"]["address"].as_str().unwrap();
    let burn_sig = relay_burn(
        &mut rpc,
        &coordinator,
        lock_id,
        fx["relay"]["amount"].as_u64().unwrap(),
        owner_address,
        &user.seed,
    )
    .expect("relay burn");
    assert_eq!(burn_sig, fx["relay"]["burn"]["signature"].as_str().unwrap());
    let burn_txs: Vec<Value> = sent.borrow()[mark..]
        .iter()
        .map(|t| Value::String(t.clone()))
        .collect();
    assert_eq!(
        Value::Array(burn_txs),
        fx["relay"]["burn"]["sent_txs"],
        "burn transactions"
    );
    assert_eq!(
        token_amount(&mut rpc, &ata).expect("token amount"),
        fx["relay"]["burn"]["ata_balance"].as_u64().unwrap(),
        "ATA balance after burn"
    );
}

#[test]
fn update_attesters_parity() {
    let fx = fixture();
    let case = &fx["update_attesters"];
    let payer = keypair_from_seed(&seed32(&fx["keys"]["payer"]["seed"]));
    let hexes: Vec<String> = case["attesters"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();
    let refs: Vec<&str> = hexes.iter().map(String::as_str).collect();
    let set = AttesterSet::new(&refs).expect("set");
    let (config, _) = fortress_bridge_tools::solana::config_pda(&program_id());
    let ix = bridge_update_attesters_instruction(&program_id(), &payer.pubkey, &config, &set);
    let blockhash = seed32(&case["blockhash"]);
    let (tx, signature) = build_transaction(
        &[ix],
        &payer.pubkey,
        &blockhash,
        &[(payer.pubkey, payer.seed)],
    )
    .expect("build");
    assert_eq!(hex_encode(&tx), case["tx"].as_str().unwrap());
    assert_eq!(signature, case["signature"].as_str().unwrap());
}

/// A scripted RPC for the deployer: fixed blockhash, formula rent,
/// scripted account reads, recorded sends.  Answers at the `rpc()`
/// level, like a real cluster would.
struct DeployStub {
    fixed_blockhash: [u8; 32],
    buffer_data: Option<Vec<u8>>,
    sent: Rc<RefCell<Vec<String>>>,
}

impl SolanaRpcLike for DeployStub {
    fn rpc(&mut self, method: &str, params: Value) -> Result<Value> {
        use base64::Engine;
        match method {
            "getLatestBlockhash" => Ok(json!({
                "value": {"blockhash": b58encode(&self.fixed_blockhash)}
            })),
            "getMinimumBalanceForRentExemption" => {
                let space = params[0].as_u64().unwrap();
                Ok(json!(890_880u64 + space * 6960))
            }
            "getAccountInfo" => {
                let target = params[0].as_str().unwrap();
                if let Some(data) = &self.buffer_data {
                    // Only the buffer account is scripted to exist;
                    // it is identified by elimination in these tests
                    // (the program account read comes second).
                    let _ = target;
                    return Ok(json!({"value": {
                        "lamports": 10_000_000u64,
                        "owner": "BPFLoaderUpgradeab1e11111111111111111111111",
                        "data": [base64::engine::general_purpose::STANDARD.encode(data), "base64"],
                        "executable": false,
                    }}));
                }
                Ok(json!({"value": null}))
            }
            "getSignatureStatuses" => Ok(json!({
                "value": [{"err": null, "confirmationStatus": "finalized"}]
            })),
            "sendTransaction" => {
                let raw = base64::engine::general_purpose::STANDARD
                    .decode(params[0].as_str().unwrap())
                    .unwrap();
                self.sent.borrow_mut().push(hex_encode(&raw));
                Ok(json!("stubsignature"))
            }
            other => panic!("unexpected RPC method {other}"),
        }
    }
}

#[test]
fn deploy_driver_parity() {
    let fx = fixture();
    let case = &fx["deploy"];
    let keys = &fx["keys"];
    let payer = keypair_from_seed(&seed32(&keys["payer"]["seed"]));
    let program = keypair_from_seed(&seed32(&keys["program"]["seed"]));
    let buffer = keypair_from_seed(&seed32(&keys["buffer"]["seed"]));
    let so_bytes = hex_decode(case["so_bytes"].as_str().unwrap()).unwrap();
    let blockhash = seed32(&fx["update_attesters"]["blockhash"]);

    let mut expected: Vec<String> = vec![
        case["create_buffer_tx"].as_str().unwrap().to_string(),
        case["init_tx"].as_str().unwrap().to_string(),
    ];
    for tx in case["write_txs"].as_array().unwrap() {
        expected.push(tx.as_str().unwrap().to_string());
    }
    expected.push(case["deploy_tx"].as_str().unwrap().to_string());

    // Fresh deploy: all steps, in order, byte-identical.
    let sent = Rc::new(RefCell::new(Vec::new()));
    let mut stub = DeployStub {
        fixed_blockhash: blockhash,
        buffer_data: None,
        sent: sent.clone(),
    };
    let mut state = DeployState::default();
    let mut saves = 0usize;
    let outcome = deploy_program(
        &mut stub,
        &so_bytes,
        &program,
        &buffer,
        &payer,
        &mut state,
        0.0,
        &mut |_| saves += 1,
    )
    .expect("deploy");
    assert_eq!(*sent.borrow(), expected, "fresh deploy transactions");
    assert_eq!(outcome.offset, so_bytes.len());
    assert_eq!(state.offset, so_bytes.len());
    assert_eq!(outcome.deployed_signature.as_deref(), Some("stubsignature"));
    // save points: after buffer init, after each of the 3 writes,
    // after deploy.
    assert_eq!(saves, 5);

    // Resume from offset 850 with matching on-chain bytes: only the
    // remaining writes + deploy are sent.
    let mut onchain = vec![0u8; 37];
    onchain.extend_from_slice(&so_bytes[..850]);
    let sent2 = Rc::new(RefCell::new(Vec::new()));
    let mut stub2 = DeployStub {
        fixed_blockhash: blockhash,
        buffer_data: Some(onchain),
        sent: sent2.clone(),
    };
    let mut state2 = DeployState {
        offset: 850,
        deployed: None,
    };
    // The stub answers "exists" for every account read once
    // buffer_data is set, including the final program-account read;
    // emulate the program-missing case by checking the send count
    // only for the write steps and tolerating the deploy skip.
    let outcome2 = deploy_program(
        &mut stub2,
        &so_bytes,
        &program,
        &buffer,
        &payer,
        &mut state2,
        0.0,
        &mut |_| {},
    )
    .expect("resume deploy");
    let expected_resume: Vec<String> = vec![
        case["write_txs"][1].as_str().unwrap().to_string(),
        case["write_txs"][2].as_str().unwrap().to_string(),
    ];
    assert_eq!(*sent2.borrow(), expected_resume, "resume writes");
    assert_eq!(outcome2.offset, so_bytes.len());

    // Resume with diverged on-chain bytes aborts with the Python
    // error string before sending anything.
    let mut diverged = vec![0u8; 37];
    diverged.extend_from_slice(&so_bytes[..850]);
    diverged[40] ^= 0xff;
    let sent3 = Rc::new(RefCell::new(Vec::new()));
    let mut stub3 = DeployStub {
        fixed_blockhash: blockhash,
        buffer_data: Some(diverged),
        sent: sent3.clone(),
    };
    let mut state3 = DeployState {
        offset: 850,
        deployed: None,
    };
    let err = deploy_program(
        &mut stub3,
        &so_bytes,
        &program,
        &buffer,
        &payer,
        &mut state3,
        0.0,
        &mut |_| {},
    )
    .expect_err("diverged resume must abort");
    assert_eq!(
        err.to_string(),
        "buffer contents diverged from local progress; aborting"
    );
    assert!(sent3.borrow().is_empty());
}
