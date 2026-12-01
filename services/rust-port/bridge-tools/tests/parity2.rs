//! Phase 2/3 parity tests: RPC clients, coordinators, mocks,
//! watch, interop and the labs, against `tests/fixtures/parity2.json`
//! (generated from the Python reference by `tools/gen_fixtures2.py`).
//!
//! Scenario tests replay the generator's step sequence against the
//! Rust port and compare every recorded output / error message.

use std::cell::RefCell;
use std::collections::VecDeque;
use std::rc::Rc;

use serde_json::{json, Value};

use fortress_bridge_tools::base58::{b58decode_pubkey, b58encode};
use fortress_bridge_tools::canonical::Json;
use fortress_bridge_tools::chain_state::ChainStateView;
use fortress_bridge_tools::transport::{Transport, TransportOutcome};
use fortress_bridge_tools::wallet::{
    ed25519_public_from_seed, fortress_address, fortress_sign, fortress_verify, VerifyOutcome,
    Wallet,
};
use fortress_bridge_tools::{hex_decode, hex_encode, BridgeError, Result};

const GH: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const AMOUNT: u64 = 400;

fn fixture() -> Value {
    serde_json::from_str(include_str!("fixtures/parity2.json")).expect("fixture parses")
}

/// Render a result the way the generator's `rec()` did.
fn outcome<T>(result: Result<T>, render: impl Fn(T) -> Value) -> Value {
    match result {
        Ok(value) => json!({"ok": render(value)}),
        Err(e) => json!({"error": e.to_string()}),
    }
}

/// Compare an actual `{"ok"|"error"}` outcome against the fixture's.
fn check(actual: Value, expected: &Value, ctx: &str) {
    // The HTTP-transport free-text tail is a documented divergence:
    // Python wraps urllib's "HTTP Error 500: ..." text, the Rust
    // transport reports "HTTP status 500".  Compare the stable
    // prefix for those cases.
    if let Some(err) = expected.get("error").and_then(Value::as_str) {
        if err.contains("HTTP Error 500") {
            let actual_err = actual
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or_else(|| panic!("{ctx}: expected error, got {actual}"));
            assert!(
                actual_err.starts_with("Solana RPC transport failure: HTTP ")
                    || actual_err.starts_with("NEAR RPC transport failure: HTTP "),
                "{ctx}: unexpected transport error text: {actual_err}"
            );
            return;
        }
    }
    assert_eq!(&actual, expected, "{ctx}");
}

fn check_step(trace: &[Value], index: usize, actual: Value) {
    let expected = &trace[index];
    let name = expected["step"].as_str().unwrap();
    let expected_outcome = if expected.get("ok").is_some() {
        json!({"ok": expected["ok"]})
    } else {
        json!({"error": expected["error"]})
    };
    check(actual, &expected_outcome, name);
}

fn to_serde(value: &Json) -> Value {
    match value {
        Json::Null => Value::Null,
        Json::Bool(b) => json!(*b),
        Json::Int(n) => json!(*n),
        Json::Str(s) => json!(s),
        Json::Array(items) => Value::Array(items.iter().map(to_serde).collect()),
        Json::Object(pairs) => Value::Object(
            pairs
                .iter()
                .map(|(k, v)| (k.clone(), to_serde(v)))
                .collect(),
        ),
    }
}

fn bytes_hex(value: &[u8]) -> Value {
    json!({"$b": hex_encode(value)})
}

fn wallet(seed_byte: u8) -> Wallet {
    Wallet::from_demo_seed(&[seed_byte; 32])
}

fn validators() -> Vec<Wallet> {
    (0..4).map(|i| wallet(0xA0 + i)).collect()
}

fn seed_key(seed_byte: u8) -> ([u8; 32], [u8; 32]) {
    let seed = [seed_byte; 32];
    (ed25519_public_from_seed(&seed), seed)
}

// ---------------------------------------------------------------------------
// Scripted transport for the RPC client tests
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct ScriptedTransport {
    outcomes: Rc<RefCell<VecDeque<Value>>>,
    requests: Rc<RefCell<Vec<Value>>>,
}

impl ScriptedTransport {
    fn new(outcomes: Vec<Value>) -> Self {
        ScriptedTransport {
            outcomes: Rc::new(RefCell::new(outcomes.into())),
            requests: Rc::new(RefCell::new(Vec::new())),
        }
    }

    fn requests(&self) -> Vec<Value> {
        self.requests.borrow().clone()
    }
}

impl Transport for ScriptedTransport {
    fn post(&self, _url: &str, body: &[u8], _timeout_secs: u64) -> TransportOutcome {
        self.requests
            .borrow_mut()
            .push(serde_json::from_slice(body).unwrap());
        let outcome = self.outcomes.borrow_mut().pop_front().unwrap();
        match outcome["kind"].as_str().unwrap() {
            "doc" => TransportOutcome::Received {
                status: 200,
                body: serde_json::to_vec(&outcome["doc"]).unwrap(),
            },
            "raw" => TransportOutcome::Received {
                status: 200,
                body: outcome["body"].as_str().unwrap().as_bytes().to_vec(),
            },
            "big" => TransportOutcome::Received {
                status: 200,
                body: vec![b'x'; outcome["size"].as_u64().unwrap() as usize],
            },
            "http_error" => TransportOutcome::Received {
                status: outcome["code"].as_u64().unwrap() as u16,
                body: Vec::new(),
            },
            "redirect" => TransportOutcome::Received {
                status: 302,
                body: Vec::new(),
            },
            other => panic!("unknown outcome kind {other}"),
        }
    }
}

// ---------------------------------------------------------------------------
// wallet
// ---------------------------------------------------------------------------

#[test]
fn wallet_parity() {
    let fx = fixture();
    let w = &fx["wallet"];
    let wallet = wallet(0x01);
    let msg = hex_decode(w["message_hex"].as_str().unwrap()).unwrap();
    check(
        outcome(fortress_address("ed25519-demo", &wallet.public_key), |a| json!(a)),
        &w["demo_address"],
        "demo_address",
    );
    let sig = fortress_sign("ed25519-demo", &wallet.private_key, &msg).unwrap();
    check(
        outcome(Ok::<_, BridgeError>(sig.clone()), |s| json!(s)),
        &w["demo_sign"],
        "demo_sign",
    );
    let render = |o: VerifyOutcome| match o {
        VerifyOutcome::Valid => json!(true),
        _ => json!(false),
    };
    check(
        outcome(
            Ok(fortress_verify("ed25519-demo", &wallet.public_key, &msg, &sig)),
            render,
        ),
        &w["demo_verify_ok"],
        "demo_verify_ok",
    );
    check(
        outcome(
            Ok(fortress_verify("ed25519-demo", &wallet.public_key, b"other", &sig)),
            render,
        ),
        &w["demo_verify_wrong_msg"],
        "demo_verify_wrong_msg",
    );
    check(
        outcome(
            Ok(fortress_verify("ed25519-demo", "abcd", &msg, &sig)),
            render,
        ),
        &w["demo_verify_short_key"],
        "demo_verify_short_key",
    );
    check(
        outcome(
            Ok(fortress_verify("nope", &wallet.public_key, &msg, &sig)),
            render,
        ),
        &w["demo_verify_unknown_alg"],
        "demo_verify_unknown_alg",
    );
    check(
        outcome(fortress_address("ed25519-demo", "abcd"), |a| json!(a)),
        &w["address_short_demo_key"],
        "address_short_demo_key",
    );
    check(
        outcome(fortress_address("nope", &wallet.public_key), |a| json!(a)),
        &w["address_unknown_alg"],
        "address_unknown_alg",
    );
    // PQ / SLH addresses are pure hashing over the PEM-shaped key
    // and are fully ported (only PQ sign/verify need the engines).
    let pem_hex = {
        // Rebuild the generator's synthetic PEM.
        use base64::Engine;
        let body = base64::engine::general_purpose::STANDARD.encode((0u8..100).collect::<Vec<u8>>());
        let pem = format!("-----BEGIN PUBLIC KEY-----\n{body}\n-----END PUBLIC KEY-----\n");
        hex_encode(pem.as_bytes())
    };
    check(
        outcome(fortress_address("ML-DSA-65", &pem_hex), |a| json!(a)),
        &w["pq_address_synthetic_pem"],
        "pq_address_synthetic_pem",
    );
    check(
        outcome(fortress_address("ML-DSA-65", "abcd"), |a| json!(a)),
        &w["pq_address_bad_pem"],
        "pq_address_bad_pem",
    );
    check(
        outcome(
            fortress_address("SLH-DSA-SHA2-128s", &pem_hex),
            |a| json!(a),
        ),
        &w["slh_address_synthetic_pem"],
        "slh_address_synthetic_pem",
    );
    check(
        outcome(fortress_sign("nope", &wallet.private_key, &msg), |s| json!(s)),
        &w["sign_unknown_alg"],
        "sign_unknown_alg",
    );
}

// ---------------------------------------------------------------------------
// Solana intents + attestations
// ---------------------------------------------------------------------------

#[test]
fn solana_intent_attest_parity() {
    use fortress_bridge_tools::solana::*;
    let fx = fixture();
    let owner = wallet(0x0B);
    let (_, user_seed) = seed_key(0x52);
    let _ = user_seed;
    let (user_pub, _) = seed_key(0x52);
    let (mint_pub, _) = seed_key(0x53);
    let lock_id = &fx["sol_scenario"]["lock_id"].as_str().unwrap().to_string();
    let signed = sign_intent(&owner, GH, lock_id, AMOUNT, &b58encode(&user_pub), &b58encode(&mint_pub))
        .unwrap()
        .to_value();
    assert_eq!(&signed, &fx["sol_intent"]["intent"], "signed intent");
    check(
        outcome(verify_intent(&signed), |p| p.to_value()),
        &fx["sol_intent"]["verify_ok"],
        "verify_ok",
    );
    let mut tampered = signed.clone();
    tampered["amount"] = json!(AMOUNT + 1);
    check(
        outcome(verify_intent(&tampered), |p| p.to_value()),
        &fx["sol_intent"]["verify_tampered_amount"],
        "verify_tampered_amount",
    );
    let mut wrong_net = signed.clone();
    wrong_net["network"] = json!("solana-mainnet");
    check(
        outcome(verify_intent(&wrong_net), |p| p.to_value()),
        &fx["sol_intent"]["verify_wrong_network"],
        "verify_wrong_network",
    );
    let mut bad_sig = signed.clone();
    bad_sig["auth"]["signature"] = json!("00".repeat(64));
    check(
        outcome(verify_intent(&bad_sig), |p| p.to_value()),
        &fx["sol_intent"]["verify_bad_signature"],
        "verify_bad_signature",
    );
    check(
        outcome(verify_intent(&json!(["x"])), |p| p.to_value()),
        &fx["sol_intent"]["verify_not_a_dict"],
        "verify_not_a_dict",
    );

    // Attestations.
    let sa = &fx["sol_attest"];
    let attesters = AttesterSet::new(
        &validators()
            .iter()
            .map(|w| w.public_key.as_str())
            .collect::<Vec<_>>(),
    )
    .unwrap();
    let message = hex_decode(sa["message_hex"].as_str().unwrap()).unwrap();
    let records: Vec<Value> = validators()[..3]
        .iter()
        .map(|w| attest_message(w, &message).unwrap().to_value())
        .collect();
    assert_eq!(Value::Array(records.clone()), sa["records3"], "records3");
    let records_v = Value::Array(records);
    check(
        outcome(check_attestations(&attesters, &message, &records_v), |n| json!(n)),
        &sa["check3"],
        "check3",
    );
    let two = Value::Array(records_v.as_array().unwrap()[..2].to_vec());
    check(
        outcome(check_attestations(&attesters, &message, &two), |n| json!(n)),
        &sa["check2"],
        "check2",
    );
    let mut dup = records_v.as_array().unwrap().clone();
    dup.push(dup[0].clone());
    check(
        outcome(check_attestations(&attesters, &message, &Value::Array(dup)), |n| json!(n)),
        &sa["check_dup"],
        "check_dup",
    );
    let outsider = attest_message(&wallet(0x77), &message).unwrap().to_value();
    let mut mixed = records_v.as_array().unwrap()[..2].to_vec();
    mixed.push(outsider);
    check(
        outcome(
            check_attestations(&attesters, &message, &Value::Array(mixed)),
            |n| json!(n),
        ),
        &sa["check_outsider"],
        "check_outsider",
    );
    let pq_wallet = Wallet {
        algorithm: "ML-DSA-65".to_string(),
        public_key: "abcd".to_string(),
        private_key: "00".repeat(32),
        address: String::new(),
    };
    check(
        outcome(attest_message(&pq_wallet, &message), |r| r.to_value()),
        &sa["attest_non_demo"],
        "attest_non_demo",
    );
}

// ---------------------------------------------------------------------------
// RPC clients (scripted transport)
// ---------------------------------------------------------------------------

#[test]
fn solana_rpc_client_parity() {
    use fortress_bridge_tools::solana_rpc::{SolanaRPC, SolanaRpcLike};
    let fx = fixture();
    let section = &fx["sol_rpc_client"];
    let (user_pub, _) = seed_key(0x52);
    for case in section["cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let transport = ScriptedTransport::new(case["outcomes"].as_array().unwrap().clone());
        let handle = transport.clone();
        let mut client = SolanaRPC::new("https://api.devnet.solana.com", transport).unwrap();
        let actual = match name {
            "blockhash_ok" => outcome(client.get_latest_blockhash(), |b| bytes_hex(&b)),
            "balance_ok" => outcome(client.get_balance(&user_pub), |v| json!(v)),
            "account_info_ok" | "account_info_null" => {
                outcome(client.get_account_info(&user_pub), |info| match info {
                    None => Value::Null,
                    Some(info) => json!({
                        "lamports": info.lamports,
                        "owner": bytes_hex(&info.owner),
                        "data": bytes_hex(&info.data),
                        "executable": info.executable,
                    }),
                })
            }
            _ => outcome(client.get_balance(&user_pub), |v| json!(v)),
        };
        check(actual, &case["result"], name);
        assert_eq!(&handle.requests(), case["requests"].as_array().unwrap(), "{name} requests");
    }
    for case in section["endpoints"].as_array().unwrap() {
        let endpoint = case["endpoint"].as_str().unwrap();
        let transport = ScriptedTransport::new(vec![]);
        let actual = outcome(SolanaRPC::new(endpoint, transport), |_| json!("constructed"));
        check(actual, &case["result"], endpoint);
    }
}

#[test]
fn near_rpc_client_parity() {
    use fortress_bridge_tools::near_rpc::{NearRPC, NearRpcLike};
    let fx = fixture();
    let section = &fx["near_rpc_client"];
    for case in section["cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let transport = ScriptedTransport::new(case["outcomes"].as_array().unwrap().clone());
        let handle = transport.clone();
        let mut client = NearRPC::new("https://rpc.testnet.near.org", transport).unwrap();
        let actual = match name {
            "status_ok" => outcome(client.status(), |v| v),
            "view_account_unknown" => {
                outcome(client.view_account("ghost.testnet"), |v| v.unwrap_or(Value::Null))
            }
            "view_account_ok" => {
                outcome(client.view_account("user.testnet"), |v| v.unwrap_or(Value::Null))
            }
            "call_function_ok" => outcome(
                client.call_function("wfyx.testnet", "ft_balance_of",
                                     &json!({"account_id": "user.testnet"})),
                |v| v.unwrap_or(Value::Null),
            ),
            "call_function_json" => outcome(
                client.call_function("wfyx.testnet", "get_info", &json!({})),
                |v| v.unwrap_or(Value::Null),
            ),
            "broadcast_failure" => outcome(client.broadcast_tx_commit(&[1, 2, 3]), |v| v),
            "tx_unknown" => outcome(
                client.tx_status("4hGHNp5GBcihPGE5ynE69Kmq3LNA8yBZqFQyLNzrXj", "user.testnet"),
                |v| v.unwrap_or(Value::Null),
            ),
            _ => outcome(client.status(), |v| v),
        };
        check(actual, &case["result"], name);
        assert_eq!(&handle.requests(), case["requests"].as_array().unwrap(), "{name} requests");
    }
    for case in section["endpoints"].as_array().unwrap() {
        let endpoint = case["endpoint"].as_str().unwrap();
        let transport = ScriptedTransport::new(vec![]);
        let actual = outcome(NearRPC::new(endpoint, transport), |_| json!("constructed"));
        check(actual, &case["result"], endpoint);
    }
}

// ---------------------------------------------------------------------------
// Solana coordinator + mock scenario
// ---------------------------------------------------------------------------

#[test]
fn solana_scenario_parity() {
    use fortress_bridge_tools::solana::*;
    use fortress_bridge_tools::solana_coord::SolanaBridgeCoordinator;
    use fortress_bridge_tools::solana_mock::MockSolanaRPC;
    use fortress_bridge_tools::solana_rpc::SolanaRpcLike;

    let fx = fixture();
    let section = &fx["sol_scenario"];
    let trace = section["trace"].as_array().unwrap();
    let lock_id = section["lock_id"].as_str().unwrap().to_string();
    let state_minted = ChainStateView::from_state_json(&section["state_minted"]).unwrap();
    let state_locked = ChainStateView::from_state_json(&section["state_locked"]).unwrap();
    let state_burned = ChainStateView::from_state_json(&section["state_burned"]).unwrap();

    let program_id = b58decode_pubkey("D2jASDJWy22rbddpv7TyhbCwP8oEU2VAanwxorK2YJPD").unwrap();
    let attesters = AttesterSet::from_chain_state(&state_minted).unwrap();
    let (payer_pub, payer_seed) = seed_key(0x51);
    let (user_pub, user_seed) = seed_key(0x52);
    let (mint_pub, mint_seed) = seed_key(0x53);
    let owner = wallet(0x0B);
    let mut coord = SolanaBridgeCoordinator::new(program_id, attesters.clone(), mint_pub).unwrap();
    let mut rpc = MockSolanaRPC::new(program_id);
    rpc.fund(&payer_pub, 10_000_000_000);
    let (config, _) = config_pda(&program_id);
    let mut step = 0usize;
    let mut next = |actual: Value| {
        check_step(trace, step, actual);
        step += 1;
    };

    // setup_send
    let setup = (|| -> Result<String> {
        let rent = rpc.get_minimum_balance_for_rent_exemption(MINT_ACCOUNT_SIZE as u64)?;
        let instructions = vec![
            system_create_account(&payer_pub, &mint_pub, rent, MINT_ACCOUNT_SIZE as u64,
                                  &token_program_id()),
            bridge_initialize_instruction(&program_id, &payer_pub, &config, &mint_pub, &attesters),
        ];
        let blockhash = rpc.get_latest_blockhash()?;
        let (tx, _sig) = build_transaction(&instructions, &payer_pub, &blockhash,
                                           &[(payer_pub, payer_seed), (mint_pub, mint_seed)])?;
        rpc.send_transaction(&tx)
    })();
    next(outcome(setup, |s| json!(s)));

    // config
    let config_view = (|| -> Result<Value> {
        let info = rpc.get_account_info(&config)?.expect("config account");
        let cfg = decode_config(&info.data)?;
        Ok(json!({
            "mint": b58encode(&cfg.mint),
            "threshold": cfg.threshold,
            "attesters": cfg.attesters.iter().map(|k| b58encode(k)).collect::<Vec<_>>(),
        }))
    })();
    next(outcome(config_view, |v| v));

    let intent = sign_intent(&owner, GH, &lock_id, AMOUNT,
                             &b58encode(&user_pub), &b58encode(&mint_pub)).unwrap().to_value();
    next(outcome(coord.register_intent(&intent), |p| p.to_value()));
    let conflicting = sign_intent(&owner, GH, &lock_id, AMOUNT + 1,
                                  &b58encode(&user_pub), &b58encode(&mint_pub)).unwrap().to_value();
    next(outcome(coord.register_intent(&conflicting), |p| p.to_value()));
    next(outcome(
        coord.build_mint_package(&state_locked, GH, &lock_id, &validators()[..3]),
        |pkg| json!({"message": bytes_hex(&pkg.message)}),
    ));
    next(outcome(
        coord.build_mint_package(&state_minted, GH, &lock_id, &validators()[..2]),
        |pkg| json!({"message": bytes_hex(&pkg.message)}),
    ));

    let ata = associated_token_address(&user_pub, &mint_pub);
    let create_ata = (|| -> Result<String> {
        let blockhash = rpc.get_latest_blockhash()?;
        let (tx, _sig) = build_transaction(
            &[ata_create_instruction(&payer_pub, &ata, &user_pub, &mint_pub)],
            &payer_pub, &blockhash, &[(payer_pub, payer_seed)])?;
        rpc.send_transaction(&tx)
    })();
    next(outcome(create_ata, |s| json!(s)));

    let relay_mint = |coord: &mut SolanaBridgeCoordinator, rpc: &mut MockSolanaRPC| -> Result<String> {
        let blockhash = rpc.get_latest_blockhash()?;
        let (tx, _sig, _pkg) = coord.build_mint_transaction(
            &state_minted, GH, &lock_id, &validators()[..3], &payer_seed, &blockhash)?;
        let sent = rpc.send_transaction(&tx)?;
        coord.note_mint_relayed(&lock_id, &sent)?;
        Ok(sent)
    };
    let mint_result = relay_mint(&mut coord, &mut rpc);
    next(outcome(mint_result, |s| json!(s)));
    next(outcome(Ok::<_, BridgeError>(rpc.token_amount(&ata).unwrap()), |v| json!(v)));

    let lock_record = (|| -> Result<Value> {
        let (pda, _) = processed_lock_pda(&program_id, &lock_id)?;
        let info = rpc.get_account_info(&pda)?.expect("lock record");
        let record = decode_processed_lock(&info.data)?;
        Ok(json!({
            "lock_id": record.lock_id,
            "amount": record.amount,
            "dest": b58encode(&record.dest),
        }))
    })();
    next(outcome(lock_record, |v| v));

    let replay = relay_mint(&mut coord, &mut rpc);
    next(outcome(replay, |s| json!(s)));

    let burn = (|| -> Result<String> {
        let blockhash = rpc.get_latest_blockhash()?;
        let (tx, _sig) = coord.build_burn_transaction(
            &lock_id, AMOUNT, &owner.address, &user_seed, &blockhash)?;
        rpc.send_transaction(&tx)
    })();
    let burn_sig = match &burn {
        Ok(sig) => sig.clone(),
        Err(_) => String::new(),
    };
    next(outcome(burn, |s| json!(s)));
    next(outcome(Ok::<_, BridgeError>(rpc.token_amount(&ata).unwrap()), |v| json!(v)));

    let burn_record = (|| -> Result<Value> {
        let (pda, _) = burn_record_pda(&program_id, &lock_id)?;
        let info = rpc.get_account_info(&pda)?.expect("burn record");
        let record = decode_burn_record(&info.data)?;
        Ok(json!({
            "lock_id": record.lock_id,
            "amount": record.amount,
            "burner": bytes_hex(&record.burner),
            "owner": record.owner,
        }))
    })();
    next(outcome(burn_record, |v| v));

    let weak: Vec<Value> = validators()[..2]
        .iter()
        .map(|w| coord.attest_release_message(w, GH, &lock_id, &burn_sig).unwrap().to_value())
        .collect();
    next(outcome(
        coord.verify_burn_package(&mut rpc, GH, &lock_id, &burn_sig, &Value::Array(weak)),
        |pkg| json!({"lock_id": pkg.lock_id}),
    ));
    let good: Vec<Value> = validators()[..3]
        .iter()
        .map(|w| coord.attest_release_message(w, GH, &lock_id, &burn_sig).unwrap().to_value())
        .collect();
    next(outcome(
        coord.verify_burn_package(&mut rpc, GH, &lock_id, &b58encode(&[0x05; 64]),
                                  &Value::Array(good.clone())),
        |pkg| json!({"lock_id": pkg.lock_id}),
    ));
    next(outcome(
        coord.verify_burn_package(&mut rpc, GH, &lock_id, &burn_sig, &Value::Array(good)),
        |pkg| json!({
            "lock_id": pkg.lock_id,
            "amount": pkg.amount,
            "owner": pkg.owner,
            "burn_tx_signature": pkg.burn_tx_signature,
            "burner": pkg.burner,
        }),
    ));
    next(outcome(
        coord.build_release_policy(&state_minted, GH, &lock_id, &validators()[..3]),
        |p| json!({"lock_id": p.lock_id}),
    ));
    next(outcome(
        coord.build_release_policy(&state_burned, GH, &lock_id, &validators()[..3]),
        |p| json!({
            "lock_id": p.lock_id,
            "attestations": p.attestations.iter().map(|a| to_serde(&a.to_json())).collect::<Vec<_>>(),
        }),
    ));
    next(outcome(coord.note_mint_relayed(&"ff".repeat(32), "x"), |_| json!(null)));
    assert_eq!(step, trace.len(), "all solana steps consumed");
}

// ---------------------------------------------------------------------------
// NEAR intents + attestations
// ---------------------------------------------------------------------------

#[test]
fn near_intent_attest_parity() {
    use fortress_bridge_tools::canonical::Json as CJson;
    use fortress_bridge_tools::near::*;
    use fortress_bridge_tools::near_coord::NearBridgeCoordinator;
    let fx = fixture();
    let owner = wallet(0x0B);
    let lock_id = fx["sol_scenario"]["lock_id"].as_str().unwrap().to_string();
    let members: Vec<CJson> = validators()
        .iter()
        .map(|w| {
            CJson::Object(vec![
                ("algorithm".into(), CJson::from(w.algorithm.as_str())),
                ("public_key".into(), CJson::from(w.public_key.as_str())),
                ("bridge_public_key".into(), CJson::from(w.public_key.as_str())),
            ])
        })
        .collect();
    let attesters = NearAttesterSet::new(&members).unwrap();
    assert_eq!(attesters.threshold, fx["near_intent"]["attesters_threshold"].as_u64().unwrap() as usize);
    assert_eq!(attesters.bridge_pubkeys_hex(), fx["near_intent"]["attesters_bridge"].as_array().unwrap().iter().map(|v| v.as_str().unwrap().to_string()).collect::<Vec<_>>());

    let ni = &fx["near_intent"];
    let intent = sign_intent(&owner, GH, &lock_id, AMOUNT, "user.testnet", "wfyx.testnet").unwrap();
    assert_eq!(to_serde(&intent), ni["intent"], "near signed intent");
    check(outcome(verify_intent(&intent), |p| to_serde(&p)), &ni["verify_ok"], "verify_ok");
    let mut tampered = intent.clone();
    if let CJson::Object(pairs) = &mut tampered {
        for (k, v) in pairs.iter_mut() {
            if k == "amount" {
                *v = CJson::from(AMOUNT + 1);
            }
        }
    }
    check(outcome(verify_intent(&tampered), |p| to_serde(&p)), &ni["verify_tampered_amount"], "verify_tampered_amount");
    // wrong cluster: rebuild via serde round trip for convenience
    let mut wrong = serde_json::to_value(to_serde(&intent)).unwrap();
    wrong["cluster"] = json!("mainnet");
    let wrong_json = fortress_bridge_tools::receipt_lab::json_from_serde(&wrong);
    check(outcome(verify_intent(&wrong_json), |p| to_serde(&p)), &ni["verify_wrong_cluster"], "verify_wrong_cluster");
    let mut bad_auth = serde_json::to_value(to_serde(&intent)).unwrap();
    bad_auth["auth"].as_object_mut().unwrap().remove("signature");
    let bad_auth_json = fortress_bridge_tools::receipt_lab::json_from_serde(&bad_auth);
    check(outcome(verify_intent(&bad_auth_json), |p| to_serde(&p)), &ni["verify_bad_auth"], "verify_bad_auth");

    check(outcome(NearAttesterSet::new(&[]), |_| json!(null)), &ni["set_empty"], "set_empty");
    let dup_members = vec![members[0].clone(), members[0].clone()];
    check(outcome(NearAttesterSet::new(&dup_members), |_| json!(null)), &ni["set_dup"], "set_dup");
    let bad_bridge = vec![CJson::Object(vec![
        ("algorithm".into(), CJson::from("ed25519-demo")),
        ("public_key".into(), CJson::from(validators()[0].public_key.as_str())),
        ("bridge_public_key".into(), CJson::from("zz")),
    ])];
    check(outcome(NearAttesterSet::new(&bad_bridge), |_| json!(null)), &ni["set_bad_bridge_key"], "set_bad_bridge_key");
    let short_bridge = vec![CJson::Object(vec![
        ("algorithm".into(), CJson::from("ed25519-demo")),
        ("public_key".into(), CJson::from(validators()[0].public_key.as_str())),
        ("bridge_public_key".into(), CJson::from("abcd")),
    ])];
    check(outcome(NearAttesterSet::new(&short_bridge), |_| json!(null)), &ni["set_short_bridge_key"], "set_short_bridge_key");

    let pq_state = ChainStateView::from_state_json(&json!({
        "registry": {"fort1x": {"algorithm": "ML-DSA-65", "public_key": "abcd"}}
    })).unwrap();
    check(
        outcome(NearAttesterSet::from_chain_state(&pq_state, None), |_| json!(null)),
        &ni["from_state_no_bridge_keys_pq"],
        "from_state_no_bridge_keys_pq",
    );
    let state = ChainStateView::from_state_json(&fx["near_scenario"]["state_minted"]).unwrap();
    let coord = NearBridgeCoordinator::new("wfyx.testnet", attesters).unwrap();
    check(
        outcome(Ok::<_, BridgeError>(coord.expected_lock_id(&state, &owner.address, 1)), |s| json!(s)),
        &ni["expected_lock_id"],
        "expected_lock_id",
    );

    // Attestations.
    let na = &fx["near_attest"];
    let attesters = NearAttesterSet::new(&members).unwrap();
    let message = hex_decode(na["message_hex"].as_str().unwrap()).unwrap();
    let native: Vec<CJson> = validators()[..3]
        .iter()
        .map(|w| attest_native(w, &message).unwrap())
        .collect();
    assert_eq!(Value::Array(native.iter().map(to_serde).collect::<Vec<_>>()), na["native_records"]);
    let bridge: Vec<CJson> = validators()[..3]
        .iter()
        .map(|w| attest_bridge(&hex_decode(&w.private_key).unwrap(), &message).unwrap())
        .collect();
    assert_eq!(Value::Array(bridge.iter().map(to_serde).collect::<Vec<_>>()), na["bridge_records"]);
    check(outcome(check_native_attestations(&attesters, &message, &CJson::Array(native.clone())), |n| json!(n)), &na["check_native3"], "check_native3");
    check(outcome(check_native_attestations(&attesters, &message, &CJson::Array(native[..2].to_vec())), |n| json!(n)), &na["check_native2"], "check_native2");
    let mut dup = native.clone();
    dup.push(native[0].clone());
    check(outcome(check_native_attestations(&attesters, &message, &CJson::Array(dup)), |n| json!(n)), &na["check_native_dup"], "check_native_dup");
    check(outcome(check_native_attestations(&attesters, &message, &CJson::Array(vec![])), |n| json!(n)), &na["check_native_empty"], "check_native_empty");
    check(outcome(check_bridge_attestations(&attesters, &message, &CJson::Array(bridge.clone())), |n| json!(n)), &na["check_bridge3"], "check_bridge3");
    check(outcome(check_bridge_attestations(&attesters, &message, &CJson::Array(bridge[..2].to_vec())), |n| json!(n)), &na["check_bridge2"], "check_bridge2");
    let mut bad_sig = bridge[..2].to_vec();
    bad_sig.push(CJson::Object(vec![
        ("public_key".into(), CJson::from({
            let CJson::Object(pairs) = &bridge[2] else { panic!() };
            match pairs.iter().find(|(k, _)| k == "public_key").map(|(_, v)| v) {
                Some(CJson::Str(s)) => s.clone(),
                _ => panic!(),
            }
        })),
        ("signature".into(), CJson::from("00".repeat(64))),
    ]));
    check(outcome(check_bridge_attestations(&attesters, &message, &CJson::Array(bad_sig)), |n| json!(n)), &na["check_bridge_bad_sig"], "check_bridge_bad_sig");
    check(outcome(attest_bridge(&[0x01; 16], &message), |r| to_serde(&r)), &na["attest_bridge_short_seed"], "attest_bridge_short_seed");
}

// ---------------------------------------------------------------------------
// NEAR coordinator + mock scenario
// ---------------------------------------------------------------------------

#[test]
fn near_scenario_parity() {
    use fortress_bridge_tools::canonical::Json as CJson;
    use fortress_bridge_tools::near::*;
    use fortress_bridge_tools::near_coord::NearBridgeCoordinator;
    use fortress_bridge_tools::near_mock::MockNearRPC;
    use fortress_bridge_tools::near_rpc::NearRpcLike;

    let fx = fixture();
    let section = &fx["near_scenario"];
    let trace = section["trace"].as_array().unwrap();
    let lock_id = section["lock_id"].as_str().unwrap().to_string();
    let state_minted = ChainStateView::from_state_json(&section["state_minted"]).unwrap();
    let state_locked = ChainStateView::from_state_json(&section["state_locked"]).unwrap();
    let state_burned = ChainStateView::from_state_json(&section["state_burned"]).unwrap();

    let creator = ("creator.testnet", seed_key(0x11));
    let user = ("user.testnet", seed_key(0x22));
    let contract_key = ("wfyx.testnet", seed_key(0x33));
    let other = ("other.testnet", seed_key(0x44));
    let owner = wallet(0x0B);

    let attesters = NearAttesterSet::from_chain_state(&state_minted, None).unwrap();
    let mut coord = NearBridgeCoordinator::new("wfyx.testnet", attesters.clone()).unwrap();
    let mut rpc = MockNearRPC::new();
    rpc.add_account(creator.0, Some(creator.1.0), 100 * YOCTO_PER_NEAR).unwrap();
    rpc.add_account(user.0, Some(user.1.0), 10 * YOCTO_PER_NEAR).unwrap();
    rpc.add_account(other.0, Some(other.1.0), 10 * YOCTO_PER_NEAR).unwrap();

    let mut step = 0usize;
    let mut next = |actual: Value| {
        check_step(trace, step, actual);
        step += 1;
    };
    let send = |rpc: &mut MockNearRPC,
                    signer: &(&str, ([u8; 32], [u8; 32])),
                    receiver: &str,
                    actions: Vec<Action>|
     -> Result<String> {
        let nonce = rpc.view_access_key_nonce(signer.0, &signer.1.0)? + 1;
        let block_hash = rpc.block_hash();
        let (signed, tx_hash) = sign_transaction(&signer.1.1, signer.0, nonce, receiver,
                                                 &block_hash, &actions)?;
        rpc.broadcast_tx_commit(&signed)?;
        Ok(tx_hash)
    };

    next(outcome(
        send(&mut rpc, &creator, "wfyx.testnet", vec![
            Action::CreateAccount,
            Action::Transfer(5 * YOCTO_PER_NEAR),
            Action::AddKey { public_key: contract_key.1.0, access_key_borsh: full_access_key_borsh(0) },
        ]),
        |h| json!(h),
    ));
    let new_args = CJson::Object(vec![
        ("owner_id".into(), CJson::from(creator.0)),
        ("attesters".into(), CJson::Array(
            attesters.bridge_pubkeys_hex().iter().map(|h| CJson::from(h.as_str())).collect())),
        ("threshold".into(), CJson::from(attesters.threshold as u64)),
    ]);
    next(outcome(
        send(&mut rpc, &contract_key, "wfyx.testnet", vec![
            Action::DeployContract(vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]),
            function_call_action("new", &new_args, DEFAULT_GAS, 0),
        ]),
        |h| json!(h),
    ));
    next(outcome(rpc.call_function("wfyx.testnet", "get_threshold", &json!({})),
                 |v| v.unwrap_or(Value::Null)));
    next(outcome(rpc.call_function("wfyx.testnet", "get_attesters", &json!({})),
                 |v| v.unwrap_or(Value::Null)));
    next(outcome(
        send(&mut rpc, &creator, "wfyx.testnet", vec![
            function_call_action("storage_deposit",
                                 &CJson::Object(vec![("account_id".into(), CJson::from(user.0))]),
                                 DEFAULT_GAS, MIN_STORAGE_DEPOSIT),
        ]),
        |h| json!(h),
    ));
    next(outcome(
        rpc.call_function("wfyx.testnet", "ft_balance_of", &json!({"account_id": user.0})),
        |v| v.unwrap_or(Value::Null),
    ));

    let intent = sign_intent(&owner, GH, &lock_id, AMOUNT, user.0, "wfyx.testnet").unwrap();
    next(outcome(coord.register_intent(&intent), |p| to_serde(&p)));
    let credentials: Vec<(Wallet, [u8; 32])> = validators()[..3]
        .iter()
        .map(|w| (w.clone(), hex_decode(&w.private_key).unwrap().try_into().unwrap()))
        .collect();
    let cred_refs: Vec<(&Wallet, [u8; 32])> = credentials.iter().map(|(w, s)| (w, *s)).collect();
    next(outcome(
        coord.build_mint_package(&state_locked, GH, &lock_id, &cred_refs),
        |p| to_serde(&p.to_json()),
    ));
    next(outcome(
        coord.build_mint_package(&state_minted, GH, &lock_id, &cred_refs[..2]),
        |p| to_serde(&p.to_json()),
    ));
    let package = coord.build_mint_package(&state_minted, GH, &lock_id, &cred_refs).unwrap();
    next(outcome(Ok::<_, BridgeError>(package.clone()), |p| to_serde(&p.to_json())));
    next(outcome(coord.mint_call_args(&package), |a| to_serde(&a)));

    let relay_mint = |coord: &NearBridgeCoordinator, rpc: &mut MockNearRPC| -> Result<String> {
        let nonce = rpc.view_access_key_nonce(creator.0, &creator.1.0)? + 1;
        let block_hash = rpc.block_hash();
        let (signed, tx_hash) = coord.build_mint_transaction(
            creator.0, &creator.1.1, nonce, &block_hash, &package)?;
        rpc.broadcast_tx_commit(&signed)?;
        Ok(tx_hash)
    };
    let mint_result = relay_mint(&coord, &mut rpc);
    next(outcome(mint_result, |h| json!(h)));
    next(outcome(
        rpc.call_function("wfyx.testnet", "ft_balance_of", &json!({"account_id": user.0})),
        |v| v.unwrap_or(Value::Null),
    ));
    let replay = relay_mint(&coord, &mut rpc);
    next(outcome(replay, |h| json!(h)));

    let burn = (|| -> Result<String> {
        let nonce = rpc.view_access_key_nonce(user.0, &user.1.0)? + 1;
        let block_hash = rpc.block_hash();
        let (signed, tx_hash) = coord.build_burn_transaction(
            user.0, &user.1.1, nonce, &block_hash, &lock_id, AMOUNT, &owner.address)?;
        rpc.broadcast_tx_commit(&signed)?;
        Ok(tx_hash)
    })();
    let burn_hash = burn.clone().unwrap_or_default();
    next(outcome(burn, |h| json!(h)));
    next(outcome(
        rpc.call_function("wfyx.testnet", "ft_balance_of", &json!({"account_id": user.0})),
        |v| v.unwrap_or(Value::Null),
    ));
    next(outcome(
        rpc.call_function("wfyx.testnet", "get_burn_record", &json!({"lock_id": lock_id})),
        |v| v.unwrap_or(Value::Null),
    ));

    let weak: Vec<CJson> = validators()[..2]
        .iter()
        .map(|w| coord.attest_release_message(w, GH, &lock_id, &burn_hash).unwrap())
        .collect();
    next(outcome(
        coord.verify_burn_package(&mut rpc, GH, &lock_id, &burn_hash, &CJson::Array(weak)),
        |p| to_serde(&p.to_json()),
    ));
    let good: Vec<CJson> = validators()[..3]
        .iter()
        .map(|w| coord.attest_release_message(w, GH, &lock_id, &burn_hash).unwrap())
        .collect();
    next(outcome(
        coord.verify_burn_package(&mut rpc, GH, &lock_id, &b58encode(&[0x07; 32]),
                                  &CJson::Array(good.clone())),
        |p| to_serde(&p.to_json()),
    ));
    next(outcome(
        coord.verify_burn_package(&mut rpc, GH, &lock_id, &burn_hash, &CJson::Array(good)),
        |p| to_serde(&p.to_json()),
    ));
    next(outcome(
        coord.build_release_policy(&state_minted, GH, &lock_id, &validators()[..3]),
        |p| json!({"lock_id": p.lock_id}),
    ));
    next(outcome(
        coord.build_release_policy(&state_burned, GH, &lock_id, &validators()[..3]),
        |p| json!({
            "lock_id": p.lock_id,
            "attestations": p.attestations.iter().map(|a| to_serde(&a.to_json())).collect::<Vec<_>>(),
        }),
    ));
    next(outcome(rpc.rpc("experimental_tx_status", json!([])), |v| v));
    let bad_nonce = (|| -> Result<String> {
        let block_hash = rpc.block_hash();
        let (signed, _hash) = sign_transaction(
            &creator.1.1, creator.0, 99, "wfyx.testnet", &block_hash,
            &[Action::Transfer(1)])?;
        rpc.broadcast_tx_commit(&signed)?;
        Ok(String::new())
    })();
    next(outcome(bad_nonce, |h| json!(h)));
    assert_eq!(step, trace.len(), "all near steps consumed");
}

// ---------------------------------------------------------------------------
// External bridge watch
// ---------------------------------------------------------------------------

struct WatchTransport {
    docs: Value, // {url: {chain_id_result, head, block, receipt}}
}

impl Transport for WatchTransport {
    fn post(&self, url: &str, body: &[u8], _timeout_secs: u64) -> TransportOutcome {
        let payload: Value = serde_json::from_slice(body).unwrap();
        let docs = &self.docs[url];
        let result = match payload["method"].as_str().unwrap() {
            "eth_chainId" => docs["chain_id_result"].clone(),
            "eth_getBlockByNumber" => {
                if payload["params"][0].as_str() == Some("finalized") {
                    docs["head"].clone()
                } else {
                    docs["block"].clone()
                }
            }
            "eth_getTransactionReceipt" => docs["receipt"].clone(),
            other => panic!("unexpected method {other}"),
        };
        TransportOutcome::Received {
            status: 200,
            body: serde_json::to_vec(&json!({"jsonrpc": "2.0", "id": 1, "result": result})).unwrap(),
        }
    }
}

#[test]
fn watch_parity() {
    use fortress_bridge_tools::watch::{EthereumObserver, ObservationStore};
    let fx = fixture();
    let w = &fx["watch"];
    let url_a = w["url_a"].as_str().unwrap();
    let url_b = w["url_b"].as_str().unwrap();
    let contract = w["contract"].as_str().unwrap();
    let topic0 = w["topic0"].as_str().unwrap();
    let tx = w["tx"].as_str().unwrap();
    for variant in ["ok", "disagree", "wrong_chain"] {
        let docs = json!({
            url_a: w["variants"][variant]["a"],
            url_b: w["variants"][variant]["b"],
        });
        let observer = EthereumObserver::new(url_a, url_b, 1, contract, topic0,
                                             WatchTransport { docs }).unwrap();
        let actual = outcome(observer.observe(tx, 0), |v| v);
        check(actual, &w["results"][variant], variant);
    }
    // Store behaviour in a scratch directory.
    let dir = std::env::temp_dir().join(format!("bridge-watch-test-{}", std::process::id()));
    let path = dir.join("obs.sqlite3");
    let store = ObservationStore::new(&path).unwrap();
    let obs = w["results"]["ok"]["ok"].clone();
    assert_eq!(store.record(&obs).unwrap(), w["record_first"].as_bool().unwrap());
    assert_eq!(store.record(&obs).unwrap(), w["record_second"].as_bool().unwrap());
    let mut authorizing = obs.clone();
    authorizing["mint_authorized"] = json!(true);
    check(
        outcome(store.record(&authorizing), |b| json!(b)),
        &w["record_authorizing"],
        "record_authorizing",
    );
    let db = rusqlite::Connection::open(&path).unwrap();
    let mut stmt = db
        .prepare("SELECT chain_id, tx_hash, log_index, body FROM observations")
        .unwrap();
    let rows: Vec<Value> = stmt
        .query_map([], |row| {
            Ok(json!([
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, String>(3)?,
            ]))
        })
        .unwrap()
        .map(|r| r.unwrap())
        .collect();
    assert_eq!(Value::Array(rows), w["rows"], "stored rows");
    let _ = std::fs::remove_dir_all(&dir);
    // Constructor validation.
    check(
        outcome(
            EthereumObserver::new("http://rpc-a.example", url_b, 1, contract, topic0,
                                  WatchTransport { docs: json!({}) }),
            |_| json!(null),
        ),
        &w["bad_endpoint"],
        "bad_endpoint",
    );
    check(
        outcome(
            EthereumObserver::new(url_a, "https://rpc-a.example/other", 1, contract, topic0,
                                  WatchTransport { docs: json!({}) }),
            |_| json!(null),
        ),
        &w["same_host"],
        "same_host",
    );
}

// ---------------------------------------------------------------------------
// Interop + SVM lab
// ---------------------------------------------------------------------------

#[test]
fn interop_parity() {
    use fortress_bridge_tools::interop::*;
    let fx = fixture();
    let section = &fx["interop"];
    for case in section["cases"].as_array().unwrap() {
        let actual = validate_external_address(
            case["chain"].as_str().unwrap(),
            case["address"].as_str().unwrap(),
        );
        assert_eq!(actual, case["valid"].as_bool().unwrap(),
                   "validate {} {}", case["chain"], case["address"]);
    }
    let block = "ab".repeat(32);
    let eth = format!("0x{}", "ab".repeat(20));
    check(
        outcome(watch_request("ethereum", &eth, &block, 12, 7), |r| to_serde(&r)),
        &section["watch_ok"],
        "watch_ok",
    );
    check(
        outcome(watch_request("ethereum", &eth, &"AB".repeat(32), 12, 7), |r| to_serde(&r)),
        &section["watch_bad_block"],
        "watch_bad_block",
    );
    check(
        outcome(watch_request("ethereum", &eth, &block, 0, 7), |r| to_serde(&r)),
        &section["watch_bad_finality"],
        "watch_bad_finality",
    );
    check(
        outcome(watch_request("ethereum", &eth, &block, 12, -1), |r| to_serde(&r)),
        &section["watch_bad_nonce"],
        "watch_bad_nonce",
    );
    check(
        outcome(watch_request("litecoin", &eth, &block, 12, 7), |r| to_serde(&r)),
        &section["watch_bad_chain"],
        "watch_bad_chain",
    );
    check(
        outcome(submit_external_tx(), |_| json!(null)),
        &section["submit"],
        "submit",
    );
}

#[test]
fn svm_lab_parity() {
    use fortress_bridge_tools::svm_lab::*;
    use fortress_bridge_tools::wallet::ed25519_sign;
    let fx = fixture();
    let section = &fx["svm_lab"];
    let trace = section["trace"].as_array().unwrap();
    let sender = section["sender"].as_str().unwrap().to_string();
    let recipient = section["recipient"].as_str().unwrap().to_string();
    let sender_seed = [0x51u8; 32];
    let recipient_seed = [0x52u8; 32];
    let mut lab = SVMTransferLab::new(
        &[(sender.clone(), 1_000_000), (recipient.clone(), 500)],
        "fortress-svm-lab",
    )
    .unwrap();
    let mut step = 0usize;
    let mut next = |actual: Value| {
        check_step(trace, step, actual);
        step += 1;
    };
    let render_receipt = |r: SVMReceipt| {
        json!({
            "sender": r.sender, "recipient": r.recipient,
            "lamports": r.lamports, "nonce": r.nonce,
            "post_balance": r.post_balance, "simulated": r.simulated,
        })
    };
    let msg = transfer_message(&sender, &recipient, 250_000, 0, "fortress-svm-lab").unwrap();
    let sig = ed25519_sign(&sender_seed, &msg);
    let wa = vec![sender.clone(), recipient.clone()];
    next(outcome(
        lab.submit(&sender, &recipient, 250_000, 0, &sig, Some(&wa)),
        render_receipt,
    ));
    next(outcome(Ok::<_, BridgeError>(lab.snapshot()), |s| to_serde(&s)));
    next(outcome(
        lab.submit(&sender, &recipient, 250_000, 0, &sig, Some(&wa)),
        render_receipt,
    ));
    let msg2 = transfer_message(&sender, &recipient, 900_000, 1, "fortress-svm-lab").unwrap();
    let sig2 = ed25519_sign(&sender_seed, &msg2);
    next(outcome(
        lab.submit(&sender, &recipient, 900_000, 1, &sig2, Some(&wa)),
        render_receipt,
    ));
    let msg3 = transfer_message(&sender, &recipient, 1, 1, "fortress-svm-lab").unwrap();
    let sig3 = ed25519_sign(&sender_seed, &msg3);
    next(outcome(
        lab.submit(&sender, &recipient, 1, 1, &sig3, None),
        render_receipt,
    ));
    let bad_sig = ed25519_sign(&recipient_seed, &msg3);
    next(outcome(
        lab.submit(&sender, &recipient, 1, 1, &bad_sig, Some(&wa)),
        render_receipt,
    ));
    next(outcome(
        transfer_message(&sender, &sender, 1, 0, "fortress-svm-lab"),
        |m| bytes_hex(&m),
    ));
    next(outcome(
        SVMTransferLab::new(&[(SYSTEM_PROGRAM.to_string(), 5)], "fortress-svm-lab"),
        |_| json!(null),
    ));
    next(outcome(
        SVMTransferLab::new(&[("0bad".to_string(), 5)], "fortress-svm-lab"),
        |_| json!(null),
    ));
    next(outcome(
        transfer_message(&sender, &recipient, 250_000, 0, "fortress-svm-lab"),
        |m| bytes_hex(&m),
    ));
    assert_eq!(step, trace.len(), "all svm steps consumed");
}

// ---------------------------------------------------------------------------
// Receipt lab + commitments
// ---------------------------------------------------------------------------

#[test]
fn receipt_lab_parity() {
    use fortress_bridge_tools::commitments::*;
    use fortress_bridge_tools::receipt_lab::*;
    let fx = fixture();
    let section = &fx["receipt_lab"];
    let chain = json_from_serde(&section["chain"]);
    let recorded = section["verify_chain"].as_bool().unwrap();
    let verify = |_: &Json| recorded;
    let receipt = proof_for(&chain, 2, 1, "near-testnet", &verify).unwrap();
    assert_eq!(to_serde(&receipt), section["receipt"], "receipt");
    let receipt_json = json_from_serde(&section["receipt"]);
    let mut spent: Vec<String> = Vec::new();
    let unique = verify_receipt(&chain, &receipt_json, Some(&mut spent), &verify).unwrap();
    assert_eq!(unique, section["unique_id"].as_str().unwrap());
    check(
        outcome(verify_receipt(&chain, &receipt_json, Some(&mut spent), &verify), |u| json!(u)),
        &section["replay"],
        "replay",
    );
    let mut bad_scope = section["receipt"].clone();
    bad_scope["scope"] = json!("MINT");
    check(
        outcome(
            verify_receipt(&chain, &json_from_serde(&bad_scope), Some(&mut Vec::new()), &verify),
            |u| json!(u),
        ),
        &section["bad_scope"],
        "bad_scope",
    );
    let mut bad_block = section["receipt"].clone();
    bad_block["block_hash"] = json!("00".repeat(32));
    check(
        outcome(
            verify_receipt(&chain, &json_from_serde(&bad_block), Some(&mut Vec::new()), &verify),
            |u| json!(u),
        ),
        &section["bad_block"],
        "bad_block",
    );
    check(
        outcome(proof_for(&chain, 2, 1, "", &verify), |r| to_serde(&r)),
        &section["bad_destination"],
        "bad_destination",
    );
    // Commitments.
    let items: Vec<Json> = [json!({"a": 1}), json!({"b": "x"}), json!({"c": [1, 2]})]
        .iter()
        .map(json_from_serde)
        .collect();
    assert_eq!(merkle_root(&[]).unwrap(), section["merkle_empty"].as_str().unwrap());
    let root = merkle_root(&items).unwrap();
    assert_eq!(root, section["merkle_root"].as_str().unwrap());
    let proof = inclusion_proof(&items, 1).unwrap();
    assert_eq!(to_serde(&proof), section["merkle_proof"], "merkle proof");
    assert_eq!(
        verify_inclusion(&items[1], &proof, &root),
        section["merkle_verify_ok"].as_bool().unwrap()
    );
    let wrong_root = merkle_root(&[json_from_serde(&json!({"z": 9}))]).unwrap();
    assert_eq!(
        verify_inclusion(&items[1], &proof, &wrong_root),
        section["merkle_verify_wrong_root"].as_bool().unwrap()
    );
    assert_eq!(
        verify_inclusion(&items[0], &proof, &root),
        section["merkle_verify_wrong_item"].as_bool().unwrap()
    );
}


// ---------------------------------------------------------------------------
// Loopback transport smoke test: the stub-transport tests never
// exercise real sockets; this serves one canned JSON-RPC response
// over a real TCP listener on 127.0.0.1 and drives the real
// HttpTransport through the Solana client.  (HTTPS is not covered
// here -- no local TLS server -- and stays in the unverified range
// recorded in the completion report.)
// ---------------------------------------------------------------------------

#[test]
fn loopback_http_transport() {
    use fortress_bridge_tools::solana_rpc::{SolanaRPC, SolanaRpcLike};
    use fortress_bridge_tools::transport::HttpTransport;
    use std::io::{Read, Write};

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut buf = [0u8; 4096];
        let n = stream.read(&mut buf).unwrap();
        let request = String::from_utf8_lossy(&buf[..n]).to_string();
        let body = r#"{"jsonrpc":"2.0","id":1,"result":{"value":4242}}"#;
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        stream.write_all(response.as_bytes()).unwrap();
        request
    });
    let endpoint = format!("http://127.0.0.1:{port}");
    let mut client = SolanaRPC::new(&endpoint, HttpTransport::new()).unwrap();
    let (user_pub, _) = seed_key(0x52);
    let balance = client.get_balance(&user_pub).unwrap();
    assert_eq!(balance, 4242);
    let request = server.join().unwrap();
    assert!(request.contains("getBalance"), "request line/body: {request}");
}
