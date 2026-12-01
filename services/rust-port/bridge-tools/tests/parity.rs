//! Byte-parity tests against the Python bridge tools.
//!
//! Fixtures in `tests/fixtures/parity.json` were produced by
//! `tools/gen_fixtures.py` running the real Python modules of
//! `app-v182-src` over fixed inputs.  Every test replays the same
//! inputs through this crate and compares outputs byte-for-byte
//! (account lists, instruction data, serialised transactions).

use serde_json::Value;
use sha2::{Digest, Sha256};

use fortress_bridge_tools::base58::{b58decode, b58decode_pubkey, b58encode};
use fortress_bridge_tools::canonical::{digest, Json};
use fortress_bridge_tools::internal;
use fortress_bridge_tools::near;
use fortress_bridge_tools::solana::{self, AttesterSet, Instruction};
use fortress_bridge_tools::BridgeError;

fn fixtures() -> Value {
    let raw = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/parity.json"
    ))
    .expect("parity fixtures present");
    serde_json::from_str(&raw).expect("fixtures are valid JSON")
}

fn hx(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}
fn hx32(s: &str) -> [u8; 32] {
    hx(s).try_into().unwrap()
}
fn hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect()
}
/// The generator's H(label) = sha256(label).
fn h(label: &str) -> [u8; 32] {
    Sha256::digest(label.as_bytes()).into()
}
fn s(v: &Value) -> String {
    v.as_str().unwrap().to_string()
}

const GENESIS: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const LOCK_ID: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const PROGRAM_B58: &str = "D2jASDJWy22rbddpv7TyhbCwP8oEU2VAanwxorK2YJPD";

fn program_id() -> [u8; 32] {
    b58decode_pubkey(PROGRAM_B58).unwrap()
}

fn ix_json(ix: &Instruction) -> Value {
    serde_json::json!({
        "program_id": hex(&ix.program_id),
        "accounts": ix.accounts.iter().map(|(k, sg, w)| serde_json::json!([hex(k), sg, w])).collect::<Vec<_>>(),
        "data": hex(&ix.data),
    })
}

// ------------------------------------------------------------------ base58

#[test]
fn base58_parity() {
    let fx = fixtures();
    for case in fx["b58_encode"].as_array().unwrap() {
        let input = hx(&s(&case["input"]));
        assert_eq!(b58encode(&input), s(&case["output"]), "encode {input:?}");
    }
    for case in fx["b58_decode"].as_array().unwrap() {
        let input = s(&case["input"]);
        match (case.get("output"), case.get("error")) {
            (Some(out), _) => assert_eq!(hex(&b58decode(&input).unwrap()), s(out)),
            (_, Some(_)) => assert!(b58decode(&input).is_err(), "decode {input} must fail"),
            _ => panic!("fixture case without output/error"),
        }
    }
    let c = &fx["b58_constants"];
    assert_eq!(hex(&solana::token_program_id()), s(&c["token_program"]));
    assert_eq!(hex(&solana::ata_program_id()), s(&c["ata_program"]));
    assert_eq!(hex(&solana::ed25519_program_id()), s(&c["ed25519_program"]));
    assert_eq!(hex(&solana::sysvar_instructions_id()), s(&c["sysvar_instructions"]));
    assert_eq!(hex(&solana::sysvar_rent_id()), s(&c["sysvar_rent"]));
    assert_eq!(solana::SYSTEM_PROGRAM_ID, [0u8; 32]);
}

// --------------------------------------------------------------------- PDA

#[test]
fn pda_parity() {
    let fx = fixtures();
    let pid = program_id();
    for case in fx["pda"]["named"].as_array().unwrap() {
        let (addr, bump) = match s(&case["name"]).as_str() {
            "config" => solana::config_pda(&pid),
            "mint_authority" => solana::mint_authority_pda(&pid),
            "processed_lock" => solana::processed_lock_pda(&pid, LOCK_ID).unwrap(),
            "burn_record" => solana::burn_record_pda(&pid, LOCK_ID).unwrap(),
            "ata" => {
                let got = solana::associated_token_address(&h("owner-a"), &h("mint-a"));
                assert_eq!(hex(&got), s(&case["address"]));
                continue;
            }
            other => panic!("unknown named PDA {other}"),
        };
        assert_eq!(hex(&addr), s(&case["address"]), "PDA {}", s(&case["name"]));
        assert_eq!(bump as u64, case["bump"].as_u64().unwrap());
    }
    for case in fx["pda"]["stress"].as_array().unwrap() {
        let seeds: Vec<Vec<u8>> = case["seeds"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| hx(&s(v)))
            .collect();
        let refs: Vec<&[u8]> = seeds.iter().map(|v| v.as_slice()).collect();
        let (addr, bump) = solana::find_program_address(&refs, &hx32(&s(&case["program"]))).unwrap();
        assert_eq!(hex(&addr), s(&case["address"]));
        assert_eq!(bump as u64, case["bump"].as_u64().unwrap());
    }
}

// ---------------------------------------------------------- Solana messages

#[test]
fn solana_messages_parity() {
    let fx = fixtures();
    let m = &fx["sol_messages"]["mint"];
    let built = solana::mint_message(GENESIS, LOCK_ID, 12345, &h("dest"), &h("mint")).unwrap();
    assert_eq!(hex(&built), s(&m["bytes"]));
    let parsed = solana::parse_mint_message(&built).unwrap();
    assert_eq!(parsed.genesis, s(&m["parsed"]["genesis"]));
    assert_eq!(parsed.lock_id, s(&m["parsed"]["lock_id"]));
    assert_eq!(parsed.amount, m["parsed"]["amount"].as_u64().unwrap());
    assert_eq!(hex(&parsed.dest), s(&m["parsed"]["dest"]));
    assert_eq!(hex(&parsed.mint), s(&m["parsed"]["mint"]));

    let r = &fx["sol_messages"]["release"];
    let sig: [u8; 64] = hx(&s(&r["parsed"]["burn_tx_signature"])).try_into().unwrap();
    let built = solana::release_message(GENESIS, LOCK_ID, 777, &sig, "fort1abababababababababababababababababababab").unwrap();
    assert_eq!(hex(&built), s(&r["bytes"]));
    let parsed = solana::parse_release_message(&built).unwrap();
    assert_eq!(parsed.amount, 777);
    assert_eq!(parsed.owner, s(&r["parsed"]["owner"]));
    assert_eq!(parsed.burn_tx_signature, sig);

    for case in fx["sol_messages"]["errors"].as_array().unwrap() {
        assert!(case["error"].as_bool().unwrap());
        let failed = match s(&case["kind"]).as_str() {
            "mint_amount_zero" => solana::mint_message(GENESIS, LOCK_ID, 0, &h("d"), &h("m")).is_err(),
            "mint_amount_over" => solana::mint_message(GENESIS, LOCK_ID, 1 << 63, &h("d"), &h("m")).is_err(),
            "mint_bad_genesis" => solana::mint_message("zz", LOCK_ID, 1, &h("d"), &h("m")).is_err(),
            "parse_mint_short" => solana::parse_mint_message(&[0u8; 10]).is_err(),
            // A 63-byte signature cannot even be expressed against the
            // Rust API's &[u8; 64] parameter; nothing to replay.
            "release_bad_sig_len" => true,
            other => panic!("unknown error case {other}"),
        };
        assert!(failed, "case {} must fail", s(&case["kind"]));
    }
}

// ----------------------------------------------------------- Solana layouts

#[test]
fn solana_layouts_parity() {
    let fx = fixtures();
    let l = &fx["sol_layouts"];
    let dec = &l["config_decoded"];
    let attesters: Vec<[u8; 32]> = dec["attesters"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| hx32(&s(v)))
        .collect();
    let encoded = solana::encode_config(
        &hx32(&s(&dec["authority"])),
        &hx32(&s(&dec["mint"])),
        dec["threshold"].as_u64().unwrap() as u8,
        &attesters,
        dec["config_bump"].as_u64().unwrap() as u8,
        dec["mint_authority_bump"].as_u64().unwrap() as u8,
    );
    assert_eq!(hex(&encoded), s(&l["config_bytes"]));
    let decoded = solana::decode_config(&encoded).unwrap();
    assert_eq!(decoded.attesters, attesters);
    assert_eq!(decoded.threshold as u64, dec["threshold"].as_u64().unwrap());

    let burn = solana::decode_burn_record(&hx(&s(&l["burn_record_raw"]))).unwrap();
    assert_eq!(burn.lock_id, s(&l["burn_record_decoded"]["lock_id"]));
    assert_eq!(burn.amount, l["burn_record_decoded"]["amount"].as_u64().unwrap());
    assert_eq!(hex(&burn.burner), s(&l["burn_record_decoded"]["burner"]));
    assert_eq!(burn.owner, s(&l["burn_record_decoded"]["owner"]));

    let lock = solana::decode_processed_lock(&hx(&s(&l["lock_record_raw"]))).unwrap();
    assert_eq!(lock.lock_id, s(&l["lock_record_decoded"]["lock_id"]));
    assert_eq!(lock.amount, l["lock_record_decoded"]["amount"].as_u64().unwrap());
    assert_eq!(hex(&lock.dest), s(&l["lock_record_decoded"]["dest"]));
}

#[test]
fn attester_thresholds_parity() {
    let fx = fixtures();
    let t = &fx["attester_thresholds"];
    for (name, n) in [("n1", 1usize), ("n2", 2), ("n3", 3), ("n4", 4)] {
        let keys: Vec<String> = (0..n).map(|i| hex(&[i as u8; 32])).collect();
        let refs: Vec<&str> = keys.iter().map(|k| k.as_str()).collect();
        let set = AttesterSet::new(&refs).unwrap();
        assert_eq!(set.threshold as u64, t[name].as_u64().unwrap(), "{name}");
    }
}

// ------------------------------------------------------- Solana instructions

fn att_set(n: usize) -> AttesterSet {
    let keys: Vec<String> = (0..n).map(|i| hex(&h(&format!("attester-{i}")))).collect();
    let refs: Vec<&str> = keys.iter().map(|k| k.as_str()).collect();
    AttesterSet::new(&refs).unwrap()
}

#[test]
fn solana_instructions_parity() {
    let fx = fixtures();
    let pid = program_id();
    let payer = h("payer");
    let (config, _) = solana::config_pda(&pid);
    let mint = h("mint");
    let dest_ata = solana::associated_token_address(&h("dest-owner"), &mint);
    let (lock_pda, _) = solana::processed_lock_pda(&pid, LOCK_ID).unwrap();
    let (burn_pda, _) = solana::burn_record_pda(&pid, LOCK_ID).unwrap();
    let expect = &fx["sol_instructions"];

    let cases: Vec<(&str, Instruction)> = vec![
        ("initialize", solana::bridge_initialize_instruction(&pid, &payer, &config, &mint, &att_set(3))),
        ("initialize_att4", solana::bridge_initialize_instruction(&pid, &payer, &config, &mint, &att_set(4))),
        ("mint", solana::bridge_mint_instruction(&pid, &payer, &config, &mint, &dest_ata, &lock_pda, GENESIS, LOCK_ID, 5000, &h("dest-owner")).unwrap()),
        ("burn", solana::bridge_burn_instruction(&pid, &h("user"), &config, &mint, &dest_ata, &burn_pda, LOCK_ID, 5000, "fort1cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd").unwrap()),
        ("update_attesters", solana::bridge_update_attesters_instruction(&pid, &payer, &config, &att_set(4))),
        ("system_create", solana::system_create_account(&payer, &h("newacct"), 1_000_000, 588, &pid)),
        ("system_transfer", solana::system_transfer(&payer, &h("dest"), 123_456)),
        ("ata_create", solana::ata_create_instruction(&payer, &dest_ata, &h("dest-owner"), &mint)),
    ];
    for (name, ix) in cases {
        assert_eq!(ix_json(&ix), expect[name], "instruction {name}");
    }
}

/// REGRESSION (2026-11-28, BRIDGE_LIVE_RUN_20261128.md): the Python
/// `bridge_initialize_instruction` originally omitted the System
/// Program account; the on-chain program consumes SEVEN accounts and
/// the call failed with NotEnoughAccountKeys.  The fixed behaviour
/// (app-v182-src) is the reference: 7 metas, System Program last.
#[test]
fn initialize_carries_system_program_regression() {
    let pid = program_id();
    let (config, _) = solana::config_pda(&pid);
    let ix = solana::bridge_initialize_instruction(&pid, &h("payer"), &config, &h("mint"), &att_set(3));
    assert_eq!(ix.accounts.len(), 7, "initialize must carry 7 accounts");
    assert_eq!(
        ix.accounts[6],
        (solana::SYSTEM_PROGRAM_ID, false, false),
        "7th account must be the System Program (read-only, non-signer)"
    );
}

#[test]
fn solana_ed25519_instruction_parity() {
    let fx = fixtures();
    let mint_msg = hx(&s(&fx["sol_messages"]["mint"]["bytes"]));
    let rel_msg = hx(&s(&fx["sol_messages"]["release"]["bytes"]));
    let sig1: [u8; 64] = (0..64u8).collect::<Vec<_>>().try_into().unwrap();
    let sig2: [u8; 64] = (0..64u8).rev().collect::<Vec<_>>().try_into().unwrap();
    let ix = solana::ed25519_verify_instruction(&[
        (h("attester-0"), sig1, &mint_msg),
        (h("attester-1"), sig2, &rel_msg),
    ]);
    assert_eq!(hex(&ix.data), s(&fx["sol_ed25519_ix"]["data"]));
    let parsed = solana::parse_ed25519_instruction(&ix.data).unwrap();
    let expected = &fx["sol_ed25519_ix"]["parsed"];
    for (i, (pubkey, sig, msg)) in parsed.iter().enumerate() {
        assert_eq!(hex(pubkey), s(&expected[i][0]));
        assert_eq!(hex(sig), s(&expected[i][1]));
        assert_eq!(hex(msg), s(&expected[i][2]));
    }
}

#[test]
fn solana_transaction_parity() {
    let fx = fixtures();
    let t = &fx["sol_tx"];
    let pid = program_id();
    let payer_pub = hx32(&s(&t["payer_pub"]));
    let payer_seed: [u8; 32] = (0..32u8).collect::<Vec<_>>().try_into().unwrap();
    let (config, _) = solana::config_pda(&pid);
    let mint = h("mint");
    let dest_ata = solana::associated_token_address(&h("dest-owner"), &mint);
    let (lock_pda, _) = solana::processed_lock_pda(&pid, LOCK_ID).unwrap();
    let mint_ix = solana::bridge_mint_instruction(
        &pid, &payer_pub, &config, &mint, &dest_ata, &lock_pda, GENESIS, LOCK_ID, 5000, &h("dest-owner"),
    )
    .unwrap();
    let (tx, sig_b58) = solana::build_transaction(
        &[
            solana::system_transfer(&payer_pub, &h("dest"), 999),
            mint_ix,
        ],
        &payer_pub,
        &h("blockhash"),
        &[(payer_pub, payer_seed)],
    )
    .unwrap();
    assert_eq!(hex(&tx), s(&t["tx"]));
    assert_eq!(sig_b58, s(&t["signature_b58"]));

    let parsed = solana::parse_transaction(&tx).unwrap();
    let p = &t["parsed"];
    assert_eq!(parsed.num_signers as u64, p["num_signers"].as_u64().unwrap());
    assert_eq!(hex(&parsed.blockhash), s(&p["blockhash"]));
    assert_eq!(hex(&parsed.message), s(&t["message"]));
    let keys: Vec<String> = parsed.keys.iter().map(|k| hex(k)).collect();
    let exp_keys: Vec<String> = p["keys"].as_array().unwrap().iter().map(|v| s(v)).collect();
    assert_eq!(keys, exp_keys);
    for (i, ix) in parsed.instructions.iter().enumerate() {
        assert_eq!(hex(&ix.program_id), s(&p["instructions"][i]["program_id"]));
        assert_eq!(hex(&ix.data), s(&p["instructions"][i]["data"]));
        let accs: Vec<String> = ix.accounts.iter().map(|a| hex(a)).collect();
        let exp: Vec<String> = p["instructions"][i]["accounts"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| s(v))
            .collect();
        assert_eq!(accs, exp);
    }
}

// ------------------------------------------------------------ NEAR messages

#[test]
fn near_messages_parity() {
    let fx = fixtures();
    let m = &fx["near_messages"]["mint"];
    let built = near::mint_message(GENESIS, LOCK_ID, 31337, "dest.testnet", "wfyx.testnet").unwrap();
    assert_eq!(hex(&built), s(&m["bytes"]));
    let parsed = near::parse_mint_message(&built).unwrap();
    assert_eq!(parsed.amount, m["parsed"]["amount"].as_u64().unwrap());
    assert_eq!(hex(&parsed.dest_hash), s(&m["parsed"]["dest_hash"]));
    assert_eq!(hex(&parsed.contract_hash), s(&m["parsed"]["contract_hash"]));

    let r = &fx["near_messages"]["release"];
    let built = near::release_message(GENESIS, LOCK_ID, 888, &h("burn-tx"), "fort1efefefefefefefefefefefefefefefefefefefef").unwrap();
    assert_eq!(hex(&built), s(&r["bytes"]));
    let parsed = near::parse_release_message(&built).unwrap();
    assert_eq!(parsed.amount, 888);
    assert_eq!(parsed.owner, s(&r["parsed"]["owner"]));
    assert_eq!(parsed.burn_tx_hash, h("burn-tx"));

    assert_eq!(
        hex(&near::account_hash("dest.testnet").unwrap()),
        s(&fx["near_messages"]["account_hash"])
    );
    for case in fx["near_messages"]["account_ids"].as_array().unwrap() {
        let input = s(&case["input"]);
        match case.get("output") {
            Some(_) => assert!(near::validate_account_id(&input).is_ok(), "{input} must pass"),
            None => assert!(near::validate_account_id(&input).is_err(), "{input} must fail"),
        }
    }
}

// --------------------------------------------------------------- NEAR borsh

fn fc_action() -> near::Action {
    let args = Json::Object(vec![
        ("lock_id".into(), Json::from(LOCK_ID)),
        ("amount".into(), Json::from("5000")),
        (
            "nested".into(),
            Json::Object(vec![
                ("b".into(), Json::Int(1)),
                (
                    "a".into(),
                    Json::Array(vec![Json::Int(1), Json::Int(2), Json::Int(3)]),
                ),
            ]),
        ),
    ]);
    near::function_call_action("mint_wfyx", &args, 100_000_000_000_000, 1)
}

#[test]
fn near_borsh_parity() {
    let fx = fixtures();
    let b = &fx["near_borsh"];
    let cases: Vec<(&str, near::Action)> = vec![
        ("create_account", near::Action::CreateAccount),
        ("deploy_contract", near::Action::DeployContract(vec![0, 97, 115, 109, 1, 0, 0, 0])),
        ("function_call", fc_action()),
        ("transfer", near::Action::Transfer(10u128.pow(24))),
        ("add_key_full", near::Action::AddKey {
            public_key: h("attester-0"),
            access_key_borsh: near::full_access_key_borsh(7),
        }),
        ("add_key_fc", near::Action::AddKey {
            public_key: h("attester-1"),
            access_key_borsh: near::function_call_key_borsh(
                9,
                Some(10u128.pow(25)),
                "wfyx.testnet",
                &["mint_wfyx", "burn_wfyx"],
            ),
        }),
        ("add_key_fc_none", near::Action::AddKey {
            public_key: h("attester-1"),
            access_key_borsh: near::function_call_key_borsh(9, None, "wfyx.testnet", &[]),
        }),
        ("delete_key", near::Action::DeleteKey(h("attester-2"))),
        ("delete_account", near::Action::DeleteAccount("beneficiary.testnet".into())),
    ];
    for (name, action) in cases {
        let bytes = near::action_borsh(&action).unwrap();
        assert_eq!(hex(&bytes), s(&b[name]), "action {name}");
    }
    if let near::Action::FunctionCall { args, .. } = fc_action() {
        assert_eq!(hex(&args), s(&b["fc_args_bytes"]));
    } else {
        panic!("fc_action shape");
    }
}

#[test]
fn near_transaction_parity() {
    let fx = fixtures();
    let t = &fx["near_tx"];
    let seed: [u8; 32] = (0..32u8).rev().collect::<Vec<_>>().try_into().unwrap();
    let pubkey = hx32(&s(&t["pubkey"]));
    let actions = vec![
        fc_action(),
        near::Action::Transfer(10u128.pow(24)),
        near::Action::CreateAccount,
    ];
    let unsigned = near::build_unsigned_transaction(
        "relayer.testnet",
        &pubkey,
        42,
        "wfyx.testnet",
        &h("near-blockhash"),
        &actions,
    )
    .unwrap();
    assert_eq!(hex(&unsigned), s(&t["unsigned"]));
    let (signed, hash_b58) = near::sign_transaction(
        &seed,
        "relayer.testnet",
        42,
        "wfyx.testnet",
        &h("near-blockhash"),
        &actions,
    )
    .unwrap();
    assert_eq!(hex(&signed), s(&t["signed"]));
    assert_eq!(hash_b58, s(&t["tx_hash_b58"]));

    let parsed = near::parse_signed_transaction(&signed).unwrap();
    let p = &t["parsed"];
    assert_eq!(parsed.signer_id, s(&p["signer_id"]));
    assert_eq!(parsed.nonce, p["nonce"].as_u64().unwrap());
    assert_eq!(parsed.receiver_id, s(&p["receiver_id"]));
    assert_eq!(hex(&parsed.block_hash), s(&p["block_hash"]));
    assert_eq!(hex(&parsed.signature), s(&p["signature"]));
    assert_eq!(hex(&parsed.tx_hash), s(&p["tx_hash"]));
    assert_eq!(parsed.actions.len(), 3);
    match &parsed.actions[0] {
        near::ParsedAction::FunctionCall { method_name, gas, deposit, .. } => {
            assert_eq!(method_name, "mint_wfyx");
            assert_eq!(*gas, 100_000_000_000_000);
            assert_eq!(*deposit, 1);
        }
        other => panic!("unexpected first action {other:?}"),
    }
    match &parsed.actions[1] {
        near::ParsedAction::Transfer { deposit } => assert_eq!(*deposit, 10u128.pow(24)),
        other => panic!("unexpected second action {other:?}"),
    }
    assert_eq!(parsed.actions[2], near::ParsedAction::CreateAccount);
}

// ---------------------------------------------------------------- internal

#[test]
fn internal_bridge_parity() {
    let fx = fixtures();
    let i = &fx["internal"];
    let owner = "fort1abababababababababababababababababababab";
    assert_eq!(internal::lock_id_for(None, owner, 7), s(&i["lock_id_none"]));
    assert_eq!(internal::lock_id_for(Some(GENESIS), owner, 7), s(&i["lock_id_genesis"]));
    let lock = internal::LockRef {
        id: LOCK_ID,
        amount: 5000,
        owner,
        dest_evm: "0x1212121212121212121212121212121212121212",
    };
    assert_eq!(
        hex(&internal::attestation_message(Some(GENESIS), "mint", &lock).unwrap()),
        s(&i["attestation_mint"])
    );
    assert_eq!(
        hex(&internal::attestation_message(None, "release", &lock).unwrap()),
        s(&i["attestation_release"])
    );
    assert_eq!(internal::solana_gateway_evm_address(), s(&i["gateway_solana"]));
    assert_eq!(internal::near_gateway_evm_address(), s(&i["gateway_near"]));
    // digest() over a payload with non-ASCII text exercises the
    // CPython ensure_ascii escaping in canonical().
    let payload = Json::Object(vec![
        ("note".into(), Json::from("FORTYX テスト")),
        ("n".into(), Json::Int(1)),
    ]);
    assert_eq!(digest(&payload), s(&i["digest_unicode"]));
    let bad: Result<Vec<u8>, BridgeError> = internal::attestation_message(Some(GENESIS), "bogus", &lock);
    assert!(bad.is_err());
}
