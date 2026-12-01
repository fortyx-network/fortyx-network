//! fortress-core-cli — driver for the stage-1 differential harness and
//! benchmarks. All modes speak JSON on stdout; failures are reported as
//! {"ok": false, "error": "..."} with exit code 1.
//!
//! Modes:
//!   verify-chain --home DIR | --chain FILE
//!   replay-txs   --input FILE   {state, genesis_hash, blocks:[{height, txs}]}
//!   propose      --input FILE   {chain, txs}
//!   genesis      --input FILE   {initial_address, validators, supply, native_symbol, tx_format?, evm_mode?, forte_resources?}
//!   forte-verify                stdin compiled FORTE program JSON (offline)
//!   forte-call                  stdin {contracts,address,function,args,caller,block_height,gas_limit} (offline)
//!   sigcheck                    stdin {algorithm, public_key, message_hex, signature}
//!   sign                        stdin {algorithm, private_key, message_hex}
//!   slh-keygen                  stdin {sk_seed, sk_prf, pk_seed} (hex) —
//!                               FIPS 205 deterministic keygen from the
//!                               three seed components; prints the raw
//!                               secret/public keys for parity checks
//!   bench-spec   --input FILE   {state, genesis_hash, blocks:[{height, txs}]}

use fortress_core::core;
use fortress_core::forte;
use fortress_core::contract;
use fortress_core::crypto;
use fortress_core::json::{digest, Json};
use fortress_core::store;
use std::io::Read;
use std::path::Path;
use std::time::Instant;

fn fail(message: &str) -> ! {
    println!(
        "{}",
        serde_json::json!({"ok": false, "error": message}).to_string()
    );
    std::process::exit(1);
}

fn print_json(value: &Json) {
    match value.to_serde() {
        Ok(v) => println!("{}", serde_json::to_string(&v).unwrap()),
        Err(e) => fail(&e),
    }
}

fn read_input(args: &[String]) -> Json {
    let pos = args.iter().position(|a| a == "--input").unwrap_or_else(|| fail("--input required"));
    let path = args.get(pos + 1).unwrap_or_else(|| fail("--input needs a path"));
    let text = std::fs::read_to_string(path).unwrap_or_else(|e| fail(&format!("read input: {e}")));
    Json::parse(&text).unwrap_or_else(|e| fail(&e))
}

fn read_stdin_json() -> Json {
    let mut text = String::new();
    std::io::stdin()
        .read_to_string(&mut text)
        .unwrap_or_else(|e| fail(&format!("read stdin: {e}")));
    Json::parse(&text).unwrap_or_else(|e| fail(&e))
}

fn obj(entries: Vec<(&str, Json)>) -> Json {
    Json::Object(entries.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mode = args.first().map(|s| s.as_str()).unwrap_or("");
    match mode {
        "forte-verify" => {
            let program = read_stdin_json();
            match forte::verify_program(&program) {
                Ok(()) => print_json(&obj(vec![("ok", Json::Bool(true))])),
                Err(e) => fail(&e.0),
            }
        }
        "forte-call" => {
            let input = read_stdin_json();
            let required = ["contracts", "address", "function", "args", "caller", "block_height", "gas_limit"];
            if !input.key_set_eq(&required) {
                fail("forte-call: invalid request fields");
            }
            let address = input.get("address").and_then(|v| v.as_str()).unwrap_or("");
            let function = input.get("function").and_then(|v| v.as_str()).unwrap_or("");
            let caller = input.get("caller").and_then(|v| v.as_str()).unwrap_or("");
            let height = input.get("block_height").and_then(|v| v.as_int()).unwrap_or(-1);
            match contract::execute_atomic_call(
                input.get("contracts").unwrap(), address, function,
                input.get("args").unwrap(), caller, height,
                input.get("gas_limit").unwrap(),
                // Offline driver: settlement stays enabled, mirroring
                // the reference runtime; the production gate lives in
                // the consensus path (genesis flag), not in this tool.
                true,
            ) {
                Ok((contracts, gas_used, return_value, events)) => {
                    print_json(&obj(vec![
                        ("ok", Json::Bool(true)),
                        ("contracts", contracts),
                        ("gas_used", Json::Int(gas_used)),
                        ("return_value", return_value),
                        ("events", Json::List(events)),
                    ]));
                }
                Err(e) => fail(&e.0),
            }
        }
        "verify-chain" => {
            let chain = if let Some(pos) = args.iter().position(|a| a == "--home") {
                let dir = args.get(pos + 1).unwrap_or_else(|| fail("--home needs a path"));
                store::load_chain_dir(Path::new(dir))
            } else if let Some(pos) = args.iter().position(|a| a == "--chain") {
                let file = args.get(pos + 1).unwrap_or_else(|| fail("--chain needs a path"));
                store::load_chain_file(Path::new(file))
            } else {
                fail("verify-chain needs --home or --chain")
            };
            let chain = chain.unwrap_or_else(|e| fail(&e.0));
            let blocks = chain.get("blocks").and_then(|b| b.as_list()).cloned().unwrap_or_default();
            let mut roots = vec![Json::Str(
                chain
                    .get("genesis")
                    .and_then(|g| g.get("state_root"))
                    .and_then(|r| r.as_str())
                    .unwrap_or("")
                    .to_string(),
            )];
            for block in &blocks {
                roots.push(Json::Str(
                    block
                        .get("state_root")
                        .and_then(|r| r.as_str())
                        .unwrap_or("")
                        .to_string(),
                ));
            }
            match core::verify_chain(&chain) {
                Ok(()) => print_json(&obj(vec![
                    ("ok", Json::Bool(true)),
                    ("blocks", Json::Int(blocks.len() as i128)),
                    ("state_roots", Json::List(roots)),
                    (
                        "final_state_digest",
                        Json::Str(digest(chain.get("state").unwrap_or(&Json::Null))),
                    ),
                ])),
                Err(e) => fail(&e.0),
            }
        }
        "replay-txs" | "bench-spec" => {
            let input = read_input(&args);
            let genesis_hash = input
                .get("genesis_hash")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let blocks = input
                .get("blocks")
                .and_then(|b| b.as_list())
                .cloned()
                .unwrap_or_default();
            let mut state = input.get("state").cloned().unwrap_or(Json::Null);
            let started = Instant::now();
            let mut results = Vec::new();
            let mut total_txs: i128 = 0;
            for block in &blocks {
                let height = block.get("height").and_then(|v| v.as_int()).unwrap_or(0);
                let txs = block
                    .get("txs")
                    .and_then(|t| t.as_list())
                    .cloned()
                    .unwrap_or_default();
                total_txs += txs.len() as i128;
                let mut candidate = state.clone();
                let mut outcome = Ok(());
                for tx in &txs {
                    if let Err(e) = core::apply_tx(&mut candidate, tx, height, Some(&genesis_hash)) {
                        outcome = Err(e);
                        break;
                    }
                }
                match outcome {
                    Ok(()) => {
                        state = candidate;
                        results.push(obj(vec![
                            ("height", Json::Int(height)),
                            ("ok", Json::Bool(true)),
                            ("state_digest", Json::Str(digest(&state))),
                            ("state_root", Json::Str(core::state_root(&state))),
                        ]));
                    }
                    Err(e) => {
                        results.push(obj(vec![
                            ("height", Json::Int(height)),
                            ("ok", Json::Bool(false)),
                            ("error", Json::Str(e.0)),
                        ]));
                        if mode == "bench-spec" {
                            fail("bench-spec block failed");
                        }
                    }
                }
            }
            let elapsed = started.elapsed();
            print_json(&obj(vec![
                ("ok", Json::Bool(true)),
                ("results", Json::List(results)),
                ("txs", Json::Int(total_txs)),
                ("micros", Json::Int(elapsed.as_micros() as i128)),
                ("final_state_digest", Json::Str(digest(&state))),
            ]));
        }
        "propose" => {
            let input = read_input(&args);
            let chain = input.get("chain").cloned().unwrap_or(Json::Null);
            let txs = input
                .get("txs")
                .and_then(|t| t.as_list())
                .cloned()
                .unwrap_or_default();
            match core::proposal(&chain, &txs) {
                Ok((header, candidate)) => print_json(&obj(vec![
                    ("ok", Json::Bool(true)),
                    ("header", header),
                    ("state_digest", Json::Str(digest(&candidate))),
                ])),
                Err(e) => fail(&e.0),
            }
        }
        "commit" => {
            let input = read_input(&args);
            let mut chain = input.get("chain").cloned().unwrap_or(Json::Null);
            let block = input.get("block").cloned().unwrap_or(Json::Null);
            match core::commit(&mut chain, &block) {
                Ok(()) => print_json(&obj(vec![
                    ("ok", Json::Bool(true)),
                    (
                        "state_digest",
                        Json::Str(digest(chain.get("state").unwrap_or(&Json::Null))),
                    ),
                ])),
                Err(e) => fail(&e.0),
            }
        }
        "genesis" => {
            let input = read_input(&args);
            let initial = input
                .get("initial_address")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let validators = input
                .get("validators")
                .and_then(|v| v.as_list())
                .cloned()
                .unwrap_or_default();
            let supply = input.get("supply").and_then(|v| v.as_int()).unwrap_or(0);
            let symbol = input.get("native_symbol").and_then(|v| v.as_str());
            // Optional transaction format (TX-SLIM design §2.1):
            // absent/null = v1, "slim-v2" = v2 genesis.
            let tx_format = input.get("tx_format").and_then(|v| v.as_str());
            // v1.8.0: optional EVM flag ("evm-cancun-v1"); absent = v1.7.x genesis.
            let evm_mode = input.get("evm_mode").and_then(|v| v.as_str());
            // Stage 4: optional resource-send flag ("send-resource-v1");
            // absent = resource sends disabled.
            let forte_resources = input.get("forte_resources").and_then(|v| v.as_str());
            // Native ECDSA: optional flag ("ecdsa-secp256k1-v1");
            // absent = ECDSA accounts disabled.
            let ecdsa_mode = input.get("ecdsa_mode").and_then(|v| v.as_str());
            match core::make_genesis_ext(initial, &validators, supply, symbol, tx_format, evm_mode, forte_resources, ecdsa_mode) {
                Ok(chain) => print_json(&chain),
                Err(e) => fail(&e.0),
            }
        }
        "sigcheck" => {
            let input = read_stdin_json();
            let message = hex::decode(
                input.get("message_hex").and_then(|v| v.as_str()).unwrap_or(""),
            )
            .unwrap_or_default();
            let valid = crypto::verify(
                input.get("algorithm").and_then(|v| v.as_str()).unwrap_or(""),
                input.get("public_key").and_then(|v| v.as_str()).unwrap_or(""),
                &message,
                input.get("signature").and_then(|v| v.as_str()).unwrap_or(""),
            );
            print_json(&obj(vec![("valid", Json::Bool(valid))]));
        }
        "sign" => {
            let input = read_stdin_json();
            let message = hex::decode(
                input.get("message_hex").and_then(|v| v.as_str()).unwrap_or(""),
            )
            .unwrap_or_default();
            match crypto::sign(
                input.get("algorithm").and_then(|v| v.as_str()).unwrap_or(""),
                input.get("private_key").and_then(|v| v.as_str()).unwrap_or(""),
                &message,
            ) {
                Ok(signature) => print_json(&obj(vec![("signature", Json::Str(signature))])),
                Err(e) => fail(&e.0),
            }
        }
        "slh-keygen" => {
            use slh_dsa::signature::Keypair;
            use slh_dsa::{Sha2_128s, SigningKey};
            let input = read_stdin_json();
            let part = |name: &str| {
                hex::decode(input.get(name).and_then(|v| v.as_str()).unwrap_or(""))
                    .unwrap_or_else(|_| fail("bad hex in slh-keygen input"))
            };
            let key = SigningKey::<Sha2_128s>::slh_keygen_internal(
                &part("sk_seed"),
                &part("sk_prf"),
                &part("pk_seed"),
            );
            print_json(&obj(vec![
                (
                    "secret_key",
                    Json::Str(hex::encode(key.to_bytes().as_slice())),
                ),
                (
                    "public_key",
                    Json::Str(hex::encode(key.verifying_key().to_bytes().as_slice())),
                ),
            ]));
        }
        _ => fail("unknown mode"),
    }
}
