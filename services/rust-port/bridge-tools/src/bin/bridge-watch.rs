//! `bridge-watch` -- port of the `external_bridge_watch.py` CLI:
//! FYX external EVM bridge event OBSERVER: no mint or release.

use std::path::Path;
use std::process::ExitCode;

use fortress_bridge_tools::pyjson::py_dumps;
use fortress_bridge_tools::transport::HttpTransport;
use fortress_bridge_tools::watch::{EthereumObserver, ObservationStore};

struct Args {
    rpc_a: String,
    rpc_b: String,
    chain_id: i64,
    contract: String,
    topic0: String,
    tx_hash: String,
    log_index: i64,
    db: String,
}

fn parse_args(argv: &[String]) -> Result<Args, String> {
    let mut args = Args {
        rpc_a: String::new(),
        rpc_b: String::new(),
        chain_id: 0,
        contract: String::new(),
        topic0: String::new(),
        tx_hash: String::new(),
        log_index: 0,
        db: ".fortyx-bridge-observations.sqlite3".to_string(),
    };
    let mut seen: Vec<&str> = Vec::new();
    let mut i = 0;
    while i < argv.len() {
        let flag = argv[i].as_str();
        let value = argv
            .get(i + 1)
            .ok_or_else(|| format!("argument {flag}: expected one argument"))?;
        match flag {
            "--rpc-a" => args.rpc_a = value.clone(),
            "--rpc-b" => args.rpc_b = value.clone(),
            "--chain-id" => {
                args.chain_id = value
                    .parse()
                    .map_err(|_| "argument --chain-id: invalid int value".to_string())?
            }
            "--contract" => args.contract = value.clone(),
            "--topic0" => args.topic0 = value.clone(),
            "--tx-hash" => args.tx_hash = value.clone(),
            "--log-index" => {
                args.log_index = value
                    .parse()
                    .map_err(|_| "argument --log-index: invalid int value".to_string())?
            }
            "--db" => args.db = value.clone(),
            other => return Err(format!("unrecognized argument: {other}")),
        }
        seen.push(flag);
        i += 2;
    }
    for required in [
        "--rpc-a",
        "--rpc-b",
        "--chain-id",
        "--contract",
        "--topic0",
        "--tx-hash",
        "--log-index",
    ] {
        if !seen.contains(&required) {
            return Err(format!("the following arguments are required: {required}"));
        }
    }
    Ok(args)
}

fn run() -> Result<(), String> {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let args = parse_args(&argv)?;
    let observer = EthereumObserver::new(
        &args.rpc_a,
        &args.rpc_b,
        args.chain_id,
        &args.contract,
        &args.topic0,
        HttpTransport::new(),
    )
    .map_err(|e| e.to_string())?;
    let obs = observer
        .observe(&args.tx_hash, args.log_index)
        .map_err(|e| e.to_string())?;
    let fresh = ObservationStore::new(Path::new(&args.db))
        .and_then(|store| store.record(&obs))
        .map_err(|e| e.to_string())?;
    let mut out = obs;
    out["new_observation"] = serde_json::json!(fresh);
    println!("{}", py_dumps(&out, false, Some(2)));
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("bridge-watch: error: {message}");
            ExitCode::FAILURE
        }
    }
}
