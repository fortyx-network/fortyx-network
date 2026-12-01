//! fortress-zkx — zk-STARKs Stage 2 lab driver for the native
//! `starkx_*` transaction family (B1). Sandbox lab tooling only.
//!
//! Commands:
//!   wallet-new --out FILE
//!       Create an ML-DSA-65 wallet file (e.g. a non-admin sender
//!       for gate tests).
//!   sign --home DIR --kind KIND --policy FILE [--amount N]
//!        [--nonce N] [--wallet NAME|PATH] [--port P]
//!       Build + sign a native tx with the home's faucet wallet (or
//!       --wallet). Recipient is the sender itself (the stark family
//!       convention). Without --nonce, the nonce is read from the
//!       chain served on --port (default: the first validator port).
//!   submit --home DIR --port P --file TXFILE
//!       POST the tx to a node's /submit (full admission + trial
//!       application happens node-side; the reply is printed).
//!   drive --home DIR [--rounds N]
//!       Gather the validators' pending pools and finalize them
//!       through BFT rounds until the pools drain (or N rounds ran).
//!   poolstate --home DIR
//!       Print height, tip hash, state root and state.starkx_pool
//!       from the first validator's /chain.
//!   rootbench --home DIR --counts 1000,10000,50000
//!       Time core::state_root over the node0 state with synthetic
//!       starkx_pool commitments/nullifiers injected (Stage 2
//!       state-root growth measurement).

#![allow(dead_code, unused_imports, unused_variables, unused_mut)]

mod admission;
mod coordinator;
mod evm_rpc;
mod exec;
mod guard;
mod http;
mod node;
mod p2p;
mod sjson;
mod tls;
mod wallet;

use coordinator::{Coordinator, Timings};
use fortress_core::json::Json;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::Instant;

struct Args {
    flags: HashMap<String, Option<String>>,
    pos: Vec<String>,
}

impl Args {
    fn parse(argv: &[String]) -> Args {
        let mut flags = HashMap::new();
        let mut pos = Vec::new();
        let mut i = 0;
        while i < argv.len() {
            let a = &argv[i];
            if let Some(name) = a.strip_prefix("--") {
                let value = if i + 1 < argv.len() && !argv[i + 1].starts_with("--") {
                    i += 1;
                    Some(argv[i].clone())
                } else {
                    None
                };
                flags.insert(name.to_string(), value);
            } else {
                pos.push(a.clone());
            }
            i += 1;
        }
        Args { flags, pos }
    }
    fn flag(&self, name: &str) -> Option<&str> {
        self.flags.get(name).and_then(|v| v.as_deref())
    }
    fn home(&self) -> PathBuf {
        PathBuf::from(self.flag("home").unwrap_or("."))
    }
}

fn fail(msg: &str) -> i32 {
    eprintln!("fortress-zkx: {msg}");
    1
}

fn print_json(value: &Json) {
    println!("{}", String::from_utf8_lossy(&value.canonical()));
}

fn load_policy(path: &str) -> Result<Json, String> {
    let text = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
    sjson::parse_strict(text.as_bytes(), sjson::Limits::network())
}

fn wallet_path(home: &Path, flag: Option<&str>) -> PathBuf {
    match flag {
        None => home.join("wallets").join("faucet.json"),
        Some(name) => {
            let candidate = PathBuf::from(name);
            if candidate.exists() {
                candidate
            } else {
                home.join("wallets").join(format!("{name}.json"))
            }
        }
    }
}

fn cmd_wallet_new(args: &Args) -> i32 {
    let out = match args.flag("out") {
        Some(o) => o.to_string(),
        None => return fail("--out is required"),
    };
    match wallet::new_wallet("ML-DSA-65") {
        Ok(w) => {
            if let Err(e) = sjson::save_file(Path::new(&out), &w, true) {
                return fail(&e.0);
            }
            print_json(&w);
            0
        }
        Err(e) => fail(&e.0),
    }
}

fn cmd_sign(args: &Args) -> i32 {
    let home = args.home();
    let kind = match args.flag("kind") {
        Some(k) => k.to_string(),
        None => return fail("--kind is required"),
    };
    let policy = match args.flag("policy") {
        Some(p) => match load_policy(p) {
            Ok(v) => v,
            Err(e) => return fail(&format!("policy load failed: {e}")),
        },
        None => return fail("--policy is required"),
    };
    let wallet_file = wallet_path(&home, args.flag("wallet"));
    let wallet = match wallet::load_wallet(&wallet_file) {
        Ok(w) => w,
        Err(e) => return fail(&e.0),
    };
    let sender = wallet
        .get("address")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    // --to overrides the recipient (default: the sender itself, the
    // stark family convention). Used to fund test wallets with a
    // plain v2 transfer, which `fortress-node send` cannot do on a
    // slim-v2 chain (it signs the v1 format).
    let recipient = args.flag("to").unwrap_or(&sender).to_string();
    let amount: i128 = args.flag("amount").and_then(|v| v.parse().ok()).unwrap_or(0);
    let nonce: i128 = match args.flag("nonce").and_then(|v| v.parse().ok()) {
        Some(n) => n,
        None => {
            // The nonce comes from the node's /starkx view: the full
            // /chain response crosses the sjson complexity limit once
            // a chain carries several statement transactions.
            let coord = match Coordinator::open(&home) {
                Ok(c) => c,
                Err(e) => return fail(&e.0),
            };
            let port = args
                .flag("port")
                .and_then(|v| v.parse().ok())
                .unwrap_or(coord.ports[0]);
            let view = match coord.client.get_json(port, "/starkx") {
                Ok(c) => c,
                Err(e) => return fail(&e.0),
            };
            view.get("nonces")
                .and_then(|n| n.get(&sender))
                .and_then(|v| v.as_int())
                .unwrap_or(0)
                + 1
        }
    };
    match fortress_core::core::create_signed_tx_v2(
        &wallet,
        &recipient,
        amount,
        nonce,
        &kind,
        policy,
        None,
        None,
        true,
    ) {
        Ok(tx) => {
            print_json(&tx);
            0
        }
        Err(e) => fail(&e.0),
    }
}

fn cmd_submit(args: &Args) -> i32 {
    let home = args.home();
    let port: u16 = match args.flag("port").and_then(|v| v.parse().ok()) {
        Some(p) => p,
        None => return fail("--port is required"),
    };
    let file = match args.flag("file") {
        Some(f) => f.to_string(),
        None => return fail("--file is required"),
    };
    let tx = match load_policy(&file) {
        Ok(v) => v,
        Err(e) => return fail(&format!("tx load failed: {e}")),
    };
    let coord = match Coordinator::open(&home) {
        Ok(c) => c,
        Err(e) => return fail(&e.0),
    };
    match coord.client.post_json(port, "/submit", &tx) {
        Ok(reply) => {
            print_json(&reply);
            0
        }
        Err(e) => fail(&e.0),
    }
}

fn cmd_drive(args: &Args) -> i32 {
    let home = args.home();
    let max_rounds: usize = args.flag("rounds").and_then(|v| v.parse().ok()).unwrap_or(20);
    let mut coord = match Coordinator::open(&home) {
        Ok(c) => c,
        Err(e) => return fail(&e.0),
    };
    for round in 0..max_rounds {
        let mut batch: Vec<Json> = Vec::new();
        let mut seen = std::collections::HashSet::new();
        for port in coord.ports.clone() {
            if let Ok(reply) = coord.client.get_json(port, "/pending") {
                if let Some(list) = reply.get("pending").and_then(|p| p.as_list()) {
                    for tx in list {
                        if seen.insert(fortress_core::json::digest(tx)) {
                            batch.push(tx.clone());
                        }
                    }
                }
            }
        }
        if batch.is_empty() {
            eprintln!("fortress-zkx: pools drained after {round} round(s)");
            return 0;
        }
        eprintln!(
            "fortress-zkx: finalizing {} pooled tx(s) in round {}",
            batch.len(),
            round + 1
        );
        let mut timings = Timings::new();
        let result = coord.finalize_bft(&batch, &mut timings, None, None);
        coord.settle_commits(Some(std::time::Duration::from_secs(30)));
        match result {
            Ok(receipt) => print_json(&receipt),
            Err(e) => return fail(&e.0),
        }
    }
    fail("pools did not drain within the round budget")
}

fn cmd_poolstate(args: &Args) -> i32 {
    let home = args.home();
    let coord = match Coordinator::open(&home) {
        Ok(c) => c,
        Err(e) => return fail(&e.0),
    };
    let port = args
        .flag("port")
        .and_then(|v| v.parse().ok())
        .unwrap_or(coord.ports[0]);
    let view = match coord.client.get_json(port, "/starkx") {
        Ok(c) => c,
        Err(e) => return fail(&e.0),
    };
    let faucet = wallet::load_wallet(&home.join("wallets").join("faucet.json"))
        .unwrap_or(Json::Null);
    let faucet_addr = faucet
        .get("address")
        .and_then(|a| a.as_str())
        .unwrap_or("")
        .to_string();
    let mut out = std::collections::BTreeMap::new();
    out.insert("height".into(), view.get("height").cloned().unwrap_or(Json::Null));
    out.insert("tip_hash".into(), view.get("tip_hash").cloned().unwrap_or(Json::Null));
    out.insert(
        "state_root".into(),
        view.get("state_root").cloned().unwrap_or(Json::Null),
    );
    out.insert(
        "starkx_pool".into(),
        view.get("starkx_pool").cloned().unwrap_or(Json::Null),
    );
    out.insert(
        "balances".into(),
        view.get("balances").cloned().unwrap_or(Json::Null),
    );
    out.insert(
        "faucet_nonce".into(),
        view.get("nonces")
            .and_then(|n| n.get(&faucet_addr))
            .cloned()
            .unwrap_or(Json::Null),
    );
    print_json(&Json::Object(out));
    0
}

fn cmd_rootbench(args: &Args) -> i32 {
    let home = args.home();
    let chain = match sjson::load_file(&home.join("node0").join("chain.json")) {
        Ok(c) => c,
        Err(e) => return fail(&e.0),
    };
    let state = match chain.get("state") {
        Some(s) => s.clone(),
        None => return fail("node0 chain has no state"),
    };
    let counts: Vec<usize> = args
        .flag("counts")
        .unwrap_or("0,1000,10000,50000")
        .split(',')
        .filter_map(|v| v.parse().ok())
        .collect();
    for count in counts {
        let mut s = state.clone();
        if count > 0 {
            if let Some(pool) = s.get_mut("starkx_pool").and_then(|p| p.as_map_mut()) {
                let mut commitments = Vec::with_capacity(count);
                let mut nullifiers = Vec::with_capacity(count);
                for i in 0..count {
                    // Deterministic synthetic words (not real notes):
                    // a counter in the low bytes, tagged in the high
                    // byte so commitments/nullifiers differ.
                    let mut wc = [0u8; 32];
                    wc[0] = 0xC0;
                    wc[24..].copy_from_slice(&(i as u64).to_be_bytes());
                    let mut wn = [0u8; 32];
                    wn[0] = 0x9E;
                    wn[24..].copy_from_slice(&(i as u64).to_be_bytes());
                    commitments.push(Json::Str(format!("0x{}", hex::encode(wc))));
                    nullifiers.push(Json::Str(format!("0x{}", hex::encode(wn))));
                }
                pool.insert("commitments".into(), Json::List(commitments));
                pool.insert("nullifiers".into(), Json::List(nullifiers));
            } else {
                return fail("state has no starkx_pool");
            }
        }
        let mut best = f64::INFINITY;
        for _ in 0..3 {
            let t = Instant::now();
            let _root = fortress_core::core::state_root(&s);
            best = best.min(t.elapsed().as_secs_f64() * 1000.0);
        }
        println!("rootbench entries={count} state_root_ms={best:.2}");
    }
    0
}

fn main() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let argv: Vec<String> = std::env::args().skip(1).collect();
    if argv.is_empty() {
        std::process::exit(fail("a subcommand is required"));
    }
    let args = Args::parse(&argv[1..]);
    let code = match argv[0].as_str() {
        "wallet-new" => cmd_wallet_new(&args),
        "sign" => cmd_sign(&args),
        "submit" => cmd_submit(&args),
        "drive" => cmd_drive(&args),
        "poolstate" => cmd_poolstate(&args),
        "rootbench" => cmd_rootbench(&args),
        other => fail(&format!("unknown subcommand {other}")),
    };
    std::process::exit(code);
}
