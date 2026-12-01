//! fortress-node — the Rust validator + coordinator for the FORTYX
//! (FORTRESS) devnet protocol, wire-compatible with the Python
//! implementation (`fortress/network.py` is the spec; nothing on the
//! wire changes).
//!
//! Commands:
//!   init     create a devnet home (mirrors `network.py init`)
//!   serve    run one validator node (mirrors `network.py serve`)
//!   send     sign + finalize a transfer through the Rust coordinator
//!   resume   publish the journalled pending block, if any
//!   status   print every node's /status
//!   shadow   stage-3 read-only follower with per-block root checks
//!   bench    sustained finalized-TPS bench (sustained_bench_v200 port)
//!   verify-key  unlock a (possibly vault-encrypted) wallet file and
//!               report its identity (mirrors `fortress.vault verify`)

mod admission;
#[cfg(test)]
mod parverify_bench;
mod bench;
mod coordinator;
mod exec;
mod guard;
mod ecdsa_lab;
mod forte_resource_lab;
mod http;
mod node;
mod p2p;
mod shadow;
mod sjson;
mod tls;
mod wallet;

use coordinator::{Coordinator, Timings};
use fortress_core::core;
use fortress_core::json::{digest, Json};
use fortress_core::Reject;
use guard::RequestGuard;
use http::Server;
use node::Node;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

fn fail(message: &str) -> i32 {
    eprintln!("error: {message}");
    1
}

fn get_str<'a>(value: &'a Json, key: &str) -> Option<&'a str> {
    value.get(key).and_then(|v| v.as_str())
}

fn get_int(value: &Json, key: &str) -> Option<i128> {
    value.get(key).and_then(|v| v.as_int())
}

struct Args {
    positional: Vec<String>,
    flags: BTreeMap<String, Option<String>>,
}

fn parse_args(args: &[String]) -> Args {
    let mut positional = Vec::new();
    let mut flags: BTreeMap<String, Option<String>> = BTreeMap::new();
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if let Some(name) = arg.strip_prefix("--") {
            if i + 1 < args.len() && !args[i + 1].starts_with("--") {
                flags.insert(name.to_string(), Some(args[i + 1].clone()));
                i += 2;
            } else {
                flags.insert(name.to_string(), None);
                i += 1;
            }
        } else {
            positional.push(arg.clone());
            i += 1;
        }
    }
    Args { positional, flags }
}

impl Args {
    fn flag(&self, name: &str) -> Option<&str> {
        self.flags.get(name).and_then(|v| v.as_deref())
    }
    fn has(&self, name: &str) -> bool {
        self.flags.contains_key(name)
    }
    fn home(&self) -> PathBuf {
        PathBuf::from(self.flag("home").unwrap_or(".fortress-network"))
    }
}

fn print_json(value: &Json) {
    println!("{}", String::from_utf8_lossy(&value.canonical()));
}

fn cmd_init(args: &Args) -> i32 {
    let home = args.home();
    let algorithm = args.flag("algorithm").unwrap_or("").to_string();
    let algorithm = if algorithm.is_empty() {
        // identity.resolve_algorithm: ML-DSA-65 by default, fail closed
        // when no PQ engine can generate a key.
        match wallet::new_wallet("ML-DSA-65") {
            Ok(_) => "ML-DSA-65".to_string(),
            Err(exc) => return fail(&exc.0),
        }
    } else {
        algorithm
    };
    let nodes: usize = args.flag("nodes").and_then(|v| v.parse().ok()).unwrap_or(4);
    if nodes != 4 && nodes != 7 {
        return fail("--nodes must be 4 or 7");
    }
    let base_port: i128 = args
        .flag("base-port")
        .and_then(|v| v.parse().ok())
        .unwrap_or(18711);
    let supply: i128 = args
        .flag("genesis-supply")
        .and_then(|v| v.parse().ok())
        .unwrap_or(1_000_000);
    let native_symbol = args.flag("native-symbol");
    if native_symbol.is_some() && native_symbol != Some("FYX") {
        return fail("--native-symbol must be FYX");
    }
    let consensus = args.flag("consensus").unwrap_or("single-round");
    if consensus != "single-round" && consensus != "bft-lab" {
        return fail("--consensus must be single-round or bft-lab");
    }
    let secure = args.has("secure-transport");
    let peer_hosts: Vec<String> = args
        .flags
        .iter()
        .filter(|(k, _)| k.as_str() == "peer-host")
        .filter_map(|(_, v)| v.clone())
        .collect();
    // NOTE: repeated --peer-host flags collapse in this tiny parser;
    // multi-host provisioning is done by the Python tooling in stage 2.
    match run_init(
        &home,
        &algorithm,
        nodes,
        base_port,
        supply,
        native_symbol,
        consensus,
        secure,
        &peer_hosts,
    ) {
        Ok(network) => {
            print_json(&network);
            0
        }
        Err(exc) => fail(&exc.0),
    }
}

fn run_init(
    home: &Path,
    algorithm: &str,
    nodes: usize,
    base_port: i128,
    supply: i128,
    native_symbol: Option<&str>,
    consensus: &str,
    secure: bool,
    peer_hosts: &[String],
) -> Result<Json, Reject> {
    if home.exists() && std::fs::read_dir(home).map(|mut d| d.next().is_some()).unwrap_or(false) {
        return Err(Reject::new(format!(
            "network home {} already exists and is not empty",
            home.display()
        )));
    }
    if !(1_000_000..=500_000_000).contains(&supply) {
        return Err(Reject::new("genesis supply out of research bounds"));
    }
    if secure && consensus != "bft-lab" && !peer_hosts.is_empty() {
        return Err(Reject::new("peer hosts require bft-lab consensus"));
    }
    std::fs::create_dir_all(home.join("wallets"))
        .map_err(|e| Reject::new(format!("cannot create home: {e}")))?;
    let faucet = wallet::new_wallet(algorithm)?;
    sjson::save_file(&home.join("wallets").join("faucet.json"), &faucet, true)?;
    let mut validators: Vec<Json> = Vec::new();
    let mut identities: Vec<Json> = Vec::new();
    for _ in 0..nodes {
        let validator = wallet::new_wallet(algorithm)?;
        let mut identity = BTreeMap::new();
        identity.insert(
            "algorithm".into(),
            Json::Str(get_str(&validator, "algorithm").unwrap_or("").to_string()),
        );
        identity.insert(
            "public_key".into(),
            Json::Str(get_str(&validator, "public_key").unwrap_or("").to_string()),
        );
        identities.push(Json::Object(identity));
        validators.push(validator);
    }
    let faucet_address = get_str(&faucet, "address").unwrap_or("").to_string();
    // Bench homes are built through this init path: the bench's
    // FORTYX_BENCH_TX_FORMAT env selects the genesis transaction
    // format (TX-SLIM design §2.1; absent/empty = v1).
    let bench_tx_format = std::env::var("FORTYX_BENCH_TX_FORMAT")
        .ok()
        .filter(|v| !v.is_empty());
    // v1.8.0: FORTYX_GENESIS_EVM_MODE=evm-cancun-v1 opts a NEW genesis into
    // the EVM integration (requires slim-v2). Absent/empty = v1.7.x genesis,
    // byte-identical to before.
    let evm_mode = std::env::var("FORTYX_GENESIS_EVM_MODE")
        .ok()
        .filter(|v| !v.is_empty());
    // Stage 4: FORTYX_GENESIS_FORTE_RESOURCES=send-resource-v1 opts a NEW
    // genesis into FORTE resource sends. Absent/empty = disabled (the
    // v1.8.2 deploy/execution rules).
    let forte_resources = std::env::var("FORTYX_GENESIS_FORTE_RESOURCES")
        .ok()
        .filter(|v| !v.is_empty());
    // Native ECDSA: FORTYX_GENESIS_ECDSA_MODE=ecdsa-secp256k1-v1 opts a
    // NEW genesis into native secp256k1 accounts. Absent/empty =
    // disabled (the v1.8.2 identity rules).
    let ecdsa_mode = std::env::var("FORTYX_GENESIS_ECDSA_MODE")
        .ok()
        .filter(|v| !v.is_empty());
    let mut chain = core::make_genesis_ext(
        &faucet_address,
        &identities,
        supply,
        native_symbol,
        bench_tx_format.as_deref(),
        evm_mode.as_deref(),
        forte_resources.as_deref(),
        ecdsa_mode.as_deref(),
    )?;
    let genesis_hash = chain
        .get("genesis")
        .and_then(|g| get_str(g, "hash"))
        .unwrap_or("")
        .to_string();
    let mut origin = BTreeMap::new();
    origin.insert("initial_address".into(), Json::Str(faucet_address));
    origin.insert("supply".into(), Json::Int(supply));
    if let Some(map) = chain.as_map_mut() {
        map.insert("origin".into(), Json::Object(origin));
    }
    for (i, validator) in validators.iter().enumerate() {
        let dir = home.join(format!("node{}", i));
        std::fs::create_dir_all(&dir)
            .map_err(|e| Reject::new(format!("cannot create node dir: {e}")))?;
        sjson::save_file(&dir.join("chain.json"), &chain, false)?;
        sjson::save_file(&dir.join("validator.json"), validator, true)?;
        sjson::save_file(&dir.join("locks.json"), &Json::obj(), false)?;
        let mut bft_state = BTreeMap::new();
        bft_state.insert("votes".into(), Json::obj());
        bft_state.insert("locked".into(), Json::obj());
        bft_state.insert("locked_round".into(), Json::obj());
        sjson::save_file(&dir.join("bft.json"), &Json::Object(bft_state), false)?;
    }
    if secure {
        tls::generate_transport(home, nodes, peer_hosts)?;
    }
    let mut network = BTreeMap::new();
    network.insert("validator_count".into(), Json::Int(nodes as i128));
    network.insert("algorithm".into(), Json::Str(algorithm.to_string()));
    network.insert("genesis_hash".into(), Json::Str(genesis_hash));
    network.insert("base_port".into(), Json::Int(base_port));
    network.insert(
        "transport".into(),
        Json::Str(if secure { "mtls" } else { "loopback-http" }.to_string()),
    );
    network.insert("consensus".into(), Json::Str(consensus.to_string()));
    network.insert("encrypted_keys".into(), Json::Bool(false));
    network.insert(
        "peer_hosts".into(),
        Json::List(peer_hosts.iter().map(|h| Json::Str(h.clone())).collect()),
    );
    network.insert(
        "native_symbol".into(),
        native_symbol.map(|s| Json::Str(s.to_string())).unwrap_or(Json::Null),
    );
    network.insert(
        "tx_format".into(),
        bench_tx_format.map(Json::Str).unwrap_or(Json::Null),
    );
    if let Some(mode) = evm_mode {
        network.insert("evm_mode".into(), Json::Str(mode));
    }
    network.insert(
        "forte_resources".into(),
        forte_resources.map(Json::Str).unwrap_or(Json::Null),
    );
    let network = Json::Object(network);
    sjson::save_file(&home.join("network.json"), &network, false)?;
    Ok(network)
}

fn cmd_serve(args: &Args) -> i32 {
    let home = args.home();
    let network = match sjson::load_file(&home.join("network.json")) {
        Ok(network) => network,
        Err(exc) => return fail(&exc.0),
    };
    let node_index: usize = match args.flag("node").and_then(|v| v.parse().ok()) {
        Some(index) => index,
        None => return fail("--node is required"),
    };
    let base_port = get_int(&network, "base_port").unwrap_or(18711);
    let port: u16 = args
        .flag("port")
        .and_then(|v| v.parse().ok())
        .unwrap_or((base_port + node_index as i128) as u16);
    let peer_hosts = network
        .get("peer_hosts")
        .and_then(|h| h.as_list())
        .cloned()
        .unwrap_or_default();
    let bind = args
        .flag("bind")
        .map(|s| s.to_string())
        .or_else(|| {
            peer_hosts
                .get(node_index)
                .and_then(|h| h.as_str())
                .map(|s| s.to_string())
        })
        .unwrap_or_else(|| "127.0.0.1".to_string());
    let mtls = get_str(&network, "transport") == Some("mtls");
    let node_dir = home.join(format!("node{}", node_index));
    // Key policy (fortress.key_policy): 0600 unconditionally; a
    // non-loopback bind refuses plaintext keys unless the operator set
    // FORTYX_ALLOW_PLAINTEXT_KEYS=1 (devnet lab keys).
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = std::fs::metadata(node_dir.join("validator.json")) {
            if meta.permissions().mode() & 0o077 != 0 {
                return fail("validator key file must be 0600");
            }
        }
    }
    let loopback = bind == "127.0.0.1" || bind == "localhost";
    if !loopback {
        if !mtls {
            return fail("non-loopback bind requires mTLS transport");
        }
        let record = sjson::load_file(&node_dir.join("validator.json")).unwrap_or(Json::Null);
        let plaintext = record.get("private_key").is_some();
        if plaintext && std::env::var("FORTYX_ALLOW_PLAINTEXT_KEYS").ok().as_deref() != Some("1") {
            return fail(
                "refusing to serve a plaintext validator key on a non-loopback bind (set FORTYX_ALLOW_PLAINTEXT_KEYS=1 for a devnet lab)",
            );
        }
    }
    let genesis_hash = get_str(&network, "genesis_hash").unwrap_or("").to_string();
    let consensus = get_str(&network, "consensus").unwrap_or("single-round").to_string();
    let mut node = match Node::new(&node_dir, &genesis_hash, &consensus) {
        Ok(node) => node,
        Err(exc) => return fail(&exc.0),
    };
    // Public P2P plane (FORTYX_P2P=on): the node reports locally
    // final facts on the announce bus; the plane bridge consumes
    // them on its own thread. With the plane off the bus has no
    // consumer and behaviour is unchanged.
    let bus = Arc::new(node::AnnounceBus::new());
    node.set_announce_bus(bus.clone());
    let node = Arc::new(Mutex::new(node));
    let guard = Arc::new(RequestGuard::from_env());
    let handler = node::make_handler(node.clone(), guard.clone());
    let tls_config = if mtls {
        match tls::server_config(&home, &format!("node{}", node_index)) {
            Ok(config) => Some(config),
            Err(exc) => return fail(&exc.0),
        }
    } else {
        None
    };
    let listener = match std::net::TcpListener::bind((bind.as_str(), port)) {
        Ok(listener) => listener,
        Err(exc) => return fail(&format!("cannot bind {bind}:{port}: {exc}")),
    };
    eprintln!(
        "fortress-node serving node{} on {}:{} (transport {})",
        node_index,
        bind,
        port,
        if mtls { "mtls" } else { "loopback-http" }
    );
    // Start (or record the off state of) the public P2P plane. This
    // never fails serve: a plane problem degrades to a status file
    // entry and a log line.
    p2p::maybe_start(&home, &network, node.clone(), bus);
    Server::new(listener, handler, guard, tls_config).serve_forever()
}

fn cmd_send(args: &Args) -> i32 {
    let home = args.home();
    let to = match args.flag("to") {
        Some(to) => to.to_string(),
        None => return fail("--to is required"),
    };
    let amount: i128 = match args.flag("amount").and_then(|v| v.parse().ok()) {
        Some(amount) => amount,
        None => return fail("--amount is required"),
    };
    let from = args.flag("from-wallet").unwrap_or("faucet").to_string();
    let wallet_path = {
        let candidate = PathBuf::from(&from);
        if candidate.exists() {
            candidate
        } else {
            home.join("wallets").join(format!("{from}.json"))
        }
    };
    let wallet = match wallet::load_wallet(&wallet_path) {
        Ok(wallet) => wallet,
        Err(exc) => return fail(&exc.0),
    };
    let mut coord = match Coordinator::open(&home) {
        Ok(coord) => coord,
        Err(exc) => return fail(&exc.0),
    };
    // Optional (default OFF): merge the nodes' pending pools —
    // candidate txs admitted through the full validation path, e.g.
    // received over the public P2P plane — ahead of this send, so a
    // gossiped tx can be proposed for inclusion. Each pooled tx was
    // validated against the chain state when admitted; the proposal
    // path re-validates the whole batch anyway.
    let mut pooled: Vec<Json> = Vec::new();
    if args.has("include-pending") {
        let mut seen = std::collections::HashSet::new();
        for port in coord.ports.clone() {
            if let Ok(reply) = coord.client.get_json(port, "/pending") {
                if let Some(list) = reply.get("pending").and_then(|p| p.as_list()) {
                    for tx in list {
                        if seen.insert(digest(tx)) {
                            pooled.push(tx.clone());
                        }
                    }
                }
            }
        }
        pooled.truncate(99);
    }
    let chain = match coord.verified_chain() {
        Ok(chain) => chain,
        Err(exc) => return fail(&exc.0),
    };
    let sender = get_str(&wallet, "address").unwrap_or("").to_string();
    // Pooled txs from this sender apply first, so the send's default
    // nonce continues after them.
    let pooled_from_sender = pooled
        .iter()
        .filter(|tx| get_str(tx, "sender") == Some(sender.as_str()))
        .count() as i128;
    let nonce = args
        .flag("nonce")
        .and_then(|v| v.parse().ok())
        .unwrap_or_else(|| {
            chain
                .get("state")
                .and_then(|s| s.get("nonces"))
                .and_then(|n| n.get(&sender))
                .and_then(|v| v.as_int())
                .unwrap_or(0)
                + 1
                + pooled_from_sender
        });
    let tx = match core::create_signed_tx(&wallet, &to, amount, nonce, "transfer", Json::obj(), None, None) {
        Ok(tx) => tx,
        Err(exc) => return fail(&exc.0),
    };
    let mut txs = pooled;
    txs.push(tx);
    let mut timings = Timings::new();
    let result = if get_str(&coord.network, "consensus") == Some("bft-lab") {
        coord.finalize_bft(&txs, &mut timings, None, None)
    } else {
        coord.finalize(&txs)
    };
    // v1.7.8 (fix 6): the receipt returns at quorum; let the remaining
    // /commit deliveries finish before this process exits.
    coord.settle_commits(Some(std::time::Duration::from_secs(30)));
    match result {
        Ok(receipt) => {
            print_json(&receipt);
            0
        }
        Err(exc) => fail(&exc.0),
    }
}

fn cmd_verify_key(args: &Args) -> i32 {
    let path = match args.positional.first() {
        Some(path) => PathBuf::from(path),
        None => return fail("usage: fortress-node verify-key <wallet.json>"),
    };
    let record = match sjson::load_file(&path) {
        Ok(record) => record,
        Err(exc) => return fail(&exc.0),
    };
    let encrypted = record.get("vault").is_some();
    // load_wallet performs the full vault keypair self-check (address
    // derivation + sign/verify of the vault challenge) before
    // returning, so reaching this point means the key is usable.
    let wallet = match wallet::load_wallet(&path) {
        Ok(wallet) => wallet,
        Err(exc) => return fail(&exc.0),
    };
    let mut out = BTreeMap::new();
    out.insert(
        "address".into(),
        Json::Str(get_str(&wallet, "address").unwrap_or("").to_string()),
    );
    out.insert(
        "algorithm".into(),
        Json::Str(get_str(&wallet, "algorithm").unwrap_or("").to_string()),
    );
    out.insert("encrypted".into(), Json::Bool(encrypted));
    out.insert("keypair_check".into(), Json::Str("ok".to_string()));
    print_json(&Json::Object(out));
    0
}

fn cmd_sync(args: &Args) -> i32 {
    let home = args.home();
    let from_port: u16 = match args.flag("from-port").and_then(|v| v.parse().ok()) {
        Some(port) => port,
        None => return fail("--from-port is required"),
    };
    let to_port: u16 = match args.flag("to-port").and_then(|v| v.parse().ok()) {
        Some(port) => port,
        None => return fail("--to-port is required"),
    };
    let coord = match Coordinator::open(&home) {
        Ok(coord) => coord,
        Err(exc) => return fail(&exc.0),
    };
    let chain = match coord.client.get_json_large(from_port, "/chain") {
        Ok(chain) => chain,
        Err(exc) => return fail(&exc.0),
    };
    let destination = match coord.client.get_json(to_port, "/status") {
        Ok(status) => status,
        Err(exc) => return fail(&exc.0),
    };
    let genesis_hash = get_str(&destination, "genesis_hash").unwrap_or("").to_string();
    if chain.get("genesis").and_then(|g| get_str(g, "hash")).unwrap_or("") != genesis_hash {
        return fail("different trusted genesis");
    }
    let mut payload = BTreeMap::new();
    payload.insert("genesis_hash".into(), Json::Str(genesis_hash));
    payload.insert("chain".into(), chain);
    match coord.client.post_json(to_port, "/sync", &Json::Object(payload)) {
        Ok(status) => {
            print_json(&status);
            0
        }
        Err(exc) => fail(&exc.0),
    }
}

fn cmd_resume(args: &Args) -> i32 {
    let home = args.home();
    let mut coord = match Coordinator::open(&home) {
        Ok(coord) => coord,
        Err(exc) => return fail(&exc.0),
    };
    match coord.resume() {
        Ok(receipt) => {
            print_json(&receipt);
            0
        }
        Err(exc) => fail(&exc.0),
    }
}

fn cmd_status(args: &Args) -> i32 {
    let home = args.home();
    let coord = match Coordinator::open(&home) {
        Ok(coord) => coord,
        Err(exc) => return fail(&exc.0),
    };
    let mut out = Vec::new();
    for port in &coord.ports {
        match coord.client.get_json(*port, "/status") {
            Ok(status) => out.push(status),
            Err(exc) => {
                let mut entry = BTreeMap::new();
                entry.insert("port".into(), Json::Int(*port as i128));
                entry.insert("error".into(), Json::Str(exc.0));
                out.push(Json::Object(entry));
            }
        }
    }
    print_json(&Json::List(out));
    0
}

fn cmd_shadow(args: &Args) -> i32 {
    let home = args.home();
    let shadow_home = PathBuf::from(
        args.flag("shadow-home").unwrap_or(".fortress-shadow"),
    );
    let max_blocks: i128 = args
        .flag("max-blocks")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    let timeout_secs: u64 = args
        .flag("timeout-secs")
        .and_then(|v| v.parse().ok())
        .unwrap_or(120);
    match shadow::run_shadow(&home, &shadow_home, max_blocks, timeout_secs) {
        Ok(outcome) => {
            let mut out = BTreeMap::new();
            out.insert("height".into(), Json::Int(outcome.height));
            out.insert("blocks_verified".into(), Json::Int(outcome.blocks_verified as i128));
            out.insert("tip".into(), Json::Str(outcome.tip));
            out.insert("state_root".into(), Json::Str(outcome.state_root));
            print_json(&Json::Object(out));
            0
        }
        Err((code, message)) => {
            eprintln!("shadow: {message}");
            code
        }
    }
}

fn cmd_bench(args: &Args) -> i32 {
    let home = args.home();
    let params = bench::BenchParams {
        seconds: args.flag("seconds").and_then(|v| v.parse().ok()).unwrap_or(10),
        target_tps: args.flag("target-tps").and_then(|v| v.parse().ok()).unwrap_or(1000),
        txs_per_block: args
            .flag("txs-per-block")
            .and_then(|v| v.parse().ok())
            .unwrap_or(40),
        concentrated: args.has("concentrated"),
        contract_heavy: args.has("contract-heavy"),
    };
    match bench::run_bench(&home, &params) {
        Ok(result) => {
            println!("{result}");
            if let Some(output) = args.flag("output") {
                let _ = std::fs::write(output, result.to_string());
            }
            0
        }
        Err(exc) => fail(&exc.0),
    }
}

fn main() {
    // The public plane's libp2p stack pulls rustls' aws-lc-rs
    // provider into this process alongside the ring provider this
    // node has always used for BFT mTLS; with two providers present
    // rustls refuses to auto-select and panics. Pin ring — the node's
    // existing provider — as the process default before anything
    // builds a TLS config. (The plane's QUIC/TLS then also runs on
    // ring; see docs/P2P_INTEGRATION_20261117.md.)
    let _ = rustls::crypto::ring::default_provider().install_default();
    let argv: Vec<String> = std::env::args().skip(1).collect();
    if argv.is_empty() {
        eprintln!("usage: fortress-node <init|serve|send|resume|status|shadow|bench|verify-key> [--home DIR] ...");
        std::process::exit(2);
    }
    let args = parse_args(&argv[1..]);
    let code = match argv[0].as_str() {
        "init" => cmd_init(&args),
        "serve" => cmd_serve(&args),
        "send" => cmd_send(&args),
        "sync" => cmd_sync(&args),
        "resume" => cmd_resume(&args),
        "status" => cmd_status(&args),
        "shadow" => cmd_shadow(&args),
        "bench" => cmd_bench(&args),
        "forte-resource-addresses" => match forte_resource_lab::addresses(&args.home()) {
            Ok(result) => { println!("{}", String::from_utf8_lossy(&result.canonical())); 0 }
            Err(error) => fail(&error.0),
        },
        "forte-resource-lab" => match args.flag("fixture") {
            Some(fixture) => match forte_resource_lab::run(&args.home(), Path::new(fixture)) {
                Ok(result) => { println!("{}", String::from_utf8_lossy(&result.canonical())); 0 }
                Err(error) => fail(&error.0),
            },
            None => fail("--fixture is required"),
        },
        "ecdsa-lab" => match ecdsa_lab::run(&args.home()) {
            Ok(result) => { println!("{}", String::from_utf8_lossy(&result.canonical())); 0 }
            Err(error) => fail(&error.0),
        },
        "verify-key" => cmd_verify_key(&args),
        other => {
            eprintln!("unknown command: {other}");
            2
        }
    };
    std::process::exit(code);
}
