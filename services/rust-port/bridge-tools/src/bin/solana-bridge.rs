//! `solana-bridge` -- operator CLI for the wFYX Solana bridge
//! (plan phase 4, Solana leg): the Rust operational form of
//! `solana/wfyx-bridge/client/relayer.py` +
//! `deploy_program.py`, driving the ported coordinator in
//! [`fortress_bridge_tools::solana_coord`].
//!
//! Devnet / local test clusters only -- no real assets.  Keypairs
//! are Solana CLI JSON files kept outside any shipped tree.  Results
//! are printed as JSON on stdout; errors go to stderr with exit 1.

use std::collections::BTreeMap;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use serde_json::{json, Value};

use fortress_bridge_tools::base58::{b58decode_pubkey, b58encode};
use fortress_bridge_tools::chain_state::ChainStateView;
use fortress_bridge_tools::solana::{
    config_pda, decode_config, AttesterSet,
};
use fortress_bridge_tools::solana_coord::SolanaBridgeCoordinator;
use fortress_bridge_tools::solana_deploy::{deploy_program, DeployState};
use fortress_bridge_tools::solana_relayer::{
    keypair_json, load_keypair, relay_burn, relay_mint, setup_bridge, token_amount,
    update_attesters, wait_status, Keypair,
};
use fortress_bridge_tools::solana_rpc::{SolanaRPC, SolanaRpcLike};
use fortress_bridge_tools::transport::HttpTransport;
use fortress_bridge_tools::wallet::Wallet;
use fortress_bridge_tools::{hex_encode, Result as BridgeResult};

const DEFAULT_PROGRAM_ID: &str = "D2jASDJWy22rbddpv7TyhbCwP8oEU2VAanwxorK2YJPD";
const DEVNET_URL: &str = "https://api.devnet.solana.com";
const LOCAL_URL: &str = "http://127.0.0.1:8899";

struct Opts {
    map: BTreeMap<String, String>,
}

impl Opts {
    fn get(&self, name: &str) -> Option<&str> {
        self.map.get(name).map(String::as_str)
    }
    fn require(&self, name: &str) -> Result<&str, String> {
        self.get(name)
            .ok_or_else(|| format!("the following arguments are required: --{name}"))
    }
}

fn parse_opts(argv: &[String]) -> Result<Opts, String> {
    let mut map = BTreeMap::new();
    let mut i = 0;
    while i < argv.len() {
        let flag = argv[i]
            .strip_prefix("--")
            .ok_or_else(|| format!("unrecognized argument: {}", argv[i]))?;
        let value = argv
            .get(i + 1)
            .ok_or_else(|| format!("argument --{flag}: expected one argument"))?;
        map.insert(flag.to_string(), value.clone());
        i += 2;
    }
    Ok(Opts { map })
}

fn rpc_url(opts: &Opts) -> String {
    if let Some(url) = opts.get("rpc-url") {
        return url.to_string();
    }
    match opts.get("cluster") {
        Some("local") => LOCAL_URL.to_string(),
        _ => DEVNET_URL.to_string(),
    }
}

fn program_id(opts: &Opts) -> BridgeResult<[u8; 32]> {
    b58decode_pubkey(opts.get("program-id").unwrap_or(DEFAULT_PROGRAM_ID))
}

fn client(opts: &Opts) -> BridgeResult<SolanaRPC<HttpTransport>> {
    SolanaRPC::new(&rpc_url(opts), HttpTransport::new())
}

fn attester_set(hex_csv: &str) -> BridgeResult<AttesterSet> {
    let keys: Vec<&str> = hex_csv.split(',').map(str::trim).collect();
    AttesterSet::new(&keys)
}

fn attester_set_from_keypairs(paths: &[PathBuf]) -> BridgeResult<(AttesterSet, Vec<Keypair>, Vec<Wallet>)> {
    let mut keypairs = Vec::new();
    let mut hexes = Vec::new();
    for path in paths {
        let kp = load_keypair(path)?;
        hexes.push(hex_encode(&kp.pubkey));
        keypairs.push(kp);
    }
    let hex_refs: Vec<&str> = hexes.iter().map(String::as_str).collect();
    let set = AttesterSet::new(&hex_refs)?;
    let wallets = keypairs
        .iter()
        .map(|kp| Wallet::from_demo_seed(&kp.seed))
        .collect();
    Ok((set, keypairs, wallets))
}

fn path_list(csv: &str) -> Vec<PathBuf> {
    csv.split(',').map(|s| PathBuf::from(s.trim())).collect()
}

/// Fetch + decode the on-chain bridge config; returns
/// (config pubkey, decoded config).
fn read_config(
    rpc: &mut SolanaRPC<HttpTransport>,
    program_id: &[u8; 32],
) -> BridgeResult<([u8; 32], fortress_bridge_tools::solana::BridgeConfig)> {
    let (config, _) = config_pda(program_id);
    let info = rpc
        .get_account_info(&config)?
        .ok_or_else(|| fortress_bridge_tools::BridgeError::new("bridge config not initialised"))?;
    Ok((config, decode_config(&info.data)?))
}

fn print_json(value: &Value) {
    println!("{}", serde_json::to_string_pretty(value).expect("json"));
}

fn cmd_gen_keypair(opts: &Opts) -> Result<(), String> {
    let out = PathBuf::from(opts.require("out")?);
    if out.exists() {
        return Err(format!("refusing to overwrite existing file: {}", out.display()));
    }
    let mut seed = [0u8; 32];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut seed))
        .map_err(|e| format!("cannot read /dev/urandom: {e}"))?;
    let pubkey = fortress_bridge_tools::wallet::ed25519_public_from_seed(&seed);
    let keypair = Keypair { pubkey, seed };
    std::fs::write(&out, keypair_json(&keypair))
        .map_err(|e| format!("cannot write {}: {e}", out.display()))?;
    print_json(&json!({
        "pubkey": b58encode(&pubkey),
        "pubkey_hex": hex_encode(&pubkey),
        "path": out.display().to_string(),
    }));
    Ok(())
}

fn cmd_pubkey(opts: &Opts) -> Result<(), String> {
    let kp = load_keypair(Path::new(opts.require("keypair")?)).map_err(|e| e.to_string())?;
    print_json(&json!({
        "pubkey": b58encode(&kp.pubkey),
        "pubkey_hex": hex_encode(&kp.pubkey),
    }));
    Ok(())
}

fn cmd_config(opts: &Opts) -> Result<(), String> {
    let program = program_id(opts).map_err(|e| e.to_string())?;
    let mut rpc = client(opts).map_err(|e| e.to_string())?;
    let (config, decoded) = read_config(&mut rpc, &program).map_err(|e| e.to_string())?;
    let attesters: Vec<Value> = decoded
        .attesters
        .iter()
        .map(|k| json!({"pubkey": b58encode(k), "pubkey_hex": hex_encode(k)}))
        .collect();
    print_json(&json!({
        "program": b58encode(&program),
        "config": b58encode(&config),
        "authority": b58encode(&decoded.authority),
        "mint": b58encode(&decoded.mint),
        "threshold": decoded.threshold,
        "attesters": attesters,
    }));
    Ok(())
}

fn cmd_balance(opts: &Opts) -> Result<(), String> {
    let mut rpc = client(opts).map_err(|e| e.to_string())?;
    let pubkey = if let Some(path) = opts.get("keypair") {
        load_keypair(Path::new(path)).map_err(|e| e.to_string())?.pubkey
    } else {
        b58decode_pubkey(opts.require("address")?).map_err(|e| e.to_string())?
    };
    let lamports = rpc.get_balance(&pubkey).map_err(|e| e.to_string())?;
    print_json(&json!({"address": b58encode(&pubkey), "lamports": lamports}));
    Ok(())
}

fn cmd_token_amount(opts: &Opts) -> Result<(), String> {
    let program = program_id(opts).map_err(|e| e.to_string())?;
    let mut rpc = client(opts).map_err(|e| e.to_string())?;
    let ata = if let Some(ata) = opts.get("ata") {
        b58decode_pubkey(ata).map_err(|e| e.to_string())?
    } else {
        let (_, config) = read_config(&mut rpc, &program).map_err(|e| e.to_string())?;
        let owner = b58decode_pubkey(opts.require("owner")?).map_err(|e| e.to_string())?;
        fortress_bridge_tools::solana::associated_token_address(&owner, &config.mint)
    };
    let amount = token_amount(&mut rpc, &ata).map_err(|e| e.to_string())?;
    print_json(&json!({"ata": b58encode(&ata), "amount": amount}));
    Ok(())
}

fn cmd_setup(opts: &Opts) -> Result<(), String> {
    let program = program_id(opts).map_err(|e| e.to_string())?;
    let mut rpc = client(opts).map_err(|e| e.to_string())?;
    let payer = load_keypair(Path::new(opts.require("payer")?)).map_err(|e| e.to_string())?;
    let mint = load_keypair(Path::new(opts.require("mint-keypair")?)).map_err(|e| e.to_string())?;
    let attesters = attester_set(opts.require("attesters")?).map_err(|e| e.to_string())?;
    let outcome = setup_bridge(&mut rpc, &program, &payer, &mint, &attesters)
        .map_err(|e| e.to_string())?;
    wait_status(&mut rpc, &outcome.signature, 90.0).map_err(|e| e.to_string())?;
    print_json(&outcome.to_value());
    Ok(())
}

fn cmd_update_attesters(opts: &Opts) -> Result<(), String> {
    let program = program_id(opts).map_err(|e| e.to_string())?;
    let mut rpc = client(opts).map_err(|e| e.to_string())?;
    let payer = load_keypair(Path::new(opts.require("payer")?)).map_err(|e| e.to_string())?;
    let attesters = attester_set(opts.require("attesters")?).map_err(|e| e.to_string())?;
    let signature = update_attesters(&mut rpc, &program, &payer, &attesters)
        .map_err(|e| e.to_string())?;
    wait_status(&mut rpc, &signature, 90.0).map_err(|e| e.to_string())?;
    print_json(&json!({"signature": signature, "threshold": attesters.threshold,
                       "attesters": attesters.keys.iter().map(|k| hex_encode(k)).collect::<Vec<_>>()}));
    Ok(())
}

fn cmd_deploy(opts: &Opts) -> Result<(), String> {
    let mut rpc = client(opts).map_err(|e| e.to_string())?;
    let program_bytes = std::fs::read(opts.require("program-so")?)
        .map_err(|e| format!("cannot read program .so: {e}"))?;
    let program = load_keypair(Path::new(opts.require("program-keypair")?))
        .map_err(|e| e.to_string())?;
    let buffer = load_keypair(Path::new(opts.require("buffer-keypair")?))
        .map_err(|e| e.to_string())?;
    let payer = load_keypair(Path::new(opts.require("payer-keypair")?))
        .map_err(|e| e.to_string())?;
    let state_path = PathBuf::from(opts.require("state")?);
    let mut state = if state_path.exists() {
        let text = std::fs::read_to_string(&state_path)
            .map_err(|e| format!("cannot read state file: {e}"))?;
        let doc: Value = serde_json::from_str(&text)
            .map_err(|e| format!("state file is not valid JSON: {e}"))?;
        DeployState::from_value(&doc)
    } else {
        DeployState::default()
    };
    let pace: f64 = opts
        .get("pace")
        .map(|v| v.parse().map_err(|_| "argument --pace: invalid float".to_string()))
        .transpose()?
        .unwrap_or(0.6);
    let outcome = {
        let state_path = state_path.clone();
        let mut save = |state: &DeployState| {
            let _ = std::fs::write(
                &state_path,
                serde_json::to_string(&state.to_value()).expect("state json"),
            );
        };
        deploy_program(&mut rpc, &program_bytes, &program, &buffer, &payer,
                       &mut state, pace, &mut save)
            .map_err(|e| e.to_string())?
    };
    print_json(&json!({"program": outcome.program, "offset": outcome.offset,
                       "deployed": outcome.deployed_signature}));
    Ok(())
}

/// Shared coordinator assembly for mint / burn / verify-burn.  The
/// coordinator's attester set is the ON-CHAIN config set (the
/// authoritative one); the operator's attester keypair files supply
/// the signing wallets, and every provided key is checked to be a
/// member of the on-chain set, in at least threshold strength,
/// before anything is built.
fn coordinator_for(
    opts: &Opts,
    rpc: &mut SolanaRPC<HttpTransport>,
    program: &[u8; 32],
) -> Result<(SolanaBridgeCoordinator, Vec<Wallet>), String> {
    let paths = path_list(opts.require("attester-keypairs")?);
    let (_subset, keypairs, wallets) =
        attester_set_from_keypairs(&paths).map_err(|e| e.to_string())?;
    let (_, config) = read_config(rpc, program).map_err(|e| e.to_string())?;
    for kp in &keypairs {
        if !config.attesters.contains(&kp.pubkey) {
            return Err(
                "a provided attester keypair is not in the on-chain config attester set"
                    .to_string(),
            );
        }
    }
    if keypairs.len() < config.threshold as usize {
        return Err("fewer attester keypairs provided than the on-chain threshold"
            .to_string());
    }
    let hexes: Vec<String> = config.attesters.iter().map(|k| hex_encode(k)).collect();
    let refs: Vec<&str> = hexes.iter().map(String::as_str).collect();
    let onchain_set = AttesterSet::new(&refs).map_err(|e| e.to_string())?;
    if onchain_set.threshold != config.threshold as usize {
        return Err("on-chain config threshold is not the quorum of its set".to_string());
    }
    let coordinator = SolanaBridgeCoordinator::new(*program, onchain_set, config.mint)
        .map_err(|e| e.to_string())?;
    Ok((coordinator, wallets))
}

fn read_json_file(path: &str) -> Result<Value, String> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("cannot read {path}: {e}"))?;
    serde_json::from_str(&text).map_err(|e| format!("{path} is not valid JSON: {e}"))
}

fn cmd_mint(opts: &Opts) -> Result<(), String> {
    let program = program_id(opts).map_err(|e| e.to_string())?;
    let mut rpc = client(opts).map_err(|e| e.to_string())?;
    let (mut coordinator, wallets) = coordinator_for(opts, &mut rpc, &program)?;
    let intent = read_json_file(opts.require("intent")?)?;
    coordinator.register_intent(&intent).map_err(|e| e.to_string())?;
    let state_doc = read_json_file(opts.require("state")?)?;
    let state = ChainStateView::from_state_json(&state_doc).map_err(|e| e.to_string())?;
    let payer = load_keypair(Path::new(opts.require("payer")?)).map_err(|e| e.to_string())?;
    let lock_id = opts.require("lock-id")?;
    let genesis = opts.require("genesis")?;
    let signature = relay_mint(&mut rpc, &mut coordinator, &state, genesis, lock_id,
                               &wallets, &payer)
        .map_err(|e| e.to_string())?;
    wait_status(&mut rpc, &signature, 90.0).map_err(|e| e.to_string())?;
    let payload = coordinator
        .intents
        .iter()
        .find(|(id, _)| id == lock_id)
        .map(|(_, p)| p.clone())
        .expect("intent registered");
    let dest = b58decode_pubkey(&payload.dest_address).map_err(|e| e.to_string())?;
    let ata = fortress_bridge_tools::solana::associated_token_address(&dest, &coordinator.wfyx_mint);
    let amount = token_amount(&mut rpc, &ata).map_err(|e| e.to_string())?;
    print_json(&json!({"signature": signature, "ata": b58encode(&ata),
                       "token_amount": amount}));
    Ok(())
}

fn cmd_burn(opts: &Opts) -> Result<(), String> {
    let program = program_id(opts).map_err(|e| e.to_string())?;
    let mut rpc = client(opts).map_err(|e| e.to_string())?;
    let (coordinator, _wallets) = coordinator_for(opts, &mut rpc, &program)?;
    let user = load_keypair(Path::new(opts.require("user-keypair")?)).map_err(|e| e.to_string())?;
    let amount: u64 = opts
        .require("amount")?
        .parse()
        .map_err(|_| "argument --amount: invalid integer".to_string())?;
    let signature = relay_burn(&mut rpc, &coordinator, opts.require("lock-id")?, amount,
                               opts.require("fortyx-owner")?, &user.seed)
        .map_err(|e| e.to_string())?;
    wait_status(&mut rpc, &signature, 90.0).map_err(|e| e.to_string())?;
    let ata = fortress_bridge_tools::solana::associated_token_address(&user.pubkey, &coordinator.wfyx_mint);
    let remaining = token_amount(&mut rpc, &ata).map_err(|e| e.to_string())?;
    print_json(&json!({"signature": signature, "ata": b58encode(&ata),
                       "token_amount": remaining}));
    Ok(())
}

fn cmd_verify_burn(opts: &Opts) -> Result<(), String> {
    let program = program_id(opts).map_err(|e| e.to_string())?;
    let mut rpc = client(opts).map_err(|e| e.to_string())?;
    let (mut coordinator, wallets) = coordinator_for(opts, &mut rpc, &program)?;
    let intent = read_json_file(opts.require("intent")?)?;
    coordinator.register_intent(&intent).map_err(|e| e.to_string())?;
    let lock_id = opts.require("lock-id")?;
    let genesis = opts.require("genesis")?;
    let burn_signature = opts.require("burn-signature")?;
    let mut records = Vec::new();
    for wallet in &wallets {
        records.push(
            coordinator
                .attest_release_message(wallet, genesis, lock_id, burn_signature)
                .map_err(|e| e.to_string())?,
        );
    }
    let records_value = Value::Array(records.iter().map(|r| r.to_value()).collect());
    let package = coordinator
        .verify_burn_package(&mut rpc, genesis, lock_id, burn_signature, &records_value)
        .map_err(|e| e.to_string())?;
    print_json(&json!({
        "lock_id": package.lock_id,
        "amount": package.amount,
        "owner": package.owner,
        "burn_tx_signature": package.burn_tx_signature,
        "burner": package.burner,
    }));
    Ok(())
}

fn run() -> Result<(), String> {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let command = argv.first().cloned().unwrap_or_default();
    let opts = parse_opts(&argv[1.min(argv.len())..])?;
    match command.as_str() {
        "gen-keypair" => cmd_gen_keypair(&opts),
        "pubkey" => cmd_pubkey(&opts),
        "config" => cmd_config(&opts),
        "balance" => cmd_balance(&opts),
        "token-amount" => cmd_token_amount(&opts),
        "setup" => cmd_setup(&opts),
        "update-attesters" => cmd_update_attesters(&opts),
        "deploy" => cmd_deploy(&opts),
        "mint" => cmd_mint(&opts),
        "burn" => cmd_burn(&opts),
        "verify-burn" => cmd_verify_burn(&opts),
        _ => Err(format!(
            "usage: solana-bridge <gen-keypair|pubkey|config|balance|token-amount|setup|\
             update-attesters|deploy|mint|burn|verify-burn> [options]"
        )),
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("error: {message}");
            ExitCode::FAILURE
        }
    }
}
