//! sepolia-bridge CLI (TESTNET ONLY — Sepolia chain id 11155111).
//!
//! Layout under --root (default: current directory):
//!   .keys/deployer.key      secp256k1 deployer key (0600, pre-existing)
//!   .keys/validators.json   ed25519 validator seeds (0600, init-keys)
//!   .keys/attesters.json    secp256k1 attester keys (0600, init-keys)
//!   lab/state.json          coordinator state
//!   lab/lab_chain.json      lab chain ledger
//!   build/FortyXSepoliaGateway.bin
//!
//! Key material is loaded from files and never printed.

use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use ed25519_dalek::SigningKey as EdSigningKey;
use fortyx_sepolia_bridge::coord::{
    attempt_replay_release, deploy_gateway, describe_balances, execute_release,
    run_inbound, setup_attesters, submit_lock, CoordState, Keys, SEPOLIA_CHAIN_ID,
};
use fortyx_sepolia_bridge::eth::{
    address_of_key, eip55, format_wei, hex_decode, parse_address, parse_eth_to_wei,
};
use fortyx_sepolia_bridge::lab::LabChain;
use fortyx_sepolia_bridge::rpc::{EthRpc, HttpEthRpc};
use k256::ecdsa::SigningKey;

const DEFAULT_ENDPOINTS: &[&str] = &[
    "https://ethereum-sepolia-rpc.publicnode.com",
    "https://sepolia.gateway.tenderly.co",
];

/// The lab user's FORTYX account (continuity with the Solana lab run,
/// whose burn verification named this owner address).
const LAB_FORTYX_USER: &str = "fort1cd180fa4274d9f5e313bb8543671834d0d5d9275";

struct Ctx {
    root: PathBuf,
    state: CoordState,
    lab: LabChain,
}

impl Ctx {
    fn load(root: &Path) -> Result<Ctx, String> {
        let state = read_json(&root.join("lab/state.json")).unwrap_or_default();
        let lab = read_json(&root.join("lab/lab_chain.json")).unwrap_or_default();
        Ok(Ctx {
            root: root.to_path_buf(),
            state,
            lab,
        })
    }
    fn save(&self) -> Result<(), String> {
        write_json(&self.root.join("lab/state.json"), &self.state)?;
        write_json(&self.root.join("lab/lab_chain.json"), &self.lab)?;
        Ok(())
    }
    fn gateway(&self) -> Result<[u8; 20], String> {
        let g = self
            .state
            .gateway
            .as_ref()
            .ok_or("gateway not deployed yet")?;
        parse_address(g)
    }
}

fn read_json<T: serde::de::DeserializeOwned + Default>(path: &Path) -> Option<T> {
    let text = std::fs::read_to_string(path).ok()?;
    serde_json::from_str(&text).ok()
}

fn write_json<T: serde::Serialize>(path: &Path, value: &T) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let text = serde_json::to_string_pretty(value).map_err(|e| e.to_string())?;
    std::fs::write(path, text).map_err(|e| e.to_string())
}

fn random_bytes(n: usize) -> Result<Vec<u8>, String> {
    let mut f = std::fs::File::open("/dev/urandom").map_err(|e| e.to_string())?;
    let mut buf = vec![0u8; n];
    f.read_exact(&mut buf).map_err(|e| e.to_string())?;
    Ok(buf)
}

fn write_secret_json(path: &Path, value: &serde_json::Value) -> Result<(), String> {
    if path.exists() {
        return Err(format!("refusing to overwrite {}", path.display()));
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true).mode(0o600);
    let mut f = opts.open(path).map_err(|e| e.to_string())?;
    use std::io::Write;
    writeln!(f, "{}", serde_json::to_string_pretty(value).unwrap())
        .map_err(|e| e.to_string())?;
    Ok(())
}

fn load_keys(root: &Path) -> Result<Keys, String> {
    let deployer_hex = std::fs::read_to_string(root.join(".keys/deployer.key"))
        .map_err(|e| format!("read deployer key: {e}"))?;
    let deployer_raw = hex_decode(deployer_hex.trim())?;
    let deployer = SigningKey::from_slice(&deployer_raw)
        .map_err(|e| format!("invalid deployer key: {e}"))?;

    let validators: Vec<EdSigningKey> = load_seed_file(&root.join(".keys/validators.json"))?
        .iter()
        .map(|seed| {
            let mut b = [0u8; 32];
            b.copy_from_slice(seed);
            EdSigningKey::from_bytes(&b)
        })
        .collect();
    let attesters: Vec<SigningKey> = load_seed_file(&root.join(".keys/attesters.json"))?
        .iter()
        .map(|raw| SigningKey::from_slice(raw).map_err(|e| format!("bad attester key: {e}")))
        .collect::<Result<_, _>>()?;
    if validators.is_empty() || attesters.is_empty() {
        return Err("validator/attester keys not initialized; run init-keys".into());
    }
    Ok(Keys {
        deployer,
        validators,
        attesters,
    })
}

fn load_seed_file(path: &Path) -> Result<Vec<Vec<u8>>, String> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("read {}: {e}", path.display()))?;
    let values: Vec<String> =
        serde_json::from_str(&text).map_err(|e| format!("parse {}: {e}", path.display()))?;
    values.iter().map(|h| hex_decode(h)).collect()
}

fn rpc_endpoints() -> Vec<String> {
    match std::env::var("SEPOLIA_RPC_ENDPOINTS") {
        Ok(v) => v.split(',').map(|s| s.trim().to_string()).collect(),
        Err(_) => DEFAULT_ENDPOINTS.iter().map(|s| s.to_string()).collect(),
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mut root = PathBuf::from(".");
    let mut rest: Vec<String> = Vec::new();
    let mut i = 1;
    while i < args.len() {
        if args[i] == "--root" && i + 1 < args.len() {
            root = PathBuf::from(&args[i + 1]);
            i += 2;
        } else {
            rest.push(args[i].clone());
            i += 1;
        }
    }
    if let Err(e) = run(&root, &rest) {
        eprintln!("ERROR: {e}");
        std::process::exit(1);
    }
}

fn run(root: &Path, args: &[String]) -> Result<(), String> {
    let cmd = args.get(0).map(|s| s.as_str()).unwrap_or("help");
    match cmd {
        "init-keys" => {
            let vpath = root.join(".keys/validators.json");
            let apath = root.join(".keys/attesters.json");
            let mut validator_seeds = Vec::new();
            for _ in 0..4 {
                validator_seeds.push(fortyx_sepolia_bridge::eth::hex_encode(&random_bytes(32)?));
            }
            let mut attester_keys = Vec::new();
            for _ in 0..3 {
                loop {
                    let raw = random_bytes(32)?;
                    if SigningKey::from_slice(&raw).is_ok() {
                        attester_keys.push(fortyx_sepolia_bridge::eth::hex_encode(&raw));
                        break;
                    }
                }
            }
            write_secret_json(&vpath, &serde_json::json!(validator_seeds))?;
            write_secret_json(&apath, &serde_json::json!(attester_keys))?;
            let keys = load_keys(root)?;
            println!("validators (ed25519 pubkeys):");
            for v in keys.validator_pubkeys() {
                println!(
                    "  {}",
                    fortyx_sepolia_bridge::eth::hex_encode(v.as_bytes())
                );
            }
            println!("attesters (secp256k1 addresses):");
            for a in keys.attester_addresses() {
                println!("  {}", eip55(&a));
            }
            Ok(())
        }
        "deploy" => {
            let mut ctx = Ctx::load(root)?;
            let keys = load_keys(root)?;
            let rpc = HttpEthRpc::new(rpc_endpoints());
            check_chain(&rpc)?;
            let bin_hex = std::fs::read_to_string(root.join("build/FortyXSepoliaGateway.bin"))
                .map_err(|e| format!("read gateway bytecode: {e}"))?;
            let bytecode = hex_decode(bin_hex.trim())?;
            let (addr, tx, receipt) = deploy_gateway(&rpc, &keys, SEPOLIA_CHAIN_ID, &bytecode)?;
            println!("gateway deployed: {addr}");
            println!("deploy tx: {tx}");
            println!(
                "receipt: {}",
                fortyx_sepolia_bridge::coord::receipt_summary(&receipt)
            );
            ctx.state.gateway = Some(addr);
            ctx.state.deploy_tx = Some(tx);
            if let Some(bn) = receipt
                .get("blockNumber")
                .map(|v| fortyx_sepolia_bridge::rpc::parse_u64(v))
                .transpose()?
            {
                ctx.state.scan_from_block = bn;
            }
            ctx.save()
        }
        "setup" => {
            let mut ctx = Ctx::load(root)?;
            let keys = load_keys(root)?;
            let rpc = HttpEthRpc::new(rpc_endpoints());
            check_chain(&rpc)?;
            let gw = ctx.gateway()?;
            let (tx, receipt) = setup_attesters(&rpc, &keys, SEPOLIA_CHAIN_ID, &gw)?;
            println!("setAttesters tx: {tx}");
            println!(
                "receipt: {}",
                fortyx_sepolia_bridge::coord::receipt_summary(&receipt)
            );
            ctx.state.setup_tx = Some(tx);
            ctx.save()
        }
        "lock" => {
            let amount_str = args.get(1).ok_or("usage: lock <amount-eth>")?;
            let amount = parse_eth_to_wei(amount_str)?;
            let mut ctx = Ctx::load(root)?;
            let keys = load_keys(root)?;
            let rpc = HttpEthRpc::new(rpc_endpoints());
            check_chain(&rpc)?;
            let gw = ctx.gateway()?;
            let (lock_id, tx, receipt) =
                submit_lock(&rpc, &keys, SEPOLIA_CHAIN_ID, &gw, amount, LAB_FORTYX_USER, &mut ctx.state)?;
            println!("locked {} ETH ({} wei)", format_wei(amount), amount);
            println!("lock id: {lock_id}");
            println!("lock tx: {tx}");
            println!(
                "receipt: {}",
                fortyx_sepolia_bridge::coord::receipt_summary(&receipt)
            );
            ctx.save()
        }
        "inbound" => {
            let mut ctx = Ctx::load(root)?;
            let keys = load_keys(root)?;
            let endpoints = rpc_endpoints();
            if endpoints.len() < 2 {
                return Err("inbound needs two RPC endpoints for agreement".into());
            }
            let primary = HttpEthRpc::new(vec![endpoints[0].clone()]);
            let secondary = HttpEthRpc::new(vec![endpoints[1].clone()]);
            check_chain(&primary)?;
            // Backfill the scan start from the deploy receipt for
            // states created before scan_from_block was recorded.
            if ctx.state.scan_from_block == 0 {
                if let Some(deploy_tx) = ctx.state.deploy_tx.clone() {
                    if let Some(receipt) = primary.get_receipt(&deploy_tx)? {
                        if let Some(bn) = receipt
                            .get("blockNumber")
                            .map(|v| fortyx_sepolia_bridge::rpc::parse_u64(v))
                            .transpose()?
                        {
                            ctx.state.scan_from_block = bn;
                        }
                    }
                }
            }
            let gw = ctx.gateway()?;
            let outcome = run_inbound(
                &primary,
                &secondary,
                &keys,
                &gw,
                &mut ctx.lab,
                &mut ctx.state,
            )?;
            println!("finalized block: {}", ctx.state.last_finalized_seen);
            println!("minted: {:?}", outcome.minted);
            println!("already known: {:?}", outcome.already_known);
            println!(
                "skipped (unknown dest): {:?}",
                outcome.skipped_unknown_dest
            );
            ctx.save()
        }
        "burn" => {
            let lock_id = args.get(1).ok_or("usage: burn <lock-id>")?;
            let mut ctx = Ctx::load(root)?;
            ctx.lab.burn(lock_id, LAB_FORTYX_USER)?;
            println!("burned wETH for lock {lock_id}");
            println!(
                "lab wETH balance of {LAB_FORTYX_USER}: {} wei",
                ctx.lab.balance(LAB_FORTYX_USER)
            );
            ctx.save()
        }
        "release" => {
            let lock_id = args.get(1).ok_or("usage: release <lock-id>")?;
            let mut ctx = Ctx::load(root)?;
            let keys = load_keys(root)?;
            let rpc = HttpEthRpc::new(rpc_endpoints());
            check_chain(&rpc)?;
            let gw = ctx.gateway()?;
            let (tx, receipt) = execute_release(
                &rpc,
                &keys,
                SEPOLIA_CHAIN_ID,
                &gw,
                &mut ctx.lab,
                &mut ctx.state,
                lock_id,
            )?;
            println!("release tx: {tx}");
            println!(
                "receipt: {}",
                fortyx_sepolia_bridge::coord::receipt_summary(&receipt)
            );
            ctx.save()
        }
        "replay-release" => {
            let lock_id = args.get(1).ok_or("usage: replay-release <lock-id>")?;
            let ctx = Ctx::load(root)?;
            let keys = load_keys(root)?;
            let rpc = HttpEthRpc::new(rpc_endpoints());
            check_chain(&rpc)?;
            let gw = ctx.gateway()?;
            let (tx, receipt) =
                attempt_replay_release(&rpc, &keys, SEPOLIA_CHAIN_ID, &gw, &ctx.lab, lock_id)?;
            println!("replay tx: {tx}");
            println!(
                "receipt: {}",
                fortyx_sepolia_bridge::coord::receipt_summary(&receipt)
            );
            if fortyx_sepolia_bridge::rpc::receipt_succeeded(&receipt) {
                return Err("REPLAY SUCCEEDED — gateway replay protection FAILED".into());
            }
            println!("replay correctly rejected on-chain");
            Ok(())
        }
        "status" => {
            let ctx = Ctx::load(root)?;
            let keys = load_keys(root)?;
            let rpc = HttpEthRpc::new(rpc_endpoints());
            println!("chain id: {}", rpc.chain_id()?);
            println!("deployer: {}", eip55(&address_of_key(&keys.deployer)));
            println!("gateway: {:?}", ctx.state.gateway);
            let gw = ctx.state.gateway.as_ref().map(|g| parse_address(g)).transpose()?;
            for line in describe_balances(&rpc, &keys, gw.as_ref(), &ctx.lab)? {
                println!("{line}");
            }
            for (id, lock) in &ctx.lab.locks {
                println!(
                    "lock {id}: {} wei owner={} status={:?}",
                    lock.amount, lock.owner, lock.status
                );
            }
            ctx.lab.verify_invariants()?;
            println!("lab invariants: OK");
            Ok(())
        }
        _ => {
            eprintln!(
                "usage: sepolia-bridge [--root DIR] <init-keys|deploy|setup|lock <eth>|inbound|burn <lock-id>|release <lock-id>|replay-release <lock-id>|status>"
            );
            Err("unknown command".into())
        }
    }
}

fn check_chain(rpc: &HttpEthRpc) -> Result<(), String> {
    let id = rpc.chain_id()?;
    if id != SEPOLIA_CHAIN_ID {
        return Err(format!(
            "endpoint chain id {id} != Sepolia {SEPOLIA_CHAIN_ID}; refusing"
        ));
    }
    Ok(())
}
