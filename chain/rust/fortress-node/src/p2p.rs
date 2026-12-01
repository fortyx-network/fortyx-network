//! Public P2P plane bridge for `serve` (see
//! `docs/P2P_INTEGRATION_20261117.md`).
//!
//! When `FORTYX_P2P=on`, a `fortress-p2p` public plane runs alongside
//! the BFT plane on its own thread with its own tokio runtime. The
//! two planes share exactly two things, both one-directional:
//!
//! * the node's [`AnnounceBus`] — the node reports locally final
//!   facts (a tx admitted to the pending pool, a block committed or
//!   synced to) and the bridge announces them; the bus is never read
//!   by any consensus path;
//! * the node's pending-pool admission — a tx announcement received
//!   from gossip is handed to `Node::submit_tx`, i.e. the full
//!   admission + ledger validation path. A block announcement is
//!   only a hint to run the existing `/sync` catch-up against the
//!   committee endpoints; blocks are never accepted from gossip.
//!
//! A plane failure (bad config, spawn error, driver exit, no peers,
//! privacy mode Closed) is logged and reflected in
//! `<home>/p2p_status.json`; it never propagates into `serve`, whose
//! BFT operation is unaffected.

use crate::http::{Client, MAX_CHAIN_SYNC};
use crate::node::{Announce, AnnounceBus, Node};
use crate::sjson::{self, Limits};
use fortress_core::json::Json;
use fortress_p2p::config::split_bootnode;
use fortress_p2p::{Config, Mode, NodeEvent, NodeHandle, TopicKind};
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[derive(Default)]
struct Counters {
    tx_announced: u64,
    block_announced: u64,
    tx_received: u64,
    block_received: u64,
}

struct PlaneCtx {
    home: PathBuf,
    mode: String,
    fail_closed: bool,
    transports: Vec<String>,
    bootnodes_configured: usize,
    targets: Vec<(String, u16)>,
    client: Arc<Client>,
    genesis_hash: String,
}

enum Setup {
    Off,
    Down { ctx: PlaneCtx, reason: String },
    Ready { ctx: PlaneCtx, cfg: Config, seed_exchange: bool },
}

fn get_str<'a>(value: &'a Json, key: &str) -> Option<&'a str> {
    value.get(key).and_then(|v| v.as_str())
}

fn get_int(value: &Json, key: &str) -> Option<i128> {
    value.get(key).and_then(|v| v.as_int())
}

fn mode_label(mode: Mode) -> &'static str {
    match mode {
        Mode::HighSpeed => "highspeed",
        Mode::Privacy => "privacy",
    }
}

fn transports_for(mode: &str) -> Vec<String> {
    match mode {
        "privacy" => vec!["relay".to_string()],
        _ => vec!["quic".to_string(), "tcp".to_string()],
    }
}

/// Build the plane context (committee targets + HTTP client) shared
/// by the ready and down paths. Returns `None` when the client cannot
/// be built (mTLS material unreadable) — the caller treats that as a
/// plane failure, never a serve failure.
fn build_ctx(home: &Path, network: &Json, mode: &str, bootnodes_configured: usize) -> Option<PlaneCtx> {
    let count = get_int(network, "validator_count").unwrap_or(0);
    let base_port = get_int(network, "base_port").unwrap_or(0);
    let hosts = network
        .get("peer_hosts")
        .and_then(|h| h.as_list())
        .cloned()
        .unwrap_or_default();
    let mut targets = Vec::new();
    for i in 0..count {
        let host = hosts
            .get(i as usize)
            .and_then(|h| h.as_str())
            .unwrap_or("127.0.0.1")
            .to_string();
        targets.push((host, (base_port + i) as u16));
    }
    let tls = if get_str(network, "transport") == Some("mtls") {
        match crate::tls::client_config(home) {
            Ok(config) => Some(config),
            Err(_) => return None,
        }
    } else {
        None
    };
    Some(PlaneCtx {
        home: home.to_path_buf(),
        mode: mode.to_string(),
        fail_closed: mode == "privacy",
        transports: transports_for(mode),
        bootnodes_configured,
        targets,
        client: Arc::new(Client::new(tls)),
        genesis_hash: get_str(network, "genesis_hash").unwrap_or("").to_string(),
    })
}

fn prepare(home: &Path, network: &Json, node: &Arc<Mutex<Node>>) -> Setup {
    let raw_mode = std::env::var("FORTYX_P2P_MODE").unwrap_or_default();
    let fallback_mode = if raw_mode.to_ascii_lowercase().starts_with("privacy") {
        "privacy"
    } else {
        "highspeed"
    };
    let cfg = match Config::from_env() {
        Ok(Some(cfg)) => cfg,
        Ok(None) => return Setup::Off,
        Err(reason) => {
            return match build_ctx(home, network, fallback_mode, 0) {
                Some(ctx) => Setup::Down { ctx, reason },
                None => Setup::Off,
            };
        }
    };
    let mode = mode_label(cfg.mode).to_string();
    let bootnodes_configured = cfg.bootnodes.len();
    let ctx = match build_ctx(home, network, &mode, bootnodes_configured) {
        Some(ctx) => ctx,
        None => return Setup::Off,
    };
    // Bind the plane to THIS node's chain: the genesis comes from the
    // node, never silently from the environment. An explicitly set
    // FORTYX_P2P_GENESIS that disagrees is a misconfiguration — the
    // plane stays down rather than gossiping on a foreign genesis.
    let (node_genesis, height) = {
        let node = node.lock().unwrap_or_else(|e| e.into_inner());
        (node.genesis_hash(), node.height())
    };
    let node_genesis_bytes = match hex::decode(&node_genesis) {
        Ok(bytes) if bytes.len() == 32 => {
            let mut out = [0u8; 32];
            out.copy_from_slice(&bytes);
            out
        }
        _ => {
            return Setup::Down {
                ctx,
                reason: "node genesis hash is not 32-byte hex".to_string(),
            }
        }
    };
    let mut cfg = cfg;
    if std::env::var_os("FORTYX_P2P_GENESIS").is_some() {
        if cfg.genesis_hash != node_genesis_bytes {
            return Setup::Down {
                ctx,
                reason: "FORTYX_P2P_GENESIS does not match the node genesis; \
                         plane stays down (fail-closed)"
                    .to_string(),
            };
        }
    } else {
        cfg.genesis_hash = node_genesis_bytes;
    }
    cfg.initial_height = height.max(0) as u64;
    if cfg.mode == Mode::Privacy && std::env::var_os("FORTYX_P2P_LISTEN").is_none() {
        // Privacy nodes hold relay reservations only; the from_env
        // default listen addresses are direct binds, which privacy
        // validation would (correctly) refuse. An operator who sets
        // FORTYX_P2P_LISTEN explicitly gets it validated as-is.
        cfg.listen.clear();
    }
    let seed_exchange = cfg.mode == Mode::HighSpeed && cfg.bootnodes.is_empty();
    Setup::Ready {
        ctx,
        cfg,
        seed_exchange,
    }
}

/// Entry point called by `serve` after the HTTP listener is bound.
/// Never fails: every failure mode degrades to "no plane" plus an
/// honest status file.
pub fn maybe_start(home: &Path, network: &Json, node: Arc<Mutex<Node>>, bus: Arc<AnnounceBus>) {
    match prepare(home, network, &node) {
        Setup::Off => {
            // The plane is off: write the honest off state once at
            // startup so a stale live file from a previous run cannot
            // misreport this one. (Documented choice; see the doc.)
            write_status(home, &off_status());
        }
        Setup::Down { ctx, reason } => {
            eprintln!("fortress-node: p2p plane down: {reason}");
            write_status(&ctx.home, &down_status(&ctx));
        }
        Setup::Ready {
            ctx,
            cfg,
            seed_exchange,
        } => {
            let ctx = Arc::new(ctx);
            let thread_ctx = ctx.clone();
            let spawned = std::thread::Builder::new()
                .name("fortyx-p2p-plane".to_string())
                .spawn(move || {
                    let runtime = match tokio::runtime::Builder::new_multi_thread()
                        .worker_threads(2)
                        .enable_all()
                        .build()
                    {
                        Ok(runtime) => runtime,
                        Err(e) => {
                            eprintln!("fortress-node: p2p runtime failed: {e}");
                            write_status(&thread_ctx.home, &down_status(&thread_ctx));
                            return;
                        }
                    };
                    let result = runtime.block_on(run_plane(
                        cfg,
                        thread_ctx.clone(),
                        node,
                        bus,
                        seed_exchange,
                    ));
                    if let Err(reason) = result {
                        eprintln!("fortress-node: p2p plane down: {reason}");
                        write_status(&thread_ctx.home, &down_status(&thread_ctx));
                    }
                });
            match spawned {
                Ok(_) => eprintln!(
                    "fortress-node: p2p plane starting (mode {})",
                    ctx.mode
                ),
                Err(e) => {
                    eprintln!("fortress-node: cannot spawn p2p thread: {e}");
                    write_status(&ctx.home, &down_status(&ctx));
                }
            }
        }
    }
}

async fn run_plane(
    cfg: Config,
    ctx: Arc<PlaneCtx>,
    node: Arc<Mutex<Node>>,
    bus: Arc<AnnounceBus>,
    seed_exchange: bool,
) -> Result<(), String> {
    let (handle, mut events, _join) = fortress_p2p::spawn(cfg)?;
    let counters = Arc::new(Mutex::new(Counters::default()));
    if seed_exchange {
        let seed_dir = ctx.home.join("p2p-seeds");
        let own_name = {
            let node = node.lock().unwrap_or_else(|e| e.into_inner());
            node.path
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| "node".to_string())
        };
        tokio::spawn(seed_task(handle.clone(), seed_dir, own_name));
    }
    let hint_in_flight = Arc::new(AtomicBool::new(false));
    let mut last_hint = Instant::now() - Duration::from_secs(60);
    let mut bus_tick = tokio::time::interval(Duration::from_millis(100));
    let mut status_tick = tokio::time::interval(Duration::from_secs(2));
    loop {
        tokio::select! {
            _ = bus_tick.tick() => {
                for item in bus.drain() {
                    match item {
                        Announce::Tx(tx) => {
                            if handle.publish_tx(tx.canonical()).await.is_ok() {
                                counters.lock().unwrap().tx_announced += 1;
                            }
                        }
                        Announce::Block(height, hash) => {
                            let _ = handle.set_height(height.max(0) as u64).await;
                            if handle
                                .publish_block(height.max(0) as u64, hash.into_bytes())
                                .await
                                .is_ok()
                            {
                                counters.lock().unwrap().block_announced += 1;
                            }
                        }
                    }
                }
            }
            _ = status_tick.tick() => {
                if let Ok(stats) = handle.stats().await {
                    let status = live_status(&ctx, &stats, &counters.lock().unwrap());
                    write_status(&ctx.home, &status);
                }
            }
            event = events.recv() => {
                let event = match event {
                    Some(event) => event,
                    None => return Err("p2p driver exited".to_string()),
                };
                if let NodeEvent::Announcement { topic, height, payload, .. } = event {
                    match topic {
                        TopicKind::Tx => {
                            counters.lock().unwrap().tx_received += 1;
                            // Candidate tx: the ONLY path into the
                            // node is full admission + ledger
                            // validation (Node::submit_tx). A reject
                            // here is the validation path working,
                            // not an error.
                            if let Ok(tx) =
                                sjson::parse_strict(&payload, Limits::network())
                            {
                                if tx.as_map().is_some() {
                                    let mut node =
                                        node.lock().unwrap_or_else(|e| e.into_inner());
                                    let _ = node.submit_tx(&tx);
                                }
                            }
                        }
                        TopicKind::Block => {
                            counters.lock().unwrap().block_received += 1;
                            let local_height = {
                                let node =
                                    node.lock().unwrap_or_else(|e| e.into_inner());
                                node.height()
                            };
                            // Hint only: run the existing /sync
                            // catch-up (fetch committee chains, adopt
                            // through Node::sync's own validation).
                            // Blocks are never accepted from gossip.
                            if (height as i128) > local_height
                                && last_hint.elapsed() >= Duration::from_secs(1)
                                && !hint_in_flight.swap(true, Ordering::SeqCst)
                            {
                                last_hint = Instant::now();
                                let hint_ctx = ctx.clone();
                                let hint_node = node.clone();
                                let hint_flag = hint_in_flight.clone();
                                let _ = tokio::task::spawn_blocking(move || {
                                    run_sync_hint(&hint_ctx, &hint_node);
                                    hint_flag.store(false, Ordering::SeqCst);
                                });
                            }
                        }
                    }
                }
            }
        }
    }
}

/// The /sync catch-up, triggered by a block announcement hint: fetch
/// every committee member's chain, take the longest, and offer it to
/// `Node::sync` — which performs the full genesis/prefix/replay
/// validation before adopting anything.
fn run_sync_hint(ctx: &PlaneCtx, node: &Arc<Mutex<Node>>) {
    let mut best: Option<Json> = None;
    let mut best_len = 0usize;
    for (host, port) in &ctx.targets {
        if let Ok(chain) = ctx
            .client
            .request(host, *port, "/chain", None, MAX_CHAIN_SYNC)
        {
            if chain
                .get("genesis")
                .and_then(|g| get_str(g, "hash"))
                != Some(ctx.genesis_hash.as_str())
            {
                continue;
            }
            let len = chain
                .get("blocks")
                .and_then(|b| b.as_list())
                .map(|b| b.len())
                .unwrap_or(0);
            if len > best_len {
                best_len = len;
                best = Some(chain);
            }
        }
    }
    if let Some(chain) = best {
        let mut payload = BTreeMap::new();
        payload.insert("genesis_hash".into(), Json::Str(ctx.genesis_hash.clone()));
        payload.insert("chain".into(), chain);
        let mut node = node.lock().unwrap_or_else(|e| e.into_inner());
        let _ = node.sync(&Json::Object(payload));
    }
}

/// HighSpeed seed exchange for devnets without configured bootnodes:
/// each serve publishes its own listen address to
/// `<home>/p2p-seeds/<node>.addr` and dials the addresses of the
/// others as they appear. Kademlia takes over discovery from there.
/// (Same trust domain as the devnet home itself; production
/// deployments configure FORTYX_P2P_BOOTNODES explicitly.)
async fn seed_task(handle: NodeHandle, seed_dir: PathBuf, own_name: String) {
    let own_file = format!("{own_name}.addr");
    let mut written = false;
    let mut attempts: HashMap<String, Instant> = HashMap::new();
    loop {
        tokio::time::sleep(Duration::from_secs(1)).await;
        if !written {
            if let Ok(addrs) = handle.listen_addrs().await {
                if let Some(tcp) = addrs
                    .iter()
                    .find(|a| a.to_string().contains("/tcp/") && !a.to_string().contains("p2p-circuit"))
                {
                    let full = format!("{tcp}/p2p/{}", handle.peer_id());
                    if std::fs::create_dir_all(&seed_dir).is_ok()
                        && std::fs::write(seed_dir.join(&own_file), &full).is_ok()
                    {
                        written = true;
                    }
                }
            }
            continue;
        }
        let connected: Vec<String> = handle
            .peers()
            .await
            .unwrap_or_default()
            .iter()
            .map(|p| p.to_string())
            .collect();
        let entries = match std::fs::read_dir(&seed_dir) {
            Ok(entries) => entries,
            Err(_) => continue,
        };
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name == own_file || !name.ends_with(".addr") {
                continue;
            }
            let text = match std::fs::read_to_string(entry.path()) {
                Ok(text) => text.trim().to_string(),
                Err(_) => continue,
            };
            // Type inferred from `split_bootnode` / `NodeHandle::dial`
            // (fortress-p2p's libp2p Multiaddr; not a direct dep here).
            let addr = match text.parse() {
                Ok(addr) => addr,
                Err(_) => continue,
            };
            if let Some((peer, _)) = split_bootnode(&addr) {
                if connected.iter().any(|p| *p == peer.to_string()) {
                    continue;
                }
            }
            let last = attempts.get(&text).copied();
            if last.map(|t| t.elapsed() < Duration::from_secs(10)).unwrap_or(false) {
                continue;
            }
            attempts.insert(text.clone(), Instant::now());
            let _ = handle.dial(addr).await;
        }
    }
}

// -- status file -----------------------------------------------------------

fn base_status(enabled: bool, mode: &str, fail_closed: bool, transports: Vec<String>) -> BTreeMap<String, Json> {
    let mut out = BTreeMap::new();
    out.insert("enabled".into(), Json::Bool(enabled));
    out.insert("mode".into(), Json::Str(mode.to_string()));
    out.insert("fail_closed".into(), Json::Bool(fail_closed));
    out.insert(
        "transports".into(),
        Json::List(transports.into_iter().map(Json::Str).collect()),
    );
    out
}

fn null_counters(out: &mut BTreeMap<String, Json>) {
    for field in [
        "peers_connected",
        "peers_discovered",
        "bootnodes_configured",
        "tx_announced",
        "tx_received",
        "block_announced",
        "block_received",
        "dropped_invalid",
        "dropped_replay",
    ] {
        out.insert(field.into(), Json::Null);
    }
    out.insert("last_propagation_ms".into(), Json::Null);
}

fn finish_status(mut out: BTreeMap<String, Json>) -> Json {
    out.insert("tor_state".into(), Json::Null);
    out.insert("updated_at".into(), Json::Str(iso_now()));
    out.insert("source".into(), Json::Str("node".to_string()));
    Json::Object(out)
}

fn off_status() -> Json {
    let mut out = base_status(false, "off", false, Vec::new());
    null_counters(&mut out);
    finish_status(out)
}

fn down_status(ctx: &PlaneCtx) -> Json {
    let mut out = base_status(true, &ctx.mode, ctx.fail_closed, ctx.transports.clone());
    for (field, value) in [
        ("peers_connected", 0),
        ("peers_discovered", 0),
        ("tx_announced", 0),
        ("tx_received", 0),
        ("block_announced", 0),
        ("block_received", 0),
        ("dropped_invalid", 0),
        ("dropped_replay", 0),
    ] {
        out.insert(field.into(), Json::Int(value));
    }
    out.insert(
        "bootnodes_configured".into(),
        Json::Int(ctx.bootnodes_configured as i128),
    );
    out.insert("last_propagation_ms".into(), Json::Null);
    finish_status(out)
}

fn live_status(ctx: &PlaneCtx, stats: &fortress_p2p::Stats, counters: &Counters) -> Json {
    let mut out = base_status(true, &ctx.mode, ctx.fail_closed, ctx.transports.clone());
    let replay = stats.rejected.get("replay").copied().unwrap_or(0);
    let rejected_total: u64 = stats.rejected.values().sum();
    for (field, value) in [
        ("peers_connected", stats.connected_peers as i128),
        ("peers_discovered", stats.known_peers as i128),
        ("bootnodes_configured", ctx.bootnodes_configured as i128),
        ("tx_announced", counters.tx_announced as i128),
        ("tx_received", counters.tx_received as i128),
        ("block_announced", counters.block_announced as i128),
        ("block_received", counters.block_received as i128),
        ("dropped_invalid", rejected_total.saturating_sub(replay) as i128),
        ("dropped_replay", replay as i128),
    ] {
        out.insert(field.into(), Json::Int(value));
    }
    // The plane exposes no per-message latency signal at node level;
    // propagation latency was measured in the P1 harness. Report null
    // (the dashboard renders "—") rather than inventing a number.
    out.insert("last_propagation_ms".into(), Json::Null);
    finish_status(out)
}

/// Atomic status write: temp file in the same directory + rename, so
/// the dashboard never observes a torn file.
fn write_status(home: &Path, status: &Json) {
    let tmp = home.join(format!(".p2p_status.json.tmp-{}", std::process::id()));
    if std::fs::write(&tmp, status.canonical()).is_ok() {
        let _ = std::fs::rename(&tmp, home.join("p2p_status.json"));
    }
}

/// ISO-8601 UTC timestamp for `updated_at` (the dashboard only
/// requires a string; formatted manually because the `time` crate is
/// used without its formatting feature in this crate).
fn iso_now() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    // Civil-from-days (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}
