//! fortress-dashboard — Rust port of the Python FORTYX dashboard service
//! (`fortress.dashboard` as wired by `fortress.network ... explorer`).
//!
//! Behavioural port: same routes, same response shapes, same fail-closed
//! verified-snapshot discipline. The chain snapshot is loaded from the
//! node KV stores via fortress-core's `load_chain_dir` and fully
//! replay-verified with `core::verify_chain` before anything is served
//! (the Python service uses its incremental LightVerifier with the same
//! acceptance rule: replay-verified state or nothing).
//!
//! The gateway relay (submit / faucet claim) reuses the Rust node's own
//! coordinator / admission / wallet modules — the same code the Rust
//! validators run — mounted the way fortress-node's own auxiliary
//! binaries mount them.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use fortress_core::json::Json;
use serde_json::{json, Value};

#[path = "../../../work-ecdsa/tree/rust/fortress-node/src/admission.rs"]
mod admission;
#[path = "../../../work-ecdsa/tree/rust/fortress-node/src/coordinator.rs"]
mod coordinator;
#[path = "../../../work-ecdsa/tree/rust/fortress-node/src/exec.rs"]
mod exec;
#[path = "../../../work-ecdsa/tree/rust/fortress-node/src/guard.rs"]
mod guard;
#[path = "../../../work-ecdsa/tree/rust/fortress-node/src/http.rs"]
mod http;
#[path = "../../../work-ecdsa/tree/rust/fortress-node/src/node.rs"]
mod node;
#[path = "../../../work-ecdsa/tree/rust/fortress-node/src/sjson.rs"]
mod sjson;
#[path = "../../../work-ecdsa/tree/rust/fortress-node/src/tls.rs"]
mod tls;
#[path = "../../../work-ecdsa/tree/rust/fortress-node/src/wallet.rs"]
mod wallet;
#[path = "../ai.rs"]
mod ai;
#[path = "../bridge.rs"]
mod bridge;

use fortress_ui::guard::RequestGuard;
use fortress_ui::httpx::{self, Request};
use fortress_ui::merkle;
use fortress_ui::VERSION;

use fortress_core::Reject;

const CSP: &str = "default-src 'none'; connect-src 'self' wss://*.walletconnect.com https://*.walletconnect.com; script-src 'self'; style-src 'self'; img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";
const NO_LEDGER: &str = "検証できる台帳がありません。ノードを起動するか台帳を確認してください。";
const READ_FAIL: &str = "台帳の読み取り・検証に失敗しました";

fn resources() -> Vec<(&'static str, &'static str, &'static str)> {
    vec![
        ("/", "index.html", "text/html; charset=utf-8"),
        ("/assets/dashboard.css", "dashboard.css", "text/css; charset=utf-8"),
        ("/assets/dashboard.js", "dashboard.js", "text/javascript; charset=utf-8"),
        ("/assets/i18n.js", "i18n.js", "text/javascript; charset=utf-8"),
        ("/assets/fortyx.css", "fortyx.css", "text/css; charset=utf-8"),
        ("/assets/fortyx.js", "fortyx.js", "text/javascript; charset=utf-8"),
        ("/assets/fyx_wallet_v13.js", "fyx_wallet_v13.js", "text/javascript; charset=utf-8"),
        ("/assets/fortyx_connect.js", "fortyx_connect.js", "text/javascript; charset=utf-8"),
        ("/assets/fortyx_ai.js", "fortyx_ai.js", "text/javascript; charset=utf-8"),
        ("/assets/wallet_connect.js", "wallet_connect.js", "text/javascript; charset=utf-8"),
        ("/assets/wallet_connect_wc.js", "wallet_connect_wc.js", "text/javascript; charset=utf-8"),
        ("/assets/fortyx-coin.webp", "fortyx-coin.webp", "image/webp"),
        ("/assets/fortyx-wordmark.svg", "fortyx-wordmark.svg", "image/svg+xml"),
        ("/favicon.svg", "favicon.svg", "image/svg+xml"),
        ("/dapp", "dapp.html", "text/html; charset=utf-8"),
        ("/assets/dapp.js", "dapp.js", "text/javascript; charset=utf-8"),
        ("/assets/dapp.css", "dapp.css", "text/css; charset=utf-8"),
        // Public downloads (owner-approved 2026-12-01, distribution
        // plan A). These routes are streamed from disk (see
        // handle_get): the release zip is ~863 MB and must never be
        // read into memory whole. The public proxy serves the same
        // paths from its own downloads directory and never forwards
        // them here; these routes keep loopback behaviour identical.
        ("/downloads/FORTYX-NETWORK-v1.9.1-20261202.zip", "downloads/FORTYX-NETWORK-v1.9.1-20261202.zip", "application/zip"),
        ("/downloads/FORTYX-NETWORK-v1.9.1-20261202.zip.sha256", "downloads/FORTYX-NETWORK-v1.9.1-20261202.zip.sha256", "text/plain; charset=utf-8"),
        ("/downloads/fortyx-fullnode-v0.1.2-linux-x86_64.tar.gz", "downloads/fortyx-fullnode-v0.1.2-linux-x86_64.tar.gz", "application/gzip"),
        ("/downloads/fortyx-fullnode-v0.1.2-linux-x86_64.tar.gz.sha256", "downloads/fortyx-fullnode-v0.1.2-linux-x86_64.tar.gz.sha256", "text/plain; charset=utf-8"),
        ("/downloads/FULLNODE_INSTALL_GUIDE_JA.md", "downloads/FULLNODE_INSTALL_GUIDE_JA.md", "text/markdown; charset=utf-8"),
    ]
}

// ---------------------------------------------------------------------------
// errors: Api(status, message) mirrors DashboardError; PyType(name) mirrors
// the handler's catch-all 503 {"error": READ_FAIL, "type": <python type>}.
// ---------------------------------------------------------------------------

#[derive(Debug)]
enum DErr {
    Api(u16, String),
    PyType(&'static str),
}

fn api_err(status: u16, msg: &str) -> DErr {
    DErr::Api(status, msg.to_string())
}

// ---------------------------------------------------------------------------
// small helpers
// ---------------------------------------------------------------------------

fn j2v(j: &Json) -> Value {
    serde_json::from_slice(&j.canonical()).unwrap_or(Value::Null)
}

fn v2j(v: &Value) -> Result<Json, DErr> {
    let text = serde_json::to_string(v).map_err(|_| DErr::PyType("ValueError"))?;
    Json::parse(&text).map_err(|_| DErr::PyType("ValueError"))
}

fn is_addr(s: &str) -> bool {
    let b = s.as_bytes();
    s.len() == 45
        && s.starts_with("fort1")
        && b[5..].iter().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(c))
}

fn is_hash(s: &str) -> bool {
    s.len() == 64 && s.chars().all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c))
}

fn tx_id(tx: &Json) -> String {
    fortress_core::json::digest(tx)
}

/// Python `datetime.now(timezone.utc).isoformat()`.
fn iso_now() -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    let secs = now.as_secs() as i64;
    let micros = now.subsec_micros();
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    let (hh, mm, ss) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    if micros > 0 {
        format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}.{micros:06}+00:00")
    } else {
        format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}+00:00")
    }
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

fn get_int(j: &Json, key: &str) -> i128 {
    j.get(key).and_then(|v| v.as_int()).unwrap_or(0)
}

fn get_str(j: &Json, key: &str) -> Option<String> {
    j.get(key).and_then(|v| v.as_str()).map(|s| s.to_string())
}

fn blocks_of(chain: &Json) -> Vec<Json> {
    chain.get("blocks").and_then(|b| b.as_list().cloned()).unwrap_or_default()
}

fn state_of(chain: &Json) -> Json {
    chain.get("state").cloned().unwrap_or(Json::Null)
}

fn brief_tx(tx: &Json, height: i128, pos: usize) -> Value {
    json!({
        "hash": tx_id(tx),
        "height": height,
        "index": pos,
        "kind": tx.get("kind").map(j2v).unwrap_or_else(|| json!("unknown")),
        "sender": tx.get("sender").map(j2v).unwrap_or(Value::Null),
        "recipient": tx.get("recipient").map(j2v).unwrap_or(Value::Null),
        "amount": tx.get("amount").map(j2v).unwrap_or(Value::Null),
        "fee": tx.get("fee").map(j2v).unwrap_or(Value::Null),
    })
}

fn brief_block(block: &Json) -> Value {
    let (sig_count, cert_mode) = cert_info(block.get("certificate"));
    json!({
        "height": get_int(block, "height"),
        "hash": get_str(block, "hash"),
        "parent_hash": get_str(block, "parent_hash"),
        "tx_root": get_str(block, "tx_root"),
        "state_root": get_str(block, "state_root"),
        "transactions": block.get("transactions").and_then(|t| t.as_list()).map(|l| l.len()).unwrap_or(0),
        "signatures": sig_count,
        "certificate_mode": cert_mode,
    })
}

fn cert_info(cert: Option<&Json>) -> (usize, String) {
    match cert {
        Some(Json::Object(map)) => {
            let n = map.get("precommits").and_then(|p| p.as_list()).map(|l| l.len()).unwrap_or(0);
            let mode = map.get("mode").and_then(|m| m.as_str()).unwrap_or("unknown").to_string();
            (n, mode)
        }
        Some(Json::List(items)) => (items.len(), "signed-quorum".to_string()),
        _ => (0, "signed-quorum".to_string()),
    }
}

fn bounded(query: &BTreeMap<String, Vec<String>>, key: &str, default: i64, cap: i64) -> Result<i64, DErr> {
    let value = query.get(key).cloned().unwrap_or_else(|| vec![default.to_string()]);
    if value.len() != 1 || value[0].is_empty() || !value[0].bytes().all(|b| b.is_ascii_digit()) {
        return Err(api_err(400, &format!("invalid {key}")));
    }
    let number: i64 = value[0].parse().map_err(|_| api_err(400, &format!("invalid {key}")))?;
    if !(1..=cap).contains(&number) {
        return Err(api_err(400, &format!("{key} must be 1..{cap}")));
    }
    Ok(number)
}

fn truncate(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}

// ---------------------------------------------------------------------------
// verified chain cache (ChainCache / LightChainCache equivalent)
// ---------------------------------------------------------------------------

type Marker = Vec<(i64, i64, i64)>;

struct Snapshot {
    chain: Arc<Json>,
    source: usize,
    errors: Vec<String>,
}

struct VerifiedCache {
    home: PathBuf,
    count: usize,
    expected_genesis: Option<String>,
    inner: Mutex<Option<(Vec<Marker>, Arc<Snapshot>)>>,
    /// Unix time of the last successful read() — i.e. when the served
    /// snapshot was last confirmed against the node stores (fresh load or
    /// unchanged markers). Drives the /about page's as-of line.
    confirmed: Mutex<i64>,
}

impl VerifiedCache {
    fn new(home: PathBuf, count: usize, expected_genesis: Option<String>) -> Self {
        VerifiedCache { home, count, expected_genesis, inner: Mutex::new(None), confirmed: Mutex::new(0) }
    }

    fn confirmed_unix(&self) -> i64 {
        *self.confirmed.lock().unwrap()
    }

    fn mark_confirmed(&self) {
        *self.confirmed.lock().unwrap() = fortress_ui::about::now_unix();
    }

    fn sources(&self) -> Vec<(usize, PathBuf)> {
        if self.count > 0 {
            (0..self.count).map(|i| (i, self.home.join(format!("node{i}")))).collect()
        } else {
            vec![(0, self.home.clone())]
        }
    }

    fn marker(dir: &Path) -> Marker {
        ["chain.kv.sqlite3", "chain.kv.sqlite3-wal", "chain.json"]
            .iter()
            .map(|name| match std::fs::metadata(dir.join(name)) {
                Ok(m) => {
                    use std::os::unix::fs::MetadataExt;
                    (m.ino() as i64, m.size() as i64, m.mtime_nsec() as i64)
                }
                Err(_) => (-1, -1, -1),
            })
            .collect()
    }

    fn read(&self) -> Result<Arc<Snapshot>, DErr> {
        let sources = self.sources();
        let markers: Vec<Marker> = sources.iter().map(|(_, d)| Self::marker(d)).collect();
        {
            let guard = self.inner.lock().unwrap();
            if let Some((cached_markers, snap)) = &*guard {
                if *cached_markers == markers {
                    let snap = snap.clone();
                    drop(guard);
                    self.mark_confirmed();
                    return Ok(snap);
                }
            }
        }
        let mut errors: Vec<String> = Vec::new();
        let mut candidates: Vec<(Json, usize)> = Vec::new();
        for (index, dir) in &sources {
            match fortress_core::store::load_chain_dir(dir) {
                Ok(chain) => {
                    if let Some(expected) = &self.expected_genesis {
                        let gh = chain
                            .get("genesis")
                            .and_then(|g| get_str(g, "hash"))
                            .unwrap_or_default();
                        if gh != *expected {
                            errors.push(format!("node{index}: ValueError: genesis hash mismatch"));
                            continue;
                        }
                    }
                    match fortress_core::core::verify_chain(&chain) {
                        Ok(()) => candidates.push((chain, *index)),
                        Err(e) => {
                            errors.push(format!("node{index}: Reject: {}", truncate(&e.to_string(), 80)))
                        }
                    }
                }
                Err(e) => {
                    if !dir.join("chain.kv.sqlite3").exists() && !dir.join("chain.json").exists() {
                        errors.push(format!(
                            "node{index}: FileNotFoundError: [Errno 2] No such file or directory: '{}'",
                            dir.join("chain.kv.sqlite3").display()
                        ));
                    } else {
                        errors.push(format!("node{index}: ValueError: {}", truncate(&e.to_string(), 80)));
                    }
                }
            }
        }
        if candidates.is_empty() {
            return Err(api_err(503, NO_LEDGER));
        }
        let head_of = |c: &Json| -> (usize, String) {
            let blocks = blocks_of(c);
            let hash = blocks
                .last()
                .and_then(|b| get_str(b, "hash"))
                .or_else(|| c.get("genesis").and_then(|g| get_str(g, "hash")))
                .unwrap_or_default();
            (blocks.len(), hash)
        };
        let mut counts: BTreeMap<(usize, String), usize> = BTreeMap::new();
        for (c, _) in &candidates {
            *counts.entry(head_of(c)).or_insert(0) += 1;
        }
        let winner = counts
            .iter()
            .max_by(|a, b| (a.1, a.0 .0).cmp(&(b.1, b.0 .0)))
            .map(|(k, _)| k.clone())
            .unwrap();
        if counts.len() > 1 {
            errors.push(
                "Local validator snapshots disagree on block height/hash; showing most replicated verified head"
                    .to_string(),
            );
        }
        let (chain, source) = candidates.into_iter().find(|(c, _)| head_of(c) == winner).unwrap();
        let snap = Arc::new(Snapshot { chain: Arc::new(chain), source, errors });
        *self.inner.lock().unwrap() = Some((markers, snap.clone()));
        self.mark_confirmed();
        Ok(snap)
    }
}

// ---------------------------------------------------------------------------
// sharding.partition / partition_roots and parallel.execution_plan ports
// (dashboard calls execution_plan without a state snapshot)
// ---------------------------------------------------------------------------

fn sha3_256(data: &[u8]) -> [u8; 32] {
    use sha3::Digest;
    let mut h = sha3::Sha3_256::new();
    h.update(data);
    h.finalize().into()
}

fn partition(address: &str, shard_count: u64) -> Result<u64, DErr> {
    if !is_addr(address) {
        return Err(DErr::PyType("ValueError"));
    }
    if !(1..=1024).contains(&shard_count) {
        return Err(DErr::PyType("ValueError"));
    }
    let digest = sha3_256(address.as_bytes());
    let n = u64::from_be_bytes(digest[..8].try_into().unwrap());
    Ok(n % shard_count)
}

fn partition_evm(eth_addr: &str, shard_count: u64) -> u64 {
    let digest = sha3_256(format!("evm:{eth_addr}").as_bytes());
    let n = u64::from_be_bytes(digest[..8].try_into().unwrap());
    n % shard_count
}

fn is_evm_addr(s: &str) -> bool {
    s.len() == 42
        && s.starts_with("0x")
        && s[2..].chars().all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c))
}

/// sharding.partition_roots(state, 4) — fortress-core's own port.
fn partition_roots(state: &Json) -> Result<Vec<String>, DErr> {
    fortress_core::merkle::partition_roots(state, 4).map_err(|_| DErr::PyType("ValueError"))
}

/// parallel.execution_plan(txs) with state=None (the dashboard's only use).
fn execution_plan(txs: &[Json]) -> Result<Value, DErr> {
    let shard_count = 4u64;
    if txs.len() > 100 {
        return Err(DErr::Api(400, "parallel scheduler: invalid transaction count".into()));
    }
    let missing_snapshot = txs.iter().any(|tx| {
        matches!(tx.get("kind").and_then(|k| k.as_str()), Some("call_contract") | Some("agent_call_contract"))
    });
    if txs.iter().any(|tx| {
        tx.get("kind").and_then(|k| k.as_str()).map(|k| k.starts_with("evm_raw")).unwrap_or(false)
    }) {
        return Ok(json!({
            "unknown_cross_contract_dependencies": true,
            "requires_contract_state_snapshot": false,
            "parallel_execution_authorized": false,
            "transactions": txs.len(),
            "waves": txs.iter().enumerate().map(|(i, _)| json!([i])).collect::<Vec<_>>(),
            "wave_count": txs.len(),
            "peak_parallel": if txs.is_empty() { 0 } else { 1 },
            "logical_shard_lanes": txs.iter().map(|_| json!([0, 0, 0, 0])).collect::<Vec<_>>(),
            "cross_shard_transfers": 0,
            "shard_count": shard_count,
            "mode": "sequential (EVM-flag block), same-host only",
        }));
    }
    let mut last_level: BTreeMap<String, i64> = BTreeMap::new();
    let mut by_level: Vec<Vec<usize>> = Vec::new();
    let mut lanes: Vec<Vec<i64>> = Vec::new();
    let mut cross_shard = 0i64;
    for (index, tx) in txs.iter().enumerate() {
        let sender = tx.get("sender").and_then(|s| s.as_str()).filter(|s| is_addr(s));
        let recipient = tx.get("recipient").and_then(|s| s.as_str()).filter(|s| is_addr(s));
        let (sender, recipient) = match (sender, recipient) {
            (Some(s), Some(r)) => (s.to_string(), r.to_string()),
            (None, _) => return Err(DErr::Api(400, "parallel scheduler: malformed sender".into())),
            (_, None) => return Err(DErr::Api(400, "parallel scheduler: malformed recipient".into())),
        };
        let mut resources: Vec<String> = vec![sender.clone(), recipient.clone()];
        if tx.get("kind").and_then(|k| k.as_str()) == Some("deploy_contract") {
            let nonce = tx.get("nonce").and_then(|n| n.as_int()).ok_or(DErr::PyType("ValueError"))?;
            let derived = fortress_core::forte::derived_address(&sender, nonce)
                .map_err(|_| DErr::PyType("ValueError"))?;
            if !resources.contains(&derived) {
                resources.push(derived);
            }
        }
        resources.sort();
        resources.dedup();
        let level = 1 + resources.iter().filter_map(|a| last_level.get(a)).max().copied().unwrap_or(-1);
        for a in &resources {
            last_level.insert(a.clone(), level);
        }
        while by_level.len() <= level as usize {
            by_level.push(Vec::new());
            lanes.push(vec![0; shard_count as usize]);
        }
        by_level[level as usize].push(index);
        let lane = partition(&sender, shard_count)?;
        lanes[level as usize][lane as usize] += 1;
        if partition(&recipient, shard_count)? != lane {
            cross_shard += 1;
        }
    }
    Ok(json!({
        "unknown_cross_contract_dependencies": false,
        "requires_contract_state_snapshot": missing_snapshot,
        "parallel_execution_authorized": !missing_snapshot,
        "transactions": txs.len(),
        "waves": by_level,
        "wave_count": by_level.len(),
        "peak_parallel": by_level.iter().map(|w| w.len()).max().unwrap_or(0),
        "logical_shard_lanes": lanes,
        "cross_shard_transfers": cross_shard,
        "shard_count": shard_count,
        "mode": "deterministic account/contract-conflict waves, same-host only",
    }))
}

// ---------------------------------------------------------------------------
// p2p status file
// ---------------------------------------------------------------------------

fn p2p_default_status() -> Value {
    json!({
        "enabled": false, "mode": "off", "fail_closed": false, "transports": [],
        "peers_connected": null, "peers_discovered": null, "bootnodes_configured": null,
        "tx_announced": null, "tx_received": null, "block_announced": null,
        "block_received": null, "dropped_invalid": null, "dropped_replay": null,
        "last_propagation_ms": null, "tor_state": null, "updated_at": null,
        "source": "none",
    })
}

fn p2p_clean_status(raw: &Value) -> Option<Value> {
    let obj = raw.as_object()?;
    let mut status = p2p_default_status();
    let out = status.as_object_mut().unwrap();
    for key in ["enabled", "fail_closed"] {
        if let Some(v) = obj.get(key) {
            if !v.is_boolean() {
                return None;
            }
            out.insert(key.into(), v.clone());
        }
    }
    if let Some(v) = obj.get("mode") {
        if !matches!(v.as_str(), Some("off") | Some("highspeed") | Some("privacy")) {
            return None;
        }
        out.insert("mode".into(), v.clone());
    }
    if let Some(v) = obj.get("transports") {
        let list = v.as_array()?;
        if list.len() > 8 || list.iter().any(|t| !matches!(t.as_str(), Some(s) if !s.is_empty() && s.len() <= 32)) {
            return None;
        }
        out.insert("transports".into(), v.clone());
    }
    for field in [
        "peers_connected", "peers_discovered", "bootnodes_configured", "tx_announced",
        "tx_received", "block_announced", "block_received", "dropped_invalid", "dropped_replay",
    ] {
        if let Some(v) = obj.get(field) {
            if !v.is_null() && !(v.as_i64().map(|n| n >= 0).unwrap_or(false) && v.is_i64()) {
                return None;
            }
            out.insert(field.into(), v.clone());
        }
    }
    if let Some(v) = obj.get("last_propagation_ms") {
        if !v.is_null() {
            let ok = (v.is_i64() || v.is_f64())
                && v.as_f64().map(|f| f >= 0.0 && f.is_finite()).unwrap_or(false);
            if !ok {
                return None;
            }
            out.insert("last_propagation_ms".into(), v.clone());
        }
    }
    if let Some(v) = obj.get("tor_state") {
        if !v.is_null()
            && !matches!(v.as_str(), Some("unavailable") | Some("bootstrapping") | Some("ready") | Some("down"))
        {
            return None;
        }
        out.insert("tor_state".into(), v.clone());
    }
    if let Some(v) = obj.get("updated_at") {
        if !v.is_null() && !matches!(v.as_str(), Some(s) if s.len() <= 64) {
            return None;
        }
        out.insert("updated_at".into(), v.clone());
    }
    Some(status)
}

// ---------------------------------------------------------------------------
// dashboard service
// ---------------------------------------------------------------------------

struct Dashboard {
    cache: Arc<VerifiedCache>,
    base_port: Option<u16>,
    count: usize,
    transport_home: Option<PathBuf>,
    consensus_mode: String,
    peer_client: Option<http::Client>,
}

impl Dashboard {
    fn p2p_status(&self) -> Value {
        let path = self.cache.home.join("p2p_status.json");
        let cleaned = (|| -> Option<Value> {
            let raw = std::fs::read(&path).ok()?;
            if raw.len() > 65_536 {
                return None;
            }
            let parsed: Value = serde_json::from_slice(&raw).ok()?;
            p2p_clean_status(&parsed)
        })();
        match cleaned {
            Some(mut status) => {
                status.as_object_mut().unwrap().insert("source".into(), json!("node"));
                status
            }
            None => p2p_default_status(),
        }
    }

    fn peers(&self) -> Vec<Value> {
        if self.count == 0 {
            return Vec::new();
        }
        let base = self.base_port.unwrap_or(0);
        let mut result = Vec::new();
        for i in 0..self.count {
            let port = base + i as u16;
            let entry = (|| -> Result<Value, &'static str> {
                let client = self.peer_client.as_ref().ok_or("URLError")?;
                let payload = client
                    .request("127.0.0.1", port, "/status", None, 16_384)
                    .map_err(|_| "URLError")?;
                let height = payload.get("height").and_then(|h| h.as_int()).ok_or("ValueError")?;
                let latest = get_str(&payload, "latest_hash").unwrap_or_default();
                if !is_hash(&latest) {
                    return Err("ValueError");
                }
                if let Some(expected) = &self.cache.expected_genesis {
                    if get_str(&payload, "genesis_hash").as_deref() != Some(expected.as_str()) {
                        return Err("ValueError");
                    }
                }
                Ok(json!({
                    "index": i, "port": port, "online": true,
                    "height": height, "latest_hash": latest,
                    "mode": get_str(&payload, "mode").unwrap_or_else(|| "unknown".into()),
                }))
            })();
            result.push(entry.unwrap_or_else(|e| json!({"index": i, "port": port, "online": false, "error": e})));
        }
        result
    }

    fn overview(&self, snap: &Snapshot) -> Result<Value, DErr> {
        let chain = &snap.chain;
        let blocks = blocks_of(chain);
        let genesis = chain.get("genesis").cloned().unwrap_or(Json::Null);
        let state = state_of(chain);
        let latest = blocks.last().cloned().unwrap_or_else(|| genesis.clone());
        let peers = self.peers();
        let online: Vec<&Value> = peers.iter().filter(|n| n["online"] == json!(true)).collect();
        let mut heads: BTreeMap<(i64, String), usize> = BTreeMap::new();
        for n in &online {
            let key = (
                n["height"].as_i64().unwrap_or(0),
                n["latest_hash"].as_str().unwrap_or("").to_string(),
            );
            *heads.entry(key).or_insert(0) += 1;
        }
        let quorum = if self.count > 0 { (self.count * 2) / 3 + 1 } else { 1 };
        let same_head = heads.values().max().copied().unwrap_or(0);
        let condition = if self.count == 0 {
            "single"
        } else if same_head >= quorum {
            "quorum_observed"
        } else if online.is_empty() {
            "offline"
        } else {
            "degraded"
        };
        let validator0 = genesis
            .get("validator_set")
            .and_then(|v| v.as_list())
            .and_then(|l| l.first().cloned())
            .unwrap_or(Json::Null);
        let algorithm = get_str(&validator0, "algorithm").unwrap_or_default();
        let total_transactions: usize = blocks
            .iter()
            .map(|b| b.get("transactions").and_then(|t| t.as_list()).map(|l| l.len()).unwrap_or(0))
            .sum();
        let activity: Vec<Value> = blocks
            .iter()
            .rev()
            .take(18)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .map(|b| {
                json!({
                    "height": get_int(b, "height"),
                    "count": b.get("transactions").and_then(|t| t.as_list()).map(|l| l.len()).unwrap_or(0),
                })
            })
            .collect();
        let parallel = match blocks.last() {
            Some(b) => {
                let txs = b.get("transactions").and_then(|t| t.as_list().cloned()).unwrap_or_default();
                execution_plan(&txs)?
            }
            None => execution_plan(&[])?,
        };
        Ok(json!({
            "version": VERSION,
            "network": "FORTYX LOCAL RESEARCH DEVNET",
            "network_name": "FORTYX NETWORK",
            "native_symbol": genesis.get("native_symbol").map(j2v).unwrap_or(Value::Null),
            "tx_format": genesis.get("tx_format").map(j2v).unwrap_or(Value::Null),
            "native_supply": chain.get("total_supply").map(j2v).unwrap_or(Value::Null),
            "native_profile": if get_str(&genesis, "native_symbol").as_deref() == Some("FYX") { "FYX-500M-DEVNET" } else { "LEGACY" },
            "chain_id": genesis.get("chain_id").map(j2v).unwrap_or(Value::Null),
            "genesis_hash": get_str(&genesis, "hash"),
            "height": blocks.len(),
            "latest_hash": get_str(&latest, "hash"),
            "state_root": get_str(&latest, "state_root"),
            "latest_transactions": latest.get("transactions").and_then(|t| t.as_list()).map(|l| l.len()).unwrap_or(0),
            "total_transactions": total_transactions,
            "signature_algorithm": algorithm,
            "post_quantum_signature": algorithm == "ML-DSA-65" || algorithm == "SLH-DSA",
            "validators": genesis.get("validator_set").and_then(|v| v.as_list()).map(|l| l.len()).unwrap_or(0),
            "total_supply": chain.get("total_supply").map(j2v).unwrap_or(Value::Null),
            "fee_pool": state.get("fee_pool").map(j2v).unwrap_or(Value::Null),
            "contracts": state.get("contracts").and_then(|c| c.as_map()).map(|m| m.len()).unwrap_or(0),
            "accounts": state.get("balances").and_then(|c| c.as_map()).map(|m| m.len()).unwrap_or(0),
            "parallel": parallel,
            "activity": activity,
            "nodes": peers,
            "online_nodes": online.len(),
            "quorum_threshold": quorum,
            "matching_head_nodes": same_head,
            "network_condition": condition,
            "source_node": snap.source,
            "snapshot_verified": true,
            "snapshot_warnings": snap.errors,
            "consensus_mode": self.consensus_mode,
            "sampled_at": iso_now(),
            "note": "Local verified snapshot, not proof of production BFT, WAN finality, or 10k TPS.",
        }))
    }
}

impl Dashboard {
    /// JS-free /about page (PUBLICATION_AI_SEO_PLAN §2, candidate A):
    /// generated per request from the verified snapshot via overview().
    /// When the snapshot cannot be read, the page carries no figures at
    /// all — previous values are never reused. The dashboard re-checks
    /// the node-store markers on every cache read, so a successful read
    /// confirms the figures at request time (confirmed_unix); the stale
    /// band therefore does not trigger here and is driven by the
    /// explorer's timer-based refresh instead.
    fn about_page(&self) -> Vec<u8> {
        use fortress_ui::about::{fmt_i128, render_about, AboutData, AboutSite};
        let snap = match self.cache.read() {
            Ok(s) => s,
            Err(_) => return render_about(AboutSite::Dashboard, None),
        };
        let ov = match self.overview(&snap) {
            Ok(v) => v,
            Err(_) => return render_about(AboutSite::Dashboard, None),
        };
        let str_of = |k: &str| ov.get(k).and_then(|v| v.as_str()).map(|s| s.to_string());
        let int_of = |k: &str| ov.get(k).and_then(|v| v.as_i64()).map(|n| n as i128);
        let fee_pool = match ov.get("fee_pool") {
            Some(Value::Number(n)) => n.as_i64().map(|i| format!("{} FYX", fmt_i128(i as i128))),
            _ => None,
        };
        let data = AboutData {
            chain_id: str_of("chain_id"),
            evm_chain_id: fortress_core::core::EVM_CONSENSUS_CHAIN_ID as i64,
            genesis_hash: str_of("genesis_hash"),
            native_symbol: str_of("native_symbol").unwrap_or_else(|| "FYX".to_string()),
            total_supply: int_of("total_supply").map(fmt_i128),
            signature_algorithm: str_of("signature_algorithm"),
            height: int_of("height").unwrap_or(0),
            total_transactions: int_of("total_transactions").unwrap_or(0),
            latest_hash: str_of("latest_hash"),
            state_root: str_of("state_root"),
            validators_total: int_of("validators").unwrap_or(0),
            validators_online: int_of("online_nodes"),
            fee_pool,
            data_unix: self.cache.confirmed_unix(),
            stale: false,
        };
        render_about(AboutSite::Dashboard, Some(&data))
    }

    fn api(&self, path: &str, query: &BTreeMap<String, Vec<String>>) -> Result<Value, DErr> {
        if path == "/api/p2p/status" {
            return Ok(self.p2p_status());
        }
        let snap = self.cache.read()?;
        let chain = &snap.chain;
        let blocks = blocks_of(chain);
        let state = state_of(chain);
        match path {
            "/api/readiness" => return Ok(readiness_report()),
            "/api/compatibility" => {
                return Ok(json!({
                    "project": "FORTYX NETWORK", "version": VERSION, "mainnet_ready": false,
                    "rust_vm": "Rust core stages 1-3 implemented: fortress-core ledger (25 tx kinds, 339-check Python differential, 0 failures) + fortress-node BFT/networking; mixed Python/Rust devnet finalized with identical state roots; FORTE engine parity fuzz-verified; Python remains the reference implementation; external audit NOT CONDUCTED",
                    "evm": "BFT-confirmed separate EIP-1559 value-transfer subledger (chain ID 913702), private localhost RPC; revm-exec opt-in executes contract deploy/call with real per-opcode gas via RPC; contract txs are NOT yet included in BFT blocks; NO full EVM. Old 913701 wallet lab is still off-consensus",
                    "solana_svm": "Off-consensus Ed25519-authenticated lamport-transfer and writable-account subset; NO SBF/CPI/consensus",
                    "near_wasm": "Off-consensus Node/V8 import-free WASM i32 subset; NO NEAR host APIs/storage/gas/Promise runtime",
                    "fn_dsa_1024": "future-only policy; signer and verifier NOT IMPLEMENTED",
                    "zk_stark_private_transfer": "Winterfell STARK shielded pool implemented in devnet (deposit/spend/withdraw tx kinds, depth-20 tree, ~120-bit security estimate); same-owner 1-in/1-out only; production use NOT approved",
                    "sharding": "unified execution engine (sharded receipt routing + parallel wave segments + serial barriers) is the DEFAULT proposal path with per-block sequential validation and deterministic fallback; all validators still hold all shards; NOT independent sharded finality",
                    "signed_shard_receipts": "quorum-attestation verification + observed destination refund lock; NOT independent BFT finality",
                    "forte": "Python VM; resource checks, multiple shared lexical borrows, exclusive conflicts and AI capability controls (not full Rust ownership)",
                    "tps_10000_sustained_60s": "NOT ACHIEVED; sustained bench (10s, 40 tx/block, mTLS, 1.5-vCPU sandbox): Python Ed25519 ~388 TPS, full-Rust Ed25519 428 TPS, ML-DSA-65 Python 24 / full-Rust 96 TPS; 10k needs structural work and real multi-core hardware",
                    "safety": "mainnet NO-GO; third-party security audit NOT CONDUCTED",
                }));
            }
            "/api/auto" => return auto_report(),
            "/api/overview" => return self.overview(&snap),
            "/api/status" => {
                let mut overview = self.overview(&snap)?;
                let pq_active = overview["post_quantum_signature"].clone();
                let contracts_count = overview["contracts"].clone();
                let obj = overview.as_object_mut().unwrap();
                obj.insert("mode".into(), json!(if self.count > 0 { "BFT development network" } else { "single prototype" }));
                obj.insert("post_quantum_signature_active".into(), pq_active);
                obj.insert("post_quantum_system_audited".into(), json!(false));
                obj.insert("sharding".into(), json!("logical commitments; not distributed sharding"));
                obj.insert("interop".into(), json!("design only"));
                obj.insert("zk".into(), json!("demo PoK only; no private onchain ZK"));
                obj.insert("forte_contract_vm".into(), json!("FORTE v3 experimental"));
                obj.insert("forte_v5_compact_proof".into(), json!("declaration supported; FN-DSA-1024 future-only"));
                obj.insert("forte_v4_policies".into(), json!("FORTE v5 signatures compact_proof prefer fn_dsa_1024; (future only)"));
                obj.insert("deployed_contracts".into(), contracts_count);
                return Ok(overview);
            }
            "/api/starkx" => {
                // zk-STARK shielded pool aggregates, taken from the
                // verified snapshot (the same state the node's
                // read-only GET /starkx exposes locally). Aggregates
                // only: the raw commitments / nullifiers lists and
                // the pool internals are never published.
                let pool = state.get("starkx_pool").cloned().unwrap_or(Json::Null);
                let activated = pool.as_map().is_some();
                let balances = state
                    .get("balances")
                    .and_then(|b| b.as_map().cloned())
                    .unwrap_or_default();
                let escrow_addr = fortress_core::starkx::pool_x_address();
                let list_len = |key: &str| {
                    pool.get(key).and_then(|v| v.as_list()).map(|l| l.len()).unwrap_or(0)
                };
                return Ok(json!({
                    "activated": activated,
                    "configured": pool.get("configured").and_then(|v| v.as_bool()).unwrap_or(false),
                    "admin": pool.get("admin").map(j2v).unwrap_or(Value::Null),
                    "verifier": pool.get("verifier").map(j2v).unwrap_or(Value::Null),
                    "registry": pool.get("registry").map(j2v).unwrap_or(Value::Null),
                    "height": blocks.len(),
                    "activation_height": fortress_core::starkx::STARKX_ACTIVATION_HEIGHT,
                    "total_shielded": get_int(&pool, "total_shielded"),
                    "escrow_balance": balances.get(&escrow_addr).and_then(|v| v.as_int()).unwrap_or(0),
                    "commitments": list_len("commitments"),
                    "nullifiers": list_len("nullifiers"),
                    "leaf_count": get_int(&pool, "leaf_count"),
                    "current_root": pool.get("current_root").map(j2v).unwrap_or(Value::Null),
                }));
            }
            "/api/nodes" => return Ok(Value::Array(self.peers())),
            "/api/health" => {
                let overview = self.overview(&snap)?;
                return Ok(json!({
                    "dashboard": "up", "verified_snapshot": true,
                    "network_condition": overview["network_condition"],
                    "online_nodes": overview["online_nodes"],
                    "quorum_threshold": overview["quorum_threshold"],
                }));
            }
            "/api/blocks" => {
                let limit = bounded(query, "limit", 20, 100)? as usize;
                let page = bounded(query, "page", 1, 1_000_000)? as usize;
                let total = blocks.len();
                let latest_index = total.saturating_sub((page - 1) * limit);
                let start = latest_index.saturating_sub(limit);
                let items: Vec<Value> = blocks[start..latest_index]
                    .iter()
                    .rev()
                    .map(brief_block)
                    .collect();
                return Ok(json!({"total": total, "page": page, "limit": limit, "items": items}));
            }
            "/api/transactions" => {
                let limit = bounded(query, "limit", 25, 100)? as usize;
                let page = bounded(query, "page", 1, 1_000_000)? as usize;
                let skip = (page - 1) * limit;
                let total: usize = blocks
                    .iter()
                    .map(|b| b.get("transactions").and_then(|t| t.as_list()).map(|l| l.len()).unwrap_or(0))
                    .sum();
                let mut rows: Vec<Value> = Vec::new();
                let mut seen = 0usize;
                'outer: for block in blocks.iter().rev() {
                    let txs = block.get("transactions").and_then(|t| t.as_list().cloned()).unwrap_or_default();
                    if seen + txs.len() <= skip {
                        seen += txs.len();
                        continue;
                    }
                    for i in (0..txs.len()).rev() {
                        if seen >= skip && rows.len() < limit {
                            rows.push(brief_tx(&txs[i], get_int(block, "height"), i));
                        }
                        seen += 1;
                        if rows.len() >= limit {
                            break 'outer;
                        }
                    }
                }
                return Ok(json!({"page": page, "limit": limit, "total": total, "items": rows}));
            }
            "/api/staking" => {
                let escrows = state.get("stakes").and_then(|s| s.as_map().cloned()).unwrap_or_default();
                let queues = state.get("unbonding").and_then(|s| s.as_map().cloned()).unwrap_or_default();
                let registry = state.get("registry").and_then(|s| s.as_map().cloned()).unwrap_or_default();
                let delegations = state.get("delegations").and_then(|s| s.as_map().cloned()).unwrap_or_default();
                let total_delegated: i128 = delegations
                    .values()
                    .filter_map(|d| d.as_map())
                    .flat_map(|m| m.values())
                    .filter_map(|v| v.as_int())
                    .sum();
                let delegation_unbonding_total: i128 = state
                    .get("delegation_unbonding")
                    .and_then(|s| s.as_map().cloned())
                    .unwrap_or_default()
                    .values()
                    .filter_map(|q| q.as_list().cloned())
                    .flatten()
                    .map(|x| get_int(&x, "amount"))
                    .sum();
                let gross_rewards: i128 = state
                    .get("staking_rewards")
                    .and_then(|s| s.as_map().cloned())
                    .unwrap_or_default()
                    .values()
                    .filter_map(|v| v.as_int())
                    .sum();
                let recent = state
                    .get("staking_distributions")
                    .and_then(|s| s.as_list().cloned())
                    .unwrap_or_default();
                let recent_tail: Vec<Value> = recent.iter().rev().take(12).collect::<Vec<_>>().into_iter().rev().map(j2v).collect();
                let validator_registry: Vec<Value> = registry
                    .iter()
                    .map(|(v, rec)| {
                        let active: i128 = delegations
                            .values()
                            .filter_map(|d| d.get(v))
                            .filter_map(|x| x.as_int())
                            .sum();
                        json!({
                            "validator_id": v,
                            "algorithm": rec.get("algorithm").map(j2v).unwrap_or(Value::Null),
                            "active_delegation": active,
                        })
                    })
                    .collect();
                return Ok(json!({
                    "delegation_research": !registry.is_empty(),
                    "validator_registry": validator_registry,
                    "total_delegated": total_delegated,
                    "delegation_unbonding": delegation_unbonding_total,
                    "claimable_rewards": gross_rewards,
                    "fee_funded_distributions": recent_tail,
                    "reward_source": "existing collected native FYX transaction fees only",
                    "apr_estimate": null, "apy_estimate": null,
                    "slashing": "signed double-vote evidence; research penalty only",
                    "mode": "devnet-escrow-only",
                    "validator_delegation": !registry.is_empty(),
                    "rewards_enabled": false,
                    "delegation_rewards_enabled": !registry.is_empty(),
                    "unbonding_blocks": 12,
                    "total_staked": escrows.values().filter_map(|v| v.as_int()).sum::<i128>(),
                    "total_unbonding": queues.values().filter_map(|q| q.as_list().cloned()).flatten().map(|x| get_int(&x, "amount")).sum::<i128>(),
                    "positions": escrows.values().filter_map(|v| v.as_int()).filter(|v| *v > 0).count(),
                    "height": blocks.len(),
                    "network": chain.get("genesis").and_then(|g| get_str(g, "native_symbol")).unwrap_or_else(|| "legacy".into()),
                }));
            }
            "/api/amm" => {
                let pools_map = state.get("amm_pools").and_then(|s| s.as_map().cloned()).unwrap_or_default();
                let mut pools: Vec<Value> = Vec::new();
                for (pid, pool) in &pools_map {
                    let ra = amm_reserve(&state, pool, get_str(pool, "asset_a").as_deref().unwrap_or(""));
                    let rb = amm_reserve(&state, pool, get_str(pool, "asset_b").as_deref().unwrap_or(""));
                    let providers = pool
                        .get("shares")
                        .and_then(|s| s.as_map())
                        .map(|m| m.values().filter_map(|v| v.as_int()).filter(|v| *v > 0).count())
                        .unwrap_or(0);
                    pools.push(json!({
                        "pool_id": pid,
                        "asset_a": pool.get("asset_a").map(j2v).unwrap_or(Value::Null),
                        "asset_b": pool.get("asset_b").map(j2v).unwrap_or(Value::Null),
                        "reserve_a": ra, "reserve_b": rb,
                        "total_shares": pool.get("total_shares").map(j2v).unwrap_or(Value::Null),
                        "providers": providers,
                        "price_a_in_b": if ra != 0 { json!(rb as f64 / ra as f64) } else { Value::Null },
                        "price_b_in_a": if rb != 0 { json!(ra as f64 / rb as f64) } else { Value::Null },
                    }));
                }
                return Ok(json!({
                    "pools": pools, "pool_count": pools.len(),
                    "assets": ["FYX", "WFYX"], "fee_bps": 30,
                    "height": blocks.len(),
                    "note": "native constant-product AMM (x*y=k, 0.3% fee kept in pool); reserves are pool-account ledger balances; research devnet only",
                }));
            }
            "/api/amm/quote" => return self.amm_quote(&state, &blocks, query),
            "/api/agents" => {
                let head = blocks.len() as i128;
                let agents = state.get("agents").and_then(|s| s.as_map().cloned()).unwrap_or_default();
                let agent_spent = state.get("agent_spent").and_then(|s| s.as_map().cloned()).unwrap_or_default();
                let mut items: Vec<Value> = Vec::new();
                for (owner, grant) in &agents {
                    let used = get_int(grant, "calls_used");
                    let max_calls = get_int(grant, "max_calls");
                    let algorithm = get_str(grant, "algorithm").unwrap_or_default();
                    let public_key = get_str(grant, "public_key").unwrap_or_default();
                    let agent_address = fortress_core::crypto::address(&algorithm, &public_key)
                        .map_err(|_| DErr::PyType("ValueError"))?;
                    items.push(json!({
                        "owner": owner,
                        "agent_algorithm": grant.get("algorithm").map(j2v).unwrap_or(Value::Null),
                        "agent_address": agent_address,
                        "expires_height": grant.get("expires_height").map(j2v).unwrap_or(Value::Null),
                        "expired": head + 1 > get_int(grant, "expires_height"),
                        "max_transfer": grant.get("max_transfer").map(j2v).unwrap_or(Value::Null),
                        "max_total": grant.get("max_total").map(j2v).unwrap_or(Value::Null),
                        "spent": agent_spent.get(owner).map(j2v).unwrap_or(json!(0)),
                        "allowed_calls": grant.get("allowed_calls").map(j2v).unwrap_or(json!([])),
                        "max_calls": max_calls, "calls_used": used,
                        "remaining_calls": (max_calls - used).max(0),
                        "max_call_gas": get_int(grant, "max_call_gas"),
                    }));
                }
                return Ok(json!({
                    "items": items, "count": items.len(), "height": head,
                    "note": "confirmed delegation state, read-only; no AI model runs on-chain",
                }));
            }
            "/api/contracts" => {
                let contracts = state.get("contracts").and_then(|s| s.as_map().cloned()).unwrap_or_default();
                let items: Vec<Value> = contracts
                    .iter()
                    .map(|(a, obj)| {
                        let program = obj.get("program").cloned().unwrap_or(Json::Null);
                        json!({
                            "address": a,
                            "name": program.get("name").map(j2v).unwrap_or(Value::Null),
                            "owner": obj.get("owner").map(j2v).unwrap_or(Value::Null),
                            "functions": program.get("functions").and_then(|f| f.as_map()).map(|m| m.len()).unwrap_or(0),
                            "code_hash": program.get("code_hash").map(j2v).unwrap_or(Value::Null),
                        })
                    })
                    .collect();
                return Ok(Value::Array(items));
            }
            "/api/shards" => {
                let mut counts = [0usize; 4];
                let mut contract_counts = [0usize; 4];
                let balances = state.get("balances").and_then(|s| s.as_map().cloned()).unwrap_or_default();
                let nonces = state.get("nonces").and_then(|s| s.as_map().cloned()).unwrap_or_default();
                let contracts = state.get("contracts").and_then(|s| s.as_map().cloned()).unwrap_or_default();
                let mut active: std::collections::BTreeSet<&String> = Default::default();
                active.extend(balances.keys());
                active.extend(nonces.keys());
                active.extend(contracts.keys());
                for addr in &active {
                    counts[partition(addr, 4)? as usize] += 1;
                }
                for addr in contracts.keys() {
                    contract_counts[partition(addr, 4)? as usize] += 1;
                }
                let recent = match blocks.last() {
                    Some(b) => execution_plan(&b.get("transactions").and_then(|t| t.as_list().cloned()).unwrap_or_default())?,
                    None => execution_plan(&[])?,
                };
                let roots = partition_roots(&state)?;
                return Ok(json!({
                    "shard_roots": roots, "shard_count": 4,
                    "shards": (0..4).map(|i| json!({
                        "id": i, "accounts": counts[i], "contracts": contract_counts[i],
                        "state_root": roots[i],
                    })).collect::<Vec<_>>(),
                    "latest_block": blocks.len(),
                    "latest_block_cross_shard_txs": recent["cross_shard_transfers"],
                    "latest_block_safe_parallel": recent["peak_parallel"],
                    "mode": "same-host logical shards + optional dual parallel workers; single ledger only",
                    "distributed_shard_consensus": false,
                }));
            }
            "/api/parallel" => {
                let plan = match blocks.last() {
                    Some(b) => execution_plan(&b.get("transactions").and_then(|t| t.as_list().cloned()).unwrap_or_default())?,
                    None => execution_plan(&[])?,
                };
                return Ok(json!({
                    "height": blocks.len(), "plan": plan,
                    "note": "Theoretical parallel plan; not verified full-chain TPS",
                }));
            }
            "/api/interop" => {
                return Ok(json!({
                    "ethereum": {"status": "watch-only request schema", "method": "proof-verifying EVM light client needed"},
                    "ethereum_evm": {"status": "watch-only alias (legacy v0.8)", "method": "proof-verifying EVM light client needed"},
                    "near": {"status": "watch-only request schema", "method": "NEAR light client needed"},
                    "solana": {"status": "watch-only request schema", "method": "Solana commitment verification needed"},
                    "bitcoin": {"status": "legacy-address watch-only request schema", "method": "Bitcoin header/SPV verification needed"},
                }));
            }
            "/api/search" => return self.search(&state, &blocks, query),
            _ => {}
        }
        if let Some(needle) = path.strip_prefix("/api/block/") {
            let block = if !needle.is_empty() && needle.bytes().all(|b| b.is_ascii_digit()) {
                let height: usize = needle.parse().map_err(|_| api_err(400, "block not found"))?;
                if !(1..=blocks.len()).contains(&height) {
                    return Err(api_err(404, "block not found"));
                }
                blocks[height - 1].clone()
            } else if is_hash(needle) {
                match blocks.iter().find(|b| get_str(b, "hash").as_deref() == Some(needle)) {
                    Some(b) => b.clone(),
                    None => return Err(api_err(404, "block not found")),
                }
            } else {
                return Err(api_err(400, "invalid block identifier"));
            };
            let mut out = brief_block(&block);
            let obj = out.as_object_mut().unwrap();
            obj.insert("tx_root".into(), json!(get_str(&block, "tx_root")));
            obj.insert("shard_roots".into(), block.get("shard_roots").map(j2v).unwrap_or(json!([])));
            let txs = block.get("transactions").and_then(|t| t.as_list().cloned()).unwrap_or_default();
            obj.insert(
                "txs".into(),
                Value::Array(txs.iter().enumerate().map(|(i, tx)| brief_tx(tx, get_int(&block, "height"), i)).collect()),
            );
            return Ok(out);
        }
        if let Some(needle) = path.strip_prefix("/api/tx/") {
            if !is_hash(needle) {
                return Err(api_err(400, "invalid transaction hash"));
            }
            for block in blocks.iter().rev() {
                let txs = block.get("transactions").and_then(|t| t.as_list().cloned()).unwrap_or_default();
                for (i, tx) in txs.iter().enumerate() {
                    if tx_id(tx) == needle {
                        let proof = merkle::inclusion_proof(&txs, i as i128)
                            .map_err(|_| DErr::PyType("ValueError"))?;
                        let verified = merkle::verify_inclusion(tx, &proof, get_str(block, "tx_root").as_deref().unwrap_or(""));
                        let mut out = brief_tx(tx, get_int(block, "height"), i);
                        let obj = out.as_object_mut().unwrap();
                        obj.insert("proof".into(), j2v(&proof));
                        obj.insert("proof_verified".into(), json!(verified));
                        obj.insert("raw".into(), j2v(tx));
                        obj.insert("block_hash".into(), json!(get_str(block, "hash")));
                        return Ok(out);
                    }
                }
            }
            return Err(api_err(404, "transaction not found"));
        }
        if let Some(addr) = path.strip_prefix("/api/account/") {
            if !is_addr(addr) {
                return Err(api_err(400, "invalid address"));
            }
            let balances = state.get("balances").and_then(|s| s.as_map().cloned()).unwrap_or_default();
            let keys = state.get("keys").and_then(|s| s.as_map().cloned()).unwrap_or_default();
            let nonces = state.get("nonces").and_then(|s| s.as_map().cloned()).unwrap_or_default();
            let policies = state.get("policies").and_then(|s| s.as_map().cloned()).unwrap_or_default();
            let agents = state.get("agents").and_then(|s| s.as_map().cloned()).unwrap_or_default();
            let agent_spent = state.get("agent_spent").and_then(|s| s.as_map().cloned()).unwrap_or_default();
            let stakes = state.get("stakes").and_then(|s| s.as_map().cloned()).unwrap_or_default();
            let unbonding = state.get("unbonding").and_then(|s| s.as_map().cloned()).unwrap_or_default();
            return Ok(json!({
                "address": addr,
                "balance": balances.get(addr).map(j2v).unwrap_or(json!(0)),
                "key_registered": keys.contains_key(addr),
                "nonce": nonces.get(addr).map(j2v).unwrap_or(json!(0)),
                "partition": partition(addr, 4)?,
                "policy": policies.get(addr).map(j2v).unwrap_or(Value::Null),
                "agent": agents.get(addr).map(j2v).unwrap_or(Value::Null),
                "agent_spent": agent_spent.get(addr).map(j2v).unwrap_or(json!(0)),
                "locked_stake": stakes.get(addr).map(j2v).unwrap_or(json!(0)),
                "unbonding": unbonding.get(addr).map(j2v).unwrap_or(json!([])),
                "agent_calls_used": agents.get(addr).map(|g| get_int(g, "calls_used")).unwrap_or(0),
            }));
        }
        if let Some(addr) = path.strip_prefix("/api/wallet/history/") {
            if !is_addr(addr) {
                return Err(api_err(400, "invalid FYX wallet address"));
            }
            let mut rows: Vec<Value> = Vec::new();
            'outer: for block in blocks.iter().rev() {
                let txs = block.get("transactions").and_then(|t| t.as_list().cloned()).unwrap_or_default();
                for (index, tx) in txs.iter().enumerate().rev() {
                    if get_str(tx, "sender").as_deref() == Some(addr)
                        || get_str(tx, "recipient").as_deref() == Some(addr)
                    {
                        rows.push(brief_tx(tx, get_int(block, "height"), index));
                        if rows.len() >= 50 {
                            break 'outer;
                        }
                    }
                }
            }
            return Ok(json!({
                "address": addr, "items": rows, "limit": 50,
                "note": "verified confirmed history, newest first",
            }));
        }
        if let Some(addr) = path.strip_prefix("/api/staking/") {
            if !is_addr(addr) {
                return Err(api_err(400, "invalid address"));
            }
            let entries = state
                .get("unbonding")
                .and_then(|s| s.get(addr).cloned())
                .unwrap_or(Json::List(vec![]));
            let entry_list = entries.as_list().cloned().unwrap_or_default();
            let withdrawable: i128 = entry_list
                .iter()
                .filter(|x| get_int(x, "unlock_height") <= blocks.len() as i128 + 1)
                .map(|x| get_int(x, "amount"))
                .sum();
            return Ok(json!({
                "delegations": state.get("delegations").and_then(|s| s.get(addr).map(j2v)).unwrap_or(json!({})),
                "delegation_unbonding": state.get("delegation_unbonding").and_then(|s| s.get(addr).map(j2v)).unwrap_or(json!([])),
                "claimable_rewards": state.get("staking_rewards").and_then(|s| s.get(addr).map(j2v)).unwrap_or(json!(0)),
                "address": addr,
                "locked": state.get("stakes").and_then(|s| s.get(addr).map(j2v)).unwrap_or(json!(0)),
                "unbonding": j2v(&entries),
                "height": blocks.len(),
                "withdrawable": withdrawable,
                "staking_rewards": false,
            }));
        }
        if let Some(addr) = path.strip_prefix("/api/contract/") {
            if !is_addr(addr) {
                return Err(api_err(400, "invalid address"));
            }
            let contracts = state.get("contracts").and_then(|s| s.as_map().cloned()).unwrap_or_default();
            let obj = contracts.get(addr).ok_or_else(|| api_err(404, "contract not found"))?;
            let program = obj.get("program").cloned().unwrap_or(Json::Null);
            let functions = program.get("functions").and_then(|f| f.as_map().cloned()).unwrap_or_default();
            let fn_map: serde_json::Map<String, Value> = functions
                .iter()
                .map(|(k, v)| {
                    (
                        k.clone(),
                        json!({
                            "visibility": v.get("visibility").map(j2v).unwrap_or(Value::Null),
                            "params": v.get("params").map(j2v).unwrap_or(Value::Null),
                        }),
                    )
                })
                .collect();
            return Ok(json!({
                "address": addr,
                "name": program.get("name").map(j2v).unwrap_or(Value::Null),
                "owner": obj.get("owner").map(j2v).unwrap_or(Value::Null),
                "code_hash": program.get("code_hash").map(j2v).unwrap_or(Value::Null),
                "storage": obj.get("storage").map(j2v).unwrap_or(Value::Null),
                "functions": fn_map,
            }));
        }
        if let Some(rest) = path.strip_prefix("/api/parallel/") {
            let h: usize = rest
                .parse()
                .ok()
                .filter(|_| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()))
                .ok_or_else(|| api_err(400, "invalid height"))?;
            if !(1..=blocks.len()).contains(&h) {
                return Err(api_err(400, "invalid height"));
            }
            let txs = blocks[h - 1].get("transactions").and_then(|t| t.as_list().cloned()).unwrap_or_default();
            return Ok(json!({"height": h, "plan": execution_plan(&txs)?}));
        }
        if let Some(rest) = path.strip_prefix("/api/proof/") {
            let parts: Vec<&str> = path.split('/').collect();
            let valid = parts.len() == 5
                && !parts[3].is_empty()
                && parts[3].bytes().all(|b| b.is_ascii_digit())
                && !parts[4].is_empty()
                && parts[4].bytes().all(|b| b.is_ascii_digit());
            if !valid {
                return Err(api_err(400, "invalid proof route"));
            }
            let height: usize = parts[3].parse().map_err(|_| api_err(400, "invalid proof route"))?;
            let idx: usize = parts[4].parse().map_err(|_| api_err(400, "invalid proof route"))?;
            let _ = rest;
            if !(1..=blocks.len()).contains(&height) {
                return Err(api_err(404, "proof item not found"));
            }
            let block = &blocks[height - 1];
            let txs = block.get("transactions").and_then(|t| t.as_list().cloned()).unwrap_or_default();
            if idx >= txs.len() {
                return Err(api_err(404, "proof item not found"));
            }
            let tx = &txs[idx];
            let proof = merkle::inclusion_proof(&txs, idx as i128)
                .map_err(|_| DErr::PyType("ValueError"))?;
            let verified = merkle::verify_inclusion(tx, &proof, get_str(block, "tx_root").as_deref().unwrap_or(""));
            return Ok(json!({
                "transaction": j2v(tx), "tx_hash": tx_id(tx),
                "root": get_str(block, "tx_root"),
                "proof": j2v(&proof), "verified": verified, "zero_knowledge": false,
            }));
        }
        Err(api_err(404, "API endpoint not found"))
    }

    fn amm_quote(
        &self,
        state: &Json,
        blocks: &[Json],
        query: &BTreeMap<String, Vec<String>>,
    ) -> Result<Value, DErr> {
        let q1 = |key: &str| -> Result<String, DErr> {
            let vals = query.get(key).cloned().unwrap_or_default();
            if vals.len() != 1 || vals[0].is_empty() {
                return Err(api_err(400, &format!("quote needs exactly one {key}")));
            }
            Ok(vals[0].clone())
        };
        let asset_a = q1("asset_a")?;
        let asset_b = q1("asset_b")?;
        let pool = amm_find_pool(state, &asset_a, &asset_b)?;
        let pool = pool.ok_or_else(|| api_err(404, "no amm pool for that pair"))?;
        let asset_in = q1("asset_in")?;
        let pa = get_str(&pool, "asset_a").unwrap_or_default();
        let pb = get_str(&pool, "asset_b").unwrap_or_default();
        if asset_in != pa && asset_in != pb {
            return Err(api_err(400, "asset_in is not one of the pool assets"));
        }
        let asset_out = if asset_in == pa { pb.clone() } else { pa.clone() };
        let reserve_in = amm_reserve(state, &pool, &asset_in);
        let reserve_out = amm_reserve(state, &pool, &asset_out);
        let mode = if query.contains_key("mode") { q1("mode")? } else { "exact_in".to_string() };
        let parse_amount = |s: &str| -> Result<i128, DErr> {
            // Python int(str): optional sign, digits (underscores allowed
            // between digits in Python literals — int() also accepts them).
            let cleaned: String = s.trim().chars().filter(|c| *c != '_').collect();
            cleaned.parse::<i128>().map_err(|_| api_err(400, "quote amounts must be integers"))
        };
        let (amount_in, amount_out) = match mode.as_str() {
            "exact_in" => {
                let amount_in = parse_amount(&q1("amount_in")?)?;
                let out = amm_get_amount_out(amount_in, reserve_in, reserve_out)?;
                (amount_in, out)
            }
            "exact_out" => {
                let amount_out = parse_amount(&q1("amount_out")?)?;
                let input = amm_get_amount_in(amount_out, reserve_in, reserve_out)?;
                (input, amount_out)
            }
            _ => return Err(api_err(400, "mode must be exact_in or exact_out")),
        };
        let impact = amm_price_impact_bps(amount_in, reserve_in, reserve_out)?;
        Ok(json!({
            "pool_id": pool.get("id").map(j2v).unwrap_or(Value::Null),
            "asset_in": asset_in, "asset_out": asset_out,
            "amount_in": amount_in, "amount_out": amount_out,
            "reserve_in": reserve_in, "reserve_out": reserve_out,
            "price_impact_bps": impact, "fee_bps": 30,
            "height": blocks.len(),
        }))
    }

    fn search(
        &self,
        state: &Json,
        blocks: &[Json],
        query: &BTreeMap<String, Vec<String>>,
    ) -> Result<Value, DErr> {
        let qvals = query.get("q").cloned().unwrap_or_default();
        if qvals.len() != 1 || qvals[0].is_empty() || qvals[0].chars().count() > 128 {
            return Err(api_err(400, "query must contain one search term"));
        }
        let term = qvals[0].trim().to_string();
        if is_addr(&term) {
            let contracts = state.get("contracts").and_then(|s| s.as_map().cloned()).unwrap_or_default();
            return Ok(json!({
                "type": if contracts.contains_key(&term) { "contract" } else { "account" },
                "value": term,
            }));
        }
        if !term.is_empty() && term.bytes().all(|b| b.is_ascii_digit()) {
            if let Ok(n) = term.parse::<usize>() {
                if (1..=blocks.len()).contains(&n) {
                    return Ok(json!({"type": "block", "value": n}));
                }
            }
        }
        if is_hash(&term) {
            for b in blocks.iter().rev() {
                if get_str(b, "hash").as_deref() == Some(term.as_str()) {
                    return Ok(json!({"type": "block", "value": get_int(b, "height")}));
                }
                let txs = b.get("transactions").and_then(|t| t.as_list().cloned()).unwrap_or_default();
                for tx in &txs {
                    if tx_id(tx) == term {
                        return Ok(json!({"type": "transaction", "value": term}));
                    }
                }
            }
            return Err(api_err(404, "not found"));
        }
        Err(api_err(400, "invalid search term"))
    }
}

// ---------------------------------------------------------------------------
// AMM quote helpers (amm.py ports)
// ---------------------------------------------------------------------------

fn amm_pool_account(asset: &str, pool_id: &str) -> String {
    let mut map = BTreeMap::new();
    if asset == "FYX" {
        map.insert("fortyx".to_string(), Json::Str("amm-pool/v1".into()));
        map.insert("pool".to_string(), Json::Str(pool_id.to_string()));
        format!("fort1{}", &fortress_core::json::digest(&Json::Object(map))[..40])
    } else {
        map.insert("fortyx".to_string(), Json::Str("amm-pool-evm/v1".into()));
        map.insert("pool".to_string(), Json::Str(pool_id.to_string()));
        format!("0x{}", &fortress_core::json::digest(&Json::Object(map))[..40])
    }
}

fn amm_reserve(state: &Json, pool: &Json, asset: &str) -> i128 {
    let pool_id = get_str(pool, "id").unwrap_or_default();
    let account = amm_pool_account(asset, &pool_id);
    let field = if asset == "FYX" { "balances" } else { "evm_balances" };
    state
        .get(field)
        .and_then(|m| m.get(&account))
        .and_then(|v| v.as_int())
        .unwrap_or(0)
}

fn amm_find_pool(state: &Json, asset_a: &str, asset_b: &str) -> Result<Option<Json>, DErr> {
    if !matches!(asset_a, "FYX" | "WFYX") || !matches!(asset_b, "FYX" | "WFYX") {
        return Err(DErr::Api(400, "unknown amm asset".into()));
    }
    if asset_a == asset_b {
        return Err(DErr::Api(400, "amm pool needs two distinct assets".into()));
    }
    let (a, b) = if asset_a < asset_b { (asset_a, asset_b) } else { (asset_b, asset_a) };
    let mut map = BTreeMap::new();
    map.insert("fortyx".to_string(), Json::Str("amm-pair/v1".into()));
    map.insert("asset_a".to_string(), Json::Str(a.to_string()));
    map.insert("asset_b".to_string(), Json::Str(b.to_string()));
    let pid = fortress_core::json::digest(&Json::Object(map));
    Ok(state.get("amm_pools").and_then(|p| p.get(&pid).cloned()))
}

fn amm_get_amount_out(amount_in: i128, reserve_in: i128, reserve_out: i128) -> Result<i128, DErr> {
    if amount_in <= 0 {
        return Err(DErr::Api(400, "amm quote needs a positive integer input".into()));
    }
    if reserve_in <= 0 || reserve_out <= 0 {
        return Err(DErr::Api(400, "amm pool has no liquidity".into()));
    }
    Ok((amount_in * 997 * reserve_out) / (reserve_in * 1000 + amount_in * 997))
}

fn amm_get_amount_in(amount_out: i128, reserve_in: i128, reserve_out: i128) -> Result<i128, DErr> {
    if amount_out <= 0 {
        return Err(DErr::Api(400, "amm quote needs a positive integer output".into()));
    }
    if reserve_in <= 0 || reserve_out <= 0 {
        return Err(DErr::Api(400, "amm pool has no liquidity".into()));
    }
    if amount_out >= reserve_out {
        return Err(DErr::Api(400, "amm output meets or exceeds the reserve".into()));
    }
    Ok((reserve_in * amount_out * 1000) / ((reserve_out - amount_out) * 997) + 1)
}

fn amm_price_impact_bps(amount_in: i128, reserve_in: i128, reserve_out: i128) -> Result<i128, DErr> {
    let out = amm_get_amount_out(amount_in, reserve_in, reserve_out)?;
    if amount_in <= 0 || reserve_in <= 0 {
        return Err(DErr::Api(400, "amm quote needs liquidity and a positive input".into()));
    }
    Ok(10000 - (out * reserve_in * 10000) / (amount_in * reserve_out))
}

// ---------------------------------------------------------------------------
// production_check.report() with home=None (the dashboard's /api/readiness)
// ---------------------------------------------------------------------------

fn which(name: &str) -> bool {
    let path = std::env::var_os("PATH").unwrap_or_default();
    std::env::split_paths(&path).any(|dir| {
        let candidate = dir.join(name);
        candidate.is_file() && {
            use std::os::unix::fs::PermissionsExt;
            std::fs::metadata(&candidate)
                .map(|m| m.permissions().mode() & 0o111 != 0)
                .unwrap_or(false)
        }
    })
}

fn python_version() -> Value {
    use std::sync::OnceLock;
    static CACHE: OnceLock<Option<String>> = OnceLock::new();
    let version = CACHE.get_or_init(|| {
        let out = std::process::Command::new("python3")
            .args(["-c", "import platform; print(platform.python_version())"])
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        String::from_utf8(out.stdout).ok().map(|s| s.trim().to_string())
    });
    match version {
        Some(v) => json!(v),
        None => Value::Null,
    }
}

fn readiness_report() -> Value {
    let blockers: Vec<Value> = [
        ("third_party_audit", "Independent security audit with remediation re-review"),
        ("machine_checked_proofs", "Formal verification of consensus and asset invariants"),
        ("production_bft", "Multi-host Byzantine fault injection, view changes and liveness"),
        ("production_p2p", "Public-peer discovery, identity/rate limits, DDoS evaluation"),
        ("hsm_pqc", "Production key ceremony, HSM/KMS or reviewed secure signer"),
        ("rust_full_parity", "Extended differential fuzzing and independently audited bytecode parity"),
        ("multi_host_10k_tps", "10,000 finalized TPS sustained 60s with PQC + BFT + DB"),
        ("third_party_zk", "Soundness review of real proof system and bridge light clients"),
        ("operational_dr", "Disaster recovery, secure upgrades and monitoring runbooks"),
        ("evm_consensus_compatibility", "Signed EVM transactions in revm with audited gas, state root and full JSON-RPC"),
        ("multi_shard_finality", "Independently validated BFT shards, safe cross-shard receipts, timeouts and recovery"),
        ("svm_near", "SVM execution and NEAR WASM hosts cross-VM correctness tests"),
        ("pq_zk", "Real STARK proof system with privacy and PQC soundness/security review"),
    ]
    .iter()
    .map(|(id, req)| json!({"id": id, "requirement": req, "status": "NOT CERTIFIED"}))
    .collect();
    json!({
        "project": "FORTRESS", "version": VERSION, "scope": "local research / devnet",
        "research_capabilities": {
            "evm_standard_raw_tx": "two separate modes: 913701 off-consensus disposable lab; 913702 BFT-committed SIMPLE VALUE TRANSFER subledger; NO revm or full EVM",
            "multi_host_private_bft": "private-IP mTLS bundle, leader-local signatures, single-machine isolated-key failover verified; physical WAN NOT verified",
            "svm_transfer": "off-consensus authenticated system-transfer subset only",
            "near_wasm": "off-consensus import-free i32 WASM subset only",
            "sampled_trace": "Merkle and Fiat-Shamir demonstration; NOT a STARK or ZK proof",
            "gossip_envelope": "signed message and replay check; NOT an operational P2P overlay",
            "fn_dsa_1024": "not implemented / not activated",
            "native_rust_compiled_in_this_release": true,
            "native_rust_build_scope": "Linux x86_64 test build; see docs/CONTINUATION_RESULTS.md",
            "bft_multi_host_certified": false,
            "tps_10000_60sec_certified": false,
        },
        "devnet_inspection_ok": false,
        "mainnet_ready": false,
        "release_decision": "NO-GO",
        "environment": {
            "python": python_version(),
            "machine": std::env::consts::ARCH,
            "rust_compiler_found": which("rustc"),
            "cargo_found": which("cargo"),
        },
        "local_checks": {},
        "blocking_gates": blockers,
        "note": "No self-certification of external audit, production BFT, formal proof or 10k finalized TPS.",
    })
}

// ---------------------------------------------------------------------------
// /api/auto (crypto_router + parallel.configured_executor)
// ---------------------------------------------------------------------------

fn compact_proof_plan(strict_compact: bool) -> Value {
    let mut profile = BTreeMap::new();
    profile.insert("purpose".to_string(), Json::Str("compact_proof".into()));
    profile.insert("min_security_level".to_string(), Json::Int(3));
    profile.insert("future_preferred".to_string(), Json::Str("FN-DSA-1024".into()));
    profile.insert("future_preferred_level".to_string(), Json::Int(5));
    profile.insert("future_preferred_signature_bytes_approx".to_string(), Json::Int(1280));
    let (current_algorithm, current_status) = if !strict_compact {
        (Json::Str("ML-DSA-65".into()), "ML-DSA-65_FALLBACK")
    } else {
        (Json::Null, "REJECT_MIN_SECURITY_OR_COMPACT_UNAVAILABLE")
    };
    profile.insert("current_algorithm".to_string(), current_algorithm);
    profile.insert("current_status".to_string(), Json::Str(current_status.into()));
    profile.insert("fn_dsa_activated".to_string(), Json::Bool(false));
    profile.insert(
        "required_before_activation".to_string(),
        Json::List(vec![
            Json::Str("finalized interoperable FN-DSA specification".into()),
            Json::Str("independently tested and reviewed signer/verifier".into()),
            Json::Str("consensus fork activation committed identically by all validators".into()),
            Json::Str("signer registered to the intended account and purpose-separated payload".into()),
        ]),
    );
    let digest = fortress_core::json::digest(&Json::Object(profile.clone()));
    profile.insert("policy_hash".to_string(), Json::Str(digest));
    j2v(&Json::Object(profile))
}

fn auto_report() -> Result<Value, DErr> {
    let workers_raw = std::env::var("FORTRESS_EXEC_WORKERS").unwrap_or_else(|_| "4".to_string());
    let workers: i64 = workers_raw
        .trim()
        .parse()
        .map_err(|_| DErr::PyType("ValueError"))?;
    let backend = std::env::var("FORTRESS_EXEC_BACKEND").unwrap_or_else(|_| "smart".to_string());
    let backends = [
        "auto", "serial", "thread", "process", "shard-thread", "shard-process",
        "dual-thread", "dual-process", "smart", "smart-verified", "dual-verified",
    ];
    if !(1..=16).contains(&workers) || !backends.contains(&backend.as_str()) {
        return Err(DErr::PyType("ValueError"));
    }
    Ok(json!({
        "feature": "FORTE v5 signature and safe parallel policies",
        "available_post_quantum_signatures": ["ML-DSA-65"],
        "fn_dsa": "NOT ACTIVE / NO VERIFIED SIGNER",
        "compact_proof_future_plan": compact_proof_plan(false),
        "compact_proof_strict_now": compact_proof_plan(true)["current_status"],
        "signature_selection": {
            "transfer": "ML-DSA-65", "contract_call": "ML-DSA-65",
            "compact_proof": "ML-DSA-65", "ai_agent": "ML-DSA-65",
        },
        "local_execution_backend": backend,
        "canonical_serial_parity_modes": ["smart-verified", "dual-verified"],
        "canonical_serial_parity_enabled": backend == "smart-verified" || backend == "dual-verified",
        "parity_scope": "opt-in local audit; separate serial replay, not TPS optimization",
        "local_workers": workers,
        "scope": "development only; no global FN activation; no automatic cross-account key migration",
    }))
}

// ---------------------------------------------------------------------------
// FaucetQuota (fyx_gateway.FaucetQuota port, same sqlite schema)
// ---------------------------------------------------------------------------

struct FaucetQuota {
    location: PathBuf,
    daily_limit: i64,
    cooldown: i64,
    lock: Mutex<()>,
}

const ADDRESS_WINDOW: i64 = 86_400;

impl FaucetQuota {
    fn new(location: PathBuf) -> Result<Self, String> {
        if let Some(parent) = location.parent() {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let quota = FaucetQuota { location, daily_limit: 3, cooldown: 60, lock: Mutex::new(()) };
        let conn = quota.connect().map_err(|e| e.to_string())?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS claims (
                genesis TEXT NOT NULL, address TEXT NOT NULL, ip TEXT NOT NULL,
                created INTEGER NOT NULL, status TEXT NOT NULL,
                tx_hash TEXT, PRIMARY KEY(genesis,address));
             CREATE INDEX IF NOT EXISTS claims_ip_idx ON claims(genesis,ip,created);
             CREATE TABLE IF NOT EXISTS claims_history (
                genesis TEXT NOT NULL, address TEXT NOT NULL, ip TEXT NOT NULL,
                created INTEGER NOT NULL, status TEXT NOT NULL, tx_hash TEXT);",
        )
        .map_err(|e| e.to_string())?;
        Ok(quota)
    }

    fn connect(&self) -> rusqlite::Result<rusqlite::Connection> {
        let conn = rusqlite::Connection::open(&self.location)?;
        conn.busy_timeout(Duration::from_millis(4000))?;
        let _: String = conn.query_row("PRAGMA journal_mode=WAL", [], |r| r.get(0))?;
        Ok(conn)
    }

    fn reserve(&self, genesis: &str, addr: &str, ip: &str) -> Result<(), Reject> {
        let reject = |m: &str| -> Reject { Reject(m.to_string()) };
        if !is_hash(genesis) {
            return Err(reject("invalid faucet genesis"));
        }
        if !is_addr(addr) {
            return Err(reject("invalid faucet address"));
        }
        let ip_norm = ip
            .parse::<IpAddr>()
            .map(|a| a.to_string())
            .map_err(|_| reject("invalid caller IP"))?;
        let t = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs() as i64;
        let _guard = self.lock.lock().unwrap();
        let mut conn = self.connect().map_err(|e| reject(&format!("{e}")))?;
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| reject(&format!("{e}")))?;
        let prior: Option<(String, i64)> = tx
            .query_row(
                "SELECT status,created FROM claims WHERE genesis=? AND address=?",
                rusqlite::params![genesis, addr],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .ok();
        if let Some((status, created)) = prior {
            if status != "confirmed" || t - created < ADDRESS_WINDOW {
                return Err(reject(
                    "address already claimed in the last 24 hours or pending manual review",
                ));
            }
            tx.execute(
                "INSERT INTO claims_history SELECT genesis,address,ip,created,status,tx_hash FROM claims WHERE genesis=? AND address=?",
                rusqlite::params![genesis, addr],
            )
            .map_err(|e| reject(&format!("{e}")))?;
            tx.execute(
                "DELETE FROM claims WHERE genesis=? AND address=?",
                rusqlite::params![genesis, addr],
            )
            .map_err(|e| reject(&format!("{e}")))?;
        }
        let (count, latest): (i64, Option<i64>) = tx
            .query_row(
                "SELECT COUNT(*),MAX(created) FROM claims WHERE genesis=? AND ip=? AND created>=?",
                rusqlite::params![genesis, ip_norm, t - 86_400],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .map_err(|e| reject(&format!("{e}")))?;
        if count >= self.daily_limit {
            return Err(reject("faucet daily IP quota exceeded"));
        }
        if let Some(latest) = latest {
            if t - latest < self.cooldown {
                return Err(reject("faucet IP cooldown"));
            }
        }
        tx.execute(
            "INSERT INTO claims(genesis,address,ip,created,status) VALUES (?,?,?,?,?)",
            rusqlite::params![genesis, addr, ip_norm, t, "reserved"],
        )
        .map_err(|e| reject(&format!("{e}")))?;
        tx.commit().map_err(|e| reject(&format!("{e}")))?;
        Ok(())
    }

    fn completed(&self, genesis: &str, addr: &str, tx_hash: &str) {
        let _guard = self.lock.lock().unwrap();
        if let Ok(conn) = self.connect() {
            let _ = conn.execute(
                "UPDATE claims SET status=?,tx_hash=? WHERE genesis=? AND address=?",
                rusqlite::params!["confirmed", tx_hash, genesis, addr],
            );
        }
    }

    fn uncertain(&self, genesis: &str, addr: &str) {
        let _guard = self.lock.lock().unwrap();
        if let Ok(conn) = self.connect() {
            let _ = conn.execute(
                "UPDATE claims SET status=? WHERE genesis=? AND address=? AND status=?",
                rusqlite::params!["manual-review", genesis, addr, "reserved"],
            );
        }
    }
}

// ---------------------------------------------------------------------------
// DevnetGateway port
// ---------------------------------------------------------------------------

/// EVM-destination faucet amount, in native base units (the EVM
/// subledger is 1 native unit == 1 wei). Aligned with the native drip
/// (`faucet_amount` = 10) by owner decision 2026-12-01, shipped
/// together with the EVM fee schedule fix (fortress-core
/// `evm_fee_fyx`): a plain EVM transfer now costs 1 FYX — the native
/// MIN_FEE — so a 10-unit claim funds ten transfer fees and is no
/// longer receive-only. History: the amount was raised to 100,000 on
/// 2026-11-30 because under the legacy fee (21,000 gas x gas price 2
/// = 42,000 units) a 10-unit claim could not pay even one transfer
/// fee. That rationale ended with the fee fix; the two changes MUST
/// deploy together — with the legacy fee still live, a 10-unit claim
/// would be unusable.
const EVM_FAUCET_AMOUNT: i128 = 10;

const ALLOWED_BROWSER_KINDS: [&str; 13] = [
    "transfer", "delegate", "undelegate", "withdraw_delegated", "claim_staking_rewards",
    "stake", "unstake", "withdraw_stake", "distribute_staking_rewards",
    // Solana bridge (public launch 2026-11-30): the four internal
    // bridge kinds. bridge_lock / bridge_burn are signed by the user's
    // own wallet; bridge_mint / bridge_release are submitted by the
    // loopback bridge-relay service and still require validator
    // attestations inside the transaction policy -- the allowlist
    // alone authorises nothing.
    "bridge_lock", "bridge_mint", "bridge_burn", "bridge_release",
];

struct Gateway {
    root: PathBuf,
    config: Json,
    coordinator: Mutex<coordinator::Coordinator>,
    enable_faucet: bool,
    faucet_amount: i128,
    quota: Option<FaucetQuota>,
}

impl Gateway {
    fn new(root: PathBuf, enable_faucet: bool, faucet_amount: i128) -> Result<Gateway, String> {
        let text = std::fs::read_to_string(root.join("network.json")).map_err(|e| e.to_string())?;
        let config = Json::parse(&text).map_err(|e| e.to_string())?;
        if get_str(&config, "native_symbol").as_deref() != Some("FYX")
            || get_str(&config, "consensus").as_deref() != Some("bft-lab")
            || get_str(&config, "transport").as_deref() != Some("mtls")
        {
            return Err("devnet gateway requires FYX mTLS BFT-lab".into());
        }
        if config.get("encrypted_keys") == Some(&Json::Bool(true)) {
            return Err("gateway cannot unlock encrypted operator keys".into());
        }
        if !(1..=1000).contains(&faucet_amount) {
            return Err("faucet amount must be 1..1000".into());
        }
        let coordinator = coordinator::Coordinator::open(&root).map_err(|e| e.to_string())?;
        let quota = if enable_faucet {
            Some(FaucetQuota::new(root.join("faucet_claims_v13.sqlite3"))?)
        } else {
            None
        };
        Ok(Gateway {
            root,
            config,
            coordinator: Mutex::new(coordinator),
            enable_faucet,
            faucet_amount,
            quota,
        })
    }

    fn read_chain(&self, coord: &mut coordinator::Coordinator) -> Result<Json, Reject> {
        let chain = coord.verified_chain()?;
        let gh = chain.get("genesis").and_then(|g| get_str(g, "hash")).unwrap_or_default();
        if gh != get_str(&self.config, "genesis_hash").unwrap_or_default() {
            return Err(Reject("untrusted FYX source chain".into()));
        }
        Ok(chain)
    }

    fn finalize(&self, coord: &mut coordinator::Coordinator, tx: &Json) -> Result<Value, Reject> {
        let mut timings = coordinator::Timings::default();
        let result = coord.finalize_bft(std::slice::from_ref(tx), &mut timings, None, None)?;
        if result.get("quorum_committed") != Some(&Json::Bool(true)) {
            return Err(Reject(
                "quorum not confirmed; manual recovery required".into(),
            ));
        }
        let block_hash = get_str(&result, "hash")
            .or_else(|| get_str(&result, "block_hash"))
            .unwrap_or_default();
        Ok(json!({
            "height": get_int(&result, "height"),
            "block_hash": block_hash,
            "tx_hash": fortress_core::json::digest(tx),
            "quorum_committed": true,
        }))
    }

    fn submit(&self, tx: &Json) -> Result<Value, Reject> {
        let kind = tx.get("kind").and_then(|k| k.as_str()).unwrap_or("");
        if !ALLOWED_BROWSER_KINDS.contains(&kind) {
            return Err(Reject(
                "web relay accepts only allowlisted native FYX operations".into(),
            ));
        }
        let mut coord = self.coordinator.lock().unwrap();
        let chain = self.read_chain(&mut coord)?;
        let state = state_of(&chain);
        if state.get("registry").is_none() {
            return Err(Reject(
                "new FYX v1.3 research genesis required".into(),
            ));
        }
        let mut draft = state;
        let limiter = admission::SenderRateLimiter::new(1e15);
        admission::precheck_tx(&draft, tx, &limiter, None, true)?;
        let height = blocks_of(&chain).len() as i128 + 1;
        let genesis_hash = chain.get("genesis").and_then(|g| get_str(g, "hash")).unwrap_or_default();
        fortress_core::core::apply_tx(&mut draft, tx, height, Some(&genesis_hash))?;
        self.finalize(&mut coord, tx)
    }

    fn claim(&self, addr: &str, ip: &str) -> Result<Value, Reject> {
        let reject = |m: &str| -> Reject { Reject(m.to_string()) };
        if !self.enable_faucet || self.quota.is_none() {
            return Err(reject("faucet is not enabled by operator"));
        }
        if !is_addr(addr) {
            return Err(reject("invalid FYX recipient"));
        }
        let quota = self.quota.as_ref().unwrap();
        let mut coord = self.coordinator.lock().unwrap();
        let chain = self.read_chain(&mut coord)?;
        let sender = chain
            .get("origin")
            .and_then(|o| get_str(o, "initial_address"))
            .unwrap_or_default();
        if addr == sender {
            return Err(reject("cannot faucet to operator address"));
        }
        let genesis = chain.get("genesis").and_then(|g| get_str(g, "hash")).unwrap_or_default();
        quota.reserve(&genesis, addr, ip)?;
        let outcome = (|| -> Result<Value, Reject> {
            let signer = wallet::load_wallet(&self.root.join("wallets/faucet.json"))?;
            if get_str(&signer, "address").as_deref() != Some(sender.as_str()) {
                return Err(reject("invalid operator signer"));
            }
            let state = state_of(&chain);
            let nonce = state
                .get("nonces")
                .and_then(|n| n.get(&sender))
                .and_then(|v| v.as_int())
                .unwrap_or(0)
                + 1;
            let policy = Json::Object(BTreeMap::new());
            let tx_format = chain.get("genesis").and_then(|g| get_str(g, "tx_format"));
            let tx = if tx_format.as_deref() == Some("slim-v2") {
                let keys = state.get("keys").and_then(|k| k.as_map().cloned()).unwrap_or_default();
                fortress_core::core::create_signed_tx_v2(
                    &signer, addr, self.faucet_amount, nonce, "transfer", policy, None, None,
                    !keys.contains_key(&sender),
                )?
            } else {
                fortress_core::core::create_signed_tx(
                    &signer, addr, self.faucet_amount, nonce, "transfer", policy, None, None,
                )?
            };
            let receipt = self.finalize(&mut coord, &tx)?;
            quota.completed(&genesis, addr, receipt["tx_hash"].as_str().unwrap_or(""));
            Ok(receipt)
        })();
        if outcome.is_err() {
            quota.uncertain(&genesis, addr);
        }
        outcome
    }

    /// EVM-destination faucet claim (public EVM RPC launch, 2026-11-30).
    /// Mirrors claim() but finalises an `evm_fund` tx paying
    /// EVM_FAUCET_AMOUNT (see the constant; aligned with the native
    /// drip at 10 since 2026-12-01, together with the fee fix): the faucet wallet
    /// signs a self-addressed tx whose policy names the EVM destination,
    /// crediting `evm_balances` (what eth_getBalance reads) instead of
    /// the native balance map. The quota ledger key is the destination's
    /// fort1 form — 0x and fort1 are two notations of the same 20-byte
    /// account identifier, so the one-claim-per-account-per-24h rule
    /// holds across both notations.
    fn claim_evm(&self, evm_addr: &str, ip: &str) -> Result<Value, Reject> {
        let reject = |m: &str| -> Reject { Reject(m.to_string()) };
        if !self.enable_faucet || self.quota.is_none() {
            return Err(reject("faucet is not enabled by operator"));
        }
        // Normalise first: the shared is_evm_addr validator accepts the
        // canonical lowercase form only (checksummed input is fine).
        let evm = evm_addr.to_lowercase();
        if !is_evm_addr(&evm) || evm == "0x0000000000000000000000000000000000000000" {
            return Err(reject("invalid EVM recipient"));
        }
        let quota_addr = format!("fort1{}", &evm[2..]);
        let quota = self.quota.as_ref().unwrap();
        let mut coord = self.coordinator.lock().unwrap();
        let chain = self.read_chain(&mut coord)?;
        let sender = chain
            .get("origin")
            .and_then(|o| get_str(o, "initial_address"))
            .unwrap_or_default();
        let genesis = chain.get("genesis").and_then(|g| get_str(g, "hash")).unwrap_or_default();
        quota.reserve(&genesis, &quota_addr, ip)?;
        let outcome = (|| -> Result<Value, Reject> {
            let signer = wallet::load_wallet(&self.root.join("wallets/faucet.json"))?;
            if get_str(&signer, "address").as_deref() != Some(sender.as_str()) {
                return Err(reject("invalid operator signer"));
            }
            let state = state_of(&chain);
            let nonce = state
                .get("nonces")
                .and_then(|n| n.get(&sender))
                .and_then(|v| v.as_int())
                .unwrap_or(0)
                + 1;
            let mut policy_map = BTreeMap::new();
            policy_map.insert("evm_address".to_string(), Json::Str(evm.clone()));
            let policy = Json::Object(policy_map);
            let tx_format = chain.get("genesis").and_then(|g| get_str(g, "tx_format"));
            let tx = if tx_format.as_deref() == Some("slim-v2") {
                let keys = state.get("keys").and_then(|k| k.as_map().cloned()).unwrap_or_default();
                fortress_core::core::create_signed_tx_v2(
                    &signer, &sender, EVM_FAUCET_AMOUNT, nonce, "evm_fund", policy, None, None,
                    !keys.contains_key(&sender),
                )?
            } else {
                fortress_core::core::create_signed_tx(
                    &signer, &sender, EVM_FAUCET_AMOUNT, nonce, "evm_fund", policy, None, None,
                )?
            };
            let receipt = self.finalize(&mut coord, &tx)?;
            quota.completed(&genesis, &quota_addr, receipt["tx_hash"].as_str().unwrap_or(""));
            Ok(receipt)
        })();
        if outcome.is_err() {
            quota.uncertain(&genesis, &quota_addr);
        }
        outcome
    }
}

// ---------------------------------------------------------------------------
// strict JSON for POST bodies (duplicate keys / floats / constants rejected)
// ---------------------------------------------------------------------------

struct StrictParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> StrictParser<'a> {
    fn ws(&mut self) {
        while self.pos < self.bytes.len() && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\n' | b'\r') {
            self.pos += 1;
        }
    }

    fn parse_value(&mut self, depth: usize) -> Result<Value, String> {
        if depth > 256 {
            return Err("maximum recursion depth exceeded".into());
        }
        self.ws();
        match self.bytes.get(self.pos) {
            Some(b'{') => self.parse_object(depth),
            Some(b'[') => self.parse_array(depth),
            Some(b'"') => Ok(Value::String(self.parse_string()?)),
            Some(b't') => self.parse_lit("true", Value::Bool(true)),
            Some(b'f') => self.parse_lit("false", Value::Bool(false)),
            Some(b'n') => self.parse_lit("null", Value::Null),
            Some(b'-') | Some(b'0'..=b'9') => self.parse_number(),
            Some(b'N') | Some(b'I') => Err("invalid number".into()),
            _ => Err("Expecting value".into()),
        }
    }

    fn parse_lit(&mut self, lit: &str, value: Value) -> Result<Value, String> {
        if self.bytes[self.pos..].starts_with(lit.as_bytes()) {
            self.pos += lit.len();
            Ok(value)
        } else {
            Err("Expecting value".into())
        }
    }

    fn parse_number(&mut self) -> Result<Value, String> {
        let start = self.pos;
        if self.bytes.get(self.pos) == Some(&b'-') {
            self.pos += 1;
        }
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
            self.pos += 1;
        }
        if matches!(self.bytes.get(self.pos), Some(b'.') | Some(b'e') | Some(b'E')) {
            return Err("invalid number".into());
        }
        let text = std::str::from_utf8(&self.bytes[start..self.pos]).map_err(|_| "invalid number")?;
        if text.is_empty() || text == "-" {
            return Err("invalid number".into());
        }
        let n: i128 = text.parse().map_err(|_| "invalid number")?;
        if let Ok(v) = i64::try_from(n) {
            Ok(Value::from(v))
        } else if let Ok(v) = u64::try_from(n) {
            Ok(Value::from(v))
        } else {
            Err("invalid number".into())
        }
    }

    fn parse_string(&mut self) -> Result<String, String> {
        // assumes current char is '"'
        self.pos += 1;
        let mut out = String::new();
        loop {
            let byte = *self.bytes.get(self.pos).ok_or("Unterminated string")?;
            self.pos += 1;
            match byte {
                b'"' => return Ok(out),
                b'\\' => {
                    let esc = *self.bytes.get(self.pos).ok_or("Unterminated string")?;
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000C}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let cp = self.parse_hex4()?;
                            if (0xD800..0xDC00).contains(&cp) {
                                if self.bytes.get(self.pos) == Some(&b'\\')
                                    && self.bytes.get(self.pos + 1) == Some(&b'u')
                                {
                                    self.pos += 2;
                                    let lo = self.parse_hex4()?;
                                    if (0xDC00..0xE000).contains(&lo) {
                                        let c = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                                        out.push(char::from_u32(c).unwrap_or('\u{FFFD}'));
                                    } else {
                                        out.push('\u{FFFD}');
                                        out.push(char::from_u32(lo).unwrap_or('\u{FFFD}'));
                                    }
                                } else {
                                    out.push('\u{FFFD}');
                                }
                            } else {
                                out.push(char::from_u32(cp).unwrap_or('\u{FFFD}'));
                            }
                        }
                        _ => return Err("Invalid \\escape".into()),
                    }
                }
                _ => {
                    // consume one UTF-8 encoded char
                    let s = std::str::from_utf8(&self.bytes[self.pos - 1..])
                        .map_err(|_| "Invalid UTF-8")?;
                    let ch = s.chars().next().ok_or("Invalid UTF-8")?;
                    out.push(ch);
                    self.pos += ch.len_utf8() - 1;
                }
            }
        }
    }

    fn parse_hex4(&mut self) -> Result<u32, String> {
        if self.pos + 4 > self.bytes.len() {
            return Err("Invalid \\uXXXX escape".into());
        }
        let text = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4]).map_err(|_| "Invalid \\uXXXX escape")?;
        self.pos += 4;
        u32::from_str_radix(text, 16).map_err(|_| "Invalid \\uXXXX escape".to_string())
    }

    fn parse_object(&mut self, depth: usize) -> Result<Value, String> {
        self.pos += 1;
        let mut map = serde_json::Map::new();
        self.ws();
        if self.bytes.get(self.pos) == Some(&b'}') {
            self.pos += 1;
            return Ok(Value::Object(map));
        }
        loop {
            self.ws();
            if self.bytes.get(self.pos) != Some(&b'"') {
                return Err("Expecting property name enclosed in double quotes".into());
            }
            let key = self.parse_string()?;
            if map.contains_key(&key) {
                return Err("duplicate key".into());
            }
            self.ws();
            if self.bytes.get(self.pos) != Some(&b':') {
                return Err("Expecting ':' delimiter".into());
            }
            self.pos += 1;
            let value = self.parse_value(depth + 1)?;
            map.insert(key, value);
            self.ws();
            match self.bytes.get(self.pos) {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(Value::Object(map));
                }
                _ => return Err("Expecting ',' delimiter".into()),
            }
        }
    }

    fn parse_array(&mut self, depth: usize) -> Result<Value, String> {
        self.pos += 1;
        let mut items = Vec::new();
        self.ws();
        if self.bytes.get(self.pos) == Some(&b']') {
            self.pos += 1;
            return Ok(Value::Array(items));
        }
        loop {
            let value = self.parse_value(depth + 1)?;
            items.push(value);
            self.ws();
            match self.bytes.get(self.pos) {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(Value::Array(items));
                }
                _ => return Err("Expecting ',' delimiter".into()),
            }
        }
    }
}

fn parse_strict_json(raw: &[u8]) -> Result<Value, String> {
    let text = std::str::from_utf8(raw).map_err(|_| "Expecting value".to_string())?;
    let mut parser = StrictParser { bytes: text.as_bytes(), pos: 0 };
    let value = parser.parse_value(0)?;
    parser.ws();
    if parser.pos != parser.bytes.len() {
        return Err("Extra data".into());
    }
    Ok(value)
}

// ---------------------------------------------------------------------------
// HTTP layer
// ---------------------------------------------------------------------------

struct App {
    dash: Dashboard,
    gateway: Option<Gateway>,
    guard: Arc<RequestGuard>,
    ui_dir: PathBuf,
    port: u16,
    ai: Arc<ai::AiService>,
    bridge: Arc<bridge::BridgeRelay>,
}

/// Python `json.dumps({"error": ...})` default separators.
fn py_error_body(message: &str) -> Vec<u8> {
    format!("{{\"error\": {}}}", serde_json::to_string(message).unwrap()).into_bytes()
}

fn py_error_body_typed(message: &str, type_name: &str) -> Vec<u8> {
    format!(
        "{{\"error\": {}, \"type\": {}}}",
        serde_json::to_string(message).unwrap(),
        serde_json::to_string(type_name).unwrap()
    )
    .into_bytes()
}

fn send(_req: &Request, code: u16, body: Vec<u8>, media: &str) -> httpx::Response {
    httpx::Response::new(code, media, body)
}

fn handle_get(app: &App, req: &Request) -> httpx::Response {
    if let Err(e) = app.guard.check_request(&req.client_ip) {
        return send(req, 429, py_error_body(&e.0), "application/json");
    }
    let path = req.path.as_str();
    if path == "/about" {
        return send(req, 200, app.dash.about_page(), "text/html; charset=utf-8");
    }
    for (route, name, media) in resources() {
        if path == route {
            let full = app.ui_dir.join(name);
            if route.starts_with("/downloads/") {
                // Large downloads are streamed from disk in chunks
                // (httpx file response); never read into memory.
                return match std::fs::metadata(&full) {
                    Ok(m) if m.is_file() => httpx::Response::file(200, media, full),
                    _ => send(req, 503, py_error_body_typed(READ_FAIL, "FileNotFoundError"), "application/json"),
                };
            }
            return match std::fs::read(&full) {
                Ok(bytes) => send(req, 200, bytes, media),
                Err(_) => send(req, 503, py_error_body_typed(READ_FAIL, "FileNotFoundError"), "application/json"),
            };
        }
    }
    if !path.starts_with("/api/") {
        return send(req, 404, py_error_body("not found"), "application/json");
    }
    // parse_qs(max_num_fields=6): more fields raise ValueError in Python.
    let query: BTreeMap<String, Vec<String>> = match httpx::parse_qs(&req.query_string, 6) {
        Ok(map) => map.into_iter().collect(),
        Err(_) => {
            return send(req, 503, py_error_body_typed(READ_FAIL, "ValueError"), "application/json");
        }
    };
    if path == "/api/bridge/status" {
        let raw = query.get("lock_id").cloned().unwrap_or_default();
        if raw.len() != 1
            || raw[0].len() != 64
            || !raw[0].chars().all(|c| c.is_ascii_hexdigit())
        {
            return send(req, 400, py_error_body("invalid lock_id"), "application/json");
        }
        let (status, value) = app.bridge.status(&raw[0].to_lowercase());
        let body = serde_json::to_vec(&value).unwrap_or_default();
        return send(req, status, body, "application/json; charset=utf-8");
    }
    let result: Result<Value, DErr> = if path == "/api/services" {
        Ok(json!({
            "network": "FYX research-only",
            "web_signed_transactions": app.gateway.is_some(),
            "faucet_claims": app.gateway.as_ref().map(|g| g.enable_faucet).unwrap_or(false),
            "production_ready": false,
            "browser_wallet_algorithm": "ML-DSA-65 default with encrypted vault; Ed25519 dev legacy only",
        }))
    } else if path == "/api/wallet/derive" {
        let raw = query.get("public_key").cloned().unwrap_or_default();
        if raw.len() != 1
            || raw[0].len() != 64
            || !raw[0].chars().all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c))
        {
            Err(api_err(400, "invalid Ed25519 demo public key"))
        } else {
            match fortress_core::crypto::address("ed25519-demo", &raw[0]) {
                Ok(address) => Ok(json!({"address": address, "algorithm": "ed25519-demo"})),
                Err(_) => Err(DErr::PyType("ValueError")),
            }
        }
    } else {
        app.dash.api(path, &query)
    };
    match result {
        Ok(value) => {
            let body = serde_json::to_vec(&value).unwrap_or_default();
            send(req, 200, body, "application/json; charset=utf-8")
        }
        Err(DErr::Api(status, message)) => send(req, status, py_error_body(&message), "application/json"),
        Err(DErr::PyType(name)) => {
            send(req, 503, py_error_body_typed(READ_FAIL, name), "application/json")
        }
    }
}

/// POST /api/ai/chat — FORTYX AI relay (see src/ai.rs). Same request
/// discipline as the other POST routes (the public proxy rewrites
/// Host/Origin to the loopback origin, exactly as for submit/faucet),
/// but independent of the gateway: the relay is not a chain write and
/// must also work when the dashboard runs read-only.
fn handle_ai_post(app: &App, req: &Request) -> httpx::Response {
    let port = app.port;
    let expected_origin = format!("http://127.0.0.1:{port}");
    let expected_host = format!("127.0.0.1:{port}");
    let host_ok = req.header("host") == Some(expected_host.as_str());
    let origin_ok = req.header("origin") == Some(expected_origin.as_str());
    let type_ok = req.header("content-type") == Some("application/json");
    if !host_ok || !origin_ok || !type_ok {
        return send(req, 403, py_error_body("origin/content-type denied"), "application/json");
    }
    if req.header("transfer-encoding").is_some() {
        return send(req, 400, py_error_body("chunked requests denied"), "application/json");
    }
    let content_length = req.header("content-length").unwrap_or("");
    let length_ok = !content_length.is_empty()
        && content_length.bytes().all(|b| b.is_ascii_digit())
        && content_length
            .parse::<usize>()
            .map(|n| (1..=120_000).contains(&n))
            .unwrap_or(false);
    if !length_ok {
        return send(req, 413, py_error_body("request size rejected"), "application/json");
    }
    if let Err(e) = app.guard.check_payload(&req.body) {
        return send(req, 400, py_error_body(&e.0), "application/json");
    }
    let parsed = match parse_strict_json(&req.body) {
        Ok(v) => v,
        Err(message) => {
            return send(req, 400, py_error_body(&truncate(&message, 160)), "application/json");
        }
    };
    let obj = match parsed.as_object() {
        Some(o) => o.clone(),
        None => return send(req, 400, py_error_body("expected JSON object"), "application/json"),
    };
    let keys: Vec<&str> = obj.keys().map(|k| k.as_str()).collect();
    if keys != ["question"] {
        return send(req, 400, py_error_body("expected {\"question\": ...}"), "application/json");
    }
    let question = match obj["question"].as_str() {
        Some(q) => q,
        None => return send(req, 400, py_error_body("question must be a string"), "application/json"),
    };
    let (status, value) = app.ai.chat(&req.client_ip, question);
    let body = serde_json::to_vec(&value).unwrap_or_default();
    send(req, status, body, "application/json; charset=utf-8")
}

/// POST /api/bridge/{intent,burn-tx,burn-notify} — Solana bridge relay
/// (see src/bridge.rs). Same request discipline as /api/ai/chat; the
/// relay service is loopback-only and this backend is its only public
/// path in. Exact key sets per route, mirroring the submit/faucet
/// discipline.
fn handle_bridge_post(app: &App, req: &Request) -> httpx::Response {
    let port = app.port;
    let expected_origin = format!("http://127.0.0.1:{port}");
    let expected_host = format!("127.0.0.1:{port}");
    let host_ok = req.header("host") == Some(expected_host.as_str());
    let origin_ok = req.header("origin") == Some(expected_origin.as_str());
    let type_ok = req.header("content-type") == Some("application/json");
    if !host_ok || !origin_ok || !type_ok {
        return send(req, 403, py_error_body("origin/content-type denied"), "application/json");
    }
    if req.header("transfer-encoding").is_some() {
        return send(req, 400, py_error_body("chunked requests denied"), "application/json");
    }
    let content_length = req.header("content-length").unwrap_or("");
    let length_ok = !content_length.is_empty()
        && content_length.bytes().all(|b| b.is_ascii_digit())
        && content_length
            .parse::<usize>()
            .map(|n| (1..=120_000).contains(&n))
            .unwrap_or(false);
    if !length_ok {
        return send(req, 413, py_error_body("request size rejected"), "application/json");
    }
    if let Err(e) = app.guard.check_payload(&req.body) {
        return send(req, 400, py_error_body(&e.0), "application/json");
    }
    let parsed = match parse_strict_json(&req.body) {
        Ok(v) => v,
        Err(message) => {
            return send(req, 400, py_error_body(&truncate(&message, 160)), "application/json");
        }
    };
    let obj = match parsed.as_object() {
        Some(o) => o.clone(),
        None => return send(req, 400, py_error_body("expected JSON object"), "application/json"),
    };
    let mut keys: Vec<&str> = obj.keys().map(|k| k.as_str()).collect();
    keys.sort_unstable();
    let expected: &[&str] = match req.path.as_str() {
        "/api/bridge/intent" => &["intent"],
        "/api/bridge/burn-tx" => &["lock_id", "user_pubkey"],
        "/api/bridge/burn-notify" => &["lock_id", "signature"],
        _ => &[],
    };
    if keys != expected {
        return send(
            req,
            400,
            py_error_body("unexpected bridge request keys"),
            "application/json",
        );
    }
    let (status, value) = app.bridge.forward_post(&req.client_ip, &req.path, &parsed);
    let body = serde_json::to_vec(&value).unwrap_or_default();
    send(req, status, body, "application/json; charset=utf-8")
}

fn handle_post(app: &App, req: &Request) -> httpx::Response {
    if let Err(e) = app.guard.check_request(&req.client_ip) {
        return send(req, 429, py_error_body(&e.0), "application/json");
    }
    if req.path == "/api/ai/chat" {
        return handle_ai_post(app, req);
    }
    if req.path == "/api/bridge/intent"
        || req.path == "/api/bridge/burn-tx"
        || req.path == "/api/bridge/burn-notify"
    {
        return handle_bridge_post(app, req);
    }
    let gateway = match &app.gateway {
        Some(g) => g,
        None => {
            return send(req, 405, b"{\"error\":\"dashboard is read-only\"}".to_vec(), "application/json");
        }
    };
    let port = app.port;
    let expected_origin = format!("http://127.0.0.1:{port}");
    let expected_host = format!("127.0.0.1:{port}");
    let host_ok = req.header("host") == Some(expected_host.as_str());
    let origin_ok = req.header("origin") == Some(expected_origin.as_str());
    let type_ok = req.header("content-type") == Some("application/json");
    if !host_ok || !origin_ok || !type_ok {
        return send(req, 403, py_error_body("origin/content-type denied"), "application/json");
    }
    if req.header("transfer-encoding").is_some() {
        return send(req, 400, py_error_body("chunked requests denied"), "application/json");
    }
    let content_length = req.header("content-length").unwrap_or("");
    let length_ok = !content_length.is_empty()
        && content_length.bytes().all(|b| b.is_ascii_digit())
        && content_length
            .parse::<usize>()
            .map(|n| (1..=120_000).contains(&n))
            .unwrap_or(false);
    if !length_ok {
        return send(req, 413, py_error_body("request size rejected"), "application/json");
    }
    if let Err(e) = app.guard.check_payload(&req.body) {
        return send(req, 400, py_error_body(&e.0), "application/json");
    }
    let parsed = match parse_strict_json(&req.body) {
        Ok(v) => v,
        Err(message) => {
            return send(req, 400, py_error_body(&truncate(&message, 160)), "application/json");
        }
    };
    let obj = match parsed.as_object() {
        Some(o) => o.clone(),
        None => return send(req, 400, py_error_body("expected JSON object"), "application/json"),
    };
    let keys: Vec<&str> = obj.keys().map(|k| k.as_str()).collect();
    let result: Result<Value, Reject> = if req.path == "/api/transactions/submit" && keys == ["tx"] {
        match v2j(&obj["tx"]) {
            Ok(tx) => gateway.submit(&tx),
            Err(_) => Err(Reject("transaction must be an object".into())),
        }
    } else if req.path == "/api/faucet/claim" && (keys == ["address"] || keys == ["evm_address"]) {
        let mut caller = req.client_ip.clone();
        if let Some(fwd) = req.header("x-fyx-public-client-ip") {
            if !fwd.is_empty() && req.client_ip == "127.0.0.1" {
                match fwd.parse::<IpAddr>() {
                    Ok(parsed_ip) => caller = parsed_ip.to_string(),
                    Err(_) => {
                        return send(req, 400, py_error_body("bad forwarded client"), "application/json");
                    }
                }
            }
        }
        // NOTE: the custom Json map index panics on a missing key, and
        // the branch condition above guarantees exactly one of the two
        // keys, so index only the guaranteed one.
        if keys == ["address"] {
            match obj["address"].as_str() {
                Some(addr) => gateway.claim(addr, &caller),
                None => Err(Reject("invalid FYX recipient".into())),
            }
        } else {
            match obj["evm_address"].as_str() {
                Some(evm) => gateway.claim_evm(evm, &caller),
                None => Err(Reject("invalid FYX recipient".into())),
            }
        }
    } else {
        return send(req, 404, py_error_body("unknown service request"), "application/json");
    };
    match result {
        Ok(receipt) => {
            let body = serde_json::to_vec(&receipt).unwrap_or_default();
            send(req, 200, body, "application/json; charset=utf-8")
        }
        Err(e) => send(req, 400, py_error_body(&truncate(&e.0, 160)), "application/json"),
    }
}

// ---------------------------------------------------------------------------
// main
// ---------------------------------------------------------------------------

fn arg_value(args: &[String], name: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == name).map(|w| w[1].clone())
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let home = PathBuf::from(arg_value(&args, "--home").unwrap_or_else(|| ".".into()));
    let port: u16 = arg_value(&args, "--port")
        .and_then(|v| v.parse().ok())
        .unwrap_or(8765);
    let ui_dir = arg_value(&args, "--ui-dir")
        .map(PathBuf::from)
        .unwrap_or_else(|| home.join("../app/fortress/ui"));
    let allow_devnet_writes = args.iter().any(|a| a == "--enable-devnet-services");
    let allow_faucet = args.iter().any(|a| a == "--enable-faucet");
    if allow_faucet && !allow_devnet_writes {
        eprintln!("faucet requires explicitly enabled devnet transaction relay");
        std::process::exit(1);
    }
    let config_text = std::fs::read_to_string(home.join("network.json")).unwrap_or_default();
    let config = Json::parse(&config_text).unwrap_or(Json::Null);
    let validator_count = config.get("validator_count").and_then(|v| v.as_int()).unwrap_or(0) as usize;
    let base_port: u16 = arg_value(&args, "--base-port")
        .and_then(|v| v.parse().ok())
        .or_else(|| config.get("base_port").and_then(|v| v.as_int()).map(|n| n as u16))
        .unwrap_or(0);
    let transport_home = if get_str(&config, "transport").as_deref() == Some("mtls") {
        Some(home.clone())
    } else {
        None
    };
    // network.py wires consensus_mode=config.get("consensus", "single-round").
    let consensus_mode = get_str(&config, "consensus").unwrap_or_else(|| "single-round".into());
    let expected_genesis = get_str(&config, "genesis_hash");

    let gateway = if allow_devnet_writes {
        match Gateway::new(home.clone(), allow_faucet, 10) {
            Ok(g) => {
                let gateway_base = get_int(&g.config, "base_port") as u16;
                if gateway_base != base_port {
                    eprintln!("gateway and explorer base ports do not match");
                    std::process::exit(1);
                }
                Some(g)
            }
            Err(e) => {
                eprintln!("gateway init failed: {e}");
                std::process::exit(1);
            }
        }
    } else {
        None
    };

    let peer_client = match &transport_home {
        Some(th) => tls::client_config(th).ok().map(|cfg| http::Client::new(Some(cfg))),
        None => Some(http::Client::new(None)),
    };
    let cache = Arc::new(VerifiedCache::new(home.clone(), validator_count, expected_genesis));
    let dash = Dashboard {
        cache,
        base_port: Some(base_port),
        count: validator_count,
        transport_home,
        consensus_mode,
        peer_client,
    };
    let ai_index = arg_value(&args, "--ai-index")
        .map(PathBuf::from)
        .or_else(|| std::env::var("FORTYX_AI_INDEX").ok().map(PathBuf::from))
        .unwrap_or_else(|| home.join("ai/rag_chunks_unified.json"));
    let ai = Arc::new(ai::AiService::from_env(&ai_index));
    let bridge = Arc::new(bridge::BridgeRelay::from_env());
    let app = Arc::new(App {
        dash,
        gateway,
        guard: Arc::new(RequestGuard::from_env()),
        ui_dir,
        port,
        ai,
        bridge,
    });
    println!("\nFORTYX NETWORK Explorer: http://127.0.0.1:{port}");
    println!("Read-only / localhost only / research devnet, not mainnet");
    let handler: httpx::Handler = Arc::new(move |req: &Request| -> httpx::Response {
        match req.method.as_str() {
            "GET" => handle_get(&app, req),
            "POST" => handle_post(&app, req),
            _ => httpx::Response::new(
                501,
                "text/html; charset=utf-8",
                b"<html><body><h1>501 Unsupported method</h1></body></html>".to_vec(),
            ),
        }
    });
    if let Err(e) = httpx::serve("127.0.0.1", port, CSP, handler) {
        eprintln!("dashboard serve failed: {e}");
        std::process::exit(1);
    }
}
