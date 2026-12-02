//! FORTYX public filter proxy — Rust port of `public_proxy.py`.
//!
//! Listens ONLY on 127.0.0.1 and is reached solely through the outbound
//! Cloudflare Tunnel (Workers VPC). Forwards GET/HEAD for an allowlist of
//! UI pages, static assets and read-only /api routes. The writable surface
//! is a fixed set of dashboard POST routes, all forwarded under strict
//! proxy-side checks:
//!   - /api/faucet/claim          (owner-approved 2026-11-18, quota-limited;
//!                                 native {"address"} or EVM {"evm_address"}
//!                                 destination)
//!   - /api/transactions/submit   (browser-signed txs only; the server
//!                                 never signs for visitors)
//!   - /api/ai/chat, /api/bridge/* (relays with their own backend gates)
//!   - /api/evm/rpc               (EVM JSON-RPC, owner-approved 2026-11-30:
//!                                 method allowlist — read-only methods plus
//!                                 eth_sendRawTransaction for externally
//!                                 signed txs; relayed to the loopback
//!                                 fortress-evm-rpc, never a raw port)
//!   - /api/visitors              (GET, synthesized by the proxy itself —
//!                                 daily visitor counts, owner request
//!                                 2026-11-30; see the visitor-statistics
//!                                 section below)
//! Everything else is 403/405. Host/operator functions (node & BFT ports,
//! FAP daemon, backend direct ports) are never routed here.
//!   127.0.0.1:8781 -> dashboard  127.0.0.1:8765
//!   127.0.0.1:8782 -> explorer   100.125.204.125:8770 (its only bind)
//!
//! Staging overrides (defaults are the production values):
//!   FYX_PROXY_DASH_LISTEN, FYX_PROXY_EXPL_LISTEN,
//!   FYX_PROXY_DASH_TARGET, FYX_PROXY_EXPL_TARGET, FYX_PROXY_FAUCET_DB,
//!   FYX_PROXY_STATS_DB, FYX_PROXY_EVM_TARGET

mod httpd;
mod pyjson;
mod pyutil;
mod upstream;

use std::collections::{HashMap, HashSet};
use std::io::Write;
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use httpd::{Conn, Dispatcher, Flow, Request, Routing};
use pyjson::Value;
use sha2::Digest;

const SEG_CHARS: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.:x-";
const MAX_PATH: usize = 600;
const MAX_RESP: usize = 8_000_000;
const RATE: f64 = 15.0;
const BURST: f64 = 120.0;
const G_RATE: f64 = 100.0;
const G_BURST: f64 = 300.0;
const API_CACHE_TTL: f64 = 2.0;

const LIVE_SCRIPT: &[u8] = b"<script>(function(){function adj(){var fv=document.getElementById(\"view-faucet\");if(!fv)return;var f=document.getElementById(\"fyx-faucet-form\");if(f&&f.closest(\"article\"))f.closest(\"article\").classList.add(\"hidden\");fv.querySelectorAll('.section-intro .tag,[data-i18n=\"idx.faucet.002\"],[data-i18n=\"idx.faucet.010\"]').forEach(function(el){el.classList.add(\"hidden\")});var pn=document.getElementById(\"fyx-public-faucet-note\");if(pn)pn.hidden=false;var fr=document.getElementById(\"fyx-browser-faucet-result\");if(fr)fr.textContent=\"\";}if(document.readyState===\"complete\")adj();else window.addEventListener(\"load\",adj);})();</script>";

/// Synthesized /robots.txt (PUBLICATION_AI_SEO_PLAN §1, candidate A).
/// A crawler declaration only — access control stays with the allowlist
/// below, so no Disallow lines are published (they would advertise paths
/// that do not exist on the public surface). All crawler types are
/// allowed by default, per the plan's recommended initial values.
const ROBOTS_TXT: &[u8] = b"# FORTYX NETWORK \xE2\x80\x94 research devnet (no real assets)\n# This file is a crawler declaration only. Access control is enforced\n# by the public gateway allowlist, not by this file.\n\nUser-agent: *\nAllow: /\n";

const SUBMIT_PATH: &str = "/api/transactions/submit";
const SUBMIT_MAX_BODY: u64 = 120_000;
const SUBMIT_RATE: f64 = 0.2;
const SUBMIT_BURST: f64 = 6.0;
const SUBMIT_G_RATE: f64 = 1.0;
const SUBMIT_G_BURST: f64 = 20.0;

const FAUCET_PATH: &str = "/api/faucet/claim";
const FAUCET_AMOUNT: i64 = 10;
const EVM_FAUCET_AMOUNT: i64 = 10;
const FAUCET_IP_WINDOW: i64 = 86_400;
const FAUCET_ADDR_WINDOW: i64 = 86_400;
const FAUCET_ATTEMPTS_MAX: i64 = 5;
const FAUCET_ATTEMPTS_WINDOW: i64 = 600;
const FAUCET_GLOBAL_DAILY: i64 = 100;
const FAUCET_MAX_BODY: u64 = 200;

const AI_CHAT_PATH: &str = "/api/ai/chat";
const AI_CHAT_MAX_BODY: u64 = 120_000;

// Solana bridge (public launch 2026-11-30). The intent body carries an
// ML-DSA-65 signature (~13 KB total), hence the 32 KB cap; the other
// two routes are tiny. Same gate discipline as submit/ai-chat: Worker
// client-IP header required, JSON only, shared burst limiter. The
// fine-grained policy (intent verification, caps, per-IP relay limits)
// lives in the dashboard backend + bridge-relay service.
const BRIDGE_INTENT_PATH: &str = "/api/bridge/intent";
const BRIDGE_BURN_TX_PATH: &str = "/api/bridge/burn-tx";
const BRIDGE_BURN_NOTIFY_PATH: &str = "/api/bridge/burn-notify";
const BRIDGE_INTENT_MAX_BODY: u64 = 32_768;
const BRIDGE_SMALL_MAX_BODY: u64 = 1_024;

// EVM JSON-RPC (public launch 2026-11-30, owner-approved). Relayed to
// the loopback fortress-evm-rpc (127.0.0.1:18745) under a strict method
// allowlist: read-only methods plus eth_sendRawTransaction (externally
// signed txs only — neither this proxy nor the RPC service ever signs
// for visitors; eth_sendTransaction and every signing / admin / debug
// method are refused here and never reach the upstream). Same gate
// discipline as the other POST routes: Worker client-IP header
// required, JSON only, body cap, per-IP + global rate limits; raw
// submissions additionally take the submit bucket and the same-body
// inflight dedup used by /api/transactions/submit.
const EVM_RPC_PATH: &str = "/api/evm/rpc";
const EVM_RPC_MAX_BODY: u64 = 131_072;
const EVM_RPC_MAX_BATCH: usize = 64;
const EVM_RPC_MAX_RESP: usize = 2_000_000;

const EVM_RPC_METHODS: &[&str] = &[
    "web3_clientVersion",
    "net_version",
    "net_listening",
    "net_peerCount",
    "eth_chainId",
    "eth_blockNumber",
    "eth_syncing",
    "eth_mining",
    "eth_hashrate",
    "eth_accounts",
    "eth_coinbase",
    "eth_gasPrice",
    "eth_maxPriorityFeePerGas",
    "eth_blobBaseFee",
    "eth_getBalance",
    "eth_getTransactionCount",
    "eth_getCode",
    "eth_getStorageAt",
    "eth_call",
    "eth_estimateGas",
    "eth_getBlockByNumber",
    "eth_getBlockByHash",
    "eth_getBlockTransactionCountByNumber",
    "eth_getTransactionByHash",
    "eth_getTransactionReceipt",
    "eth_feeHistory",
    "eth_getLogs",
    "eth_sendRawTransaction",
];

// ---------------------------------------------------------------------------
// Shared state (one instance for both sites, like the Python module globals)
// ---------------------------------------------------------------------------

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

struct Semaphore {
    m: Mutex<usize>,
    c: Condvar,
}

impl Semaphore {
    fn new(n: usize) -> Semaphore {
        Semaphore {
            m: Mutex::new(n),
            c: Condvar::new(),
        }
    }
    fn acquire_timeout(&self, dur: Duration) -> bool {
        let deadline = Instant::now() + dur;
        let mut guard = lock(&self.m);
        loop {
            if *guard > 0 {
                *guard -= 1;
                return true;
            }
            let now = Instant::now();
            if now >= deadline {
                return false;
            }
            let (g, _) = self
                .c
                .wait_timeout(guard, deadline - now)
                .unwrap_or_else(|e| e.into_inner());
            guard = g;
        }
    }
    fn release(&self) {
        let mut guard = lock(&self.m);
        *guard += 1;
        self.c.notify_one();
    }
}

struct CacheEntry {
    at: Instant,
    status: u16,
    ctype: String,
    body: Vec<u8>,
}

#[derive(Default)]
struct Flock {
    inflight: HashSet<String>,
    submit_inflight: HashSet<String>,
}

struct Shared {
    buckets: Mutex<HashMap<String, (f64, Instant)>>,
    cache: Mutex<HashMap<String, CacheEntry>>,
    sem: Semaphore,
    flock: Mutex<Flock>,
    db_path: PathBuf,
    stats_db_path: PathBuf,
    evm_host: String,
    evm_port: u16,
    /// Directory the public download files are streamed from
    /// (see the /downloads/ interception in `Proxy::get`).
    download_dir: PathBuf,
}

fn take(
    buckets: &mut HashMap<String, (f64, Instant)>,
    key: &str,
    rate: f64,
    burst: f64,
    now: Instant,
) -> bool {
    let (tokens, last) = buckets.get(key).copied().unwrap_or((burst, now));
    let elapsed = now.saturating_duration_since(last).as_secs_f64();
    let tokens = burst.min(tokens + elapsed * rate);
    if tokens < 1.0 {
        buckets.insert(key.to_string(), (tokens, now));
        return false;
    }
    buckets.insert(key.to_string(), (tokens - 1.0, now));
    true
}

fn allow_rate(shared: &Shared, ip: &str) -> bool {
    let key = if ip.contains(':') {
        let parts: Vec<&str> = ip.split(':').collect();
        let head: Vec<&str> = parts.iter().take(4).copied().collect();
        format!("{}::/64", head.join(":"))
    } else {
        ip.to_string()
    };
    let now = Instant::now();
    let mut buckets = lock(&shared.buckets);
    if buckets.len() > 20_000 {
        buckets.clear();
    }
    take(&mut buckets, &key, RATE, BURST, now)
        && take(&mut buckets, "*global*", G_RATE, G_BURST, now)
}

fn allow_submit(shared: &Shared, ip: &str) -> bool {
    let now = Instant::now();
    let mut buckets = lock(&shared.buckets);
    take(
        &mut buckets,
        &format!("submit:{}", ip),
        SUBMIT_RATE,
        SUBMIT_BURST,
        now,
    ) && take(
        &mut buckets,
        "submit:*global*",
        SUBMIT_G_RATE,
        SUBMIT_G_BURST,
        now,
    )
}

// ---------------------------------------------------------------------------
// Site configuration / allowlists
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq)]
enum SiteKind {
    Dashboard,
    Explorer,
}

struct Site {
    name: &'static str,
    kind: SiteKind,
    target_host: String,
    target_port: u16,
    statics: HashSet<&'static str>,
}

impl Site {
    fn target_str(&self) -> String {
        format!("{}:{}", self.target_host, self.target_port)
    }
}

fn seg_ok(seg: &str) -> bool {
    let n = seg.chars().count();
    (1..=140).contains(&n) && seg.chars().all(|c| SEG_CHARS.contains(c))
}

fn digits_ok(s: &str, min: usize, max: usize) -> bool {
    let n = s.chars().count();
    (min..=max).contains(&n) && s.chars().all(|c| c.is_ascii_digit())
}

fn api_matches(kind: SiteKind, path: &str) -> bool {
    let rest = match path.strip_prefix("/api/") {
        Some(r) => r,
        None => return false,
    };
    match kind {
        SiteKind::Dashboard => {
            const LITERALS: &[&str] = &[
                "overview",
                "status",
                "nodes",
                "health",
                "blocks",
                "transactions",
                "staking",
                "amm",
                "amm/quote",
                "agents",
                "contracts",
                "shards",
                "parallel",
                "interop",
                "search",
                "compatibility",
                "readiness",
                "auto",
                "p2p/status",
                "services",
                "wallet/derive",
                // Daily visitor statistics, synthesized by the proxy
                // itself (GET only, dashboard site).
                "visitors",
                // Solana bridge status polling (GET only; the query
                // string carries the lock_id, validated downstream).
                "bridge/status",
                // zk-STARK shielded pool aggregates (GET only;
                // dashboard snapshot aggregation, added 2026-12-01).
                "starkx",
            ];
            if LITERALS.contains(&rest) {
                return true;
            }
            for prefix in ["block", "tx", "account", "staking", "contract", "wallet/history"] {
                if let Some(seg) = rest
                    .strip_prefix(prefix)
                    .and_then(|r| r.strip_prefix('/'))
                {
                    if seg_ok(seg) {
                        return true;
                    }
                }
            }
            if let Some(n) = rest.strip_prefix("parallel/") {
                if digits_ok(n, 1, 9) {
                    return true;
                }
            }
            if let Some(tail) = rest.strip_prefix("proof/") {
                let mut it = tail.split('/');
                if let (Some(a), Some(b), None) = (it.next(), it.next(), it.next()) {
                    if digits_ok(a, 1, 9) && digits_ok(b, 1, 6) {
                        return true;
                    }
                }
            }
            false
        }
        SiteKind::Explorer => {
            const LITERALS: &[&str] = &[
                "health",
                "stats",
                "blocks",
                "txs",
                "validators",
                "bridge",
                "stark-pool",
                "pool",
                "evm",
                "search",
            ];
            if LITERALS.contains(&rest) {
                return true;
            }
            for prefix in ["block", "tx", "address"] {
                if let Some(seg) = rest
                    .strip_prefix(prefix)
                    .and_then(|r| r.strip_prefix('/'))
                {
                    if seg_ok(seg) {
                        return true;
                    }
                }
            }
            false
        }
    }
}

// ---------------------------------------------------------------------------
// Routing
// ---------------------------------------------------------------------------

struct Proxy {
    site: Arc<Site>,
    shared: Arc<Shared>,
}

fn obj(pairs: Vec<(&str, Value)>) -> Value {
    Value::Obj(
        pairs
            .into_iter()
            .map(|(k, v)| (k.to_string(), v))
            .collect(),
    )
}

fn s(v: &str) -> Value {
    Value::Str(v.to_string())
}

fn int(v: i64) -> Value {
    Value::Int(v.to_string())
}

impl Proxy {
    fn deny(&self, conn: &mut Conn, req: &Request, code: u16, msg: &str, head: bool) -> Flow {
        let body = pyjson::dumps(&obj(vec![
            ("error", s(msg)),
            ("public", s("live-ops")),
        ]));
        let extra: Vec<(String, String)> = if code == 405 {
            vec![("Allow".to_string(), "GET, HEAD, POST".to_string())]
        } else {
            Vec::new()
        };
        conn.send(req, code, &body, "application/json", &extra, head)
    }

    fn fj(&self, conn: &mut Conn, req: &Request, code: u16, value: &Value) -> Flow {
        conn.send(
            req,
            code,
            &pyjson::dumps(value),
            "application/json; charset=utf-8",
            &[],
            false,
        )
    }

    fn fj_error(&self, conn: &mut Conn, req: &Request, code: u16, msg: &str, ecode: &str) -> Flow {
        self.fj(
            conn,
            req,
            code,
            &obj(vec![("error", s(msg)), ("code", s(ecode))]),
        )
    }

    fn client_of(&self, conn: &Conn, req: &Request) -> String {
        let v = req
            .headers
            .get_str("X-Fyx-Client-IP")
            .unwrap_or_else(|| conn.peer.clone());
        v.chars().take(64).collect()
    }
}

/// Public download routes (dashboard site only): URL path ->
/// (file name inside the downloads directory, Content-Type, send
/// `Content-Disposition: attachment`). The files themselves are
/// streamed from disk by the proxy; see the interception in
/// `Proxy::get`.
fn download_route(path: &str) -> Option<(&'static str, &'static str, bool)> {
    match path {
        "/downloads/FORTYX-NETWORK-v1.9.1-20261202.zip" => {
            Some(("FORTYX-NETWORK-v1.9.1-20261202.zip", "application/zip", true))
        }
        "/downloads/FORTYX-NETWORK-v1.9.1-20261202.zip.sha256" => {
            Some(("FORTYX-NETWORK-v1.9.1-20261202.zip.sha256", "text/plain; charset=utf-8", false))
        }
        "/downloads/fortyx-fullnode-v0.1.2-linux-x86_64.tar.gz" => {
            Some(("fortyx-fullnode-v0.1.2-linux-x86_64.tar.gz", "application/gzip", true))
        }
        "/downloads/fortyx-fullnode-v0.1.2-linux-x86_64.tar.gz.sha256" => {
            Some((
                "fortyx-fullnode-v0.1.2-linux-x86_64.tar.gz.sha256",
                "text/plain; charset=utf-8",
                false,
            ))
        }
        "/downloads/FULLNODE_INSTALL_GUIDE_JA.md" => {
            Some(("FULLNODE_INSTALL_GUIDE_JA.md", "text/markdown; charset=utf-8", false))
        }
        _ => None,
    }
}

impl Routing for Proxy {
    fn get(&self, conn: &mut Conn, req: &Request, head: bool) -> Flow {
        let raw = req.path.clone();
        if raw.chars().count() > MAX_PATH
            || !raw.starts_with('/')
            || raw.contains('\\')
            || raw.contains("..")
        {
            return self.deny(conn, req, 400, "bad path", head);
        }
        let path = raw.split('?').next().unwrap_or("");
        if path == "/robots.txt" {
            // Synthesized by the proxy itself for both sites (the
            // /api/services precedent); never forwarded upstream.
            let client = self.client_of(conn, req);
            if !allow_rate(&self.shared, &client) {
                return self.deny(conn, req, 429, "rate limited", head);
            }
            return conn.send(
                req,
                200,
                ROBOTS_TXT,
                "text/plain; charset=utf-8",
                &[("Cache-Control".to_string(), "public, max-age=60".to_string())],
                head,
            );
        }
        if !self.site.statics.contains(path) && !api_matches(self.site.kind, path) {
            return self.deny(conn, req, 403, "not allowed on the public site", head);
        }
        let client = self.client_of(conn, req);
        if !allow_rate(&self.shared, &client) {
            return self.deny(conn, req, 429, "rate limited", head);
        }
        if self.site.kind == SiteKind::Dashboard && path == "/api/services" {
            let body = pyjson::dumps(&obj(vec![
                ("network", s("FYX research-only")),
                ("web_signed_transactions", Value::Bool(true)),
                ("faucet_claims", Value::Bool(true)),
                ("production_ready", Value::Bool(false)),
                ("public_read_only", Value::Bool(false)),
                (
                    "public_faucet",
                    obj(vec![
                        ("amount", int(FAUCET_AMOUNT)),
                        ("per_ip_seconds", int(FAUCET_IP_WINDOW)),
                        ("per_address_seconds", int(FAUCET_ADDR_WINDOW)),
                        ("global_daily", int(FAUCET_GLOBAL_DAILY)),
                    ]),
                ),
            ]));
            return conn.send(
                req,
                200,
                &body,
                "application/json; charset=utf-8",
                &[],
                head,
            );
        }
        if self.site.kind == SiteKind::Dashboard && path == "/api/visitors" {
            // Synthesized by the proxy itself (the /api/services
            // precedent); never forwarded upstream.
            let body = pyjson::dumps(&visitor_stats_value(&self.shared));
            return conn.send(
                req,
                200,
                &body,
                "application/json; charset=utf-8",
                &[],
                head,
            );
        }
        if self.site.kind == SiteKind::Dashboard {
            if let Some((fname, ctype, attach)) = download_route(path) {
                // Public downloads are streamed from disk by the
                // proxy itself (the /robots.txt precedent): the
                // release zip is ~863 MB, far beyond the upstream
                // MAX_RESP cap, and neither the proxy nor the
                // dashboard may buffer it in memory. The request has
                // already passed the statics allowlist and the rate
                // limiter above.
                let full = self.shared.download_dir.join(fname);
                if !full.is_file() {
                    return self.deny(conn, req, 404, "not found", head);
                }
                let mut extra: Vec<(String, String)> = vec![
                    ("X-Frame-Options".to_string(), "DENY".to_string()),
                    ("Referrer-Policy".to_string(), "no-referrer".to_string()),
                    ("Cache-Control".to_string(), "public, max-age=60".to_string()),
                ];
                if attach {
                    extra.push((
                        "Content-Disposition".to_string(),
                        format!("attachment; filename=\"{}\"", fname),
                    ));
                }
                return conn.send_file(req, 200, &full, ctype, &extra, head);
            }
        }
        let is_api = path.starts_with("/api/");
        if is_api {
            let hit = {
                let cache = lock(&self.shared.cache);
                cache.get(&raw).and_then(|e| {
                    if e.at.elapsed().as_secs_f64() < API_CACHE_TTL {
                        Some((e.status, e.ctype.clone(), e.body.clone()))
                    } else {
                        None
                    }
                })
            };
            if let Some((status, ctype, body)) = hit {
                return conn.send(
                    req,
                    status,
                    &body,
                    &ctype,
                    &[
                        ("Cache-Control".to_string(), "public, max-age=2".to_string()),
                        ("X-Cache".to_string(), "HIT".to_string()),
                    ],
                    head,
                );
            }
        }
        if !self.shared.sem.acquire_timeout(Duration::from_secs(10)) {
            return self.deny(conn, req, 503, "busy", head);
        }
        let target = self.site.target_str();
        let raw_bytes = httpd::latin1_bytes(&raw);
        let resp = upstream::fetch(
            &self.site.target_host,
            self.site.target_port,
            "GET",
            &raw_bytes,
            &[
                ("Host".to_string(), target),
                ("Accept".to_string(), "*/*".to_string()),
                ("User-Agent".to_string(), "fortyx-public-proxy".to_string()),
            ],
            None,
            Duration::from_secs(20),
            MAX_RESP + 1,
        );
        self.shared.sem.release();
        let resp = match resp {
            Ok(r) => r,
            Err(()) => return self.deny(conn, req, 502, "upstream unavailable", head),
        };
        if resp.body.len() > MAX_RESP {
            return self.deny(conn, req, 502, "upstream response too large", head);
        }
        let mut body = resp.body;
        if resp.content_type.starts_with("text/html") && resp.status == 200 {
            if self.site.kind == SiteKind::Dashboard {
                body = insert_before_close_body(&body, LIVE_SCRIPT);
            }
        }
        let mut extra: Vec<(String, String)> = vec![
            ("X-Frame-Options".to_string(), "DENY".to_string()),
            ("Referrer-Policy".to_string(), "no-referrer".to_string()),
        ];
        if let Some(csp) = &resp.csp {
            extra.push(("Content-Security-Policy".to_string(), csp.clone()));
        }
        if is_api {
            extra.push(("Cache-Control".to_string(), "public, max-age=2".to_string()));
            if resp.status == 200 {
                let mut cache = lock(&self.shared.cache);
                if cache.len() > 2000 {
                    cache.clear();
                }
                cache.insert(
                    raw.clone(),
                    CacheEntry {
                        at: Instant::now(),
                        status: resp.status,
                        ctype: resp.content_type.clone(),
                        body: body.clone(),
                    },
                );
            }
        } else if resp.status == 200 {
            extra.push(("Cache-Control".to_string(), "public, max-age=60".to_string()));
        }
        if !head && !is_api && resp.status == 200 && is_page_path(self.site.kind, path) {
            // A public page was actually delivered: count the view
            // (bot user agents are filtered inside record_view).
            let ua = req.headers.get_str("User-Agent").unwrap_or_default();
            record_view(&self.shared, self.site.name, &client, &ua);
        }
        conn.send(req, resp.status, &body, &resp.content_type, &extra, head)
    }

    fn post(&self, conn: &mut Conn, req: &Request) -> Flow {
        if self.site.kind == SiteKind::Dashboard && req.path == EVM_RPC_PATH {
            return self.evm_rpc_post(conn, req);
        }
        if self.site.kind == SiteKind::Dashboard && req.path == SUBMIT_PATH {
            return self.submit_post(conn, req);
        }
        if self.site.kind == SiteKind::Dashboard && req.path == AI_CHAT_PATH {
            return self.ai_chat_post(conn, req);
        }
        if self.site.kind == SiteKind::Dashboard
            && (req.path == BRIDGE_INTENT_PATH
                || req.path == BRIDGE_BURN_TX_PATH
                || req.path == BRIDGE_BURN_NOTIFY_PATH)
        {
            return self.bridge_post(conn, req);
        }
        if self.site.kind != SiteKind::Dashboard || req.path != FAUCET_PATH {
            return self.no(conn, req);
        }
        self.faucet_post(conn, req)
    }

    fn no(&self, conn: &mut Conn, req: &Request) -> Flow {
        self.deny(
            conn,
            req,
            405,
            "method not allowed on the public site",
            req.command == "HEAD",
        )
    }
}

fn insert_before_close_body(body: &[u8], snippet: &[u8]) -> Vec<u8> {
    if let Some(pos) = find_subslice(body, b"</body>") {
        let mut out = Vec::with_capacity(body.len() + snippet.len());
        out.extend_from_slice(&body[..pos]);
        out.extend_from_slice(snippet);
        out.extend_from_slice(&body[pos..]);
        return out;
    }
    body.to_vec()
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|w| w == needle)
}

// ---------------------------------------------------------------------------
// POST gates shared by faucet and submit
// ---------------------------------------------------------------------------

enum GateError {
    /// An error response was already sent; keep the connection per its
    /// normal close semantics.
    Responded(Flow),
    /// The Python handler would have raised; drop the connection.
    Crash,
}

impl Proxy {
    /// Validates client-IP header / content type / content length and
    /// reads the body. Mirrors the shared prologue of `_submit_post` and
    /// the faucet branch of `do_POST`.
    fn post_gate(
        &self,
        conn: &mut Conn,
        req: &Request,
        max_body: u64,
    ) -> Result<(String, Vec<u8>), GateError> {
        let ip_raw = req
            .headers
            .get_str("X-Fyx-Client-IP")
            .unwrap_or_default();
        let ip_key = match pyutil::norm_ip(&ip_raw) {
            Some(v) => v,
            None => {
                let f = self.fj_error(conn, req, 400, "client address unavailable", "bad_request");
                return Err(GateError::Responded(f));
            }
        };
        let ct = req.headers.get_str("Content-Type").unwrap_or_default();
        let ct_main = ct.split(';').next().unwrap_or("");
        let ct_main = ct_main.trim_matches(|c: char| {
            matches!(c, ' ' | '\t' | '\n' | '\r' | '\u{000B}' | '\u{000C}')
        });
        if ct_main != "application/json" || req.headers.has("Transfer-Encoding") {
            let f = self.fj_error(conn, req, 415, "JSON body required", "bad_request");
            return Err(GateError::Responded(f));
        }
        let cl_raw = req.headers.get_str("Content-Length").unwrap_or_default();
        let cl: u64 = match parse_content_length(&cl_raw) {
            ClParse::Value(v) => v,
            ClParse::Reject => {
                let f = self.fj_error(conn, req, 413, "request body too large", "bad_request");
                return Err(GateError::Responded(f));
            }
            ClParse::Crash => return Err(GateError::Crash),
        };
        if cl < 1 || cl > max_body {
            let f = self.fj_error(conn, req, 413, "request body too large", "bad_request");
            return Err(GateError::Responded(f));
        }
        match conn.read_body(cl as usize) {
            Ok(raw) => Ok((ip_key, raw)),
            Err(()) => Err(GateError::Crash),
        }
    }
}

enum ClParse {
    Value(u64),
    Reject,
    /// A value Python's `str.isdigit()` accepts but `int()` rejects
    /// (e.g. superscript digits): the handler raises ValueError.
    Crash,
}

fn parse_content_length(raw: &str) -> ClParse {
    if raw.is_empty() {
        return ClParse::Reject;
    }
    if raw.bytes().all(|b| b.is_ascii_digit()) {
        // Arbitrary precision in Python; saturate — anything this large is
        // out of range anyway.
        let mut v: u64 = 0;
        for b in raw.bytes() {
            v = v.saturating_mul(10).saturating_add((b - b'0') as u64);
        }
        return ClParse::Value(v);
    }
    // Latin-1 characters for which str.isdigit() is True but int() fails.
    if raw
        .chars()
        .all(|c| c.is_ascii_digit() || matches!(c, '\u{B2}' | '\u{B3}' | '\u{B9}' | '\u{BC}' | '\u{BD}' | '\u{BE}'))
    {
        return ClParse::Crash;
    }
    ClParse::Reject
}

// ---------------------------------------------------------------------------
// Faucet
// ---------------------------------------------------------------------------

fn fdb(db_path: &PathBuf) -> Result<rusqlite::Connection, ()> {
    let db = rusqlite::Connection::open(db_path).map_err(|_| ())?;
    db.busy_timeout(Duration::from_secs(5)).map_err(|_| ())?;
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS claims (ip TEXT, address TEXT, created INTEGER, tx_hash TEXT);
         CREATE TABLE IF NOT EXISTS attempts (ip TEXT, created INTEGER);",
    )
    .map_err(|_| ())?;
    Ok(db)
}

/// Returns Ok(Some((code, message, retry_after))) when the claim is
/// refused, Ok(None) when it may proceed. Mirrors `faucet_check`.
fn faucet_check(
    db_path: &PathBuf,
    ip_key: &str,
    addr: &str,
    now: i64,
) -> Result<Option<(String, String, i64)>, ()> {
    let db = fdb(db_path)?;
    db.execute("DELETE FROM attempts WHERE created < ?1", [now - 86_400])
        .map_err(|_| ())?;
    let n: i64 = db
        .query_row(
            "SELECT COUNT(*) FROM attempts WHERE ip=?1 AND created>=?2",
            rusqlite::params![ip_key, now - FAUCET_ATTEMPTS_WINDOW],
            |r| r.get(0),
        )
        .map_err(|_| ())?;
    db.execute(
        "INSERT INTO attempts VALUES (?1,?2)",
        rusqlite::params![ip_key, now],
    )
    .map_err(|_| ())?;
    if n >= FAUCET_ATTEMPTS_MAX {
        return Ok(Some((
            "burst".to_string(),
            "too many faucet attempts from this network; wait 10 minutes".to_string(),
            FAUCET_ATTEMPTS_WINDOW,
        )));
    }
    let last_ip: Option<i64> = db
        .query_row(
            "SELECT MAX(created) FROM claims WHERE ip=?1 AND created>=?2",
            rusqlite::params![ip_key, now - FAUCET_IP_WINDOW],
            |r| r.get(0),
        )
        .map_err(|_| ())?;
    if let Some(l) = last_ip {
        return Ok(Some((
            "ip_cooldown".to_string(),
            "this network already claimed test FYX in the last 24 hours".to_string(),
            l + FAUCET_IP_WINDOW - now,
        )));
    }
    let last_addr: Option<i64> = db
        .query_row(
            "SELECT MAX(created) FROM claims WHERE address=?1 AND created>=?2",
            rusqlite::params![addr, now - FAUCET_ADDR_WINDOW],
            |r| r.get(0),
        )
        .map_err(|_| ())?;
    if let Some(l) = last_addr {
        return Ok(Some((
            "address_cooldown".to_string(),
            "this address already claimed test FYX in the last 24 hours".to_string(),
            l + FAUCET_ADDR_WINDOW - now,
        )));
    }
    let (count, min_created): (i64, Option<i64>) = db
        .query_row(
            "SELECT COUNT(*), MIN(created) FROM claims WHERE created>=?1",
            [now - 86_400],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .map_err(|_| ())?;
    if count >= FAUCET_GLOBAL_DAILY {
        return Ok(Some((
            "global_cap".to_string(),
            "the public faucet daily limit has been reached".to_string(),
            min_created.unwrap_or(now) + 86_400 - now,
        )));
    }
    Ok(None)
}

fn faucet_record(
    db_path: &PathBuf,
    ip_key: &str,
    addr: &str,
    now: i64,
    tx_hash: &Value,
) -> Result<(), ()> {
    let db = fdb(db_path)?;
    let txv = match tx_hash {
        Value::Str(x) => rusqlite::types::Value::Text(x.clone()),
        Value::Int(x) => match x.parse::<i64>() {
            Ok(n) => rusqlite::types::Value::Integer(n),
            Err(_) => rusqlite::types::Value::Text(x.clone()),
        },
        Value::Float(f) => rusqlite::types::Value::Real(*f),
        Value::Bool(b) => rusqlite::types::Value::Integer(if *b { 1 } else { 0 }),
        Value::Null => rusqlite::types::Value::Null,
        other => rusqlite::types::Value::Text(pyjson::py_str(other)),
    };
    db.execute(
        "INSERT INTO claims VALUES (?1,?2,?3,?4)",
        rusqlite::params![ip_key, addr, now, txv],
    )
    .map_err(|_| ())?;
    Ok(())
}

fn faucet_addr_ok(addr: &str) -> bool {
    let bytes = addr.as_bytes();
    if bytes.len() != 45 || !addr.starts_with("fort1") {
        return false;
    }
    bytes[5..]
        .iter()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
}

fn evm_addr_ok(addr: &str) -> bool {
    let bytes = addr.as_bytes();
    bytes.len() == 42
        && addr.starts_with("0x")
        && bytes[2..].iter().all(|b| b.is_ascii_hexdigit())
}

struct InflightGuard<'a> {
    shared: &'a Shared,
    keys: Vec<String>,
    submit: bool,
}

impl<'a> Drop for InflightGuard<'a> {
    fn drop(&mut self) {
        let mut flock = lock(&self.shared.flock);
        for k in &self.keys {
            if self.submit {
                flock.submit_inflight.remove(k);
            } else {
                flock.inflight.remove(k);
            }
        }
    }
}

impl Proxy {
    fn faucet_post(&self, conn: &mut Conn, req: &Request) -> Flow {
        let (ip_key, raw) = match self.post_gate(conn, req, FAUCET_MAX_BODY) {
            Ok(v) => v,
            Err(GateError::Responded(f)) => return f,
            Err(GateError::Crash) => return Err(()),
        };
        let parsed = match pyjson::parse(&raw, &pyjson::ParseOpts { strict: false }) {
            Ok(v) => v,
            Err(pyjson::JsonError::Invalid) => {
                return self.fj_error(conn, req, 400, "invalid JSON", "bad_request")
            }
            Err(pyjson::JsonError::TooDeep) => return Err(()),
        };
        enum ClaimShape {
            Native(String),
            Evm(String),
        }
        let shape: Option<ClaimShape> = match &parsed {
            Value::Obj(pairs) if pairs.len() == 1 => match pairs[0].0.as_str() {
                "address" => match &pairs[0].1 {
                    Value::Str(x) => Some(ClaimShape::Native(x.clone())),
                    _ => None,
                },
                "evm_address" => match &pairs[0].1 {
                    Value::Str(x) => Some(ClaimShape::Evm(x.clone())),
                    _ => None,
                },
                _ => None,
            },
            _ => None,
        };
        // `addr` keys every proxy-side protection (inflight set, claim
        // ledger, per-address cooldown); `fwd_body` is the exact body
        // relayed to the dashboard. For an EVM destination the ledger
        // key is the normalised 0x address — a namespace that cannot
        // collide with native fort1 keys.
        let (addr, fwd_body, amount) = match shape {
            Some(ClaimShape::Native(a)) if faucet_addr_ok(&a) => {
                let body = format!("{{\"address\":\"{}\"}}", a);
                (a, body, FAUCET_AMOUNT)
            }
            Some(ClaimShape::Evm(a)) if evm_addr_ok(&a) => {
                let norm = a.to_lowercase();
                let body = format!("{{\"evm_address\":\"{}\"}}", norm);
                (norm, body, EVM_FAUCET_AMOUNT)
            }
            Some(ClaimShape::Evm(_)) => {
                return self.fj_error(
                    conn,
                    req,
                    400,
                    "evm_address must be 0x followed by 40 hex characters",
                    "bad_address",
                )
            }
            _ => {
                return self.fj_error(
                    conn,
                    req,
                    400,
                    "address must be fort1 followed by 40 hex characters",
                    "bad_address",
                )
            }
        };
        if !allow_rate(&self.shared, &ip_key) {
            return self.fj(
                conn,
                req,
                429,
                &obj(vec![
                    ("error", s("rate limited")),
                    ("code", s("burst")),
                    ("retry_after", int(60)),
                ]),
            );
        }
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let busy = {
            let mut flock = lock(&self.shared.flock);
            let busy = flock.inflight.contains(&ip_key) || flock.inflight.contains(&addr);
            if !busy {
                flock.inflight.insert(ip_key.clone());
                flock.inflight.insert(addr.clone());
            }
            busy
        };
        if busy {
            return self.fj(
                conn,
                req,
                429,
                &obj(vec![
                    ("error", s("a claim from this network is already in progress")),
                    ("code", s("burst")),
                    ("retry_after", int(30)),
                ]),
            );
        }
        let _guard = InflightGuard {
            shared: &self.shared,
            keys: vec![ip_key.clone(), addr.clone()],
            submit: false,
        };
        self.faucet_forward(conn, req, &ip_key, &addr, &fwd_body, now, amount)
    }

    fn faucet_forward(
        &self,
        conn: &mut Conn,
        req: &Request,
        ip_key: &str,
        addr: &str,
        fwd_body: &str,
        now: i64,
        amount: i64,
    ) -> Flow {
        match faucet_check(&self.shared.db_path, ip_key, addr, now) {
            Ok(Some((code, msg, retry))) => {
                return self.fj(
                    conn,
                    req,
                    429,
                    &obj(vec![
                        ("error", s(&msg)),
                        ("code", s(&code)),
                        ("retry_after", int(retry.max(1))),
                    ]),
                );
            }
            Ok(None) => {}
            Err(()) => return Err(()),
        }
        if !self.shared.sem.acquire_timeout(Duration::from_secs(10)) {
            return self.fj_error(conn, req, 503, "busy", "busy");
        }
        let target = self.site.target_str();
        let client_ip = ip_key.split('/').next().unwrap_or("").to_string();
        let resp = upstream::fetch(
            &self.site.target_host,
            self.site.target_port,
            "POST",
            FAUCET_PATH.as_bytes(),
            &[
                ("Host".to_string(), target.clone()),
                ("Origin".to_string(), format!("http://{}", target)),
                ("Content-Type".to_string(), "application/json".to_string()),
                ("Content-Length".to_string(), fwd_body.len().to_string()),
                ("X-Fyx-Public-Client-IP".to_string(), client_ip),
                ("User-Agent".to_string(), "fortyx-public-proxy".to_string()),
            ],
            Some(fwd_body.as_bytes()),
            Duration::from_secs(60),
            20_000,
        );
        self.shared.sem.release();
        let resp = match resp {
            Ok(r) => r,
            Err(()) => {
                return self.fj_error(conn, req, 502, "faucet service unavailable", "upstream")
            }
        };
        let r = match pyjson::parse(&resp.body, &pyjson::ParseOpts { strict: false }) {
            Ok(v) => v,
            Err(pyjson::JsonError::Invalid) => Value::Obj(Vec::new()),
            Err(pyjson::JsonError::TooDeep) => return Err(()),
        };
        if !matches!(r, Value::Obj(_)) {
            // Python: r.get raises AttributeError -> connection dies.
            return Err(());
        }
        let tx_hash = r.get("tx_hash").cloned();
        if resp.status == 200 && tx_hash.as_ref().map(|t| t.truthy()).unwrap_or(false) {
            let tx_hash = tx_hash.unwrap();
            if faucet_record(&self.shared.db_path, ip_key, addr, now, &tx_hash).is_err() {
                return Err(());
            }
            return self.fj(
                conn,
                req,
                200,
                &obj(vec![
                    ("tx_hash", tx_hash),
                    (
                        "height",
                        r.get("height").cloned().unwrap_or(Value::Null),
                    ),
                    (
                        "block_hash",
                        r.get("block_hash").cloned().unwrap_or(Value::Null),
                    ),
                    ("amount", int(amount)),
                ]),
            );
        }
        let err_text = match r.get("error") {
            Some(v) if v.truthy() => pyjson::py_str(v),
            _ => "faucet request rejected".to_string(),
        };
        let err_text: String = err_text.chars().take(160).collect();
        let code = if err_text.contains("already") {
            "already_claimed"
        } else {
            "rejected"
        };
        let status = if resp.status < 500 { 400 } else { 503 };
        self.fj(
            conn,
            req,
            status,
            &obj(vec![("error", s(&err_text)), ("code", s(code))]),
        )
    }

    // ------------------------------------------------------------------
    // Submit
    // ------------------------------------------------------------------
    fn submit_post(&self, conn: &mut Conn, req: &Request) -> Flow {
        let (ip_key, raw) = match self.post_gate(conn, req, SUBMIT_MAX_BODY) {
            Ok(v) => v,
            Err(GateError::Responded(f)) => return f,
            Err(GateError::Crash) => return Err(()),
        };
        let parsed = match pyjson::parse(&raw, &pyjson::ParseOpts { strict: true }) {
            Ok(v) => v,
            Err(pyjson::JsonError::Invalid) => {
                return self.fj_error(conn, req, 400, "invalid JSON", "bad_request")
            }
            Err(pyjson::JsonError::TooDeep) => return Err(()),
        };
        let shape_ok = match &parsed {
            Value::Obj(pairs) if pairs.len() == 1 && pairs[0].0 == "tx" => {
                matches!(pairs[0].1, Value::Obj(_))
            }
            _ => false,
        };
        if !shape_ok {
            return self.fj_error(
                conn,
                req,
                400,
                "expected a JSON object with a single 'tx' object",
                "bad_request",
            );
        }
        if !allow_rate(&self.shared, &ip_key) {
            return self.fj(
                conn,
                req,
                429,
                &obj(vec![
                    ("error", s("rate limited")),
                    ("code", s("burst")),
                    ("retry_after", int(60)),
                ]),
            );
        }
        if !allow_submit(&self.shared, &ip_key) {
            return self.fj(
                conn,
                req,
                429,
                &obj(vec![
                    (
                        "error",
                        s("too many submissions from this network; wait a few seconds"),
                    ),
                    ("code", s("burst")),
                    ("retry_after", int(10)),
                ]),
            );
        }
        let digest = {
            let mut h = sha2::Sha256::new();
            h.update(&raw);
            hex_lower(&h.finalize())
        };
        let busy = {
            let mut flock = lock(&self.shared.flock);
            let busy = flock.submit_inflight.contains(&digest);
            if !busy {
                flock.submit_inflight.insert(digest.clone());
            }
            busy
        };
        if busy {
            return self.fj(
                conn,
                req,
                429,
                &obj(vec![
                    ("error", s("this transaction is already being submitted")),
                    ("code", s("in_progress")),
                    ("retry_after", int(5)),
                ]),
            );
        }
        let _guard = InflightGuard {
            shared: &self.shared,
            keys: vec![digest],
            submit: true,
        };
        self.submit_forward(conn, req, &raw)
    }

    fn submit_forward(&self, conn: &mut Conn, req: &Request, raw: &[u8]) -> Flow {
        if !self.shared.sem.acquire_timeout(Duration::from_secs(10)) {
            return self.fj_error(conn, req, 503, "busy", "busy");
        }
        let target = self.site.target_str();
        let resp = upstream::fetch(
            &self.site.target_host,
            self.site.target_port,
            "POST",
            SUBMIT_PATH.as_bytes(),
            &[
                ("Host".to_string(), target.clone()),
                ("Origin".to_string(), format!("http://{}", target)),
                ("Content-Type".to_string(), "application/json".to_string()),
                ("Content-Length".to_string(), raw.len().to_string()),
                ("User-Agent".to_string(), "fortyx-public-proxy".to_string()),
            ],
            Some(raw),
            Duration::from_secs(60),
            65_537,
        );
        self.shared.sem.release();
        let resp = match resp {
            Ok(r) => r,
            Err(()) => {
                return self.fj_error(conn, req, 502, "submission service unavailable", "upstream")
            }
        };
        if resp.body.len() > 65_536 {
            return self.fj_error(conn, req, 502, "upstream response too large", "upstream");
        }
        match pyjson::parse(&resp.body, &pyjson::ParseOpts { strict: false }) {
            Ok(_) => {}
            Err(pyjson::JsonError::Invalid) => {
                return self.fj_error(conn, req, 502, "upstream error", "upstream")
            }
            Err(pyjson::JsonError::TooDeep) => return Err(()),
        }
        conn.send(
            req,
            resp.status,
            &resp.body,
            "application/json; charset=utf-8",
            &[],
            false,
        )
    }

    /// POST /api/ai/chat — relay to the dashboard's FORTYX AI route.
    /// Same gate discipline as submit (client-IP header required, JSON
    /// body, shared burst limiter); the fine-grained limits (per-IP
    /// 10/min, generation serialization, question shape) are enforced by
    /// the dashboard itself, which also owns the abstention gate.
    fn ai_chat_post(&self, conn: &mut Conn, req: &Request) -> Flow {
        let (ip_key, raw) = match self.post_gate(conn, req, AI_CHAT_MAX_BODY) {
            Ok(v) => v,
            Err(GateError::Responded(f)) => return f,
            Err(GateError::Crash) => return Err(()),
        };
        match pyjson::parse(&raw, &pyjson::ParseOpts { strict: true }) {
            Ok(_) => {}
            Err(pyjson::JsonError::Invalid) => {
                return self.fj_error(conn, req, 400, "invalid JSON", "bad_request")
            }
            Err(pyjson::JsonError::TooDeep) => return Err(()),
        }
        if !allow_rate(&self.shared, &ip_key) {
            return self.fj(
                conn,
                req,
                429,
                &obj(vec![
                    ("error", s("rate limited")),
                    ("code", s("burst")),
                    ("retry_after", int(60)),
                ]),
            );
        }
        self.ai_chat_forward(conn, req, &raw)
    }

    /// POST /api/bridge/{intent,burn-tx,burn-notify} — relay to the
    /// dashboard's bridge routes. Modelled on ai_chat_post: identical
    /// gates, per-route body caps.
    fn bridge_post(&self, conn: &mut Conn, req: &Request) -> Flow {
        let max_body = if req.path == BRIDGE_INTENT_PATH {
            BRIDGE_INTENT_MAX_BODY
        } else {
            BRIDGE_SMALL_MAX_BODY
        };
        let (ip_key, raw) = match self.post_gate(conn, req, max_body) {
            Ok(v) => v,
            Err(GateError::Responded(f)) => return f,
            Err(GateError::Crash) => return Err(()),
        };
        match pyjson::parse(&raw, &pyjson::ParseOpts { strict: true }) {
            Ok(_) => {}
            Err(pyjson::JsonError::Invalid) => {
                return self.fj_error(conn, req, 400, "invalid JSON", "bad_request")
            }
            Err(pyjson::JsonError::TooDeep) => return Err(()),
        }
        if !allow_rate(&self.shared, &ip_key) {
            return self.fj(
                conn,
                req,
                429,
                &obj(vec![
                    ("error", s("rate limited")),
                    ("code", s("burst")),
                    ("retry_after", int(60)),
                ]),
            );
        }
        self.bridge_forward(conn, req, &raw)
    }

    fn bridge_forward(&self, conn: &mut Conn, req: &Request, raw: &[u8]) -> Flow {
        if !self.shared.sem.acquire_timeout(Duration::from_secs(10)) {
            return self.fj_error(conn, req, 503, "busy", "busy");
        }
        let target = self.site.target_str();
        let resp = upstream::fetch(
            &self.site.target_host,
            self.site.target_port,
            "POST",
            req.path.as_bytes(),
            &[
                ("Host".to_string(), target.clone()),
                ("Origin".to_string(), format!("http://{}", target)),
                ("Content-Type".to_string(), "application/json".to_string()),
                ("Content-Length".to_string(), raw.len().to_string()),
                ("User-Agent".to_string(), "fortyx-public-proxy".to_string()),
            ],
            Some(raw),
            Duration::from_secs(120),
            65_537,
        );
        self.shared.sem.release();
        let resp = match resp {
            Ok(r) => r,
            Err(()) => {
                return self.fj_error(conn, req, 502, "bridge relay unavailable", "upstream")
            }
        };
        if resp.body.len() > 65_536 {
            return self.fj_error(conn, req, 502, "upstream response too large", "upstream");
        }
        match pyjson::parse(&resp.body, &pyjson::ParseOpts { strict: false }) {
            Ok(_) => {}
            Err(pyjson::JsonError::Invalid) => {
                return self.fj_error(conn, req, 502, "upstream error", "upstream")
            }
            Err(pyjson::JsonError::TooDeep) => return Err(()),
        }
        conn.send(
            req,
            resp.status,
            &resp.body,
            "application/json; charset=utf-8",
            &[],
            false,
        )
    }

    fn ai_chat_forward(&self, conn: &mut Conn, req: &Request, raw: &[u8]) -> Flow {
        if !self.shared.sem.acquire_timeout(Duration::from_secs(10)) {
            return self.fj_error(conn, req, 503, "busy", "busy");
        }
        let target = self.site.target_str();
        let resp = upstream::fetch(
            &self.site.target_host,
            self.site.target_port,
            "POST",
            AI_CHAT_PATH.as_bytes(),
            &[
                ("Host".to_string(), target.clone()),
                ("Origin".to_string(), format!("http://{}", target)),
                ("Content-Type".to_string(), "application/json".to_string()),
                ("Content-Length".to_string(), raw.len().to_string()),
                ("User-Agent".to_string(), "fortyx-public-proxy".to_string()),
            ],
            Some(raw),
            Duration::from_secs(200),
            65_537,
        );
        self.shared.sem.release();
        let resp = match resp {
            Ok(r) => r,
            Err(()) => {
                return self.fj_error(conn, req, 502, "ai relay unavailable", "upstream")
            }
        };
        if resp.body.len() > 65_536 {
            return self.fj_error(conn, req, 502, "upstream response too large", "upstream");
        }
        match pyjson::parse(&resp.body, &pyjson::ParseOpts { strict: false }) {
            Ok(_) => {}
            Err(pyjson::JsonError::Invalid) => {
                return self.fj_error(conn, req, 502, "upstream error", "upstream")
            }
            Err(pyjson::JsonError::TooDeep) => return Err(()),
        }
        conn.send(
            req,
            resp.status,
            &resp.body,
            "application/json; charset=utf-8",
            &[],
            false,
        )
    }

    // ------------------------------------------------------------------
    // EVM JSON-RPC
    // ------------------------------------------------------------------

    /// JSON-RPC-shaped error body; the HTTP status carries the class
    /// (400 parse/invalid, 403 method refused, 429 rate limited,
    /// 502/503 upstream), like the rest of the proxy's error surface.
    fn rpc_error(
        &self,
        conn: &mut Conn,
        req: &Request,
        http_code: u16,
        id: &Value,
        code: i64,
        msg: &str,
    ) -> Flow {
        let body = obj(vec![
            ("jsonrpc", s("2.0")),
            ("id", id.clone()),
            (
                "error",
                obj(vec![("code", int(code)), ("message", s(msg))]),
            ),
        ]);
        conn.send(
            req,
            http_code,
            &pyjson::dumps(&body),
            "application/json; charset=utf-8",
            &[],
            false,
        )
    }

    /// POST /api/evm/rpc — public EVM JSON-RPC relay. Every call in the
    /// request (single or batch) must carry an allowlisted method; one
    /// disallowed method refuses the whole request before anything is
    /// forwarded. eth_sendRawTransaction additionally takes the submit
    /// rate bucket and the same-body inflight dedup.
    fn evm_rpc_post(&self, conn: &mut Conn, req: &Request) -> Flow {
        let (ip_key, raw) = match self.post_gate(conn, req, EVM_RPC_MAX_BODY) {
            Ok(v) => v,
            Err(GateError::Responded(f)) => return f,
            Err(GateError::Crash) => return Err(()),
        };
        let parsed = match pyjson::parse(&raw, &pyjson::ParseOpts { strict: true }) {
            Ok(v) => v,
            Err(pyjson::JsonError::Invalid) => {
                return self.rpc_error(conn, req, 400, &Value::Null, -32700, "parse error")
            }
            Err(pyjson::JsonError::TooDeep) => return Err(()),
        };
        // (id, method) for every call in the request.
        let mut calls: Vec<(Value, String)> = Vec::new();
        let mut invalid = false;
        match &parsed {
            Value::Obj(_) => match parsed.get("method") {
                Some(Value::Str(m)) => {
                    let id = parsed.get("id").cloned().unwrap_or(Value::Null);
                    calls.push((id, m.clone()));
                }
                _ => invalid = true,
            },
            Value::Arr(items) => {
                if items.is_empty() || items.len() > EVM_RPC_MAX_BATCH {
                    invalid = true;
                } else {
                    for item in items {
                        match item.get("method") {
                            Some(Value::Str(m)) => {
                                let id = item.get("id").cloned().unwrap_or(Value::Null);
                                calls.push((id, m.clone()));
                            }
                            _ => {
                                invalid = true;
                                break;
                            }
                        }
                    }
                }
            }
            _ => invalid = true,
        }
        if invalid {
            return self.rpc_error(conn, req, 400, &Value::Null, -32600, "invalid request");
        }
        for (id, method) in &calls {
            if !EVM_RPC_METHODS.contains(&method.as_str()) {
                return self.rpc_error(
                    conn,
                    req,
                    403,
                    id,
                    -32601,
                    &format!("method not allowed on the public gateway: {}", method),
                );
            }
        }
        if !allow_rate(&self.shared, &ip_key) {
            return self.rpc_error(conn, req, 429, &Value::Null, -32005, "rate limited");
        }
        let has_raw = calls.iter().any(|(_, m)| m == "eth_sendRawTransaction");
        if has_raw {
            if !allow_submit(&self.shared, &ip_key) {
                return self.rpc_error(
                    conn,
                    req,
                    429,
                    &Value::Null,
                    -32005,
                    "too many submissions from this network; wait a few seconds",
                );
            }
            let digest = {
                let mut h = sha2::Sha256::new();
                h.update(&raw);
                hex_lower(&h.finalize())
            };
            let busy = {
                let mut flock = lock(&self.shared.flock);
                let busy = flock.submit_inflight.contains(&digest);
                if !busy {
                    flock.submit_inflight.insert(digest.clone());
                }
                busy
            };
            if busy {
                return self.rpc_error(
                    conn,
                    req,
                    429,
                    &Value::Null,
                    -32005,
                    "this transaction is already being submitted",
                );
            }
            let _guard = InflightGuard {
                shared: &self.shared,
                keys: vec![digest],
                submit: true,
            };
            return self.evm_rpc_forward(conn, req, &raw);
        }
        self.evm_rpc_forward(conn, req, &raw)
    }

    fn evm_rpc_forward(&self, conn: &mut Conn, req: &Request, raw: &[u8]) -> Flow {
        if !self.shared.sem.acquire_timeout(Duration::from_secs(10)) {
            return self.rpc_error(conn, req, 503, &Value::Null, -32000, "busy");
        }
        let target = format!("{}:{}", self.shared.evm_host, self.shared.evm_port);
        let resp = upstream::fetch(
            &self.shared.evm_host,
            self.shared.evm_port,
            "POST",
            b"/",
            &[
                ("Host".to_string(), target),
                ("Content-Type".to_string(), "application/json".to_string()),
                ("Content-Length".to_string(), raw.len().to_string()),
                ("User-Agent".to_string(), "fortyx-public-proxy".to_string()),
            ],
            Some(raw),
            Duration::from_secs(30),
            EVM_RPC_MAX_RESP + 1,
        );
        self.shared.sem.release();
        let resp = match resp {
            Ok(r) => r,
            Err(()) => {
                return self.rpc_error(
                    conn,
                    req,
                    502,
                    &Value::Null,
                    -32000,
                    "evm rpc unavailable",
                )
            }
        };
        if resp.body.len() > EVM_RPC_MAX_RESP {
            return self.rpc_error(
                conn,
                req,
                502,
                &Value::Null,
                -32000,
                "upstream response too large",
            );
        }
        match pyjson::parse(&resp.body, &pyjson::ParseOpts { strict: false }) {
            Ok(_) => {}
            Err(pyjson::JsonError::Invalid) => {
                return self.rpc_error(conn, req, 502, &Value::Null, -32000, "upstream error")
            }
            Err(pyjson::JsonError::TooDeep) => return Err(()),
        }
        conn.send(
            req,
            resp.status,
            &resp.body,
            "application/json; charset=utf-8",
            &[],
            false,
        )
    }
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{:02x}", b));
    }
    out
}

// ---------------------------------------------------------------------------
// Visitor statistics (owner request 2026-11-30: daily visitor counts on
// the public site)
//
// Counting point: a public HTML page actually delivered by this proxy
// (GET, upstream 200) on either site. The client IP is the Worker-issued
// X-Fyx-Client-IP value the proxy already trusts for its rate limits;
// the raw IP is never stored — only SHA-256(salt | ip) with a random
// salt generated once into the stats DB itself. Obvious bot user agents
// are excluded. Days are Asia/Tokyo calendar days. Storage is a SQLite
// file next to the faucet DB (FYX_PROXY_STATS_DB override), so counts
// survive restarts. The figures are IP-based approximations: NAT /
// shared egress merges people, dynamic IPs split them.
// ---------------------------------------------------------------------------

const STATS_DAYS: i64 = 7;
const JST_OFFSET: i64 = 9 * 3600;

/// Civil (year, month, day) from days since the Unix epoch
/// (Howard Hinnant's algorithm, same as pyutil::http_date).
fn civil_ymd(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let mo = if mp < 10 { mp + 3 } else { mp - 9 };
    let yr = if mo <= 2 { y + 1 } else { y };
    (yr, mo as u32, d as u32)
}

/// "YYYY-MM-DD" of the JST calendar day `back` days before today.
fn jst_day(now_secs: i64, back: i64) -> String {
    let days = (now_secs + JST_OFFSET - back * 86_400).div_euclid(86_400);
    let (y, m, d) = civil_ymd(days);
    format!("{:04}-{:02}-{:02}", y, m, d)
}

/// Conservative bot filter: an empty UA never counts, and neither does
/// anything self-identifying as an automated client.
fn is_bot_ua(ua: &str) -> bool {
    if ua.trim().is_empty() {
        return true;
    }
    let l = ua.to_lowercase();
    const TOKENS: &[&str] = &[
        "bot",
        "crawl",
        "spider",
        "slurp",
        "curl",
        "wget",
        "python",
        "go-http-client",
        "java/",
        "okhttp",
        "headless",
        "lighthouse",
        "pingdom",
        "uptimerobot",
        "facebookexternalhit",
        "preview",
        "scrapy",
        "httpclient",
        "libwww",
        "axios",
        "node-fetch",
    ];
    TOKENS.iter().any(|t| l.contains(t))
}

/// The HTML entry pages of each site (the documents a visitor "opens").
fn is_page_path(kind: SiteKind, path: &str) -> bool {
    match kind {
        SiteKind::Dashboard => matches!(path, "/" | "/about" | "/dapp"),
        SiteKind::Explorer => matches!(path, "/" | "/about" | "/index.html"),
    }
}

fn sdb(db_path: &PathBuf) -> Result<rusqlite::Connection, ()> {
    let db = rusqlite::Connection::open(db_path).map_err(|_| ())?;
    db.busy_timeout(Duration::from_secs(5)).map_err(|_| ())?;
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS vmeta (key TEXT PRIMARY KEY, value TEXT);
         CREATE TABLE IF NOT EXISTS pageviews (
             day TEXT, site TEXT, ip_hash TEXT, pv INTEGER NOT NULL,
             PRIMARY KEY (day, site, ip_hash));",
    )
    .map_err(|_| ())?;
    Ok(db)
}

/// The per-installation hash salt: generated once, kept in the stats DB.
fn stats_salt(db: &rusqlite::Connection) -> Result<String, ()> {
    let existing: Option<String> = db
        .query_row("SELECT value FROM vmeta WHERE key='salt'", [], |r| {
            r.get(0)
        })
        .ok();
    if let Some(v) = existing {
        if !v.is_empty() {
            return Ok(v);
        }
    }
    let mut raw = [0u8; 32];
    let filled = std::fs::File::open("/dev/urandom")
        .and_then(|mut f| {
            use std::io::Read;
            f.read_exact(&mut raw)
        })
        .is_ok();
    if !filled {
        let seed = format!(
            "{}:{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0),
            std::process::id()
        );
        let mut h = sha2::Sha256::new();
        h.update(seed.as_bytes());
        raw.copy_from_slice(&h.finalize());
    }
    let salt = hex_lower(&raw);
    db.execute(
        "INSERT OR IGNORE INTO vmeta VALUES ('salt', ?1)",
        [&salt],
    )
    .map_err(|_| ())?;
    // Re-read: another thread may have won the race to create it.
    let v: String = db
        .query_row("SELECT value FROM vmeta WHERE key='salt'", [], |r| {
            r.get(0)
        })
        .map_err(|_| ())?;
    Ok(v)
}

fn record_view(shared: &Shared, site: &str, client_ip: &str, ua: &str) {
    if is_bot_ua(ua) {
        return;
    }
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let day = jst_day(now, 0);
    let db = match sdb(&shared.stats_db_path) {
        Ok(d) => d,
        Err(()) => return,
    };
    let salt = match stats_salt(&db) {
        Ok(v) => v,
        Err(()) => return,
    };
    let mut h = sha2::Sha256::new();
    h.update(salt.as_bytes());
    h.update(b"|");
    h.update(client_ip.as_bytes());
    let ip_hash = hex_lower(&h.finalize());
    let _ = db.execute(
        "INSERT INTO pageviews (day, site, ip_hash, pv) VALUES (?1, ?2, ?3, 1)
         ON CONFLICT(day, site, ip_hash) DO UPDATE SET pv = pv + 1",
        rusqlite::params![day, site, ip_hash],
    );
}

/// The /api/visitors payload: today plus the previous days (JST),
/// zero-filled, with unique visitors deduplicated across both sites.
fn visitor_stats_value(shared: &Shared) -> Value {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let mut since: Option<String> = None;
    let mut by_day: HashMap<String, (i64, i64)> = HashMap::new();
    if let Ok(db) = sdb(&shared.stats_db_path) {
        since = db
            .query_row("SELECT MIN(day) FROM pageviews", [], |r| {
                r.get::<_, Option<String>>(0)
            })
            .ok()
            .flatten();
        for back in 0..STATS_DAYS {
            let day = jst_day(now, back);
            let row: (i64, i64) = db
                .query_row(
                    "SELECT COUNT(DISTINCT ip_hash), COALESCE(SUM(pv), 0)
                     FROM pageviews WHERE day = ?1",
                    [&day],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .unwrap_or((0, 0));
            by_day.insert(day, row);
        }
    }
    let mut days = Vec::new();
    for back in 0..STATS_DAYS {
        let day = jst_day(now, back);
        let (visitors, pv) = by_day.get(&day).copied().unwrap_or((0, 0));
        days.push(obj(vec![
            ("date", s(&day)),
            ("visitors", int(visitors)),
            ("pv", int(pv)),
        ]));
    }
    obj(vec![
        ("timezone", s("Asia/Tokyo")),
        (
            "since",
            match since {
                Some(v) => s(&v),
                None => Value::Null,
            },
        ),
        ("days", Value::Arr(days)),
    ])
}

// ---------------------------------------------------------------------------
// Bootstrap
// ---------------------------------------------------------------------------

fn env_or(key: &str, default: &str) -> String {
    std::env::var(key).unwrap_or_else(|_| default.to_string())
}

fn split_hostport(s: &str, default_port: u16) -> (String, u16) {
    match s.rsplit_once(':') {
        Some((h, p)) => match p.parse::<u16>() {
            Ok(port) => (h.to_string(), port),
            Err(_) => (s.to_string(), default_port),
        },
        None => (s.to_string(), default_port),
    }
}

fn main() {
    let dash_listen = env_or("FYX_PROXY_DASH_LISTEN", "127.0.0.1:8781");
    let expl_listen = env_or("FYX_PROXY_EXPL_LISTEN", "127.0.0.1:8782");
    let (dash_th, dash_tp) = split_hostport(&env_or("FYX_PROXY_DASH_TARGET", "127.0.0.1:8765"), 8765);
    let (expl_th, expl_tp) = split_hostport(
        &env_or("FYX_PROXY_EXPL_TARGET", "100.125.204.125:8770"),
        8770,
    );
    let db_path = match std::env::var("FYX_PROXY_FAUCET_DB") {
        Ok(p) => PathBuf::from(p),
        Err(_) => {
            let exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("."));
            exe.parent()
                .map(|d| d.join("faucet_public.sqlite3"))
                .unwrap_or_else(|| PathBuf::from("faucet_public.sqlite3"))
        }
    };
    let stats_db_path = match std::env::var("FYX_PROXY_STATS_DB") {
        Ok(p) => PathBuf::from(p),
        Err(_) => db_path
            .parent()
            .map(|d| d.join("visitor_stats.sqlite3"))
            .unwrap_or_else(|| PathBuf::from("visitor_stats.sqlite3")),
    };
    let (evm_host, evm_port) =
        split_hostport(&env_or("FYX_PROXY_EVM_TARGET", "127.0.0.1:18745"), 18745);
    // Public downloads are streamed from this directory by the proxy
    // itself (they exceed the upstream MAX_RESP cap by design and
    // must never be buffered). Default: `downloads/` next to the
    // proxy binary, mirroring the faucet DB's exe-relative default.
    let download_dir = match std::env::var("FYX_PROXY_DOWNLOAD_DIR") {
        Ok(p) => PathBuf::from(p),
        Err(_) => {
            let exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("."));
            exe.parent()
                .map(|d| d.join("downloads"))
                .unwrap_or_else(|| PathBuf::from("downloads"))
        }
    };
    let shared = Arc::new(Shared {
        buckets: Mutex::new(HashMap::new()),
        cache: Mutex::new(HashMap::new()),
        sem: Semaphore::new(12),
        flock: Mutex::new(Flock::default()),
        db_path,
        stats_db_path,
        evm_host,
        evm_port,
        download_dir,
    });
    let dash_statics: HashSet<&'static str> = [
        "/",
        "/about",
        "/dapp",
        "/assets/dapp.js",
        "/assets/dapp.css",
        "/assets/dashboard.css",
        "/assets/dashboard.js",
        "/assets/i18n.js",
        "/assets/fortyx.css",
        "/assets/fortyx.js",
        "/assets/fyx_wallet_v13.js",
        "/assets/fortyx_connect.js",
        "/assets/fortyx_ai.js",
        "/assets/wallet_connect.js",
        "/assets/wallet_connect_wc.js",
        "/assets/fortyx-coin.webp",
        "/assets/fortyx-wordmark.svg",
        "/favicon.svg",
        // Public downloads (owner-approved 2026-12-01, distribution
        // plan A). These are streamed from disk by the proxy itself
        // (see the interception in Proxy::get); they are never
        // forwarded upstream, whose responses are capped at MAX_RESP.
        "/downloads/FORTYX-NETWORK-v1.9.1-20261202.zip",
        "/downloads/FORTYX-NETWORK-v1.9.1-20261202.zip.sha256",
        "/downloads/fortyx-fullnode-v0.1.2-linux-x86_64.tar.gz",
        "/downloads/fortyx-fullnode-v0.1.2-linux-x86_64.tar.gz.sha256",
        "/downloads/FULLNODE_INSTALL_GUIDE_JA.md",
    ]
    .into_iter()
    .collect();
    let expl_statics: HashSet<&'static str> = [
        "/",
        "/about",
        "/index.html",
        "/assets/explorer.css",
        "/assets/explorer.js",
        "/assets/i18n.js",
        "/assets/fortyx.css",
        "/assets/fortyx-coin.webp",
        "/assets/fortyx-wordmark.svg",
        "/favicon.svg",
    ]
    .into_iter()
    .collect();
    let sites: Vec<(String, Site)> = vec![
        (
            dash_listen,
            Site {
                name: "dashboard",
                kind: SiteKind::Dashboard,
                target_host: dash_th,
                target_port: dash_tp,
                statics: dash_statics,
            },
        ),
        (
            expl_listen,
            Site {
                name: "explorer",
                kind: SiteKind::Explorer,
                target_host: expl_th,
                target_port: expl_tp,
                statics: expl_statics,
            },
        ),
    ];
    let mut handles = Vec::new();
    for (listen, site) in sites {
        let listener = TcpListener::bind(&listen)
            .unwrap_or_else(|e| panic!("bind {} failed: {}", listen, e));
        println!(
            "[fortyx-public-proxy] {} on {}",
            site.name,
            listener.local_addr().unwrap()
        );
        let _ = std::io::stdout().flush();
        let site = Arc::new(site);
        let shared = Arc::clone(&shared);
        handles.push(std::thread::spawn(move || loop {
            match listener.accept() {
                Ok((stream, addr)) => {
                    let proxy = Proxy {
                        site: Arc::clone(&site),
                        shared: Arc::clone(&shared),
                    };
                    let dispatcher = Dispatcher { inner: proxy };
                    let peer = pyutil::format_ip(&addr.ip());
                    let name = site.name;
                    std::thread::spawn(move || {
                        let conn = Conn::new(stream, peer, name);
                        conn.serve(&dispatcher);
                    });
                }
                Err(_) => std::thread::sleep(Duration::from_millis(10)),
            }
        }));
    }
    for h in handles {
        let _ = h.join();
    }
}
