//! Shared building blocks for the FORTYX Solana bridge services
//! (`bridge-attester` and `bridge-relay`): configuration, a minimal
//! std-only HTTP server/client, resident-chain access helpers and the
//! owner-intent verification (mirrors `fortress/solana_bridge.py`'s
//! `verify_intent`, but verifies signatures with fortress-core so that
//! ML-DSA-65 wallets work; the bridge-tools wallet layer is fail-closed
//! for PQ signatures).

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Value};

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

pub const GENESIS_HASH: &str = "f3ff0538a119ad09b85ade47c9c96de85bc28e81da6fdc88a36c06c41cac4aa9";
pub const CHAIN_ID: &str = "fortress-local-devnet-10";
pub const SOLANA_PROGRAM_ID_B58: &str = "D2jASDJWy22rbddpv7TyhbCwP8oEU2VAanwxorK2YJPD";
pub const WFYZ_MINT_B58: &str = "JCZ2XyN5VCgZUdeTU6yvyMoVaYrhY24YRFfGr5X8oYv6";
pub const ATTESTER_PORT: u16 = 18778;

/// The deployed wFYX bridge program id (devnet), decoded from its
/// base58 form (the library keeps it as a CLI-level constant).
pub fn program_id() -> [u8; 32] {
    fortress_bridge_tools::base58::b58decode_pubkey(SOLANA_PROGRAM_ID_B58)
        .expect("bridge program id is valid base58")
}
pub const RELAY_PORT: u16 = 18777;

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct Conf {
    pub fortyx_home: String,
    pub bridge_dir: String,
    pub explorer_url: String,
    pub dashboard_url: String,
    pub solana_rpc_url: String,
    pub attester_url: String,
    pub per_tx_cap: i128,
    pub daily_cap: i128,
}

fn env_or(key: &str, default: &str) -> String {
    std::env::var(key).unwrap_or_else(|_| default.to_string())
}

fn env_i128(key: &str, default: i128) -> i128 {
    std::env::var(key)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

impl Conf {
    pub fn from_env() -> Conf {
        Conf {
            fortyx_home: env_or("FORTYX_HOME", "/home/solbot/fortyx/home"),
            bridge_dir: env_or("BRIDGE_DIR", "/home/solbot/fortyx/bridge-service"),
            explorer_url: env_or("EXPLORER_URL", "http://100.125.204.125:8770"),
            dashboard_url: env_or("DASHBOARD_URL", "http://127.0.0.1:8765"),
            solana_rpc_url: env_or("SOLANA_RPC_URL", "https://api.devnet.solana.com"),
            attester_url: env_or("ATTESTER_URL", "http://127.0.0.1:18778"),
            per_tx_cap: env_i128("BRIDGE_PER_TX_CAP", 100),
            daily_cap: env_i128("BRIDGE_DAILY_CAP", 500),
        }
    }

    /// The emergency-stop switch: while this file exists both services
    /// refuse to sign, relay or accept new intents.
    pub fn stop_file(&self) -> String {
        format!("{}/STOP", self.bridge_dir)
    }

    pub fn stopped(&self) -> bool {
        std::path::Path::new(&self.stop_file()).exists()
    }
}

// ---------------------------------------------------------------------------
// Time helpers
// ---------------------------------------------------------------------------

pub fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// UTC calendar day ("YYYY-MM-DD") for a unix timestamp (civil-from-days
/// algorithm, Howard Hinnant's).
pub fn day_utc(ts: i64) -> String {
    let days = ts.div_euclid(86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02}")
}

pub fn today_utc() -> String {
    day_utc(now_unix())
}

// ---------------------------------------------------------------------------
// Minimal HTTP client (http:// only; every target here is loopback or the
// tailnet address of the explorer backend)
// ---------------------------------------------------------------------------

fn parse_http_url(url: &str) -> Result<(String, u16, String), String> {
    let rest = url
        .strip_prefix("http://")
        .ok_or_else(|| format!("only http:// URLs are supported: {url}"))?;
    let (hostport, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let (host, port) = match hostport.rsplit_once(':') {
        Some((h, p)) => (h.to_string(), p.parse::<u16>().map_err(|_| "bad port".to_string())?),
        None => (hostport.to_string(), 80),
    };
    Ok((host, port, path.to_string()))
}

pub fn http_request(
    method: &str,
    url: &str,
    body: Option<&[u8]>,
    extra_headers: &[(String, String)],
    timeout_secs: u64,
) -> Result<(u16, Vec<u8>), String> {
    let (host, port, path) = parse_http_url(url)?;
    let addr = format!("{host}:{port}");
    let sock: std::net::SocketAddr = addr
        .parse()
        .map_err(|_| format!("bad socket address {addr}"))?;
    let mut stream = TcpStream::connect_timeout(&sock, Duration::from_secs(timeout_secs))
        .map_err(|e| format!("connect {addr}: {e}"))?;
    stream
        .set_read_timeout(Some(Duration::from_secs(timeout_secs)))
        .map_err(|e| e.to_string())?;
    stream
        .set_write_timeout(Some(Duration::from_secs(timeout_secs)))
        .map_err(|e| e.to_string())?;
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\n");
    for (k, v) in extra_headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if let Some(b) = body {
        req.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            b.len()
        ));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).map_err(|e| e.to_string())?;
    if let Some(b) = body {
        stream.write_all(b).map_err(|e| e.to_string())?;
    }
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).map_err(|e| e.to_string())?;
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| "malformed HTTP response".to_string())?;
    let head = String::from_utf8_lossy(&raw[..split]).to_string();
    let status: u16 = head
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| "malformed HTTP status line".to_string())?;
    let resp_body = &raw[split + 4..];
    // De-chunk if the peer used chunked transfer encoding.
    let lowered = head.to_lowercase();
    let body_bytes = if lowered.contains("transfer-encoding: chunked") {
        dechunk(resp_body)
    } else {
        resp_body.to_vec()
    };
    Ok((status, body_bytes))
}

fn dechunk(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut rest = data;
    loop {
        let Some(nl) = rest.windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let size_str = String::from_utf8_lossy(&rest[..nl]).to_string();
        let Ok(size) = usize::from_str_radix(size_str.trim(), 16) else {
            break;
        };
        if size == 0 {
            break;
        }
        let start = nl + 2;
        if rest.len() < start + size {
            break;
        }
        out.extend_from_slice(&rest[start..start + size]);
        rest = &rest[start + size + 2.min(rest.len() - (start + size))..];
    }
    out
}

pub fn get_json(url: &str) -> Result<(u16, Value), String> {
    let (status, body) = http_request("GET", url, None, &[], 30)?;
    let value = serde_json::from_slice(&body).map_err(|e| format!("bad JSON from {url}: {e}"))?;
    Ok((status, value))
}

pub fn post_json(url: &str, body: &Value) -> Result<(u16, Value), String> {
    post_json_headers(url, body, &[])
}

pub fn post_json_headers(
    url: &str,
    body: &Value,
    headers: &[(String, String)],
) -> Result<(u16, Value), String> {
    let bytes = serde_json::to_vec(body).map_err(|e| e.to_string())?;
    let (status, raw) = http_request("POST", url, Some(&bytes), headers, 120)?;
    let value = serde_json::from_slice(&raw)
        .unwrap_or_else(|_| json!({"error": String::from_utf8_lossy(&raw).to_string()}));
    Ok((status, value))
}

// ---------------------------------------------------------------------------
// Minimal HTTP server
// ---------------------------------------------------------------------------

pub struct Req {
    pub method: String,
    pub path: String,
    pub query: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

impl Req {
    pub fn json(&self) -> Result<Value, String> {
        serde_json::from_slice(&self.body).map_err(|e| format!("invalid JSON body: {e}"))
    }
}

pub struct Resp {
    pub status: u16,
    pub body: Value,
}

impl Resp {
    pub fn ok(body: Value) -> Resp {
        Resp { status: 200, body }
    }
    pub fn err(status: u16, message: &str) -> Resp {
        Resp {
            status,
            body: json!({"error": message}),
        }
    }
}

fn url_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 2 < bytes.len() => {
                let hex = String::from_utf8_lossy(&bytes[i + 1..i + 3]).to_string();
                if let Ok(v) = u8::from_str_radix(&hex, 16) {
                    out.push(v);
                    i += 3;
                } else {
                    out.push(bytes[i]);
                    i += 1;
                }
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).to_string()
}

fn read_request(stream: &mut TcpStream) -> Option<Req> {
    stream.set_read_timeout(Some(Duration::from_secs(30))).ok()?;
    let mut buf: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 8192];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        match stream.read(&mut chunk) {
            Ok(0) => return None,
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if buf.len() > 1_000_000 {
                    return None;
                }
            }
            Err(_) => return None,
        }
    };
    let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let mut lines = head.lines();
    let first = lines.next()?;
    let mut parts = first.split_whitespace();
    let method = parts.next()?.to_string();
    let target = parts.next()?.to_string();
    let mut content_length = 0usize;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                content_length = v.trim().parse().unwrap_or(0);
            }
        }
    }
    if content_length > 262_144 {
        return None;
    }
    let mut body = buf[header_end..].to_vec();
    while body.len() < content_length {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => body.extend_from_slice(&chunk[..n]),
            Err(_) => break,
        }
    }
    body.truncate(content_length);
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => {
            let mut map = BTreeMap::new();
            for pair in q.split('&') {
                if let Some((k, v)) = pair.split_once('=') {
                    map.insert(url_decode(k), url_decode(v));
                }
            }
            (p.to_string(), map)
        }
        None => (target, BTreeMap::new()),
    };
    Some(Req {
        method,
        path,
        query,
        body,
    })
}

fn status_text(status: u16) -> &'static str {
    match status {
        200 => "OK",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        409 => "Conflict",
        422 => "Unprocessable Entity",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        _ => "Status",
    }
}

/// Serve HTTP on `bind` (host:port) forever, one thread per connection.
pub fn serve<F>(bind: &str, handler: F) -> Result<(), String>
where
    F: Fn(&Req) -> Resp + Send + Sync + 'static,
{
    let listener = TcpListener::bind(bind).map_err(|e| format!("bind {bind}: {e}"))?;
    let handler = Arc::new(handler);
    for conn in listener.incoming() {
        let Ok(mut stream) = conn else { continue };
        let handler = Arc::clone(&handler);
        std::thread::spawn(move || {
            if let Some(req) = read_request(&mut stream) {
                let resp = handler(&req);
                let body = serde_json::to_vec(&resp.body).unwrap_or_default();
                let head = format!(
                    "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    resp.status,
                    status_text(resp.status),
                    body.len()
                );
                let _ = stream.write_all(head.as_bytes());
                let _ = stream.write_all(&body);
            }
        });
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Resident-chain access
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct Lock {
    pub id: String,
    pub owner: String,
    pub dest_evm: String,
    pub amount: i128,
    pub status: String,
    pub height: i128,
}

pub fn fetch_locks(conf: &Conf) -> Result<Vec<Lock>, String> {
    let (status, value) = get_json(&format!("{}/api/bridge?limit=100", conf.explorer_url))?;
    if status != 200 {
        return Err(format!("explorer /api/bridge returned {status}"));
    }
    let mut locks = Vec::new();
    if let Some(items) = value.get("recent_locks").and_then(Value::as_array) {
        for item in items {
            let get_s = |k: &str| item.get(k).and_then(Value::as_str).unwrap_or("").to_string();
            let get_i = |k: &str| item.get(k).and_then(Value::as_i64).unwrap_or(0) as i128;
            locks.push(Lock {
                id: get_s("id"),
                owner: get_s("owner"),
                dest_evm: get_s("dest_evm"),
                amount: get_i("amount"),
                status: get_s("status"),
                height: get_i("height"),
            });
        }
    }
    Ok(locks)
}

pub fn fetch_account(conf: &Conf, address: &str) -> Result<Value, String> {
    let (status, value) = get_json(&format!("{}/api/account/{}", conf.dashboard_url, address))?;
    if status != 200 {
        return Err(format!("dashboard /api/account returned {status}"));
    }
    Ok(value)
}

/// Submit a signed transaction (fortress-core Json) through the
/// dashboard backend's own loopback endpoint -- the same gateway the
/// browser uses, with the same allowlist and BFT finalisation.
pub fn submit_tx(conf: &Conf, tx: &fortress_core::json::Json) -> Result<Value, String> {
    let tx_value = tx.to_serde().map_err(|e| e.to_string())?;
    let host = parse_http_url(&conf.dashboard_url)
        .map(|(h, p, _)| format!("{h}:{p}"))
        .unwrap_or_else(|_| "127.0.0.1:8765".to_string());
    let headers = vec![
        ("Host".to_string(), host.clone()),
        ("Origin".to_string(), format!("http://{host}")),
    ];
    let (status, value) = post_json_headers(
        &format!("{}/api/transactions/submit", conf.dashboard_url),
        &json!({"tx": tx_value}),
        &headers,
    )?;
    if status != 200 {
        let msg = value
            .get("error")
            .and_then(Value::as_str)
            .unwrap_or("submit failed")
            .to_string();
        return Err(format!("submit rejected ({status}): {msg}"));
    }
    Ok(value)
}

/// The internal-bridge gateway EVM address (all Solana-bound locks use
/// it as `dest_evm`). Computed with fortress-core exactly as
/// `fortress/solana_bridge.py` defines it, and cross-checked against
/// the bridge-tools port.
pub fn gateway_evm_address() -> String {
    let mut obj = BTreeMap::new();
    obj.insert(
        "bridge".to_string(),
        fortress_core::json::Json::Str("fortyx-solana-gateway-v1".to_string()),
    );
    let digest = fortress_core::json::digest(&fortress_core::json::Json::Object(obj));
    let computed = format!("0x{}", &digest[..40]);
    let ported = fortress_bridge_tools::internal::solana_gateway_evm_address();
    assert_eq!(computed, ported, "gateway EVM address mismatch between cores");
    computed
}

// ---------------------------------------------------------------------------
// Owner intent verification (mirrors Python `verify_intent`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct IntentRec {
    pub lock_id: String,
    pub amount: i128,
    pub owner: String,
    pub dest_address: String,
    pub dest_mint: String,
    pub genesis: String,
    pub algorithm: String,
    pub public_key: String,
    /// The intent JSON exactly as received (payload + auth).
    pub raw: Value,
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.chars().all(|c| c.is_ascii_hexdigit())
}

pub fn verify_intent(raw: &Value) -> Result<IntentRec, String> {
    let obj = raw.as_object().ok_or("malformed bridge intent")?;
    let get_s = |k: &str| obj.get(k).and_then(Value::as_str).map(str::to_string);
    if get_s("dest_chain").as_deref() != Some(fortress_bridge_tools::solana::DEST_CHAIN)
        || get_s("cluster").as_deref() != Some(fortress_bridge_tools::solana::SOLANA_CLUSTER)
    {
        return Err("intent is not for Solana devnet".into());
    }
    let amount = obj
        .get("amount")
        .and_then(Value::as_i64)
        .filter(|n| *n > 0 && *n <= 100_000_000)
        .ok_or("invalid intent amount")? as i128;
    let genesis = get_s("genesis").ok_or("invalid genesis hash")?;
    if !is_hex64(&genesis) {
        return Err("invalid genesis hash".into());
    }
    if genesis != GENESIS_HASH {
        return Err("intent genesis is not the resident chain".into());
    }
    let lock_id = get_s("lock_id").ok_or("invalid lock id")?;
    if !is_hex64(&lock_id) {
        return Err("invalid lock id".into());
    }
    let owner = get_s("owner").ok_or("invalid intent owner")?;
    let dest_address = get_s("dest_address").ok_or("invalid dest address")?;
    fortress_bridge_tools::base58::b58decode_pubkey(&dest_address)
        .map_err(|_| "invalid dest address".to_string())?;
    let dest_mint = get_s("dest_mint").ok_or("invalid dest mint")?;
    fortress_bridge_tools::base58::b58decode_pubkey(&dest_mint)
        .map_err(|_| "invalid dest mint".to_string())?;
    if dest_mint != WFYZ_MINT_B58 {
        return Err("intent mint is not the wFYX mint".into());
    }
    let auth = obj
        .get("auth")
        .and_then(Value::as_object)
        .ok_or("malformed intent auth")?;
    if auth.len() != 3 {
        return Err("malformed intent auth".into());
    }
    let algorithm = auth
        .get("algorithm")
        .and_then(Value::as_str)
        .ok_or("malformed intent auth")?
        .to_string();
    let public_key = auth
        .get("public_key")
        .and_then(Value::as_str)
        .ok_or("malformed intent auth")?
        .to_string();
    let signature = auth
        .get("signature")
        .and_then(Value::as_str)
        .ok_or("malformed intent auth")?;
    if !fortress_core::crypto::SUPPORTED.contains(&algorithm.as_str()) {
        return Err(format!(
            "intent algorithm {algorithm} cannot be verified by the bridge services"
        ));
    }
    let derived = fortress_core::crypto::address(&algorithm, &public_key)
        .map_err(|_| "invalid sender/public key".to_string())?;
    if derived != owner {
        return Err("intent signer is not the stated owner".into());
    }
    // Rebuild the payload exactly as the signer did and verify. The
    // canonical form is the bridge-tools one (the same bytes the
    // Python coordinator and the browser wallet produce).
    let payload = fortress_bridge_tools::solana::intent_payload(
        &genesis,
        &lock_id,
        amount as u64,
        &owner,
        &dest_address,
        &dest_mint,
    );
    let mut message = fortress_bridge_tools::solana::DOMAIN_INTENT.to_vec();
    message.extend_from_slice(&fortress_bridge_tools::canonical::canonical(&payload.to_json()));
    if !fortress_core::crypto::verify(&algorithm, &public_key, &message, signature) {
        return Err("invalid intent signature".into());
    }
    Ok(IntentRec {
        lock_id,
        amount,
        owner,
        dest_address,
        dest_mint,
        genesis,
        algorithm,
        public_key,
        raw: raw.clone(),
    })
}

impl IntentRec {
    pub fn coordinator_payload(&self) -> fortress_bridge_tools::solana::IntentPayload {
        fortress_bridge_tools::solana::intent_payload(
            &self.genesis,
            &self.lock_id,
            self.amount as u64,
            &self.owner,
            &self.dest_address,
            &self.dest_mint,
        )
    }
}
