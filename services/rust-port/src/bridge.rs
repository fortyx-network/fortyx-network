//! Solana bridge relay client for the dashboard backend.
//!
//! The dashboard never touches bridge keys or chain writes for the
//! bridge itself: it forwards the three public bridge POSTs and the
//! status GET to the loopback bridge-relay service
//! (FORTYX_BRIDGE_RELAY_URL, default http://127.0.0.1:18777), which owns
//! the intent registry and the relay state machine. The internal
//! bridge_mint / bridge_release transactions are submitted by the relay
//! service through this backend's ordinary /api/transactions/submit
//! gateway (allowlist + BFT finalisation), so no second write path
//! exists.
//!
//! POSTs are rate limited per client IP (the public proxy adds its own
//! per-IP/global limits on top). A relay outage surfaces as 503; the
//! bridge UI treats it as "bridge temporarily unavailable", never as a
//! chain error.

use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Mutex;
use std::time::{Duration, Instant};

const IO_TIMEOUT: Duration = Duration::from_secs(30);
const POST_RATE_PER_MIN: usize = 6;

pub struct BridgeRelay {
    base_url: String,
    buckets: Mutex<HashMap<String, Vec<Instant>>>,
}

impl BridgeRelay {
    pub fn from_env() -> BridgeRelay {
        BridgeRelay {
            base_url: std::env::var("FORTYX_BRIDGE_RELAY_URL")
                .unwrap_or_else(|_| "http://127.0.0.1:18777".to_string()),
            buckets: Mutex::new(HashMap::new()),
        }
    }

    fn rate_ok(&self, client_ip: &str) -> bool {
        let now = Instant::now();
        let mut buckets = self.buckets.lock().unwrap();
        let entry = buckets.entry(client_ip.to_string()).or_default();
        entry.retain(|t| now.duration_since(*t) < Duration::from_secs(60));
        if entry.len() >= POST_RATE_PER_MIN {
            return false;
        }
        entry.push(now);
        true
    }

    fn request(&self, method: &str, path: &str, body: Option<&Value>) -> (u16, Value) {
        match self.request_raw(method, path, body) {
            Ok(v) => v,
            Err(e) => (503, json!({"error": format!("bridge relay unavailable: {e}")})),
        }
    }

    fn request_raw(&self, method: &str, path: &str, body: Option<&Value>) -> Result<(u16, Value), String> {
        let rest = self
            .base_url
            .strip_prefix("http://")
            .ok_or("bridge relay url must be http://")?;
        let (host, port) = match rest.split('/').next().unwrap_or("").split_once(':') {
            Some((h, p)) => (h.to_string(), p.parse::<u16>().map_err(|_| "relay port")?),
            None => (rest.to_string(), 80),
        };
        let mut stream = TcpStream::connect_timeout(
            &format!("{host}:{port}").parse().map_err(|_| "relay addr")?,
            Duration::from_secs(5),
        )
        .map_err(|e| format!("connect: {e}"))?;
        let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
        let _ = stream.set_write_timeout(Some(IO_TIMEOUT));
        let body_text = match body {
            Some(v) => serde_json::to_string(v).map_err(|_| "encode")?,
            None => String::new(),
        };
        let mut req = format!(
            "{method} {path} HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\n"
        );
        if body.is_some() {
            req.push_str(&format!(
                "Content-Type: application/json\r\nContent-Length: {}\r\n",
                body_text.len()
            ));
        }
        req.push_str("\r\n");
        req.push_str(&body_text);
        stream.write_all(req.as_bytes()).map_err(|e| format!("write: {e}"))?;
        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).map_err(|e| format!("read: {e}"))?;
        let text = String::from_utf8_lossy(&raw);
        let sep = text.find("\r\n\r\n").ok_or("relay response malformed")?;
        let status: u16 = text[..sep]
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        let value: Value =
            serde_json::from_str(&text[sep + 4..]).unwrap_or_else(|_| json!({"error": "relay response malformed"}));
        Ok((status, value))
    }

    /// Forward one of the public bridge POSTs. `path` is the dashboard
    /// path ("/api/bridge/intent" etc.); the relay serves the suffix
    /// ("/intent" etc.).
    pub fn forward_post(&self, client_ip: &str, path: &str, body: &Value) -> (u16, Value) {
        if !self.rate_ok(client_ip) {
            return (429, json!({"error": "bridge rate limit exceeded; retry shortly"}));
        }
        let suffix = path.strip_prefix("/api/bridge").unwrap_or(path);
        self.request("POST", suffix, Some(body))
    }

    pub fn status(&self, lock_id: &str) -> (u16, Value) {
        self.request("GET", &format!("/status?lock_id={lock_id}"), None)
    }
}
