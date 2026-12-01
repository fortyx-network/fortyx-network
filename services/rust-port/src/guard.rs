//! Port of `fortress/net_guard.py` (the parts the UI services use):
//! per-IP token-bucket rate limiting and pre-parse payload bounds.
//!
//! Defaults mirror the Python module: rate 300/s, burst 600, body cap
//! 16,000,000 bytes, JSON nesting cap 64. Every trip raises the same
//! Reject messages the Python code raises.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Instant;

pub struct Reject(pub String);

fn env_float(name: &str, default: f64) -> f64 {
    match std::env::var(name) {
        Ok(v) if !v.is_empty() => v.parse::<f64>().unwrap_or(default),
        _ => default,
    }
}

fn env_int(name: &str, default: i64) -> i64 {
    match std::env::var(name) {
        Ok(v) if !v.is_empty() => v.parse::<i64>().unwrap_or(default),
        _ => default,
    }
}

pub struct RequestGuard {
    pub enabled: bool,
    pub rate_per_sec: f64,
    pub burst: f64,
    pub max_conn_per_ip: i64,
    pub max_message_bytes: usize,
    pub max_depth: i64,
    pub idle_timeout_sec: f64,
    buckets: Mutex<HashMap<String, (f64, Instant)>>,
}

impl RequestGuard {
    pub fn from_env() -> RequestGuard {
        RequestGuard {
            enabled: std::env::var("FORTYX_NET_GUARD").map(|v| v != "0").unwrap_or(true),
            rate_per_sec: env_float("FORTYX_NET_RATE_PER_SEC", 300.0).max(0.0),
            burst: env_float("FORTYX_NET_RATE_BURST", 600.0).max(1.0),
            max_conn_per_ip: env_int("FORTYX_NET_MAX_CONN_PER_IP", 32).max(1),
            max_message_bytes: env_int("FORTYX_NET_MAX_MESSAGE_BYTES", 16_000_000).max(1) as usize,
            max_depth: env_int("FORTYX_NET_MAX_DEPTH", 64).max(8),
            idle_timeout_sec: env_float("FORTYX_NET_IDLE_TIMEOUT_SEC", 8.0).max(1.0),
            buckets: Mutex::new(HashMap::new()),
        }
    }

    /// Consume one token for `ip` or raise the Python Reject message.
    pub fn check_request(&self, ip: &str) -> Result<(), Reject> {
        if !self.enabled {
            return Ok(());
        }
        let now = Instant::now();
        let allowed = {
            let mut buckets = self.buckets.lock().unwrap();
            let (tokens, last) = buckets.get(ip).copied().unwrap_or((self.burst, now));
            let elapsed = now.duration_since(last).as_secs_f64();
            let tokens = (tokens + elapsed * self.rate_per_sec).min(self.burst);
            if tokens < 1.0 {
                buckets.insert(ip.to_string(), (tokens, now));
                false
            } else {
                buckets.insert(ip.to_string(), (tokens - 1.0, now));
                true
            }
        };
        if allowed {
            Ok(())
        } else {
            Err(Reject("rate limit exceeded for peer".to_string()))
        }
    }

    /// Reject oversized or pathologically nested bodies before parsing.
    pub fn check_payload(&self, raw: &[u8]) -> Result<(), Reject> {
        if !self.enabled {
            return Ok(());
        }
        if raw.len() > self.max_message_bytes {
            return Err(Reject("request body too large".to_string()));
        }
        if max_nesting(raw, self.max_depth) > self.max_depth {
            return Err(Reject("JSON nesting too deep".to_string()));
        }
        Ok(())
    }
}

/// Cheap bracket-depth scan ignoring brackets inside JSON strings
/// (byte-for-byte port of `_max_nesting` with early exit past `limit`).
fn max_nesting(raw: &[u8], limit: i64) -> i64 {
    let mut depth: i64 = 0;
    let mut peak: i64 = 0;
    let mut in_str = false;
    let mut escaped = false;
    for &byte in raw {
        if in_str {
            if escaped {
                escaped = false;
            } else if byte == 0x5C {
                escaped = true;
            } else if byte == 0x22 {
                in_str = false;
            }
            continue;
        }
        match byte {
            0x22 => in_str = true,
            0x7B | 0x5B => {
                depth += 1;
                if depth > peak {
                    peak = depth;
                    if peak > limit {
                        return peak;
                    }
                }
            }
            0x7D | 0x5D => depth -= 1,
            _ => {}
        }
    }
    peak
}
