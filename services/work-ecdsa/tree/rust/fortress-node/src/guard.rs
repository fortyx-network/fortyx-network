//! Port of `fortress.net_guard.RequestGuard` (per-IP token bucket over
//! logical requests, per-IP connection cap, pre-parse payload bounds),
//! with the same FORTYX_NET_* environment knobs and defaults.  Security
//! log recording is omitted (it is a local side file, not wire-visible).

use fortress_core::Reject;
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Instant;

pub struct RequestGuard {
    pub enabled: bool,
    rate_per_sec: f64,
    burst: f64,
    max_conn_per_ip: i64,
    max_message_bytes: usize,
    max_depth: i64,
    pub idle_timeout_sec: f64,
    buckets: Mutex<HashMap<String, (f64, Instant)>>,
    conns: Mutex<HashMap<String, i64>>,
}

fn env_float(name: &str, default: f64) -> f64 {
    match std::env::var(name) {
        Ok(v) if !v.is_empty() => v.parse().unwrap_or(default),
        _ => default,
    }
}

fn env_int(name: &str, default: i64) -> i64 {
    match std::env::var(name) {
        Ok(v) if !v.is_empty() => v.parse().unwrap_or(default),
        _ => default,
    }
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
            conns: Mutex::new(HashMap::new()),
        }
    }

    pub fn check_request(&self, ip: &str) -> Result<(), Reject> {
        if !self.enabled {
            return Ok(());
        }
        let now = Instant::now();
        let allowed = {
            let mut buckets = self.buckets.lock().unwrap();
            let (tokens, last) = buckets.get(ip).copied().unwrap_or((self.burst, now));
            let tokens =
                (tokens + now.duration_since(last).as_secs_f64() * self.rate_per_sec)
                    .min(self.burst);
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
            Err(Reject::new("rate limit exceeded for peer"))
        }
    }

    pub fn acquire_conn(&self, ip: &str) -> bool {
        if !self.enabled {
            return true;
        }
        let mut conns = self.conns.lock().unwrap();
        let current = conns.get(ip).copied().unwrap_or(0);
        if current >= self.max_conn_per_ip {
            return false;
        }
        conns.insert(ip.to_string(), current + 1);
        true
    }

    pub fn release_conn(&self, ip: &str) {
        if !self.enabled {
            return;
        }
        let mut conns = self.conns.lock().unwrap();
        let current = conns.get(ip).copied().unwrap_or(0);
        if current <= 1 {
            conns.remove(ip);
        } else {
            conns.insert(ip.to_string(), current - 1);
        }
    }

    pub fn check_payload(&self, raw: &[u8]) -> Result<(), Reject> {
        if !self.enabled {
            return Ok(());
        }
        if raw.len() > self.max_message_bytes {
            return Err(Reject::new("request body too large"));
        }
        if max_nesting(raw, self.max_depth) > self.max_depth {
            return Err(Reject::new("JSON nesting too deep"));
        }
        Ok(())
    }
}

/// `net_guard._max_nesting`: bracket scan ignoring string contents.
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn depth_scan_ignores_string_contents() {
        let guard = RequestGuard::from_env();
        let mut body = b"{\"s\":\"".to_vec();
        body.extend(std::iter::repeat(b'{').take(500));
        body.extend_from_slice(b"\"}");
        assert!(guard.check_payload(&body).is_ok());
        let mut deep = vec![b'['; 100];
        deep.push(b'1');
        deep.extend(std::iter::repeat(b']').take(100));
        assert!(guard.check_payload(&deep).is_err());
    }
}
