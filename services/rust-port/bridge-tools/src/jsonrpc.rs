//! Shared JSON-RPC plumbing for `SolanaRPC` / `NearRPC`, mirroring
//! the two Python `rpc()` implementations (which are line-for-line
//! the same apart from the name prefix and the response size cap):
//!
//! * payload `{"jsonrpc":"2.0","id":N,"method":M,"params":P}` with
//!   compact separators, ids counting from 1 per client;
//! * redirects raise `{prefix} RPC redirect denied` (here: the
//!   transport never follows redirects, so a 3xx status maps to that
//!   error, the same place Python's handler raises it);
//! * other transport problems raise `{prefix} RPC transport failure:
//!   ...` -- the free-text tail is the Python exception's text there
//!   and this port's socket error text here (not byte-stable across
//!   implementations, and never asserted byte-for-byte);
//! * a body longer than the cap raises `{prefix} RPC response
//!   oversized`; a non-object document or a mismatched id raises
//!   `{prefix} RPC response malformed`; an `error` member raises
//!   `{prefix} RPC error: {python-repr}`.
//!
//! One honest divergence: a body that is not JSON at all raises
//! CPython's `json.JSONDecodeError` in Python (it escapes `rpc()`
//! unwrapped).  This port maps the common cases to CPython's message
//! shape (`Expecting value: line .. column .. (char ..)`); exotic
//! JSON syntax errors may word the message differently.

use serde_json::Value;

use crate::pyjson::{dumps_compact, py_repr};
use crate::transport::{Transport, TransportOutcome};
use crate::{BridgeError, Result};

/// Minimal `urlsplit` for endpoint validation: returns
/// (scheme, lowercase host, has_username, has_password, has_fragment).
pub fn endpoint_parts(url: &str) -> (String, String, bool, bool, bool) {
    let (scheme, rest) = match url.split_once("://") {
        Some((s, r)) => (s.to_ascii_lowercase(), r),
        None => (String::new(), url),
    };
    let authority_end = rest
        .find(|c| c == '/' || c == '?' || c == '#')
        .unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    let has_fragment = rest[authority_end..]
        .split_once('#')
        .map_or(false, |(_, frag)| !frag.is_empty());
    let (userinfo, hostport) = match authority.rsplit_once('@') {
        Some((ui, hp)) => (Some(ui), hp),
        None => (None, authority),
    };
    let (has_user, has_pass) = match userinfo {
        Some(ui) => {
            let (u, p) = match ui.split_once(':') {
                Some((u, p)) => (u, Some(p)),
                None => (ui, None),
            };
            (!u.is_empty(), p.map_or(false, |p| !p.is_empty()))
        }
        None => (false, false),
    };
    let host = if let Some(stripped) = hostport.strip_prefix('[') {
        stripped.split(']').next().unwrap_or("").to_ascii_lowercase()
    } else {
        hostport
            .rsplit_once(':')
            .map_or(hostport, |(h, _)| h)
            .to_ascii_lowercase()
    };
    (scheme, host, has_user, has_pass, has_fragment)
}

pub fn is_loopback_host(host: &str) -> bool {
    matches!(host, "127.0.0.1" | "localhost" | "::1")
}

/// One JSON-RPC call against `endpoint` through `transport`.
#[allow(clippy::too_many_arguments)]
pub fn rpc_call(
    transport: &dyn Transport,
    endpoint: &str,
    id: u64,
    method: &str,
    params: Value,
    cap: usize,
    prefix: &str,
    timeout_secs: u64,
) -> Result<Value> {
    let payload = serde_json::json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": method,
        "params": params,
    });
    let body = dumps_compact(&payload);
    let (status, raw) = match transport.post(endpoint, &body, timeout_secs) {
        TransportOutcome::Received { status, body } => (status, body),
        TransportOutcome::Failed(msg) => {
            return Err(BridgeError::new(format!(
                "{prefix} RPC transport failure: {msg}"
            )));
        }
    };
    if (300..400).contains(&status) {
        return Err(BridgeError::new(format!("{prefix} RPC redirect denied")));
    }
    if status != 200 {
        // urllib raises HTTPError for non-2xx, which rpc() wraps as a
        // transport failure.
        return Err(BridgeError::new(format!(
            "{prefix} RPC transport failure: HTTP status {status}"
        )));
    }
    if raw.len() > cap {
        return Err(BridgeError::new(format!("{prefix} RPC response oversized")));
    }
    let doc: Value = match serde_json::from_slice(&raw) {
        Ok(doc) => doc,
        Err(err) => {
            return Err(BridgeError::new(cpython_json_error(&raw, &err)));
        }
    };
    if !doc.is_object() || !id_matches(&doc["id"], id) {
        return Err(BridgeError::new(format!("{prefix} RPC response malformed")));
    }
    if let Some(error) = doc.get("error") {
        return Err(BridgeError::new(format!(
            "{prefix} RPC error: {}",
            py_repr(error)
        )));
    }
    Ok(doc.get("result").cloned().unwrap_or(Value::Null))
}

fn id_matches(value: &Value, id: u64) -> bool {
    // Python `doc.get("id") != self._id`: numeric equality crosses
    // int/float (1 == 1.0), everything else must be the exact int.
    match value {
        Value::Number(n) => {
            if let Some(u) = n.as_u64() {
                u == id
            } else if let Some(f) = n.as_f64() {
                f == id as f64
            } else {
                false
            }
        }
        _ => false,
    }
}

/// Approximate CPython `json.JSONDecodeError` wording for the common
/// failure (document does not start with a JSON value).
pub(crate) fn cpython_json_error(raw: &[u8], err: &serde_json::Error) -> String {
    let text = String::from_utf8_lossy(raw);
    let trimmed = text.trim_start();
    if trimmed.is_empty()
        || !(trimmed.starts_with('{')
            || trimmed.starts_with('[')
            || trimmed.starts_with('"')
            || trimmed.starts_with(|c: char| c.is_ascii_digit() || c == '-')
            || trimmed.starts_with("true")
            || trimmed.starts_with("false")
            || trimmed.starts_with("null"))
    {
        let line = err.line().max(1);
        let col = err.column().max(1);
        let char_pos = if line == 1 { col - 1 } else { col - 1 };
        return format!("Expecting value: line {line} column {col} (char {char_pos})");
    }
    format!("JSON decode error: {err}")
}
