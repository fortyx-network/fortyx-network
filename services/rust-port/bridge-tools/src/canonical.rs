//! Canonical JSON + digest, ported from `fortress/crypto.py`:
//!
//! ```python
//! def canonical(obj): return json.dumps(obj, sort_keys=True,
//!     separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode()
//! def digest(obj):    return hashlib.sha3_256(canonical(obj)).hexdigest()
//! ```
//!
//! Only the JSON value shapes the bridge code actually digests are
//! modelled (null / bool / integer / string / array / string-keyed
//! object).  String escaping replicates CPython's
//! `json.dumps(..., ensure_ascii=True)` exactly, including `\uXXXX`
//! escapes for everything outside printable ASCII and surrogate pairs
//! for astral characters.

use sha3::{Digest, Sha3_256};

use crate::hex_encode;

#[derive(Debug, Clone, PartialEq)]
pub enum Json {
    Null,
    Bool(bool),
    /// Python ints are arbitrary precision; every value digested by the
    /// bridge code fits comfortably in i128.
    Int(i128),
    Str(String),
    Array(Vec<Json>),
    Object(Vec<(String, Json)>),
}

impl From<&str> for Json {
    fn from(s: &str) -> Self {
        Json::Str(s.to_string())
    }
}
impl From<String> for Json {
    fn from(s: String) -> Self {
        Json::Str(s)
    }
}
impl From<i128> for Json {
    fn from(n: i128) -> Self {
        Json::Int(n)
    }
}
impl From<u64> for Json {
    fn from(n: u64) -> Self {
        Json::Int(n as i128)
    }
}
impl From<i64> for Json {
    fn from(n: i64) -> Self {
        Json::Int(n as i128)
    }
}

fn escape_into(out: &mut Vec<u8>, s: &str) {
    out.push(b'"');
    for c in s.chars() {
        match c {
            '"' => out.extend_from_slice(b"\\\""),
            '\\' => out.extend_from_slice(b"\\\\"),
            '\n' => out.extend_from_slice(b"\\n"),
            '\r' => out.extend_from_slice(b"\\r"),
            '\t' => out.extend_from_slice(b"\\t"),
            '\u{08}' => out.extend_from_slice(b"\\b"),
            '\u{0C}' => out.extend_from_slice(b"\\f"),
            c if (' '..='~').contains(&c) => out.push(c as u8),
            c => {
                let n = c as u32;
                if n <= 0xFFFF {
                    out.extend_from_slice(format!("\\u{n:04x}").as_bytes());
                } else {
                    // Astral plane: CPython emits a UTF-16 surrogate pair.
                    let v = n - 0x1_0000;
                    let hi = 0xD800 + (v >> 10);
                    let lo = 0xDC00 + (v & 0x3FF);
                    out.extend_from_slice(format!("\\u{hi:04x}\\u{lo:04x}").as_bytes());
                }
            }
        }
    }
    out.push(b'"');
}

fn write_canonical(out: &mut Vec<u8>, value: &Json) {
    match value {
        Json::Null => out.extend_from_slice(b"null"),
        Json::Bool(true) => out.extend_from_slice(b"true"),
        Json::Bool(false) => out.extend_from_slice(b"false"),
        Json::Int(n) => out.extend_from_slice(n.to_string().as_bytes()),
        Json::Str(s) => escape_into(out, s),
        Json::Array(items) => {
            out.push(b'[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                write_canonical(out, item);
            }
            out.push(b']');
        }
        Json::Object(pairs) => {
            // CPython sort_keys sorts by Unicode code point; sorting
            // Rust chars (Unicode scalar values) is the same order.
            let mut sorted: Vec<&(String, Json)> = pairs.iter().collect();
            sorted.sort_by(|a, b| a.0.chars().cmp(b.0.chars()));
            out.push(b'{');
            for (i, (key, val)) in sorted.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                escape_into(out, key);
                out.push(b':');
                write_canonical(out, val);
            }
            out.push(b'}');
        }
    }
}

/// `fortress/crypto.py::canonical`
pub fn canonical(value: &Json) -> Vec<u8> {
    let mut out = Vec::new();
    write_canonical(&mut out, value);
    out
}

/// `fortress/crypto.py::digest` -- SHA3-256 hex of the canonical form.
pub fn digest(value: &Json) -> String {
    let mut hasher = Sha3_256::new();
    hasher.update(canonical(value));
    hex_encode(&hasher.finalize())
}
