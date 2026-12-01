//! CPython-compatible JSON *text* behaviours that the Python bridge
//! tools expose through their outputs:
//!
//! * [`py_repr`] -- `repr()`/`str()` of the JSON-shaped values that
//!   appear inside RPC error messages (`f"Solana RPC error: {error}"`
//!   formats the decoded error object with Python's dict repr).
//! * [`py_dumps`] -- `json.dumps(..., ensure_ascii=True)` with the
//!   default separators (and the `indent=2` layout the watch CLI
//!   prints), used for the observation-store body bytes.
//! * [`dumps_compact`] -- `json.dumps(..., separators=(",", ":"))`
//!   in document order (no key sorting): the JSON-RPC request payloads.
//!
//! Only the value shapes JSON itself has are supported.  Float
//! formatting follows serde_json's shortest-round-trip rendering,
//! which agrees with CPython `repr` for the values these tools carry.

use serde_json::Value;

/// Escape a string the way CPython `json.dumps(..., ensure_ascii=True)`
/// does (same rules as `canonical.rs`, which see).
fn escape_json_into(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0C}' => out.push_str("\\f"),
            c if (' '..='~').contains(&c) => out.push(c),
            c => {
                let n = c as u32;
                if n <= 0xFFFF {
                    out.push_str(&format!("\\u{n:04x}"));
                } else {
                    let v = n - 0x1_0000;
                    let hi = 0xD800 + (v >> 10);
                    let lo = 0xDC00 + (v & 0x3FF);
                    out.push_str(&format!("\\u{hi:04x}\\u{lo:04x}"));
                }
            }
        }
    }
    out.push('"');
}

fn write_number(out: &mut String, v: &Value) {
    // serde_json renders integers exactly and f64 shortest-round-trip.
    out.push_str(&v.to_string());
}

/// Non-indent layout: default separators (", " between items, ": "
/// after keys).  The indent layout lives in `write_dumps_pretty`.
fn write_dumps(out: &mut String, v: &Value, sort_keys: bool) {
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Number(_) => write_number(out, v),
        Value::String(s) => escape_json_into(out, s),
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                write_dumps(out, item, sort_keys);
            }
            out.push(']');
        }
        Value::Object(map) => {
            let mut pairs: Vec<(&String, &Value)> = map.iter().collect();
            if sort_keys {
                pairs.sort_by(|a, b| a.0.chars().cmp(b.0.chars()));
            }
            out.push('{');
            for (i, (key, val)) in pairs.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                escape_json_into(out, key);
                out.push_str(": ");
                write_dumps(out, val, sort_keys);
            }
            out.push('}');
        }
    }
}

/// `json.dumps(value, sort_keys=..., ensure_ascii=True)` with default
/// separators, or the `indent=2` layout when `indent` is set (in the
/// indented layout CPython drops the space after ',' in favour of the
/// newline, and keeps ': ' after keys).
pub fn py_dumps(value: &Value, sort_keys: bool, indent: Option<usize>) -> String {
    let mut out = String::new();
    if let Some(n) = indent {
        write_dumps_pretty(&mut out, value, sort_keys, n, 0);
    } else {
        write_dumps(&mut out, value, sort_keys);
    }
    out
}

fn write_dumps_pretty(out: &mut String, v: &Value, sort_keys: bool, indent: usize, depth: usize) {
    match v {
        Value::Array(items) if !items.is_empty() => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push('\n');
                out.push_str(&" ".repeat(indent * (depth + 1)));
                write_dumps_pretty(out, item, sort_keys, indent, depth + 1);
            }
            out.push('\n');
            out.push_str(&" ".repeat(indent * depth));
            out.push(']');
        }
        Value::Object(map) if !map.is_empty() => {
            let mut pairs: Vec<(&String, &Value)> = map.iter().collect();
            if sort_keys {
                pairs.sort_by(|a, b| a.0.chars().cmp(b.0.chars()));
            }
            out.push('{');
            for (i, (key, val)) in pairs.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push('\n');
                out.push_str(&" ".repeat(indent * (depth + 1)));
                escape_json_into(out, key);
                out.push_str(": ");
                write_dumps_pretty(out, val, sort_keys, indent, depth + 1);
            }
            out.push('\n');
            out.push_str(&" ".repeat(indent * depth));
            out.push('}');
        }
        _ => write_dumps(out, v, sort_keys),
    }
}

/// `json.dumps(value, separators=(",", ":"))` in document order --
/// the JSON-RPC request payload encoding of both RPC clients.
pub fn dumps_compact(value: &Value) -> Vec<u8> {
    let mut out = String::new();
    write_compact(&mut out, value);
    out.into_bytes()
}

fn write_compact(out: &mut String, v: &Value) {
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Number(_) => write_number(out, v),
        Value::String(s) => escape_json_into(out, s),
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_compact(out, item);
            }
            out.push(']');
        }
        Value::Object(map) => {
            out.push('{');
            for (i, (key, val)) in map.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                escape_json_into(out, key);
                out.push(':');
                write_compact(out, val);
            }
            out.push('}');
        }
    }
}

// ---------------------------------------------------------------------------
// CPython repr (used by f-string interpolation of dict/list values)
// ---------------------------------------------------------------------------

fn repr_str_into(out: &mut String, s: &str) {
    // CPython prefers single quotes; switches to double quotes when the
    // string contains a single quote but no double quote.
    let quote = if s.contains('\'') && !s.contains('"') { '"' } else { '\'' };
    out.push(quote);
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c == quote => {
                out.push('\\');
                out.push(c);
            }
            c if (' '..='~').contains(&c) => out.push(c),
            c => {
                let n = c as u32;
                if n < 0x100 {
                    out.push_str(&format!("\\x{n:02x}"));
                } else if n <= 0xFFFF {
                    out.push_str(&format!("\\u{n:04x}"));
                } else {
                    out.push_str(&format!("\\U{n:08x}"));
                }
            }
        }
    }
    out.push(quote);
}

/// CPython `repr()` of a JSON-shaped value (dict/list/str/int/float/
/// bool/None), as produced when a Python f-string interpolates the
/// decoded JSON-RPC error object into an exception message.
pub fn py_repr(v: &Value) -> String {
    let mut out = String::new();
    write_repr(&mut out, v);
    out
}

fn write_repr(out: &mut String, v: &Value) {
    match v {
        Value::Null => out.push_str("None"),
        Value::Bool(true) => out.push_str("True"),
        Value::Bool(false) => out.push_str("False"),
        Value::Number(_) => write_number(out, v),
        Value::String(s) => repr_str_into(out, s),
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                write_repr(out, item);
            }
            out.push(']');
        }
        Value::Object(map) => {
            out.push('{');
            for (i, (key, val)) in map.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                repr_str_into(out, key);
                out.push_str(": ");
                write_repr(out, val);
            }
            out.push('}');
        }
    }
}
