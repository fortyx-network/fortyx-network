//! Python `json.dumps(obj)` (default separators, `ensure_ascii=True`)
//! compatible serializer for serde_json::Value.
//!
//! The Python sampler appends `json.dumps(sample) + "\n"` to samples.jsonl,
//! i.e. `{"key": value, "key2": value2}` with ", " / ": " separators and
//! non-ASCII escaped as \uXXXX (surrogate pairs for astral characters).
//! serde_json's own serializer uses compact separators and leaves non-ASCII
//! raw, so a small custom writer is needed for byte-level parity.

use serde_json::Value;

pub fn dumps(v: &Value) -> String {
    let mut s = String::new();
    write_value(v, &mut s);
    s
}

fn write_value(v: &Value, out: &mut String) {
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => out.push_str(&number_str(n)),
        Value::String(s) => write_string(s, out),
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                write_value(item, out);
            }
            out.push(']');
        }
        Value::Object(map) => {
            out.push('{');
            for (i, (k, val)) in map.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                write_string(k, out);
                out.push_str(": ");
                write_value(val, out);
            }
            out.push('}');
        }
    }
}

pub fn number_str(n: &serde_json::Number) -> String {
    if let Some(f) = n.as_f64() {
        if n.is_f64() {
            return float_str(f);
        }
    }
    n.to_string()
}

/// Python `repr(float)` / `str(float)`: shortest round-trip decimal.
/// serde_json::Number (ryu) already produces the shortest form and keeps a
/// trailing ".0" for integral floats, matching CPython for the magnitudes
/// this sampler records (days-remaining, millisecond timings, CPU %).
/// CPython switches to exponent notation only outside ~[1e-4, 1e16), which
/// none of the recorded fields reach.
pub fn float_str(f: f64) -> String {
    if f.is_nan() {
        return "NaN".to_string();
    }
    if f.is_infinite() {
        return if f > 0.0 { "Infinity" } else { "-Infinity" }.to_string();
    }
    match serde_json::Number::from_f64(f) {
        Some(n) => n.to_string(),
        None => format!("{f}"),
    }
}

fn write_string(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 || (c as u32) == 0x7f => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c if (c as u32) < 0x7f => out.push(c),
            c => {
                let u = c as u32;
                if u <= 0xffff {
                    out.push_str(&format!("\\u{:04x}", u));
                } else {
                    // Astral plane: Python emits a UTF-16 surrogate pair.
                    let v = u - 0x10000;
                    let hi = 0xd800 + (v >> 10);
                    let lo = 0xdc00 + (v & 0x3ff);
                    out.push_str(&format!("\\u{:04x}\\u{:04x}", hi, lo));
                }
            }
        }
    }
    out.push('"');
}
