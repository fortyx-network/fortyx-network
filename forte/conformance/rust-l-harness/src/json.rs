//! Canonical JSON value model, byte-compatible with Python's
//! `json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
//! allow_nan=False)` as used by `fortress.crypto.canonical`.
//!
//! Design notes (see docs/RUST_CORE_DESIGN_20261117.md):
//! - Objects are `BTreeMap<String, Json>`: Rust `String` ordering is bytewise,
//!   which for UTF-8 equals Python's code-point ordering of `str` keys.
//! - Integers are `i128`. Protocol values are capped well below this
//!   (amounts < 2^63, FORTE storage < 2^64); non-integer JSON numbers are
//!   rejected at load time (they cannot appear in any valid chain object:
//!   every numeric protocol field is int-typed by the Python validators).
//! - Booleans are a distinct variant: Python `type(x) is int` excludes
//!   `bool`, and canonical encodings differ (`true` vs `1`).

use sha3::{Digest, Sha3_256};
use std::collections::BTreeMap;
use std::fmt::Write as _;

#[derive(Clone, Debug, PartialEq)]
pub enum Json {
    Null,
    Bool(bool),
    Int(i128),
    Str(String),
    List(Vec<Json>),
    Object(BTreeMap<String, Json>),
}

pub type Map = BTreeMap<String, Json>;

/// v1.7.8: one value of `Json::canonical_object_parts`.
pub enum CanonPart<'a> {
    Value(&'a Json),
    /// Already-canonical encoding of a value (valid UTF-8 JSON text).
    Raw(&'a str),
}

impl Json {
    pub fn obj() -> Json {
        Json::Object(BTreeMap::new())
    }

    pub fn from_serde(v: &serde_json::Value) -> Result<Json, String> {
        match v {
            serde_json::Value::Null => Ok(Json::Null),
            serde_json::Value::Bool(b) => Ok(Json::Bool(*b)),
            serde_json::Value::Number(n) => {
                if let Some(i) = n.as_i64() {
                    Ok(Json::Int(i as i128))
                } else if let Some(u) = n.as_u64() {
                    Ok(Json::Int(u as i128))
                } else {
                    Err(format!("non-integer or out-of-range JSON number: {n}"))
                }
            }
            serde_json::Value::String(s) => Ok(Json::Str(s.clone())),
            serde_json::Value::Array(items) => {
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    out.push(Json::from_serde(item)?);
                }
                Ok(Json::List(out))
            }
            serde_json::Value::Object(map) => {
                let mut out = BTreeMap::new();
                for (k, item) in map {
                    out.insert(k.clone(), Json::from_serde(item)?);
                }
                Ok(Json::Object(out))
            }
        }
    }

    pub fn parse(text: &str) -> Result<Json, String> {
        let v: serde_json::Value =
            serde_json::from_str(text).map_err(|e| format!("invalid JSON: {e}"))?;
        Json::from_serde(&v)
    }

    pub fn to_serde(&self) -> Result<serde_json::Value, String> {
        match self {
            Json::Null => Ok(serde_json::Value::Null),
            Json::Bool(b) => Ok(serde_json::Value::Bool(*b)),
            Json::Int(i) => {
                if *i >= i64::MIN as i128 && *i <= i64::MAX as i128 {
                    Ok(serde_json::Value::Number((*i as i64).into()))
                } else if *i >= 0 && *i <= u64::MAX as i128 {
                    Ok(serde_json::Value::Number((*i as u64).into()))
                } else {
                    Err(format!("integer out of JSON range: {i}"))
                }
            }
            Json::Str(s) => Ok(serde_json::Value::String(s.clone())),
            Json::List(items) => {
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    out.push(item.to_serde()?);
                }
                Ok(serde_json::Value::Array(out))
            }
            Json::Object(map) => {
                let mut out = serde_json::Map::new();
                for (k, item) in map {
                    out.insert(k.clone(), item.to_serde()?);
                }
                Ok(serde_json::Value::Object(out))
            }
        }
    }

    /// Python `fortress.crypto.canonical`: exact bytes of
    /// json.dumps(..., sort_keys, separators, ensure_ascii, allow_nan=False).
    pub fn canonical(&self) -> Vec<u8> {
        let mut out = String::new();
        self.write_canonical(&mut out);
        out.into_bytes()
    }

    /// v1.7.8: canonical bytes of an object given as borrowed parts
    /// (no deep copy of the values).  `Raw` parts must already be the
    /// canonical encoding of a value.  Keys are sorted exactly like the
    /// `Map` (BTreeMap<String>) iteration order, so the output equals
    /// `Json::Object(map).canonical()` for the same entries; duplicate
    /// keys are a caller error and are rejected with None.
    pub fn canonical_object_parts(parts: &[(&str, CanonPart<'_>)]) -> Option<Vec<u8>> {
        let mut sorted: Vec<&(&str, CanonPart<'_>)> = parts.iter().collect();
        sorted.sort_by(|a, b| a.0.cmp(b.0));
        if sorted.windows(2).any(|w| w[0].0 == w[1].0) {
            return None;
        }
        let mut out = String::new();
        out.push('{');
        for (idx, (k, part)) in sorted.into_iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            write_py_string(k, &mut out);
            out.push(':');
            match part {
                CanonPart::Value(v) => v.write_canonical(&mut out),
                CanonPart::Raw(raw) => out.push_str(raw),
            }
        }
        out.push('}');
        Some(out.into_bytes())
    }

    fn write_canonical(&self, out: &mut String) {
        match self {
            Json::Null => out.push_str("null"),
            Json::Bool(true) => out.push_str("true"),
            Json::Bool(false) => out.push_str("false"),
            Json::Int(i) => {
                let _ = write!(out, "{i}");
            }
            Json::Str(s) => write_py_string(s, out),
            Json::List(items) => {
                out.push('[');
                for (idx, item) in items.iter().enumerate() {
                    if idx > 0 {
                        out.push(',');
                    }
                    item.write_canonical(out);
                }
                out.push(']');
            }
            Json::Object(map) => {
                out.push('{');
                for (idx, (k, item)) in map.iter().enumerate() {
                    if idx > 0 {
                        out.push(',');
                    }
                    write_py_string(k, out);
                    out.push(':');
                    item.write_canonical(out);
                }
                out.push('}');
            }
        }
    }

    // -- typed accessors mirroring Python strict type checks ----------------

    pub fn as_map(&self) -> Option<&Map> {
        match self {
            Json::Object(m) => Some(m),
            _ => None,
        }
    }

    pub fn as_map_mut(&mut self) -> Option<&mut Map> {
        match self {
            Json::Object(m) => Some(m),
            _ => None,
        }
    }

    pub fn as_list(&self) -> Option<&Vec<Json>> {
        match self {
            Json::List(items) => Some(items),
            _ => None,
        }
    }

    pub fn as_list_mut(&mut self) -> Option<&mut Vec<Json>> {
        match self {
            Json::List(items) => Some(items),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Json::Str(s) => Some(s),
            _ => None,
        }
    }

    /// Python `type(x) is int` (booleans excluded).
    pub fn as_int(&self) -> Option<i128> {
        match self {
            Json::Int(i) => Some(*i),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Json::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub fn get(&self, key: &str) -> Option<&Json> {
        self.as_map().and_then(|m| m.get(key))
    }

    pub fn get_mut(&mut self, key: &str) -> Option<&mut Json> {
        self.as_map_mut().and_then(|m| m.get_mut(key))
    }

    pub fn keys(&self) -> Option<Vec<String>> {
        self.as_map().map(|m| m.keys().cloned().collect())
    }

    /// Exact key-set equality (Python `set(d) != {...}` checks).
    pub fn key_set_eq(&self, expected: &[&str]) -> bool {
        match self.as_map() {
            Some(m) => {
                m.len() == expected.len() && expected.iter().all(|k| m.contains_key(*k))
            }
            None => false,
        }
    }
}

/// Python `json.dumps` string escaping with ensure_ascii=True:
/// named escapes for \\ \" \n \r \t \b \f, \u00XX for other control chars,
/// \uXXXX for every char > 0x7E (astral chars as surrogate pairs),
/// lowercase hex digits.
fn write_py_string(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 || (c as u32) > 0x7e => {
                let cp = c as u32;
                if cp > 0xffff {
                    let v = cp - 0x10000;
                    let hi = 0xd800 + (v >> 10);
                    let lo = 0xdc00 + (v & 0x3ff);
                    let _ = write!(out, "\\u{hi:04x}\\u{lo:04x}");
                } else {
                    let _ = write!(out, "\\u{cp:04x}");
                }
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Python `fortress.crypto.digest`: sha3_256(canonical(obj)) as hex.
pub fn digest(value: &Json) -> String {
    let mut hasher = Sha3_256::new();
    hasher.update(value.canonical());
    hex::encode(hasher.finalize())
}

pub fn sha3_256_hex(data: &[u8]) -> String {
    let mut hasher = Sha3_256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

pub fn sha3_256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha3_256::new();
    hasher.update(data);
    hasher.finalize().into()
}

#[cfg(test)]
mod canon_parts_tests {
    use super::*;

    /// v1.7.8 (fix 4/5): borrowed/spliced object encoding equals the
    /// canonical encoding of the equivalent owned object.
    #[test]
    fn canonical_object_parts_matches_canonical() {
        let mut inner = Map::new();
        inner.insert("b".into(), Json::List(vec![Json::Int(-3), Json::Str("\u{e9}\"x\n".into())]));
        inner.insert("a".into(), Json::Null);
        let inner = Json::Object(inner);
        let list = Json::List(vec![inner.clone(), Json::Bool(true), Json::Int(170141183460469231731687303715884105727)]);
        let raw = String::from_utf8(list.canonical()).unwrap();
        let mut owned = Map::new();
        owned.insert("zeta".into(), inner.clone());
        owned.insert("Alpha".into(), Json::Str("\u{1F600}".into()));
        owned.insert("mid".into(), list.clone());
        owned.insert("_".into(), Json::Int(0));
        let expect = Json::Object(owned).canonical();
        let got = Json::canonical_object_parts(&[
            ("zeta", CanonPart::Value(&inner)),
            ("mid", CanonPart::Raw(&raw)),
            ("_", CanonPart::Value(&Json::Int(0))),
            ("Alpha", CanonPart::Value(&Json::Str("\u{1F600}".into()))),
        ])
        .unwrap();
        assert_eq!(got, expect);
        assert!(Json::canonical_object_parts(&[
            ("a", CanonPart::Value(&Json::Null)),
            ("a", CanonPart::Value(&Json::Null)),
        ])
        .is_none());
        assert_eq!(Json::canonical_object_parts(&[]).unwrap(), Json::obj().canonical());
    }
}
