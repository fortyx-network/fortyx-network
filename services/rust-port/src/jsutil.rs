//! Helpers bridging `fortress_core::json::Json` (canonical chain data) and
//! `serde_json::Value` (HTTP responses, built in Python dict-insertion
//! order so response bytes line up with the Python services).

use fortress_core::json::Json;
use serde_json::{Map, Value};

/// Convert chain JSON to a response value (integers preserved).
pub fn v(x: &Json) -> Value {
    x.to_serde().unwrap_or(Value::Null)
}

pub fn obj() -> Map<String, Value> {
    Map::new()
}

pub fn put(map: &mut Map<String, Value>, key: &str, value: Value) {
    map.insert(key.to_string(), value);
}

pub fn s(x: &str) -> Value {
    Value::String(x.to_string())
}

pub fn i(x: i128) -> Value {
    if let Ok(n) = i64::try_from(x) {
        Value::Number(n.into())
    } else {
        Value::Number((x as u64).into())
    }
}

pub fn b(x: bool) -> Value {
    Value::Bool(x)
}

pub fn f(x: f64) -> Value {
    serde_json::Number::from_f64(x).map(Value::Number).unwrap_or(Value::Null)
}

pub fn get<'a>(j: &'a Json, key: &str) -> Option<&'a Json> {
    j.get(key)
}

/// `state[key]` as a map (empty map when absent — Python call sites use
/// `.get(key, {})` in most places; required-key sites are handled by the
/// caller checking presence where Python would raise).
pub fn map_of<'a>(j: &'a Json, key: &str) -> Option<&'a std::collections::BTreeMap<String, Json>> {
    j.get(key).and_then(|x| x.as_map())
}

pub fn map_len(j: &Json, key: &str) -> i128 {
    map_of(j, key).map(|m| m.len() as i128).unwrap_or(0)
}

/// Python `d.get(key, default)` for ints.
pub fn int_of(j: &Json, key: &str, default: i128) -> i128 {
    j.get(key).and_then(|x| x.as_int()).unwrap_or(default)
}

/// Sum of int values of a JSON map (Python `sum(d.values())` over ints).
pub fn sum_values(j: &Json) -> i128 {
    match j.as_map() {
        Some(m) => m.values().filter_map(|x| x.as_int()).sum(),
        None => 0,
    }
}

/// Python `json.dumps(payload, ensure_ascii=False, separators=(",", ":"))`.
pub fn dumps(value: &Value) -> Vec<u8> {
    serde_json::to_string(value).unwrap_or_default().into_bytes()
}

pub fn error_body(message: &str) -> Vec<u8> {
    let mut m = obj();
    put(&mut m, "error", s(message));
    dumps(&Value::Object(m))
}
