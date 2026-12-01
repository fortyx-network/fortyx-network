//! Conversions between `serde_json::Value` (FAP/API side) and
//! `fortress_core::json::Json` (chain side). Integers on-chain are i128;
//! JSON numbers that do not fit are rejected rather than truncated.

use crate::error::{FapError, FapResult};
use fortress_core::json::Json as CJson;
use serde_json::Value as SJson;
use std::collections::BTreeMap;

pub fn to_core(v: &SJson) -> FapResult<CJson> {
    Ok(match v {
        SJson::Null => CJson::Null,
        SJson::Bool(b) => CJson::Bool(*b),
        SJson::Number(n) => {
            if let Some(i) = n.as_i64() {
                CJson::Int(i as i128)
            } else if let Some(u) = n.as_u64() {
                CJson::Int(u as i128)
            } else {
                return Err(FapError::Invalid(format!(
                    "non-integer number not supported on-chain: {n}"
                )));
            }
        }
        SJson::String(s) => CJson::Str(s.clone()),
        SJson::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for it in items {
                out.push(to_core(it)?);
            }
            CJson::List(out)
        }
        SJson::Object(map) => {
            let mut out: BTreeMap<String, CJson> = BTreeMap::new();
            for (k, val) in map {
                out.insert(k.clone(), to_core(val)?);
            }
            CJson::Object(out)
        }
    })
}

pub fn to_serde(v: &CJson) -> SJson {
    match v {
        CJson::Null => SJson::Null,
        CJson::Bool(b) => SJson::Bool(*b),
        CJson::Int(i) => {
            if let Ok(n) = i64::try_from(*i) {
                SJson::Number(n.into())
            } else {
                // Never lose precision silently: fall back to string form.
                SJson::String(i.to_string())
            }
        }
        CJson::Str(s) => SJson::String(s.clone()),
        CJson::List(items) => SJson::Array(items.iter().map(to_serde).collect()),
        CJson::Object(map) => {
            let mut out = serde_json::Map::new();
            for (k, val) in map {
                out.insert(k.clone(), to_serde(val));
            }
            SJson::Object(out)
        }
    }
}

/// Build a core Json object from (key, value) pairs.
pub fn core_obj(pairs: Vec<(&str, CJson)>) -> CJson {
    let mut map: BTreeMap<String, CJson> = BTreeMap::new();
    for (k, v) in pairs {
        map.insert(k.to_string(), v);
    }
    CJson::Object(map)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_preserves_values() {
        let v = serde_json::json!({"a": 1, "b": [true, null, "x"], "c": {"d": -5}});
        let back = to_serde(&to_core(&v).unwrap());
        assert_eq!(v, back);
    }

    #[test]
    fn float_is_rejected_not_truncated() {
        assert!(to_core(&serde_json::json!(1.5)).is_err());
    }
}
