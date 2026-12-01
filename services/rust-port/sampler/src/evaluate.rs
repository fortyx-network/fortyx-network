//! Faithful port of `evaluate(sample, prev)` from stability-24h/sample.py.
//! Anomaly objects are built with the same key insertion order as the Python
//! dict literals (`kind`, optional `severity`, `detail`) so that the JSONL
//! output is byte-identical.

use serde_json::{Map, Value};

use crate::pydump::float_str;
use crate::pyrepr::{py_repr, py_str, truthy};

fn get<'a>(v: &'a Value, key: &str) -> Option<&'a Value> {
    v.as_object().and_then(|m| m.get(key))
}

fn as_int(v: &Value) -> i64 {
    v.as_i64()
        .or_else(|| v.as_u64().map(|u| u as i64))
        .or_else(|| v.as_f64().map(|f| f as i64))
        .unwrap_or(0)
}

fn anomaly(kind: &str, detail: String) -> Value {
    let mut m = Map::new();
    m.insert("kind".to_string(), Value::String(kind.to_string()));
    m.insert("detail".to_string(), Value::String(detail));
    Value::Object(m)
}

fn anomaly_info(kind: &str, detail: String) -> Value {
    let mut m = Map::new();
    m.insert("kind".to_string(), Value::String(kind.to_string()));
    m.insert("severity".to_string(), Value::String("info".to_string()));
    m.insert("detail".to_string(), Value::String(detail));
    Value::Object(m)
}

/// tip heights per node, in document order: [(name, tip_height), ...]
fn tips_of(sample: &Value) -> Vec<(String, i64)> {
    let mut out = Vec::new();
    if let Some(nodes) = get(sample, "nodes").and_then(|n| n.as_object()) {
        for (name, node) in nodes {
            let tip = get(node, "tip_height").map(as_int).unwrap_or(0);
            out.push((name.clone(), tip));
        }
    }
    out
}

fn cert_days(sample: &Value) -> f64 {
    get(sample, "certs")
        .and_then(|c| get(c, "node0.pem"))
        .and_then(|leaf| get(leaf, "days_remaining"))
        .and_then(|d| d.as_f64())
        .unwrap_or(0.0)
}

pub fn evaluate(sample: &Value, prev: Option<&Value>) -> Vec<Value> {
    let mut out: Vec<Value> = Vec::new();
    let ag = get(sample, "agreement").cloned().unwrap_or(Value::Null);

    // if ag["mismatch_heights"]:
    let mismatch = get(&ag, "mismatch_heights").cloned().unwrap_or(Value::Null);
    if let Some(arr) = mismatch.as_array() {
        if !arr.is_empty() {
            out.push(anomaly("root_mismatch", format!("heights {}", py_repr(&mismatch))));
        }
    }

    let tip_max = get(&ag, "tip_max").map(as_int).unwrap_or(0);
    let finalized = get(&ag, "finalized_height").map(as_int).unwrap_or(0);
    let tip_lag = get(&ag, "tip_lag").map(as_int).unwrap_or(0);

    // if ag["tip_lag"] > 0:
    if tip_lag > 0 {
        out.push(anomaly(
            "finality_lag",
            format!("tip_max={tip_max} finalized={finalized}"),
        ));
    }

    // tips divergence
    let tips = tips_of(sample);
    {
        let mut distinct: Vec<i64> = tips.iter().map(|(_, t)| *t).collect();
        distinct.sort_unstable();
        distinct.dedup();
        if distinct.len() > 1 {
            let mut m = Map::new();
            for (k, t) in &tips {
                m.insert(k.clone(), Value::from(*t));
            }
            out.push(anomaly("tip_height_divergence", py_repr(&Value::Object(m))));
        }
    }

    // comparisons against the previous sample
    if let Some(prev) = prev {
        let ptips = tips_of(prev);
        let ptip_of = |k: &str| ptips.iter().find(|(n, _)| n == k).map(|(_, t)| *t);
        for (k, t) in &tips {
            if let Some(pt) = ptip_of(k) {
                if *t < pt {
                    out.push(anomaly("height_regressed", format!("{k}: {pt} -> {t}")));
                }
            }
        }
        if !tips.is_empty() && tips.iter().all(|(k, t)| ptip_of(k) == Some(*t)) {
            out.push(anomaly_info(
                "no_new_blocks",
                "tip unchanged since previous sample (block production is tx-driven; see METHOD.md)"
                    .to_string(),
            ));
        }
        let pc = cert_days(prev);
        let cc = cert_days(sample);
        if pc - cc > 2.0 {
            out.push(anomaly(
                "cert_days_drop",
                format!(
                    "node0 leaf days_remaining {} -> {}",
                    float_str(pc),
                    float_str(cc)
                ),
            ));
        }
    }

    // if sample["certs"]["node0.pem"]["days_remaining"] < 365:
    if cert_days(sample) < 365.0 {
        let leaf = get(sample, "certs")
            .and_then(|c| get(c, "node0.pem"))
            .cloned()
            .unwrap_or(Value::Null);
        out.push(anomaly("cert_expiry_within_1y", py_str(&leaf)));
    }

    // EVM RPC checks
    let evm = get(sample, "evm_rpc").cloned().unwrap_or(Value::Null);
    let bn = get(&evm, "eth_blockNumber").cloned().unwrap_or(Value::Null);
    let bn_error = get(&bn, "error").cloned().unwrap_or(Value::Null);
    let bn_values = get(&bn, "values").and_then(|v| v.as_array()).cloned().unwrap_or_default();
    if truthy(&bn_error) || bn_values.is_empty() {
        out.push(anomaly("evm_rpc_unreachable", py_str(&bn_error)));
    } else {
        let last = bn_values.last().cloned().unwrap_or(Value::Null);
        let evm_h = last
            .as_str()
            .map(|s| {
                let t = s.trim_start_matches("0x").trim_start_matches("0X");
                i64::from_str_radix(t, 16).unwrap_or(0)
            })
            .unwrap_or(0);
        if evm_h != tip_max {
            out.push(anomaly(
                "evm_rpc_height_mismatch",
                format!("evm={evm_h} tip={tip_max}"),
            ));
        }
    }
    let cid_values = get(&evm, "eth_chainId")
        .and_then(|c| get(c, "values"))
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    if let Some(last) = cid_values.last() {
        if last.as_str() != Some("0xdf126") {
            out.push(anomaly("evm_chain_id_changed", py_str(last)));
        }
    }

    // if sample.get("p2p", {}).get("peers_connected") is not None and ... < 3:
    let peers = get(sample, "p2p").and_then(|p| get(p, "peers_connected"));
    if let Some(p) = peers {
        if !p.is_null() && as_int(p) < 3 {
            out.push(anomaly("peers_below_3", py_str(p)));
        }
    }

    // if not sample["ecdsa"]["registered"]:
    let registered = get(sample, "ecdsa")
        .and_then(|e| get(e, "registered"))
        .map(truthy)
        .unwrap_or(false);
    if !registered {
        out.push(anomaly(
            "ecdsa_registration_missing",
            "test ECDSA account not in keys registry".to_string(),
        ));
    }

    // if not sample["stage4_asset_policy"]:
    let pol_empty = get(sample, "stage4_asset_policy")
        .map(|p| !truthy(p))
        .unwrap_or(true);
    if pol_empty {
        out.push(anomaly(
            "stage4_policy_missing",
            "no asset_policy contract in state".to_string(),
        ));
    }

    // process presence
    let processes = get(sample, "processes");
    for name in ["node0", "node1", "node2", "node3", "evm_rpc"] {
        let present = processes
            .and_then(|p| p.as_object())
            .map(|m| m.contains_key(name))
            .unwrap_or(false);
        if !present {
            out.push(anomaly("process_missing", name.to_string()));
        }
    }

    out
}
