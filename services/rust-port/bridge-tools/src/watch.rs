//! Read-only two-endpoint Ethereum finalized-event observer --
//! port of `fortress/external_bridge_watch.py`.  NO asset minting:
//! two RPC providers agreeing is NOT a cryptographic light client
//! and does not satisfy independent BFT finality.  Do not release
//! assets based on these records.

use std::path::Path;

use rusqlite::Connection;
use serde_json::{json, Value};

use crate::jsonrpc::cpython_json_error;
use crate::pyjson::py_dumps;
use crate::transport::{Transport, TransportOutcome};
use crate::{BridgeError, Result};

fn is_hex32(value: &str) -> bool {
    let chars: Vec<char> = value.chars().collect();
    chars.len() == 66
        && chars[0] == '0'
        && chars[1] == 'x'
        && chars[2..].iter().all(|c| c.is_ascii_hexdigit())
}

fn is_addr(value: &str) -> bool {
    let chars: Vec<char> = value.chars().collect();
    chars.len() == 42
        && chars[0] == '0'
        && chars[1] == 'x'
        && chars[2..].iter().all(|c| c.is_ascii_hexdigit())
}

/// `_uint` -- parse a `0x` hex quantity.
pub fn eth_uint(value: Option<&Value>) -> Result<u128> {
    let text = match value {
        Some(Value::String(s)) => s,
        _ => return Err(BridgeError::new("invalid Ethereum numeric encoding")),
    };
    let hex = match text.strip_prefix("0x") {
        Some(h) if !h.is_empty() && h.chars().all(|c| c.is_ascii_hexdigit()) => h,
        _ => return Err(BridgeError::new("invalid Ethereum numeric encoding")),
    };
    u128::from_str_radix(hex, 16)
        .map_err(|_| BridgeError::new("invalid Ethereum numeric encoding"))
}

/// `_endpoint` -- HTTPS authority only; returns the lowercased
/// hostname.
fn endpoint_hostname(url: &str) -> Result<String> {
    // urlsplit lowercases the scheme; mirror that.
    let rest = if url.len() >= 8 && url[..8].eq_ignore_ascii_case("https://") {
        &url[8..]
    } else {
        return Err(BridgeError::new(
            "external bridge RPC requires HTTPS authority only",
        ));
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.contains('@') || url.contains('?') {
        return Err(BridgeError::new(
            "external bridge RPC requires HTTPS authority only",
        ));
    }
    let host = if let Some(stripped) = authority.strip_prefix('[') {
        match stripped.split(']').next() {
            Some(h) => h.to_string(),
            None => {
                return Err(BridgeError::new(
                    "external bridge RPC requires HTTPS authority only",
                ))
            }
        }
    } else {
        authority.split(':').next().unwrap_or("").to_string()
    };
    if host.is_empty() || url.contains('#') {
        return Err(BridgeError::new(
            "external bridge RPC requires HTTPS authority only",
        ));
    }
    Ok(host.to_lowercase())
}

/// `EthereumObserver`
pub struct EthereumObserver<T: Transport> {
    endpoints: (String, String),
    pub chain_id: i64,
    pub contract: String,
    pub topic0: String,
    transport: T,
}

impl<T: Transport> EthereumObserver<T> {
    pub fn new(
        endpoint_a: &str,
        endpoint_b: &str,
        chain_id: i64,
        contract: &str,
        topic0: &str,
        transport: T,
    ) -> Result<Self> {
        let a = endpoint_hostname(endpoint_a)?;
        let b = endpoint_hostname(endpoint_b)?;
        if a == b {
            return Err(BridgeError::new(
                "RPC endpoints must have different hostnames",
            ));
        }
        if chain_id < 1 {
            return Err(BridgeError::new("invalid expected external chain ID"));
        }
        if !is_addr(contract) || !is_hex32(topic0) {
            return Err(BridgeError::new(
                "invalid allowlisted bridge contract or event topic",
            ));
        }
        Ok(EthereumObserver {
            endpoints: (endpoint_a.to_string(), endpoint_b.to_string()),
            chain_id,
            contract: contract.to_lowercase(),
            topic0: topic0.to_lowercase(),
            transport,
        })
    }

    /// `rpc` -- one JSON-RPC call against one endpoint (id is
    /// always 1, as in Python).
    pub fn rpc(&self, url: &str, method: &str, params: Value) -> Result<Value> {
        if !matches!(
            method,
            "eth_chainId" | "eth_getBlockByNumber" | "eth_getTransactionReceipt"
        ) {
            return Err(BridgeError::new("unapproved RPC method"));
        }
        let payload = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
        let body = serde_json::to_vec(&payload).unwrap();
        let (status, raw) = match self.transport.post(url, &body, 8) {
            TransportOutcome::Received { status, body } => (status, body),
            TransportOutcome::Failed(message) => return Err(BridgeError::new(message)),
        };
        if (300..400).contains(&status) {
            return Err(BridgeError::new("RPC redirect denied"));
        }
        if status != 200 {
            return Err(BridgeError::new("RPC endpoint unavailable"));
        }
        if raw.len() > 200_000 {
            return Err(BridgeError::new("RPC response oversized"));
        }
        let doc: Value = match serde_json::from_slice(&raw) {
            Ok(doc) => doc,
            Err(e) => {
                return Err(BridgeError::new(cpython_json_error(&raw, &e)))
            }
        };
        let id_ok = match doc.get("id") {
            Some(Value::Number(n)) => {
                n.as_i64() == Some(1) || n.as_f64() == Some(1.0)
            }
            _ => false,
        };
        if !doc.is_object()
            || !id_ok
            || doc.get("error").is_some()
            || doc.get("result").is_none()
        {
            return Err(BridgeError::new("RPC response malformed/error"));
        }
        Ok(doc["result"].clone())
    }

    fn observe_endpoint(&self, endpoint: &str, tx_hash: &str, log_index: u32) -> Result<Value> {
        let chain = eth_uint(Some(&self.rpc(endpoint, "eth_chainId", json!([]))?))?;
        if chain != self.chain_id as u128 {
            return Err(BridgeError::new("external RPC chain ID mismatch"));
        }
        let head = self.rpc(endpoint, "eth_getBlockByNumber", json!(["finalized", false]))?;
        let receipt = self.rpc(endpoint, "eth_getTransactionReceipt", json!([tx_hash]))?;
        if !head.is_object() || !receipt.is_object() {
            return Err(BridgeError::new("no finalized head/receipt"));
        }
        let head_hash = head["hash"].as_str().unwrap_or("");
        if !is_hex32(head_hash) {
            return Err(BridgeError::new("invalid finalized head hash"));
        }
        let logs = match receipt["logs"].as_array() {
            Some(logs) if logs.len() <= 500 => logs.clone(),
            _ => return Err(BridgeError::new("malformed event list")),
        };
        let height = eth_uint(receipt.get("blockNumber"))?;
        let block = self.rpc(
            endpoint,
            "eth_getBlockByNumber",
            json!([format!("{height:#x}"), false]),
        )?;
        if !block.is_object() || !is_hex32(block["hash"].as_str().unwrap_or("")) {
            return Err(BridgeError::new("missing external source block"));
        }
        let head_number = eth_uint(head.get("number"))?;
        if height > head_number || eth_uint(block.get("number"))? != height {
            return Err(BridgeError::new(
                "transaction is not at or below finalized head",
            ));
        }
        let block_hash = block["hash"].as_str().unwrap_or("");
        let receipt_block_hash = receipt["blockHash"].as_str().unwrap_or("");
        let receipt_tx_hash = receipt["transactionHash"].as_str().unwrap_or("");
        if receipt["status"].as_str() != Some("0x1")
            || receipt_block_hash.to_lowercase() != block_hash.to_lowercase()
            || receipt_tx_hash.to_lowercase() != tx_hash.to_lowercase()
        {
            return Err(BridgeError::new(
                "unconfirmed/failed external transaction",
            ));
        }
        let mut matching: Vec<Value> = Vec::new();
        for entry in &logs {
            if !entry.is_object() {
                continue;
            }
            // Python evaluates _uint(entry.logIndex) for every dict
            // entry before the remaining conditions.
            let entry_index = eth_uint(entry.get("logIndex"))?;
            let topics = entry["topics"].as_array();
            let topic0_ok = topics.map_or(false, |t| {
                !t.is_empty()
                    && t[0].as_str().map_or(false, |s| s.to_lowercase() == self.topic0)
            });
            if entry_index == log_index as u128
                && entry["address"].as_str().map_or(false, |a| a.to_lowercase() == self.contract)
                && topic0_ok
                && entry.get("removed") == Some(&Value::Bool(false))
                && entry["transactionHash"]
                    .as_str()
                    .map_or(false, |h| h.to_lowercase() == tx_hash.to_lowercase())
            {
                matching.push(entry.clone());
            }
        }
        if matching.len() != 1 {
            return Err(BridgeError::new(
                "expected external lock event absent/ambiguous",
            ));
        }
        let log = &matching[0];
        let topics: Vec<Value> = log["topics"]
            .as_array()
            .cloned()
            .unwrap_or_default()
            .iter()
            .map(|t| match t {
                Value::String(s) => json!(s.to_lowercase()),
                other => json!(crate::pyjson::py_repr(other)),
            })
            .collect();
        Ok(json!({
            "chain_id": chain,
            "tx_hash": tx_hash.to_lowercase(),
            "log_index": log_index,
            "height": height,
            "block_hash": block_hash.to_lowercase(),
            "finalized_head_height": head_number,
            "finalized_head_hash": head_hash.to_lowercase(),
            "contract": self.contract,
            "topic0": self.topic0,
            "data": log.get("data").cloned().unwrap_or(Value::Null),
            "topics": topics,
        }))
    }

    /// `observe`
    pub fn observe(&self, tx_hash: &str, log_index: i64) -> Result<Value> {
        if !is_hex32(tx_hash) || !(0..=1_000_000).contains(&log_index) {
            return Err(BridgeError::new("invalid transaction or log index"));
        }
        let first = self.observe_endpoint(&self.endpoints.0, tx_hash, log_index as u32)?;
        let second = self.observe_endpoint(&self.endpoints.1, tx_hash, log_index as u32)?;
        if first != second {
            return Err(BridgeError::new(
                "RPC providers disagree about source receipt/event",
            ));
        }
        let mut merged = first;
        merged["status"] = json!("finalized-tag-observed-two-rpc-NOT-light-client");
        merged["mint_authorized"] = json!(false);
        merged["release_authorized"] = json!(false);
        Ok(merged)
    }
}

/// `ObservationStore` -- append-only durable idempotency ledger
/// for observations, never mint intent.
pub struct ObservationStore {
    path: String,
}

impl ObservationStore {
    pub fn new(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| BridgeError::new(format!("{e}")))?;
            }
        }
        let store = ObservationStore {
            path: path.to_string_lossy().into_owned(),
        };
        let db = store.connect()?;
        db.execute(
            "CREATE TABLE IF NOT EXISTS observations (
                chain_id INTEGER NOT NULL, tx_hash TEXT NOT NULL, log_index INTEGER NOT NULL,
                body TEXT NOT NULL, PRIMARY KEY(chain_id,tx_hash,log_index))",
            [],
        )
        .map_err(|e| BridgeError::new(format!("{e}")))?;
        Ok(store)
    }

    fn connect(&self) -> Result<Connection> {
        let db = Connection::open(&self.path).map_err(|e| BridgeError::new(format!("{e}")))?;
        db.busy_timeout(std::time::Duration::from_secs(5))
            .map_err(|e| BridgeError::new(format!("{e}")))?;
        Ok(db)
    }

    /// `record` -- returns true when the observation is new.
    pub fn record(&self, obs: &Value) -> Result<bool> {
        if obs.get("mint_authorized") != Some(&Value::Bool(false))
            || obs.get("release_authorized") != Some(&Value::Bool(false))
        {
            return Err(BridgeError::new(
                "observation must not authorize asset movement",
            ));
        }
        let chain_id = obs["chain_id"]
            .as_i64()
            .ok_or_else(|| BridgeError::new("malformed observation"))?;
        let tx_hash = obs["tx_hash"]
            .as_str()
            .ok_or_else(|| BridgeError::new("malformed observation"))?;
        let log_index = obs["log_index"]
            .as_i64()
            .ok_or_else(|| BridgeError::new("malformed observation"))?;
        let body = py_dumps(obs, true, None);
        let db = self.connect()?;
        let changed = db
            .execute(
                "INSERT OR IGNORE INTO observations(chain_id,tx_hash,log_index,body)
                 VALUES (?1,?2,?3,?4)",
                rusqlite::params![chain_id, tx_hash, log_index, body],
            )
            .map_err(|e| BridgeError::new(format!("{e}")))?;
        Ok(changed > 0)
    }
}
