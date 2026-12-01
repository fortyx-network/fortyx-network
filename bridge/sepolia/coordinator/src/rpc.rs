//! Ethereum JSON-RPC access behind a trait so the coordinator runs
//! unchanged against public endpoints (HttpEthRpc) and the in-process
//! mock chain (mock::MockEthRpc).

use serde_json::{json, Value};

use crate::eth::{hex_decode, hex_encode, Address};
use crate::transport;

pub type RpcResult<T> = Result<T, String>;

pub trait EthRpc {
    fn call(&self, method: &str, params: Value) -> RpcResult<Value>;

    fn chain_id(&self) -> RpcResult<u64> {
        let v = self.call("eth_chainId", json!([]))?;
        parse_u64(&v)
    }

    fn get_balance(&self, addr: &Address) -> RpcResult<u128> {
        let v = self.call(
            "eth_getBalance",
            json!([format!("0x{}", hex_encode(addr)), "latest"]),
        )?;
        parse_u128(&v)
    }

    fn gas_price(&self) -> RpcResult<u128> {
        let v = self.call("eth_gasPrice", json!([]))?;
        parse_u128(&v)
    }

    fn transaction_count(&self, addr: &Address) -> RpcResult<u64> {
        let v = self.call(
            "eth_getTransactionCount",
            json!([format!("0x{}", hex_encode(addr)), "latest"]),
        )?;
        parse_u64(&v)
    }

    fn send_raw_transaction(&self, raw: &[u8]) -> RpcResult<String> {
        let v = self.call(
            "eth_sendRawTransaction",
            json!([format!("0x{}", hex_encode(raw))]),
        )?;
        v.as_str()
            .map(|s| s.to_string())
            .ok_or_else(|| "sendRawTransaction: non-string result".to_string())
    }

    fn get_receipt(&self, tx_hash: &str) -> RpcResult<Option<Value>> {
        let v = self.call("eth_getTransactionReceipt", json!([tx_hash]))?;
        if v.is_null() {
            Ok(None)
        } else {
            Ok(Some(v))
        }
    }

    fn call_view(&self, to: &Address, data: &[u8]) -> RpcResult<Vec<u8>> {
        let v = self.call(
            "eth_call",
            json!([
                {
                    "to": format!("0x{}", hex_encode(to)),
                    "data": format!("0x{}", hex_encode(data)),
                },
                "latest"
            ]),
        )?;
        let s = v
            .as_str()
            .ok_or_else(|| "eth_call: non-string result".to_string())?;
        hex_decode(s)
    }

    fn block_by_number(&self, tag: &str) -> RpcResult<Value> {
        self.call("eth_getBlockByNumber", json!([tag, false]))
    }

    fn finalized_block(&self) -> RpcResult<(u64, String)> {
        let b = self.block_by_number("finalized")?;
        let number = parse_u64(
            b.get("number")
                .ok_or_else(|| "block missing number".to_string())?,
        )?;
        let hash = b
            .get("hash")
            .and_then(|h| h.as_str())
            .ok_or_else(|| "block missing hash".to_string())?
            .to_string();
        Ok((number, hash))
    }

    fn estimate_gas(
        &self,
        from: &Address,
        to: Option<&Address>,
        value: u128,
        data: &[u8],
    ) -> RpcResult<u128> {
        let mut obj = serde_json::Map::new();
        obj.insert(
            "from".into(),
            json!(format!("0x{}", hex_encode(from))),
        );
        if let Some(t) = to {
            obj.insert("to".into(), json!(format!("0x{}", hex_encode(t))));
        }
        obj.insert("value".into(), json!(format!("0x{value:x}")));
        obj.insert(
            "data".into(),
            json!(format!("0x{}", hex_encode(data))),
        );
        let v = self.call("eth_estimateGas", json!([Value::Object(obj)]))?;
        parse_u128(&v)
    }

    fn get_logs(
        &self,
        address: &Address,
        topic0: &[u8; 32],
        from_block: u64,
        to_block: u64,
    ) -> RpcResult<Vec<Value>> {
        let v = self.call(
            "eth_getLogs",
            json!([{
                "address": format!("0x{}", hex_encode(address)),
                "topics": [format!("0x{}", hex_encode(topic0))],
                "fromBlock": format!("0x{from_block:x}"),
                "toBlock": format!("0x{to_block:x}"),
            }]),
        )?;
        v.as_array()
            .cloned()
            .ok_or_else(|| "eth_getLogs: non-array result".to_string())
    }
}

pub fn parse_u64(v: &Value) -> RpcResult<u64> {
    let s = v
        .as_str()
        .ok_or_else(|| format!("expected hex string, got {v}"))?;
    let s = s.strip_prefix("0x").unwrap_or(s);
    u64::from_str_radix(s, 16).map_err(|e| format!("parse u64: {e}"))
}

pub fn parse_u128(v: &Value) -> RpcResult<u128> {
    let s = v
        .as_str()
        .ok_or_else(|| format!("expected hex string, got {v}"))?;
    let s = s.strip_prefix("0x").unwrap_or(s);
    u128::from_str_radix(s, 16).map_err(|e| format!("parse u128: {e}"))
}

pub fn receipt_succeeded(receipt: &Value) -> bool {
    receipt
        .get("status")
        .and_then(|s| s.as_str())
        .map(|s| s == "0x1")
        .unwrap_or(false)
}

pub fn receipt_gas_used(receipt: &Value) -> u128 {
    receipt
        .get("gasUsed")
        .map(|g| parse_u128(g).unwrap_or(0))
        .unwrap_or(0)
}

/// JSON-RPC over HTTP(S) with a list of equivalent endpoints.
/// Read calls fail over to the next endpoint; sends are attempted on
/// the first endpoint only (a send that errors ambiguously must be
/// reconciled by polling for the tx hash, never blindly resent).
pub struct HttpEthRpc {
    pub endpoints: Vec<String>,
    next_id: std::sync::atomic::AtomicU64,
}

impl HttpEthRpc {
    pub fn new(endpoints: Vec<String>) -> Self {
        HttpEthRpc {
            endpoints,
            next_id: std::sync::atomic::AtomicU64::new(1),
        }
    }

    fn call_on(&self, endpoint: &str, method: &str, params: &Value) -> RpcResult<Value> {
        let id = self
            .next_id
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let body = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        })
        .to_string();
        let text = transport::http_post(endpoint, &body)?;
        let parsed: Value =
            serde_json::from_str(&text).map_err(|e| format!("rpc response not json: {e}"))?;
        if let Some(err) = parsed.get("error") {
            if !err.is_null() {
                return Err(format!("rpc error on {method}: {err}"));
            }
        }
        parsed
            .get("result")
            .cloned()
            .ok_or_else(|| format!("rpc response missing result for {method}"))
    }
}

impl EthRpc for HttpEthRpc {
    fn call(&self, method: &str, params: Value) -> RpcResult<Value> {
        let mut last_err = String::new();
        for ep in &self.endpoints {
            match self.call_on(ep, method, &params) {
                Ok(v) => return Ok(v),
                Err(e) => last_err = e,
            }
        }
        Err(format!("all endpoints failed for {method}: {last_err}"))
    }
}
