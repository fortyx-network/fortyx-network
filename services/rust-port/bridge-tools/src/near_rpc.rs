//! `NearRPC` -- port of the NEAR JSON-RPC client in
//! `fortress/near_bridge.py`, plus the [`NearRpcLike`] surface the
//! coordinator and the mock share.
//!
//! The client is transport-injected ([`crate::transport::Transport`]);
//! `broadcast_tx_commit` is ported as part of the client surface --
//! whether anything is ever sent is the caller's decision (the
//! parity tests only ever talk to stubs and the in-process mock).

use base64::Engine;
use serde_json::{json, Value};

use crate::base58::b58encode;
use crate::jsonrpc::{endpoint_parts, is_loopback_host, rpc_call};
use crate::near::{parse_b58_hash32, validate_account_id};
use crate::pyjson::py_repr;
use crate::transport::Transport;
use crate::{BridgeError, Result};

/// The operations the coordinator relies on.  Both the real client
/// and [`crate::near_mock::MockNearRPC`] implement this surface,
/// like the Python mock subclasses `NearRPC` and overrides `rpc()`.
pub trait NearRpcLike {
    /// The raw JSON-RPC call (returns the decoded `result`).
    fn rpc(&mut self, method: &str, params: Value) -> Result<Value>;

    /// `status`
    fn status(&mut self) -> Result<Value> {
        self.rpc("status", json!([]))
    }

    /// `latest_block_hash`
    fn latest_block_hash(&mut self) -> Result<[u8; 32]> {
        let result = self.rpc("block", json!({"finality": "final"}))?;
        let hash = result["header"]["hash"]
            .as_str()
            .ok_or_else(|| BridgeError::new("NEAR RPC result malformed"))?;
        parse_b58_hash32(hash, "block hash")
    }

    /// `view_account` -- `None` when the account does not exist.
    fn view_account(&mut self, account_id: &str) -> Result<Option<Value>> {
        validate_account_id(account_id)?;
        match self.rpc(
            "query",
            json!({"request_type": "view_account", "finality": "final",
                   "account_id": account_id}),
        ) {
            Ok(result) => Ok(Some(result)),
            Err(e) => {
                let text = e.to_string();
                if text.contains("UNKNOWN_ACCOUNT") || text.contains("does not exist") {
                    Ok(None)
                } else {
                    Err(e)
                }
            }
        }
    }

    /// `view_access_key_nonce`
    fn view_access_key_nonce(&mut self, account_id: &str, pubkey: &[u8; 32]) -> Result<u64> {
        let result = self.rpc(
            "query",
            json!({"request_type": "view_access_key", "finality": "final",
                   "account_id": account_id,
                   "public_key": format!("ed25519:{}", b58encode(pubkey))}),
        )?;
        result["nonce"]
            .as_u64()
            .ok_or_else(|| BridgeError::new("NEAR RPC result malformed"))
    }

    /// `call_function` -- the decoded JSON return value, or `None`
    /// for an empty/unit return.
    fn call_function(
        &mut self,
        account_id: &str,
        method_name: &str,
        args: &Value,
    ) -> Result<Option<Value>> {
        let args_json = serde_json::to_string(args).unwrap();
        let args_b64 = base64::engine::general_purpose::STANDARD.encode(args_json.as_bytes());
        let result = self.rpc(
            "query",
            json!({"request_type": "call_function", "finality": "final",
                   "account_id": account_id, "method_name": method_name,
                   "args_base64": args_b64}),
        )?;
        let bytes: Vec<u8> = result["result"]
            .as_array()
            .map(|items| {
                items
                    .iter()
                    .filter_map(|v| v.as_u64().map(|n| n as u8))
                    .collect()
            })
            .unwrap_or_default();
        if bytes.is_empty() {
            return Ok(None);
        }
        let text = String::from_utf8(bytes)
            .map_err(|_| BridgeError::new("NEAR RPC result malformed"))?;
        match serde_json::from_str::<Value>(&text) {
            Ok(value) => Ok(Some(value)),
            Err(e) => Err(BridgeError::new(crate::jsonrpc::cpython_json_error(
                text.as_bytes(),
                &e,
            ))),
        }
    }

    /// `broadcast_tx_commit` -- submits a serialised signed
    /// transaction; a `Failure` status is an error.
    fn broadcast_tx_commit(&mut self, signed_tx: &[u8]) -> Result<Value> {
        let encoded = base64::engine::general_purpose::STANDARD.encode(signed_tx);
        let result = self.rpc("broadcast_tx_commit", Value::String(encoded))?;
        let failure = result
            .get("status")
            .and_then(|s| s.get("Failure"))
            .cloned();
        if let Some(failure) = failure {
            return Err(BridgeError::new(format!(
                "NEAR transaction failed: {}",
                py_repr(&failure)
            )));
        }
        Ok(result)
    }

    /// `tx_status` -- `None` when the transaction is unknown.
    fn tx_status(&mut self, tx_hash_b58: &str, signer_id: &str) -> Result<Option<Value>> {
        match self.rpc("tx", json!([tx_hash_b58, signer_id])) {
            Ok(result) => Ok(Some(result)),
            Err(e) => {
                let text = e.to_string();
                if text.contains("UNKNOWN_TRANSACTION")
                    || text.to_lowercase().contains("not found")
                {
                    Ok(None)
                } else {
                    Err(e)
                }
            }
        }
    }
}

/// The real NEAR JSON-RPC client over an injected transport.
pub struct NearRPC<T: Transport> {
    endpoint: String,
    transport: T,
    id: u64,
}

impl<T: Transport> NearRPC<T> {
    /// Endpoint validation mirrors the Python constructor, in the
    /// Python check order.
    pub fn new(endpoint: &str, transport: T) -> Result<Self> {
        let (scheme, host, has_user, has_pass, has_fragment) = endpoint_parts(endpoint);
        let loopback = is_loopback_host(&host);
        if scheme == "http" && !loopback {
            return Err(BridgeError::new(
                "NEAR RPC over HTTP is only allowed for loopback",
            ));
        }
        if (scheme != "http" && scheme != "https") || host.is_empty() {
            return Err(BridgeError::new("invalid NEAR RPC endpoint"));
        }
        if has_user || has_pass || has_fragment {
            return Err(BridgeError::new(
                "NEAR RPC endpoint must not carry credentials/fragment",
            ));
        }
        Ok(NearRPC {
            endpoint: endpoint.to_string(),
            transport,
            id: 0,
        })
    }

    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }
}

impl<T: Transport> NearRpcLike for NearRPC<T> {
    fn rpc(&mut self, method: &str, params: Value) -> Result<Value> {
        self.id += 1;
        rpc_call(
            &self.transport,
            &self.endpoint,
            self.id,
            method,
            params,
            4_000_000,
            "NEAR",
            30,
        )
    }
}
