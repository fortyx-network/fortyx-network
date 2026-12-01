//! `SolanaRPC` -- port of the Python JSON-RPC client in
//! `fortress/solana_bridge.py`, plus the [`SolanaRpcLike`] surface
//! the coordinator and the mock share.
//!
//! The client is transport-injected ([`crate::transport::Transport`]);
//! endpoint validation, payload encoding, response handling and the
//! method wrappers reproduce the Python class.  `send_transaction`
//! and `request_airdrop` are ported as part of the client surface --
//! whether anything is ever sent is the caller's decision (the
//! parity tests only ever talk to stubs and the in-process mock).

use base64::Engine;
use serde_json::{json, Value};

use crate::base58::{b58decode_pubkey, b58encode};
use crate::jsonrpc::{endpoint_parts, is_loopback_host, rpc_call};
use crate::solana::{parse_transaction, ParsedTransaction};
use crate::transport::Transport;
use crate::{BridgeError, Result};

/// The operations the coordinator relies on.  Both the real client
/// and [`crate::solana_mock::MockSolanaRPC`] implement this surface,
/// like the Python mock subclasses `SolanaRPC` and overrides `rpc()`.
pub trait SolanaRpcLike {
    /// The raw JSON-RPC call (returns the decoded `result`).
    fn rpc(&mut self, method: &str, params: Value) -> Result<Value>;

    /// `get_latest_blockhash`
    fn get_latest_blockhash(&mut self) -> Result<[u8; 32]> {
        let result = self.rpc("getLatestBlockhash", json!([{"commitment": "finalized"}]))?;
        let blockhash = result["value"]["blockhash"]
            .as_str()
            .ok_or_else(|| BridgeError::new("Solana RPC result malformed"))?;
        b58decode_pubkey(blockhash)
    }

    /// `get_balance` (lamports).
    fn get_balance(&mut self, pubkey: &[u8; 32]) -> Result<u64> {
        let result = self.rpc(
            "getBalance",
            json!([b58encode(pubkey), {"commitment": "confirmed"}]),
        )?;
        result["value"]
            .as_u64()
            .ok_or_else(|| BridgeError::new("Solana RPC result malformed"))
    }

    /// `get_account_info` -- `None` when the account does not exist.
    fn get_account_info(&mut self, pubkey: &[u8; 32]) -> Result<Option<AccountInfo>> {
        let result = self.rpc(
            "getAccountInfo",
            json!([b58encode(pubkey), {"encoding": "base64", "commitment": "confirmed"}]),
        )?;
        let value = &result["value"];
        if value.is_null() {
            return Ok(None);
        }
        let data_b64 = value["data"][0]
            .as_str()
            .ok_or_else(|| BridgeError::new("Solana RPC result malformed"))?;
        let data = base64::engine::general_purpose::STANDARD
            .decode(data_b64)
            .map_err(|_| BridgeError::new("Solana RPC result malformed"))?;
        let owner = value["owner"]
            .as_str()
            .ok_or_else(|| BridgeError::new("Solana RPC result malformed"))?;
        Ok(Some(AccountInfo {
            lamports: value["lamports"].as_u64().unwrap_or(0),
            owner: b58decode_pubkey(owner)?,
            data,
            executable: value["executable"].as_bool().unwrap_or(false),
        }))
    }

    /// `get_transaction` -- `None` when the signature is unknown.
    fn get_transaction(&mut self, signature_b58: &str) -> Result<Option<TransactionInfo>> {
        let result = self.rpc(
            "getTransaction",
            json!([signature_b58, {"encoding": "base64", "commitment": "confirmed",
                                    "maxSupportedTransactionVersion": 0}]),
        )?;
        if result.is_null() {
            return Ok(None);
        }
        let raw_b64 = result["transaction"][0]
            .as_str()
            .ok_or_else(|| BridgeError::new("Solana RPC result malformed"))?;
        let raw = base64::engine::general_purpose::STANDARD
            .decode(raw_b64)
            .map_err(|_| BridgeError::new("Solana RPC result malformed"))?;
        let parsed = parse_transaction(&raw)?;
        Ok(Some(TransactionInfo {
            slot: result["slot"].as_u64().unwrap_or(0),
            err: result
                .get("meta")
                .and_then(|m| m.get("err"))
                .cloned()
                .unwrap_or(Value::Null),
            raw,
            parsed,
        }))
    }

    /// `get_signature_status` -- the status object, or `None`.
    fn get_signature_status(&mut self, signature_b58: &str) -> Result<Option<Value>> {
        let result = self.rpc("getSignatureStatuses", json!([[signature_b58]]))?;
        match result["value"].as_array().and_then(|v| v.first()) {
            Some(Value::Null) | None => Ok(None),
            Some(other) => Ok(Some(other.clone())),
        }
    }

    /// `send_transaction` -- submits a serialised legacy transaction.
    fn send_transaction(&mut self, tx: &[u8]) -> Result<String> {
        let encoded = base64::engine::general_purpose::STANDARD.encode(tx);
        let result = self.rpc(
            "sendTransaction",
            json!([encoded, {"encoding": "base64", "skipPreflight": false,
                             "preflightCommitment": "confirmed"}]),
        )?;
        result
            .as_str()
            .map(str::to_string)
            .ok_or_else(|| BridgeError::new("Solana RPC result malformed"))
    }

    /// `request_airdrop` (devnet/test clusters only in practice).
    fn request_airdrop(&mut self, pubkey: &[u8; 32], lamports: u64) -> Result<String> {
        let result = self.rpc("requestAirdrop", json!([b58encode(pubkey), lamports]))?;
        result
            .as_str()
            .map(str::to_string)
            .ok_or_else(|| BridgeError::new("Solana RPC result malformed"))
    }

    /// `get_minimum_balance_for_rent_exemption`.
    fn get_minimum_balance_for_rent_exemption(&mut self, space: u64) -> Result<u64> {
        let result = self.rpc("getMinimumBalanceForRentExemption", json!([space]))?;
        result
            .as_u64()
            .ok_or_else(|| BridgeError::new("Solana RPC result malformed"))
    }
}

/// Decoded `getAccountInfo` value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountInfo {
    pub lamports: u64,
    pub owner: [u8; 32],
    pub data: Vec<u8>,
    pub executable: bool,
}

/// Decoded `getTransaction` value.
#[derive(Debug, Clone, PartialEq)]
pub struct TransactionInfo {
    pub slot: u64,
    pub err: Value,
    pub raw: Vec<u8>,
    pub parsed: ParsedTransaction,
}

/// The real Solana JSON-RPC client over an injected transport.
pub struct SolanaRPC<T: Transport> {
    endpoint: String,
    transport: T,
    id: u64,
}

impl<T: Transport> SolanaRPC<T> {
    /// Endpoint validation mirrors the Python constructor, in the
    /// Python check order.
    pub fn new(endpoint: &str, transport: T) -> Result<Self> {
        let (scheme, host, has_user, has_pass, has_fragment) = endpoint_parts(endpoint);
        let loopback = is_loopback_host(&host);
        if scheme == "http" && !loopback {
            return Err(BridgeError::new(
                "Solana RPC over HTTP is only allowed for loopback",
            ));
        }
        if (scheme != "http" && scheme != "https") || host.is_empty() {
            return Err(BridgeError::new("invalid Solana RPC endpoint"));
        }
        if has_user || has_pass || has_fragment {
            return Err(BridgeError::new(
                "Solana RPC endpoint must not carry credentials/fragment",
            ));
        }
        Ok(SolanaRPC {
            endpoint: endpoint.to_string(),
            transport,
            id: 0,
        })
    }

    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }
}

impl<T: Transport> SolanaRpcLike for SolanaRPC<T> {
    fn rpc(&mut self, method: &str, params: Value) -> Result<Value> {
        self.id += 1;
        rpc_call(
            &self.transport,
            &self.endpoint,
            self.id,
            method,
            params,
            2_000_000,
            "Solana",
            30,
        )
    }
}
