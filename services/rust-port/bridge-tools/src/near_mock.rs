//! `MockNearRPC` plus the Python model of the wFYX bridge
//! contract -- port of the mock section of `fortress/near_bridge.py`.
//!
//! The mock consumes the same borsh SignedTransactions the real
//! client sends, verifies the Ed25519 signature over the
//! transaction hash, enforces access-key nonces (tx nonce must
//! equal stored nonce + 1) and applies the contract model method by
//! method.  Unlike the Solana mock, a failed transaction rolls back
//! as a whole including the nonce (the Python mock snapshots the
//! accounts).  Documented Python simplifications kept: gas is not
//! metered, receipts/promises are not emulated.


use base64::Engine;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::base58::b58encode;
use crate::near::{
    parse_b58_pubkey, parse_signed_transaction, validate_account_id, AccessKeyPermission,
    ParsedAction, ParsedSignedTransaction, MAX_ATTESTERS, MIN_STORAGE_DEPOSIT, WFYX_DECIMALS,
};
use crate::near_rpc::NearRpcLike;
use crate::pyjson::py_dumps;
use crate::wallet::ed25519_verify;
use crate::{hex_decode, hex_encode, BridgeError, Result, MAX_AMOUNT};

/// `_parse_u128_arg`
pub fn parse_u128_arg(value: Option<&Value>, name: &str) -> Result<u128> {
    let text = match value {
        Some(Value::String(s)) if !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) => s,
        _ => return Err(BridgeError::new(format!("invalid {name}"))),
    };
    text.parse::<u128>()
        .map_err(|_| BridgeError::new(format!("{name} out of range")))
}

fn hex32_arg(value: Option<&Value>, name: &str) -> Result<[u8; 32]> {
    match value {
        Some(Value::String(s)) => crate::hex32(s, name),
        _ => Err(BridgeError::new(format!("invalid {name}"))),
    }
}

fn account_arg(value: Option<&Value>) -> Result<String> {
    match value {
        Some(Value::String(s)) => Ok(validate_account_id(s)?.to_string()),
        _ => validate_account_id("").map(str::to_string),
    }
}

/// `_contract_mint_message`
fn contract_mint_message(
    genesis: &str,
    lock_id: &str,
    amount: u128,
    dest: &str,
    contract_id: &str,
) -> Result<Vec<u8>> {
    if amount > MAX_AMOUNT as u128 {
        return Err(BridgeError::new("amount does not fit the bridge message"));
    }
    crate::near::mint_message(genesis, lock_id, amount as u64, dest, contract_id)
}

/// State of the modelled wFYX bridge contract (`_contract_new`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NearContractState {
    pub owner_id: String,
    pub attesters: Vec<[u8; 32]>,
    pub threshold: u64,
    pub total_supply: u128,
    /// account_id -> wFYX balance (insertion-ordered).
    pub balances: Vec<(String, u128)>,
    /// account_id -> storage deposit total (insertion-ordered).
    pub storage: Vec<(String, u128)>,
    /// lock_id -> (dest, amount).
    pub processed_locks: Vec<(String, (String, u128))>,
    /// lock_id -> burn record.
    pub burn_records: Vec<(String, NearBurnRecord)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NearBurnRecord {
    pub burner: String,
    pub amount: u128,
    pub fortyx_owner: String,
}

fn map_get<'a>(map: &'a [(String, u128)], key: &str) -> Option<u128> {
    map.iter().find(|(k, _)| k == key).map(|(_, v)| *v)
}

fn map_set(map: &mut Vec<(String, u128)>, key: &str, value: u128) {
    if let Some(slot) = map.iter_mut().find(|(k, _)| k == key) {
        slot.1 = value;
    } else {
        map.push((key.to_string(), value));
    }
}

/// `_contract_new`
pub fn contract_new(args: &Value) -> Result<NearContractState> {
    let owner_id = account_arg(args.get("owner_id"))?;
    let attesters_arg = args.get("attesters");
    let items = match attesters_arg {
        Some(Value::Array(items)) if !items.is_empty() && items.len() <= MAX_ATTESTERS => items,
        _ => return Err(BridgeError::new("attester count out of range")),
    };
    let mut attesters: Vec<[u8; 32]> = Vec::new();
    for item in items {
        let raw = match item {
            Value::String(s) => hex_decode(s)
                .map_err(|_| BridgeError::new("attester public key is not hex"))?,
            _ => return Err(BridgeError::new("attester public key is not hex")),
        };
        if raw.len() != 32 {
            return Err(BridgeError::new("attester public key must be 32 bytes"));
        }
        let raw: [u8; 32] = raw.try_into().unwrap();
        if attesters.contains(&raw) {
            return Err(BridgeError::new("duplicate attester public key"));
        }
        attesters.push(raw);
    }
    let threshold = match args.get("threshold") {
        Some(Value::Number(n)) if n.as_i64().map_or(false, |v| v >= 0) => n.as_u64().unwrap_or(0),
        Some(Value::Number(n)) => n.as_u64().unwrap_or(u64::MAX),
        _ => 0,
    };
    let threshold_ok = matches!(args.get("threshold"), Some(Value::Number(n)) if n.is_i64() || n.is_u64())
        && threshold >= 1
        && (threshold as usize) <= attesters.len();
    if !threshold_ok {
        return Err(BridgeError::new("threshold out of range"));
    }
    Ok(NearContractState {
        owner_id,
        attesters,
        threshold,
        total_supply: 0,
        balances: Vec::new(),
        storage: Vec::new(),
        processed_locks: Vec::new(),
        burn_records: Vec::new(),
    })
}

fn require_owner(state: &NearContractState, caller: &str) -> Result<()> {
    if caller != state.owner_id {
        return Err(BridgeError::new("only the contract owner may do this"));
    }
    Ok(())
}

const MUTATING: [&str; 8] = [
    "update_attesters",
    "mint_wrapped",
    "burn_for_release",
    "ft_transfer",
    "ft_transfer_call",
    "storage_deposit",
    "storage_withdraw",
    "storage_unregister",
];

/// `_contract_call` -- returns (return value, transfers out).
pub fn contract_call(
    state: &mut NearContractState,
    contract_id: &str,
    caller: &str,
    method: &str,
    args: &Value,
    deposit: u128,
    view_only: bool,
) -> Result<(Value, Vec<(String, u128)>)> {
    if view_only && MUTATING.contains(&method) {
        return Err(BridgeError::new("mutating method called as a view"));
    }
    match method {
        "get_owner" => Ok((json!(state.owner_id), vec![])),
        "get_attesters" => Ok((
            Value::Array(state.attesters.iter().map(|k| json!(hex_encode(k))).collect()),
            vec![],
        )),
        "get_threshold" => Ok((json!(state.threshold), vec![])),
        "update_attesters" => {
            require_owner(state, caller)?;
            let fresh = contract_new(&json!({
                "owner_id": state.owner_id,
                "attesters": args.get("attesters").cloned().unwrap_or(Value::Null),
                "threshold": args.get("threshold").cloned().unwrap_or(Value::Null),
            }))?;
            state.attesters = fresh.attesters;
            state.threshold = fresh.threshold;
            Ok((Value::Null, vec![]))
        }
        "mint_wrapped" => {
            if deposit != 0 {
                return Err(BridgeError::new("mint_wrapped does not accept a deposit"));
            }
            let genesis_raw = args.get("genesis");
            hex32_arg(genesis_raw, "genesis hash")?;
            let lock_raw = args.get("lock_id");
            hex32_arg(lock_raw, "lock id")?;
            let genesis = genesis_raw.and_then(|v| v.as_str()).unwrap_or("");
            let lock_id = lock_raw.and_then(|v| v.as_str()).unwrap_or("");
            let amount = parse_u128_arg(args.get("amount"), "amount")?;
            if amount == 0 {
                return Err(BridgeError::new("mint amount must be positive"));
            }
            let dest = account_arg(args.get("dest"))?;
            let message = contract_mint_message(genesis, lock_id, amount, &dest, contract_id)?;
            let mut seen: Vec<[u8; 32]> = Vec::new();
            let records: &[Value] = match args.get("attestations") {
                Some(Value::Array(items)) => items,
                _ => &[],
            };
            for record in records {
                let pub_hex = record.get("public_key").and_then(|v| v.as_str());
                let sig_hex = record.get("signature").and_then(|v| v.as_str());
                let (pub_raw, sig_raw) = match (
                    pub_hex.and_then(|h| hex_decode(h).ok()),
                    sig_hex.and_then(|h| hex_decode(h).ok()),
                ) {
                    (Some(p), Some(s)) => (p, s),
                    _ => return Err(BridgeError::new("attestation is not valid hex")),
                };
                let pub_arr: [u8; 32] = match pub_raw.try_into() {
                    Ok(a) => a,
                    Err(_) => continue,
                };
                if !state.attesters.contains(&pub_arr) || seen.contains(&pub_arr) {
                    continue;
                }
                let sig_arr: [u8; 64] = match sig_raw.try_into() {
                    Ok(a) => a,
                    Err(_) => continue,
                };
                if ed25519_verify(&pub_arr, &message, &sig_arr) {
                    seen.push(pub_arr);
                }
            }
            if (seen.len() as u64) < state.threshold {
                return Err(BridgeError::new("attestation threshold not reached"));
            }
            if state.processed_locks.iter().any(|(id, _)| id == lock_id) {
                return Err(BridgeError::new("lock already processed"));
            }
            if map_get(&state.storage, &dest).is_none() {
                return Err(BridgeError::new(
                    "destination account is not storage-registered",
                ));
            }
            let balance = map_get(&state.balances, &dest).unwrap_or(0);
            map_set(&mut state.balances, &dest, balance + amount);
            state.total_supply += amount;
            state
                .processed_locks
                .push((lock_id.to_string(), (dest, amount)));
            Ok((Value::Null, vec![]))
        }
        "burn_for_release" => {
            if deposit != 0 {
                return Err(BridgeError::new(
                    "burn_for_release does not accept a deposit",
                ));
            }
            let lock_raw = args.get("lock_id");
            hex32_arg(lock_raw, "lock id")?;
            let lock_id = lock_raw.and_then(|v| v.as_str()).unwrap_or("");
            let amount = parse_u128_arg(args.get("amount"), "amount")?;
            if amount == 0 {
                return Err(BridgeError::new("burn amount must be positive"));
            }
            let owner = args.get("fortyx_owner").and_then(|v| v.as_str());
            let owner_ok = owner.map_or(false, |o| {
                !o.is_empty()
                    && o.len() <= 64
                    && o.bytes().all(|b| b.is_ascii_alphanumeric())
            });
            if !owner_ok {
                return Err(BridgeError::new("invalid FORTYX owner string"));
            }
            let owner = owner.unwrap().to_string();
            if state.burn_records.iter().any(|(id, _)| id == lock_id) {
                return Err(BridgeError::new("burn already recorded for this lock"));
            }
            let balance = map_get(&state.balances, caller).unwrap_or(0);
            if balance < amount {
                return Err(BridgeError::new("insufficient wFYX balance"));
            }
            map_set(&mut state.balances, caller, balance - amount);
            state.total_supply -= amount;
            state.burn_records.push((
                lock_id.to_string(),
                NearBurnRecord {
                    burner: caller.to_string(),
                    amount,
                    fortyx_owner: owner,
                },
            ));
            Ok((Value::Null, vec![]))
        }
        "get_processed_lock" => {
            let lock_id = args.get("lock_id").and_then(|v| v.as_str());
            match lock_id.and_then(|id| {
                state.processed_locks.iter().find(|(k, _)| k == id)
            }) {
                None => Ok((Value::Null, vec![])),
                Some((_, (dest, amount))) => Ok((
                    json!({"dest": dest, "amount": amount.to_string()}),
                    vec![],
                )),
            }
        }
        "get_burn_record" => {
            let lock_id = args.get("lock_id").and_then(|v| v.as_str());
            match lock_id.and_then(|id| {
                state.burn_records.iter().find(|(k, _)| k == id)
            }) {
                None => Ok((Value::Null, vec![])),
                Some((_, record)) => Ok((
                    json!({"burner": record.burner,
                           "amount": record.amount.to_string(),
                           "fortyx_owner": record.fortyx_owner}),
                    vec![],
                )),
            }
        }
        "ft_transfer" | "ft_transfer_call" => {
            if deposit != 1 {
                return Err(BridgeError::new(
                    "ft_transfer requires exactly 1 yoctoNEAR",
                ));
            }
            let receiver = account_arg(args.get("receiver_id"))?;
            let amount = parse_u128_arg(args.get("amount"), "amount")?;
            if amount == 0 {
                return Err(BridgeError::new("transfer amount must be positive"));
            }
            if map_get(&state.storage, &receiver).is_none() {
                return Err(BridgeError::new(
                    "receiver account is not registered for storage",
                ));
            }
            if caller == receiver {
                return Err(BridgeError::new("transfer to self is not allowed"));
            }
            let balance = map_get(&state.balances, caller).unwrap_or(0);
            if balance < amount {
                return Err(BridgeError::new("insufficient wFYX balance"));
            }
            map_set(&mut state.balances, caller, balance - amount);
            let receiver_balance = map_get(&state.balances, &receiver).unwrap_or(0);
            map_set(&mut state.balances, &receiver, receiver_balance + amount);
            let value = if method == "ft_transfer_call" {
                json!("0")
            } else {
                Value::Null
            };
            Ok((value, vec![]))
        }
        "ft_balance_of" => {
            let account = args.get("account_id").and_then(|v| v.as_str());
            let balance = account
                .and_then(|id| map_get(&state.balances, id))
                .unwrap_or(0);
            Ok((json!(balance.to_string()), vec![]))
        }
        "ft_total_supply" => Ok((json!(state.total_supply.to_string()), vec![])),
        "ft_metadata" => Ok((
            json!({"spec": "ft-1.0.0", "name": "Wrapped FYX", "symbol": "wFYX",
                   "icon": null, "reference": null, "reference_hash": null,
                   "decimals": WFYX_DECIMALS}),
            vec![],
        )),
        "storage_deposit" => {
            let account_id = match args.get("account_id") {
                Some(Value::String(s)) if !s.is_empty() => s.clone(),
                _ => caller.to_string(),
            };
            let account_id = validate_account_id(&account_id)?.to_string();
            let total = map_get(&state.storage, &account_id).unwrap_or(0);
            if total == 0 && deposit < MIN_STORAGE_DEPOSIT {
                return Err(BridgeError::new(
                    "attached deposit less than the minimum storage balance",
                ));
            }
            let new_total = total + deposit;
            map_set(&mut state.storage, &account_id, new_total);
            Ok((
                json!({"total": new_total.to_string(),
                       "available": (new_total - MIN_STORAGE_DEPOSIT).to_string()}),
                vec![],
            ))
        }
        "storage_withdraw" => {
            if deposit != 0 {
                return Err(BridgeError::new(
                    "storage_withdraw does not accept a deposit",
                ));
            }
            let total = match map_get(&state.storage, caller) {
                Some(t) => t,
                None => {
                    return Err(BridgeError::new("account is not storage-registered"))
                }
            };
            let available = total - MIN_STORAGE_DEPOSIT;
            let amount = match args.get("amount") {
                None | Some(Value::Null) => available,
                other => parse_u128_arg(other, "amount")?,
            };
            if amount == 0 || amount > available {
                return Err(BridgeError::new("withdraw amount out of range"));
            }
            map_set(&mut state.storage, caller, total - amount);
            Ok((
                json!({"total": (total - amount).to_string(),
                       "available": (available - amount).to_string()}),
                vec![(caller.to_string(), amount)],
            ))
        }
        "storage_unregister" => {
            if deposit != 0 {
                return Err(BridgeError::new(
                    "storage_unregister does not accept a deposit",
                ));
            }
            let total = match map_get(&state.storage, caller) {
                Some(t) => t,
                None => return Ok((json!(false), vec![])),
            };
            let balance = map_get(&state.balances, caller).unwrap_or(0);
            if balance > 0 {
                let force = matches!(
                    args.get("force"),
                    Some(Value::Bool(true)) | Some(Value::Number(_)) | Some(Value::String(_))
                ) && !matches!(args.get("force"), Some(Value::Number(n)) if n.as_i64() == Some(0));
                if !force {
                    return Ok((json!(false), vec![]));
                }
                map_set(&mut state.balances, caller, 0);
                state.total_supply -= balance;
            }
            state.storage.retain(|(k, _)| k != caller);
            Ok((json!(true), vec![(caller.to_string(), total)]))
        }
        "storage_balance_of" => {
            let account = args.get("account_id").and_then(|v| v.as_str());
            match account.and_then(|id| map_get(&state.storage, id)) {
                None => Ok((Value::Null, vec![])),
                Some(total) => Ok((
                    json!({"total": total.to_string(),
                           "available": (total - MIN_STORAGE_DEPOSIT).to_string()}),
                    vec![],
                )),
            }
        }
        "storage_balance_bounds" => Ok((
            json!({"min": MIN_STORAGE_DEPOSIT.to_string(), "max": null}),
            vec![],
        )),
        other => Err(BridgeError::new(format!("unknown contract method {other}"))),
    }
}

// ---------------------------------------------------------------------------
// MockNearRPC
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MockAccessKey {
    pub nonce: u64,
    pub permission: AccessKeyPermission,
}

#[derive(Debug, Clone, PartialEq)]
pub struct MockNearAccount {
    pub balance: u128,
    /// pubkey hex -> access key (insertion-ordered).
    pub keys: Vec<(String, MockAccessKey)>,
    pub code: Option<Vec<u8>>,
    pub contract: Option<NearContractState>,
}

impl MockNearAccount {
    fn fresh() -> Self {
        MockNearAccount {
            balance: 0,
            keys: Vec::new(),
            code: None,
            contract: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct MockNearTxRecord {
    pub view: Value,
}

pub struct MockNearRPC {
    /// account_id -> account (insertion-ordered).
    pub accounts: Vec<(String, MockNearAccount)>,
    /// tx hash b58 -> record (insertion-ordered).
    pub transactions: Vec<(String, MockNearTxRecord)>,
    pub height: u64,
}

impl Default for MockNearRPC {
    fn default() -> Self {
        Self::new()
    }
}

impl MockNearRPC {
    pub fn new() -> Self {
        MockNearRPC {
            accounts: Vec::new(),
            transactions: Vec::new(),
            height: 1,
        }
    }

    pub fn endpoint(&self) -> &'static str {
        "mock://near-testnet"
    }

    fn account(&self, account_id: &str) -> Option<&MockNearAccount> {
        self.accounts
            .iter()
            .find(|(id, _)| id == account_id)
            .map(|(_, a)| a)
    }

    fn account_mut(&mut self, account_id: &str) -> Option<&mut MockNearAccount> {
        self.accounts
            .iter_mut()
            .find(|(id, _)| id == account_id)
            .map(|(_, a)| a)
    }

    /// Test-setup helper (not an RPC): `add_account`.
    pub fn add_account(
        &mut self,
        account_id: &str,
        pubkey: Option<[u8; 32]>,
        balance: u128,
    ) -> Result<()> {
        validate_account_id(account_id)?;
        let mut account = MockNearAccount::fresh();
        account.balance = balance;
        if let Some(pubkey) = pubkey {
            account.keys.push((
                hex_encode(&pubkey),
                MockAccessKey {
                    nonce: 0,
                    permission: AccessKeyPermission::FullAccess,
                },
            ));
        }
        if let Some(slot) = self.account_mut(account_id) {
            *slot = account;
        } else {
            self.accounts.push((account_id.to_string(), account));
        }
        Ok(())
    }

    /// Test-setup helper (not an RPC): `fund`.
    pub fn fund(&mut self, account_id: &str, yocto: u128) {
        if let Some(account) = self.account_mut(account_id) {
            account.balance += yocto;
        }
    }

    /// `block_hash`
    pub fn block_hash(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(b"near-mock-block-");
        hasher.update(self.height.to_string().as_bytes());
        hasher.finalize().into()
    }

    fn query(&mut self, params: &Value) -> Result<Value> {
        let request_type = params.get("request_type").and_then(|v| v.as_str());
        match request_type {
            Some("view_account") => {
                let account_id = params["account_id"].as_str().unwrap_or("");
                let account = match self.account(account_id) {
                    Some(a) => a,
                    None => {
                        return Err(BridgeError::new(format!(
                            "account {account_id} UNKNOWN_ACCOUNT"
                        )))
                    }
                };
                let code_hash = match &account.code {
                    None => "11111111111111111111111111111111".to_string(),
                    Some(code) => {
                        let mut hasher = Sha256::new();
                        hasher.update(code);
                        b58encode(&hasher.finalize())
                    }
                };
                Ok(json!({
                    "amount": account.balance.to_string(),
                    "locked": "0",
                    "code_hash": code_hash,
                    "storage_usage": account.code.as_ref().map_or(0, |c| c.len()),
                    "block_height": self.height,
                    "block_hash": b58encode(&self.block_hash()),
                }))
            }
            Some("view_access_key") => {
                let account_id = params["account_id"].as_str().unwrap_or("");
                let pubkey_param = params["public_key"].as_str().unwrap_or("");
                // Python: a malformed base58 key raises _b58_pubkey's
                // error; a key without ':' simply finds nothing.
                let raw = match pubkey_param.split_once(':') {
                    Some((_, rest)) => Some(parse_b58_pubkey(rest)?),
                    None => None,
                };
                let key = raw.and_then(|raw| {
                    let account = self.account(account_id)?;
                    account
                        .keys
                        .iter()
                        .find(|(k, _)| k == &hex_encode(&raw))
                        .map(|(_, v)| v)
                });
                let key = match key {
                    Some(k) => k,
                    None => return Err(BridgeError::new("access key not found")),
                };
                let permission = match &key.permission {
                    AccessKeyPermission::FullAccess => json!("FullAccess"),
                    AccessKeyPermission::FunctionCall {
                        allowance,
                        receiver_id,
                        method_names,
                    } => json!({"FunctionCall": {
                        "allowance": allowance.map(|a| a.to_string()),
                        "receiver_id": receiver_id,
                        "method_names": method_names,
                    }}),
                };
                Ok(json!({
                    "nonce": key.nonce,
                    "permission": permission,
                    "block_height": self.height,
                    "block_hash": b58encode(&self.block_hash()),
                }))
            }
            Some("call_function") => {
                let account_id = params["account_id"].as_str().unwrap_or("");
                let method_name = params["method_name"].as_str().unwrap_or("");
                let (contract_present, mut state) = match self.account(account_id) {
                    Some(a) => (a.contract.is_some(), a.contract.clone()),
                    None => (false, None),
                };
                if !contract_present {
                    return Err(BridgeError::new(
                        "contract is not initialised on this account",
                    ));
                }
                let args_b64 = params["args_base64"].as_str().unwrap_or("");
                let args: Value = (|| {
                    let raw = base64::engine::general_purpose::STANDARD
                        .decode(args_b64)
                        .ok()?;
                    serde_json::from_slice(&raw).ok()
                })()
                .ok_or_else(|| BridgeError::new("invalid function call args"))?;
                let state = state.as_mut().expect("contract checked above");
                let (value, _transfers) = contract_call(
                    state,
                    account_id,
                    account_id,
                    method_name,
                    &args,
                    0,
                    true,
                )?;
                // The live contract state is untouched by a view
                // (mutating methods are rejected above); write the
                // (unchanged) state back for symmetry with Python.
                if let Some(account) = self.account_mut(account_id) {
                    account.contract = Some(state.clone());
                }
                let rendered = py_dumps(&value, false, None);
                Ok(json!({
                    "result": rendered.bytes().collect::<Vec<u8>>(),
                    "logs": [],
                    "block_height": self.height,
                    "block_hash": b58encode(&self.block_hash()),
                }))
            }
            other => Err(BridgeError::new(format!(
                "unsupported query type {}",
                other.unwrap_or("None")
            ))),
        }
    }

    fn apply(&mut self, raw: &[u8]) -> Result<Value> {
        let parsed = parse_signed_transaction(raw)?;
        if !ed25519_verify(&parsed.public_key, &parsed.tx_hash, &parsed.signature) {
            return Err(BridgeError::new("transaction signature invalid"));
        }
        let snapshot = self.accounts.clone();
        let view = match self.execute(&parsed) {
            Ok(view) => view,
            Err(e) => {
                self.accounts = snapshot;
                return Err(e);
            }
        };
        let tx_hash_b58 = b58encode(&parsed.tx_hash);
        if let Some(slot) = self
            .transactions
            .iter_mut()
            .find(|(h, _)| h == &tx_hash_b58)
        {
            slot.1 = MockNearTxRecord { view: view.clone() };
        } else {
            self.transactions
                .push((tx_hash_b58.clone(), MockNearTxRecord { view: view.clone() }));
        }
        self.height += 1;
        let mut receipt_hasher = Sha256::new();
        receipt_hasher.update(raw);
        let receipt_id: [u8; 32] = receipt_hasher.finalize().into();
        Ok(json!({
            "status": {"SuccessValue": ""},
            "transaction": {"hash": tx_hash_b58,
                            "signer_id": parsed.signer_id,
                            "receiver_id": parsed.receiver_id},
            "transaction_outcome": {"id": tx_hash_b58, "outcome": {
                "status": {"SuccessReceiptId": b58encode(&receipt_id)}}},
            "receipts_outcome": [],
        }))
    }

    fn execute(&mut self, parsed: &ParsedSignedTransaction) -> Result<Value> {
        let signer_id = parsed.signer_id.clone();
        let receiver_id = parsed.receiver_id.clone();
        let signer = match self.account(&signer_id) {
            Some(a) => a.clone(),
            None => return Err(BridgeError::new("signer account does not exist")),
        };
        let pubkey_hex = hex_encode(&parsed.public_key);
        let key = signer
            .keys
            .iter()
            .find(|(k, _)| k == &pubkey_hex)
            .map(|(_, v)| v.clone());
        let key = match key {
            Some(k) => k,
            None => return Err(BridgeError::new("access key not found for signer")),
        };
        if parsed.nonce != key.nonce + 1 {
            return Err(BridgeError::new("invalid nonce"));
        }
        let first_is_create = matches!(parsed.actions.first(), Some(ParsedAction::CreateAccount));
        if self.account(&receiver_id).is_none() && !first_is_create {
            return Err(BridgeError::new("receiver account does not exist"));
        }
        let total_deposit: u128 = parsed
            .actions
            .iter()
            .map(|a| match a {
                ParsedAction::Transfer { deposit } => *deposit,
                ParsedAction::FunctionCall { deposit, .. } => *deposit,
                _ => 0,
            })
            .sum();
        if total_deposit > signer.balance {
            return Err(BridgeError::new(
                "signer balance too low for attached deposits",
            ));
        }
        // key["nonce"] = parsed nonce
        if let Some(account) = self.account_mut(&signer_id) {
            if let Some(slot) = account
                .keys
                .iter_mut()
                .find(|(k, _)| k == &pubkey_hex)
            {
                slot.1.nonce = parsed.nonce;
            }
        }
        for action in &parsed.actions {
            if let AccessKeyPermission::FunctionCall {
                receiver_id: allowed_receiver,
                method_names,
                ..
            } = &key.permission
            {
                let scope_ok = match action {
                    ParsedAction::FunctionCall { method_name, .. } => {
                        receiver_id == *allowed_receiver
                            && (method_names.is_empty()
                                || method_names.contains(method_name))
                    }
                    _ => false,
                };
                if !scope_ok {
                    return Err(BridgeError::new(
                        "function-call access key scope violated",
                    ));
                }
            }
            self.execute_action(&signer_id, &receiver_id, action)?;
        }
        let mut view_actions = Vec::with_capacity(parsed.actions.len());
        for action in &parsed.actions {
            view_actions.push(match action {
                ParsedAction::FunctionCall {
                    method_name,
                    args,
                    gas,
                    deposit,
                } => json!({"FunctionCall": {
                    "method_name": method_name,
                    "args": base64::engine::general_purpose::STANDARD.encode(args),
                    "gas": gas,
                    "deposit": deposit.to_string(),
                }}),
                ParsedAction::Transfer { deposit } => {
                    json!({"Transfer": {"deposit": deposit.to_string()}})
                }
                ParsedAction::CreateAccount => json!("CreateAccount"),
                ParsedAction::DeployContract { code, .. } => json!({"DeployContract": {
                    "code": base64::engine::general_purpose::STANDARD.encode(code),
                }}),
                ParsedAction::AddKey {
                    public_key,
                    access_key,
                } => json!({"AddKey": {
                    "public_key": format!("ed25519:{}", b58encode(public_key)),
                    // The Python mock's view always renders FullAccess.
                    "access_key": {"nonce": access_key.nonce, "permission": "FullAccess"},
                }}),
                ParsedAction::DeleteKey { public_key } => json!({"DeleteKey": {
                    "public_key": format!("ed25519:{}", b58encode(public_key)),
                }}),
                ParsedAction::DeleteAccount { beneficiary_id } => {
                    json!({"DeleteAccount": {"beneficiary_id": beneficiary_id}})
                }
                ParsedAction::Stake { .. } => json!({"stake": {}}),
            });
        }
        Ok(json!({
            "signer_id": signer_id,
            "public_key": format!("ed25519:{}", b58encode(&parsed.public_key)),
            "nonce": parsed.nonce,
            "receiver_id": receiver_id,
            "block_hash": b58encode(&parsed.block_hash),
            "actions": view_actions,
        }))
    }

    fn execute_action(
        &mut self,
        signer_id: &str,
        receiver_id: &str,
        action: &ParsedAction,
    ) -> Result<()> {
        match action {
            ParsedAction::CreateAccount => {
                if self.account(receiver_id).is_some() {
                    return Err(BridgeError::new("receiver account already exists"));
                }
                self.accounts
                    .push((receiver_id.to_string(), MockNearAccount::fresh()));
                return Ok(());
            }
            ParsedAction::Stake { .. } => {
                return Err(BridgeError::new("unsupported action stake"));
            }
            _ => {}
        }
        if self.account(receiver_id).is_none() {
            return Err(BridgeError::new("receiver account does not exist"));
        }
        match action {
            ParsedAction::Transfer { deposit } => {
                let deposit = *deposit;
                if let Some(signer) = self.account_mut(signer_id) {
                    signer.balance -= deposit;
                }
                if let Some(receiver) = self.account_mut(receiver_id) {
                    receiver.balance += deposit;
                }
                Ok(())
            }
            ParsedAction::DeployContract { code, .. } => {
                let already = self
                    .account(receiver_id)
                    .map_or(false, |a| a.code.is_some());
                if receiver_id != signer_id && already {
                    return Err(BridgeError::new("contract already deployed"));
                }
                if let Some(receiver) = self.account_mut(receiver_id) {
                    receiver.code = Some(code.clone());
                }
                Ok(())
            }
            ParsedAction::AddKey {
                public_key,
                access_key,
            } => {
                if let Some(receiver) = self.account_mut(receiver_id) {
                    let hex = hex_encode(public_key);
                    let entry = MockAccessKey {
                        nonce: access_key.nonce,
                        permission: access_key.permission.clone(),
                    };
                    if let Some(slot) = receiver.keys.iter_mut().find(|(k, _)| k == &hex) {
                        slot.1 = entry;
                    } else {
                        receiver.keys.push((hex, entry));
                    }
                }
                Ok(())
            }
            ParsedAction::DeleteKey { public_key } => {
                if let Some(receiver) = self.account_mut(receiver_id) {
                    let hex = hex_encode(public_key);
                    receiver.keys.retain(|(k, _)| k != &hex);
                }
                Ok(())
            }
            ParsedAction::DeleteAccount { beneficiary_id } => {
                let beneficiary_balance = match self.account(beneficiary_id) {
                    Some(b) => b.balance,
                    None => {
                        return Err(BridgeError::new(
                            "beneficiary account does not exist",
                        ))
                    }
                };
                let receiver_balance = self.account(receiver_id).map_or(0, |a| a.balance);
                if beneficiary_id != receiver_id {
                    if let Some(beneficiary) = self.account_mut(beneficiary_id) {
                        beneficiary.balance = beneficiary_balance + receiver_balance;
                    }
                }
                self.accounts.retain(|(id, _)| id != receiver_id);
                Ok(())
            }
            ParsedAction::FunctionCall {
                method_name,
                args,
                deposit,
                ..
            } => {
                let deposit = *deposit;
                let has_code = self.account(receiver_id).map_or(false, |a| a.code.is_some());
                if !has_code {
                    return Err(BridgeError::new("receiver has no contract code"));
                }
                if let Some(signer) = self.account_mut(signer_id) {
                    signer.balance -= deposit;
                }
                if let Some(receiver) = self.account_mut(receiver_id) {
                    receiver.balance += deposit;
                }
                let args_value: Value = match std::str::from_utf8(args)
                    .ok()
                    .and_then(|text| serde_json::from_str(text).ok())
                {
                    Some(v) => v,
                    None => {
                        return Err(BridgeError::new("function call args are not JSON"))
                    }
                };
                let contract_present = self
                    .account(receiver_id)
                    .map_or(false, |a| a.contract.is_some());
                if method_name == "new" && !contract_present {
                    let state = contract_new(&args_value)?;
                    if let Some(receiver) = self.account_mut(receiver_id) {
                        receiver.contract = Some(state);
                    }
                    return Ok(());
                }
                if !contract_present {
                    return Err(BridgeError::new("contract is not initialised"));
                }
                let mut state = self
                    .account(receiver_id)
                    .and_then(|a| a.contract.clone())
                    .expect("contract checked above");
                let (_value, transfers) = contract_call(
                    &mut state,
                    receiver_id,
                    signer_id,
                    method_name,
                    &args_value,
                    deposit,
                    false,
                )?;
                if let Some(receiver) = self.account_mut(receiver_id) {
                    receiver.contract = Some(state);
                }
                for (target, amount) in transfers {
                    let receiver_balance =
                        self.account(receiver_id).map_or(0, |a| a.balance);
                    if amount > receiver_balance {
                        return Err(BridgeError::new(
                            "contract balance too low for refund",
                        ));
                    }
                    if let Some(receiver) = self.account_mut(receiver_id) {
                        receiver.balance -= amount;
                    }
                    if let Some(target_account) = self.account_mut(&target) {
                        target_account.balance += amount;
                    }
                }
                Ok(())
            }
            ParsedAction::CreateAccount | ParsedAction::Stake { .. } => {
                unreachable!("handled above")
            }
        }
    }
}

impl NearRpcLike for MockNearRPC {
    fn rpc(&mut self, method: &str, params: Value) -> Result<Value> {
        match method {
            "status" => Ok(json!({
                "chain_id": "testnet",
                "version": {"version": "mock"},
                "latest_block_height": self.height,
                "latest_block_hash": b58encode(&self.block_hash()),
                "sync_info": {"syncing": false},
            })),
            "block" => Ok(json!({
                "header": {"height": self.height,
                           "hash": b58encode(&self.block_hash())},
            })),
            "query" => self.query(&params),
            "broadcast_tx_commit" => {
                let raw_b64 = match &params {
                    Value::Array(items) => items.first().and_then(|v| v.as_str()),
                    Value::String(s) => Some(s.as_str()),
                    _ => None,
                };
                let raw = raw_b64
                    .and_then(|text| {
                        base64::engine::general_purpose::STANDARD.decode(text).ok()
                    })
                    .ok_or_else(|| BridgeError::new("invalid base64 transaction"))?;
                self.apply(&raw)
            }
            "tx" => {
                // The Python mock returns None here; tx_status is
                // overridden below to map that to None.
                let hash = params[0].as_str().unwrap_or("");
                match self.transactions.iter().find(|(h, _)| h == hash) {
                    Some((_, record)) => Ok(json!({
                        "status": {"SuccessValue": ""},
                        "transaction": record.view,
                        "receipts_outcome": [
                            {"outcome": {"status": {"SuccessValue": ""}}}],
                    })),
                    None => Ok(Value::Null),
                }
            }
            other => Err(BridgeError::new(format!("unsupported mock method {other}"))),
        }
    }

    fn tx_status(&mut self, tx_hash_b58: &str, _signer_id: &str) -> Result<Option<Value>> {
        match self.transactions.iter().find(|(h, _)| h == tx_hash_b58) {
            None => Ok(None),
            Some((_, record)) => Ok(Some(json!({
                "status": {"SuccessValue": ""},
                "transaction": record.view,
                "receipts_outcome": [
                    {"outcome": {"status": {"SuccessValue": ""}}}],
            }))),
        }
    }
}
