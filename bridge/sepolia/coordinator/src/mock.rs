//! In-process mock of Sepolia + the gateway contract. It consumes
//! the very same raw signed transactions the live path sends, decodes
//! them, recovers senders, and applies the gateway semantics with the
//! same checks and error conditions as the Solidity implementation:
//! threshold ECDSA verification via ecrecover, distinct signers,
//! replay via the `released` flag, recipient/amount bound to the lock
//! record. Used by the mock E2E tests; never touches a network.

use std::collections::BTreeMap;
use std::sync::Mutex;

use serde_json::{json, Value};

use crate::eth::{
    ecrecover, hex_decode, hex_encode, keccak256, rlp_bytes, rlp_list, Address, DecodedTx,
};
use crate::gateway;
use crate::rpc::{EthRpc, RpcResult};

pub const MOCK_CHAIN_ID: u64 = 11155111;
pub const MOCK_GAS_PRICE: u128 = 1_000_000_000; // 1 gwei

#[derive(Debug, Clone)]
pub struct MockLock {
    pub sender: Address,
    pub amount: u128,
    pub dest_fortyx: [u8; 32],
    pub released: bool,
}

#[derive(Debug, Default, Clone)]
pub struct MockGatewayState {
    pub owner: Address,
    pub attesters: Vec<Address>,
    pub threshold: u128,
    pub lock_nonce: u128,
    pub locks: BTreeMap<[u8; 32], MockLock>,
}

#[derive(Debug)]
struct StoredReceipt {
    tx_hash: String,
    status_ok: bool,
    gas_used: u128,
    contract_address: Option<Address>,
    block_number: u64,
    logs: Vec<Value>,
}

#[derive(Debug, Default)]
pub struct MockChain {
    pub balances: BTreeMap<Address, u128>,
    pub nonces: BTreeMap<Address, u64>,
    pub gateways: BTreeMap<Address, MockGatewayState>,
    pub block_number: u64,
    receipts: BTreeMap<String, StoredReceipt>,
    logs: Vec<Value>,
}

impl MockChain {
    pub fn fund(&mut self, addr: Address, amount: u128) {
        *self.balances.entry(addr).or_insert(0) += amount;
    }
    pub fn balance(&self, addr: &Address) -> u128 {
        *self.balances.get(addr).unwrap_or(&0)
    }
}

pub struct MockEthRpc {
    pub chain: Mutex<MockChain>,
    /// Distinguishes block hashes between instances so tests can
    /// model two endpoints that disagree about the finalized head.
    pub salt: String,
}

impl MockEthRpc {
    pub fn new() -> Self {
        MockEthRpc::with_salt("main")
    }
    pub fn with_salt(salt: &str) -> Self {
        MockEthRpc {
            chain: Mutex::new(MockChain::default()),
            salt: salt.to_string(),
        }
    }
}

fn hexq(v: u128) -> String {
    format!("0x{v:x}")
}

fn addr_hex(a: &Address) -> String {
    format!("0x{}", hex_encode(a))
}

impl MockEthRpc {
    fn apply_tx(&self, raw: &[u8]) -> RpcResult<String> {
        let tx = DecodedTx::decode(raw).map_err(|e| format!("mock decode: {e}"))?;
        let sender = tx
            .sender(MOCK_CHAIN_ID)
            .map_err(|e| format!("mock sender: {e}"))?;
        let tx_hash = format!("0x{}", hex_encode(&crate::eth::LegacyTx::tx_hash(raw)));
        let mut chain = self.chain.lock().unwrap();

        let expected_nonce = *chain.nonces.get(&sender).unwrap_or(&0);
        if tx.nonce != expected_nonce {
            return Err(format!(
                "mock: bad nonce {} != {expected_nonce}",
                tx.nonce
            ));
        }
        let gas_used: u128 = match (tx.to, tx.data.len()) {
            (None, _) => 900_000,
            (Some(_), 0) => 21_000,
            (Some(_), _) => 90_000,
        };
        let gas_cost = tx.gas_price * gas_used;
        let balance = chain.balance(&sender);
        if balance < tx.value + gas_cost {
            return Err("mock: insufficient funds".into());
        }
        chain.balances.insert(sender, balance - gas_cost);
        chain.nonces.insert(sender, expected_nonce + 1);
        chain.block_number += 1;
        let block_number = chain.block_number;

        let mut logs: Vec<Value> = Vec::new();
        let mut contract_address = None;
        let mut status_ok = true;

        match tx.to {
            None => {
                // Contract creation: the lab bytecode always deploys a
                // gateway whose owner is the deployer.
                let pre = rlp_list(&[
                    rlp_bytes(&sender),
                    crate::eth::rlp_uint(tx.nonce as u128),
                ]);
                let hash = keccak256(&pre);
                let mut addr = [0u8; 20];
                addr.copy_from_slice(&hash[12..]);
                chain.gateways.insert(
                    addr,
                    MockGatewayState {
                        owner: sender,
                        ..Default::default()
                    },
                );
                // Creation value (0 in our flows) sits on the contract.
                chain.balances.insert(addr, tx.value);
                contract_address = Some(addr);
            }
            Some(to) => {
                // Tentative value transfer; rolled back on revert.
                let sender_after_gas = chain.balance(&sender);
                chain.balances.insert(sender, sender_after_gas - tx.value);
                *chain.balances.entry(to).or_insert(0) += tx.value;

                let is_gateway = chain.gateways.contains_key(&to);
                if is_gateway {
                    match apply_gateway_call(&mut chain, to, sender, &tx, block_number, &tx_hash) {
                        Ok(mut call_logs) => logs.append(&mut call_logs),
                        Err(_) => {
                            status_ok = false;
                            // Roll back the value transfer.
                            let to_bal = chain.balance(&to);
                            chain.balances.insert(to, to_bal - tx.value);
                            let s_bal = chain.balance(&sender);
                            chain.balances.insert(sender, s_bal + tx.value);
                            // Undo any partial gateway state change is
                            // the caller's responsibility: apply_gateway
                            // _call validates before mutating.
                        }
                    }
                }
            }
        }

        for log in &logs {
            chain.logs.push(log.clone());
        }
        chain.receipts.insert(
            tx_hash.clone(),
            StoredReceipt {
                tx_hash: tx_hash.clone(),
                status_ok,
                gas_used,
                contract_address,
                block_number,
                logs,
            },
        );
        Ok(tx_hash)
    }
}

/// Apply a call to the mock gateway. Validates everything before
/// mutating state, so a revert leaves no partial changes (matching
/// EVM transaction atomicity).
fn apply_gateway_call(
    chain: &mut MockChain,
    gateway_addr: Address,
    sender: Address,
    tx: &DecodedTx,
    block_number: u64,
    tx_hash: &str,
) -> Result<Vec<Value>, String> {
    let data = &tx.data;
    if data.len() < 4 {
        return Err("calldata too short".into());
    }
    let sel = [data[0], data[1], data[2], data[3]];
    let gw = chain
        .gateways
        .get(&gateway_addr)
        .ok_or("not a gateway")?
        .clone();

    if sel == crate::eth::selector("lock(bytes32)") {
        if tx.value == 0 {
            return Err("zero amount".into());
        }
        if data.len() < 36 {
            return Err("lock calldata too short".into());
        }
        let mut dest = [0u8; 32];
        dest.copy_from_slice(&data[4..36]);
        // lockId = keccak256(abi.encode(chainid, gateway, sender, nonce))
        let mut pre = Vec::new();
        pre.extend_from_slice(&crate::eth::abi_u256(MOCK_CHAIN_ID as u128));
        pre.extend_from_slice(&crate::eth::abi_address(&gateway_addr));
        pre.extend_from_slice(&crate::eth::abi_address(&sender));
        pre.extend_from_slice(&crate::eth::abi_u256(gw.lock_nonce));
        let lock_id = keccak256(&pre);
        let gw_mut = chain.gateways.get_mut(&gateway_addr).unwrap();
        gw_mut.lock_nonce += 1;
        gw_mut.locks.insert(
            lock_id,
            MockLock {
                sender,
                amount: tx.value,
                dest_fortyx: dest,
                released: false,
            },
        );
        let mut log_data = Vec::new();
        log_data.extend_from_slice(&crate::eth::abi_u256(tx.value));
        log_data.extend_from_slice(&dest);
        return Ok(vec![json!({
            "address": addr_hex(&gateway_addr),
            "topics": [
                format!("0x{}", hex_encode(&gateway::locked_topic())),
                format!("0x{}", hex_encode(&lock_id)),
                format!("0x{}", hex_encode(&crate::eth::abi_address(&sender))),
            ],
            "data": format!("0x{}", hex_encode(&log_data)),
            "blockNumber": hexq(block_number as u128),
            "transactionHash": tx_hash,
            "logIndex": "0x0",
        })]);
    }

    if sel == crate::eth::selector("setAttesters(address[],uint256)") {
        if sender != gw.owner {
            return Err("not owner".into());
        }
        // args: offset(32) || threshold(32) || len(32) || addrs...
        let args = &data[4..];
        if args.len() < 96 {
            return Err("setAttesters calldata too short".into());
        }
        let threshold = gateway::word_u128(&args[32..64])?;
        let len = gateway::word_u128(&args[64..96])? as usize;
        if len == 0 || threshold == 0 || threshold > len as u128 {
            return Err("bad attester config".into());
        }
        let mut addrs = Vec::new();
        for i in 0..len {
            let start = 96 + i * 32;
            if start + 32 > args.len() {
                return Err("setAttesters calldata truncated".into());
            }
            addrs.push(gateway::word_address(&args[start..start + 32])?);
        }
        let gw_mut = chain.gateways.get_mut(&gateway_addr).unwrap();
        gw_mut.attesters = addrs;
        gw_mut.threshold = threshold;
        return Ok(vec![]);
    }

    if sel == crate::eth::selector("release(bytes32,bytes[])") {
        let args = &data[4..];
        if args.len() < 64 {
            return Err("release calldata too short".into());
        }
        let mut lock_id = [0u8; 32];
        lock_id.copy_from_slice(&args[0..32]);
        let offset = gateway::word_u128(&args[32..64])? as usize;
        let lock = gw
            .locks
            .get(&lock_id)
            .ok_or("unknown lock")?
            .clone();
        if lock.released {
            return Err("already released".into());
        }
        // Decode bytes[] at args[offset..]: len || offsets || tails.
        let arr = &args[offset..];
        if arr.len() < 32 {
            return Err("release array missing".into());
        }
        let count = gateway::word_u128(&arr[0..32])? as usize;
        if (count as u128) < gw.threshold {
            return Err("below threshold".into());
        }
        let digest = gateway::release_digest(
            MOCK_CHAIN_ID,
            &gateway_addr,
            &lock_id,
            &lock.sender,
            lock.amount,
        );
        let mut seen: Vec<Address> = Vec::new();
        for i in 0..count {
            let off_pos = 32 + i * 32;
            if off_pos + 32 > arr.len() {
                return Err("release offsets truncated".into());
            }
            let rel = gateway::word_u128(&arr[off_pos..off_pos + 32])? as usize;
            let tail_pos = 32 + rel;
            if tail_pos + 32 > arr.len() {
                return Err("release tail truncated".into());
            }
            let sig_len = gateway::word_u128(&arr[tail_pos..tail_pos + 32])? as usize;
            if sig_len != 65 || tail_pos + 32 + 65 > arr.len() {
                return Err("bad signature length".into());
            }
            let sig = &arr[tail_pos + 32..tail_pos + 32 + 65];
            let mut r = [0u8; 32];
            let mut s = [0u8; 32];
            r.copy_from_slice(&sig[0..32]);
            s.copy_from_slice(&sig[32..64]);
            let v = sig[64];
            let signer = ecrecover(&digest, &r, &s, v).ok_or("bad signature")?;
            if !gw.attesters.contains(&signer) {
                return Err("not attester".into());
            }
            if seen.contains(&signer) {
                return Err("duplicate signer".into());
            }
            seen.push(signer);
        }
        if (seen.len() as u128) < gw.threshold {
            return Err("below threshold".into());
        }
        // All checks passed: mutate.
        let gw_mut = chain.gateways.get_mut(&gateway_addr).unwrap();
        gw_mut.locks.get_mut(&lock_id).unwrap().released = true;
        let gw_bal = chain.balance(&gateway_addr);
        chain
            .balances
            .insert(gateway_addr, gw_bal - lock.amount);
        let recip_bal = chain.balance(&lock.sender);
        chain.balances.insert(lock.sender, recip_bal + lock.amount);
        let mut log_data = Vec::new();
        log_data.extend_from_slice(&crate::eth::abi_u256(lock.amount));
        return Ok(vec![json!({
            "address": addr_hex(&gateway_addr),
            "topics": [
                format!("0x{}", hex_encode(&gateway::released_topic())),
                format!("0x{}", hex_encode(&lock_id)),
                format!("0x{}", hex_encode(&crate::eth::abi_address(&lock.sender))),
            ],
            "data": format!("0x{}", hex_encode(&log_data)),
            "blockNumber": hexq(block_number as u128),
            "transactionHash": tx_hash,
            "logIndex": "0x0",
        })]);
    }

    Err("unknown selector".into())
}

impl EthRpc for MockEthRpc {
    fn call(&self, method: &str, params: Value) -> RpcResult<Value> {
        let chain = self.chain.lock().unwrap();
        match method {
            "eth_chainId" => Ok(json!(hexq(MOCK_CHAIN_ID as u128))),
            "eth_gasPrice" => Ok(json!(hexq(MOCK_GAS_PRICE))),
            "eth_getBalance" => {
                let addr = crate::eth::parse_address(
                    params[0].as_str().ok_or("missing address")?,
                )?;
                Ok(json!(hexq(chain.balance(&addr))))
            }
            "eth_getTransactionCount" => {
                let addr = crate::eth::parse_address(
                    params[0].as_str().ok_or("missing address")?,
                )?;
                Ok(json!(hexq(*chain.nonces.get(&addr).unwrap_or(&0) as u128)))
            }
            "eth_sendRawTransaction" => {
                drop(chain);
                let raw_hex = params[0].as_str().ok_or("missing raw tx")?;
                let raw = hex_decode(raw_hex)?;
                self.apply_tx(&raw)
                    .map(|h| json!(h))
            }
            "eth_getTransactionReceipt" => {
                let hash = params[0].as_str().ok_or("missing hash")?;
                match chain.receipts.get(hash) {
                    None => Ok(Value::Null),
                    Some(r) => Ok(json!({
                        "transactionHash": r.tx_hash,
                        "status": if r.status_ok { "0x1" } else { "0x0" },
                        "gasUsed": hexq(r.gas_used),
                        "blockNumber": hexq(r.block_number as u128),
                        "contractAddress": r.contract_address.map(|a| addr_hex(&a)),
                        "logs": r.logs,
                    })),
                }
            }
            "eth_getBlockByNumber" => {
                let tag = params[0].as_str().unwrap_or("latest");
                let n = chain.block_number;
                let hash = format!(
                    "0x{}",
                    hex_encode(&keccak256(
                        format!("mockblock-{}-{n}", self.salt).as_bytes()
                    ))
                );
                let _ = tag;
                Ok(json!({
                    "number": hexq(n as u128),
                    "hash": hash,
                    "timestamp": "0x0",
                }))
            }
            "eth_call" => {
                let tx = &params[0];
                let to = crate::eth::parse_address(
                    tx.get("to").and_then(|t| t.as_str()).ok_or("eth_call missing to")?,
                )?;
                let data = hex_decode(
                    tx.get("data").and_then(|d| d.as_str()).unwrap_or("0x"),
                )?;
                let gw = chain.gateways.get(&to).ok_or("eth_call: not a gateway")?;
                if data.len() < 4 {
                    return Err("eth_call: short data".into());
                }
                let sel = [data[0], data[1], data[2], data[3]];
                if sel == crate::eth::selector("releaseDigest(bytes32,address,uint256)") {
                    let mut lock_id = [0u8; 32];
                    lock_id.copy_from_slice(&data[4..36]);
                    let recipient = gateway::word_address(&data[36..68])?;
                    let amount = gateway::word_u128(&data[68..100])?;
                    let d = gateway::release_digest(MOCK_CHAIN_ID, &to, &lock_id, &recipient, amount);
                    return Ok(json!(format!("0x{}", hex_encode(&d))));
                }
                if sel == crate::eth::selector("locks(bytes32)") {
                    let mut lock_id = [0u8; 32];
                    lock_id.copy_from_slice(&data[4..36]);
                    let lock = gw.locks.get(&lock_id).cloned().unwrap_or(MockLock {
                        sender: [0u8; 20],
                        amount: 0,
                        dest_fortyx: [0u8; 32],
                        released: false,
                    });
                    let mut out = Vec::new();
                    out.extend_from_slice(&crate::eth::abi_address(&lock.sender));
                    out.extend_from_slice(&crate::eth::abi_u256(lock.amount));
                    out.extend_from_slice(&lock.dest_fortyx);
                    out.extend_from_slice(&crate::eth::abi_u256(if lock.released { 1 } else { 0 }));
                    return Ok(json!(format!("0x{}", hex_encode(&out))));
                }
                if sel == crate::eth::selector("threshold()") {
                    return Ok(json!(format!(
                        "0x{}",
                        hex_encode(&crate::eth::abi_u256(gw.threshold))
                    )));
                }
                Err("eth_call: unknown selector".into())
            }
            "eth_getLogs" => {
                let filter = &params[0];
                let address = crate::eth::parse_address(
                    filter.get("address").and_then(|a| a.as_str()).ok_or("logs missing address")?,
                )?;
                let topic0 = filter
                    .get("topics")
                    .and_then(|t| t.get(0))
                    .and_then(|t| t.as_str())
                    .unwrap_or("")
                    .to_string();
                let from = filter
                    .get("fromBlock")
                    .and_then(|b| b.as_str())
                    .map(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).unwrap_or(0))
                    .unwrap_or(0);
                let to_b = filter
                    .get("toBlock")
                    .and_then(|b| b.as_str())
                    .map(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).unwrap_or(u64::MAX))
                    .unwrap_or(u64::MAX);
                let out: Vec<Value> = chain
                    .logs
                    .iter()
                    .filter(|l| {
                        let a_ok = l.get("address").and_then(|a| a.as_str())
                            == Some(addr_hex(&address).as_str());
                        let t_ok = l
                            .get("topics")
                            .and_then(|t| t.get(0))
                            .and_then(|t| t.as_str())
                            == Some(topic0.as_str());
                        let bn = l
                            .get("blockNumber")
                            .and_then(|b| b.as_str())
                            .map(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).unwrap_or(0))
                            .unwrap_or(0);
                        a_ok && t_ok && bn >= from && bn <= to_b
                    })
                    .cloned()
                    .collect();
                Ok(json!(out))
            }
            "eth_estimateGas" => {
                // The mock does not enforce gas limits (it models
                // gateway semantics, not a gas schedule); return a
                // plausible constant so coordinator code paths that
                // consult estimates behave the same as live.
                Ok(json!("0x30000"))
            }
            other => Err(format!("mock: unsupported method {other}")),
        }
    }
}
