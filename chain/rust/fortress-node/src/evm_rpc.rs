//! v1.8.0 Ethereum JSON-RPC (see evm_rpc_main.rs for the process model).
use crate::coordinator::{Coordinator, Timings};
use fortress_core::core;
use fortress_core::evm_contract::{
    self, hex_addr, EvmBlockCtx, BLOCK_GAS_LIMIT, EVM_CHAIN_ID, EVM_CONTRACT_KIND, EVM_TRANSFER_KIND,
    TIMESTAMP_BASE, TIMESTAMP_SLOT, TX_GAS_CAP,
};
use fortress_core::json::Json;
use fortress_core::Reject;
use fortress_evm::{decode_signed, keccak256, Address, SignedTx, B256, U256};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

pub const CLIENT_VERSION: &str = "fortress-evm-rpc/1.8.2";
const EMPTY_UNCLES: &str = "0x1dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d49347";
const MAX_BODY: usize = 4 * 1024 * 1024;
const MAX_BATCH: usize = 100;
const MAX_PENDING: usize = 256;
const MAX_FAILED_TXS: usize = 256;
const MAX_CONNECTIONS: usize = 32;
const MAX_LOG_RANGE: u64 = 10_000;

fn reject(m: impl Into<String>) -> Reject {
    Reject::new(m.into())
}

fn qty(v: u128) -> Value {
    Value::String(format!("0x{v:x}"))
}

fn qty_u256(v: &U256) -> Value {
    Value::String(format!("{v:#x}"))
}

fn hex_bytes(b: &[u8]) -> String {
    format!("0x{}", hex::encode(b))
}

fn jstr<'a>(j: &'a Json, k: &str) -> &'a str {
    j.get(k).and_then(|v| v.as_str()).unwrap_or("")
}

fn jint(j: &Json, k: &str) -> i128 {
    j.get(k).and_then(|v| v.as_int()).unwrap_or(0)
}

// ---------------------------------------------------------------------------
// Index (follower)

#[derive(Clone)]
struct EvmTx {
    signed: SignedTx,
    raw: String,
    kind: String,
    /// Consensus receipt (fortress_core::evm_contract) for this tx.
    receipt: Json,
    /// Index among the block's EVM txs (Ethereum transactionIndex).
    index: usize,
    log_start: usize,
}

struct BlockInfo {
    number: u64,
    hash: String,
    parent: String,
    tx_root: String,
    state_root: String,
    receipts_root: Option<String>,
    txs: Vec<EvmTx>,
    gas_used: u64,
    bloom: [u8; 256],
    size: usize,
}

struct Queued {
    signed: SignedTx,
    raw: String,
    envelope: Json,
}

struct Shared {
    /// Follower chain: genesis + blocks + state, rebuilt by local replay.
    chain: Json,
    blocks: Vec<BlockInfo>,
    by_hash: HashMap<String, u64>,
    tx_loc: HashMap<String, (u64, usize)>,
    queue: Vec<Queued>,
    failed: VecDeque<(String, String)>,
    last_error: Option<String>,
}

type State = Arc<(Mutex<Shared>, Condvar)>;

fn bloom_of(receipts: &[&Json]) -> [u8; 256] {
    let mut bloom = [0u8; 256];
    let mut add = |bytes: &[u8]| {
        let h = keccak256(bytes);
        for i in [0usize, 2, 4] {
            let bit = (((h[i] as usize) << 8) | h[i + 1] as usize) & 2047;
            bloom[255 - bit / 8] |= 1 << (bit % 8);
        }
    };
    for r in receipts {
        for log in r.get("logs").and_then(|l| l.as_list()).cloned().unwrap_or_default() {
            add(&hex::decode(jstr(&log, "address").trim_start_matches("0x")).unwrap_or_default());
            for t in log.get("topics").and_then(|t| t.as_list()).cloned().unwrap_or_default() {
                add(&hex::decode(t.as_str().unwrap_or("").trim_start_matches("0x")).unwrap_or_default());
            }
        }
    }
    bloom
}

fn raw_bytes(envelope: &Json) -> Option<Vec<u8>> {
    hex::decode(jstr(envelope, "raw").strip_prefix("0x")?).ok()
}

fn genesis_info(chain: &Json) -> BlockInfo {
    let g = chain.get("genesis").cloned().unwrap_or(Json::Null);
    BlockInfo {
        number: 0,
        hash: format!("0x{}", jstr(&g, "hash")),
        parent: format!("0x{}", "00".repeat(32)),
        tx_root: format!("0x{}", jstr(&g, "tx_root")),
        state_root: format!("0x{}", jstr(&g, "state_root")),
        receipts_root: None,
        txs: Vec::new(),
        gas_used: 0,
        bloom: [0u8; 256],
        size: g.canonical().len(),
    }
}

fn index_block(block: &Json, receipts: &[Json]) -> Result<BlockInfo, Reject> {
    let mut txs = Vec::new();
    let mut r_iter = receipts.iter();
    let mut log_start = 0usize;
    for tx in block.get("transactions").and_then(|t| t.as_list()).cloned().unwrap_or_default() {
        let kind = jstr(&tx, "kind");
        if kind != EVM_CONTRACT_KIND && kind != EVM_TRANSFER_KIND {
            continue;
        }
        let raw = raw_bytes(&tx).ok_or_else(|| reject("indexed EVM tx has malformed raw"))?;
        let signed = decode_signed(&raw, EVM_CHAIN_ID).map_err(|e| reject(format!("index decode: {e}")))?;
        let receipt = r_iter.next().cloned().ok_or_else(|| reject("receipt count mismatch"))?;
        if jstr(&receipt, "tx_hash") != evm_contract::hex_b256(&signed.hash) {
            return Err(reject("receipt/tx hash mismatch"));
        }
        let nlogs = receipt.get("logs").and_then(|l| l.as_list()).map(|l| l.len()).unwrap_or(0);
        txs.push(EvmTx {
            signed,
            raw: jstr(&tx, "raw").to_string(),
            kind: kind.to_string(),
            receipt,
            index: txs.len(),
            log_start,
        });
        log_start += nlogs;
    }
    if r_iter.next().is_some() {
        return Err(reject("receipt count mismatch"));
    }
    let gas_used = txs.last().map(|t| jint(&t.receipt, "cumulative_gas_used") as u64).unwrap_or(0);
    let refs: Vec<&Json> = txs.iter().map(|t| &t.receipt).collect();
    Ok(BlockInfo {
        number: jint(block, "height") as u64,
        hash: format!("0x{}", jstr(block, "hash")),
        parent: format!("0x{}", jstr(block, "parent_hash")),
        tx_root: format!("0x{}", jstr(block, "tx_root")),
        state_root: format!("0x{}", jstr(block, "state_root")),
        receipts_root: block.get("evm_receipts_root").and_then(|v| v.as_str()).map(|s| format!("0x{s}")),
        bloom: bloom_of(&refs),
        txs,
        gas_used,
        size: block.canonical().len(),
    })
}

/// Bring the follower up to `verified` (a coordinator-verified chain) by
/// re-executing every new block locally and checking its header hash.
fn follow(shared: &mut Shared, verified: &Json) -> Result<usize, Reject> {
    let blocks = verified.get("blocks").and_then(|b| b.as_list()).map(Vec::as_slice).unwrap_or_default();
    let have = shared.blocks.len() - 1;
    if blocks.len() < have {
        return Err(reject("verified chain shorter than follower"));
    }
    let mut added = 0;
    for block in &blocks[have..] {
        let txs = block.get("transactions").and_then(|t| t.as_list()).cloned().unwrap_or_default();
        let (header, candidate, receipts) = core::proposal_with_receipts(&shared.chain, &txs)?;
        if header.get("hash") != block.get("hash") || header.get("state_root") != block.get("state_root") {
            return Err(reject(format!(
                "FATAL: local re-execution diverged at height {}",
                jint(block, "height")
            )));
        }
        let info = index_block(block, &receipts)?;
        if let Some(map) = shared.chain.as_map_mut() {
            if let Some(Json::List(list)) = map.get_mut("blocks") {
                list.push(block.clone());
            }
            map.insert("state".into(), candidate);
        }
        for t in &info.txs {
            let h = evm_contract::hex_b256(&t.signed.hash);
            shared.tx_loc.insert(h.clone(), (info.number, t.index));
            shared.failed.retain(|(hash, _)| hash != &h);
        }
        shared.by_hash.insert(info.hash.clone(), info.number);
        shared.blocks.push(info);
        added += 1;
    }
    if added > 0 {
        let loc = &shared.tx_loc;
        shared.queue.retain(|q| !loc.contains_key(&evm_contract::hex_b256(&q.signed.hash)));
    }
    Ok(added)
}

fn follower_root(verified: &Json) -> Result<Json, Reject> {
    let g = verified.get("genesis").ok_or_else(|| reject("no genesis"))?;
    let origin = verified.get("origin").ok_or_else(|| reject("no origin"))?;
    let validators = g.get("validator_set").and_then(|v| v.as_list()).cloned().unwrap_or_default();
    let mut chain = core::make_genesis_ext(
        jstr(origin, "initial_address"),
        &validators,
        jint(verified, "total_supply"),
        g.get("native_symbol").and_then(|v| v.as_str()),
        g.get("tx_format").and_then(|v| v.as_str()),
        g.get("evm_mode").and_then(|v| v.as_str()),
        g.get("forte_resources").and_then(|v| v.as_str()),
        g.get("ecdsa_mode").and_then(|v| v.as_str()),
    )?;
    if chain.get("genesis") != Some(g) {
        return Err(reject("genesis mismatch"));
    }
    if !evm_contract::evm_enabled(chain.get("state").unwrap_or(&Json::Null))? {
        return Err(reject("this devnet genesis has no evm_mode; fortress-evm-rpc needs an EVM (v1.8.0) genesis"));
    }
    if let Some(map) = chain.as_map_mut() {
        map.insert("origin".into(), origin.clone());
    }
    Ok(chain)
}

// ---------------------------------------------------------------------------
// Producer: this process is the coordinator for queued EVM txs.

fn producer(state: State, home: PathBuf) {
    let mut coord = match Coordinator::open(&home) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("evm-rpc: coordinator open failed: {}", e.0);
            std::process::exit(1);
        }
    };
    let mut last_sync = Instant::now() - Duration::from_secs(10);
    loop {
        let batch: Vec<Json> = {
            let (lock, cvar) = &*state;
            let mut g = lock.lock().unwrap();
            if g.queue.is_empty() {
                let (g2, _) = cvar.wait_timeout(g, Duration::from_millis(500)).unwrap();
                g = g2;
            }
            g.queue.iter().take(MAX_BATCH).map(|q| q.envelope.clone()).collect()
        };
        if !batch.is_empty() {
            let mut timings = Timings::new();
            let result = coord.finalize_bft(&batch, &mut timings, None, None);
            if let Err(e) = &result {
                eprintln!("evm-rpc: finalize failed: {}", e.0);
                let (lock, _) = &*state;
                let mut g = lock.lock().unwrap();
                g.last_error = Some(e.0.clone());
                // Drop the failed batch (each was pre-validated; a failure
                // here means the head moved underneath us).
                let hashes: Vec<String> = batch
                    .iter()
                    .filter_map(|t| raw_bytes(t))
                    .map(|r| evm_contract::hex_b256(&keccak256(&r)))
                    .collect();
                for h in &hashes {
                    g.failed.retain(|(hash, _)| hash != h);
                    if g.failed.len() >= MAX_FAILED_TXS {
                        g.failed.pop_front();
                    }
                    g.failed.push_back((h.clone(), e.0.clone()));
                }
                g.queue.retain(|q| !hashes.contains(&evm_contract::hex_b256(&q.signed.hash)));
            }
        } else if last_sync.elapsed() < Duration::from_secs(2) {
            continue;
        }
        last_sync = Instant::now();
        match coord.verified_chain() {
            Ok(verified) => {
                let (lock, _) = &*state;
                let mut g = lock.lock().unwrap();
                if let Err(e) = follow(&mut g, &verified) {
                    eprintln!("evm-rpc: follower error: {}", e.0);
                    if e.0.starts_with("FATAL") {
                        std::process::exit(3);
                    }
                }
            }
            Err(e) => eprintln!("evm-rpc: chain sync failed: {}", e.0),
        }
    }
}

// ---------------------------------------------------------------------------
// JSON-RPC methods

#[derive(Debug)]
struct RpcError {
    code: i64,
    message: String,
    data: Option<Value>,
}

fn rpc_err(code: i64, message: impl Into<String>) -> RpcError {
    RpcError { code, message: message.into(), data: None }
}

fn invalid(m: impl Into<String>) -> RpcError {
    rpc_err(-32602, m)
}

fn param<'a>(params: &'a Value, i: usize) -> Option<&'a Value> {
    params.as_array().and_then(|a| a.get(i)).filter(|v| !v.is_null())
}

fn parse_addr(v: Option<&Value>) -> Result<Address, RpcError> {
    let s = v.and_then(|v| v.as_str()).ok_or_else(|| invalid("address required"))?;
    let b = hex::decode(s.strip_prefix("0x").unwrap_or(s)).map_err(|_| invalid("bad address"))?;
    if b.len() != 20 {
        return Err(invalid("bad address"));
    }
    Ok(Address::from_slice(&b))
}

fn parse_data(v: Option<&Value>) -> Result<Vec<u8>, RpcError> {
    match v.and_then(|v| v.as_str()) {
        None => Ok(Vec::new()),
        Some(s) => hex::decode(s.strip_prefix("0x").unwrap_or(s)).map_err(|_| invalid("bad hex data")),
    }
}

fn parse_qty(v: Option<&Value>) -> Result<Option<U256>, RpcError> {
    match v {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => {
            let t = s.strip_prefix("0x").ok_or_else(|| invalid("quantity must be 0x-hex"))?;
            U256::from_str_radix(if t.is_empty() { "0" } else { t }, 16)
                .map(Some)
                .map_err(|_| invalid("bad quantity"))
        }
        Some(Value::Number(n)) => n.as_u64().map(|x| Some(U256::from(x))).ok_or_else(|| invalid("bad quantity")),
        _ => Err(invalid("bad quantity")),
    }
}

fn head(g: &Shared) -> u64 {
    (g.blocks.len() - 1) as u64
}

/// Block tag -> number. `None` tag = latest.
fn block_number(g: &Shared, v: Option<&Value>) -> Result<u64, RpcError> {
    let h = head(g);
    match v {
        None => Ok(h),
        Some(Value::String(s)) => match s.as_str() {
            "latest" | "pending" | "safe" | "finalized" => Ok(h),
            "earliest" => Ok(0),
            _ => {
                let n = parse_qty(v)?.ok_or_else(|| invalid("bad block"))?;
                Ok(n.saturating_to::<u64>())
            }
        },
        Some(Value::Object(o)) => {
            if let Some(hash) = o.get("blockHash").and_then(|h| h.as_str()) {
                g.by_hash.get(&hash.to_lowercase()).copied().ok_or_else(|| rpc_err(-32001, "block not found"))
            } else {
                block_number(g, o.get("blockNumber"))
            }
        }
        _ => Err(invalid("bad block tag")),
    }
}

/// State reads are served at the latest block only (the RPC keeps no
/// historical state); an older explicit block is an error, not a lie.
fn state_at<'a>(g: &'a Shared, v: Option<&Value>) -> Result<&'a Json, RpcError> {
    let n = block_number(g, v)?;
    if n != head(g) {
        return Err(rpc_err(-32000, format!(
            "historical state not available (block {n}; this RPC serves the latest state, head {})",
            head(g)
        )));
    }
    Ok(g.chain.get("state").unwrap())
}

fn map_get<'a>(state: &'a Json, map: &str, key: &str) -> Option<&'a Json> {
    state.get(map).and_then(|m| m.get(key))
}

fn tx_object(t: &SignedTx, raw: &str, mined: Option<(&BlockInfo, usize, &Json)>) -> Value {
    let mut o = json!({
        "hash": evm_contract::hex_b256(&t.hash),
        "nonce": qty(t.nonce as u128),
        "from": hex_addr(&t.from),
        "to": t.to.map(|a| hex_addr(&a)),
        "value": qty_u256(&t.value),
        "gas": qty(t.gas_limit as u128),
        "input": hex_bytes(&t.data),
        "type": qty(t.tx_type as u128),
        "chainId": qty(t.chain_id as u128),
        "v": qty(t.v as u128),
        "r": qty_u256(&t.r),
        "s": qty_u256(&t.s),
        "blockHash": Value::Null,
        "blockNumber": Value::Null,
        "transactionIndex": Value::Null,
        "gasPrice": qty(t.max_fee),
    });
    if t.tx_type == 2 {
        o["maxFeePerGas"] = qty(t.max_fee);
        o["maxPriorityFeePerGas"] = qty(t.tip);
        o["yParity"] = qty(t.v as u128);
        o["accessList"] = Value::Array(
            t.access_list
                .iter()
                .map(|(a, keys)| {
                    json!({"address": hex_addr(a),
                           "storageKeys": keys.iter().map(evm_contract::hex_b256).collect::<Vec<_>>()})
                })
                .collect(),
        );
    }
    if let Some((b, i, receipt)) = mined {
        o["blockHash"] = json!(b.hash);
        o["blockNumber"] = qty(b.number as u128);
        o["transactionIndex"] = qty(i as u128);
        o["gasPrice"] = qty(jint(receipt, "effective_gas_price") as u128);
    }
    let _ = raw;
    o
}

fn log_objects(b: &BlockInfo, t: &EvmTx) -> Vec<Value> {
    let logs = t.receipt.get("logs").and_then(|l| l.as_list()).cloned().unwrap_or_default();
    logs.iter()
        .enumerate()
        .map(|(i, l)| {
            json!({
                "address": jstr(l, "address"),
                "topics": l.get("topics").and_then(|t| t.as_list()).cloned().unwrap_or_default()
                    .iter().map(|t| Value::String(t.as_str().unwrap_or("").to_string())).collect::<Vec<_>>(),
                "data": jstr(l, "data"),
                "blockNumber": qty(b.number as u128),
                "blockHash": b.hash,
                "transactionHash": evm_contract::hex_b256(&t.signed.hash),
                "transactionIndex": qty(t.index as u128),
                "logIndex": qty((t.log_start + i) as u128),
                "removed": false,
            })
        })
        .collect()
}

fn receipt_object(b: &BlockInfo, t: &EvmTx) -> Value {
    let r = &t.receipt;
    let bloom = bloom_of(&[r]);
    json!({
        "transactionHash": evm_contract::hex_b256(&t.signed.hash),
        "transactionIndex": qty(t.index as u128),
        "blockHash": b.hash,
        "blockNumber": qty(b.number as u128),
        "from": jstr(r, "from"),
        "to": r.get("to").and_then(|v| v.as_str()),
        "cumulativeGasUsed": qty(jint(r, "cumulative_gas_used") as u128),
        "gasUsed": qty(jint(r, "gas_used") as u128),
        "effectiveGasPrice": qty(jint(r, "effective_gas_price") as u128),
        "contractAddress": r.get("contract_address").and_then(|v| v.as_str()),
        "logs": log_objects(b, t),
        "logsBloom": hex_bytes(&bloom),
        "status": qty(jint(r, "status") as u128),
        "type": qty(t.signed.tx_type as u128),
    })
}

fn block_object(g: &Shared, b: &BlockInfo, full: bool) -> Value {
    let ctx_prevrandao = {
        let mut pre = b"FORTYX/EVM/PREVRANDAO/V1".to_vec();
        pre.extend_from_slice(&hex::decode(b.parent.trim_start_matches("0x")).unwrap_or_default());
        keccak256(&pre)
    };
    let txs: Vec<Value> = b
        .txs
        .iter()
        .map(|t| {
            if full {
                tx_object(&t.signed, &t.raw, Some((b, t.index, &t.receipt)))
            } else {
                json!(evm_contract::hex_b256(&t.signed.hash))
            }
        })
        .collect();
    json!({
        "number": qty(b.number as u128),
        "hash": b.hash,
        "parentHash": b.parent,
        "nonce": "0x0000000000000000",
        "sha3Uncles": EMPTY_UNCLES,
        "logsBloom": hex_bytes(&b.bloom),
        "transactionsRoot": b.tx_root,
        "stateRoot": b.state_root,
        "receiptsRoot": b.receipts_root.clone().unwrap_or_else(|| format!("0x{}", "00".repeat(32))),
        "miner": hex_addr(&evm_contract::coinbase()),
        "difficulty": "0x0",
        "totalDifficulty": "0x0",
        "extraData": "0x",
        "size": qty(b.size as u128),
        "gasLimit": qty(BLOCK_GAS_LIMIT as u128),
        "gasUsed": qty(b.gas_used as u128),
        "timestamp": qty((TIMESTAMP_BASE + b.number * TIMESTAMP_SLOT) as u128),
        "mixHash": evm_contract::hex_b256(&ctx_prevrandao),
        "baseFeePerGas": "0x1",
        "withdrawals": [],
        "withdrawalsRoot": "0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421",
        "blobGasUsed": "0x0",
        "excessBlobGas": "0x0",
        "transactions": txs,
        "uncles": [],
    })
    .tap(|_| {
        let _ = g;
    })
}

trait Tap: Sized {
    fn tap(self, f: impl FnOnce(&Self)) -> Self {
        f(&self);
        self
    }
}
impl Tap for Value {}

struct CallArgs {
    from: Address,
    to: Option<Address>,
    data: Vec<u8>,
    value: U256,
    gas: Option<u64>,
}

fn call_args(v: Option<&Value>) -> Result<CallArgs, RpcError> {
    let o = v.and_then(|v| v.as_object()).ok_or_else(|| invalid("call object required"))?;
    let from = match o.get("from").filter(|v| !v.is_null()) {
        Some(f) => parse_addr(Some(f))?,
        None => Address::ZERO,
    };
    let to = match o.get("to").filter(|v| !v.is_null()) {
        Some(t) => Some(parse_addr(Some(t))?),
        None => None,
    };
    let data = parse_data(o.get("input").filter(|v| !v.is_null()).or(o.get("data")))?;
    let value = parse_qty(o.get("value"))?.unwrap_or(U256::ZERO);
    let gas = parse_qty(o.get("gas"))?.map(|g| g.saturating_to::<u64>());
    Ok(CallArgs { from, to, data, value, gas })
}

fn revert_error(output: &[u8]) -> RpcError {
    let mut message = "execution reverted".to_string();
    // Error(string) selector 0x08c379a0
    if output.len() >= 68 && output[..4] == [0x08, 0xc3, 0x79, 0xa0] {
        let len = U256::from_be_slice(&output[36..68]).saturating_to::<usize>();
        if len <= output.len() - 68 {
            if let Ok(s) = std::str::from_utf8(&output[68..68 + len]) {
                message = format!("execution reverted: {s}");
            }
        }
    }
    RpcError { code: 3, message, data: Some(Value::String(hex_bytes(output))) }
}

fn pending_nonce(g: &Shared, addr: &Address) -> u64 {
    let state = g.chain.get("state").unwrap();
    let base = map_get(state, "evm_nonces", &hex_addr(addr)).and_then(|v| v.as_int()).unwrap_or(0) as u64;
    base + g.queue.iter().filter(|q| q.signed.from == *addr).count() as u64
}

fn send_raw(state: &State, raw_hex: &str) -> Result<Value, RpcError> {
    let raw = hex::decode(raw_hex.strip_prefix("0x").unwrap_or(raw_hex)).map_err(|_| invalid("bad raw tx hex"))?;
    let signed = decode_signed(&raw, EVM_CHAIN_ID).map_err(|e| rpc_err(-32000, format!("invalid transaction: {e}")))?;
    let hash = evm_contract::hex_b256(&signed.hash);
    let (lock, cvar) = &**state;
    let mut g = lock.lock().unwrap();
    if g.tx_loc.contains_key(&hash) || g.queue.iter().any(|q| q.signed.hash == signed.hash) {
        return Ok(json!(hash));
    }
    if g.queue.len() >= MAX_PENDING {
        return Err(rpc_err(-32005, "transaction queue full; retry later"));
    }
    // Routing (design D-6): plain EIP-1559 value transfers to a non-contract
    // account keep the existing evm_raw_transfer path; everything else
    // (create, calldata, contract targets, legacy EIP-155) is evm_raw_contract.
    let st = g.chain.get("state").unwrap();
    let to_contract = signed
        .to
        .map(|a| map_get(st, "evm_code_hash", &hex_addr(&a)).is_some())
        .unwrap_or(false);
    let kind = if signed.tx_type == 2 && signed.to.is_some() && signed.data.is_empty() && !to_contract {
        EVM_TRANSFER_KIND
    } else {
        EVM_CONTRACT_KIND
    };
    let mut env = BTreeMap::new();
    env.insert("chain_id".to_string(), Json::Str(core::CHAIN_ID.to_string()));
    env.insert("kind".to_string(), Json::Str(kind.to_string()));
    env.insert("raw".to_string(), Json::Str(hex_bytes(&raw)));
    let envelope = Json::Object(env);
    // Pre-validate exactly as the next block would: head state + queue + tx.
    let mut scratch = st.clone();
    let mut ctx = EvmBlockCtx::from_chain(&g.chain).map_err(|e| rpc_err(-32000, e.0))?;
    let height = ctx.height as i128;
    let genesis = jstr(g.chain.get("genesis").unwrap(), "hash").to_string();
    for q in &g.queue {
        core::apply_tx_with_ctx(&mut scratch, &q.envelope, height, Some(&genesis), Some(&mut ctx))
            .map_err(|e| rpc_err(-32000, format!("queue revalidation failed: {}", e.0)))?;
    }
    core::apply_tx_with_ctx(&mut scratch, &envelope, height, Some(&genesis), Some(&mut ctx))
        .map_err(|e| rpc_err(-32000, e.0))?;
    g.failed.retain(|(failed_hash, _)| failed_hash != &hash);
    g.queue.push(Queued { signed, raw: hex_bytes(&raw), envelope });
    cvar.notify_all();
    Ok(json!(hash))
}

fn get_logs(g: &Shared, filter: Option<&Value>) -> Result<Value, RpcError> {
    let f = filter.and_then(|v| v.as_object()).cloned().unwrap_or_default();
    let (from, to) = if let Some(h) = f.get("blockHash").and_then(|h| h.as_str()) {
        let n = *g.by_hash.get(&h.to_lowercase()).ok_or_else(|| rpc_err(-32001, "block not found"))?;
        (n, n)
    } else {
        (block_number(g, f.get("fromBlock"))?, block_number(g, f.get("toBlock"))?)
    };
    let to = to.min(head(g));
    if from > to {
        return Ok(json!([]));
    }
    if to - from > MAX_LOG_RANGE {
        return Err(rpc_err(-32005, format!("block range too large (max {MAX_LOG_RANGE})")));
    }
    let addrs: Option<Vec<String>> = match f.get("address") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(vec![s.to_lowercase()]),
        Some(Value::Array(a)) => Some(a.iter().filter_map(|x| x.as_str()).map(|s| s.to_lowercase()).collect()),
        _ => return Err(invalid("bad address filter")),
    };
    let topics: Vec<Option<Vec<String>>> = match f.get("topics") {
        Some(Value::Array(a)) => a
            .iter()
            .map(|t| match t {
                Value::Null => None,
                Value::String(s) => Some(vec![s.to_lowercase()]),
                Value::Array(x) => Some(x.iter().filter_map(|y| y.as_str()).map(|s| s.to_lowercase()).collect()),
                _ => None,
            })
            .collect(),
        _ => Vec::new(),
    };
    let mut out = Vec::new();
    for n in from..=to {
        let b = &g.blocks[n as usize];
        for t in &b.txs {
            for log in log_objects(b, t) {
                if let Some(a) = &addrs {
                    if !a.contains(&log["address"].as_str().unwrap_or("").to_string()) {
                        continue;
                    }
                }
                let lt: Vec<String> = log["topics"]
                    .as_array()
                    .map(|a| a.iter().map(|x| x.as_str().unwrap_or("").to_string()).collect())
                    .unwrap_or_default();
                let ok = topics.iter().enumerate().all(|(i, want)| match want {
                    None => true,
                    Some(set) => lt.get(i).map(|x| set.contains(x)).unwrap_or(false),
                });
                if ok {
                    out.push(log);
                }
            }
        }
    }
    Ok(Value::Array(out))
}

fn dispatch(state: &State, method: &str, params: &Value) -> Result<Value, RpcError> {
    if method == "eth_sendRawTransaction" {
        let raw = param(params, 0).and_then(|v| v.as_str()).ok_or_else(|| invalid("raw tx required"))?;
        return send_raw(state, raw);
    }
    let (lock, _) = &**state;
    let g = lock.lock().unwrap();
    let st = g.chain.get("state").unwrap();
    match method {
        "web3_clientVersion" => Ok(json!(CLIENT_VERSION)),
        "net_version" => Ok(json!(EVM_CHAIN_ID.to_string())),
        "net_listening" => Ok(json!(true)),
        "net_peerCount" => Ok(json!("0x0")),
        "eth_chainId" => Ok(qty(EVM_CHAIN_ID as u128)),
        "eth_blockNumber" => Ok(qty(head(&g) as u128)),
        "eth_syncing" => Ok(json!(false)),
        "eth_mining" => Ok(json!(false)),
        "eth_hashrate" => Ok(json!("0x0")),
        "eth_accounts" => Ok(json!([])),
        "eth_coinbase" => Ok(json!(hex_addr(&evm_contract::coinbase()))),
        "eth_gasPrice" => Ok(json!("0x2")),
        "eth_maxPriorityFeePerGas" => Ok(json!("0x1")),
        "eth_blobBaseFee" => Ok(json!("0x1")),
        "eth_getBalance" => {
            let a = parse_addr(param(params, 0))?;
            let s = state_at(&g, param(params, 1))?;
            Ok(qty(map_get(s, "evm_balances", &hex_addr(&a)).and_then(|v| v.as_int()).unwrap_or(0) as u128))
        }
        "eth_getTransactionCount" => {
            let a = parse_addr(param(params, 0))?;
            if param(params, 1).and_then(|v| v.as_str()) == Some("pending") {
                return Ok(qty(pending_nonce(&g, &a) as u128));
            }
            let s = state_at(&g, param(params, 1))?;
            Ok(qty(map_get(s, "evm_nonces", &hex_addr(&a)).and_then(|v| v.as_int()).unwrap_or(0) as u128))
        }
        "eth_getCode" => {
            let a = parse_addr(param(params, 0))?;
            let s = state_at(&g, param(params, 1))?;
            let code = map_get(s, "evm_code_hash", &hex_addr(&a))
                .and_then(|h| h.as_str())
                .and_then(|h| map_get(s, "evm_codes", h))
                .and_then(|c| c.as_str())
                .unwrap_or("0x");
            Ok(json!(if code.starts_with("0x") { code.to_string() } else { format!("0x{code}") }))
        }
        "eth_getStorageAt" => {
            let a = parse_addr(param(params, 0))?;
            let slot = parse_qty(param(params, 1))?.ok_or_else(|| invalid("slot required"))?;
            let s = state_at(&g, param(params, 2))?;
            let key = evm_contract::hex_u256(&slot);
            let v = s
                .get("evm_storage")
                .and_then(|m| m.get(&hex_addr(&a)))
                .and_then(|m| m.get(&key))
                .and_then(|v| v.as_str())
                .map(|v| v.to_string())
                .unwrap_or_else(|| format!("0x{}", "00".repeat(32)));
            Ok(json!(v))
        }
        "eth_call" => {
            let c = call_args(param(params, 0))?;
            let s = state_at(&g, param(params, 1))?;
            let ctx = EvmBlockCtx::from_chain(&g.chain).map_err(|e| rpc_err(-32000, e.0))?;
            let gas = c.gas.unwrap_or(TX_GAS_CAP).min(TX_GAS_CAP);
            let r = evm_contract::call_readonly(s, &ctx, c.from, c.to, c.data, c.value, gas)
                .map_err(|e| rpc_err(-32000, e))?;
            if r.success {
                Ok(json!(hex_bytes(&r.output)))
            } else if r.reverted {
                Err(revert_error(&r.output))
            } else {
                Err(rpc_err(-32000, format!("execution halted: {}", r.halt.unwrap_or_default())))
            }
        }
        "eth_estimateGas" => {
            let c = call_args(param(params, 0))?;
            let s = state_at(&g, param(params, 1))?;
            let ctx = EvmBlockCtx::from_chain(&g.chain).map_err(|e| rpc_err(-32000, e.0))?;
            let cap = c.gas.unwrap_or(TX_GAS_CAP).min(TX_GAS_CAP);
            match evm_contract::estimate_gas(s, &ctx, c.from, c.to, c.data.clone(), c.value, cap) {
                Ok(gas) => Ok(qty(gas as u128)),
                Err(e) if e.starts_with("execution reverted") => {
                    let r = evm_contract::call_readonly(s, &ctx, c.from, c.to, c.data, c.value, cap)
                        .map_err(|e| rpc_err(-32000, e))?;
                    Err(revert_error(&r.output))
                }
                Err(e) => Err(rpc_err(-32000, e)),
            }
        }
        "eth_getBlockByNumber" => {
            let n = block_number(&g, param(params, 0))?;
            let full = param(params, 1).and_then(|v| v.as_bool()).unwrap_or(false);
            Ok(g.blocks.get(n as usize).map(|b| block_object(&g, b, full)).unwrap_or(Value::Null))
        }
        "eth_getBlockByHash" => {
            let h = param(params, 0).and_then(|v| v.as_str()).ok_or_else(|| invalid("hash required"))?;
            let full = param(params, 1).and_then(|v| v.as_bool()).unwrap_or(false);
            Ok(g.by_hash
                .get(&h.to_lowercase())
                .and_then(|n| g.blocks.get(*n as usize))
                .map(|b| block_object(&g, b, full))
                .unwrap_or(Value::Null))
        }
        "eth_getBlockTransactionCountByNumber" => {
            let n = block_number(&g, param(params, 0))?;
            Ok(g.blocks.get(n as usize).map(|b| qty(b.txs.len() as u128)).unwrap_or(Value::Null))
        }
        "eth_getTransactionByHash" => {
            let h = param(params, 0).and_then(|v| v.as_str()).ok_or_else(|| invalid("hash required"))?.to_lowercase();
            if let Some((n, i)) = g.tx_loc.get(&h) {
                let b = &g.blocks[*n as usize];
                let t = &b.txs[*i];
                return Ok(tx_object(&t.signed, &t.raw, Some((b, t.index, &t.receipt))));
            }
            Ok(g.queue
                .iter()
                .find(|q| evm_contract::hex_b256(&q.signed.hash) == h)
                .map(|q| tx_object(&q.signed, &q.raw, None))
                .unwrap_or(Value::Null))
        }
        "eth_getTransactionReceipt" => {
            let h = param(params, 0).and_then(|v| v.as_str()).ok_or_else(|| invalid("hash required"))?.to_lowercase();
            Ok(g.tx_loc
                .get(&h)
                .map(|(n, i)| {
                    let b = &g.blocks[*n as usize];
                    receipt_object(b, &b.txs[*i])
                })
                .unwrap_or(Value::Null))
        }
        "eth_feeHistory" => {
            let count = parse_qty(param(params, 0))?.map(|c| c.saturating_to::<u64>()).unwrap_or(1).clamp(1, 1024);
            let newest = block_number(&g, param(params, 1))?.min(head(&g));
            let n = count.min(newest + 1);
            let oldest = newest + 1 - n;
            let pct: Vec<Value> = param(params, 2).and_then(|v| v.as_array()).cloned().unwrap_or_default();
            let mut ratios = Vec::new();
            let mut rewards = Vec::new();
            for b in oldest..=newest {
                ratios.push(json!(g.blocks[b as usize].gas_used as f64 / BLOCK_GAS_LIMIT as f64));
                rewards.push(Value::Array(pct.iter().map(|_| json!("0x1")).collect()));
            }
            let mut out = json!({
                "oldestBlock": qty(oldest as u128),
                "baseFeePerGas": vec![json!("0x1"); (n + 1) as usize],
                "gasUsedRatio": ratios,
                "baseFeePerBlobGas": vec![json!("0x1"); (n + 1) as usize],
                "blobGasUsedRatio": vec![json!(0.0); n as usize],
            });
            if !pct.is_empty() {
                out["reward"] = Value::Array(rewards);
            }
            Ok(out)
        }
        "eth_getLogs" => get_logs(&g, param(params, 0)),
        "fortyx_status" => Ok(json!({
            "head": head(&g),
            "queued": g.queue.len(),
            "last_error": g.last_error,
            "evm_mode": jstr(st, "evm_mode"),
            "state_root": g.blocks.last().map(|b| b.state_root.clone()),
        })),
        "fortyx_txStatus" => {
            let h = param(params, 0).and_then(|v| v.as_str()).ok_or_else(|| invalid("hash required"))?.to_lowercase();
            if g.tx_loc.contains_key(&h) {
                Ok(json!({"status": "included"}))
            } else if let Some((_, e)) = g.failed.iter().find(|(hash, _)| hash == &h) {
                Ok(json!({"status": "failed", "error": e}))
            } else if g.queue.iter().any(|q| evm_contract::hex_b256(&q.signed.hash) == h) {
                Ok(json!({"status": "queued"}))
            } else {
                Ok(json!({"status": "unknown"}))
            }
        }
        _ => Err(rpc_err(-32601, format!("the method {method} does not exist/is not available"))),
    }
}

fn handle_one(state: &State, req: &Value) -> Value {
    let id = req.get("id").cloned().unwrap_or(Value::Null);
    let method = match req.get("method").and_then(|m| m.as_str()) {
        Some(m) if req.get("jsonrpc").and_then(|v| v.as_str()) == Some("2.0") => m,
        _ => return json!({"jsonrpc": "2.0", "id": id, "error": {"code": -32600, "message": "invalid request"}}),
    };
    let params = req.get("params").cloned().unwrap_or(json!([]));
    match dispatch(state, method, &params) {
        Ok(result) => json!({"jsonrpc": "2.0", "id": id, "result": result}),
        Err(e) => {
            let mut err = json!({"code": e.code, "message": e.message});
            if let Some(d) = e.data {
                err["data"] = d;
            }
            json!({"jsonrpc": "2.0", "id": id, "error": err})
        }
    }
}

fn handle_body(state: &State, body: &[u8]) -> Value {
    match serde_json::from_slice::<Value>(body) {
        Err(_) => json!({"jsonrpc": "2.0", "id": null, "error": {"code": -32700, "message": "parse error"}}),
        Ok(Value::Array(list)) => {
            if list.is_empty() || list.len() > MAX_BATCH {
                return json!({"jsonrpc": "2.0", "id": null, "error": {"code": -32600, "message": "invalid batch size"}});
            }
            Value::Array(list.iter().map(|r| handle_one(state, r)).collect())
        }
        Ok(req) => handle_one(state, &req),
    }
}

// ---------------------------------------------------------------------------
// Minimal HTTP/1.1 server (loopback), CORS "*", keep-alive.

fn write_response(stream: &mut TcpStream, status: &str, body: &[u8], keep: bool) -> std::io::Result<()> {
    let head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\
         Access-Control-Allow-Origin: *\r\nAccess-Control-Allow-Methods: POST, GET, OPTIONS\r\n\
         Access-Control-Allow-Headers: *\r\nAccess-Control-Max-Age: 86400\r\nConnection: {}\r\n\r\n",
        body.len(),
        if keep { "keep-alive" } else { "close" }
    );
    stream.write_all(head.as_bytes())?;
    stream.write_all(body)?;
    stream.flush()
}

struct ConnectionSlot(Arc<AtomicUsize>);

impl Drop for ConnectionSlot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

fn serve_conn(state: State, stream: TcpStream) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
    let mut writer = match stream.try_clone() {
        Ok(w) => w,
        Err(_) => return,
    };
    let mut reader = BufReader::new(stream);
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).unwrap_or(0) == 0 {
            return;
        }
        let mut parts = line.split_whitespace();
        let method = parts.next().unwrap_or("").to_string();
        let mut length = 0usize;
        let mut keep = true;
        loop {
            let mut h = String::new();
            if reader.read_line(&mut h).unwrap_or(0) == 0 {
                return;
            }
            let h = h.trim_end();
            if h.is_empty() {
                break;
            }
            if let Some((k, v)) = h.split_once(':') {
                let k = k.trim().to_ascii_lowercase();
                let v = v.trim();
                if k == "content-length" {
                    length = v.parse().unwrap_or(usize::MAX);
                } else if k == "connection" && v.eq_ignore_ascii_case("close") {
                    keep = false;
                }
            }
        }
        if length > MAX_BODY {
            let _ = write_response(&mut writer, "413 Payload Too Large", b"{}", false);
            return;
        }
        let mut body = vec![0u8; length];
        if reader.read_exact(&mut body).is_err() {
            return;
        }
        let result = match method.as_str() {
            "OPTIONS" => write_response(&mut writer, "204 No Content", b"", keep),
            "POST" => {
                let out = handle_body(&state, &body);
                write_response(&mut writer, "200 OK", out.to_string().as_bytes(), keep)
            }
            "GET" => write_response(
                &mut writer,
                "200 OK",
                json!({"service": CLIENT_VERSION, "chainId": EVM_CHAIN_ID}).to_string().as_bytes(),
                keep,
            ),
            _ => write_response(&mut writer, "405 Method Not Allowed", b"{}", false),
        };
        if result.is_err() || !keep {
            return;
        }
    }
}

// ---------------------------------------------------------------------------
// CLI

fn flag<'a>(args: &'a [String], name: &str) -> Option<&'a str> {
    args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).map(|s| s.as_str())
}

fn cmd_serve(args: &[String]) -> i32 {
    let home = PathBuf::from(flag(args, "--home").unwrap_or(".fortress-network"));
    let port: u16 = flag(args, "--port").and_then(|p| p.parse().ok()).unwrap_or(47945);
    let bind = flag(args, "--bind").unwrap_or("127.0.0.1");
    if bind != "127.0.0.1" && bind != "::1" && bind != "localhost" {
        // Exposure policy: the RPC is loopback-only; publish it (if ever)
        // through the operator's existing private network, not here.
        eprintln!("error: fortress-evm-rpc binds loopback only (got {bind})");
        return 2;
    }
    let mut coord = match Coordinator::open(&home) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: {}", e.0);
            return 1;
        }
    };
    let verified = match coord.verified_chain() {
        Ok(v) => v,
        Err(e) => {
            eprintln!("error: {}", e.0);
            return 1;
        }
    };
    let root = match follower_root(&verified) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("error: {}", e.0);
            return 1;
        }
    };
    let mut shared = Shared {
        blocks: vec![genesis_info(&root)],
        by_hash: HashMap::new(),
        tx_loc: HashMap::new(),
        queue: Vec::new(),
        failed: VecDeque::new(),
        last_error: None,
        chain: root,
    };
    let gh = shared.blocks[0].hash.clone();
    shared.by_hash.insert(gh, 0);
    if let Err(e) = follow(&mut shared, &verified) {
        eprintln!("error: initial replay: {}", e.0);
        return 1;
    }
    drop(coord);
    let state: State = Arc::new((Mutex::new(shared), Condvar::new()));
    {
        let state = state.clone();
        let home = home.clone();
        std::thread::spawn(move || producer(state, home));
    }
    let listener = match TcpListener::bind((bind, port)) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("error: bind {bind}:{port}: {e}");
            return 1;
        }
    };
    {
        let g = state.0.lock().unwrap();
        println!(
            "{}",
            json!({"service": CLIENT_VERSION, "listen": format!("http://{bind}:{port}"),
                   "chainId": EVM_CHAIN_ID, "head": head(&g)})
        );
    }
    let active = Arc::new(AtomicUsize::new(0));
    for stream in listener.incoming().flatten() {
        if active.load(Ordering::Relaxed) >= MAX_CONNECTIONS {
            continue;
        }
        active.fetch_add(1, Ordering::Relaxed);
        let slot = ConnectionSlot(Arc::clone(&active));
        let state = state.clone();
        if let Err(e) = std::thread::Builder::new().spawn(move || {
            let _slot = slot;
            serve_conn(state, stream);
        }) {
            eprintln!("evm-rpc: could not start connection worker: {e}");
        }
    }
    0
}

fn cmd_fund(args: &[String]) -> i32 {
    let home = PathBuf::from(flag(args, "--home").unwrap_or(".fortress-network"));
    let to = match flag(args, "--to") {
        Some(t) => t.to_lowercase(),
        None => {
            eprintln!("error: --to required");
            return 2;
        }
    };
    let amount: i128 = match flag(args, "--amount").and_then(|a| a.parse().ok()) {
        Some(a) => a,
        None => {
            eprintln!("error: --amount required");
            return 2;
        }
    };
    let run = || -> Result<Json, Reject> {
        let mut coord = Coordinator::open(&home)?;
        let chain = coord.verified_chain()?;
        let faucet = coord.faucet.clone();
        let addr = jstr(&faucet, "address").to_string();
        let state = chain.get("state").ok_or_else(|| reject("no state"))?;
        let nonce = map_get(state, "nonces", &addr).and_then(|v| v.as_int()).unwrap_or(0) + 1;
        let registered = map_get(state, "keys", &addr).is_some();
        let mut policy = BTreeMap::new();
        policy.insert("evm_address".to_string(), Json::Str(to.clone()));
        let tx = core::create_signed_tx_v2(
            &faucet, &addr, amount, nonce, "evm_fund", Json::Object(policy), None, None, !registered,
        )?;
        let mut timings = Timings::new();
        coord.finalize_bft(&[tx], &mut timings, None, None)
    };
    match run() {
        Ok(receipt) => {
            println!("{}", receipt.to_serde().map(|v| v.to_string()).unwrap_or_default());
            0
        }
        Err(e) => {
            eprintln!("error: {}", e.0);
            1
        }
    }
}

pub fn main(args: &[String]) -> i32 {
    match args.first().map(|s| s.as_str()) {
        Some("serve") => cmd_serve(&args[1..]),
        Some("fund") => cmd_fund(&args[1..]),
        _ => {
            eprintln!("usage: fortress-evm-rpc serve --home DIR [--port 47945] | fund --home DIR --to 0x.. --amount N");
            2
        }
    }
}
