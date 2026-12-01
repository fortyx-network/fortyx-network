//! FORTYX general EVM execution engine on revm (research).
//!
//! Unlike `revm_transfer` (simple-transfer verification only), this binary
//! executes REAL EVM bytecode: contract deployment (CREATE), contract calls
//! with calldata, storage persistence, eth_call and gas estimation — with
//! per-opcode gas charged by revm itself (Cancun), never a fixed 21000.
//!
//! Protocol: one JSON request on stdin, one JSON response on stdout.
//! State is supplied and returned in full by the caller (the Python adapter
//! `fortress/revm_exec.py` owns persistence):
//!   accounts: {"0x..": {"balance": N, "nonce": N,
//!                       "code": "0x..",                       (optional)
//!                       "storage": {"0x<64hex>": "0x<64hex>"}}} (optional)
//!
//! Modes:
//! - "execute":  {"txs": ["0x02..."]} — signed EIP-1559 txs (transfers,
//!   creations, calls). Admission mirrors the FORTYX subledger rules
//!   (chain id, nonce, value/up-front bounds, zero-address bans). Txs that
//!   fail admission are "rejected" (not included, no state change). Txs
//!   admitted but reverting/halting in revm are INCLUDED with status
//!   "reverted"/"halted": nonce and gas are still charged, exactly like
//!   Ethereum. Every included receipt carries revm's actual gas_used.
//!   Fees follow the FORTYX convention: fee_pool += gas_used * effective
//!   price (no burn), cross-checked against revm's beneficiary/burn split.
//! - "call":     {"call": {"from","to","data","value","gas_limit"}} —
//!   read-only eth_call; state is never modified or returned.
//! - "estimate": {"tx": {"from","to","data","value","gas_limit"}} —
//!   unsigned template; binary-searches the minimal gas limit whose revm
//!   execution succeeds (gas price 0 during estimation so balances do not
//!   distort the search; gas_used itself is price-independent).
//!
//! Failure contract: any internal inconsistency (fee accounting mismatch,
//! unavailable code, out-of-range values) aborts the whole request with a
//! non-zero exit — the caller must fail closed and discard everything.
//! Access lists are rejected explicitly (gas accounting would differ);
//! they are not silently ignored.
use k256::ecdsa::{RecoveryId, Signature, VerifyingKey};
use revm::{
    bytecode::Bytecode,
    context::{result::ExecutionResult, TxEnv},
    database::InMemoryDB,
    primitives::{hardfork::SpecId, hex, keccak256, Address, Bytes, TxKind, U256},
    state::AccountInfo,
    Context, ExecuteEvm, MainBuilder, MainContext,
};
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::io::Read;

const SECP_N: [u8; 32] = [
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFE,
    0xBA, 0xAE, 0xDC, 0xE6, 0xAF, 0x48, 0xA0, 0x3B, 0xBF, 0xD2, 0x5E, 0x8C, 0xD0, 0x36, 0x41, 0x41,
];
const MAX_RLP: usize = 131072;
const BENEFICIARY: Address = Address::ZERO;

// ---------------------------------------------------------------------------
// Canonical RLP (same decoder as revm_transfer.rs; kept self-contained so the
// verified transfer binary is never touched).
// ---------------------------------------------------------------------------
#[derive(Debug, Clone)]
enum Rlp {
    B(Vec<u8>),
    L(Vec<Rlp>),
}

fn be_len(b: &[u8]) -> Result<usize, String> {
    if b.is_empty() || b[0] == 0 || b.len() > 8 {
        return Err("non-canonical RLP length".into());
    }
    Ok(b.iter().fold(0usize, |a, x| (a << 8) | *x as usize))
}

fn parse(s: &[u8], pos: usize, depth: usize) -> Result<(Rlp, usize), String> {
    if depth > 16 {
        return Err("RLP nesting".into());
    }
    let p = *s.get(pos).ok_or("RLP truncated")?;
    let at = |a: usize, b: usize| s.get(a..b).ok_or_else(|| "RLP truncated".to_string());
    match p {
        0x00..=0x7f => Ok((Rlp::B(vec![p]), pos + 1)),
        0x80..=0xb7 => {
            let n = (p - 0x80) as usize;
            let b = at(pos + 1, pos + 1 + n)?.to_vec();
            if n == 1 && b[0] < 0x80 {
                return Err("non-canonical single byte".into());
            }
            Ok((Rlp::B(b), pos + 1 + n))
        }
        0xb8..=0xbf => {
            let ll = (p - 0xb7) as usize;
            let n = be_len(at(pos + 1, pos + 1 + ll)?)?;
            if n <= 55 {
                return Err("non-canonical long string".into());
            }
            let st = pos + 1 + ll;
            Ok((Rlp::B(at(st, st + n)?.to_vec()), st + n))
        }
        _ => {
            let (st, n) = if p <= 0xf7 {
                (pos + 1, (p - 0xc0) as usize)
            } else {
                let ll = (p - 0xf7) as usize;
                let n = be_len(at(pos + 1, pos + 1 + ll)?)?;
                if n <= 55 {
                    return Err("non-canonical long list".into());
                }
                (pos + 1 + ll, n)
            };
            let end = st + n;
            if end > s.len() {
                return Err("RLP truncated list".into());
            }
            let mut out = Vec::new();
            let mut c = st;
            while c < end {
                if out.len() >= 1024 {
                    return Err("RLP list length".into());
                }
                let (child, next) = parse(s, c, depth + 1)?;
                if next > end {
                    return Err("RLP child overran".into());
                }
                out.push(child);
                c = next;
            }
            Ok((Rlp::L(out), end))
        }
    }
}

fn int(r: &Rlp) -> Result<U256, String> {
    match r {
        Rlp::B(b) if b.len() <= 32 && (b.is_empty() || b[0] != 0) => Ok(U256::from_be_slice(b)),
        _ => Err("invalid integer".into()),
    }
}

fn enc_len(n: usize, off: u8) -> Vec<u8> {
    if n <= 55 {
        vec![off + n as u8]
    } else {
        let b = (n as u64).to_be_bytes();
        let b: Vec<u8> = b.iter().copied().skip_while(|x| *x == 0).collect();
        let mut v = vec![off + 55 + b.len() as u8];
        v.extend(b);
        v
    }
}

fn encode(r: &Rlp) -> Vec<u8> {
    match r {
        Rlp::B(b) if b.len() == 1 && b[0] < 0x80 => b.clone(),
        Rlp::B(b) => {
            let mut v = enc_len(b.len(), 0x80);
            v.extend(b);
            v
        }
        Rlp::L(items) => {
            let body: Vec<u8> = items.iter().flat_map(encode).collect();
            let mut v = enc_len(body.len(), 0xc0);
            v.extend(body);
            v
        }
    }
}

struct Decoded {
    nonce: U256,
    tip: U256,
    cap: U256,
    gas: U256,
    to: Option<Address>,
    value: U256,
    data: Vec<u8>,
    access_len: usize,
    from: Address,
    hash: [u8; 32],
}

fn decode_and_recover(raw: &[u8], chain_id: u64) -> Result<Decoded, String> {
    if raw.first() != Some(&0x02) || raw.len() > MAX_RLP {
        return Err("not a bounded EIP-1559 typed transaction".into());
    }
    let (root, end) = parse(raw, 1, 0)?;
    if end != raw.len() {
        return Err("trailing bytes".into());
    }
    let f = match &root {
        Rlp::L(f) if f.len() == 12 => f,
        _ => return Err("EIP-1559 transaction must have 12 fields".into()),
    };
    let to = match &f[5] {
        Rlp::B(b) if b.is_empty() => None,
        Rlp::B(b) if b.len() == 20 => Some(Address::from_slice(b)),
        _ => return Err("bad recipient".into()),
    };
    let data = match &f[7] {
        Rlp::B(b) if b.len() <= 65536 => b.clone(),
        _ => return Err("bad calldata".into()),
    };
    let access_len = match &f[8] {
        Rlp::L(a) if a.len() <= 256 => a.len(),
        _ => return Err("bad access list".into()),
    };
    let (cid, nonce, tip, cap, gas, value) =
        (int(&f[0])?, int(&f[1])?, int(&f[2])?, int(&f[3])?, int(&f[4])?, int(&f[6])?);
    let (yp, r, s) = (int(&f[9])?, int(&f[10])?, int(&f[11])?);
    let n = U256::from_be_bytes(SECP_N);
    if yp > U256::from(1) || r.is_zero() || r >= n || s.is_zero() || s > n / U256::from(2)
        || gas.is_zero() || tip > cap
    {
        return Err("invalid EIP-1559 signature shape/fee fields".into());
    }
    if cid != U256::from(chain_id) {
        return Err("wrong chain id (replay protection)".into());
    }
    let signing = keccak256([&[0x02u8][..], &encode(&Rlp::L(f[..9].to_vec()))].concat());
    let sig = Signature::from_scalars(r.to_be_bytes::<32>(), s.to_be_bytes::<32>())
        .map_err(|_| "invalid ECDSA signature")?;
    let rid = RecoveryId::new(yp == U256::from(1), false);
    let vk = VerifyingKey::recover_from_prehash(signing.as_slice(), &sig, rid)
        .map_err(|_| "ECDSA signature recovery failed")?;
    let pt = vk.to_encoded_point(false);
    let from = Address::from_slice(&keccak256(&pt.as_bytes()[1..])[12..]);
    Ok(Decoded { nonce, tip, cap, gas, to, value, data, access_len, from, hash: keccak256(raw).0 })
}

// ---------------------------------------------------------------------------
// JSON state <-> revm
// ---------------------------------------------------------------------------
#[derive(Clone, Default)]
struct Acct {
    balance: u128,
    nonce: u64,
    code: Vec<u8>,
    storage: BTreeMap<U256, U256>,
}

fn hex_bytes(s: &str) -> Result<Vec<u8>, String> {
    let h = s.strip_prefix("0x").ok_or("expected 0x hex")?;
    if h.len() % 2 != 0 {
        return Err("odd hex length".into());
    }
    hex::decode(h).map_err(|_| "bad hex".to_string())
}

fn hex_u256(s: &str) -> Result<U256, String> {
    let b = hex_bytes(s)?;
    if b.len() != 32 {
        return Err("expected 32-byte hex".into());
    }
    Ok(U256::from_be_slice(&b))
}

fn fmt_u256(v: &U256) -> String {
    format!("0x{}", hex::encode(v.to_be_bytes::<32>()))
}

fn hexaddr(a: &Address) -> String {
    format!("0x{}", hex::encode(a.as_slice()))
}

fn parse_state(req: &Value) -> Result<BTreeMap<Address, Acct>, String> {
    let mut out = BTreeMap::new();
    for (k, v) in req["accounts"].as_object().ok_or("accounts")? {
        let a: Address = k.parse().map_err(|_| "bad account address")?;
        let code = match v.get("code") {
            Some(Value::String(s)) if !s.is_empty() => hex_bytes(s)?,
            _ => Vec::new(),
        };
        let mut storage = BTreeMap::new();
        if let Some(slots) = v.get("storage").and_then(Value::as_object) {
            for (slot, val) in slots {
                let value = hex_u256(val.as_str().ok_or("storage value")?)?;
                if !value.is_zero() {
                    storage.insert(hex_u256(slot)?, value);
                }
            }
        }
        out.insert(a, Acct {
            balance: v["balance"].as_u64().ok_or("balance")? as u128,
            nonce: v["nonce"].as_u64().ok_or("nonce")?,
            code,
            storage,
        });
    }
    Ok(out)
}

fn dump_state(state: &BTreeMap<Address, Acct>) -> Result<Map<String, Value>, String> {
    let mut out = Map::new();
    for (a, acc) in state {
        if acc.balance > u64::MAX as u128 {
            return Err("balance exceeds JSON u64 range".into());
        }
        let mut entry = Map::new();
        entry.insert("balance".into(), json!(acc.balance as u64));
        entry.insert("nonce".into(), json!(acc.nonce));
        if !acc.code.is_empty() {
            entry.insert("code".into(), json!(format!("0x{}", hex::encode(&acc.code))));
        }
        if !acc.storage.is_empty() {
            let mut slots = Map::new();
            for (slot, val) in &acc.storage {
                if !val.is_zero() {
                    slots.insert(fmt_u256(slot), json!(fmt_u256(val)));
                }
            }
            if !slots.is_empty() {
                entry.insert("storage".into(), Value::Object(slots));
            }
        }
        out.insert(hexaddr(a), Value::Object(entry));
    }
    Ok(out)
}

fn build_db(state: &BTreeMap<Address, Acct>) -> InMemoryDB {
    let mut db = InMemoryDB::default();
    for (addr, acc) in state {
        let code = Bytecode::new_raw(Bytes::from(acc.code.clone()));
        db.insert_account_info(*addr, AccountInfo {
            balance: U256::from(acc.balance),
            nonce: acc.nonce,
            code_hash: code.hash_slow(),
            code: Some(code),
            ..Default::default()
        });
        for (slot, val) in &acc.storage {
            db.insert_account_storage(*addr, *slot, *val);
        }
    }
    db
}

macro_rules! make_evm {
    ($state:expr, $chain_id:expr, $base_fee:expr) => {
        Context::mainnet()
            .modify_cfg_chained(|cfg| {
                cfg.set_spec_and_mainnet_gas_params(SpecId::CANCUN);
                cfg.chain_id = $chain_id;
            })
            .modify_block_chained(|b| {
                b.basefee = $base_fee;
                b.beneficiary = BENEFICIARY;
                b.gas_limit = u64::MAX;
            })
            .with_db(build_db($state))
            .build_mainnet()
    };
}

/// Apply a revm state diff to our JSON state. The beneficiary (fee sink) is
/// excluded: its share is accounted through fee_pool by the caller.
fn apply_diff(
    state: &mut BTreeMap<Address, Acct>,
    diff: &revm::state::EvmState,
) -> Result<(), String> {
    for (addr, account) in diff {
        if *addr == BENEFICIARY {
            continue;
        }
        if account.is_selfdestructed() {
            state.remove(addr);
            continue;
        }
        let info = &account.info;
        let prior = state.get(addr).cloned().unwrap_or_default();
        let code = match &info.code {
            // original_bytes(), not bytes(): the analyzed bytecode buffer is
            // padded with a trailing STOP that is not part of the real code.
            Some(c) => c.original_bytes().to_vec(),
            None => {
                if info.code_hash == keccak256(&[] as &[u8]) || info.code_hash == revm::primitives::B256::ZERO {
                    Vec::new()
                } else if keccak256(&prior.code) == info.code_hash {
                    prior.code.clone()
                } else {
                    return Err(format!("code unavailable for {addr}"));
                }
            }
        };
        let mut storage = prior.storage.clone();
        for (slot, slotval) in &account.storage {
            let present = slotval.present_value();
            if present.is_zero() {
                storage.remove(slot);
            } else {
                storage.insert(*slot, present);
            }
        }
        let balance = info.balance;
        if balance > U256::from(u128::MAX) {
            return Err("balance exceeds u128".into());
        }
        state.insert(*addr, Acct { balance: balance.to::<u128>(), nonce: info.nonce, code, storage });
    }
    Ok(())
}

fn logs_json(result: &ExecutionResult) -> Value {
    let logs: Vec<Value> = result
        .logs()
        .iter()
        .map(|log| {
            json!({
                "address": hexaddr(&log.address),
                "topics": log.data.topics().iter().map(|t| format!("0x{}", hex::encode(t.0))).collect::<Vec<_>>(),
                "data": format!("0x{}", hex::encode(log.data.data.as_ref())),
            })
        })
        .collect();
    Value::Array(logs)
}

// ---------------------------------------------------------------------------
// Mode: execute
// ---------------------------------------------------------------------------
fn exec_one(
    state: &mut BTreeMap<Address, Acct>,
    fee_pool: &mut u128,
    raw_hex: &str,
    chain_id: u64,
    base_fee: u64,
    max_amount: u128,
) -> Result<Value, String> {
    let reject = |reason: &str| -> Value { json!({"status": "rejected", "reason": reason}) };
    let raw = match raw_hex.strip_prefix("0x").map(hex::decode) {
        Some(Ok(b)) if !b.is_empty() && raw_hex == &format!("0x{}", hex::encode(&b)) => b,
        _ => return Ok(reject("EVM envelope must be canonical lowercase hex")),
    };
    let d = match decode_and_recover(&raw, chain_id) {
        Ok(d) => d,
        Err(e) => return Ok(reject(&format!("EVM signature/encoding rejected: {e}"))),
    };
    let base = json!({
        "hash": format!("0x{}", hex::encode(d.hash)),
        "from": hexaddr(&d.from),
        "to": d.to.map(|t| hexaddr(&t)),
        "contract_address": Value::Null,
        "value": d.value.to::<u128>() as u64,
        "nonce": d.nonce.to::<u64>(),
    });
    let mut receipt = |status: &str, extra: Value| -> Value {
        let mut m = base.as_object().unwrap().clone();
        m.insert("status".into(), json!(status));
        if let Value::Object(e) = extra {
            for (k, v) in e {
                m.insert(k, v);
            }
        }
        Value::Object(m)
    };
    // ---- FORTYX subledger admission (before any execution) ----
    if d.from == Address::ZERO {
        return Ok(receipt("rejected", json!({"reason": "zero address sender forbidden in research subledger"})));
    }
    if d.to == Some(Address::ZERO) {
        return Ok(receipt("rejected", json!({"reason": "zero address call target forbidden in research subledger"})));
    }
    if d.access_len > 0 {
        return Ok(receipt("rejected", json!({"reason": "access lists not supported by the revm-exec path (gas would differ)"})));
    }
    if d.cap < U256::from(base_fee) {
        return Ok(receipt("rejected", json!({"reason": "fee cap below base fee"})));
    }
    let sender = state.get(&d.from).cloned().unwrap_or_default();
    if d.nonce != U256::from(sender.nonce) {
        return Ok(receipt("rejected", json!({"reason": "EVM nonce mismatch/replay"})));
    }
    let mx = U256::from(max_amount);
    let upfront = d.gas.saturating_mul(d.cap);
    if d.value > mx || upfront > mx || d.value + upfront > mx {
        return Ok(receipt("rejected", json!({"reason": "EVM amount/up-front fee exceeds protocol bounds"})));
    }
    if U256::from(sender.balance) < d.value + upfront {
        return Ok(receipt("rejected", json!({"reason": "insufficient EVM subledger funds for value + gas_limit*max_fee"})));
    }
    // ---- revm execution (real per-opcode gas, Cancun) ----
    let mut evm = make_evm!(state, chain_id, base_fee);
    let gas_limit = if d.gas > U256::from(u64::MAX) { u64::MAX } else { d.gas.to::<u64>() };
    let tx = TxEnv::builder()
        .caller(d.from)
        .kind(match d.to { Some(t) => TxKind::Call(t), None => TxKind::Create })
        .data(Bytes::from(d.data.clone()))
        .value(d.value)
        .nonce(sender.nonce)
        .chain_id(Some(chain_id))
        .gas_limit(gas_limit)
        .gas_price(if d.cap > U256::from(u128::MAX) { u128::MAX } else { d.cap.to::<u128>() })
        .gas_priority_fee(Some(d.tip.min(d.cap).to::<u128>()))
        .build()
        .map_err(|e| format!("txenv: {e:?}"))?;
    let out = match evm.transact(tx) {
        Ok(o) => o,
        Err(e) => {
            return Ok(receipt("rejected", json!({"reason": format!("revm validation rejected: {e:?}")})));
        }
    };
    let result = &out.result;
    let gas_used = result.tx_gas_used();
    let price = d.cap.min(U256::from(base_fee) + d.tip);
    let fee = U256::from(gas_used) * price;
    if fee > U256::from(max_amount) {
        return Err("revm fee exceeds protocol bounds".into());
    }
    // Cross-check revm's own fee split: beneficiary tip + burned base == fee.
    let tip_paid = out
        .state
        .get(&BENEFICIARY)
        .map(|a| a.info.balance)
        .unwrap_or(U256::ZERO);
    let burned = U256::from(base_fee) * U256::from(gas_used);
    if tip_paid + burned != fee {
        return Err("revm fee accounting inconsistent".into());
    }
    let (status, return_data) = match result {
        ExecutionResult::Success { output, .. } => {
            let data = match output {
                revm::context::result::Output::Call(b) => b.clone(),
                revm::context::result::Output::Create(b, _) => b.clone(),
            };
            ("success", data)
        }
        ExecutionResult::Revert { output, .. } => ("reverted", output.clone()),
        ExecutionResult::Halt { .. } => ("halted", Bytes::new()),
    };
    let contract_address = if d.to.is_none() {
        result.created_address().map(|a| json!(hexaddr(&a))).unwrap_or(Value::Null)
    } else {
        Value::Null
    };
    let reason = match result {
        ExecutionResult::Revert { .. } => json!("execution reverted"),
        ExecutionResult::Halt { reason, .. } => json!(format!("execution halted: {reason:?}")),
        _ => Value::Null,
    };
    apply_diff(state, &out.state)?;
    *fee_pool += fee.to::<u128>();
    Ok(receipt(status, json!({
        "contract_address": contract_address,
        "gas_used": gas_used,
        "effective_gas_price": price.to::<u128>() as u64,
        "fee": fee.to::<u128>() as u64,
        "return_data": format!("0x{}", hex::encode(return_data.as_ref())),
        "logs": logs_json(result),
        "reason": reason,
    })))
}

fn mode_execute(req: &Value) -> Result<Value, String> {
    let chain_id = req["chain_id"].as_u64().ok_or("chain_id")?;
    let base_fee = req["base_fee"].as_u64().ok_or("base_fee")?;
    let max_amount = req["max_amount"].as_u64().ok_or("max_amount")? as u128;
    let mut fee_pool = req["fee_pool"].as_u64().ok_or("fee_pool")? as u128;
    let mut state = parse_state(req)?;
    let mut receipts = Vec::new();
    for raw in req["txs"].as_array().ok_or("txs")? {
        let s = raw.as_str().ok_or("tx must be hex string")?;
        receipts.push(exec_one(&mut state, &mut fee_pool, s, chain_id, base_fee, max_amount)?);
    }
    if fee_pool > u64::MAX as u128 {
        return Err("fee pool exceeds JSON u64 range".into());
    }
    Ok(json!({
        "engine": "revm-43.0.3", "spec": "Cancun", "mode": "execute",
        "receipts": receipts, "accounts": dump_state(&state)?, "fee_pool": fee_pool as u64,
    }))
}

// ---------------------------------------------------------------------------
// Mode: call / estimate (read-only)
// ---------------------------------------------------------------------------
fn run_template(
    state: &BTreeMap<Address, Acct>,
    chain_id: u64,
    _base_fee: u64,
    from: Address,
    to: Option<Address>,
    data: &[u8],
    value: U256,
    gas_limit: u64,
    priced: bool,
) -> Result<(ExecutionResult, u64), String> {
    // Read-only modes run with block basefee 0 and gas price 0 (the standard
    // eth_call convention): revm would otherwise reject price-0 templates
    // with GasPriceLessThanBasefee. gas_used is identical either way.
    let mut evm = make_evm!(state, chain_id, 0);
    let nonce = state.get(&from).map(|a| a.nonce).unwrap_or(0);
    let mut builder = TxEnv::builder()
        .caller(from)
        .kind(match to { Some(t) => TxKind::Call(t), None => TxKind::Create })
        .data(Bytes::from(data.to_vec()))
        .value(value)
        .nonce(nonce)
        .chain_id(Some(chain_id))
        .gas_limit(gas_limit);
    if priced {
        builder = builder.gas_price(0u128).gas_priority_fee(Some(0u128));
    }
    let tx = builder.build().map_err(|e| format!("txenv: {e:?}"))?;
    let out = evm.transact(tx).map_err(|e| format!("{e:?}"))?;
    let gas = out.result.tx_gas_used();
    Ok((out.result, gas))
}

fn template_from(req: &Value, key: &str) -> Result<(Address, Option<Address>, Vec<u8>, U256, u64), String> {
    let t = &req[key];
    let from: Address = t["from"].as_str().ok_or("from")?.parse().map_err(|_| "bad from")?;
    let to = match t.get("to") {
        Some(Value::Null) | None => None,
        Some(Value::String(s)) => Some(s.parse().map_err(|_| "bad to")?),
        _ => return Err("bad to".into()),
    };
    let data = match t.get("data") {
        Some(Value::String(s)) => hex_bytes(s)?,
        _ => Vec::new(),
    };
    let value = U256::from(t.get("value").and_then(Value::as_u64).unwrap_or(0));
    let gas_limit = t.get("gas_limit").and_then(Value::as_u64).unwrap_or(30_000_000);
    Ok((from, to, data, value, gas_limit))
}

fn mode_call(req: &Value) -> Result<Value, String> {
    let chain_id = req["chain_id"].as_u64().ok_or("chain_id")?;
    let base_fee = req["base_fee"].as_u64().ok_or("base_fee")?;
    let state = parse_state(req)?;
    let (from, to, data, value, gas_limit) = template_from(req, "call")?;
    if to.is_none() {
        return Err("eth_call requires a target address".into());
    }
    match run_template(&state, chain_id, base_fee, from, to, &data, value, gas_limit, true) {
        Ok((result, gas_used)) => {
            let (status, out) = match &result {
                ExecutionResult::Success { output, .. } => {
                    let data = match output {
                        revm::context::result::Output::Call(b) => b.clone(),
                        revm::context::result::Output::Create(b, _) => b.clone(),
                    };
                    ("success", data)
                }
                ExecutionResult::Revert { output, .. } => ("reverted", output.clone()),
                ExecutionResult::Halt { reason, .. } => {
                    return Ok(json!({"mode": "call", "status": "halted",
                                     "reason": format!("{reason:?}"), "gas_used": gas_used}));
                }
            };
            Ok(json!({"mode": "call", "status": status,
                      "return_data": format!("0x{}", hex::encode(out.as_ref())),
                      "gas_used": gas_used}))
        }
        Err(e) => Ok(json!({"mode": "call", "status": "rejected", "reason": e})),
    }
}

fn mode_estimate(req: &Value) -> Result<Value, String> {
    let chain_id = req["chain_id"].as_u64().ok_or("chain_id")?;
    let base_fee = req["base_fee"].as_u64().ok_or("base_fee")?;
    let state = parse_state(req)?;
    let (from, to, data, value, cap) = template_from(req, "tx")?;
    // Execution at the cap must succeed before searching.
    match run_template(&state, chain_id, base_fee, from, to, &data, value, cap, true) {
        Ok((ExecutionResult::Success { .. }, _)) => {}
        Ok((ExecutionResult::Revert { output, .. }, _)) => {
            return Ok(json!({"mode": "estimate", "error": "execution reverted",
                             "return_data": format!("0x{}", hex::encode(output.as_ref()))}));
        }
        Ok((ExecutionResult::Halt { reason, .. }, _)) => {
            return Ok(json!({"mode": "estimate", "error": format!("execution halted at cap: {reason:?}")}));
        }
        Err(e) => return Ok(json!({"mode": "estimate", "error": e})),
    }
    let (mut lo, mut hi) = (0u64, cap);
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        let ok_run = matches!(
            run_template(&state, chain_id, base_fee, from, to, &data, value, mid, true),
            Ok((ExecutionResult::Success { .. }, _))
        );
        if ok_run {
            hi = mid;
        } else {
            lo = mid + 1;
        }
    }
    Ok(json!({"mode": "estimate", "gas_estimate": lo}))
}

fn run(req: &Value) -> Result<Value, String> {
    match req["mode"].as_str().ok_or("mode")? {
        "execute" => mode_execute(req),
        "call" => mode_call(req),
        "estimate" => mode_estimate(req),
        _ => Err("unknown mode".into()),
    }
}

/// v1.8.0 `fortyx-apply`: apply ONE `evm_raw_contract` / `evm_raw_transfer`
/// envelope to the EVM sub-state of a flag-on (`evm_mode`) FORTYX ledger,
/// using the exact Rust consensus code (`fortress_core::core::apply_tx_with_ctx`).
/// The Python core calls this instead of re-implementing the EVM.
///
/// Request (parsed with the ledger's own exact-integer JSON):
///   {"mode":"fortyx-apply", "state":{evm_mode, evm_balances, evm_nonces,
///    evm_code_hash, evm_codes, evm_storage, fee_pool},
///    "tx":{...envelope...},
///    "ctx":{"height":h, "parent_hash":hex, "hashes":{"n":hex}, "gas_used":g}}
/// Response: {"ok":true, "state":{...same keys...}, "receipt":{...}, "gas_used":g}
///        or {"ok":false, "reject":"..."}  (state unchanged, block invalid)
const FORTYX_SUBSTATE_KEYS: [&str; 7] = [
    "evm_mode", "evm_balances", "evm_nonces", "evm_code_hash", "evm_codes", "evm_storage", "fee_pool",
];

fn fortyx_apply(text: &str) -> Result<String, String> {
    use fortress_core::evm_contract::EvmBlockCtx;
    use fortress_core::json::Json;
    use std::collections::BTreeMap;
    let req = Json::parse(text)?;
    let src = req.get("state").ok_or("state")?;
    let mut sub = BTreeMap::new();
    for key in FORTYX_SUBSTATE_KEYS {
        sub.insert(key.to_string(), src.get(key).ok_or(format!("state.{key} missing"))?.clone());
    }
    let mut state = Json::Object(sub);
    let tx = req.get("tx").ok_or("tx")?;
    let c = req.get("ctx").ok_or("ctx")?;
    if matches!(c, Json::Null) {
        let mut o = BTreeMap::new();
        match fortress_core::core::apply_tx_with_ctx(&mut state, tx, 1, None, None) {
            Ok(()) => {
                o.insert("ok".to_string(), Json::Bool(true));
                o.insert("state".to_string(), state);
                o.insert("receipt".to_string(), Json::Null);
                o.insert("gas_used".to_string(), Json::Int(0));
            }
            Err(r) => {
                o.insert("ok".to_string(), Json::Bool(false));
                o.insert("reject".to_string(), Json::Str(r.0));
            }
        }
        return String::from_utf8(Json::Object(o).canonical()).map_err(|_| "utf8".to_string());
    }
    let h32 = |v: Option<&Json>| -> Result<[u8; 32], String> {
        let b = hex::decode(v.and_then(|x| x.as_str()).ok_or("ctx hash")?).map_err(|_| "ctx hash hex")?;
        b.try_into().map_err(|_| "ctx hash len".to_string())
    };
    let height = c.get("height").and_then(|v| v.as_int()).ok_or("ctx.height")?;
    let mut hashes = BTreeMap::new();
    if let Some(Json::Object(m)) = c.get("hashes") {
        for (k, v) in m {
            hashes.insert(k.parse::<u64>().map_err(|_| "ctx.hashes key")?, h32(Some(v))?);
        }
    }
    let mut ctx = EvmBlockCtx {
        height: height as u64,
        parent_hash: h32(c.get("parent_hash"))?,
        hashes,
        gas_used: c.get("gas_used").and_then(|v| v.as_int()).ok_or("ctx.gas_used")? as u64,
        receipts: Vec::new(),
    };
    let out = match fortress_core::core::apply_tx_with_ctx(&mut state, tx, height, None, Some(&mut ctx)) {
        Ok(()) => {
            let mut o = BTreeMap::new();
            o.insert("ok".to_string(), Json::Bool(true));
            o.insert("state".to_string(), state);
            o.insert("receipt".to_string(), ctx.receipts.pop().ok_or("no receipt")?);
            o.insert("gas_used".to_string(), Json::Int(ctx.gas_used as i128));
            Json::Object(o)
        }
        Err(r) => {
            let mut o = BTreeMap::new();
            o.insert("ok".to_string(), Json::Bool(false));
            o.insert("reject".to_string(), Json::Str(r.0));
            Json::Object(o)
        }
    };
    String::from_utf8(out.canonical()).map_err(|_| "utf8".to_string())
}

fn main() {
    let mut buf = String::new();
    if std::io::stdin().read_to_string(&mut buf).is_err() {
        std::process::exit(2);
    }
    if buf.contains("\"fortyx-apply\"") {
        match fortyx_apply(&buf) {
            Ok(s) => {
                println!("{s}");
                return;
            }
            Err(e) if !e.is_empty() => {
                eprintln!("{e}");
                std::process::exit(1);
            }
            Err(_) => std::process::exit(1),
        }
    }
    let req: Value = match serde_json::from_str(&buf) {
        Ok(v) => v,
        Err(_) => std::process::exit(2),
    };
    match run(&req) {
        Ok(v) => println!("{v}"),
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn empty_req(mode: &str) -> Value {
        json!({"mode": mode, "chain_id": 913702, "base_fee": 1,
               "max_amount": 9223372036854775807u64, "fee_pool": 0, "accounts": {}})
    }

    #[test]
    fn call_to_empty_account_returns_empty() {
        let mut req = empty_req("call");
        req["call"] = json!({"from": "0x1111111111111111111111111111111111111111",
                             "to": "0x2222222222222222222222222222222222222222",
                             "data": "0x", "value": 0, "gas_limit": 100000});
        let out = run(&req).unwrap();
        assert_eq!(out["status"], "success");
        assert_eq!(out["return_data"], "0x");
    }

    #[test]
    fn state_roundtrip_preserves_code_and_storage() {
        let slot = fmt_u256(&U256::from(3));
        let mut req = empty_req("execute");
        req["accounts"] = json!({
            "0x1111111111111111111111111111111111111111":
                {"balance": 5, "nonce": 2, "code": "0x6000",
                 "storage": {slot.clone(): fmt_u256(&U256::from(9))}}
        });
        req["txs"] = json!([]);
        let out = run(&req).unwrap();
        let acc = &out["accounts"]["0x1111111111111111111111111111111111111111"];
        assert_eq!(acc["balance"], 5);
        assert_eq!(acc["nonce"], 2);
        assert_eq!(acc["code"], "0x6000");
        assert_eq!(acc["storage"][slot], fmt_u256(&U256::from(9)));
    }
}
