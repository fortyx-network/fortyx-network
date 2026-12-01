//! FORTYX v1.8.0 — formal EVM integration (`evm_raw_contract`).
//!
//! Design: docs/EVM_INTEGRATION_DESIGN_20261118.md (owner-approved).
//!
//! Everything here is gated on the genesis/state flag
//! `evm_mode = "evm-cancun-v1"`. A state without that key (every chain
//! created before v1.8.0, including the resident net) never reaches this
//! module's state-changing code: its hashes, roots and accept/reject
//! messages stay byte-identical to v1.7.x.
//!
//! Execution is revm =43.0.3 / Cancun through the shared `fortress-evm`
//! library. FORTYX economics:
//! - price = min(max_fee, BASE_FEE + tip), BASE_FEE = 1 (fixed) — this
//!   is the fee schedule's price input, no longer the charged rate;
//! - fee charged = `crate::evm::evm_fee_fyx_at(block_height,
//!   gas_used, price)` (owner spec 2026-12-01: gas accounting and the
//!   FYX fee are decoupled; a plain transfer costs exactly the native
//!   MIN_FEE of 1 FYX), credited in full to `fee_pool` (no burn). The
//!   `_at` entry point applies the deployment gating of
//!   `crate::evm::EVM_FEE_ACTIVATION_HEIGHT`: below the activation
//!   height of a deployment build the legacy fee (gas × price) is
//!   charged instead, so historical replay is byte-identical.
//!   Execution runs at zero
//!   price (the `call_readonly` convention) so revm's own deduction is
//!   disabled and the schedule is charged once, in the accounting
//!   below; the receipt's `effective_gas_price` is the realised price
//!   fee / gas_used and its `fee` field is authoritative;
//! - the coinbase is a reserved ordinary account; at zero execution
//!   price it receives no tip or base-fee credit;
//! - value that leaves the EVM account set without a destination
//!   (EIP-6780 same-tx SELFDESTRUCT to self) is moved to `fee_pool` and
//!   reported as `burned`, so supply conservation always holds;
//! - invalid txs (signature, chain id, nonce, up-front funds, fee cap,
//!   gas caps, revm validation) are `Reject`s — a block containing one is
//!   invalid; reverted/halted txs are INCLUDED (nonce +1, fee charged,
//!   execution changes rolled back) exactly as on Ethereum.

use crate::json::Json;
use crate::merkle::merkle_root;
use crate::policy::MAX_AMOUNT;
use crate::Reject;
use fortress_evm::{
    decode_signed, keccak256, transact, AccountView, Address, BlockContext, ExecError, SignedTx,
    StateSource, Status, TxRequest, B256, KECCAK_EMPTY, U256,
};
use std::collections::BTreeMap;

pub const EVM_MODE_V1: &str = "evm-cancun-v1";
pub const EVM_CONTRACT_KIND: &str = "evm_raw_contract";
pub const EVM_TRANSFER_KIND: &str = "evm_raw_transfer";
pub const EVM_CHAIN_ID: u64 = 913_702;
pub const BASE_FEE: u64 = 1;
pub const BLOCK_GAS_LIMIT: u64 = 30_000_000;
pub const TX_GAS_CAP: u64 = 16_777_216;
/// 2026-01-01T00:00:00Z — a version-table constant, never a clock read.
pub const TIMESTAMP_BASE: u64 = 1_767_225_600;
pub const TIMESTAMP_SLOT: u64 = 1;
pub const BLOCKHASH_WINDOW: u64 = 256;
const MAX_RAW: usize = 1_048_576; // STAGE4 PORT: raised from 131_072 (verifier-contract deployment envelopes; replay-neutral — no historical tx could exceed the old cap).

fn err(msg: impl Into<String>) -> Reject {
    Reject::new(msg.into())
}

/// The reserved coinbase: keccak256("FORTYX/EVM/COINBASE/V1")[12..].
pub fn coinbase() -> Address {
    Address::from_slice(&keccak256(b"FORTYX/EVM/COINBASE/V1")[12..])
}

pub fn hex_addr(a: &Address) -> String {
    format!("0x{}", hex::encode(a.as_slice()))
}

pub fn hex_b256(b: &B256) -> String {
    format!("0x{}", hex::encode(b.as_slice()))
}

pub fn hex_u256(v: &U256) -> String {
    format!("0x{}", hex::encode(v.to_be_bytes::<32>()))
}

/// `Ok(true)` iff the state carries the v1 EVM flag; any other present
/// value fails closed (same rule as `tx_format`).
pub fn evm_enabled(state: &Json) -> Result<bool, Reject> {
    match state.get("evm_mode") {
        None => Ok(false),
        Some(Json::Str(s)) if s == EVM_MODE_V1 => Ok(true),
        Some(_) => Err(err("unknown evm mode")),
    }
}

/// Per-block EVM execution context + receipt accumulator.
#[derive(Clone, Debug)]
pub struct EvmBlockCtx {
    pub height: u64,
    pub parent_hash: [u8; 32],
    /// height -> FORTYX block hash, for BLOCKHASH (window of 256).
    pub hashes: BTreeMap<u64, [u8; 32]>,
    pub gas_used: u64,
    pub receipts: Vec<Json>,
}

fn hash32(text: &str) -> Result<[u8; 32], Reject> {
    let bytes = hex::decode(text).map_err(|_| err("malformed block hash"))?;
    if bytes.len() != 32 {
        return Err(err("malformed block hash"));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

impl EvmBlockCtx {
    /// Context for the NEXT block of `chain` (height = len(blocks) + 1).
    pub fn from_chain(chain: &Json) -> Result<EvmBlockCtx, Reject> {
        // v1.8.1: borrow the history (v1.7.8 fix 1 removed the same deep copy
        // from the proposal path); only the last BLOCKHASH_WINDOW hashes are read.
        let no_blocks: Vec<Json> = Vec::new();
        let blocks: &Vec<Json> = chain.get("blocks").and_then(|b| b.as_list()).unwrap_or(&no_blocks);
        let genesis_hash = chain
            .get("genesis")
            .and_then(|g| g.get("hash"))
            .and_then(|h| h.as_str())
            .unwrap_or("")
            .to_string();
        let height = blocks.len() as u64 + 1;
        let hash_at = |n: u64| -> Result<[u8; 32], Reject> {
            if n == 0 {
                hash32(&genesis_hash)
            } else {
                hash32(
                    blocks[(n - 1) as usize]
                        .get("hash")
                        .and_then(|h| h.as_str())
                        .unwrap_or(""),
                )
            }
        };
        let mut hashes = BTreeMap::new();
        let start = height.saturating_sub(BLOCKHASH_WINDOW);
        for n in start..height {
            hashes.insert(n, hash_at(n)?);
        }
        let parent_hash = hash_at(height - 1)?;
        Ok(EvmBlockCtx { height, parent_hash, hashes, gas_used: 0, receipts: Vec::new() })
    }

    pub fn prevrandao(&self) -> B256 {
        let mut pre = b"FORTYX/EVM/PREVRANDAO/V1".to_vec();
        pre.extend_from_slice(&self.parent_hash);
        keccak256(&pre)
    }

    pub fn block_context(&self) -> BlockContext {
        BlockContext {
            chain_id: EVM_CHAIN_ID,
            number: self.height,
            timestamp: TIMESTAMP_BASE + self.height * TIMESTAMP_SLOT,
            prevrandao: self.prevrandao(),
            coinbase: coinbase(),
            gas_limit: BLOCK_GAS_LIMIT,
            basefee: BASE_FEE,
        }
    }

    pub fn receipts_root(&self) -> Result<String, Reject> {
        merkle_root(&self.receipts)
    }
}

/// Read-only adapter from the FORTYX JSON state to the EVM.
pub struct JsonSource<'a> {
    pub state: &'a Json,
    pub hashes: &'a BTreeMap<u64, [u8; 32]>,
}

fn map_int(state: &Json, field: &str, key: &str) -> i128 {
    state.get(field).and_then(|m| m.get(key)).and_then(|v| v.as_int()).unwrap_or(0)
}

fn parse_word(text: &str) -> Result<U256, String> {
    let body = text.strip_prefix("0x").ok_or("malformed EVM word")?;
    if body.len() != 64 {
        return Err("malformed EVM word".into());
    }
    let bytes = hex::decode(body).map_err(|_| "malformed EVM word")?;
    Ok(U256::from_be_slice(&bytes))
}

impl<'a> StateSource for JsonSource<'a> {
    fn account(&self, address: &Address) -> Result<Option<AccountView>, String> {
        let key = hex_addr(address);
        let balance = map_int(self.state, "evm_balances", &key);
        let nonce = map_int(self.state, "evm_nonces", &key);
        if balance < 0 || nonce < 0 || nonce > u64::MAX as i128 {
            return Err("malformed EVM account".into());
        }
        let (code_hash, code) = match self
            .state
            .get("evm_code_hash")
            .and_then(|m| m.get(&key))
            .and_then(|v| v.as_str())
        {
            Some(h) => {
                let hex_code = self
                    .state
                    .get("evm_codes")
                    .and_then(|m| m.get(h))
                    .and_then(|v| v.as_str())
                    .ok_or("missing EVM code")?;
                let code = hex::decode(hex_code.strip_prefix("0x").ok_or("malformed EVM code")?)
                    .map_err(|_| "malformed EVM code")?;
                let hash = keccak256(&code);
                if hex_b256(&hash) != h {
                    return Err("EVM code hash mismatch".into());
                }
                (hash, code)
            }
            None => (KECCAK_EMPTY, Vec::new()),
        };
        if balance == 0 && nonce == 0 && code.is_empty() {
            return Ok(None);
        }
        Ok(Some(AccountView { balance: U256::from(balance as u128), nonce: nonce as u64, code_hash, code }))
    }

    fn storage(&self, address: &Address, slot: &U256) -> Result<U256, String> {
        match self
            .state
            .get("evm_storage")
            .and_then(|m| m.get(&hex_addr(address)))
            .and_then(|m| m.get(&hex_u256(slot)))
        {
            Some(Json::Str(v)) => parse_word(v),
            Some(_) => Err("malformed EVM storage".into()),
            None => Ok(U256::ZERO),
        }
    }

    fn block_hash(&self, number: u64) -> B256 {
        self.hashes.get(&number).map(|h| B256::from_slice(h)).unwrap_or(B256::ZERO)
    }
}

fn map_mut<'s>(state: &'s mut Json, field: &str) -> &'s mut BTreeMap<String, Json> {
    if state.get(field).is_none() {
        if let Some(m) = state.as_map_mut() {
            m.insert(field.to_string(), Json::obj());
        }
    }
    state.get_mut(field).and_then(|v| v.as_map_mut()).expect("state map")
}

fn parse_raw(tx: &Json, kind: &str) -> Result<Vec<u8>, Reject> {
    if !tx.key_set_eq(&["chain_id", "kind", "raw"])
        || tx.get("chain_id").and_then(|v| v.as_str()) != Some(crate::core::CHAIN_ID)
        || tx.get("kind").and_then(|v| v.as_str()) != Some(kind)
    {
        return Err(err("malformed EVM consensus envelope"));
    }
    let text = tx.get("raw").and_then(|v| v.as_str()).unwrap_or("");
    let body = text.strip_prefix("0x").ok_or_else(|| err("EVM signature/encoding rejected"))?;
    if body.is_empty()
        || body.len() % 2 != 0
        || body.len() > MAX_RAW * 2
        || !body.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(err("EVM signature/encoding rejected"));
    }
    hex::decode(body).map_err(|_| err("EVM signature/encoding rejected"))
}

fn effective_price(tx: &SignedTx) -> u128 {
    tx.max_fee.min((BASE_FEE as u128).saturating_add(tx.tip))
}

fn receipt(
    tx: &SignedTx,
    kind: &str,
    status: bool,
    gas_used: u64,
    cumulative: u64,
    price: u128,
    fee: u128,
    burned: u128,
    contract: Option<Address>,
    logs: &[fortress_evm::LogEntry],
) -> Json {
    let mut r = BTreeMap::new();
    r.insert("tx_hash".into(), Json::Str(hex_b256(&tx.hash)));
    r.insert("kind".into(), Json::Str(kind.to_string()));
    r.insert("type".into(), Json::Int(tx.tx_type as i128));
    r.insert("from".into(), Json::Str(hex_addr(&tx.from)));
    r.insert("to".into(), tx.to.map(|a| Json::Str(hex_addr(&a))).unwrap_or(Json::Null));
    r.insert("nonce".into(), Json::Int(tx.nonce as i128));
    r.insert("value".into(), Json::Int(tx.value.to::<u128>() as i128));
    r.insert("contract_address".into(), contract.map(|a| Json::Str(hex_addr(&a))).unwrap_or(Json::Null));
    r.insert("status".into(), Json::Int(if status { 1 } else { 0 }));
    r.insert("gas_used".into(), Json::Int(gas_used as i128));
    r.insert("cumulative_gas_used".into(), Json::Int(cumulative as i128));
    r.insert("effective_gas_price".into(), Json::Int(price as i128));
    r.insert("fee".into(), Json::Int(fee as i128));
    r.insert("burned".into(), Json::Int(burned as i128));
    let logs_json: Vec<Json> = logs
        .iter()
        .map(|l| {
            let mut m = BTreeMap::new();
            m.insert("address".into(), Json::Str(hex_addr(&l.address)));
            m.insert(
                "topics".into(),
                Json::List(l.topics.iter().map(|t| Json::Str(hex_b256(t))).collect()),
            );
            m.insert("data".into(), Json::Str(format!("0x{}", hex::encode(&l.data))));
            Json::Object(m)
        })
        .collect();
    r.insert("logs".into(), Json::List(logs_json));
    Json::Object(r)
}

/// Flag-on handling of the EVM kinds. Returns `Ok(true)` when the tx was
/// handled here; `Ok(false)` means "not an EVM-flag tx, use the legacy
/// path" (always the case on flag-off states).
pub fn dispatch(
    state: &mut Json,
    tx: &Json,
    ctx: Option<&mut EvmBlockCtx>,
    block_height: i128,
) -> Result<bool, Reject> {
    let kind = tx.get("kind").and_then(|v| v.as_str()).unwrap_or("");
    if kind != EVM_CONTRACT_KIND && kind != EVM_TRANSFER_KIND {
        return Ok(false);
    }
    if !evm_enabled(state)? {
        return Ok(false);
    }
    if kind == EVM_TRANSFER_KIND {
        apply_transfer_flagged(state, tx, ctx, block_height)?;
    } else {
        let ctx = ctx.ok_or_else(|| err("evm_raw_contract requires an EVM block context"))?;
        apply_contract(state, tx, ctx)?;
    }
    Ok(true)
}

/// `evm_raw_transfer` on a flag-on chain: the apply (fee-schedule
/// arithmetic since 2026-12-01) plus the contract-recipient guard, block
/// gas accounting and a receipt.
fn apply_transfer_flagged(
    state: &mut Json,
    tx: &Json,
    ctx: Option<&mut EvmBlockCtx>,
    block_height: i128,
) -> Result<(), Reject> {
    let raw = parse_raw(tx, EVM_TRANSFER_KIND)?;
    let decoded = decode_signed(&raw, EVM_CHAIN_ID)
        .map_err(|_| err("EVM signature/encoding rejected"))?;
    if decoded.tx_type != 2 {
        return Err(err("EVM signature/encoding rejected"));
    }
    if let Some(to) = decoded.to {
        if state.get("evm_code_hash").and_then(|m| m.get(&hex_addr(&to))).is_some() {
            return Err(err("evm_raw_transfer to a contract account; use evm_raw_contract"));
        }
    }
    if let Some(ctx) = &ctx {
        if decoded.gas_limit > TX_GAS_CAP {
            return Err(err("EVM gas limit exceeds per-tx cap"));
        }
        if ctx.gas_used.saturating_add(decoded.gas_limit) > BLOCK_GAS_LIMIT {
            return Err(err("EVM block gas limit exceeded"));
        }
    }
    crate::evm::apply_evm_raw(state, tx, block_height)?;
    if let Some(ctx) = ctx {
        let price = effective_price(&decoded);
        ctx.gas_used += 21_000;
        // Same fee the apply just charged (the height-gated
        // schedule), and the realised price it implies.
        let fee = crate::evm::evm_fee_fyx_at(block_height, 21_000, price);
        let r = receipt(&decoded, EVM_TRANSFER_KIND, true, 21_000, ctx.gas_used,
                        fee / 21_000, fee, 0, None, &[]);
        ctx.receipts.push(r);
    }
    Ok(())
}

fn u256_to_amount(v: U256) -> Result<i128, Reject> {
    if v > U256::from(MAX_AMOUNT as u128) {
        return Err(err("EVM balance exceeds protocol bounds"));
    }
    Ok(v.to::<u128>() as i128)
}

/// `evm_raw_contract`: deploy / call / any EVM tx, executed by revm.
pub fn apply_contract(state: &mut Json, tx: &Json, ctx: &mut EvmBlockCtx) -> Result<(), Reject> {
    let raw = parse_raw(tx, EVM_CONTRACT_KIND)?;
    let d = decode_signed(&raw, EVM_CHAIN_ID)
        .map_err(|e| err(format!("EVM signature/encoding rejected: {e}")))?;
    if d.from == Address::ZERO {
        return Err(err("zero address sender forbidden in research subledger"));
    }
    if d.to == Some(Address::ZERO) {
        return Err(err("zero address call target forbidden in research subledger"));
    }
    if d.gas_limit > TX_GAS_CAP {
        return Err(err("EVM gas limit exceeds per-tx cap"));
    }
    if ctx.gas_used.saturating_add(d.gas_limit) > BLOCK_GAS_LIMIT {
        return Err(err("EVM block gas limit exceeded"));
    }
    if d.max_fee < BASE_FEE as u128 {
        return Err(err("fee cap below base fee"));
    }
    let sender_key = hex_addr(&d.from);
    let state_nonce = map_int(state, "evm_nonces", &sender_key);
    if d.nonce as i128 != state_nonce {
        return Err(err("EVM nonce mismatch/replay"));
    }
    let max = MAX_AMOUNT as u128;
    let value = if d.value > U256::from(max) { None } else { Some(d.value.to::<u128>()) };
    // Up-front bound under the fee schedule (owner spec 2026-12-01):
    // the most this tx can be charged is the schedule evaluated at
    // (gas_limit, max_fee). The legacy product gas_limit * max_fee is
    // no longer the operative bound; it remains the schedule's cap.
    let fee_bound = crate::evm::evm_fee_bound_fyx_at(ctx.height as i128, d.gas_limit, d.max_fee);
    let upfront = value.and_then(|v| v.checked_add(fee_bound));
    let (value, upfront) = match (value, upfront) {
        (Some(v), Some(u)) if u <= max => (v, u),
        _ => return Err(err("EVM amount/up-front fee exceeds protocol bounds")),
    };
    let balance = map_int(state, "evm_balances", &sender_key) as u128;
    if balance < value + upfront {
        return Err(err("insufficient EVM subledger funds for value + gas_limit*max_fee"));
    }
    // Execution runs at zero price (the `call_readonly` convention):
    // revm's gas metering and execution semantics are untouched, but
    // its own fee deduction is disabled, so the FYX fee is charged
    // exactly once — by the schedule, in the accounting below. (The
    // GASPRICE / BASEFEE opcodes therefore read 0 during contract
    // execution; both are fee-market parameters, not computation.)
    let mut block = ctx.block_context();
    block.basefee = 0;
    let mut req = TxRequest::from_signed(&d);
    req.gas_price = 0;
    if req.tx_type == 2 {
        req.priority_fee = Some(0);
    }
    let outcome = {
        let src = JsonSource { state, hashes: &ctx.hashes };
        match transact(&src, &block, &req) {
            Ok(o) => o,
            Err(ExecError::Invalid(e)) => return Err(err(format!("revm validation rejected: {e}"))),
            Err(ExecError::Fatal(e)) => return Err(err(format!("revm fatal: {e}"))),
        }
    };
    let price = effective_price(&d);
    let gas = outcome.gas_used as u128;
    // The charged fee: the schedule over the gas revm actually used
    // and the sender's effective price.
    let fee = crate::evm::evm_fee_fyx_at(ctx.height as i128, outcome.gas_used, price);
    if fee > max {
        return Err(err("EVM amount/up-front fee exceeds protocol bounds"));
    }
    // Accounting over touched accounts (prior values from the state).
    // Zero-price execution moved no fee, so over the touched set the
    // balances conserve value exactly apart from `burned` below.
    let src_state: &Json = state;
    let mut before: u128 = 0;
    let mut after: u128 = 0;
    let mut finals: BTreeMap<Address, u128> = BTreeMap::new();
    for (addr, ch) in &outcome.changes {
        let prior = map_int(src_state, "evm_balances", &hex_addr(addr));
        before += prior as u128;
        let bal = if ch.destroyed { 0 } else { u256_to_amount(ch.balance)? as u128 };
        after += bal;
        finals.insert(*addr, bal);
    }
    if before < after {
        return Err(err("EVM accounting inconsistent (value created)"));
    }
    // Value that left the EVM account set without a destination
    // (EIP-6780 same-tx SELFDESTRUCT to self), routed to `fee_pool`.
    let burned = before - after;
    // Deduct the fee from the sender's final balance. The up-front
    // bound guarantees coverage: zero-price execution removes at most
    // the tx value from the sender, and balance >= value + fee bound
    // was checked before execution.
    match finals.get_mut(&d.from) {
        Some(bal) => {
            if *bal < fee {
                return Err(err("EVM accounting inconsistent (fee)"));
            }
            *bal -= fee;
        }
        None => {
            // The sender was not touched by execution; its state
            // balance is charged in the mutation section below.
            let prior = map_int(src_state, "evm_balances", &sender_key) as u128;
            if prior < fee {
                return Err(err("EVM accounting inconsistent (fee)"));
            }
        }
    }
    let fee_pool = state.get("fee_pool").and_then(|v| v.as_int()).unwrap_or(0) as u128;
    if fee_pool + fee + burned > max {
        return Err(err("fee pool overflow"));
    }
    // ---- mutation (after every check) ----
    for (addr, ch) in &outcome.changes {
        let key = hex_addr(addr);
        let bal = finals[addr];
        let empty = bal == 0 && ch.nonce == 0 && ch.code.is_empty();
        if ch.destroyed || empty {
            for field in ["evm_balances", "evm_nonces", "evm_code_hash", "evm_storage"] {
                map_mut(state, field).remove(&key);
            }
            continue;
        }
        map_mut(state, "evm_balances").insert(key.clone(), Json::Int(bal as i128));
        if ch.nonce > 0 {
            map_mut(state, "evm_nonces").insert(key.clone(), Json::Int(ch.nonce as i128));
        } else {
            map_mut(state, "evm_nonces").remove(&key);
        }
        if ch.code.is_empty() {
            map_mut(state, "evm_code_hash").remove(&key);
        } else {
            let h = hex_b256(&ch.code_hash);
            let codes = map_mut(state, "evm_codes");
            if !codes.contains_key(&h) {
                codes.insert(h.clone(), Json::Str(format!("0x{}", hex::encode(&ch.code))));
            }
            map_mut(state, "evm_code_hash").insert(key.clone(), Json::Str(h));
        }
        let storage = map_mut(state, "evm_storage");
        if ch.created {
            storage.remove(&key);
        }
        if !ch.storage.is_empty() {
            let slots = storage.entry(key.clone()).or_insert_with(Json::obj);
            let slots = slots.as_map_mut().ok_or_else(|| err("malformed EVM storage"))?;
            for (slot, val) in &ch.storage {
                if val.is_zero() {
                    slots.remove(&hex_u256(slot));
                } else {
                    slots.insert(hex_u256(slot), Json::Str(hex_u256(val)));
                }
            }
            if slots.is_empty() {
                storage.remove(&key);
            }
        }
    }
    if !outcome.changes.contains_key(&d.from) {
        // The sender was not touched by execution: charge the fee to
        // its untouched state balance and consume the nonce here.
        let prior = map_int(state, "evm_balances", &sender_key);
        map_mut(state, "evm_balances")
            .insert(sender_key.clone(), Json::Int(prior - fee as i128));
        map_mut(state, "evm_nonces")
            .insert(sender_key.clone(), Json::Int(state_nonce + 1));
    }
    if let Some(m) = state.as_map_mut() {
        m.insert("fee_pool".into(), Json::Int((fee_pool + fee + burned) as i128));
    }
    ctx.gas_used += outcome.gas_used;
    let ok = outcome.status == Status::Success;
    // The receipt's effective_gas_price is the realised price implied
    // by the charged fee (fee / gas_used); the `fee` field is the
    // authoritative charged amount.
    let realised_price = if gas > 0 { fee / gas } else { 0 };
    let r = receipt(&d, EVM_CONTRACT_KIND, ok, outcome.gas_used, ctx.gas_used, realised_price, fee, burned,
                    outcome.created_address, &outcome.logs);
    ctx.receipts.push(r);
    Ok(())
}

// ---------------------------------------------------------------------------
// Read-only helpers for the RPC (eth_call / eth_estimateGas). Never mutate.
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct CallResult {
    pub success: bool,
    pub reverted: bool,
    pub halt: Option<String>,
    pub output: Vec<u8>,
    pub gas_used: u64,
}

pub fn call_readonly(
    state: &Json,
    ctx: &EvmBlockCtx,
    from: Address,
    to: Option<Address>,
    data: Vec<u8>,
    value: U256,
    gas_limit: u64,
) -> Result<CallResult, String> {
    let mut block = ctx.block_context();
    block.basefee = 0; // eth_call convention: price 0 so balances do not distort
    let src = JsonSource { state, hashes: &ctx.hashes };
    let nonce = src.account(&from)?.map(|a| a.nonce).unwrap_or(0);
    let req = TxRequest {
        tx_type: 2,
        caller: from,
        to,
        value,
        data: data.into(),
        nonce,
        gas_limit,
        gas_price: 0,
        priority_fee: Some(0),
        access_list: Vec::new(),
        chain_id: Some(EVM_CHAIN_ID),
        disable_nonce_check: true,
    };
    match transact(&src, &block, &req) {
        Ok(o) => Ok(CallResult {
            success: o.status == Status::Success,
            reverted: o.status == Status::Revert,
            halt: match &o.status {
                Status::Halt(r) => Some(r.clone()),
                _ => None,
            },
            output: o.output.to_vec(),
            gas_used: o.gas_used,
        }),
        Err(ExecError::Invalid(e)) | Err(ExecError::Fatal(e)) => Err(e),
    }
}

/// Stage 2 (zk-STARKs B1): a state-changing internal EVM call executed
/// as part of a native transaction's application — the starkx gate
/// uses it to run the canonical verifier contracts (page registration
/// on the MemoryPageFactRegistry). The request mirrors
/// `call_readonly` (zero price, nonce check disabled, zero value, so
/// no EVM balance can move), but the outcome's account changes are
/// committed into `state` exactly like `apply_contract`'s mutation
/// section, minus fee/coinbase accounting. A non-success status is a
/// rejection. Deterministic: every validator executes the same call
/// against the same state and commits the same changes.
pub fn internal_call(
    state: &mut Json,
    ctx: &EvmBlockCtx,
    from: Address,
    to: Address,
    data: Vec<u8>,
    gas_limit: u64,
) -> Result<CallResult, Reject> {
    let mut block = ctx.block_context();
    block.basefee = 0; // zero-price internal call, as in call_readonly
    let outcome = {
        let src = JsonSource {
            state,
            hashes: &ctx.hashes,
        };
        let nonce = src
            .account(&from)
            .map_err(|e| err(e))?
            .map(|a| a.nonce)
            .unwrap_or(0);
        let req = TxRequest {
            tx_type: 2,
            caller: from,
            to: Some(to),
            value: U256::ZERO,
            data: data.into(),
            nonce,
            gas_limit,
            gas_price: 0,
            priority_fee: Some(0),
            access_list: Vec::new(),
            chain_id: Some(EVM_CHAIN_ID),
            disable_nonce_check: true,
        };
        match transact(&src, &block, &req) {
            Ok(o) => o,
            Err(ExecError::Invalid(e)) | Err(ExecError::Fatal(e)) => return Err(err(e)),
        }
    };
    if outcome.status != Status::Success {
        return Err(err("internal EVM call did not succeed"));
    }
    for (addr, ch) in &outcome.changes {
        let key = hex_addr(addr);
        let bal = if ch.destroyed {
            0
        } else {
            u256_to_amount(ch.balance)? as u128
        };
        let empty = bal == 0 && ch.nonce == 0 && ch.code.is_empty();
        if ch.destroyed || empty {
            for field in ["evm_balances", "evm_nonces", "evm_code_hash", "evm_storage"] {
                map_mut(state, field).remove(&key);
            }
            continue;
        }
        map_mut(state, "evm_balances").insert(key.clone(), Json::Int(bal as i128));
        if ch.nonce > 0 {
            map_mut(state, "evm_nonces").insert(key.clone(), Json::Int(ch.nonce as i128));
        } else {
            map_mut(state, "evm_nonces").remove(&key);
        }
        if ch.code.is_empty() {
            map_mut(state, "evm_code_hash").remove(&key);
        } else {
            let h = hex_b256(&ch.code_hash);
            let codes = map_mut(state, "evm_codes");
            if !codes.contains_key(&h) {
                codes.insert(h.clone(), Json::Str(format!("0x{}", hex::encode(&ch.code))));
            }
            map_mut(state, "evm_code_hash").insert(key.clone(), Json::Str(h));
        }
        let storage = map_mut(state, "evm_storage");
        if ch.created {
            storage.remove(&key);
        }
        if !ch.storage.is_empty() {
            let slots = storage
                .entry(key.clone())
                .or_insert_with(Json::obj);
            let slots = slots
                .as_map_mut()
                .ok_or_else(|| err("malformed EVM storage"))?;
            for (slot, val) in &ch.storage {
                if val.is_zero() {
                    slots.remove(&hex_u256(slot));
                } else {
                    slots.insert(hex_u256(slot), Json::Str(hex_u256(val)));
                }
            }
            if slots.is_empty() {
                storage.remove(&key);
            }
        }
    }
    Ok(CallResult {
        success: true,
        reverted: false,
        halt: None,
        output: outcome.output.to_vec(),
        gas_used: outcome.gas_used,
    })
}

/// Minimal gas limit for which the template succeeds (binary search).
pub fn estimate_gas(
    state: &Json,
    ctx: &EvmBlockCtx,
    from: Address,
    to: Option<Address>,
    data: Vec<u8>,
    value: U256,
    cap: u64,
) -> Result<u64, String> {
    let at_cap = call_readonly(state, ctx, from, to, data.clone(), value, cap)?;
    if !at_cap.success {
        if at_cap.reverted {
            return Err(format!("execution reverted: 0x{}", hex::encode(&at_cap.output)));
        }
        return Err(format!("execution failed: {}", at_cap.halt.unwrap_or_default()));
    }
    let (mut lo, mut hi) = (21_000u64.min(cap), cap);
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        let ok = matches!(call_readonly(state, ctx, from, to, data.clone(), value, mid), Ok(r) if r.success);
        if ok {
            hi = mid;
        } else {
            lo = mid + 1;
        }
    }
    Ok(lo)
}
