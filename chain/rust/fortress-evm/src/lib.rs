//! fortress-evm — FORTYX v1.8.0 EVM execution library.
//!
//! One revm wrapper shared by every consensus path:
//! - `fortress-core` calls it in-process from `apply_tx` for the
//!   `evm_raw_contract` kind (docs/EVM_INTEGRATION_DESIGN_20261118.md);
//! - the `revm_exec` binary (Python bridge) reaches the same code through
//!   fortress-core, so Python never re-implements the EVM.
//!
//! Pins: revm =43.0.3, `SpecId::CANCUN`. Determinism rules:
//! - the block context is supplied explicitly by the caller (derived from
//!   height / parent hash / constants — never from a clock);
//! - every output collection is a `BTreeMap` (address / slot order), never a
//!   HashMap iteration order;
//! - only accounts revm marked *touched* are reported (the same rule as
//!   revm's own `CacheDB::commit`).
//!
//! FORTYX-specific economics (fee_pool, coinbase tip adjustment, burn
//! accounting, MAX_AMOUNT bounds, admission) live in fortress-core; this
//! crate only decodes signed transactions and executes them.

use revm::{
    bytecode::Bytecode,
    context::{result::ExecutionResult, TxEnv},
    context_interface::{block::BlobExcessGasAndPrice, result::EVMError, transaction::AccessList,
                        transaction::AccessListItem},
    database_interface::DBErrorMarker,
    primitives::{eip4844::BLOB_BASE_FEE_UPDATE_FRACTION_CANCUN, hardfork::SpecId, TxKind},
    state::AccountInfo,
    Context, Database, ExecuteEvm, MainBuilder, MainContext,
};
use std::collections::BTreeMap;

pub use revm::primitives::{keccak256, Address, Bytes, B256, KECCAK_EMPTY, U256};

pub const REVM_VERSION: &str = "43.0.3";
pub const SPEC_NAME: &str = "Cancun";
/// Upper bound on a raw signed transaction (bytes).
pub const MAX_RAW: usize = 1_048_576; // STAGE4 PORT (Stage 1 lab patch)

const SECP_N: [u8; 32] = [
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFE,
    0xBA, 0xAE, 0xDC, 0xE6, 0xAF, 0x48, 0xA0, 0x3B, 0xBF, 0xD2, 0x5E, 0x8C, 0xD0, 0x36, 0x41, 0x41,
];

// ---------------------------------------------------------------------------
// Canonical RLP
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
pub enum Rlp {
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
            let end = st.checked_add(n).ok_or("RLP length overflow")?;
            Ok((Rlp::B(at(st, end)?.to_vec()), end))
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
            let end = st.checked_add(n).ok_or("RLP length overflow")?;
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

/// Decode exactly one RLP item spanning all of `s`.
pub fn rlp_decode_exact(s: &[u8]) -> Result<Rlp, String> {
    let (item, end) = parse(s, 0, 0)?;
    if end != s.len() {
        return Err("trailing bytes".into());
    }
    Ok(item)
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

pub fn rlp_encode(r: &Rlp) -> Vec<u8> {
    match r {
        Rlp::B(b) if b.len() == 1 && b[0] < 0x80 => b.clone(),
        Rlp::B(b) => {
            let mut v = enc_len(b.len(), 0x80);
            v.extend(b);
            v
        }
        Rlp::L(items) => {
            let body: Vec<u8> = items.iter().flat_map(rlp_encode).collect();
            let mut v = enc_len(body.len(), 0xc0);
            v.extend(body);
            v
        }
    }
}

/// Minimal big-endian bytes of a u64 (RLP integer form).
pub fn rlp_uint(v: u64) -> Rlp {
    Rlp::B(v.to_be_bytes().iter().copied().skip_while(|x| *x == 0).collect())
}

fn int(r: &Rlp) -> Result<U256, String> {
    match r {
        Rlp::B(b) if b.len() <= 32 && (b.is_empty() || b[0] != 0) => Ok(U256::from_be_slice(b)),
        _ => Err("invalid integer".into()),
    }
}

fn int_u64(r: &Rlp, what: &str) -> Result<u64, String> {
    let v = int(r)?;
    if v > U256::from(u64::MAX) {
        return Err(format!("{what} exceeds u64"));
    }
    Ok(v.to::<u64>())
}

fn int_u128(r: &Rlp, what: &str) -> Result<u128, String> {
    let v = int(r)?;
    if v > U256::from(u128::MAX) {
        return Err(format!("{what} exceeds u128"));
    }
    Ok(v.to::<u128>())
}

// ---------------------------------------------------------------------------
// Signed transaction decoding (type 0 with EIP-155, type 2 EIP-1559)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct SignedTx {
    /// 0 = legacy (EIP-155 only), 2 = EIP-1559.
    pub tx_type: u8,
    pub chain_id: u64,
    pub nonce: u64,
    /// EIP-1559 max_fee_per_gas, or the legacy gas_price.
    pub max_fee: u128,
    /// EIP-1559 max_priority_fee_per_gas, or the legacy gas_price.
    pub tip: u128,
    pub gas_limit: u64,
    pub to: Option<Address>,
    pub value: U256,
    pub data: Bytes,
    pub access_list: Vec<(Address, Vec<B256>)>,
    pub from: Address,
    /// keccak256 of the raw envelope (the Ethereum tx hash).
    pub hash: B256,
    /// y-parity (type 2) or the EIP-155 v value (type 0).
    pub v: u64,
    pub r: U256,
    pub s: U256,
}

fn addr_field(r: &Rlp) -> Result<Option<Address>, String> {
    match r {
        Rlp::B(b) if b.is_empty() => Ok(None),
        Rlp::B(b) if b.len() == 20 => Ok(Some(Address::from_slice(b))),
        _ => Err("bad recipient".into()),
    }
}

fn data_field(r: &Rlp) -> Result<Bytes, String> {
    match r {
        Rlp::B(b) if b.len() <= MAX_RAW => Ok(Bytes::from(b.clone())),
        _ => Err("bad calldata".into()),
    }
}

fn access_list_field(r: &Rlp) -> Result<Vec<(Address, Vec<B256>)>, String> {
    let items = match r {
        Rlp::L(a) if a.len() <= 256 => a,
        _ => return Err("bad access list".into()),
    };
    let mut out = Vec::new();
    for entry in items {
        let pair = match entry {
            Rlp::L(p) if p.len() == 2 => p,
            _ => return Err("bad access list entry".into()),
        };
        let addr = match &pair[0] {
            Rlp::B(b) if b.len() == 20 => Address::from_slice(b),
            _ => return Err("bad access list address".into()),
        };
        let slots = match &pair[1] {
            Rlp::L(s) if s.len() <= 1024 => s,
            _ => return Err("bad access list slots".into()),
        };
        let mut keys = Vec::new();
        for slot in slots {
            match slot {
                Rlp::B(b) if b.len() == 32 => keys.push(B256::from_slice(b)),
                _ => return Err("bad access list slot".into()),
            }
        }
        out.push((addr, keys));
    }
    Ok(out)
}

fn recover(signing_hash: &B256, parity: bool, r: U256, s: U256) -> Result<Address, String> {
    use k256::ecdsa::{RecoveryId, Signature, VerifyingKey};
    let n = U256::from_be_bytes(SECP_N);
    if r.is_zero() || r >= n || s.is_zero() || s > n / U256::from(2) {
        return Err("invalid signature scalars (EIP-2 low-s required)".into());
    }
    let sig = Signature::from_scalars(r.to_be_bytes::<32>(), s.to_be_bytes::<32>())
        .map_err(|_| "invalid ECDSA signature")?;
    let rid = RecoveryId::new(parity, false);
    let vk = VerifyingKey::recover_from_prehash(signing_hash.as_slice(), &sig, rid)
        .map_err(|_| "ECDSA signature recovery failed")?;
    let pt = vk.to_encoded_point(false);
    Ok(Address::from_slice(&keccak256(&pt.as_bytes()[1..])[12..]))
}

/// Decode a raw signed transaction and recover its sender. Only type 2
/// (EIP-1559, access lists allowed) and type 0 legacy with EIP-155 replay
/// protection are accepted; types 1, 3 (blob) and 4 (EIP-7702) and
/// pre-EIP-155 legacy transactions are rejected.
pub fn decode_signed(raw: &[u8], expected_chain_id: u64) -> Result<SignedTx, String> {
    if raw.is_empty() || raw.len() > MAX_RAW {
        return Err("raw transaction size out of bounds".into());
    }
    let hash = keccak256(raw);
    match raw[0] {
        0x02 => {
            let f = match rlp_decode_exact(&raw[1..])? {
                Rlp::L(f) if f.len() == 12 => f,
                _ => return Err("EIP-1559 transaction must have 12 fields".into()),
            };
            let chain_id = int_u64(&f[0], "chain id")?;
            let nonce = int_u64(&f[1], "nonce")?;
            let tip = int_u128(&f[2], "max priority fee")?;
            let max_fee = int_u128(&f[3], "max fee")?;
            let gas_limit = int_u64(&f[4], "gas limit")?;
            let to = addr_field(&f[5])?;
            let value = int(&f[6])?;
            let data = data_field(&f[7])?;
            let access_list = access_list_field(&f[8])?;
            let v = int_u64(&f[9], "y parity")?;
            let (r, s) = (int(&f[10])?, int(&f[11])?);
            if v > 1 {
                return Err("invalid y parity".into());
            }
            if tip > max_fee {
                return Err("max priority fee exceeds max fee".into());
            }
            if chain_id != expected_chain_id {
                return Err("wrong chain id (replay protection)".into());
            }
            let mut pre = vec![0x02u8];
            pre.extend(rlp_encode(&Rlp::L(f[..9].to_vec())));
            let from = recover(&keccak256(&pre), v == 1, r, s)?;
            Ok(SignedTx { tx_type: 2, chain_id, nonce, max_fee, tip, gas_limit, to, value, data,
                          access_list, from, hash, v, r, s })
        }
        0xc0..=0xff => {
            let f = match rlp_decode_exact(raw)? {
                Rlp::L(f) if f.len() == 9 => f,
                _ => return Err("legacy transaction must have 9 fields".into()),
            };
            let nonce = int_u64(&f[0], "nonce")?;
            let gas_price = int_u128(&f[1], "gas price")?;
            let gas_limit = int_u64(&f[2], "gas limit")?;
            let to = addr_field(&f[3])?;
            let value = int(&f[4])?;
            let data = data_field(&f[5])?;
            let v = int_u64(&f[6], "v")?;
            let (r, s) = (int(&f[7])?, int(&f[8])?);
            if v == 27 || v == 28 {
                return Err("pre-EIP-155 legacy transactions are not accepted".into());
            }
            let base = expected_chain_id
                .checked_mul(2)
                .and_then(|x| x.checked_add(35))
                .ok_or("chain id overflow")?;
            if v != base && v != base + 1 {
                return Err("wrong chain id (replay protection)".into());
            }
            let pre = rlp_encode(&Rlp::L(vec![
                f[0].clone(), f[1].clone(), f[2].clone(), f[3].clone(), f[4].clone(), f[5].clone(),
                rlp_uint(expected_chain_id), Rlp::B(vec![]), Rlp::B(vec![]),
            ]));
            let from = recover(&keccak256(&pre), v == base + 1, r, s)?;
            Ok(SignedTx { tx_type: 0, chain_id: expected_chain_id, nonce, max_fee: gas_price,
                          tip: gas_price, gas_limit, to, value, data, access_list: Vec::new(),
                          from, hash, v, r, s })
        }
        0x01 => Err("EIP-2930 (type 1) transactions are not accepted".into()),
        0x03 => Err("blob (type 3) transactions are not accepted".into()),
        0x04 => Err("EIP-7702 (type 4) transactions are not accepted".into()),
        _ => Err("unknown transaction type".into()),
    }
}

// ---------------------------------------------------------------------------
// Execution
// ---------------------------------------------------------------------------

/// Explicit, deterministic block context (no clock, no external input).
#[derive(Debug, Clone)]
pub struct BlockContext {
    pub chain_id: u64,
    pub number: u64,
    pub timestamp: u64,
    pub prevrandao: B256,
    pub coinbase: Address,
    pub gas_limit: u64,
    pub basefee: u64,
}

/// Account as seen by the EVM. An "empty" account (balance 0, nonce 0, no
/// code) must be reported as `None` (EIP-161: empty == non-existent).
#[derive(Debug, Clone)]
pub struct AccountView {
    pub balance: U256,
    pub nonce: u64,
    pub code_hash: B256,
    pub code: Vec<u8>,
}

pub trait StateSource {
    fn account(&self, address: &Address) -> Result<Option<AccountView>, String>;
    fn storage(&self, address: &Address, slot: &U256) -> Result<U256, String>;
    /// BLOCKHASH(number); B256::ZERO outside the available window.
    fn block_hash(&self, number: u64) -> B256;
}

#[derive(Debug)]
pub struct DbFault(pub String);

impl std::fmt::Display for DbFault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}
impl std::error::Error for DbFault {}
impl DBErrorMarker for DbFault {}

struct SrcDb<'a, S: StateSource> {
    src: &'a S,
}

impl<'a, S: StateSource> Database for SrcDb<'a, S> {
    type Error = DbFault;

    fn basic(&mut self, address: Address) -> Result<Option<AccountInfo>, DbFault> {
        Ok(self.src.account(&address).map_err(DbFault)?.map(|a| AccountInfo {
            balance: a.balance,
            nonce: a.nonce,
            code_hash: a.code_hash,
            code: Some(if a.code.is_empty() {
                Bytecode::default()
            } else {
                Bytecode::new_legacy(Bytes::from(a.code))
            }),
            ..Default::default()
        }))
    }

    fn code_by_hash(&mut self, code_hash: B256) -> Result<Bytecode, DbFault> {
        if code_hash == KECCAK_EMPTY || code_hash == B256::ZERO {
            return Ok(Bytecode::default());
        }
        // Code is always supplied with the account in `basic`.
        Err(DbFault(format!("code_by_hash not available for {code_hash}")))
    }

    fn storage(&mut self, address: Address, index: U256) -> Result<U256, DbFault> {
        self.src.storage(&address, &index).map_err(DbFault)
    }

    fn block_hash(&mut self, number: u64) -> Result<B256, DbFault> {
        Ok(self.src.block_hash(number))
    }
}

#[derive(Debug, Clone)]
pub struct TxRequest {
    pub tx_type: u8,
    pub caller: Address,
    pub to: Option<Address>,
    pub value: U256,
    pub data: Bytes,
    pub nonce: u64,
    pub gas_limit: u64,
    /// max_fee_per_gas (type 2) / gas_price (type 0).
    pub gas_price: u128,
    pub priority_fee: Option<u128>,
    pub access_list: Vec<(Address, Vec<B256>)>,
    pub chain_id: Option<u64>,
    /// Read-only calls (eth_call / estimate) skip the nonce check.
    pub disable_nonce_check: bool,
}

impl TxRequest {
    pub fn from_signed(tx: &SignedTx) -> TxRequest {
        TxRequest {
            tx_type: tx.tx_type,
            caller: tx.from,
            to: tx.to,
            value: tx.value,
            data: tx.data.clone(),
            nonce: tx.nonce,
            gas_limit: tx.gas_limit,
            gas_price: tx.max_fee,
            priority_fee: if tx.tx_type == 2 { Some(tx.tip) } else { None },
            access_list: tx.access_list.clone(),
            chain_id: Some(tx.chain_id),
            disable_nonce_check: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum Status {
    Success,
    Revert,
    Halt(String),
}

#[derive(Debug, Clone, PartialEq)]
pub struct LogEntry {
    pub address: Address,
    pub topics: Vec<B256>,
    pub data: Bytes,
}

/// Post-transaction view of one touched account.
#[derive(Debug, Clone, PartialEq)]
pub struct AccountChange {
    pub balance: U256,
    pub nonce: u64,
    pub code_hash: B256,
    /// Raw code bytes when the account has code (original bytes, no padding).
    pub code: Vec<u8>,
    /// Slots to write (value 0 = delete). For `created` accounts this is the
    /// complete storage (the caller clears prior storage first).
    pub storage: BTreeMap<U256, U256>,
    pub created: bool,
    pub destroyed: bool,
}

#[derive(Debug, Clone)]
pub struct Outcome {
    pub status: Status,
    pub gas_used: u64,
    pub output: Bytes,
    /// Logs of a successful execution (failed txs carry no logs, as on Ethereum).
    pub logs: Vec<LogEntry>,
    pub created_address: Option<Address>,
    pub changes: BTreeMap<Address, AccountChange>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum ExecError {
    /// The transaction is invalid (cannot be included in a block).
    Invalid(String),
    /// Internal / state-access fault: fail closed.
    Fatal(String),
}

/// Execute one transaction against `src` under `ctx` (Cancun).
pub fn transact<S: StateSource>(src: &S, ctx: &BlockContext, req: &TxRequest) -> Result<Outcome, ExecError> {
    let mut evm = Context::mainnet()
        .modify_cfg_chained(|cfg| {
            cfg.set_spec_and_mainnet_gas_params(SpecId::CANCUN);
            cfg.chain_id = ctx.chain_id;
            cfg.disable_nonce_check = req.disable_nonce_check;
        })
        .modify_block_chained(|b| {
            b.number = U256::from(ctx.number);
            b.timestamp = U256::from(ctx.timestamp);
            b.beneficiary = ctx.coinbase;
            b.gas_limit = ctx.gas_limit;
            b.basefee = ctx.basefee;
            b.difficulty = U256::ZERO;
            b.prevrandao = Some(ctx.prevrandao);
            b.blob_excess_gas_and_price =
                Some(BlobExcessGasAndPrice::new(0, BLOB_BASE_FEE_UPDATE_FRACTION_CANCUN));
        })
        .with_db(SrcDb { src })
        .build_mainnet();
    let access_list = AccessList(
        req.access_list
            .iter()
            .map(|(a, keys)| AccessListItem { address: *a, storage_keys: keys.clone() })
            .collect(),
    );
    let tx = TxEnv {
        tx_type: req.tx_type,
        caller: req.caller,
        gas_limit: req.gas_limit,
        gas_price: req.gas_price,
        kind: match req.to {
            Some(t) => TxKind::Call(t),
            None => TxKind::Create,
        },
        value: req.value,
        data: req.data.clone(),
        nonce: req.nonce,
        chain_id: req.chain_id,
        access_list,
        gas_priority_fee: req.priority_fee,
        ..Default::default()
    };
    let out = match evm.transact(tx) {
        Ok(o) => o,
        Err(EVMError::Transaction(e)) => return Err(ExecError::Invalid(format!("{e:?}"))),
        Err(EVMError::Header(e)) => return Err(ExecError::Fatal(format!("header: {e:?}"))),
        Err(EVMError::Database(e)) => return Err(ExecError::Fatal(format!("database: {e}"))),
        Err(e) => return Err(ExecError::Fatal(format!("{e:?}"))),
    };
    let result = &out.result;
    let gas_used = result.tx_gas_used();
    let (status, output) = match result {
        ExecutionResult::Success { output, .. } => (Status::Success, match output {
            revm::context::result::Output::Call(b) => b.clone(),
            revm::context::result::Output::Create(b, _) => b.clone(),
        }),
        ExecutionResult::Revert { output, .. } => (Status::Revert, output.clone()),
        ExecutionResult::Halt { reason, .. } => (Status::Halt(format!("{reason:?}")), Bytes::new()),
    };
    let logs = if status == Status::Success {
        result
            .logs()
            .iter()
            .map(|l| LogEntry {
                address: l.address,
                topics: l.data.topics().to_vec(),
                data: l.data.data.clone(),
            })
            .collect()
    } else {
        Vec::new()
    };
    let created_address = if req.to.is_none() && status == Status::Success {
        result.created_address()
    } else {
        None
    };
    let mut changes = BTreeMap::new();
    for (addr, account) in out.state.iter() {
        if !account.is_touched() {
            continue;
        }
        let destroyed = account.is_selfdestructed();
        let created = account.is_created();
        let info = &account.info;
        let code = match &info.code {
            Some(c) => c.original_bytes().to_vec(),
            None => {
                if info.code_hash == KECCAK_EMPTY || info.code_hash == B256::ZERO {
                    Vec::new()
                } else {
                    match src.account(addr).map_err(ExecError::Fatal)? {
                        Some(a) if a.code_hash == info.code_hash => a.code,
                        _ => return Err(ExecError::Fatal(format!("code unavailable for {addr}"))),
                    }
                }
            }
        };
        let code_hash = if code.is_empty() { KECCAK_EMPTY } else { keccak256(&code) };
        if code_hash != info.code_hash && !(code.is_empty() && info.code_hash == B256::ZERO) {
            return Err(ExecError::Fatal(format!("code hash mismatch for {addr}")));
        }
        let mut storage = BTreeMap::new();
        for (slot, value) in account.storage.iter() {
            if created || value.is_changed() {
                storage.insert(*slot, value.present_value());
            }
        }
        changes.insert(*addr, AccountChange {
            balance: info.balance,
            nonce: info.nonce,
            code_hash,
            code,
            storage,
            created,
            destroyed,
        });
    }
    Ok(Outcome { status, gas_used, output, logs, created_address, changes })
}

/// 2048-bit Ethereum logs bloom over (address, topics) of the given logs.
pub fn logs_bloom<'a>(logs: impl IntoIterator<Item = &'a LogEntry>) -> [u8; 256] {
    let mut bloom = [0u8; 256];
    let mut add = |data: &[u8]| {
        let h = keccak256(data);
        for i in [0usize, 2, 4] {
            let bit = (((h[i] as usize) << 8) | h[i + 1] as usize) & 2047;
            bloom[255 - bit / 8] |= 1 << (bit % 8);
        }
    };
    for log in logs {
        add(log.address.as_slice());
        for t in &log.topics {
            add(t.as_slice());
        }
    }
    bloom
}

/// Address of a contract created by `sender` at `nonce` (CREATE).
pub fn create_address(sender: &Address, nonce: u64) -> Address {
    sender.create(nonce)
}

/// Transaction signing helpers for tooling and tests (never used by the
/// consensus apply path, which only decodes and verifies).
pub mod sign {
    use super::*;
    use k256::ecdsa::SigningKey;

    fn min_bytes(b: &[u8]) -> Vec<u8> {
        b.iter().copied().skip_while(|x| *x == 0).collect()
    }

    fn u128_rlp(v: u128) -> Rlp {
        Rlp::B(min_bytes(&v.to_be_bytes()))
    }

    fn sign_hash(secret: &[u8; 32], hash: &B256) -> Result<(bool, Vec<u8>, Vec<u8>), String> {
        let sk = SigningKey::from_slice(secret).map_err(|_| "bad secret key")?;
        let (sig, rid) = sk.sign_prehash_recoverable(hash.as_slice()).map_err(|_| "signing failed")?;
        let (sig, flipped) = match sig.normalize_s() {
            Some(n) => (n, true),
            None => (sig, false),
        };
        Ok((rid.is_y_odd() ^ flipped, min_bytes(&sig.r().to_bytes()), min_bytes(&sig.s().to_bytes())))
    }

    pub fn address_of(secret: &[u8; 32]) -> Result<Address, String> {
        let sk = SigningKey::from_slice(secret).map_err(|_| "bad secret key")?;
        let pt = sk.verifying_key().to_encoded_point(false);
        Ok(Address::from_slice(&keccak256(&pt.as_bytes()[1..])[12..]))
    }

    /// Sign an EIP-1559 (type 2) transaction; returns the raw envelope.
    #[allow(clippy::too_many_arguments)]
    pub fn sign_1559(secret: &[u8; 32], chain_id: u64, nonce: u64, tip: u128, max_fee: u128, gas: u64,
                     to: Option<Address>, value: u128, data: &[u8]) -> Result<Vec<u8>, String> {
        let fields = vec![
            rlp_uint(chain_id), rlp_uint(nonce), u128_rlp(tip), u128_rlp(max_fee), rlp_uint(gas),
            Rlp::B(to.map(|a| a.to_vec()).unwrap_or_default()), u128_rlp(value), Rlp::B(data.to_vec()),
            Rlp::L(vec![]),
        ];
        let mut pre = vec![0x02];
        pre.extend(rlp_encode(&Rlp::L(fields.clone())));
        let (parity, r, s) = sign_hash(secret, &keccak256(&pre))?;
        let mut all = fields;
        all.push(rlp_uint(parity as u64));
        all.push(Rlp::B(r));
        all.push(Rlp::B(s));
        let mut raw = vec![0x02];
        raw.extend(rlp_encode(&Rlp::L(all)));
        Ok(raw)
    }

    /// Sign a legacy EIP-155 (type 0) transaction.
    #[allow(clippy::too_many_arguments)]
    pub fn sign_legacy(secret: &[u8; 32], chain_id: u64, nonce: u64, gas_price: u128, gas: u64,
                       to: Option<Address>, value: u128, data: &[u8]) -> Result<Vec<u8>, String> {
        let body = vec![
            rlp_uint(nonce), u128_rlp(gas_price), rlp_uint(gas),
            Rlp::B(to.map(|a| a.to_vec()).unwrap_or_default()), u128_rlp(value), Rlp::B(data.to_vec()),
        ];
        let mut pre = body.clone();
        pre.extend([rlp_uint(chain_id), Rlp::B(vec![]), Rlp::B(vec![])]);
        let (parity, r, s) = sign_hash(secret, &keccak256(&rlp_encode(&Rlp::L(pre))))?;
        let mut all = body;
        all.push(rlp_uint(chain_id * 2 + 35 + parity as u64));
        all.push(Rlp::B(r));
        all.push(Rlp::B(s));
        Ok(rlp_encode(&Rlp::L(all)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    #[derive(Default)]
    struct Mem {
        accounts: RefCell<BTreeMap<Address, AccountView>>,
        storage: RefCell<BTreeMap<(Address, U256), U256>>,
    }

    impl StateSource for Mem {
        fn account(&self, a: &Address) -> Result<Option<AccountView>, String> {
            Ok(self.accounts.borrow().get(a).cloned())
        }
        fn storage(&self, a: &Address, s: &U256) -> Result<U256, String> {
            Ok(self.storage.borrow().get(&(*a, *s)).copied().unwrap_or_default())
        }
        fn block_hash(&self, _n: u64) -> B256 {
            B256::ZERO
        }
    }

    fn ctx() -> BlockContext {
        BlockContext { chain_id: 913702, number: 5, timestamp: 1_767_225_605, prevrandao: B256::ZERO,
                       coinbase: Address::repeat_byte(0xcb), gas_limit: 30_000_000, basefee: 1 }
    }

    fn sign_1559(sk: &k256::ecdsa::SigningKey, nonce: u64, to: Option<Address>, data: Vec<u8>, gas: u64) -> Vec<u8> {
        let fields = vec![
            rlp_uint(913702), rlp_uint(nonce), rlp_uint(1), rlp_uint(3), rlp_uint(gas),
            Rlp::B(to.map(|a| a.to_vec()).unwrap_or_default()), rlp_uint(0), Rlp::B(data), Rlp::L(vec![]),
        ];
        let mut pre = vec![0x02];
        pre.extend(rlp_encode(&Rlp::L(fields.clone())));
        let (sig, rid) = sk.sign_prehash_recoverable(keccak256(&pre).as_slice()).unwrap();
        let sig = sig.normalize_s().map(|s| (s, true)).unwrap_or((sig, false));
        let parity = rid.is_y_odd() ^ sig.1;
        let (r, s) = (sig.0.r().to_bytes(), sig.0.s().to_bytes());
        let mut all = fields;
        all.push(rlp_uint(parity as u64));
        all.push(Rlp::B(r.iter().copied().skip_while(|x| *x == 0).collect()));
        all.push(Rlp::B(s.iter().copied().skip_while(|x| *x == 0).collect()));
        let mut raw = vec![0x02];
        raw.extend(rlp_encode(&Rlp::L(all)));
        raw
    }

    #[test]
    fn deploy_and_call_storage() {
        let sk = k256::ecdsa::SigningKey::from_slice(&[7u8; 32]).unwrap();
        // initcode: store 42 at slot 0, return runtime "PUSH1 0 SLOAD PUSH1 0 MSTORE PUSH1 32 PUSH1 0 RETURN"
        let runtime = hex_decode("60005460005260206000f3");
        let mut init = hex_decode("602a600055");
        // copy runtime: PUSH1 len PUSH1 offset PUSH1 0 CODECOPY PUSH1 len PUSH1 0 RETURN
        let off = 5 + 12;
        init.extend(hex_decode(&format!("600b60{:02x}600039600b6000f3", off)));
        init.extend(&runtime);
        let raw = sign_1559(&sk, 0, None, init, 200_000);
        let tx = decode_signed(&raw, 913702).unwrap();
        let mem = Mem::default();
        mem.accounts.borrow_mut().insert(tx.from, AccountView { balance: U256::from(10_000_000u64), nonce: 0,
                                                                  code_hash: KECCAK_EMPTY, code: vec![] });
        let out = transact(&mem, &ctx(), &TxRequest::from_signed(&tx)).unwrap();
        assert_eq!(out.status, Status::Success);
        let created = out.created_address.unwrap();
        assert_eq!(created, create_address(&tx.from, 0));
        let c = &out.changes[&created];
        assert_eq!(c.code, runtime);
        assert_eq!(c.storage[&U256::ZERO], U256::from(42));
        assert_eq!(out.changes[&tx.from].nonce, 1);
        // Deterministic: same input twice -> identical changes.
        let out2 = transact(&mem, &ctx(), &TxRequest::from_signed(&tx)).unwrap();
        assert_eq!(out.changes, out2.changes);
        assert_eq!(out.gas_used, out2.gas_used);
    }

    #[test]
    fn rejects_wrong_chain_and_types() {
        let sk = k256::ecdsa::SigningKey::from_slice(&[9u8; 32]).unwrap();
        let raw = sign_1559(&sk, 0, Some(Address::repeat_byte(1)), vec![], 21000);
        assert!(decode_signed(&raw, 1).is_err());
        assert!(decode_signed(&[0x01, 0xc0], 913702).is_err());
        assert!(decode_signed(&[0x03, 0xc0], 913702).is_err());
        assert!(decode_signed(&[0x04, 0xc0], 913702).is_err());
    }

    #[test]
    fn sign_helpers_round_trip() {
        let secret = [5u8; 32];
        let me = sign::address_of(&secret).unwrap();
        let raw = sign::sign_1559(&secret, 913702, 3, 1, 3, 50_000, Some(Address::repeat_byte(2)), 7, b"hi").unwrap();
        let t = decode_signed(&raw, 913702).unwrap();
        assert_eq!((t.from, t.nonce, t.tx_type, t.gas_limit), (me, 3, 2, 50_000));
        let raw0 = sign::sign_legacy(&secret, 913702, 4, 2, 60_000, None, 0, b"\x60\x00").unwrap();
        let t0 = decode_signed(&raw0, 913702).unwrap();
        assert_eq!((t0.from, t0.nonce, t0.tx_type, t0.to), (me, 4, 0, None));
        assert!(decode_signed(&raw0, 1).is_err());
    }

    #[test]
    fn bloom_known_answer() {
        // A log with no topics from the zero address sets exactly 3 (or fewer) bits.
        let log = LogEntry { address: Address::ZERO, topics: vec![], data: Bytes::new() };
        let b = logs_bloom([&log]);
        let bits: u32 = b.iter().map(|x| x.count_ones()).sum();
        assert!(bits >= 1 && bits <= 3);
    }

    fn hex_decode(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }
}
