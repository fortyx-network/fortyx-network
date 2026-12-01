//! FORTYX EIP-1559 simple-transfer executor on revm (research, opt-in).
//!
//! Reads one JSON request on stdin:
//!   {"chain_id":913702,"base_fee":1,"max_amount":9223372036854775807,
//!    "fee_pool":0,"accounts":{"0x..":{"balance":N,"nonce":N}},"txs":["0x02..."]}
//! Independently (no Python) decodes canonical RLP, recovers the secp256k1
//! sender (k256), applies the FORTYX admission rules for the native EVM
//! subledger, and then executes each admitted transfer in revm (Cancun).
//! Writes receipts and the post-state accounts as JSON on stdout.
//! Python remains the consensus reference; this binary never commits anything.
use k256::ecdsa::{RecoveryId, Signature, VerifyingKey};
use revm::{
    context::{result::ExecutionResult, TxEnv},
    database::InMemoryDB,
    primitives::{hardfork::SpecId, keccak256, Address, TxKind, U256},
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
const INTRINSIC: u64 = 21000;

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
    chain_id: U256,
    nonce: U256,
    tip: U256,
    cap: U256,
    gas: U256,
    to: Option<Address>,
    value: U256,
    data_len: usize,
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
    let data_len = match &f[7] {
        Rlp::B(b) if b.len() <= 65536 => b.len(),
        _ => return Err("bad calldata".into()),
    };
    let access_len = match &f[8] {
        Rlp::L(a) if a.len() <= 256 => {
            for e in a {
                match e {
                    Rlp::L(x) if x.len() == 2 => {
                        if !matches!(&x[0], Rlp::B(b) if b.len()==20) {
                            return Err("bad access list entry".into());
                        }
                        match &x[1] {
                            Rlp::L(slots) if slots.len() <= 1024 => {
                                if slots.iter().any(|s| !matches!(s, Rlp::B(b) if b.len()==32)) {
                                    return Err("bad access list slot".into());
                                }
                            }
                            _ => return Err("bad access list entry".into()),
                        }
                    }
                    _ => return Err("bad access list entry".into()),
                }
            }
            a.len()
        }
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
    Ok(Decoded {
        chain_id: cid, nonce, tip, cap, gas, to, value, data_len, access_len, from,
        hash: keccak256(raw).0,
    })
}

#[derive(Clone, Copy, Default)]
struct Acct {
    balance: u128,
    nonce: u64,
}

fn hexaddr(a: &Address) -> String {
    format!("0x{}", revm::primitives::hex::encode(a.as_slice()))
}

fn run(req: &Value) -> Result<Value, String> {
    let chain_id = req["chain_id"].as_u64().ok_or("chain_id")?;
    let base_fee = req["base_fee"].as_u64().ok_or("base_fee")?;
    let max_amount = req["max_amount"].as_u64().ok_or("max_amount")? as u128;
    let mut fee_pool = req["fee_pool"].as_u64().ok_or("fee_pool")? as u128;
    let mut accts: BTreeMap<Address, Acct> = BTreeMap::new();
    for (k, v) in req["accounts"].as_object().ok_or("accounts")? {
        let a: Address = k.parse().map_err(|_| "bad account address")?;
        accts.insert(a, Acct {
            balance: v["balance"].as_u64().ok_or("balance")? as u128,
            nonce: v["nonce"].as_u64().ok_or("nonce")?,
        });
    }
    let beneficiary = Address::ZERO;
    let mut receipts = Vec::new();
    for raw_hex in req["txs"].as_array().ok_or("txs")? {
        let s = raw_hex.as_str().ok_or("tx must be hex string")?;
        let raw = match s.strip_prefix("0x").map(revm::primitives::hex::decode) {
            Some(Ok(b)) if !b.is_empty() && s == format!("0x{}", revm::primitives::hex::encode(&b)) => b,
            _ => { receipts.push(json!({"status":"rejected","reason":"EVM envelope must be canonical lowercase hex"})); continue; }
        };
        let d = match decode_and_recover(&raw, chain_id) {
            Ok(d) => d,
            Err(e) => { receipts.push(json!({"status":"rejected","reason":format!("EVM signature/encoding rejected: {e}")})); continue; }
        };
        let _ = d.chain_id;
        // ---- FORTYX native-subledger admission (mirrors fortress/core.py:_apply_evm_raw) ----
        let reject = |r: &str| json!({"status":"rejected","reason":r});
        let to = match d.to { Some(t) if d.data_len == 0 && d.access_len == 0 => t,
            _ => { receipts.push(reject("only simple EIP-1559 transfers accepted in native devnet")); continue; } };
        if d.from == Address::ZERO || to == Address::ZERO {
            receipts.push(reject("zero address transfer forbidden in research subledger")); continue;
        }
        if d.gas < U256::from(INTRINSIC) || d.cap < U256::from(1) {
            receipts.push(reject("EVM intrinsic gas/fee cap invalid")); continue;
        }
        let price = d.cap.min(U256::from(base_fee) + d.tip);
        let fee = U256::from(INTRINSIC) * price;
        let mx = U256::from(max_amount);
        if d.value > mx || fee > mx || d.value + fee > mx {
            receipts.push(reject("EVM amount/fee exceeds protocol bounds")); continue;
        }
        let (value, fee) = (d.value.to::<u128>(), fee.to::<u128>());
        let sender = accts.get(&d.from).copied().unwrap_or_default();
        if d.nonce != U256::from(sender.nonce) {
            receipts.push(reject("EVM nonce mismatch/replay")); continue;
        }
        if sender.balance < value + fee { receipts.push(reject("insufficient EVM subledger funds")); continue; }
        let compat = req["compat"].as_str().unwrap_or("ethereum");
        // FORTYX EVM rules v2 == Ethereum up-front check: value + gas_limit * max_fee.
        if compat == "ethereum" && U256::from(sender.balance) < d.value.saturating_add(d.gas.saturating_mul(d.cap)) {
            receipts.push(reject("insufficient EVM subledger funds for up-front gas_limit*max_fee (rule v2)")); continue;
        }
        let rbal = accts.get(&to).copied().unwrap_or_default().balance;
        if d.from != to && rbal > max_amount - value { receipts.push(reject("EVM balance overflow")); continue; }
        if fee_pool > max_amount - fee { receipts.push(reject("fee pool overflow")); continue; }
        // ---- revm execution (Cancun, EIP-1559) ----
        let mut db = InMemoryDB::default();
        for (a, acc) in [(d.from, sender), (to, accts.get(&to).copied().unwrap_or_default())] {
            db.insert_account_info(a, AccountInfo { balance: U256::from(acc.balance), nonce: acc.nonce, ..Default::default() });
        }
        let mut evm = Context::mainnet()
            .modify_cfg_chained(|cfg| {
                cfg.set_spec_and_mainnet_gas_params(SpecId::CANCUN);
                cfg.chain_id = chain_id;
            })
            .modify_block_chained(|b| { b.basefee = base_fee; b.beneficiary = beneficiary; b.gas_limit = u64::MAX; })
            .with_db(db)
            .build_mainnet();
        let gas_limit = if d.gas > U256::from(u64::MAX) { u64::MAX } else { d.gas.to::<u64>() };
        // compat="fortyx-21000" executes with gas_limit=21000 (the exact intrinsic
        // amount a simple transfer consumes) so revm's EIP-1559 up-front balance
        // check matches FORTYX's rule (balance >= value + 21000*price).
        let (exec_gas, exec_cap) = if compat == "fortyx-21000" { (INTRINSIC, price.to::<u128>()) } else { (gas_limit, if d.cap > U256::from(u128::MAX) { u128::MAX } else { d.cap.to::<u128>() }) };
        let tx = TxEnv::builder()
            .caller(d.from).kind(TxKind::Call(to)).value(U256::from(value))
            .nonce(sender.nonce).chain_id(Some(chain_id)).gas_limit(exec_gas)
            .gas_price(exec_cap).gas_priority_fee(Some(d.tip.min(U256::from(exec_cap)).to::<u128>()))
            .build().map_err(|e| format!("txenv: {e:?}"))?;
        let out = match evm.transact(tx) {
            Ok(o) => o,
            Err(e) => { receipts.push(json!({"status":"rejected","reason":format!("revm rejected: {e:?}")})); continue; }
        };
        let gas_used = out.result.tx_gas_used();
        if !matches!(out.result, ExecutionResult::Success { .. }) {
            receipts.push(json!({"status":"rejected","reason":"revm execution not successful"})); continue;
        }
        let st = &out.state;
        let new_s = st.get(&d.from).ok_or("sender missing from revm state")?.info.clone();
        let new_r = st.get(&to).ok_or("recipient missing from revm state")?.info.clone();
        let tip_paid = st.get(&beneficiary).map(|a| a.info.balance).unwrap_or(U256::ZERO);
        let burned = U256::from(base_fee) * U256::from(gas_used);
        let charged = U256::from(sender.balance) - new_s.balance - if d.from == to { U256::ZERO } else { U256::from(value) };
        if charged != tip_paid + burned {
            return Err("revm fee accounting inconsistent".into());
        }
        let charged = charged.to::<u128>();
        accts.insert(d.from, Acct { balance: new_s.balance.to::<u128>(), nonce: new_s.nonce });
        if d.from != to {
            accts.insert(to, Acct { balance: new_r.balance.to::<u128>(), nonce: new_r.nonce });
        }
        // FORTYX keeps base fee + tip in fee_pool (no burn): fee_pool += burned + tip.
        fee_pool += charged;
        receipts.push(json!({
            "status": "success",
            "hash": format!("0x{}", revm::primitives::hex::encode(d.hash)),
            "from": hexaddr(&d.from), "to": hexaddr(&to),
            "value": value as u64, "nonce": d.nonce.to::<u64>(),
            "gas_used": gas_used,
            "effective_gas_price": (charged / gas_used as u128) as u64,
            "fee": charged as u64,
        }));
    }
    let mut out_accts = Map::new();
    for (a, acc) in &accts {
        out_accts.insert(hexaddr(a), json!({"balance": acc.balance as u64, "nonce": acc.nonce}));
    }
    Ok(json!({"engine":"revm-43.0.3","spec":"Cancun","receipts":receipts,
              "accounts":out_accts,"fee_pool":fee_pool as u64}))
}

fn main() {
    let mut buf = String::new();
    if std::io::stdin().read_to_string(&mut buf).is_err() { std::process::exit(2); }
    let req: Value = match serde_json::from_str(&buf) { Ok(v) => v, Err(_) => std::process::exit(2) };
    match run(&req) {
        Ok(v) => println!("{v}"),
        Err(e) => { eprintln!("{e}"); std::process::exit(1); }
    }
}
