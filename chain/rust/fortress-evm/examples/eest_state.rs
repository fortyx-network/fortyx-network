//! Reference-vector differential: runs ethereum/execution-spec-tests
//! (EEST) *state tests* for the Cancun fork through `fortress_evm::transact`
//! — the exact function the FORTYX consensus apply uses — and compares the
//! resulting post-state (balance, nonce, code, storage of every account)
//! with the reference `post.Cancun[i].state`, and expected exceptions with
//! `Invalid` results.
//!
//!   cargo run --release --example eest_state -- <fixtures/state_tests dir> [--json out.json]
//!
//! Skipped (counted and reported, never silently passed):
//!   * blob (type-3) transactions and set-code (type-4) — not in FORTYX's
//!     accepted tx types;
//!   * env with currentExcessBlobGas != 0 — FORTYX fixes excess blob gas 0.
use fortress_evm::{transact, AccountView, BlockContext, ExecError, StateSource, TxRequest, Address, B256, U256, keccak256};
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, PartialEq, Default)]
struct Acc {
    balance: U256,
    nonce: u64,
    code: Vec<u8>,
    storage: BTreeMap<U256, U256>,
}

struct Mem(BTreeMap<Address, Acc>);

impl StateSource for Mem {
    fn account(&self, a: &Address) -> Result<Option<AccountView>, String> {
        Ok(self.0.get(a).filter(|x| !(x.balance.is_zero() && x.nonce == 0 && x.code.is_empty())).map(|x| AccountView {
            balance: x.balance,
            nonce: x.nonce,
            code_hash: if x.code.is_empty() { fortress_evm::KECCAK_EMPTY } else { keccak256(&x.code) },
            code: x.code.clone(),
        }))
    }
    fn storage(&self, a: &Address, s: &U256) -> Result<U256, String> {
        Ok(self.0.get(a).and_then(|x| x.storage.get(s)).copied().unwrap_or_default())
    }
    fn block_hash(&self, n: u64) -> B256 {
        // EEST state tests: BLOCKHASH(n) = keccak256(decimal string of n)
        keccak256(n.to_string().as_bytes())
    }
}

fn u(v: &Value) -> U256 {
    let s = v.as_str().unwrap_or("0x0");
    let t = s.strip_prefix("0x").unwrap_or(s);
    if t.is_empty() { U256::ZERO } else { U256::from_str_radix(t, 16).unwrap_or_default() }
}
fn u64v(v: &Value) -> u64 { u(v).saturating_to::<u64>() }
fn bytes(v: &Value) -> Vec<u8> {
    let s = v.as_str().unwrap_or("0x");
    hex::decode(s.strip_prefix("0x").unwrap_or(s)).unwrap_or_default()
}
fn addr(s: &str) -> Address {
    Address::from_slice(&hex::decode(s.strip_prefix("0x").unwrap_or(s)).unwrap())
}

fn alloc(v: &Value) -> BTreeMap<Address, Acc> {
    let mut m = BTreeMap::new();
    for (k, a) in v.as_object().unwrap() {
        let mut storage = BTreeMap::new();
        for (sk, sv) in a["storage"].as_object().cloned().unwrap_or_default() {
            let val = u(&sv);
            if !val.is_zero() {
                storage.insert(u(&Value::String(sk)), val);
            }
        }
        m.insert(addr(k), Acc { balance: u(&a["balance"]), nonce: u64v(&a["nonce"]), code: bytes(&a["code"]), storage });
    }
    m
}

fn prune(m: &mut BTreeMap<Address, Acc>) {
    m.retain(|_, a| !(a.balance.is_zero() && a.nonce == 0 && a.code.is_empty() && a.storage.is_empty()));
}

#[derive(Default, Debug)]
struct Tally {
    pass: usize,
    fail: usize,
    skip_blob_or_setcode: usize,
    skip_excess_blob: usize,
    failures: Vec<String>,
}

fn run_file(path: &Path, t: &mut Tally) {
    let text = match std::fs::read_to_string(path) { Ok(t) => t, Err(_) => return };
    let v: Value = match serde_json::from_str(&text) { Ok(v) => v, Err(_) => return };
    for (name, test) in v.as_object().into_iter().flatten() {
        let posts = match test["post"].get("Cancun").and_then(|p| p.as_array()) { Some(p) => p, None => continue };
        let tx = &test["transaction"];
        let env = &test["env"];
        if tx.get("blobVersionedHashes").is_some() || tx.get("authorizationList").is_some() {
            t.skip_blob_or_setcode += posts.len();
            continue;
        }
        if env.get("currentExcessBlobGas").map(|x| !u(x).is_zero()).unwrap_or(false) {
            t.skip_excess_blob += posts.len();
            continue;
        }
        let ctx = BlockContext {
            chain_id: 1,
            number: u64v(&env["currentNumber"]),
            timestamp: u64v(&env["currentTimestamp"]),
            prevrandao: B256::from(u(env.get("currentRandom").unwrap_or(&env["currentDifficulty"])).to_be_bytes::<32>()),
            coinbase: addr(env["currentCoinbase"].as_str().unwrap()),
            gas_limit: u64v(&env["currentGasLimit"]),
            basefee: u64v(env.get("currentBaseFee").unwrap_or(&Value::String("0x0".into()))),
        };
        let pre = alloc(&test["pre"]);
        for (i, post) in posts.iter().enumerate() {
            let idx = &post["indexes"];
            let (di, gi, vi) = (idx["data"].as_u64().unwrap() as usize, idx["gas"].as_u64().unwrap() as usize, idx["value"].as_u64().unwrap() as usize);
            let is1559 = tx.get("maxFeePerGas").is_some();
            let al: Vec<(Address, Vec<B256>)> = tx
                .get("accessLists")
                .and_then(|l| l.get(di))
                .and_then(|l| l.as_array())
                .map(|l| l.iter().map(|e| (addr(e["address"].as_str().unwrap()),
                    e["storageKeys"].as_array().unwrap().iter().map(|k| B256::from(u(k).to_be_bytes::<32>())).collect())).collect())
                .unwrap_or_default();
            let has_al = tx.get("accessLists").and_then(|l| l.get(di)).map(|l| !l.is_null()).unwrap_or(false);
            let to = tx["to"].as_str().filter(|s| !s.is_empty()).map(addr);
            let req = TxRequest {
                tx_type: if is1559 { 2 } else if has_al { 1 } else { 0 },
                caller: addr(tx["sender"].as_str().unwrap()),
                to,
                value: u(&tx["value"][vi]),
                data: bytes(&tx["data"][di]).into(),
                nonce: u64v(&tx["nonce"]),
                gas_limit: u64v(&tx["gasLimit"][gi]),
                gas_price: u(if is1559 { &tx["maxFeePerGas"] } else { &tx["gasPrice"] }).saturating_to::<u128>(),
                priority_fee: if is1559 { Some(u(&tx["maxPriorityFeePerGas"]).saturating_to::<u128>()) } else { None },
                access_list: al,
                chain_id: if is1559 || has_al { Some(1) } else { None },
                disable_nonce_check: false,
            };
            let expect_exc = post.get("expectException").map(|e| !e.is_null()).unwrap_or(false);
            let label = format!("{}::{}[{}]", path.file_name().unwrap().to_string_lossy(), name, i);
            let mut state = pre.clone();
            let outcome = transact(&Mem(pre.clone()), &ctx, &req);
            let ok = match outcome {
                Err(ExecError::Invalid(_)) if expect_exc => true,
                Err(e) => {
                    t.failures.push(format!("{label}: unexpected error {e:?}"));
                    false
                }
                Ok(_) if expect_exc => {
                    t.failures.push(format!("{label}: expected exception, got success"));
                    false
                }
                Ok(o) => {
                    for (a, ch) in &o.changes {
                        if ch.destroyed {
                            state.remove(a);
                            continue;
                        }
                        let e = state.entry(*a).or_default();
                        if ch.created {
                            e.storage.clear();
                        }
                        e.balance = ch.balance;
                        e.nonce = ch.nonce;
                        e.code = ch.code.clone();
                        for (k, val) in &ch.storage {
                            if val.is_zero() { e.storage.remove(k); } else { e.storage.insert(*k, *val); }
                        }
                    }
                    let mut want = alloc(&post["state"]);
                    prune(&mut want);
                    prune(&mut state);
                    if want == state {
                        true
                    } else {
                        let mut diff = Vec::new();
                        for k in want.keys().chain(state.keys()).collect::<std::collections::BTreeSet<_>>() {
                            if want.get(k) != state.get(k) {
                                diff.push(format!("{k}: want {:?} got {:?}", want.get(k).map(|a| (a.balance, a.nonce, a.storage.len())), state.get(k).map(|a| (a.balance, a.nonce, a.storage.len()))));
                            }
                        }
                        t.failures.push(format!("{label}: post-state mismatch {}", diff.join("; ")));
                        false
                    }
                }
            };
            if ok { t.pass += 1 } else { t.fail += 1 }
        }
    }
}

fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
    if let Ok(rd) = std::fs::read_dir(dir) {
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() { walk(&p, out) } else if p.extension().map(|x| x == "json").unwrap_or(false) { out.push(p) }
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let dir = PathBuf::from(args.first().expect("fixtures dir"));
    let mut files = Vec::new();
    walk(&dir, &mut files);
    files.sort();
    let mut t = Tally::default();
    for f in &files {
        run_file(f, &mut t);
    }
    let summary = serde_json::json!({
        "suite": "ethereum/execution-spec-tests state_tests (fork Cancun)",
        "files": files.len(), "pass": t.pass, "fail": t.fail,
        "skipped_blob_or_setcode_tx": t.skip_blob_or_setcode,
        "skipped_nonzero_excess_blob_gas": t.skip_excess_blob,
        "first_failures": t.failures.iter().take(50).collect::<Vec<_>>(),
    });
    println!("{}", serde_json::to_string_pretty(&summary).unwrap());
    if let Some(i) = args.iter().position(|a| a == "--json") {
        std::fs::write(&args[i + 1], serde_json::to_string_pretty(&summary).unwrap()).unwrap();
    }
}
