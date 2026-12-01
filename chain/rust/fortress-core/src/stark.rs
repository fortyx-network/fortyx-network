//! ZK-STARK shielded pool — port of `fortress/stark_pool.py`.
//!
//! Proof verification is NOT reimplemented and NOT faked: exactly like
//! the Python original, verification shells out to the existing Rust
//! `stark_runner` binary (Winterfell verifier) with the same JSON
//! protocol as `fortress/stark_lab.py`. If the runner is missing or
//! fails, the operation is REJECTED (fail-closed), mirroring
//! StarkLabError → Reject in Python.

use crate::json::{digest, Json};
use crate::policy::MAX_AMOUNT;
use crate::rescue;
use crate::Reject;
use std::collections::BTreeMap;
use std::io::Write;
use std::process::{Command, Stdio};

pub const POOL_DEPTH: i128 = 20;
pub const ROOT_WINDOW: i128 = 100;
pub const MAX_NOTE_VALUE: i128 = (1i128 << 32) - 1;
pub const MIN_FEE: i128 = 1;

/// `stark_pool.pool_address()`.
pub fn pool_address() -> String {
    let mut obj = BTreeMap::new();
    obj.insert("fortyx".into(), Json::Str("stark-pool/v1".to_string()));
    format!("fort1{}", &digest(&Json::Object(obj))[..40])
}

/// `stark_pool.recipient_id`.
pub fn recipient_id(address: &str) -> Result<u64, Reject> {
    if !crate::forte::is_address(address) {
        return Err(Reject::new("invalid stark recipient address"));
    }
    let data = address.as_bytes();
    let mut elems = Vec::new();
    for chunk in data.chunks(7) {
        let mut buf = [0u8; 8];
        buf[..chunk.len()].copy_from_slice(chunk);
        elems.push(u64::from_le_bytes(buf));
    }
    Ok(rescue::hash_elements(&elems)[0])
}

/// `stark_pool.init_pool` (bootstrap step, not part of genesis).
pub fn init_pool(state: &mut Json, depth: i128, root_window: i128) -> Result<(), Reject> {
    if state.get("stark_pool").is_some() {
        return Err(Reject::new("stark pool already initialized"));
    }
    if !(1..=20).contains(&depth) {
        return Err(Reject::new("invalid stark pool depth"));
    }
    if root_window < 1 {
        return Err(Reject::new("invalid stark root window"));
    }
    let zeros = rescue::zero_roots(depth as usize);
    let empty_root = rescue::digest_hex(&zeros[depth as usize]);
    let mut pool = BTreeMap::new();
    pool.insert("depth".into(), Json::Int(depth));
    pool.insert("root_window".into(), Json::Int(root_window));
    pool.insert("leaf_count".into(), Json::Int(0));
    pool.insert("leaves".into(), Json::List(Vec::new()));
    pool.insert(
        "frontier".into(),
        Json::List(
            (0..depth as usize)
                .map(|level| Json::Str(rescue::digest_hex(&zeros[level])))
                .collect(),
        ),
    );
    pool.insert("root".into(), Json::Str(empty_root.clone()));
    pool.insert("roots".into(), Json::List(vec![Json::Str(empty_root)]));
    pool.insert("nullifiers".into(), Json::List(Vec::new()));
    pool.insert("total_in".into(), Json::Int(0));
    pool.insert("total_out".into(), Json::Int(0));
    pool.insert("fees".into(), Json::Int(0));
    if let Some(map) = state.as_map_mut() {
        map.insert("stark_pool".into(), Json::Object(pool));
    }
    if let Some(balances) = state.get_mut("balances").and_then(|v| v.as_map_mut()) {
        balances
            .entry(pool_address())
            .or_insert(Json::Int(0));
    }
    Ok(())
}

struct PublicInputs {
    root: rescue::Digest,
    nullifier: rescue::Digest,
    out_commitment: rescue::Digest,
    fee: i128,
    payout: i128,
    recipient: i128,
    depth: i128,
}

pub(crate) fn parse_decimal(value: &Json, name: &str) -> Result<i128, Reject> {
    let text = value
        .as_str()
        .filter(|t| !t.is_empty() && t.bytes().all(|b| b.is_ascii_digit()))
        .ok_or_else(|| Reject::new(format!("malformed stark public inputs ({name})")))?;
    text.parse::<i128>()
        .map_err(|_| Reject::new(format!("malformed stark public inputs ({name})")))
}

pub(crate) fn parse_pi_digest(value: &Json, name: &str) -> Result<rescue::Digest, Reject> {
    let items = value
        .as_list()
        .filter(|l| l.len() == 4)
        .ok_or_else(|| Reject::new(format!("malformed stark public inputs ({name})")))?;
    let mut out = [0u64; 4];
    for (i, item) in items.iter().enumerate() {
        let v = parse_decimal(item, name)?;
        if v < 0 || v >= rescue::MODULUS as i128 {
            return Err(Reject::new(format!(
                "malformed stark public inputs ({name} out of field)"
            )));
        }
        out[i] = v as u64;
    }
    Ok(out)
}

/// `stark_pool.parse_public_inputs` (strict).
fn parse_public_inputs(public_inputs: &Json) -> Result<PublicInputs, Reject> {
    let err = |msg: &str| Reject::new(msg.to_string());
    if !public_inputs.key_set_eq(&[
        "root",
        "nullifier",
        "out_commitment",
        "fee",
        "payout",
        "recipient",
        "depth",
    ]) {
        return Err(err("malformed stark public inputs"));
    }
    let depth = public_inputs
        .get("depth")
        .and_then(|v| v.as_int())
        .ok_or_else(|| err("malformed stark public inputs (depth)"))?;
    if !(1..=20).contains(&depth) {
        return Err(err("malformed stark public inputs (depth)"));
    }
    let fee = parse_decimal(public_inputs.get("fee").unwrap(), "fee")?;
    let payout = parse_decimal(public_inputs.get("payout").unwrap(), "payout")?;
    let recipient = parse_decimal(public_inputs.get("recipient").unwrap(), "recipient")?;
    if fee > MAX_NOTE_VALUE || payout > MAX_NOTE_VALUE || recipient >= rescue::MODULUS as i128 {
        return Err(err("malformed stark public inputs (scalar range)"));
    }
    Ok(PublicInputs {
        root: parse_pi_digest(public_inputs.get("root").unwrap(), "root")?,
        nullifier: parse_pi_digest(public_inputs.get("nullifier").unwrap(), "nullifier")?,
        out_commitment: parse_pi_digest(
            public_inputs.get("out_commitment").unwrap(),
            "out_commitment",
        )?,
        fee,
        payout,
        recipient,
        depth,
    })
}

fn find_runner() -> std::path::PathBuf {
    if let Ok(path) = std::env::var("FORTYX_STARK_RUNNER") {
        return std::path::PathBuf::from(path);
    }
    // Mirror stark_lab.find_runner's candidates relative to the repo root
    // (located by walking up from the current executable), then the CWD.
    let mut candidates = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        let mut dir = exe.as_path();
        for _ in 0..8 {
            if let Some(parent) = dir.parent() {
                candidates.push(
                    parent
                        .join("rust/fortress-stark/target/release/stark_runner"),
                );
                dir = parent;
            }
        }
    }
    candidates.push(std::path::PathBuf::from(
        "rust/fortress-stark/target/release/stark_runner",
    ));
    candidates.push(std::path::PathBuf::from(
        "rust/target-build/release/stark_runner",
    ));
    for candidate in &candidates {
        if candidate.is_file() {
            return candidate.clone();
        }
    }
    candidates.into_iter().next().unwrap()
}

/// `stark_lab.verify_proof` via the same subprocess protocol.
/// Err means the bridge itself failed (callers fail closed).
fn verify_proof(proof_hex: &str, public_inputs: &Json) -> Result<bool, String> {
    let runner = find_runner();
    if !runner.is_file() {
        return Err(format!(
            "stark_runner binary not built (looked at {})",
            runner.display()
        ));
    }
    let mut request = BTreeMap::new();
    request.insert("op".into(), Json::Str("verify".to_string()));
    request.insert("proof_hex".into(), Json::Str(proof_hex.to_string()));
    request.insert("public_inputs".into(), public_inputs.clone());
    let request_serde = Json::Object(request)
        .to_serde()
        .map_err(|e| e.to_string())?;
    let input = serde_json::to_vec(&request_serde).map_err(|e| e.to_string())?;
    let mut child = Command::new(&runner)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("stark_runner spawn failed: {e}"))?;
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(&input)
        .map_err(|e| format!("stark_runner write failed: {e}"))?;
    let output = child
        .wait_with_output()
        .map_err(|e| format!("stark_runner wait failed: {e}"))?;
    if output.stdout.len() > 8_000_000 {
        return Err("stark_runner response too large".to_string());
    }
    if !output.status.success() {
        return Err(format!(
            "stark_runner failed ({}): {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    let parsed: serde_json::Value =
        serde_json::from_slice(&output.stdout).map_err(|e| format!("stark_runner bad response: {e}"))?;
    Ok(parsed.get("valid").and_then(|v| v.as_bool()).unwrap_or(false))
}

fn verify_or_reject(proof_hex: &Json, public_inputs: &Json) -> Result<(), Reject> {
    let proof = proof_hex.as_str().unwrap_or("");
    if proof.is_empty()
        || proof.len() % 2 == 1
        || proof.len() > 1_000_000
        || !proof.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return Err(Reject::new("malformed stark proof"));
    }
    match verify_proof(proof, public_inputs) {
        Ok(true) => Ok(()),
        Ok(false) => Err(Reject::new("invalid stark proof")),
        Err(exc) => Err(Reject::new(format!(
            "stark verifier unavailable, rejecting (fail-closed): {exc}"
        ))),
    }
}

fn pool_mut<'a>(state: &'a mut Json) -> Result<&'a mut BTreeMap<String, Json>, Reject> {
    state
        .get_mut("stark_pool")
        .and_then(|p| p.as_map_mut())
        .ok_or_else(|| Reject::new("stark pool not initialized"))
}

fn pool_ref<'a>(state: &'a Json) -> Result<&'a BTreeMap<String, Json>, Reject> {
    state
        .get("stark_pool")
        .and_then(|p| p.as_map())
        .ok_or_else(|| Reject::new("stark pool not initialized"))
}

pub(crate) fn pool_int(pool: &BTreeMap<String, Json>, field: &str) -> i128 {
    pool.get(field).and_then(|v| v.as_int()).unwrap_or(0)
}

/// `stark_pool._insert` — incremental frontier Merkle insertion.
pub(crate) fn insert_leaf(pool: &mut BTreeMap<String, Json>, leaf: rescue::Digest) -> Result<i128, Reject> {
    let depth = pool_int(pool, "depth");
    let leaf_count = pool_int(pool, "leaf_count");
    if leaf_count >= (1i128 << depth) {
        return Err(Reject::new("stark pool tree is full"));
    }
    let zeros = rescue::zero_roots(depth as usize);
    let mut frontier: Vec<rescue::Digest> = pool["frontier"]
        .as_list()
        .cloned()
        .unwrap_or_default()
        .iter()
        .map(|h| rescue::digest_from_hex(h.as_str().unwrap_or("")))
        .collect::<Result<_, _>>()?;
    let index = leaf_count;
    let mut node = leaf;
    for level in 0..depth as usize {
        if (index >> level) & 1 == 0 {
            frontier[level] = node;
            node = rescue::merge(&node, &zeros[level]);
        } else {
            node = rescue::merge(&frontier[level], &node);
        }
    }
    pool.insert(
        "frontier".into(),
        Json::List(frontier.iter().map(|d| Json::Str(rescue::digest_hex(d))).collect()),
    );
    if let Some(leaves) = pool.get_mut("leaves").and_then(|v| v.as_list_mut()) {
        leaves.push(Json::Str(rescue::digest_hex(&leaf)));
    }
    pool.insert("leaf_count".into(), Json::Int(index + 1));
    pool.insert("root".into(), Json::Str(rescue::digest_hex(&node)));
    let window = pool_int(pool, "root_window");
    if let Some(roots) = pool.get_mut("roots").and_then(|v| v.as_list_mut()) {
        roots.push(Json::Str(rescue::digest_hex(&node)));
        let excess = roots.len().saturating_sub(window as usize);
        if excess > 0 {
            roots.drain(..excess);
        }
    }
    Ok(index)
}

fn check_root_and_nullifier(
    pool: &BTreeMap<String, Json>,
    pi: &PublicInputs,
) -> Result<(), Reject> {
    let roots = pool["roots"].as_list().cloned().unwrap_or_default();
    if !roots
        .iter()
        .any(|r| r.as_str() == Some(rescue::digest_hex(&pi.root).as_str()))
    {
        return Err(Reject::new("unknown or stale stark root"));
    }
    let nullifiers = pool["nullifiers"].as_list().cloned().unwrap_or_default();
    if nullifiers
        .iter()
        .any(|n| n.as_str() == Some(rescue::digest_hex(&pi.nullifier).as_str()))
    {
        return Err(Reject::new("stark nullifier already spent"));
    }
    Ok(())
}

pub(crate) fn balance_of(state: &Json, account: &str) -> i128 {
    state
        .get("balances")
        .and_then(|b| b.get(account))
        .and_then(|v| v.as_int())
        .unwrap_or(0)
}

pub(crate) fn set_balance(state: &mut Json, account: &str, value: i128) {
    if let Some(map) = state.get_mut("balances").and_then(|v| v.as_map_mut()) {
        map.insert(account.to_string(), Json::Int(value));
    }
}

fn assert_invariant(state: &Json, pool: &BTreeMap<String, Json>) -> Result<(), Reject> {
    let expected = pool_int(pool, "total_in") - pool_int(pool, "total_out") - pool_int(pool, "fees");
    if balance_of(state, &pool_address()) != expected {
        return Err(Reject::new("stark pool accounting invariant violated"));
    }
    Ok(())
}

fn apply_deposit(
    state: &mut Json,
    from_account: &str,
    amount: i128,
    commitment: rescue::Digest,
) -> Result<i128, Reject> {
    {
        let pool = pool_ref(state)?;
        if !(1..=MAX_NOTE_VALUE).contains(&amount) {
            return Err(Reject::new("stark deposit amount out of note range"));
        }
        let depth = pool_int(pool, "depth");
        if pool_int(pool, "leaf_count") >= (1i128 << depth) {
            return Err(Reject::new("stark pool tree is full"));
        }
    }
    if balance_of(state, from_account) < amount {
        return Err(Reject::new("insufficient balance for stark deposit"));
    }
    let pool_addr = pool_address();
    set_balance(state, from_account, balance_of(state, from_account) - amount);
    set_balance(state, &pool_addr, balance_of(state, &pool_addr) + amount);
    let index = {
        let pool = pool_mut(state)?;
        let total_in = pool_int(pool, "total_in");
        pool.insert("total_in".into(), Json::Int(total_in + amount));
        insert_leaf(pool, commitment)?
    };
    let pool = pool_ref(state)?.clone();
    assert_invariant(state, &pool)?;
    Ok(index)
}

fn apply_spend(state: &mut Json, proof_hex: &Json, public_inputs: &Json) -> Result<(), Reject> {
    let pi = parse_public_inputs(public_inputs)?;
    {
        let pool = pool_ref(state)?;
        if pi.depth != pool_int(pool, "depth") {
            return Err(Reject::new("stark depth mismatch"));
        }
        if pi.payout != 0 || pi.recipient != 0 {
            return Err(Reject::new("stark spend must not carry a payout or recipient"));
        }
        check_root_and_nullifier(pool, &pi)?;
        let depth = pool_int(pool, "depth");
        if pool_int(pool, "leaf_count") >= (1i128 << depth) {
            return Err(Reject::new("stark pool tree is full"));
        }
    }
    let pool_addr = pool_address();
    if balance_of(state, &pool_addr) < pi.fee {
        return Err(Reject::new("stark pool balance underflow"));
    }
    verify_or_reject(proof_hex, public_inputs)?;
    {
        let pool = pool_mut(state)?;
        if let Some(list) = pool.get_mut("nullifiers").and_then(|v| v.as_list_mut()) {
            list.push(Json::Str(rescue::digest_hex(&pi.nullifier)));
        }
        insert_leaf(pool, pi.out_commitment)?;
        let fees = pool_int(pool, "fees");
        pool.insert("fees".into(), Json::Int(fees + pi.fee));
    }
    set_balance(state, &pool_addr, balance_of(state, &pool_addr) - pi.fee);
    let fee_pool = state.get("fee_pool").and_then(|v| v.as_int()).unwrap_or(0);
    if let Some(map) = state.as_map_mut() {
        map.insert("fee_pool".into(), Json::Int(fee_pool + pi.fee));
    }
    let pool = pool_ref(state)?.clone();
    assert_invariant(state, &pool)?;
    Ok(())
}

fn apply_withdraw(
    state: &mut Json,
    proof_hex: &Json,
    public_inputs: &Json,
    recipient_account: &str,
) -> Result<(), Reject> {
    if !crate::forte::is_address(recipient_account) {
        return Err(Reject::new("invalid stark recipient address"));
    }
    let pi = parse_public_inputs(public_inputs)?;
    {
        let pool = pool_ref(state)?;
        if pi.depth != pool_int(pool, "depth") {
            return Err(Reject::new("stark depth mismatch"));
        }
        if pi.payout < 1 {
            return Err(Reject::new("stark withdraw requires a public payout"));
        }
        if pi.recipient != recipient_id(recipient_account)? as i128 {
            return Err(Reject::new("stark recipient binding mismatch"));
        }
        check_root_and_nullifier(pool, &pi)?;
        let depth = pool_int(pool, "depth");
        if pool_int(pool, "leaf_count") >= (1i128 << depth) {
            return Err(Reject::new("stark pool tree is full"));
        }
    }
    let pool_addr = pool_address();
    if balance_of(state, &pool_addr) < pi.payout + pi.fee {
        return Err(Reject::new("stark pool balance underflow"));
    }
    if balance_of(state, recipient_account) > MAX_AMOUNT - pi.payout {
        return Err(Reject::new("stark payout balance overflow"));
    }
    verify_or_reject(proof_hex, public_inputs)?;
    {
        let pool = pool_mut(state)?;
        if let Some(list) = pool.get_mut("nullifiers").and_then(|v| v.as_list_mut()) {
            list.push(Json::Str(rescue::digest_hex(&pi.nullifier)));
        }
        insert_leaf(pool, pi.out_commitment)?;
        let total_out = pool_int(pool, "total_out");
        pool.insert("total_out".into(), Json::Int(total_out + pi.payout));
        let fees = pool_int(pool, "fees");
        pool.insert("fees".into(), Json::Int(fees + pi.fee));
    }
    set_balance(
        state,
        &pool_addr,
        balance_of(state, &pool_addr) - pi.payout - pi.fee,
    );
    set_balance(
        state,
        recipient_account,
        balance_of(state, recipient_account) + pi.payout,
    );
    let fee_pool = state.get("fee_pool").and_then(|v| v.as_int()).unwrap_or(0);
    if let Some(map) = state.as_map_mut() {
        map.insert("fee_pool".into(), Json::Int(fee_pool + pi.fee));
    }
    let pool = pool_ref(state)?.clone();
    assert_invariant(state, &pool)?;
    Ok(())
}

/// `stark_pool.apply_stark` — draft-swap atomic like the Python original.
pub fn apply_stark(
    state: &mut Json,
    tx: &Json,
    genesis_hash: Option<&str>,
) -> Result<(), Reject> {
    let _ = genesis_hash;
    let err = |msg: &str| Reject::new(msg.to_string());
    let registry_empty = state
        .get("registry")
        .and_then(|r| r.as_map())
        .map(|m| m.is_empty())
        .unwrap_or(true);
    if registry_empty {
        return Err(err("stark pool requires a fresh FYX genesis (validator registry)"));
    }
    if state.get("stark_pool").is_none() {
        return Err(err("stark pool not initialized"));
    }
    let sender = tx.get("sender").and_then(|v| v.as_str()).unwrap_or("");
    if tx.get("recipient").and_then(|v| v.as_str()) != Some(sender)
        || tx.get("policy").and_then(|p| p.as_map()).is_none()
    {
        return Err(err("stark transactions require signed self-recipient and policy object"));
    }
    let kind = tx.get("kind").and_then(|v| v.as_str()).unwrap_or("");
    let amount = tx
        .get("amount")
        .and_then(|v| v.as_int())
        .ok_or_else(|| err("invalid stark amount"))?;
    if !(0..=MAX_AMOUNT).contains(&amount) {
        return Err(err("invalid stark amount"));
    }
    let balance = balance_of(state, sender);
    let fee_pool = state.get("fee_pool").and_then(|v| v.as_int()).unwrap_or(0);
    if balance < MIN_FEE || fee_pool >= MAX_AMOUNT {
        return Err(err("insufficient stark fee balance"));
    }
    let policy = tx.get("policy").unwrap().clone();
    let mut draft = state.clone();
    match kind {
        "stark_deposit" => {
            if !policy.key_set_eq(&["commitment"]) {
                return Err(err("stark_deposit requires exactly a commitment policy"));
            }
            let commitment_text = policy
                .get("commitment")
                .and_then(|v| v.as_str())
                .ok_or_else(|| err("malformed stark digest"))?;
            let commitment = rescue::digest_from_hex(commitment_text)?;
            if amount <= 0 || balance < amount + MIN_FEE {
                return Err(err("invalid stark deposit amount or insufficient balance"));
            }
            apply_deposit(&mut draft, sender, amount, commitment)?;
        }
        "stark_spend" => {
            if !policy.key_set_eq(&["proof", "public_inputs"]) {
                return Err(err("stark_spend requires proof and public_inputs policy"));
            }
            if amount != 0 {
                return Err(err("stark_spend amount must be zero"));
            }
            apply_spend(
                &mut draft,
                policy.get("proof").unwrap_or(&Json::Null),
                policy.get("public_inputs").unwrap_or(&Json::Null),
            )?;
        }
        "stark_withdraw" => {
            if !policy.key_set_eq(&["proof", "public_inputs", "recipient"]) {
                return Err(err(
                    "stark_withdraw requires proof, public_inputs and recipient policy",
                ));
            }
            if amount != 0 {
                return Err(err("stark_withdraw amount must be zero"));
            }
            let recipient = policy
                .get("recipient")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            apply_withdraw(
                &mut draft,
                policy.get("proof").unwrap_or(&Json::Null),
                policy.get("public_inputs").unwrap_or(&Json::Null),
                recipient,
            )?;
        }
        _ => return Err(err("unknown stark operation")),
    }
    let sender_balance = balance_of(&draft, sender);
    set_balance(&mut draft, sender, sender_balance - MIN_FEE);
    let draft_fee_pool = draft.get("fee_pool").and_then(|v| v.as_int()).unwrap_or(0);
    if let Some(map) = draft.as_map_mut() {
        map.insert("fee_pool".into(), Json::Int(draft_fee_pool + MIN_FEE));
    }
    if draft.get("fee_pool").and_then(|v| v.as_int()).unwrap_or(0) > MAX_AMOUNT {
        return Err(err("stark fee pool overflow"));
    }
    let nonce = tx.get("nonce").cloned().unwrap_or(Json::Null);
    if let Some(map) = draft.get_mut("nonces").and_then(|v| v.as_map_mut()) {
        map.insert(sender.to_string(), nonce);
    }
    *state = draft;
    Ok(())
}
