//! ZK-STARK shielded pool **v2** — port of `fortress/stark_pool_v2.py`.
//!
//! 1-in / 2-out spends with hidden transfer amounts (see the Python
//! module and docs/STARK_POOL_V2_20261118.md). The pool state handling
//! mirrors the Python original exactly (it shares the v1 tree code,
//! here `crate::stark`'s insertion routine, just as the Python v2
//! module imports `_insert` from `stark_pool`).
//!
//! Proof verification differs from v1 BY DESIGN: v1 shells out to the
//! `stark_runner` binary (mirroring `stark_lab.py`); v2 verifies
//! IN-PROCESS through the `fortress-stark` crate's v2 verifier
//! (`fortress_stark::prover_v2::verify_spend_v2`, the same Winterfell
//! verifier the runner's `verify_v2` op calls, with the same
//! AcceptableOptions). There is no dependency cycle: fortress-stark
//! depends only on winterfell/winter-utils/serde_json. The Python
//! side's "verifier unavailable" failure mode has no in-process
//! analogue — the verifier is linked in, and every error or panic in
//! deserialization/verification rejects the operation (fail-closed),
//! exactly as the runner maps those failures to `valid: false`.

use crate::json::{digest, Json};
use crate::policy::MAX_AMOUNT;
use crate::rescue;
use crate::stark::{
    balance_of, insert_leaf, parse_decimal, parse_pi_digest, pool_int, set_balance,
};
use crate::Reject;
use std::collections::BTreeMap;

pub const POOL_DEPTH: i128 = 20;
pub const ROOT_WINDOW: i128 = 100;
/// `stark_pool_v2.MAX_NOTE_VALUE_V2` = rescue.MODULUS - 1.
pub const MAX_NOTE_VALUE_V2: i128 = rescue::MODULUS as i128 - 1;
pub const MIN_FEE: i128 = 1;
pub const MODE_TRANSFER: i128 = 1;
pub const MODE_WITHDRAW: i128 = 2;

const ZERO_DIGEST: rescue::Digest = [0, 0, 0, 0];

/// `stark_pool_v2.pool_v2_address()`.
pub fn pool_v2_address() -> String {
    let mut obj = BTreeMap::new();
    obj.insert("fortyx".into(), Json::Str("stark-pool/v2".to_string()));
    format!("fort1{}", &digest(&Json::Object(obj))[..40])
}

/// `stark_pool_v2.init_pool_v2` (bootstrap; FYX genesis construction
/// calls it — see `core::make_genesis`).
pub fn init_pool_v2(state: &mut Json, depth: i128, root_window: i128) -> Result<(), Reject> {
    if state.get("stark_pool_v2").is_some() {
        return Err(Reject::new("stark pool v2 already initialized"));
    }
    if !(1..=20).contains(&depth) {
        return Err(Reject::new("invalid stark pool v2 depth"));
    }
    if root_window < 1 {
        return Err(Reject::new("invalid stark pool v2 root window"));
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
    if let Some(map) = state.as_map_mut() {
        map.insert("stark_pool_v2".into(), Json::Object(pool));
    }
    if let Some(balances) = state.get_mut("balances").and_then(|v| v.as_map_mut()) {
        balances.entry(pool_v2_address()).or_insert(Json::Int(0));
    }
    Ok(())
}

struct PublicInputsV2 {
    mode: i128,
    root: rescue::Digest,
    nullifier: rescue::Digest,
    out_amount: i128,
    aux1: rescue::Digest,
    aux2: rescue::Digest,
    recipient: i128,
    depth: i128,
}

/// `stark_pool_v2.parse_public_inputs_v2` (strict). The key-set, mode,
/// depth and scalar-range messages are v2's own; the nested decimal /
/// digest parsing reuses the v1 helpers (and their messages), exactly
/// as the Python module imports `_parse_decimal` / `_parse_pi_digest`
/// from `stark_pool`.
fn parse_public_inputs_v2(public_inputs: &Json) -> Result<PublicInputsV2, Reject> {
    let err = |msg: &str| Reject::new(msg.to_string());
    if !public_inputs.key_set_eq(&[
        "mode",
        "root",
        "nullifier",
        "out_amount",
        "aux1",
        "aux2",
        "recipient",
        "depth",
    ]) {
        return Err(err("malformed stark v2 public inputs"));
    }
    let mode = public_inputs
        .get("mode")
        .and_then(|v| v.as_int())
        .filter(|m| *m == MODE_TRANSFER || *m == MODE_WITHDRAW)
        .ok_or_else(|| err("malformed stark v2 public inputs (mode)"))?;
    let depth = public_inputs
        .get("depth")
        .and_then(|v| v.as_int())
        .filter(|d| (1..=20).contains(d))
        .ok_or_else(|| err("malformed stark v2 public inputs (depth)"))?;
    let out_amount = parse_decimal(public_inputs.get("out_amount").unwrap(), "out_amount")?;
    let recipient = parse_decimal(public_inputs.get("recipient").unwrap(), "recipient")?;
    if out_amount > MAX_NOTE_VALUE_V2 || recipient >= rescue::MODULUS as i128 {
        return Err(err("malformed stark v2 public inputs (scalar range)"));
    }
    Ok(PublicInputsV2 {
        mode,
        root: parse_pi_digest(public_inputs.get("root").unwrap(), "root")?,
        nullifier: parse_pi_digest(public_inputs.get("nullifier").unwrap(), "nullifier")?,
        out_amount,
        aux1: parse_pi_digest(public_inputs.get("aux1").unwrap(), "aux1")?,
        aux2: parse_pi_digest(public_inputs.get("aux2").unwrap(), "aux2")?,
        recipient,
        depth,
    })
}

/// In-process v2 verification through the fortress-stark crate (the
/// runner's `verify_v2` op, minus the subprocess): hex-shape checks
/// mirror `stark_pool_v2._verify_or_reject_v2`; proof deserialization
/// and verification are panic-guarded like the runner's
/// `catch_unwind`, and any failure is an invalid proof.
fn verify_or_reject_v2(proof_hex: &Json, pi: &PublicInputsV2) -> Result<(), Reject> {
    let proof = proof_hex.as_str().unwrap_or("");
    if proof.is_empty()
        || proof.len() % 2 == 1
        || proof.len() > 1_000_000
        || !proof.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return Err(Reject::new("malformed stark v2 proof"));
    }
    use winterfell::math::fields::f64::BaseElement;
    let to_digest = |d: &rescue::Digest| -> [BaseElement; 4] {
        [
            BaseElement::new(d[0]),
            BaseElement::new(d[1]),
            BaseElement::new(d[2]),
            BaseElement::new(d[3]),
        ]
    };
    let pub_inputs = fortress_stark::note_v2::PoolV2PublicInputs {
        mode: BaseElement::new(pi.mode as u64),
        root: to_digest(&pi.root),
        nullifier: to_digest(&pi.nullifier),
        out_amount: BaseElement::new(pi.out_amount as u64),
        aux1: to_digest(&pi.aux1),
        aux2: to_digest(&pi.aux2),
        recipient: BaseElement::new(pi.recipient as u64),
        depth: BaseElement::new(pi.depth as u64),
    };
    let proof_bytes = hex::decode(proof).unwrap_or_default();
    let result = std::panic::catch_unwind(move || {
        use winter_utils::{Deserializable, SliceReader};
        let proof = winterfell::Proof::read_from(&mut SliceReader::new(&proof_bytes))
            .map_err(|e| format!("proof deserialization failed: {e:?}"))?;
        fortress_stark::prover_v2::verify_spend_v2(proof, pub_inputs)
    });
    match result {
        Ok(Ok(())) => Ok(()),
        _ => Err(Reject::new("invalid stark v2 proof")),
    }
}

fn pool_v2_mut<'a>(state: &'a mut Json) -> Result<&'a mut BTreeMap<String, Json>, Reject> {
    state
        .get_mut("stark_pool_v2")
        .and_then(|p| p.as_map_mut())
        .ok_or_else(|| Reject::new("stark pool v2 not initialized"))
}

fn pool_v2_ref<'a>(state: &'a Json) -> Result<&'a BTreeMap<String, Json>, Reject> {
    state
        .get("stark_pool_v2")
        .and_then(|p| p.as_map())
        .ok_or_else(|| Reject::new("stark pool v2 not initialized"))
}

fn check_root_and_nullifier_v2(
    pool: &BTreeMap<String, Json>,
    pi: &PublicInputsV2,
) -> Result<(), Reject> {
    let roots = pool["roots"].as_list().cloned().unwrap_or_default();
    if !roots
        .iter()
        .any(|r| r.as_str() == Some(rescue::digest_hex(&pi.root).as_str()))
    {
        return Err(Reject::new("unknown or stale stark v2 root"));
    }
    let nullifiers = pool["nullifiers"].as_list().cloned().unwrap_or_default();
    if nullifiers
        .iter()
        .any(|n| n.as_str() == Some(rescue::digest_hex(&pi.nullifier).as_str()))
    {
        return Err(Reject::new("stark v2 nullifier already spent"));
    }
    Ok(())
}

fn assert_invariant_v2(state: &Json, pool: &BTreeMap<String, Json>) -> Result<(), Reject> {
    let expected = pool_int(pool, "total_in") - pool_int(pool, "total_out");
    if balance_of(state, &pool_v2_address()) != expected {
        return Err(Reject::new("stark pool v2 accounting invariant violated"));
    }
    Ok(())
}

fn apply_deposit_v2(
    state: &mut Json,
    from_account: &str,
    amount: i128,
    commitment: rescue::Digest,
) -> Result<i128, Reject> {
    {
        let pool = pool_v2_ref(state)?;
        if !(1..=MAX_NOTE_VALUE_V2).contains(&amount) {
            return Err(Reject::new("stark v2 deposit amount out of note range"));
        }
        let depth = pool_int(pool, "depth");
        if pool_int(pool, "leaf_count") >= (1i128 << depth) {
            return Err(Reject::new("stark pool v2 tree is full"));
        }
    }
    if balance_of(state, from_account) < amount {
        return Err(Reject::new("insufficient balance for stark v2 deposit"));
    }
    let pool_addr = pool_v2_address();
    set_balance(state, from_account, balance_of(state, from_account) - amount);
    set_balance(state, &pool_addr, balance_of(state, &pool_addr) + amount);
    let index = {
        let pool = pool_v2_mut(state)?;
        let total_in = pool_int(pool, "total_in");
        pool.insert("total_in".into(), Json::Int(total_in + amount));
        insert_leaf(pool, commitment)?
    };
    let pool = pool_v2_ref(state)?.clone();
    assert_invariant_v2(state, &pool)?;
    Ok(index)
}

fn apply_transfer_v2(state: &mut Json, proof_hex: &Json, public_inputs: &Json) -> Result<(), Reject> {
    let pi = parse_public_inputs_v2(public_inputs)?;
    {
        let pool = pool_v2_ref(state)?;
        if pi.depth != pool_int(pool, "depth") {
            return Err(Reject::new("stark v2 depth mismatch"));
        }
        if pi.mode != MODE_TRANSFER {
            return Err(Reject::new("stark v2 transfer requires a transfer-mode proof"));
        }
        if pi.out_amount != 0 || pi.recipient != 0 {
            return Err(Reject::new(
                "stark v2 transfer must not carry an out amount or recipient",
            ));
        }
        check_root_and_nullifier_v2(pool, &pi)?;
        let depth = pool_int(pool, "depth");
        if pool_int(pool, "leaf_count") + 2 > (1i128 << depth) {
            return Err(Reject::new("stark pool v2 tree is full"));
        }
    }
    verify_or_reject_v2(proof_hex, &pi)?;
    {
        let pool = pool_v2_mut(state)?;
        if let Some(list) = pool.get_mut("nullifiers").and_then(|v| v.as_list_mut()) {
            list.push(Json::Str(rescue::digest_hex(&pi.nullifier)));
        }
        insert_leaf(pool, pi.aux1)?;
        insert_leaf(pool, pi.aux2)?;
    }
    let pool = pool_v2_ref(state)?.clone();
    assert_invariant_v2(state, &pool)?;
    Ok(())
}

fn apply_withdraw_v2(
    state: &mut Json,
    proof_hex: &Json,
    public_inputs: &Json,
    recipient_account: &str,
) -> Result<(), Reject> {
    if !crate::forte::is_address(recipient_account) {
        return Err(Reject::new("invalid stark v2 recipient address"));
    }
    let pi = parse_public_inputs_v2(public_inputs)?;
    let expected_id = crate::stark::recipient_id(recipient_account)?;
    {
        let pool = pool_v2_ref(state)?;
        if pi.depth != pool_int(pool, "depth") {
            return Err(Reject::new("stark v2 depth mismatch"));
        }
        if pi.mode != MODE_WITHDRAW {
            return Err(Reject::new("stark v2 withdraw requires a withdraw-mode proof"));
        }
        if pi.out_amount < 1 {
            return Err(Reject::new("stark v2 withdraw requires a public out amount"));
        }
        if pi.recipient != expected_id as i128 {
            return Err(Reject::new("stark v2 recipient binding mismatch"));
        }
        if pi.aux1 != [expected_id, 0, 0, 0] {
            return Err(Reject::new("stark v2 withdraw aux1 must bind the recipient"));
        }
        if pi.aux2 != ZERO_DIGEST {
            return Err(Reject::new("stark v2 withdraw aux2 must be the zero digest"));
        }
        check_root_and_nullifier_v2(pool, &pi)?;
    }
    let pool_addr = pool_v2_address();
    if balance_of(state, &pool_addr) < pi.out_amount {
        return Err(Reject::new("stark v2 pool balance underflow"));
    }
    if balance_of(state, recipient_account) > MAX_AMOUNT - pi.out_amount {
        return Err(Reject::new("stark v2 payout balance overflow"));
    }
    verify_or_reject_v2(proof_hex, &pi)?;
    {
        let pool = pool_v2_mut(state)?;
        if let Some(list) = pool.get_mut("nullifiers").and_then(|v| v.as_list_mut()) {
            list.push(Json::Str(rescue::digest_hex(&pi.nullifier)));
        }
        let total_out = pool_int(pool, "total_out");
        pool.insert("total_out".into(), Json::Int(total_out + pi.out_amount));
    }
    set_balance(
        state,
        &pool_addr,
        balance_of(state, &pool_addr) - pi.out_amount,
    );
    set_balance(
        state,
        recipient_account,
        balance_of(state, recipient_account) + pi.out_amount,
    );
    let pool = pool_v2_ref(state)?.clone();
    assert_invariant_v2(state, &pool)?;
    Ok(())
}

/// `stark_pool_v2.apply_stark_v2` — draft-swap atomic like the Python
/// original (and the v1 port).
pub fn apply_stark_v2(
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
        return Err(err("stark pool v2 requires a fresh FYX genesis (validator registry)"));
    }
    if state.get("stark_pool_v2").is_none() {
        return Err(err("stark pool v2 not initialized"));
    }
    let sender = tx.get("sender").and_then(|v| v.as_str()).unwrap_or("");
    if tx.get("recipient").and_then(|v| v.as_str()) != Some(sender)
        || tx.get("policy").and_then(|p| p.as_map()).is_none()
    {
        return Err(err("stark v2 transactions require signed self-recipient and policy object"));
    }
    let kind = tx.get("kind").and_then(|v| v.as_str()).unwrap_or("");
    let amount = tx
        .get("amount")
        .and_then(|v| v.as_int())
        .ok_or_else(|| err("invalid stark v2 amount"))?;
    if !(0..=MAX_AMOUNT).contains(&amount) {
        return Err(err("invalid stark v2 amount"));
    }
    let balance = balance_of(state, sender);
    let fee_pool = state.get("fee_pool").and_then(|v| v.as_int()).unwrap_or(0);
    if balance < MIN_FEE || fee_pool >= MAX_AMOUNT {
        return Err(err("insufficient stark v2 fee balance"));
    }
    let policy = tx.get("policy").unwrap().clone();
    let mut draft = state.clone();
    match kind {
        "stark_v2_deposit" => {
            if !policy.key_set_eq(&["commitment"]) {
                return Err(err("stark_v2_deposit requires exactly a commitment policy"));
            }
            let commitment_text = policy
                .get("commitment")
                .and_then(|v| v.as_str())
                .ok_or_else(|| err("malformed stark digest"))?;
            let commitment = rescue::digest_from_hex(commitment_text)?;
            if amount <= 0 || balance < amount + MIN_FEE {
                return Err(err("invalid stark v2 deposit amount or insufficient balance"));
            }
            apply_deposit_v2(&mut draft, sender, amount, commitment)?;
        }
        "stark_v2_transfer" => {
            if !policy.key_set_eq(&["proof", "public_inputs"]) {
                return Err(err("stark_v2_transfer requires proof and public_inputs policy"));
            }
            if amount != 0 {
                return Err(err("stark v2_transfer amount must be zero"));
            }
            apply_transfer_v2(
                &mut draft,
                policy.get("proof").unwrap_or(&Json::Null),
                policy.get("public_inputs").unwrap_or(&Json::Null),
            )?;
        }
        "stark_v2_withdraw" => {
            if !policy.key_set_eq(&["proof", "public_inputs", "recipient"]) {
                return Err(err(
                    "stark_v2_withdraw requires proof, public_inputs and recipient policy",
                ));
            }
            if amount != 0 {
                return Err(err("stark v2_withdraw amount must be zero"));
            }
            let recipient = policy
                .get("recipient")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            apply_withdraw_v2(
                &mut draft,
                policy.get("proof").unwrap_or(&Json::Null),
                policy.get("public_inputs").unwrap_or(&Json::Null),
                recipient,
            )?;
        }
        _ => return Err(err("unknown stark v2 operation")),
    }
    let sender_balance = balance_of(&draft, sender);
    set_balance(&mut draft, sender, sender_balance - MIN_FEE);
    let draft_fee_pool = draft.get("fee_pool").and_then(|v| v.as_int()).unwrap_or(0);
    if let Some(map) = draft.as_map_mut() {
        map.insert("fee_pool".into(), Json::Int(draft_fee_pool + MIN_FEE));
    }
    if draft.get("fee_pool").and_then(|v| v.as_int()).unwrap_or(0) > MAX_AMOUNT {
        return Err(err("stark v2 fee pool overflow"));
    }
    let nonce = tx.get("nonce").cloned().unwrap_or(Json::Null);
    if let Some(map) = draft.get_mut("nonces").and_then(|v| v.as_map_mut()) {
        map.insert(sender.to_string(), nonce);
    }
    *state = draft;
    Ok(())
}
