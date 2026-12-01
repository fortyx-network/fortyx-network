//! Native constant-product AMM — port of `fortress/amm.py`
//! (research devnet only; see docs/AMM_SWAP_20261118.md).
//!
//! Semantics mirror the Python original exactly, including its
//! quirks: reserves are the pool accounts' real ledger balances
//! (never shadow-tracked), liquidity adds must match the pool ratio
//! EXACTLY, the first deposit locks MIN_LIQUIDITY shares under the
//! pool's own native account forever, balance credits/debits always
//! write the account key (even for a zero amount, so a zero-payout
//! leg still creates the entry — the Python dict assignment does the
//! same), and the sender's EVM account for EVM-ledger legs is the
//! recorded first-use link (`amm_evm_links`).
//!
//! Python ints are unbounded; ledger values here are i128 with
//! MAX_AMOUNT < 2^63, so every product of two ledger values fits
//! i128 (< 2^126). The two quote formulas multiply a third small
//! factor (997 / 1000) into the numerator, which can exceed i128;
//! those go through the exact 256-bit `mul_div_floor` below, so the
//! results are identical to Python's big-int arithmetic for every
//! representable input.

use crate::bridge::validate_evm_address;
use crate::json::{digest, Json};
use crate::policy::MAX_AMOUNT;
use crate::Reject;
use std::collections::BTreeMap;

pub const FEE_NUMERATOR: i128 = 997;
pub const FEE_DENOMINATOR: i128 = 1000;
pub const MIN_LIQUIDITY: i128 = 1000;
pub const MIN_FEE: i128 = 1;

const ZERO_EVM: &str = "0x0000000000000000000000000000000000000000";

/// The asset registry (`amm.ASSETS`): asset -> ledger field name.
fn ledger_field(asset: &str) -> Option<&'static str> {
    match asset {
        "FYX" => Some("balances"),
        "WFYX" => Some("evm_balances"),
        _ => None,
    }
}

fn is_native(asset: &str) -> bool {
    asset == "FYX"
}

/// `amm.pool_id_for`.
pub fn pool_id_for(asset_a: &str, asset_b: &str) -> Result<String, Reject> {
    if ledger_field(asset_a).is_none() || ledger_field(asset_b).is_none() {
        return Err(Reject::new("unknown amm asset"));
    }
    if asset_a == asset_b {
        return Err(Reject::new("amm pool needs two distinct assets"));
    }
    let (a, b) = if asset_a < asset_b {
        (asset_a, asset_b)
    } else {
        (asset_b, asset_a)
    };
    let mut obj = BTreeMap::new();
    obj.insert("fortyx".into(), Json::Str("amm-pair/v1".to_string()));
    obj.insert("asset_a".into(), Json::Str(a.to_string()));
    obj.insert("asset_b".into(), Json::Str(b.to_string()));
    Ok(digest(&Json::Object(obj)))
}

/// `amm.pool_native_account`.
pub fn pool_native_account(pool_id: &str) -> String {
    let mut obj = BTreeMap::new();
    obj.insert("fortyx".into(), Json::Str("amm-pool/v1".to_string()));
    obj.insert("pool".into(), Json::Str(pool_id.to_string()));
    format!("fort1{}", &digest(&Json::Object(obj))[..40])
}

/// `amm.pool_evm_account`.
pub fn pool_evm_account(pool_id: &str) -> String {
    let mut obj = BTreeMap::new();
    obj.insert("fortyx".into(), Json::Str("amm-pool-evm/v1".to_string()));
    obj.insert("pool".into(), Json::Str(pool_id.to_string()));
    format!("0x{}", &digest(&Json::Object(obj))[..40])
}

fn pool_account(asset: &str, pool_id: &str) -> String {
    if is_native(asset) {
        pool_native_account(pool_id)
    } else {
        pool_evm_account(pool_id)
    }
}

fn balance(state: &Json, asset: &str, account: &str) -> i128 {
    let field = ledger_field(asset).unwrap_or("balances");
    state
        .get(field)
        .and_then(|m| m.get(account))
        .and_then(|v| v.as_int())
        .unwrap_or(0)
}

fn set_balance_field(state: &mut Json, asset: &str, account: &str, value: i128) {
    let field = ledger_field(asset).unwrap_or("balances");
    if state.get(field).is_none() {
        if let Some(map) = state.as_map_mut() {
            map.insert(field.to_string(), Json::obj());
        }
    }
    if let Some(map) = state.get_mut(field).and_then(|v| v.as_map_mut()) {
        map.insert(account.to_string(), Json::Int(value));
    }
}

/// `amm._credit` — always writes the account key.
fn credit(state: &mut Json, asset: &str, account: &str, amount: i128) -> Result<(), Reject> {
    let current = balance(state, asset, account);
    if current > MAX_AMOUNT - amount {
        return Err(Reject::new("amm balance overflow"));
    }
    set_balance_field(state, asset, account, current + amount);
    Ok(())
}

/// `amm._debit` — always writes the account key.
fn debit(state: &mut Json, asset: &str, account: &str, amount: i128) -> Result<(), Reject> {
    let current = balance(state, asset, account);
    if current < amount {
        return Err(Reject::new("insufficient amm funds"));
    }
    set_balance_field(state, asset, account, current - amount);
    Ok(())
}

/// Exact floor((a * b) / den) for non-negative a, b and den > 0,
/// with the product held in 256 bits (see the module docstring).
fn mul_div_floor(a: u128, b: u128, den: u128) -> u128 {
    debug_assert!(den > 0);
    let a_limbs = [a as u64, (a >> 64) as u64];
    let b_limbs = [b as u64, (b >> 64) as u64];
    let mut limbs = [0u64; 4];
    for (i, &ai) in a_limbs.iter().enumerate() {
        let mut carry: u128 = 0;
        for (j, &bj) in b_limbs.iter().enumerate() {
            let idx = i + j;
            let cur = limbs[idx] as u128 + ai as u128 * bj as u128 + carry;
            limbs[idx] = cur as u64;
            carry = cur >> 64;
        }
        let mut idx = i + 2;
        while carry > 0 && idx < 4 {
            let cur = limbs[idx] as u128 + carry;
            limbs[idx] = cur as u64;
            carry = cur >> 64;
            idx += 1;
        }
    }
    let den_limbs = [den as u64, (den >> 64) as u64, 0, 0];
    let mut rem = [0u64; 4];
    let mut quot: u128 = 0;
    for i in (0..256usize).rev() {
        let mut carry = 0u64;
        for limb in rem.iter_mut() {
            let next = *limb >> 63;
            *limb = (*limb << 1) | carry;
            carry = next;
        }
        rem[0] |= (limbs[i / 64] >> (i % 64)) & 1;
        if rem >= den_limbs {
            let mut borrow = 0u64;
            for k in 0..4 {
                let (diff, b1) = rem[k].overflowing_sub(den_limbs[k]);
                let (diff, b2) = diff.overflowing_sub(borrow);
                rem[k] = diff;
                borrow = (b1 || b2) as u64;
            }
            if i < 128 {
                quot |= 1u128 << i;
            }
        }
    }
    quot
}

/// Integer square root (Python `math.isqrt`) over u128.
fn isqrt(n: u128) -> u128 {
    if n == 0 {
        return 0;
    }
    let bits = 128 - n.leading_zeros();
    let mut x: u128 = 1u128 << ((bits + 1) / 2);
    loop {
        let y = (x + n / x) / 2;
        if y >= x {
            return x;
        }
        x = y;
    }
}

/// `amm.get_amount_out`.
pub fn get_amount_out(amount_in: i128, reserve_in: i128, reserve_out: i128) -> Result<i128, Reject> {
    if amount_in <= 0 {
        return Err(Reject::new("amm quote needs a positive integer input"));
    }
    if reserve_in <= 0 || reserve_out <= 0 {
        return Err(Reject::new("amm pool has no liquidity"));
    }
    let scaled_in = amount_in as u128 * FEE_NUMERATOR as u128;
    let numerator_den = reserve_in as u128 * FEE_DENOMINATOR as u128 + scaled_in;
    let out = mul_div_floor(scaled_in, reserve_out as u128, numerator_den);
    Ok(out as i128)
}

/// `amm.get_amount_in`.
pub fn get_amount_in(amount_out: i128, reserve_in: i128, reserve_out: i128) -> Result<i128, Reject> {
    if amount_out <= 0 {
        return Err(Reject::new("amm quote needs a positive integer output"));
    }
    if reserve_in <= 0 || reserve_out <= 0 {
        return Err(Reject::new("amm pool has no liquidity"));
    }
    if amount_out >= reserve_out {
        return Err(Reject::new("amm output meets or exceeds the reserve"));
    }
    let product = reserve_in as u128 * amount_out as u128;
    let den = (reserve_out - amount_out) as u128 * FEE_NUMERATOR as u128;
    let required = mul_div_floor(product, FEE_DENOMINATOR as u128, den);
    Ok(required as i128 + 1)
}

/// `amm.quote_add_liquidity` (pool passed as its total_shares).
fn quote_add_liquidity(
    total: i128,
    reserve_a: i128,
    reserve_b: i128,
    amount_a: i128,
    amount_b: i128,
) -> Result<i128, Reject> {
    if total == 0 {
        let root = isqrt(amount_a as u128 * amount_b as u128) as i128;
        if root <= MIN_LIQUIDITY {
            return Err(Reject::new(
                "initial liquidity below the minimum-liquidity lock",
            ));
        }
        return Ok(root - MIN_LIQUIDITY);
    }
    if reserve_a <= 0 || reserve_b <= 0 {
        return Err(Reject::new("amm pool has no liquidity"));
    }
    Ok(std::cmp::min(
        amount_a * total / reserve_a,
        amount_b * total / reserve_b,
    ))
}

/// `amm.quote_remove_liquidity`.
fn quote_remove_liquidity(
    total: i128,
    reserve_a: i128,
    reserve_b: i128,
    shares: i128,
) -> Result<(i128, i128), Reject> {
    if total <= 0 || shares <= 0 {
        return Err(Reject::new("amm quote needs a live pool and positive shares"));
    }
    Ok((shares * reserve_a / total, shares * reserve_b / total))
}

fn pint(policy: &Json, key: &str) -> Result<i128, Reject> {
    policy
        .get(key)
        .and_then(|v| v.as_int())
        .filter(|v| (0..=MAX_AMOUNT).contains(v))
        .ok_or_else(|| Reject::new(format!("invalid amm {key}")))
}

struct PoolView {
    id: String,
    asset_a: String,
    asset_b: String,
    total_shares: i128,
}

fn pool_or_reject(state: &Json, policy: &Json) -> Result<PoolView, Reject> {
    let pid = policy
        .get("pool_id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| Reject::new("amm policy needs a pool_id"))?;
    let pools = state.get("amm_pools");
    let pool = pools
        .and_then(|p| p.get(pid))
        .ok_or_else(|| Reject::new("unknown amm pool"))?;
    Ok(PoolView {
        id: pid.to_string(),
        asset_a: pool
            .get("asset_a")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string(),
        asset_b: pool
            .get("asset_b")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string(),
        total_shares: pool
            .get("total_shares")
            .and_then(|v| v.as_int())
            .unwrap_or(0),
    })
}

fn pool_shares_of(state: &Json, pool_id: &str, account: &str) -> i128 {
    state
        .get("amm_pools")
        .and_then(|p| p.get(pool_id))
        .and_then(|pool| pool.get("shares"))
        .and_then(|s| s.get(account))
        .and_then(|v| v.as_int())
        .unwrap_or(0)
}

fn pool_add_shares(state: &mut Json, pool_id: &str, account: &str, delta: i128, total_delta: i128) {
    if let Some(pool) = state
        .get_mut("amm_pools")
        .and_then(|p| p.get_mut(pool_id))
    {
        let new_balance = pool
            .get("shares")
            .and_then(|s| s.get(account))
            .and_then(|v| v.as_int())
            .unwrap_or(0)
            + delta;
        if let Some(shares) = pool.get_mut("shares").and_then(|s| s.as_map_mut()) {
            if delta < 0 && new_balance == 0 {
                // remove_liquidity deletes a fully-burned entry.
                shares.remove(account);
            } else {
                shares.insert(account.to_string(), Json::Int(new_balance));
            }
        }
        let total = pool
            .get("total_shares")
            .and_then(|v| v.as_int())
            .unwrap_or(0)
            + total_delta;
        if let Some(map) = pool.as_map_mut() {
            map.insert("total_shares".into(), Json::Int(total));
        }
    }
}

/// `amm._resolve_evm_account` — first use records the link in the
/// (draft) state; later uses must match it exactly.
fn resolve_evm_account(state: &mut Json, sender: &str, policy: &Json) -> Result<String, Reject> {
    if state.get("amm_evm_links").is_none() {
        if let Some(map) = state.as_map_mut() {
            map.insert("amm_evm_links".into(), Json::obj());
        }
    }
    let linked = state
        .get("amm_evm_links")
        .and_then(|l| l.get(sender))
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    match policy.get("evm_address") {
        None | Some(Json::Null) => match linked {
            Some(linked) => Ok(linked),
            None => Err(Reject::new(
                "an EVM address must be linked for this amm operation",
            )),
        },
        Some(provided_json) => {
            let provided = provided_json.as_str().unwrap_or("");
            if !validate_evm_address(provided) || provided.to_lowercase() == ZERO_EVM {
                return Err(Reject::new("invalid amm EVM address"));
            }
            let provided = provided.to_lowercase();
            if let Some(linked) = &linked {
                if *linked != provided {
                    return Err(Reject::new(
                        "EVM address does not match the linked address",
                    ));
                }
            } else if let Some(links) = state
                .get_mut("amm_evm_links")
                .and_then(|l| l.as_map_mut())
            {
                links.insert(sender.to_string(), Json::Str(provided.clone()));
            }
            Ok(provided)
        }
    }
}

fn user_account(
    state: &mut Json,
    sender: &str,
    policy: &Json,
    asset: &str,
) -> Result<String, Reject> {
    if is_native(asset) {
        Ok(sender.to_string())
    } else {
        resolve_evm_account(state, sender, policy)
    }
}

fn reserve_of(state: &Json, pool: &PoolView, asset: &str) -> i128 {
    balance(state, asset, &pool_account(asset, &pool.id))
}

fn native_balance(state: &Json, account: &str) -> i128 {
    state
        .get("balances")
        .and_then(|b| b.get(account))
        .and_then(|v| v.as_int())
        .unwrap_or(0)
}

fn set_native_balance(state: &mut Json, account: &str, value: i128) {
    if let Some(map) = state.get_mut("balances").and_then(|v| v.as_map_mut()) {
        map.insert(account.to_string(), Json::Int(value));
    }
}

/// `amm.apply_amm` — draft-swap atomic, like the Python original.
pub fn apply_amm(
    state: &mut Json,
    tx: &Json,
    block_height: i128,
    genesis_hash: Option<&str>,
) -> Result<(), Reject> {
    let _ = genesis_hash;
    let err = |msg: &str| Reject::new(msg.to_string());
    let sender = tx.get("sender").and_then(|v| v.as_str()).unwrap_or("");
    if tx.get("recipient").and_then(|v| v.as_str()) != Some(sender)
        || tx.get("policy").and_then(|p| p.as_map()).is_none()
    {
        return Err(err("amm transactions require signed self-recipient and policy object"));
    }
    let kind = tx.get("kind").and_then(|v| v.as_str()).unwrap_or("");
    let amount = tx
        .get("amount")
        .and_then(|v| v.as_int())
        .ok_or_else(|| err("invalid amm amount"))?;
    if !(0..=MAX_AMOUNT).contains(&amount) {
        return Err(err("invalid amm amount"));
    }
    let fee_pool0 = state.get("fee_pool").and_then(|v| v.as_int()).unwrap_or(0);
    if native_balance(state, sender) < MIN_FEE || fee_pool0 >= MAX_AMOUNT {
        return Err(err("insufficient amm fee balance"));
    }
    let policy = tx.get("policy").unwrap().clone();
    let p = &policy;
    let mut draft = state.clone();
    if draft.get("amm_pools").is_none() {
        if let Some(map) = draft.as_map_mut() {
            map.insert("amm_pools".into(), Json::obj());
        }
    }
    // The fixed fee is charged first, inside the draft.
    let sender_balance = native_balance(&draft, sender);
    set_native_balance(&mut draft, sender, sender_balance - MIN_FEE);

    match kind {
        "amm_create_pool" => {
            if !p.key_set_eq(&["asset_a", "asset_b"]) {
                return Err(err("amm_create_pool requires exactly asset_a and asset_b"));
            }
            if amount != 0 {
                return Err(err("amm_create_pool requires amount 0"));
            }
            let asset_a_in = p.get("asset_a").and_then(|v| v.as_str()).unwrap_or("");
            let asset_b_in = p.get("asset_b").and_then(|v| v.as_str()).unwrap_or("");
            let pid = pool_id_for(asset_a_in, asset_b_in)?;
            let exists = draft
                .get("amm_pools")
                .and_then(|pools| pools.get(&pid))
                .is_some();
            if exists {
                return Err(err("amm pool already exists"));
            }
            let (asset_a, asset_b) = if asset_a_in < asset_b_in {
                (asset_a_in, asset_b_in)
            } else {
                (asset_b_in, asset_a_in)
            };
            let mut pool = BTreeMap::new();
            pool.insert("id".into(), Json::Str(pid.clone()));
            pool.insert("asset_a".into(), Json::Str(asset_a.to_string()));
            pool.insert("asset_b".into(), Json::Str(asset_b.to_string()));
            pool.insert("total_shares".into(), Json::Int(0));
            pool.insert("shares".into(), Json::obj());
            if let Some(pools) = draft.get_mut("amm_pools").and_then(|v| v.as_map_mut()) {
                pools.insert(pid.clone(), Json::Object(pool));
            }
            for asset in [asset_a, asset_b] {
                let field = ledger_field(asset).unwrap_or("balances");
                let account = pool_account(asset, &pid);
                if draft
                    .get(field)
                    .and_then(|m| m.get(&account))
                    .is_none()
                {
                    if let Some(map) = draft.get_mut(field).and_then(|v| v.as_map_mut()) {
                        map.insert(account, Json::Int(0));
                    }
                }
            }
        }
        "amm_add_liquidity" => {
            if !(p.key_set_eq(&["pool_id", "amount_b", "min_shares"])
                || p.key_set_eq(&["pool_id", "amount_b", "min_shares", "evm_address"]))
            {
                return Err(err("invalid amm_add_liquidity policy"));
            }
            let pool = pool_or_reject(&draft, p)?;
            let amount_a = amount;
            let amount_b = pint(p, "amount_b")?;
            let min_shares = pint(p, "min_shares")?;
            if amount_a <= 0 || amount_b <= 0 {
                return Err(err("liquidity amounts must be positive"));
            }
            let reserve_a = reserve_of(&draft, &pool, &pool.asset_a);
            let reserve_b = reserve_of(&draft, &pool, &pool.asset_b);
            let total = pool.total_shares;
            let (shares, locked) = if total == 0 {
                (
                    quote_add_liquidity(total, reserve_a, reserve_b, amount_a, amount_b)?,
                    MIN_LIQUIDITY,
                )
            } else {
                if reserve_a <= 0 || reserve_b <= 0 {
                    return Err(err("amm pool has a one-sided reserve"));
                }
                if amount_b * reserve_a != amount_a * reserve_b {
                    return Err(err("amm deposit must match the pool ratio exactly"));
                }
                (
                    quote_add_liquidity(total, reserve_a, reserve_b, amount_a, amount_b)?,
                    0,
                )
            };
            if shares <= 0 || shares < min_shares {
                return Err(err("liquidity mint below min_shares (slippage)"));
            }
            let acct_a = user_account(&mut draft, sender, p, &pool.asset_a)?;
            let acct_b = user_account(&mut draft, sender, p, &pool.asset_b)?;
            debit(&mut draft, &pool.asset_a, &acct_a, amount_a)?;
            debit(&mut draft, &pool.asset_b, &acct_b, amount_b)?;
            credit(
                &mut draft,
                &pool.asset_a,
                &pool_account(&pool.asset_a, &pool.id),
                amount_a,
            )?;
            credit(
                &mut draft,
                &pool.asset_b,
                &pool_account(&pool.asset_b, &pool.id),
                amount_b,
            )?;
            if locked > 0 {
                let lock_acct = pool_native_account(&pool.id);
                pool_add_shares(&mut draft, &pool.id, &lock_acct, locked, locked);
            }
            pool_add_shares(&mut draft, &pool.id, sender, shares, shares);
        }
        "amm_remove_liquidity" => {
            if !(p.key_set_eq(&["pool_id", "min_a", "min_b"])
                || p.key_set_eq(&["pool_id", "min_a", "min_b", "evm_address"]))
            {
                return Err(err("invalid amm_remove_liquidity policy"));
            }
            let pool = pool_or_reject(&draft, p)?;
            let shares = amount;
            let min_a = pint(p, "min_a")?;
            let min_b = pint(p, "min_b")?;
            if shares <= 0 {
                return Err(err("shares to burn must be positive"));
            }
            if pool_shares_of(&draft, &pool.id, sender) < shares {
                return Err(err("insufficient LP shares"));
            }
            let reserve_a = reserve_of(&draft, &pool, &pool.asset_a);
            let reserve_b = reserve_of(&draft, &pool, &pool.asset_b);
            let (out_a, out_b) =
                quote_remove_liquidity(pool.total_shares, reserve_a, reserve_b, shares)?;
            if out_a < min_a || out_b < min_b {
                return Err(err("liquidity payout below min (slippage)"));
            }
            if out_a <= 0 && out_b <= 0 {
                return Err(err("liquidity payout is dust"));
            }
            let acct_a = user_account(&mut draft, sender, p, &pool.asset_a)?;
            let acct_b = user_account(&mut draft, sender, p, &pool.asset_b)?;
            debit(
                &mut draft,
                &pool.asset_a,
                &pool_account(&pool.asset_a, &pool.id),
                out_a,
            )?;
            debit(
                &mut draft,
                &pool.asset_b,
                &pool_account(&pool.asset_b, &pool.id),
                out_b,
            )?;
            credit(&mut draft, &pool.asset_a, &acct_a, out_a)?;
            credit(&mut draft, &pool.asset_b, &acct_b, out_b)?;
            pool_add_shares(&mut draft, &pool.id, sender, -shares, -shares);
        }
        "amm_swap" => {
            if !(p.key_set_eq(&["pool_id", "asset_in", "min_out"])
                || p.key_set_eq(&["pool_id", "asset_in", "min_out", "evm_address"])
                || p.key_set_eq(&["pool_id", "asset_in", "min_out", "max_height"])
                || p.key_set_eq(&["pool_id", "asset_in", "min_out", "evm_address", "max_height"]))
            {
                return Err(err("invalid amm_swap policy"));
            }
            let pool = pool_or_reject(&draft, p)?;
            if p.get("max_height").is_some() && pint(p, "max_height")? < block_height {
                return Err(err("amm swap expired (max_height passed)"));
            }
            let asset_in = p.get("asset_in").and_then(|v| v.as_str()).unwrap_or("");
            if asset_in != pool.asset_a && asset_in != pool.asset_b {
                return Err(err("asset_in is not one of the pool assets"));
            }
            let asset_out = if asset_in == pool.asset_a {
                pool.asset_b.clone()
            } else {
                pool.asset_a.clone()
            };
            let asset_in = asset_in.to_string();
            let min_out = pint(p, "min_out")?;
            let amount_in = amount;
            if amount_in <= 0 {
                return Err(err("swap input must be positive"));
            }
            let reserve_in = reserve_of(&draft, &pool, &asset_in);
            let reserve_out = reserve_of(&draft, &pool, &asset_out);
            let amount_out = get_amount_out(amount_in, reserve_in, reserve_out)?;
            if amount_out <= 0 || amount_out >= reserve_out {
                return Err(err("swap output out of range"));
            }
            if amount_out < min_out {
                return Err(err("swap output below min_out (slippage)"));
            }
            let k_before = reserve_in as u128 * reserve_out as u128;
            let k_after = (reserve_in + amount_in) as u128 * (reserve_out - amount_out) as u128;
            if k_after < k_before {
                return Err(err("amm invariant violated: k decreased"));
            }
            let acct_in = user_account(&mut draft, sender, p, &asset_in)?;
            let acct_out = user_account(&mut draft, sender, p, &asset_out)?;
            debit(&mut draft, &asset_in, &acct_in, amount_in)?;
            credit(
                &mut draft,
                &asset_in,
                &pool_account(&asset_in, &pool.id),
                amount_in,
            )?;
            debit(
                &mut draft,
                &asset_out,
                &pool_account(&asset_out, &pool.id),
                amount_out,
            )?;
            credit(&mut draft, &asset_out, &acct_out, amount_out)?;
        }
        _ => return Err(err("unknown amm operation")),
    }

    let fee_pool = draft.get("fee_pool").and_then(|v| v.as_int()).unwrap_or(0) + MIN_FEE;
    if fee_pool > MAX_AMOUNT {
        return Err(err("amm fee pool overflow"));
    }
    if let Some(map) = draft.as_map_mut() {
        map.insert("fee_pool".into(), Json::Int(fee_pool));
    }
    let nonce = tx.get("nonce").cloned().unwrap_or(Json::Null);
    if let Some(map) = draft.get_mut("nonces").and_then(|v| v.as_map_mut()) {
        map.insert(sender.to_string(), nonce);
    }
    *state = draft;
    Ok(())
}
