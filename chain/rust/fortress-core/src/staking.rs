//! Delegated staking — port of `fortress/delegated_staking.py`
//! (FYX registry, delegation, rewards, equivocation slashing,
//! stake-weighted voting weights).

use crate::bft;
use crate::crypto::address;
use crate::json::{digest, Json};
use crate::policy::MAX_AMOUNT;
use crate::Reject;
use std::collections::BTreeMap;

pub const EPOCH_BLOCKS: i128 = 10;
pub const MAX_POSITIONS: usize = 64;
pub const MAX_UNBONDINGS: usize = 64;
pub const MIN_VALIDATOR_SELF_STAKE: i128 = 100;
pub const UNBONDING_BLOCKS: i128 = 12;
pub const MIN_FEE: i128 = 1;

pub type Weights = BTreeMap<(String, String), i128>;

/// `delegated_staking.validator_id`.
pub fn validator_id(record: &Json) -> Result<String, Reject> {
    if !record.key_set_eq(&["algorithm", "public_key"]) {
        return Err(Reject::new("invalid validator identifier"));
    }
    Ok(digest(record)[..32].to_string())
}

/// `delegated_staking.init_registry` — the state fragment a FYX genesis adds.
pub fn init_registry(validators: &[Json]) -> Result<Json, Reject> {
    let mut registry = BTreeMap::new();
    for v in validators {
        registry.insert(validator_id(v)?, v.clone());
    }
    let mut out = BTreeMap::new();
    out.insert("registry".into(), Json::Object(registry));
    out.insert("delegations".into(), Json::obj());
    out.insert("delegation_unbonding".into(), Json::obj());
    out.insert("staking_rewards".into(), Json::obj());
    out.insert("staking_distributions".into(), Json::List(Vec::new()));
    out.insert("staking_last_distribution".into(), Json::Int(0));
    out.insert("staking_evidence_used".into(), Json::List(Vec::new()));
    Ok(Json::Object(out))
}

/// `delegated_staking.weighted_quorum`.
pub fn weighted_quorum(total_weight: i128) -> Result<i128, Reject> {
    if total_weight <= 0 {
        return Err(Reject::new("invalid total voting weight"));
    }
    Ok((2 * total_weight) / 3 + 1)
}

/// `delegated_staking.voting_weights`: None in the same cases Python
/// returns None (no registry, or zero total effective weight).
pub fn voting_weights(state: &Json, validators: &[Json]) -> Option<Weights> {
    if state.get("registry").is_none() {
        return None;
    }
    let empty = Json::obj();
    let delegations = state.get("delegations").unwrap_or(&empty);
    let mut weights = Weights::new();
    for record in validators {
        let vid = validator_id(record).ok()?;
        let alg = record.get("algorithm")?.as_str()?;
        let pk = record.get("public_key")?.as_str()?;
        let own = address(alg, pk).ok()?;
        let self_stake = delegations
            .get(&own)
            .and_then(|positions| positions.get(&vid))
            .and_then(|v| v.as_int())
            .unwrap_or(0);
        let mut others: i128 = 0;
        if let Some(map) = delegations.as_map() {
            for (owner, positions) in map {
                if owner != &own {
                    others += positions
                        .get(&vid)
                        .and_then(|v| v.as_int())
                        .unwrap_or(0);
                }
            }
        }
        let weight = self_stake
            + if self_stake >= MIN_VALIDATOR_SELF_STAKE {
                others
            } else {
                0
            };
        weights.insert((alg.to_string(), pk.to_string()), weight);
    }
    if weights.values().sum::<i128>() <= 0 {
        return None;
    }
    Some(weights)
}

fn valid_int(value: &Json) -> Result<i128, Reject> {
    let v = value
        .as_int()
        .ok_or_else(|| Reject::new("invalid staking amount"))?;
    if !(0..=MAX_AMOUNT).contains(&v) {
        return Err(Reject::new("invalid staking amount"));
    }
    Ok(v)
}

fn get_int(state: &Json, field: &str, key: &str) -> i128 {
    state
        .get(field)
        .and_then(|m| m.get(key))
        .and_then(|v| v.as_int())
        .unwrap_or(0)
}

fn set_balance(state: &mut Json, account: &str, value: i128) {
    state
        .get_mut("balances")
        .and_then(|m| m.as_map_mut())
        .map(|m| m.insert(account.to_string(), Json::Int(value)));
}

/// `delegated_staking.apply_staking` — draft-swap atomic, exactly like the
/// Python original: all mutations happen on a clone and are swapped in
/// only on success.
pub fn apply_staking(
    state: &mut Json,
    tx: &Json,
    block_height: i128,
    genesis_hash: Option<&str>,
) -> Result<(), Reject> {
    let err = |msg: &str| Reject::new(msg.to_string());
    let registry_empty = state
        .get("registry")
        .and_then(|r| r.as_map())
        .map(|m| m.is_empty())
        .unwrap_or(true);
    if registry_empty {
        return Err(err("delegation requires fresh FYX staking-v2 genesis"));
    }
    if block_height < 1 {
        return Err(err("invalid staking height"));
    }
    let sender = tx.get("sender").and_then(|v| v.as_str()).unwrap_or("");
    if tx.get("recipient").and_then(|v| v.as_str()) != Some(sender)
        || tx.get("policy").and_then(|p| p.as_map()).is_none()
    {
        return Err(err("staking transactions require signed self-recipient and policy object"));
    }
    let kind = tx.get("kind").and_then(|v| v.as_str()).unwrap_or("");
    let amount = valid_int(tx.get("amount").unwrap_or(&Json::Null))?;
    let balance = get_int(state, "balances", sender);
    let fee_pool = state.get("fee_pool").and_then(|v| v.as_int()).unwrap_or(0);
    if balance < MIN_FEE || fee_pool >= MAX_AMOUNT {
        return Err(err("insufficient staking fee balance"));
    }
    let mut draft = state.clone();
    let policy = tx.get("policy").unwrap().clone();
    // Python: setdefault runs before dispatch, so a successful staking tx
    // always leaves delegations[sender] / delegation_unbonding[sender]
    // entries behind (possibly empty).
    ensure_account_map(&mut draft, "delegations", sender);
    ensure_account_list(&mut draft, "delegation_unbonding", sender);

    match kind {
        "delegate" | "undelegate" => {
            if !policy.key_set_eq(&["validator_id"]) {
                return Err(err("unknown registered validator"));
            }
            let vid = policy
                .get("validator_id")
                .and_then(|v| v.as_str())
                .ok_or_else(|| err("unknown registered validator"))?;
            let registered = draft
                .get("registry")
                .and_then(|r| r.get(vid))
                .is_some();
            if !registered {
                return Err(err("unknown registered validator"));
            }
            if amount == 0 {
                return Err(err("zero delegation"));
            }
            let current = draft
                .get("delegations")
                .and_then(|d| d.get(sender))
                .and_then(|d| d.get(vid))
                .and_then(|v| v.as_int())
                .unwrap_or(0);
            if kind == "delegate" {
                if amount + MIN_FEE > balance || current > MAX_AMOUNT - amount {
                    return Err(err("insufficient delegation balance or overflow"));
                }
                let positions = draft
                    .get("delegations")
                    .and_then(|d| d.get(sender))
                    .and_then(|d| d.as_map())
                    .map(|m| m.len())
                    .unwrap_or(0);
                let has_position = draft
                    .get("delegations")
                    .and_then(|d| d.get(sender))
                    .and_then(|d| d.get(vid))
                    .is_some();
                if !has_position && positions >= MAX_POSITIONS {
                    return Err(err("delegation position cap"));
                }
                set_nested(&mut draft, "delegations", sender, vid, current + amount);
                set_balance(&mut draft, sender, balance - amount - MIN_FEE);
            } else {
                let queue_len = draft
                    .get("delegation_unbonding")
                    .and_then(|q| q.get(sender))
                    .and_then(|q| q.as_list())
                    .map(|l| l.len())
                    .unwrap_or(0);
                if current < amount || queue_len >= MAX_UNBONDINGS {
                    return Err(err("undelegation exceeds stake or queue limit"));
                }
                set_nested(&mut draft, "delegations", sender, vid, current - amount);
                let mut entry = BTreeMap::new();
                entry.insert("validator_id".into(), Json::Str(vid.to_string()));
                entry.insert("amount".into(), Json::Int(amount));
                entry.insert(
                    "unlock_height".into(),
                    Json::Int(block_height + UNBONDING_BLOCKS),
                );
                push_to_account_list(
                    &mut draft,
                    "delegation_unbonding",
                    sender,
                    Json::Object(entry),
                );
                set_balance(&mut draft, sender, balance - MIN_FEE);
            }
        }
        "withdraw_delegated" => {
            if amount != 0 || policy.as_map().map(|m| !m.is_empty()).unwrap_or(true) {
                return Err(err("withdraw delegated requires zero amount and empty policy"));
            }
            let queue: Vec<Json> = draft
                .get("delegation_unbonding")
                .and_then(|q| q.get(sender))
                .and_then(|q| q.as_list())
                .cloned()
                .unwrap_or_default();
            let credit: i128 = queue
                .iter()
                .filter(|item| {
                    item.get("unlock_height").and_then(|v| v.as_int()).unwrap_or(0)
                        <= block_height
                })
                .map(|item| item.get("amount").and_then(|v| v.as_int()).unwrap_or(0))
                .sum();
            if credit == 0 || credit > MAX_AMOUNT - balance + MIN_FEE {
                return Err(err("no mature delegation or balance overflow"));
            }
            let remaining: Vec<Json> = queue
                .into_iter()
                .filter(|item| {
                    item.get("unlock_height").and_then(|v| v.as_int()).unwrap_or(0)
                        > block_height
                })
                .collect();
            set_account_list(&mut draft, "delegation_unbonding", sender, remaining);
            set_balance(&mut draft, sender, balance + credit - MIN_FEE);
        }
        "distribute_staking_rewards" => {
            if amount != 0 || policy.as_map().map(|m| !m.is_empty()).unwrap_or(true) {
                return Err(err("distribution requires zero amount and empty policy"));
            }
            let last = draft
                .get("staking_last_distribution")
                .and_then(|v| v.as_int())
                .unwrap_or(0);
            if block_height - last < EPOCH_BLOCKS {
                return Err(err("staking reward epoch not reached"));
            }
            let draft_fee_pool = draft.get("fee_pool").and_then(|v| v.as_int()).unwrap_or(0);
            let mut total_stake: i128 = 0;
            let mut per_owner: Vec<(String, i128)> = Vec::new();
            if let Some(map) = draft.get("delegations").and_then(|d| d.as_map()) {
                for (owner, positions) in map {
                    let staked: i128 = positions
                        .as_map()
                        .map(|p| p.values().filter_map(|v| v.as_int()).sum())
                        .unwrap_or(0);
                    total_stake += staked;
                    per_owner.push((owner.clone(), staked));
                }
            }
            let budget = (draft_fee_pool / 2).min(10_000);
            if total_stake == 0 || budget <= 0 {
                return Err(err("no funded reward epoch"));
            }
            let mut allocations: Vec<(String, i128)> = Vec::new();
            for (owner, staked) in &per_owner {
                let portion = budget * staked / total_stake;
                if portion != 0 {
                    allocations.push((owner.clone(), portion));
                }
            }
            let paid: i128 = allocations.iter().map(|(_, v)| v).sum();
            if paid == 0 {
                return Err(err("no distributable integer rewards"));
            }
            for (owner, reward) in &allocations {
                let existing = get_int(&draft, "staking_rewards", owner);
                if existing > MAX_AMOUNT - reward {
                    return Err(err("reward position overflow"));
                }
                set_map_entry(&mut draft, "staking_rewards", owner, existing + reward);
            }
            set_scalar(&mut draft, "fee_pool", draft_fee_pool - paid);
            set_scalar(&mut draft, "staking_last_distribution", block_height);
            let mut record = BTreeMap::new();
            record.insert("height".into(), Json::Int(block_height));
            record.insert("paid".into(), Json::Int(paid));
            record.insert("total_staked".into(), Json::Int(total_stake));
            if let Some(list) = draft
                .get_mut("staking_distributions")
                .and_then(|v| v.as_list_mut())
            {
                list.push(Json::Object(record));
                let excess = list.len().saturating_sub(128);
                if excess > 0 {
                    list.drain(..excess);
                }
            }
            set_balance(&mut draft, sender, balance - MIN_FEE);
        }
        "claim_staking_rewards" => {
            if amount != 0 || policy.as_map().map(|m| !m.is_empty()).unwrap_or(true) {
                return Err(err("claim reward requires zero amount and empty policy"));
            }
            let credit = get_int(&draft, "staking_rewards", sender);
            if credit == 0 || credit > MAX_AMOUNT - balance + MIN_FEE {
                return Err(err("no claimable rewards or balance overflow"));
            }
            set_map_entry(&mut draft, "staking_rewards", sender, 0);
            set_balance(&mut draft, sender, balance + credit - MIN_FEE);
        }
        "slash_equivocation" => {
            if amount != 0 || !policy.key_set_eq(&["evidence"]) {
                return Err(err("slashing requires signed double-vote evidence"));
            }
            let evidence = policy.get("evidence").unwrap();
            if !evidence.key_set_eq(&[
                "vote_a", "hash_a", "vote_b", "hash_b", "height", "round", "phase",
                "genesis_hash",
            ]) {
                return Err(err("invalid slashing evidence shape"));
            }
            let genesis = genesis_hash.ok_or_else(|| err("slashing evidence wrong genesis"))?;
            if evidence.get("genesis_hash").and_then(|v| v.as_str()) != Some(genesis) {
                return Err(err("slashing evidence wrong genesis"));
            }
            let height = evidence.get("height").and_then(|v| v.as_int()).unwrap_or(0);
            if evidence.get("height").and_then(|v| v.as_int()).is_none()
                || height < 1
                || height >= block_height
            {
                return Err(err("slashing evidence future/invalid height"));
            }
            let validators: Vec<Json> = draft
                .get("registry")
                .and_then(|r| r.as_map())
                .map(|m| m.values().cloned().collect())
                .unwrap_or_default();
            let verified = bft::prove_equivocation(
                evidence.get("vote_a").unwrap_or(&Json::Null),
                evidence.get("hash_a").and_then(|v| v.as_str()).unwrap_or(""),
                evidence.get("vote_b").unwrap_or(&Json::Null),
                evidence.get("hash_b").and_then(|v| v.as_str()).unwrap_or(""),
                &validators,
                genesis,
                height,
                evidence.get("round").and_then(|v| v.as_int()).unwrap_or(-1),
                evidence.get("phase").and_then(|v| v.as_str()).unwrap_or(""),
            )?;
            let vid = validator_id(verified.get("validator").unwrap())?;
            let mut eid_obj = BTreeMap::new();
            eid_obj.insert("genesis".into(), Json::Str(genesis.to_string()));
            eid_obj.insert("validator".into(), Json::Str(vid.clone()));
            eid_obj.insert("height".into(), Json::Int(height));
            eid_obj.insert(
                "round".into(),
                evidence.get("round").cloned().unwrap_or(Json::Null),
            );
            eid_obj.insert(
                "phase".into(),
                evidence.get("phase").cloned().unwrap_or(Json::Null),
            );
            eid_obj.insert(
                "hashes".into(),
                verified.get("hashes").cloned().unwrap_or(Json::Null),
            );
            let eid = digest(&Json::Object(eid_obj));
            let used = draft
                .get("staking_evidence_used")
                .and_then(|v| v.as_list())
                .cloned()
                .unwrap_or_default();
            if used.iter().any(|u| u.as_str() == Some(eid.as_str())) {
                return Err(err("equivocation evidence already used"));
            }
            if used.len() >= 1024 {
                return Err(err("staking evidence registry full; chain upgrade needed"));
            }
            let mut penalty: i128 = 0;
            slash_map(&mut draft, &vid, &mut penalty);
            if penalty == 0 {
                return Err(err("no slashable delegation"));
            }
            let draft_fee_pool = draft.get("fee_pool").and_then(|v| v.as_int()).unwrap_or(0);
            if draft_fee_pool > MAX_AMOUNT - penalty {
                return Err(err("penalty fee pool overflow"));
            }
            set_scalar(&mut draft, "fee_pool", draft_fee_pool + penalty);
            if let Some(list) = draft
                .get_mut("staking_evidence_used")
                .and_then(|v| v.as_list_mut())
            {
                list.push(Json::Str(eid));
            }
            set_balance(&mut draft, sender, balance - MIN_FEE);
        }
        _ => return Err(err("unknown delegation operation")),
    }
    let draft_fee_pool = draft.get("fee_pool").and_then(|v| v.as_int()).unwrap_or(0);
    set_scalar(&mut draft, "fee_pool", draft_fee_pool + MIN_FEE);
    let draft_fee_pool = draft.get("fee_pool").and_then(|v| v.as_int()).unwrap_or(0);
    if draft_fee_pool > MAX_AMOUNT {
        return Err(err("staking fee pool overflow"));
    }
    let nonce = tx.get("nonce").cloned().unwrap_or(Json::Null);
    if let Some(map) = draft.get_mut("nonces").and_then(|v| v.as_map_mut()) {
        map.insert(sender.to_string(), nonce);
    }
    *state = draft;
    Ok(())
}

fn slash_map(draft: &mut Json, vid: &str, penalty: &mut i128) {
    if let Some(delegations) = draft.get_mut("delegations").and_then(|v| v.as_map_mut()) {
        for positions in delegations.values_mut() {
            if let Some(map) = positions.as_map_mut() {
                if let Some(current) = map.get(vid).and_then(|v| v.as_int()) {
                    if current != 0 {
                        let charge = ((current + 19) / 20).max(1);
                        map.insert(vid.to_string(), Json::Int(current - charge));
                        *penalty += charge;
                    }
                }
            }
        }
    }
    if let Some(queues) = draft
        .get_mut("delegation_unbonding")
        .and_then(|v| v.as_map_mut())
    {
        for items in queues.values_mut() {
            if let Some(list) = items.as_list_mut() {
                for entry in list.iter_mut() {
                    let matches = entry.get("validator_id").and_then(|v| v.as_str())
                        == Some(vid);
                    let amount = entry.get("amount").and_then(|v| v.as_int()).unwrap_or(0);
                    if matches && amount != 0 {
                        let charge = ((amount + 19) / 20).max(1);
                        if let Some(map) = entry.as_map_mut() {
                            map.insert("amount".into(), Json::Int(amount - charge));
                        }
                        *penalty += charge;
                    }
                }
            }
        }
    }
}

fn ensure_account_map(state: &mut Json, field: &str, account: &str) {
    if let Some(map) = state.get_mut(field).and_then(|v| v.as_map_mut()) {
        map.entry(account.to_string()).or_insert_with(Json::obj);
    }
}

fn ensure_account_list(state: &mut Json, field: &str, account: &str) {
    if let Some(map) = state.get_mut(field).and_then(|v| v.as_map_mut()) {
        map.entry(account.to_string())
            .or_insert_with(|| Json::List(Vec::new()));
    }
}

fn set_nested(state: &mut Json, field: &str, account: &str, key: &str, value: i128) {
    if let Some(outer) = state.get_mut(field).and_then(|v| v.as_map_mut()) {
        let entry = outer.entry(account.to_string()).or_insert_with(Json::obj);
        if let Some(inner) = entry.as_map_mut() {
            inner.insert(key.to_string(), Json::Int(value));
        }
    }
}

fn set_map_entry(state: &mut Json, field: &str, key: &str, value: i128) {
    if let Some(map) = state.get_mut(field).and_then(|v| v.as_map_mut()) {
        map.insert(key.to_string(), Json::Int(value));
    }
}

fn set_scalar(state: &mut Json, field: &str, value: i128) {
    if let Some(map) = state.as_map_mut() {
        map.insert(field.to_string(), Json::Int(value));
    }
}

fn push_to_account_list(state: &mut Json, field: &str, account: &str, item: Json) {
    if let Some(map) = state.get_mut(field).and_then(|v| v.as_map_mut()) {
        let entry = map
            .entry(account.to_string())
            .or_insert_with(|| Json::List(Vec::new()));
        if let Some(list) = entry.as_list_mut() {
            list.push(item);
        }
    }
}

fn set_account_list(state: &mut Json, field: &str, account: &str, items: Vec<Json>) {
    if let Some(map) = state.get_mut(field).and_then(|v| v.as_map_mut()) {
        map.insert(account.to_string(), Json::List(items));
    }
}
