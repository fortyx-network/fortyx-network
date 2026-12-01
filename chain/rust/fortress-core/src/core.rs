//! The ledger state machine — port of `fortress/core.py`.
//!
//! Scope: every transaction kind of the Python core, including
//! `evm_raw_transfer` (added after stage 1; EIP-1559 envelope parsing
//! and ECDSA recovery live in `crate::evm` — see
//! docs/RUST_CORE_DESIGN_20261117.md section 10, the addendum that
//! resolves the stage-1 exclusion in section 8.1).
//!
//! Block application is sequential: clone the state, apply each tx in
//! order, abort the whole block on the first Reject. This is exactly the
//! semantics the Python parallel executors are required to reproduce
//! (docs/PARALLEL_EXEC_20261117.md), so sequential application is the
//! reference for both implementations.

use crate::bft;
use crate::bridge;
use crate::capability::AgentCallScope;
use crate::contract;
use crate::crypto::{self, address, sign, verify};
use crate::forte;
use crate::json::{digest, sha3_256_hex, CanonPart, Json};
use crate::merkle::{merkle_root, merkle_root_canonical, partition_roots};
use crate::policy::{check_int, execute_policy, validate_agent, validate_policy, MAX_AMOUNT};
use crate::staking;
use crate::stark;
use crate::Reject;
use std::collections::BTreeMap;

// The chain identity is selected at BUILD time: a production build is
// the resident chain ("fortress-local-devnet-10"); the isolated Stage 4
// build sets FORTYX_CHAIN_ID=fortyx-forte-resource-isolated-v1, which
// keeps the forte_resource_lab guard (it pins this const to the isolated
// id) working unchanged.
pub const CHAIN_ID: &str = match option_env!("FORTYX_CHAIN_ID") {
    Some(v) => v,
    None => "fortress-local-devnet-10",
};
pub const MIN_FEE: i128 = 1;
pub const UNBONDING_BLOCKS: i128 = 12;
pub const EVM_CONSENSUS_CHAIN_ID: i128 = 913702;

/// Genesis flag value enabling FORTE resource sends (Stage 4): a state
/// carrying `forte_resources = "send-resource-v1"` admits signed
/// `asset_policy` deployments and executes SEND_RESOURCE; any other
/// state keeps the v1.8.2 rules (see `apply_tx_inner`).
pub const FORTE_RESOURCES_V1: &str = "send-resource-v1";

/// Genesis flag value enabling native ECDSA (secp256k1) accounts:
/// a state carrying `ecdsa_mode = "ecdsa-secp256k1-v1"` admits
/// `ECDSA-secp256k1` identities in the apply paths; any other state
/// keeps the v1.8.2 rules, under which ECDSA identities fail exactly
/// where they fail there (design: docs/NATIVE_ECDSA_DESIGN_20261128.md).
pub const ECDSA_MODE_V1: &str = "ecdsa-secp256k1-v1";

pub const DOMAIN_TX: &[u8] = b"FORTRESS/DEVNET/TX/V1\0";
pub const DOMAIN_TX_V2: &[u8] = b"FORTRESS/DEVNET/TX/V2\0";
pub const DOMAIN_GUARDIAN_V2: &[u8] = b"FORTRESS/DEVNET/GUARDIAN/V2\0";
pub const DOMAIN_VOTE: &[u8] = b"FORTRESS/DEVNET/BLOCK-VOTE/V1\0";
pub const DOMAIN_GUARDIAN: &[u8] = b"FORTRESS/DEVNET/GUARDIAN/V1\0";
pub const DOMAIN_PROPOSAL: &[u8] = b"FORTRESS/DEVNET/PROPOSAL/V1\0";

const TX_KINDS: [&str; 37] = [
    "transfer",
    "set_policy",
    "grant_agent",
    "revoke_agent",
    "agent_transfer",
    "agent_call_contract",
    "deploy_contract",
    "call_contract",
    "evm_fund",
    "stake",
    "unstake",
    "withdraw_stake",
    "delegate",
    "undelegate",
    "withdraw_delegated",
    "distribute_staking_rewards",
    "claim_staking_rewards",
    "slash_equivocation",
    "bridge_lock",
    "bridge_mint",
    "bridge_burn",
    "bridge_release",
    "stark_deposit",
    "stark_spend",
    "stark_withdraw",
    "stark_v2_deposit",
    "stark_v2_transfer",
    "stark_v2_withdraw",
    "starkx_configure",
    "starkx_deposit",
    "starkx_sync",
    "starkx_transfer",
    "starkx_withdraw",
    "amm_create_pool",
    "amm_add_liquidity",
    "amm_remove_liquidity",
    "amm_swap",
];

fn err(msg: &str) -> Reject {
    Reject::new(msg.to_string())
}

fn truthy(value: &Json) -> bool {
    match value {
        Json::Null => false,
        Json::Bool(b) => *b,
        Json::Int(i) => *i != 0,
        Json::Str(s) => !s.is_empty(),
        Json::List(items) => !items.is_empty(),
        Json::Object(map) => !map.is_empty(),
    }
}

fn balance_of(state: &Json, account: &str) -> i128 {
    state
        .get("balances")
        .and_then(|b| b.get(account))
        .and_then(|v| v.as_int())
        .unwrap_or(0)
}

fn nonce_of(state: &Json, account: &str) -> i128 {
    state
        .get("nonces")
        .and_then(|b| b.get(account))
        .and_then(|v| v.as_int())
        .unwrap_or(0)
}

fn set_in_map(state: &mut Json, field: &str, key: &str, value: Json) {
    if state.get(field).is_none() {
        if let Some(map) = state.as_map_mut() {
            map.insert(field.to_string(), Json::obj());
        }
    }
    if let Some(map) = state.get_mut(field).and_then(|v| v.as_map_mut()) {
        map.insert(key.to_string(), value);
    }
}

fn fee_pool_of(state: &Json) -> i128 {
    state.get("fee_pool").and_then(|v| v.as_int()).unwrap_or(0)
}

/// `core.payload_tx` + `core.create_signed_tx` (wallet is the JSON wallet
/// record {algorithm, public_key, private_key, address}).
pub fn create_signed_tx(
    wallet: &Json,
    recipient: &str,
    amount: i128,
    nonce: i128,
    kind: &str,
    policy: Json,
    owner_address: Option<&str>,
    guardian_wallets: Option<&[Json]>,
) -> Result<Json, Reject> {
    create_signed_tx_impl(
        wallet,
        recipient,
        amount,
        nonce,
        kind,
        policy,
        owner_address,
        guardian_wallets,
        false,
        true,
    )
}

/// Transaction format v2 ("slim-v2") sibling of `create_signed_tx`
/// (design §2.3/§2.4): signs `DOMAIN_TX_V2`, guardian votes are
/// `{"address", "signature"}` over `DOMAIN_GUARDIAN_V2`, and the
/// sender `public_key` is carried only when `include_public_key`
/// (registration carriage — the account's first transaction).
#[allow(clippy::too_many_arguments)]
pub fn create_signed_tx_v2(
    wallet: &Json,
    recipient: &str,
    amount: i128,
    nonce: i128,
    kind: &str,
    policy: Json,
    owner_address: Option<&str>,
    guardian_wallets: Option<&[Json]>,
    include_public_key: bool,
) -> Result<Json, Reject> {
    create_signed_tx_impl(
        wallet,
        recipient,
        amount,
        nonce,
        kind,
        policy,
        owner_address,
        guardian_wallets,
        true,
        include_public_key,
    )
}

#[allow(clippy::too_many_arguments)]
fn create_signed_tx_impl(
    wallet: &Json,
    recipient: &str,
    amount: i128,
    nonce: i128,
    kind: &str,
    policy: Json,
    owner_address: Option<&str>,
    guardian_wallets: Option<&[Json]>,
    v2: bool,
    include_public_key: bool,
) -> Result<Json, Reject> {
    let sender = owner_address
        .map(|s| s.to_string())
        .unwrap_or_else(|| wallet.get("address").and_then(|v| v.as_str()).unwrap_or("").to_string());
    let mut tx = BTreeMap::new();
    tx.insert("chain_id".into(), Json::Str(CHAIN_ID.to_string()));
    tx.insert("kind".into(), Json::Str(kind.to_string()));
    tx.insert("sender".into(), Json::Str(sender));
    tx.insert("recipient".into(), Json::Str(recipient.to_string()));
    tx.insert("amount".into(), Json::Int(amount));
    tx.insert("nonce".into(), Json::Int(nonce));
    tx.insert("fee".into(), Json::Int(MIN_FEE));
    tx.insert("policy".into(), policy);
    let payload = Json::Object(tx.clone()).canonical();
    let alg = wallet.get("algorithm").and_then(|v| v.as_str()).unwrap_or("");
    let private = wallet.get("private_key").and_then(|v| v.as_str()).unwrap_or("");
    let mut message = if v2 { DOMAIN_TX_V2.to_vec() } else { DOMAIN_TX.to_vec() };
    message.extend_from_slice(&payload);
    let signature = sign(alg, private, &message)?;
    let mut auth = BTreeMap::new();
    auth.insert("algorithm".into(), Json::Str(alg.to_string()));
    if !v2 || include_public_key {
        auth.insert(
            "public_key".into(),
            wallet.get("public_key").cloned().unwrap_or(Json::Null),
        );
    }
    auth.insert("signature".into(), Json::Str(signature));
    if let Some(guardians) = guardian_wallets {
        let mut votes = Vec::new();
        let mut gmessage = if v2 {
            DOMAIN_GUARDIAN_V2.to_vec()
        } else {
            DOMAIN_GUARDIAN.to_vec()
        };
        gmessage.extend_from_slice(&payload);
        for w in guardians {
            let walg = w.get("algorithm").and_then(|v| v.as_str()).unwrap_or("");
            let wpriv = w.get("private_key").and_then(|v| v.as_str()).unwrap_or("");
            let mut vote = BTreeMap::new();
            if v2 {
                let wpk = w.get("public_key").and_then(|v| v.as_str()).unwrap_or("");
                vote.insert(
                    "address".into(),
                    Json::Str(address(walg, wpk)?),
                );
            } else {
                vote.insert("algorithm".into(), Json::Str(walg.to_string()));
                vote.insert(
                    "public_key".into(),
                    w.get("public_key").cloned().unwrap_or(Json::Null),
                );
            }
            vote.insert(
                "signature".into(),
                Json::Str(sign(walg, wpriv, &gmessage)?),
            );
            votes.push(Json::Object(vote));
        }
        auth.insert("guardian_votes".into(), Json::List(votes));
    }
    tx.insert("auth".into(), Json::Object(auth));
    Ok(Json::Object(tx))
}

/// `core.apply_tx`. Public entry point: runs the inner body and, on
/// overall success only, commits a staged v2 key registration
/// (design §2.5 step 6) into the final state — after any draft-swap
/// sub-applier has installed its result, so a rejected tx (including
/// a registration carriage) leaves no trace.
pub fn apply_tx(
    state: &mut Json,
    tx: &Json,
    block_height: i128,
    genesis_hash: Option<&str>,
) -> Result<(), Reject> {
    apply_tx_with_ctx(state, tx, block_height, genesis_hash, None)
}

/// v1.8.0: `apply_tx` with an optional per-block EVM context. On a state
/// carrying `evm_mode` the EVM kinds are handled by `evm_contract`
/// (receipts + block gas go into `ctx`); on every other state this is
/// exactly `apply_tx` (the dispatch returns `Ok(false)` untouched).
pub fn apply_tx_with_ctx(
    state: &mut Json,
    tx: &Json,
    block_height: i128,
    genesis_hash: Option<&str>,
    mut ctx: Option<&mut crate::evm_contract::EvmBlockCtx>,
) -> Result<(), Reject> {
    if crate::evm_contract::dispatch(state, tx, ctx.as_deref_mut(), block_height)? {
        return Ok(());
    }
    let pending = apply_tx_inner(state, tx, block_height, genesis_hash, ctx)?;
    if let Some((sender, alg, pk)) = pending {
        let mut record = BTreeMap::new();
        record.insert("algorithm".into(), Json::Str(alg));
        record.insert("public_key".into(), Json::Str(pk));
        set_in_map(state, "keys", &sender, Json::Object(record));
    }
    Ok(())
}

/// The `apply_tx` body. Returns the staged v2 registration
/// `(sender, algorithm, public_key)` when the tx carried a key for an
/// unregistered sender; the entry point writes it only on `Ok`.
fn apply_tx_inner(
    state: &mut Json,
    tx: &Json,
    block_height: i128,
    genesis_hash: Option<&str>,
    ctx: Option<&mut crate::evm_contract::EvmBlockCtx>,
) -> Result<Option<(String, String, String)>, Reject> {
    if tx.get("kind").and_then(|v| v.as_str()) == Some("evm_raw_transfer") {
        crate::evm::apply_evm_raw(state, tx, block_height)?;
        return Ok(None);
    }
    // Format dispatch on state (design §2.1): absent = v1,
    // "slim-v2" = v2, any other present value fails closed — checked
    // before the shared field-set / chain-kind checks, mirroring the
    // Python body order.
    let is_v2 = match state.get("tx_format") {
        None => false,
        Some(Json::Str(s)) if s == "slim-v2" => true,
        Some(_) => return Err(err("unknown tx format")),
    };
    // Stage 4 gate, same fail-closed shape: absent = resource sends
    // disabled (v1.8.2 behaviour), "send-resource-v1" = enabled, any
    // other present value fails closed.
    let resource_sends_enabled = match state.get("forte_resources") {
        None => false,
        Some(Json::Str(s)) if s == FORTE_RESOURCES_V1 => true,
        Some(_) => return Err(err("unknown forte resources mode")),
    };
    // Native ECDSA gate, same fail-closed shape: absent = ECDSA
    // accounts disabled (v1.8.2 behaviour), "ecdsa-secp256k1-v1" =
    // enabled, any other present value fails closed. While disabled,
    // every ECDSA identity resolution below fails at exactly the
    // point (and with exactly the error) it failed at before the
    // scheme existed, so flag-off behaviour is unchanged.
    let ecdsa_enabled = match state.get("ecdsa_mode") {
        None => false,
        Some(Json::Str(s)) if s == ECDSA_MODE_V1 => true,
        Some(_) => return Err(err("unknown ecdsa mode")),
    };
    if !tx.key_set_eq(&[
        "chain_id", "kind", "sender", "recipient", "amount", "nonce", "fee", "policy", "auth",
    ]) {
        return Err(err("unknown or missing tx fields"));
    }
    let kind = tx.get("kind").and_then(|v| v.as_str()).unwrap_or("");
    if tx.get("chain_id").and_then(|v| v.as_str()) != Some(CHAIN_ID) || !TX_KINDS.contains(&kind) {
        return Err(err("invalid chain or tx kind"));
    }
    let auth = tx.get("auth").unwrap();
    let sender = tx.get("sender").and_then(|v| v.as_str()).unwrap_or("").to_string();
    // Resolved identity: set by whichever head (v1 carried key / v2
    // registry resolution) ran; the shared tail below reads only
    // these, never the raw auth identity.
    let resolved_alg: String;
    let resolved_pk: String;
    let signer_addr: String;
    let mut pending_registration: Option<(String, String, String)> = None;
    // Signature payload: canonical(tx without auth), both formats.
    let mut unsigned = tx.as_map().unwrap().clone();
    unsigned.remove("auth");
    let signed_payload = Json::Object(unsigned).canonical();
    if !is_v2 {
        if !(auth.key_set_eq(&["algorithm", "public_key", "signature"])
            || auth.key_set_eq(&["algorithm", "public_key", "signature", "guardian_votes"]))
        {
            return Err(err("invalid auth structure"));
        }
        resolved_alg = auth
            .get("algorithm")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        resolved_pk = auth
            .get("public_key")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        if resolved_alg == crate::crypto::ECDSA && !ecdsa_enabled {
            return Err(err("invalid sender/public key"));
        }
        signer_addr =
            address(&resolved_alg, &resolved_pk).map_err(|_| err("invalid sender/public key"))?;
        if kind != "agent_transfer" && kind != "agent_call_contract" && sender != signer_addr {
            return Err(err("public key does not own sender address"));
        }
        // Signature over DOMAIN_TX + canonical(tx without auth).
        let mut message = DOMAIN_TX.to_vec();
        message.extend_from_slice(&signed_payload);
        let signature = auth.get("signature").and_then(|v| v.as_str()).unwrap_or("");
        if !verify(&resolved_alg, &resolved_pk, &message, signature) {
            return Err(err("invalid signature"));
        }
        // Guardian threshold flow (policy of the sender account).
        let empty_obj = Json::obj();
        let current_policy = state
            .get("policies")
            .and_then(|p| p.get(&sender))
            .unwrap_or(&empty_obj);
        let threshold = current_policy
            .get("guardian_threshold")
            .cloned()
            .unwrap_or(Json::Int(0));
        let votes = auth
            .get("guardian_votes")
            .cloned()
            .unwrap_or(Json::List(Vec::new()));
        if truthy(&threshold) {
            let guardians: Vec<(String, String)> = current_policy
                .get("guardians")
                .and_then(|g| g.as_list())
                .map(|list| {
                    list.iter()
                        .filter_map(|g| {
                            Some((
                                g.get("algorithm")?.as_str()?.to_string(),
                                g.get("public_key")?.as_str()?.to_string(),
                            ))
                        })
                        .collect()
                })
                .unwrap_or_default();
            let vote_list = votes
                .as_list()
                .ok_or_else(|| err("bad guardian approval list"))?;
            if vote_list.len() > guardians.len() {
                return Err(err("bad guardian approval list"));
            }
            let mut gmessage = DOMAIN_GUARDIAN.to_vec();
            gmessage.extend_from_slice(&signed_payload);
            let mut seen: Vec<(String, String)> = Vec::new();
            for vote in vote_list {
                if !vote.key_set_eq(&["algorithm", "public_key", "signature"]) {
                    return Err(err("malformed guardian approval"));
                }
                let identity = (
                    vote.get("algorithm").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                    vote.get("public_key").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                );
                if !guardians.contains(&identity) || seen.contains(&identity) {
                    return Err(err("unauthorized or duplicate guardian"));
                }
                let vsig = vote.get("signature").and_then(|v| v.as_str()).unwrap_or("");
                if (identity.0 == crate::crypto::ECDSA && !ecdsa_enabled)
                    || !verify(&identity.0, &identity.1, &gmessage, vsig)
                {
                    return Err(err("invalid guardian signature"));
                }
                seen.push(identity);
            }
            let needed = threshold.as_int().unwrap_or(0);
            if (seen.len() as i128) < needed {
                return Err(err("guardian approval threshold not reached"));
            }
        } else if truthy(&votes) {
            return Err(err("unexpected guardian approvals"));
        }
    } else {
        // ---- v2 head (design §2.5 steps 1–4) ----
        if !(auth.key_set_eq(&["algorithm", "signature"])
            || auth.key_set_eq(&["algorithm", "public_key", "signature"])
            || auth.key_set_eq(&["algorithm", "signature", "guardian_votes"])
            || auth.key_set_eq(&["algorithm", "public_key", "signature", "guardian_votes"]))
        {
            return Err(err("invalid auth structure"));
        }
        let is_agent = kind == "agent_transfer" || kind == "agent_call_contract";
        if is_agent && auth.get("public_key").is_some() {
            // Agent kinds never carry a key (§2.3): the grant in state
            // is the only resolution source.
            return Err(err("invalid auth structure"));
        }
        let auth_alg = auth.get("algorithm").and_then(|v| v.as_str()).unwrap_or("");
        let registry_entry = state.get("keys").and_then(|k| k.get(&sender)).cloned();
        if is_agent {
            let grant = state
                .get("agents")
                .and_then(|a| a.get(&sender))
                .ok_or_else(|| err("AI agent key not authorized"))?;
            let galg = grant.get("algorithm").and_then(|v| v.as_str()).unwrap_or("");
            let gpk = grant.get("public_key").and_then(|v| v.as_str()).unwrap_or("");
            if auth_alg != galg {
                return Err(err("invalid sender/public key"));
            }
            if galg == crate::crypto::ECDSA && !ecdsa_enabled {
                return Err(err("invalid sender/public key"));
            }
            signer_addr = address(galg, gpk).map_err(|_| err("invalid sender/public key"))?;
            resolved_alg = galg.to_string();
            resolved_pk = gpk.to_string();
        } else if let Some(carried) = auth.get("public_key") {
            let carried_pk = carried.as_str().unwrap_or("");
            if auth_alg == crate::crypto::ECDSA && !ecdsa_enabled {
                return Err(err("invalid sender/public key"));
            }
            let derived =
                address(auth_alg, carried_pk).map_err(|_| err("invalid sender/public key"))?;
            if sender != derived {
                return Err(err("public key does not own sender address"));
            }
            signer_addr = derived;
            match &registry_entry {
                None => {
                    pending_registration = Some((
                        sender.clone(),
                        auth_alg.to_string(),
                        carried_pk.to_string(),
                    ));
                }
                Some(entry) => {
                    let ealg = entry.get("algorithm").and_then(|v| v.as_str()).unwrap_or("");
                    let epk = entry.get("public_key").and_then(|v| v.as_str()).unwrap_or("");
                    if ealg != auth_alg || epk != carried_pk {
                        return Err(err("public key does not match registered key"));
                    }
                }
            }
            resolved_alg = auth_alg.to_string();
            resolved_pk = carried_pk.to_string();
        } else {
            let entry = registry_entry.ok_or_else(|| err("sender key not registered"))?;
            let ealg = entry.get("algorithm").and_then(|v| v.as_str()).unwrap_or("");
            let epk = entry.get("public_key").and_then(|v| v.as_str()).unwrap_or("");
            if auth_alg != ealg {
                return Err(err("algorithm does not match registered key"));
            }
            if ealg == crate::crypto::ECDSA && !ecdsa_enabled {
                return Err(err("invalid signature"));
            }
            resolved_alg = ealg.to_string();
            resolved_pk = epk.to_string();
            signer_addr = sender.clone();
        }
        // Verify over DOMAIN_TX_V2 + canonical(tx without auth).
        let mut message = DOMAIN_TX_V2.to_vec();
        message.extend_from_slice(&signed_payload);
        let signature = auth.get("signature").and_then(|v| v.as_str()).unwrap_or("");
        if !verify(&resolved_alg, &resolved_pk, &message, signature) {
            return Err(err("invalid signature"));
        }
        // Guardian flow: votes reference guardians by address,
        // resolved against the sender's current policy.
        let empty_obj = Json::obj();
        let current_policy = state
            .get("policies")
            .and_then(|p| p.get(&sender))
            .unwrap_or(&empty_obj);
        let threshold = current_policy
            .get("guardian_threshold")
            .cloned()
            .unwrap_or(Json::Int(0));
        let votes = auth
            .get("guardian_votes")
            .cloned()
            .unwrap_or(Json::List(Vec::new()));
        if truthy(&threshold) {
            let guardian_records: Vec<Json> = current_policy
                .get("guardians")
                .and_then(|g| g.as_list())
                .cloned()
                .unwrap_or_default();
            // address -> (algorithm, public_key) for resolvable records.
            let mut by_address: Vec<(String, String, String)> = Vec::new();
            for g in &guardian_records {
                let galg = g.get("algorithm").and_then(|v| v.as_str()).unwrap_or("");
                let gpk = g.get("public_key").and_then(|v| v.as_str()).unwrap_or("");
                if let Ok(addr) = address(galg, gpk) {
                    by_address.push((addr, galg.to_string(), gpk.to_string()));
                }
            }
            let vote_list = votes
                .as_list()
                .ok_or_else(|| err("bad guardian approval list"))?;
            if vote_list.len() > guardian_records.len() {
                return Err(err("bad guardian approval list"));
            }
            let mut gmessage = DOMAIN_GUARDIAN_V2.to_vec();
            gmessage.extend_from_slice(&signed_payload);
            let mut seen: Vec<String> = Vec::new();
            for vote in vote_list {
                if !vote.key_set_eq(&["address", "signature"]) {
                    return Err(err("malformed guardian approval"));
                }
                let vaddr = vote.get("address").and_then(|v| v.as_str()).unwrap_or("");
                let identity = by_address.iter().find(|(a, _, _)| a == vaddr);
                if identity.is_none() || seen.iter().any(|a| a == vaddr) {
                    return Err(err("unauthorized or duplicate guardian"));
                }
                let (_, galg, gpk) = identity.unwrap();
                let vsig = vote.get("signature").and_then(|v| v.as_str()).unwrap_or("");
                if (galg.as_str() == crate::crypto::ECDSA && !ecdsa_enabled)
                    || !verify(galg, gpk, &gmessage, vsig)
                {
                    return Err(err("invalid guardian signature"));
                }
                seen.push(vaddr.to_string());
            }
            let needed = threshold.as_int().unwrap_or(0);
            if (seen.len() as i128) < needed {
                return Err(err("guardian approval threshold not reached"));
            }
        } else if truthy(&votes) {
            return Err(err("unexpected guardian approvals"));
        }
    }
    let auth_alg = resolved_alg.as_str();
    let auth_pk = resolved_pk.as_str();
    let recipient = tx.get("recipient").and_then(|v| v.as_str()).unwrap_or("");
    if !forte::is_address(recipient) {
        return Err(err("invalid recipient"));
    }
    let recipient = recipient.to_string();
    check_int(tx.get("nonce").unwrap(), "nonce", false)?;
    check_int(tx.get("fee").unwrap(), "fee", true)?;
    if tx.get("fee").and_then(|v| v.as_int()) != Some(MIN_FEE) {
        return Err(err("fee must equal 1 for this prototype"));
    }
    check_int(tx.get("amount").unwrap(), "amount", true)?;
    let amount = tx.get("amount").and_then(|v| v.as_int()).unwrap_or(0);
    let nonce = tx.get("nonce").and_then(|v| v.as_int()).unwrap_or(0);
    let sender_balance = balance_of(state, &sender);
    if nonce != nonce_of(state, &sender) + 1 {
        return Err(err("nonce mismatch / replay"));
    }
    if tx.get("policy").and_then(|p| p.as_map()).is_none() {
        return Err(err("invalid policy"));
    }
    let policy = tx.get("policy").unwrap().clone();

    match kind {
        "delegate" | "undelegate" | "withdraw_delegated" | "distribute_staking_rewards"
        | "claim_staking_rewards" | "slash_equivocation" => {
            staking::apply_staking(state, tx, block_height, genesis_hash)?;
            return Ok(pending_registration);
        }
        "bridge_lock" | "bridge_mint" | "bridge_burn" | "bridge_release" => {
            bridge::apply_bridge(state, tx, block_height, genesis_hash)?;
            return Ok(pending_registration);
        }
        "stark_deposit" | "stark_spend" | "stark_withdraw" => {
            stark::apply_stark(state, tx, genesis_hash)?;
            return Ok(pending_registration);
        }
        "stark_v2_deposit" | "stark_v2_transfer" | "stark_v2_withdraw" => {
            crate::stark_v2::apply_stark_v2(state, tx, genesis_hash)?;
            return Ok(pending_registration);
        }
        "starkx_configure" | "starkx_deposit" | "starkx_sync" | "starkx_transfer"
        | "starkx_withdraw" => {
            crate::starkx::apply_starkx(state, tx, block_height, ctx)?;
            return Ok(pending_registration);
        }
        "amm_create_pool" | "amm_add_liquidity" | "amm_remove_liquidity" | "amm_swap" => {
            crate::amm::apply_amm(state, tx, block_height, genesis_hash)?;
            return Ok(pending_registration);
        }
        "stake" | "unstake" | "withdraw_stake" => {
            apply_stake_family(state, tx, block_height, &sender, sender_balance, amount)?;
            return Ok(pending_registration);
        }
        _ => {}
    }

    if kind == "evm_fund" {
        apply_evm_fund(state, tx, block_height, &sender, sender_balance, amount)?;
    } else if kind == "transfer" || kind == "agent_transfer" {
        apply_transfer(
            state, tx, block_height, &sender, &recipient, sender_balance, amount, &signer_addr,
            auth_alg, auth_pk,
        )?;
    } else {
        apply_admin_or_contract(
            state, tx, block_height, &sender, &recipient, sender_balance, amount, &signer_addr,
            auth_alg, auth_pk, &policy, resource_sends_enabled,
        )?;
    }
    // Common tail: fee + nonce (stake/bridge/stark families return earlier
    // and account for the fee inside their own draft swaps).
    let fee_pool = fee_pool_of(state);
    if let Some(map) = state.as_map_mut() {
        map.insert("fee_pool".into(), Json::Int(fee_pool + MIN_FEE));
    }
    set_in_map(state, "nonces", &sender, Json::Int(nonce));
    Ok(pending_registration)
}

fn apply_stake_family(
    state: &mut Json,
    tx: &Json,
    block_height: i128,
    sender: &str,
    sender_balance: i128,
    amount: i128,
) -> Result<(), Reject> {
    let kind = tx.get("kind").and_then(|v| v.as_str()).unwrap_or("");
    let policy = tx.get("policy").unwrap();
    if tx.get("recipient").and_then(|v| v.as_str()) != Some(sender) || truthy(policy) {
        return Err(err("staking must be self-addressed with no policy"));
    }
    if fee_pool_of(state) >= MAX_AMOUNT {
        return Err(err("fee pool overflow"));
    }
    let locked = state
        .get("stakes")
        .and_then(|s| s.get(sender))
        .and_then(|v| v.as_int())
        .unwrap_or(0);
    let queue: Vec<Json> = state
        .get("unbonding")
        .and_then(|u| u.get(sender))
        .and_then(|q| q.as_list())
        .cloned()
        .unwrap_or_default();
    match kind {
        "stake" => {
            if amount <= 0 || sender_balance < amount + MIN_FEE {
                return Err(err("invalid stake amount or insufficient balance"));
            }
            if locked > MAX_AMOUNT - amount {
                return Err(err("stake overflow"));
            }
            set_in_map(state, "stakes", sender, Json::Int(locked + amount));
            set_in_map(
                state,
                "balances",
                sender,
                Json::Int(sender_balance - amount - MIN_FEE),
            );
        }
        "unstake" => {
            if amount <= 0 || amount > locked || sender_balance < MIN_FEE {
                return Err(err("invalid unstake amount or insufficient fee balance"));
            }
            if queue.len() >= 32 {
                return Err(err("too many queued unbonding positions"));
            }
            set_in_map(state, "stakes", sender, Json::Int(locked - amount));
            let mut entry = BTreeMap::new();
            entry.insert("amount".into(), Json::Int(amount));
            entry.insert(
                "unlock_height".into(),
                Json::Int(block_height + UNBONDING_BLOCKS),
            );
            let mut new_queue = queue;
            new_queue.push(Json::Object(entry));
            set_in_map(state, "unbonding", sender, Json::List(new_queue));
            set_in_map(
                state,
                "balances",
                sender,
                Json::Int(sender_balance - MIN_FEE),
            );
        }
        _ => {
            // withdraw_stake
            if amount != 0 || sender_balance < MIN_FEE {
                return Err(err("withdraw_stake needs amount=0 and a fee balance"));
            }
            let ready: Vec<&Json> = queue
                .iter()
                .filter(|x| {
                    x.get("unlock_height").and_then(|v| v.as_int()).unwrap_or(0) <= block_height
                })
                .collect();
            if ready.is_empty() {
                return Err(err("no mature unbonding funds"));
            }
            let credit: i128 = ready
                .iter()
                .map(|x| x.get("amount").and_then(|v| v.as_int()).unwrap_or(0))
                .sum();
            if sender_balance > MAX_AMOUNT - credit {
                return Err(err("staking withdrawal overflow"));
            }
            let remaining: Vec<Json> = queue
                .into_iter()
                .filter(|x| {
                    x.get("unlock_height").and_then(|v| v.as_int()).unwrap_or(0) > block_height
                })
                .collect();
            set_in_map(state, "unbonding", sender, Json::List(remaining));
            set_in_map(
                state,
                "balances",
                sender,
                Json::Int(sender_balance + credit - MIN_FEE),
            );
        }
    }
    let fee_pool = fee_pool_of(state);
    if let Some(map) = state.as_map_mut() {
        map.insert("fee_pool".into(), Json::Int(fee_pool + MIN_FEE));
    }
    let nonce = tx.get("nonce").and_then(|v| v.as_int()).unwrap_or(0);
    set_in_map(state, "nonces", sender, Json::Int(nonce));
    Ok(())
}

fn apply_evm_fund(
    state: &mut Json,
    tx: &Json,
    block_height: i128,
    sender: &str,
    sender_balance: i128,
    amount: i128,
) -> Result<(), Reject> {
    let policy = tx.get("policy").unwrap();
    let evm_addr = policy.get("evm_address");
    let valid = tx.get("recipient").and_then(|v| v.as_str()) == Some(sender)
        && policy.key_set_eq(&["evm_address"])
        && evm_addr
            .and_then(|v| v.as_str())
            .map(|a| bridge::validate_evm_address(a))
            .unwrap_or(false)
        && evm_addr
            .and_then(|v| v.as_str())
            .map(|a| a.to_lowercase())
            .as_deref()
            != Some("0x0000000000000000000000000000000000000000")
        && amount > 0;
    if !valid {
        return Err(err(
            "evm_fund requires owner-signed self-address and valid EVM destination",
        ));
    }
    let target = evm_addr.unwrap().as_str().unwrap().to_lowercase();
    if let Some(policy) = state.get("policies").and_then(|p| p.get(sender)).cloned() {
        let last = state
            .get("last_transfer_height")
            .and_then(|l| l.get(sender))
            .and_then(|v| v.as_int());
        execute_policy(
            &policy,
            amount,
            &target,
            block_height,
            last,
            sender_balance,
            MIN_FEE,
        )?;
    }
    if sender_balance < amount + MIN_FEE {
        return Err(err("insufficient native funds for EVM deposit"));
    }
    if state
        .get("evm_balances")
        .and_then(|b| b.get(&target))
        .and_then(|v| v.as_int())
        .unwrap_or(0)
        > MAX_AMOUNT - amount
    {
        return Err(err("EVM deposit overflow"));
    }
    set_in_map(
        state,
        "balances",
        sender,
        Json::Int(sender_balance - amount - MIN_FEE),
    );
    let current = state
        .get("evm_balances")
        .and_then(|b| b.get(&target))
        .and_then(|v| v.as_int())
        .unwrap_or(0);
    set_in_map(state, "evm_balances", &target, Json::Int(current + amount));
    set_in_map(
        state,
        "last_transfer_height",
        sender,
        Json::Int(block_height),
    );
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn apply_transfer(
    state: &mut Json,
    tx: &Json,
    block_height: i128,
    sender: &str,
    recipient: &str,
    sender_balance: i128,
    amount: i128,
    signer_addr: &str,
    auth_alg: &str,
    auth_pk: &str,
) -> Result<(), Reject> {
    let kind = tx.get("kind").and_then(|v| v.as_str()).unwrap_or("");
    let policy = tx.get("policy").unwrap();
    if truthy(policy) || amount == 0 {
        return Err(err("invalid transfer payload"));
    }
    let mut agent: Option<Json> = None;
    if kind == "agent_transfer" {
        let record = state.get("agents").and_then(|a| a.get(sender)).cloned();
        // Resolved identity (design §2.5 step 5): in v1 this is the
        // carried auth identity; in v2 it is the grant identity the
        // head resolved — the comparison is identical either way.
        let authorized = record.as_ref().map(|a| {
            a.get("algorithm").and_then(|v| v.as_str()) == Some(auth_alg)
                && a.get("public_key").and_then(|v| v.as_str()) == Some(auth_pk)
        });
        if record.is_none() || authorized != Some(true) {
            return Err(err("AI agent key not authorized"));
        }
        let record = record.unwrap();
        if block_height
            > record
                .get("expires_height")
                .and_then(|v| v.as_int())
                .unwrap_or(0)
        {
            return Err(err("AI agent delegation expired"));
        }
        if amount
            > record
                .get("max_transfer")
                .and_then(|v| v.as_int())
                .unwrap_or(0)
        {
            return Err(err("AI agent transfer limit exceeded"));
        }
        let allow = record
            .get("allow_recipients")
            .and_then(|v| v.as_list())
            .cloned()
            .unwrap_or_default();
        if !allow.is_empty()
            && !allow.iter().any(|a| a.as_str() == Some(recipient))
        {
            return Err(err("AI agent recipient not allowed"));
        }
        agent = Some(record);
    }
    let _ = signer_addr;
    if let Some(policy) = state.get("policies").and_then(|p| p.get(sender)).cloned() {
        let last = state
            .get("last_transfer_height")
            .and_then(|l| l.get(sender))
            .and_then(|v| v.as_int());
        execute_policy(
            &policy,
            amount,
            recipient,
            block_height,
            last,
            sender_balance,
            MIN_FEE,
        )?;
    }
    if sender_balance < amount + MIN_FEE {
        return Err(err("insufficient funds"));
    }
    if state
        .get("contracts")
        .and_then(|c| c.get(recipient))
        .is_some()
    {
        return Err(err(
            "native transfer to contract without withdraw entrypoint is disabled",
        ));
    }
    let mut spent: i128 = 0;
    if kind == "agent_transfer" {
        spent = state
            .get("agent_spent")
            .and_then(|s| s.get(sender))
            .and_then(|v| v.as_int())
            .unwrap_or(0);
        let cap = agent
            .as_ref()
            .and_then(|a| a.get("max_total"))
            .and_then(|v| v.as_int())
            .unwrap_or(MAX_AMOUNT);
        if spent > cap - amount {
            return Err(err("AI agent cumulative limit exceeded"));
        }
    }
    if recipient == sender {
        set_in_map(
            state,
            "balances",
            sender,
            Json::Int(sender_balance - MIN_FEE),
        );
    } else {
        let receiver_balance = balance_of(state, recipient);
        if receiver_balance > MAX_AMOUNT - amount {
            return Err(err("recipient balance overflow"));
        }
        // transfer_verify hook: default-off in Python and treated as
        // disabled here (documented in the design doc).
        set_in_map(
            state,
            "balances",
            sender,
            Json::Int(sender_balance - amount - MIN_FEE),
        );
        set_in_map(
            state,
            "balances",
            recipient,
            Json::Int(receiver_balance + amount),
        );
    }
    set_in_map(
        state,
        "last_transfer_height",
        sender,
        Json::Int(block_height),
    );
    if kind == "agent_transfer" {
        set_in_map(state, "agent_spent", sender, Json::Int(spent + amount));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn apply_admin_or_contract(
    state: &mut Json,
    tx: &Json,
    block_height: i128,
    sender: &str,
    recipient: &str,
    sender_balance: i128,
    amount: i128,
    signer_addr: &str,
    auth_alg: &str,
    auth_pk: &str,
    policy: &Json,
    resource_sends_enabled: bool,
) -> Result<(), Reject> {
    let kind = tx.get("kind").and_then(|v| v.as_str()).unwrap_or("");
    if amount != 0
        || (kind != "call_contract" && kind != "agent_call_contract" && recipient != sender)
    {
        return Err(err(
            "contract/admin transactions require amount=0 and correct recipient",
        ));
    }
    if sender_balance < MIN_FEE {
        return Err(err("insufficient admin fee"));
    }
    let nonce = tx.get("nonce").and_then(|v| v.as_int()).unwrap_or(0);
    match kind {
        "deploy_contract" => {
            // Stage 4 gate: with resource sends disabled the deploy
            // payload rule is the original v1.8.2 one (exactly
            // ["program"]) and none of the asset_policy logic below
            // runs; enabled, the Stage 4 rule also admits a signed
            // "asset_policy" member.
            if resource_sends_enabled {
                if !policy.key_set_eq(&["program"]) && !policy.key_set_eq(&["program", "asset_policy"]) {
                    return Err(err("invalid FORTE deployment payload"));
                }
            } else if !policy.key_set_eq(&["program"]) {
                return Err(err("invalid FORTE deployment payload"));
            }
            let program = policy.get("program").unwrap().clone();
            forte::verify_program(&program)
                .map_err(|e| Reject::new(format!("invalid FORTE contract: {}", e.0)))?;
            if forte::required_algorithm(&program) == Some(crypto::PQC) && auth_alg != crypto::PQC
            {
                return Err(err(
                    "FORTE v4 contract deployment requires activated PQ signature",
                ));
            }
            let contract_address = forte::derived_address(sender, nonce)
                .map_err(|e| Reject::new(format!("invalid FORTE contract: {}", e.0)))?;
            if state.get("contracts").and_then(|c| c.get(&contract_address)).is_some()
                || state.get("balances").and_then(|b| b.get(&contract_address)).is_some()
            {
                return Err(err("contract address collision"));
            }
            let asset_policy = if resource_sends_enabled {
                policy.get("asset_policy")
            } else {
                None
            };
            let sends = resource_sends_enabled && program.get("functions").and_then(Json::as_map)
                .is_some_and(|functions| functions.values().any(|f| {
                    f.get("code").is_some_and(forte::contains_resource_send)
                }));
            if sends && asset_policy.is_none() {
                return Err(err("resource send contract requires a signed asset policy"));
            }
            if let Some(asset_policy) = asset_policy {
                contract::validate_asset_policy(asset_policy, &program, &contract_address)?;
            }
            let mut initial_storage = BTreeMap::new();
            if let Some(fields) = program.get("state").and_then(|s| s.as_map()) {
                for (name, desc) in fields {
                    initial_storage.insert(
                        name.clone(),
                        desc.get("initial").cloned().unwrap_or(Json::Null),
                    );
                }
            }
            let initial_storage = Json::Object(initial_storage);
            forte::check_invariants(&program, &initial_storage).map_err(|e| {
                Reject::new(format!("FORTE initial invariant failed: {}", e.0))
            })?;
            let mut record = BTreeMap::new();
            record.insert("owner".into(), Json::Str(sender.to_string()));
            if let Some(asset_policy) = asset_policy {
                record.insert("asset_policy".into(), asset_policy.clone());
            }
            record.insert("program".into(), program);
            record.insert("storage".into(), initial_storage);
            set_in_map(state, "contracts", &contract_address, Json::Object(record));
        }
        "call_contract" | "agent_call_contract" => {
            if !policy.key_set_eq(&["function", "args", "gas_limit"]) {
                return Err(err("invalid FORTE call payload"));
            }
            let instance = state
                .get("contracts")
                .and_then(|c| c.get(recipient))
                .cloned()
                .ok_or_else(|| err("unknown FORTE contract"))?;
            let delegated = kind == "agent_call_contract";
            if delegated {
                let grant = state.get("agents").and_then(|a| a.get(sender)).cloned();
                let authorized = grant.as_ref().map(|g| {
                    g.get("algorithm").and_then(|v| v.as_str()) == Some(auth_alg)
                        && g.get("public_key").and_then(|v| v.as_str()) == Some(auth_pk)
                });
                if grant.is_none() || authorized != Some(true) {
                    return Err(err("AI agent key not authorized"));
                }
                let grant = grant.unwrap();
                if block_height
                    > grant.get("expires_height").and_then(|v| v.as_int()).unwrap_or(0)
                {
                    return Err(err("AI agent delegation expired"));
                }
                let scope = AgentCallScope::from_grant(&grant)?
                    .ok_or_else(|| err("AI contract calls not enabled"))?;
                scope.authorize(
                    recipient,
                    policy.get("function").and_then(|v| v.as_str()).unwrap_or(""),
                    policy.get("gas_limit").unwrap_or(&Json::Null),
                    grant.get("calls_used").unwrap_or(&Json::Int(0)),
                )?;
                scope.authorize_call_graph(
                    state.get("contracts").unwrap(),
                    recipient,
                    policy.get("function").and_then(|v| v.as_str()).unwrap_or(""),
                )?;
            }
            if forte::required_algorithm(instance.get("program").unwrap_or(&Json::Null))
                == Some(crypto::PQC)
                && auth_alg != crypto::PQC
            {
                return Err(err("FORTE v4 contract call requires activated PQ signature"));
            }
            let caller = if delegated { signer_addr } else { sender };
            let (writes, used, result, events) = contract::execute_call_writes(
                state.get("contracts").unwrap(),
                recipient,
                policy.get("function").and_then(|v| v.as_str()).unwrap_or(""),
                policy.get("args").unwrap_or(&Json::Null),
                caller,
                block_height,
                policy.get("gas_limit").unwrap_or(&Json::Null),
                resource_sends_enabled,
            )
            .map_err(|e| Reject::new(format!("FORTE call reverted: {}", e.0)))?;
            contract::apply_writes(state.get_mut("contracts").unwrap(), writes);
            if delegated {
                let used_calls = state
                    .get("agents")
                    .and_then(|a| a.get(sender))
                    .and_then(|g| g.get("calls_used"))
                    .and_then(|v| v.as_int())
                    .unwrap_or(0);
                if let Some(grant) = state
                    .get_mut("agents")
                    .and_then(|a| a.get_mut(sender))
                {
                    if let Some(map) = grant.as_map_mut() {
                        map.insert("calls_used".into(), Json::Int(used_calls + 1));
                    }
                }
            }
            let version = state
                .get("contracts")
                .and_then(|c| c.get(recipient))
                .and_then(|i| i.get("program"))
                .map(|p| forte::program_version(p))
                .unwrap_or(0);
            if (2..=5).contains(&version) {
                let mut last_call = BTreeMap::new();
                last_call.insert(
                    "function".into(),
                    policy.get("function").cloned().unwrap_or(Json::Null),
                );
                last_call.insert("caller".into(), Json::Str(caller.to_string()));
                last_call.insert(
                    "delegated_owner".into(),
                    if delegated {
                        Json::Str(sender.to_string())
                    } else {
                        Json::Null
                    },
                );
                last_call.insert("block_height".into(), Json::Int(block_height));
                last_call.insert("gas_used".into(), Json::Int(used));
                last_call.insert("return_value".into(), result);
                last_call.insert("events".into(), Json::List(events));
                if let Some(instance) = state
                    .get_mut("contracts")
                    .and_then(|c| c.get_mut(recipient))
                {
                    if let Some(map) = instance.as_map_mut() {
                        map.insert("last_call".into(), Json::Object(last_call));
                    }
                }
            }
        }
        "set_policy" => {
            validate_policy(policy)?;
            let mut guardian_ids: Vec<(String, String)> = Vec::new();
            if let Some(list) = policy.get("guardians").and_then(|g| g.as_list()) {
                for g in list {
                    guardian_ids.push((
                        g.get("algorithm").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                        g.get("public_key").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                    ));
                }
            }
            if guardian_ids.contains(&(auth_alg.to_string(), auth_pk.to_string())) {
                return Err(err("owner cannot also be its own guardian"));
            }
            set_in_map(state, "policies", sender, policy.clone());
        }
        "grant_agent" => {
            validate_agent(policy, block_height)?;
            set_in_map(state, "agents", sender, policy.clone());
            if policy.get("allowed_calls").is_some() {
                if let Some(grant) = state.get_mut("agents").and_then(|a| a.get_mut(sender)) {
                    if let Some(map) = grant.as_map_mut() {
                        map.insert("calls_used".into(), Json::Int(0));
                    }
                }
            }
            set_in_map(state, "agent_spent", sender, Json::Int(0));
        }
        "revoke_agent" => {
            if truthy(policy) {
                return Err(err("revoke_agent accepts empty payload only"));
            }
            if let Some(map) = state.get_mut("agents").and_then(|a| a.as_map_mut()) {
                map.remove(sender);
            }
            if let Some(map) = state.get_mut("agent_spent").and_then(|a| a.as_map_mut()) {
                map.remove(sender);
            }
        }
        _ => return Err(err("invalid chain or tx kind")),
    }
    // Python: state["balances"][sender] -= MIN_FEE (the fee check above
    // guarantees the key exists with at least MIN_FEE).
    set_in_map(
        state,
        "balances",
        sender,
        Json::Int(sender_balance - MIN_FEE),
    );
    Ok(())
}

/// `core.state_root`.
pub fn state_root(state: &Json) -> String {
    digest(state)
}

/// `core.make_genesis` — returns the chain dict {genesis, blocks, state,
/// total_supply} (no `origin`; persistence layers add it).
pub fn make_genesis(
    initial_address: &str,
    validators: &[Json],
    supply: i128,
    native_symbol: Option<&str>,
    tx_format: Option<&str>,
) -> Result<Json, Reject> {
    make_genesis_ext(initial_address, validators, supply, native_symbol, tx_format, None, None, None)
}

/// v1.8.0: `make_genesis` with the optional EVM flag. `evm_mode = None`
/// is byte-identical to v1.7.x; `Some("evm-cancun-v1")` (requires
/// `tx_format = "slim-v2"`) adds `evm_mode` to genesis and state plus the
/// empty `evm_codes` / `evm_code_hash` / `evm_storage` maps.
///
/// Stage 4: the trailing `forte_resources` flag works the same way —
/// `None` is byte-identical to before; `Some("send-resource-v1")` adds
/// `forte_resources` to genesis and state and enables signed
/// `asset_policy` deployments and SEND_RESOURCE execution. Unlike
/// `evm_mode` it does NOT require slim-v2 (the isolated Stage 4 genesis
/// carries no `tx_format`).
///
/// Native ECDSA: the trailing `ecdsa_mode` flag works the same way —
/// `None` is byte-identical to before; `Some("ecdsa-secp256k1-v1")`
/// adds `ecdsa_mode` to genesis and state and admits native
/// secp256k1 accounts in the apply paths. Like `forte_resources` it
/// does NOT require slim-v2.
pub fn make_genesis_ext(
    initial_address: &str,
    validators: &[Json],
    supply: i128,
    native_symbol: Option<&str>,
    tx_format: Option<&str>,
    evm_mode: Option<&str>,
    forte_resources: Option<&str>,
    ecdsa_mode: Option<&str>,
) -> Result<Json, Reject> {
    if let Some(mode) = evm_mode {
        if mode != crate::evm_contract::EVM_MODE_V1 {
            return Err(err("unknown evm mode"));
        }
        if tx_format != Some("slim-v2") {
            return Err(err("evm mode requires tx format slim-v2"));
        }
    }
    if let Some(mode) = forte_resources {
        if mode != FORTE_RESOURCES_V1 {
            return Err(err("unknown forte resources mode"));
        }
    }
    if let Some(mode) = ecdsa_mode {
        if mode != ECDSA_MODE_V1 {
            return Err(err("unknown ecdsa mode"));
        }
    }
    if validators.len() != 4 && validators.len() != 7 {
        return Err(err("hardened devnet needs 4 or 7 valid validator identities"));
    }
    let mut seen: Vec<(String, String)> = Vec::new();
    for v in validators {
        if !v.key_set_eq(&["algorithm", "public_key"]) {
            return Err(err("hardened devnet needs 4 or 7 valid validator identities"));
        }
        let member = (
            v.get("algorithm").and_then(|x| x.as_str()).unwrap_or("").to_string(),
            v.get("public_key").and_then(|x| x.as_str()).unwrap_or("").to_string(),
        );
        if seen.contains(&member) {
            return Err(err("validators must be unique"));
        }
        address(&member.0, &member.1)?;
        seen.push(member);
    }
    check_int(&Json::Int(supply), "genesis supply", false)?;
    if let Some(symbol) = native_symbol {
        if symbol != "FYX" || supply != 500_000_000 {
            return Err(err("FYX research genesis requires exactly 500,000,000 native units"));
        }
    }
    if !forte::is_address(initial_address) {
        return Err(err("invalid genesis allocation address"));
    }
    let mut state = BTreeMap::new();
    let mut balances = BTreeMap::new();
    balances.insert(initial_address.to_string(), Json::Int(supply));
    state.insert("balances".into(), Json::Object(balances));
    for field in [
        "nonces",
        "policies",
        "agents",
        "agent_spent",
        "last_transfer_height",
        "contracts",
        "evm_balances",
        "evm_nonces",
    ] {
        state.insert(field.into(), Json::obj());
    }
    state.insert("fee_pool".into(), Json::Int(0));
    if let Some(format) = tx_format {
        // Transaction format selection (design §2.1/§2.2): the flag
        // rides in state; "slim-v2" additionally births the key
        // registry with one entry per genesis validator. Any other
        // value is recorded verbatim (no registry) so replay of such
        // a genesis mismatches/fails closed rather than silently
        // accepting — make_genesis itself does not reject it here
        // (the Python constructor raises ValueError for values its
        // callers can produce; this branch is unreachable from a
        // well-formed genesis and exists for tamper evidence).
        state.insert("tx_format".into(), Json::Str(format.to_string()));
        if format == "slim-v2" {
            let mut keys = BTreeMap::new();
            for (alg, pk) in &seen {
                let addr = address(alg, pk)?;
                let mut record = BTreeMap::new();
                record.insert("algorithm".into(), Json::Str(alg.clone()));
                record.insert("public_key".into(), Json::Str(pk.clone()));
                keys.insert(addr, Json::Object(record));
            }
            state.insert("keys".into(), Json::Object(keys));
        }
    }
    if native_symbol == Some("FYX") {
        let registry = staking::init_registry(validators)?;
        if let Json::Object(extra) = registry {
            for (k, v) in extra {
                state.insert(k, v);
            }
        }
        // STARK pools (v1 + v2) are part of FYX genesis state (mirrors
        // fortress/core.py make_genesis): every reconstruction path —
        // verify_chain, verified history sync, this crate's verifier —
        // replays from make_genesis, so the pools must be born here
        // rather than in a setup step only some paths would run.
        let mut state_json = Json::Object(state);
        crate::stark::init_pool(
            &mut state_json,
            crate::stark_v2::POOL_DEPTH,
            crate::stark_v2::ROOT_WINDOW,
        )?;
        crate::stark_v2::init_pool_v2(
            &mut state_json,
            crate::stark_v2::POOL_DEPTH,
            crate::stark_v2::ROOT_WINDOW,
        )?;
        state = match state_json {
            Json::Object(map) => map,
            _ => unreachable!(),
        };
    }
    if let Some(mode) = evm_mode {
        state.insert("evm_mode".into(), Json::Str(mode.to_string()));
        for field in ["evm_codes", "evm_code_hash", "evm_storage"] {
            state.insert(field.into(), Json::obj());
        }
    }
    if let Some(mode) = forte_resources {
        state.insert("forte_resources".into(), Json::Str(mode.to_string()));
    }
    if let Some(mode) = ecdsa_mode {
        state.insert("ecdsa_mode".into(), Json::Str(mode.to_string()));
    }
    let state = Json::Object(state);
    let mut genesis = BTreeMap::new();
    genesis.insert("chain_id".into(), Json::Str(CHAIN_ID.to_string()));
    genesis.insert("height".into(), Json::Int(0));
    genesis.insert("parent_hash".into(), Json::Str("0".repeat(64)));
    genesis.insert("transactions".into(), Json::List(Vec::new()));
    genesis.insert("tx_root".into(), Json::Str(merkle_root(&[])?));
    genesis.insert("state_root".into(), Json::Str(state_root(&state)));
    genesis.insert(
        "shard_roots".into(),
        Json::List(
            partition_roots(&state, 4)?
                .into_iter()
                .map(Json::Str)
                .collect(),
        ),
    );
    genesis.insert(
        "validator_set".into(),
        Json::List(validators.to_vec()),
    );
    if let Some(symbol) = native_symbol {
        genesis.insert("native_symbol".into(), Json::Str(symbol.to_string()));
    }
    if let Some(format) = tx_format {
        genesis.insert("tx_format".into(), Json::Str(format.to_string()));
    }
    if let Some(mode) = evm_mode {
        genesis.insert("evm_mode".into(), Json::Str(mode.to_string()));
    }
    if let Some(mode) = forte_resources {
        genesis.insert("forte_resources".into(), Json::Str(mode.to_string()));
    }
    if let Some(mode) = ecdsa_mode {
        genesis.insert("ecdsa_mode".into(), Json::Str(mode.to_string()));
    }
    if native_symbol == Some("FYX") {
        genesis.insert(
            "voting_mode".into(),
            Json::Str("stake-weighted-v1".to_string()),
        );
    }
    let hash = digest(&Json::Object(genesis.clone()));
    genesis.insert("hash".into(), Json::Str(hash));
    let mut chain = BTreeMap::new();
    chain.insert("genesis".into(), Json::Object(genesis));
    chain.insert("blocks".into(), Json::List(Vec::new()));
    chain.insert("state".into(), state);
    chain.insert("total_supply".into(), Json::Int(supply));
    Ok(Json::Object(chain))
}

// ---------------------------------------------------------------------------
// Parallel signature pre-verification (performance only; never changes
// any accept/reject outcome — see docs/PARALLEL_VERIFY_20261118.md).
//
// Signature verification is the one per-transaction cost that is a pure
// function of the transaction alone: `apply_tx` checks the sender
// signature over DOMAIN_TX + canonical(tx without auth), and any
// guardian votes over DOMAIN_GUARDIAN + the same payload.  Neither
// input depends on ledger state.  A block's signatures can therefore
// be verified up front, in parallel, purely to warm the positive-only
// verification cache in `crypto::verify`.  Block application itself is
// untouched: `apply_tx` still runs strictly sequentially in block
// order and re-derives every verdict at exactly the same program point
// as before (a cache hit for valid signatures; a full re-verification
// for invalid ones, which are never cached).  The first failure in
// block order — and its error string — is therefore identical to the
// purely sequential node, and no outcome can depend on thread
// scheduling: each job's verdict is a deterministic function of
// (algorithm, public key, message, signature), jobs are assigned to
// threads in static contiguous chunks, and results are collected back
// by job index.
//
// The pre-pass may verify signatures of transactions that sequential
// application would reject earlier (or never reach).  That wastes a
// bounded amount of CPU and cannot change any outcome: a cache entry
// asserts only the true fact that one exact signature over one exact
// message under one exact key verified successfully once.
// ---------------------------------------------------------------------------

/// Below this many signature jobs the pre-pass runs inline:
/// thread-spawn overhead would dominate the saving.
const PARALLEL_VERIFY_MIN_JOBS: usize = 8;

/// Worker count for the parallel pre-pass, resolved from the
/// environment at every call (the same pattern as the node's
/// `FORTYX_NODE_EXEC` route).  `FORTYX_VERIFY_THREADS=1` forces the
/// sequential path (A/B measurement and escape hatch); any other
/// positive integer is taken as the worker count (capped at 256).
/// Unset or invalid: the machine's available parallelism (capped
/// at 16).
pub fn verify_threads() -> usize {
    match std::env::var("FORTYX_VERIFY_THREADS") {
        Ok(value) => match value.trim().parse::<usize>() {
            Ok(n) if n >= 1 => n.min(256),
            _ => default_verify_threads(),
        },
        Err(_) => default_verify_threads(),
    }
}

fn default_verify_threads() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .min(16)
}

/// One signature-verification job: (algorithm, public key hex,
/// message, signature hex) — exactly the arguments `apply_tx` passes
/// to `crypto::verify`.
type VerifyJob = (String, String, Vec<u8>, String);

/// Extract every signature job a block's sequential application could
/// perform, in block order: per transaction the sender signature
/// first, then its guardian votes in order.  The derivation mirrors
/// `apply_tx` line for line (same field defaults, same payload).
/// `evm_raw_transfer` is skipped — it takes the ECDSA-recovery path in
/// `crate::evm`, not `crypto::verify`.  Transactions whose shape
/// `apply_tx` would reject before reaching a signature check simply
/// contribute the job their (defaulted) fields imply, or none.
fn signature_jobs(txs: &[Json]) -> Vec<VerifyJob> {
    let mut jobs = Vec::new();
    for tx in txs {
        if tx.get("kind").and_then(|v| v.as_str()) == Some("evm_raw_transfer") {
            continue;
        }
        let unsigned = match tx.as_map() {
            Some(map) => {
                let mut unsigned = map.clone();
                unsigned.remove("auth");
                unsigned
            }
            None => continue,
        };
        let signed_payload = Json::Object(unsigned).canonical();
        let auth = match tx.get("auth") {
            Some(auth) => auth,
            None => continue,
        };
        let mut message = DOMAIN_TX.to_vec();
        message.extend_from_slice(&signed_payload);
        jobs.push((
            auth.get("algorithm").and_then(|v| v.as_str()).unwrap_or("").to_string(),
            auth.get("public_key").and_then(|v| v.as_str()).unwrap_or("").to_string(),
            message,
            auth.get("signature").and_then(|v| v.as_str()).unwrap_or("").to_string(),
        ));
        if let Some(votes) = auth.get("guardian_votes").and_then(|v| v.as_list()) {
            let mut gmessage = DOMAIN_GUARDIAN.to_vec();
            gmessage.extend_from_slice(&signed_payload);
            for vote in votes {
                jobs.push((
                    vote.get("algorithm").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                    vote.get("public_key").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                    gmessage.clone(),
                    vote.get("signature").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                ));
            }
        }
    }
    jobs
}

/// Derive the signature jobs of a v2 ("slim-v2") block (design §2.7).
/// Sender keys are resolved exactly as `apply_tx` resolves them —
/// agent grants from the pre-block `state["agents"]`, carriage keys
/// from the tx itself, all other senders from the pre-block registry
/// updated by an in-block overlay of carriage registrations walked
/// in block order — and guardian keys from the PRE-BLOCK policy of
/// each sender only (an in-block `set_policy` is deliberately not
/// reflected).  Unresolvable jobs are skipped: the pre-pass is
/// performance-only, so a skipped or stale job is a cache miss in
/// `apply_tx`, never a different verdict.
pub fn signature_jobs_v2(state: &Json, txs: &[Json]) -> Vec<VerifyJob> {
    let mut jobs = Vec::new();
    // In-block overlay, seeded from the pre-block registry.
    let mut overlay: std::collections::HashMap<String, (String, String)> =
        std::collections::HashMap::new();
    if let Some(keys) = state.get("keys").and_then(|k| k.as_map()) {
        for (addr, entry) in keys {
            if let (Some(a), Some(p)) = (
                entry.get("algorithm").and_then(|v| v.as_str()),
                entry.get("public_key").and_then(|v| v.as_str()),
            ) {
                overlay.insert(addr.clone(), (a.to_string(), p.to_string()));
            }
        }
    }
    for tx in txs {
        if tx.get("kind").and_then(|v| v.as_str()) == Some("evm_raw_transfer") {
            continue;
        }
        let unsigned = match tx.as_map() {
            Some(map) => {
                let mut unsigned = map.clone();
                unsigned.remove("auth");
                unsigned
            }
            None => continue,
        };
        let signed_payload = Json::Object(unsigned).canonical();
        let auth = match tx.get("auth") {
            Some(auth) => auth,
            None => continue,
        };
        let kind = tx.get("kind").and_then(|v| v.as_str()).unwrap_or("");
        let sender = tx.get("sender").and_then(|v| v.as_str()).unwrap_or("");
        let is_agent = kind == "agent_transfer" || kind == "agent_call_contract";
        let sender_key: Option<(String, String)> = if is_agent {
            state
                .get("agents")
                .and_then(|a| a.get(sender))
                .and_then(|g| {
                    Some((
                        g.get("algorithm")?.as_str()?.to_string(),
                        g.get("public_key")?.as_str()?.to_string(),
                    ))
                })
        } else if let Some(carried) = auth.get("public_key") {
            let carried_key = (
                auth.get("algorithm").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                carried.as_str().unwrap_or("").to_string(),
            );
            let job_key = carried_key.clone();
            // The overlay learns the carriage AFTER this tx's job is
            // derived (the job above uses the carried key itself).
            overlay.insert(sender.to_string(), carried_key);
            Some(job_key)
        } else {
            overlay.get(sender).cloned()
        };
        if let Some((alg, pk)) = sender_key {
            let mut message = DOMAIN_TX_V2.to_vec();
            message.extend_from_slice(&signed_payload);
            jobs.push((
                alg,
                pk,
                message,
                auth.get("signature").and_then(|v| v.as_str()).unwrap_or("").to_string(),
            ));
        }
        if let Some(votes) = auth.get("guardian_votes").and_then(|v| v.as_list()) {
            let mut gmessage = DOMAIN_GUARDIAN_V2.to_vec();
            gmessage.extend_from_slice(&signed_payload);
            // Guardian records come from the pre-block policy only.
            let guardians: &[Json] = state
                .get("policies")
                .and_then(|p| p.get(sender))
                .and_then(|p| p.get("guardians"))
                .and_then(|g| g.as_list())
                .map(|l| l.as_slice())
                .unwrap_or(&[]);
            for vote in votes {
                let vaddr = vote.get("address").and_then(|v| v.as_str()).unwrap_or("");
                let found = guardians.iter().find_map(|g| {
                    let galg = g.get("algorithm")?.as_str()?;
                    let gpk = g.get("public_key")?.as_str()?;
                    match address(galg, gpk) {
                        Ok(a) if a == vaddr => Some((galg.to_string(), gpk.to_string())),
                        _ => None,
                    }
                });
                if let Some((galg, gpk)) = found {
                    jobs.push((
                        galg,
                        gpk,
                        gmessage.clone(),
                        vote.get("signature")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string(),
                    ));
                }
            }
        }
    }
    jobs
}

fn run_verify_jobs(jobs: &[VerifyJob], threads: usize) -> Vec<bool> {
    if threads <= 1 || jobs.len() < PARALLEL_VERIFY_MIN_JOBS {
        return jobs
            .iter()
            .map(|(alg, pk, msg, sig)| verify(alg, pk, msg, sig))
            .collect();
    }
    let chunk = jobs.len().div_ceil(threads);
    let mut results = vec![false; jobs.len()];
    std::thread::scope(|scope| {
        let mut handles = Vec::new();
        for (start, part) in jobs.chunks(chunk).enumerate() {
            handles.push((
                start * chunk,
                scope.spawn(move || {
                    part.iter()
                        .map(|(alg, pk, msg, sig)| verify(alg, pk, msg, sig))
                        .collect::<Vec<bool>>()
                }),
            ));
        }
        for (start, handle) in handles {
            let part = handle.join().expect("signature pre-verification worker panicked");
            results[start..start + part.len()].copy_from_slice(&part);
        }
    });
    results
}

/// Verify all of a block's signatures with `threads` workers and
/// return the per-job verdicts in job order (see `signature_jobs`).
/// With `threads <= 1`, or fewer than PARALLEL_VERIFY_MIN_JOBS jobs,
/// the jobs run sequentially in the calling thread.  Either way the
/// verdicts are identical; parallelism only warms the verification
/// cache sooner.
pub fn preverify_block_signatures_with(txs: &[Json], threads: usize) -> Vec<bool> {
    run_verify_jobs(&signature_jobs(txs), threads)
}

/// State-aware preverify dispatch (design §2.7): on a "slim-v2"
/// state the jobs come from `signature_jobs_v2` (keys resolved from
/// state, since v2 txs do not carry them); on any other state the
/// v1 tx-only derivation is used, exactly as before.
pub fn preverify_block_signatures_with_state(
    state: &Json,
    txs: &[Json],
    threads: usize,
) -> Vec<bool> {
    if state.get("tx_format").and_then(|v| v.as_str()) == Some("slim-v2") {
        run_verify_jobs(&signature_jobs_v2(state, txs), threads)
    } else {
        preverify_block_signatures_with(txs, threads)
    }
}

/// `preverify_block_signatures_with_state` with the
/// process-configured worker count (`verify_threads`).
pub fn preverify_block_signatures_for_state(state: &Json, txs: &[Json]) -> Vec<bool> {
    preverify_block_signatures_with_state(state, txs, verify_threads())
}

/// `preverify_block_signatures_with` with the process-configured
/// worker count (`verify_threads`).  Called at the top of block
/// execution; the returned verdicts are informational — sequential
/// application re-derives each one through the warmed cache.
pub fn preverify_block_signatures(txs: &[Json]) -> Vec<bool> {
    preverify_block_signatures_with(txs, verify_threads())
}

// Per-process memo of recent proposal() results (performance only),
// mirroring `core._PROPOSAL_MEMO` (cap 4, FORTRESS_PROPOSAL_MEMO=0
// disables).  Python binds a memo entry to the parent-state OBJECT
// identity; v1.7.7 bound it to the parent state's root hash.  v1.7.8
// (fix 5) binds it to the parent state's full CONTENT (an entry keeps a
// copy of the parent state and a hit requires `==` on it): the same
// binding as the root without hashing ~0.5 MB of state per call, and
// without relying on any chain invariant.  A hit returns independent
// copies of the header and the candidate state.
type ProposalMemoKey = (String, i128, String, Vec<u8>);

struct ProposalMemoEntry {
    key: ProposalMemoKey,
    parent_state: Json,
    header: Json,
    candidate: Json,
}

fn proposal_memo() -> &'static std::sync::Mutex<Vec<ProposalMemoEntry>> {
    static MEMO: std::sync::OnceLock<std::sync::Mutex<Vec<ProposalMemoEntry>>> =
        std::sync::OnceLock::new();
    MEMO.get_or_init(|| std::sync::Mutex::new(Vec::new()))
}

/// v1.7.8 (fix 5): canonical encoding of a transaction list plus the
/// byte range of every item, so the Merkle leaves and the header digest
/// reuse these bytes instead of re-serializing each transaction.  The
/// bytes equal `Json::List(txs).canonical()`.
fn encode_tx_list(txs: &[Json]) -> (Vec<u8>, Vec<(usize, usize)>) {
    let mut out: Vec<u8> = Vec::with_capacity(txs.len() * 7000 + 2);
    let mut ranges = Vec::with_capacity(txs.len());
    out.push(b'[');
    for (idx, tx) in txs.iter().enumerate() {
        if idx > 0 {
            out.push(b',');
        }
        let start = out.len();
        out.extend_from_slice(&tx.canonical());
        ranges.push((start, out.len()));
    }
    out.push(b']');
    (out, ranges)
}

/// `core.proposal` — sequential application (see module docstring).
/// Returns (header, candidate_state).
pub fn proposal(chain: &Json, txs: &[Json]) -> Result<(Json, Json), Reject> {
    proposal_owned(chain, txs.to_vec())
}

/// `proposal` taking the transaction list by value (v1.7.8: saves one
/// deep copy of the block's transactions for callers that own them).
pub fn proposal_owned(chain: &Json, txs: Vec<Json>) -> Result<(Json, Json), Reject> {
    if txs.len() > 100 {
        return Err(err("block transaction cap exceeded"));
    }
    let (encoded_txs, ranges) = encode_tx_list(&txs);
    if encoded_txs.len() > 4_000_000 { // STAGE4 PORT (Stage 1 lab patch): block bytes cap; statement txs are ~630-710 KB and the native wrapper hex-encodes EVM txs (2x). Replay-neutral: no historical block approaches the old cap.
        return Err(err("block bytes cap exceeded"));
    }
    let memo_enabled = std::env::var("FORTRESS_PROPOSAL_MEMO").map(|v| v != "0").unwrap_or(true);
    let blocks = chain.get("blocks").and_then(|b| b.as_list());
    let state = chain.get("state");
    let memo_key: Option<ProposalMemoKey> = if memo_enabled {
        match (blocks, state) {
            (Some(blocks), Some(_)) => {
                let genesis_hash = chain
                    .get("genesis")
                    .and_then(|g| g.get("hash"))
                    .and_then(|h| h.as_str())
                    .unwrap_or("")
                    .to_string();
                let parent = blocks
                    .last()
                    .and_then(|b| b.get("hash"))
                    .and_then(|h| h.as_str())
                    .map(|s| s.to_string())
                    .unwrap_or_else(|| genesis_hash.clone());
                Some((genesis_hash, blocks.len() as i128, parent, encoded_txs.clone()))
            }
            _ => None,
        }
    } else {
        None
    };
    if let (Some(key), Some(state)) = (&memo_key, state) {
        let memo = proposal_memo().lock().unwrap();
        for entry in memo.iter() {
            if entry.key == *key && entry.parent_state == *state {
                return Ok((entry.header.clone(), entry.candidate.clone()));
            }
        }
    }
    let result = proposal_uncached(chain, txs, &encoded_txs, &ranges)?;
    if let (Some(key), Some(state)) = (memo_key, state) {
        let mut memo = proposal_memo().lock().unwrap();
        memo.push(ProposalMemoEntry {
            key,
            parent_state: state.clone(),
            header: result.0.clone(),
            candidate: result.1.clone(),
        });
        while memo.len() > 4 {
            memo.remove(0);
        }
    }
    Ok(result)
}

fn proposal_uncached(
    chain: &Json,
    txs: Vec<Json>,
    encoded_txs: &[u8],
    ranges: &[(usize, usize)],
) -> Result<(Json, Json), Reject> {
    let (header, candidate, _) = proposal_full(chain, txs, encoded_txs, ranges)?;
    Ok((header, candidate))
}

/// v1.8.0: `proposal` without the memo, also returning the EVM receipts
/// of the block (empty on flag-off chains). Used by the EVM RPC follower
/// to index receipts; consensus paths use `proposal`.
pub fn proposal_with_receipts(chain: &Json, txs: &[Json]) -> Result<(Json, Json, Vec<Json>), Reject> {
    if txs.len() > 100 {
        return Err(err("block transaction cap exceeded"));
    }
    let (encoded_txs, ranges) = encode_tx_list(txs);
    if encoded_txs.len() > 4_000_000 { // STAGE4 PORT (Stage 1 lab patch): block bytes cap; statement txs are ~630-710 KB and the native wrapper hex-encodes EVM txs (2x). Replay-neutral: no historical block approaches the old cap.
        return Err(err("block bytes cap exceeded"));
    }
    proposal_full(chain, txs.to_vec(), &encoded_txs, &ranges)
}

fn proposal_full(
    chain: &Json,
    txs: Vec<Json>,
    encoded_txs: &[u8],
    ranges: &[(usize, usize)],
) -> Result<(Json, Json, Vec<Json>), Reject> {
    // v1.7.8 (fix 1): only the length and the last hash are used, so
    // borrow the block list instead of deep-copying the whole history.
    let no_blocks: Vec<Json> = Vec::new();
    let blocks: &Vec<Json> = chain.get("blocks").and_then(|b| b.as_list()).unwrap_or(&no_blocks);
    let genesis_hash = chain
        .get("genesis")
        .and_then(|g| g.get("hash"))
        .and_then(|h| h.as_str())
        .unwrap_or("")
        .to_string();
    let height = blocks.len() as i128 + 1;
    let mut candidate = chain.get("state").cloned().unwrap_or(Json::Null);
    // zk-STARKs Stage 4: height-gated pool activation. This is the
    // single state-transition path shared by proposal, commit and
    // verify_chain replay, so the transition is identical on every
    // path; below the activation height it is the identity (see
    // starkx::maybe_activate).
    crate::starkx::maybe_activate(&mut candidate, chain, height)?;
    // Warm the verification cache in parallel; application below is
    // unchanged and strictly sequential (see preverify_block_signatures).
    // The dispatch is state-aware: v2 chains resolve jobs from the
    // pre-block state (signature_jobs_v2), v1 chains as before.
    preverify_block_signatures_for_state(&candidate, &txs);
    let mut evm_ctx = if crate::evm_contract::evm_enabled(&candidate)? {
        Some(crate::evm_contract::EvmBlockCtx::from_chain(chain)?)
    } else {
        None
    };
    for tx in &txs {
        apply_tx_with_ctx(&mut candidate, tx, height, Some(&genesis_hash), evm_ctx.as_mut())?;
    }
    let parent = if let Some(last) = blocks.last() {
        last.get("hash").and_then(|h| h.as_str()).unwrap_or("").to_string()
    } else {
        genesis_hash
    };
    // v1.7.8 (fix 5): tx_root from the already-encoded transactions.
    let leaves: Vec<&[u8]> = ranges.iter().map(|&(a, b)| &encoded_txs[a..b]).collect();
    let tx_root = Json::Str(merkle_root_canonical(&leaves)?);
    let shard_roots = Json::List(
        partition_roots(&candidate, 4)?
            .into_iter()
            .map(Json::Str)
            .collect(),
    );
    let state_root_value = Json::Str(state_root(&candidate));
    let chain_id = Json::Str(CHAIN_ID.to_string());
    let height_value = Json::Int(height);
    let parent_value = Json::Str(parent);
    // v1.8.1: the EVM receipts root is a header field only on chains whose
    // genesis enables EVM (flag-off headers are byte-identical to v1.7.8).
    let (receipts_root_value, receipts) = match evm_ctx {
        Some(ctx) => (Some(Json::Str(ctx.receipts_root()?)), ctx.receipts),
        None => (None, Vec::new()),
    };
    // v1.7.8 (fix 5): the header hash is SHA3(canonical(header)); the
    // canonical header is assembled from the same parts with the
    // transactions spliced in as their already-computed canonical bytes
    // (no deep copy of the header, no second serialization of the txs).
    let encoded_str = std::str::from_utf8(encoded_txs).map_err(|_| err("invalid tx encoding"))?;
    let mut parts: Vec<(&str, CanonPart<'_>)> = vec![
        ("chain_id", CanonPart::Value(&chain_id)),
        ("height", CanonPart::Value(&height_value)),
        ("parent_hash", CanonPart::Value(&parent_value)),
        ("transactions", CanonPart::Raw(encoded_str)),
        ("tx_root", CanonPart::Value(&tx_root)),
        ("shard_roots", CanonPart::Value(&shard_roots)),
        ("state_root", CanonPart::Value(&state_root_value)),
    ];
    if let Some(r) = &receipts_root_value {
        parts.push(("evm_receipts_root", CanonPart::Value(r)));
    }
    let header_bytes = Json::canonical_object_parts(&parts)
    .ok_or_else(|| err("internal header keys"))?;
    let hash = sha3_256_hex(&header_bytes);
    let mut header = BTreeMap::new();
    header.insert("chain_id".into(), chain_id);
    header.insert("height".into(), height_value);
    header.insert("parent_hash".into(), parent_value);
    header.insert("transactions".into(), Json::List(txs));
    header.insert("tx_root".into(), tx_root);
    header.insert("shard_roots".into(), shard_roots);
    header.insert("state_root".into(), state_root_value);
    if let Some(r) = receipts_root_value {
        header.insert("evm_receipts_root".into(), r);
    }
    header.insert("hash".into(), Json::Str(hash));
    Ok((Json::Object(header), candidate, receipts))
}

/// `core.sign_vote`.
pub fn sign_vote(wallet: &Json, block_hash: &str) -> Result<Json, Reject> {
    let alg = wallet.get("algorithm").and_then(|v| v.as_str()).unwrap_or("");
    let private = wallet.get("private_key").and_then(|v| v.as_str()).unwrap_or("");
    let mut message = DOMAIN_VOTE.to_vec();
    message.extend_from_slice(block_hash.as_bytes());
    let mut vote = BTreeMap::new();
    vote.insert(
        "public_key".into(),
        wallet.get("public_key").cloned().unwrap_or(Json::Null),
    );
    vote.insert("algorithm".into(), Json::Str(alg.to_string()));
    vote.insert("signature".into(), Json::Str(sign(alg, private, &message)?));
    Ok(Json::Object(vote))
}

pub fn min_quorum(n: usize) -> usize {
    (2 * n) / 3 + 1
}

pub fn voting_mode(genesis: &Json) -> &str {
    genesis
        .get("voting_mode")
        .and_then(|v| v.as_str())
        .unwrap_or("equal-weight-legacy")
}

/// `core.consensus_weights` — from the chain's CURRENT (pre-block) state.
pub fn consensus_weights(chain: &Json) -> Option<staking::Weights> {
    let genesis = chain.get("genesis")?;
    if voting_mode(genesis) != "stake-weighted-v1" {
        return None;
    }
    let validators = genesis.get("validator_set")?.as_list()?;
    staking::voting_weights(chain.get("state")?, validators)
}

/// Block field set accepted by `commit`: the v1.7.x set, plus
/// `evm_receipts_root` exactly when the chain carries the EVM flag.
pub fn block_keys_ok(chain: &Json, block: &Json) -> Result<bool, Reject> {
    const BASE: [&str; 9] = [
        "chain_id",
        "height",
        "parent_hash",
        "transactions",
        "tx_root",
        "shard_roots",
        "state_root",
        "hash",
        "certificate",
    ];
    let flag = match chain.get("state") {
        Some(state) => crate::evm_contract::evm_enabled(state)?,
        None => false,
    };
    if flag {
        let mut keys = BASE.to_vec();
        keys.push("evm_receipts_root");
        Ok(block.key_set_eq(&keys))
    } else {
        Ok(block.key_set_eq(&BASE))
    }
}

/// `core.commit`.
pub fn commit(chain: &mut Json, block: &Json) -> Result<(), Reject> {
    if !block_keys_ok(chain, block)? {
        return Err(err("malformed block"));
    }
    let txs = block
        .get("transactions")
        .and_then(|t| t.as_list())
        .cloned()
        .unwrap_or_default();
    let (p, next_state) = proposal_owned(chain, txs)?;
    for (key, value) in p.as_map().unwrap() {
        if block.get(key) != Some(value) {
            return Err(err("invalid proposal / parent / state root"));
        }
    }
    let genesis = chain.get("genesis").unwrap().clone();
    let validators: Vec<Json> = genesis
        .get("validator_set")
        .and_then(|v| v.as_list())
        .cloned()
        .unwrap_or_default();
    let mut validator_set = std::collections::BTreeSet::new();
    for v in &validators {
        if let (Some(a), Some(pk)) = (
            v.get("algorithm").and_then(|x| x.as_str()),
            v.get("public_key").and_then(|x| x.as_str()),
        ) {
            validator_set.insert((a.to_string(), pk.to_string()));
        }
    }
    let cert = block.get("certificate").unwrap().clone();
    let weights = consensus_weights(chain);
    let block_hash = block.get("hash").and_then(|h| h.as_str()).unwrap_or("");
    if cert.as_map().is_some() {
        bft::verify_bft_certificate(
            &cert,
            &validators,
            genesis.get("hash").and_then(|h| h.as_str()).unwrap_or(""),
            block.get("height").and_then(|h| h.as_int()).unwrap_or(0),
            block_hash,
            weights.as_ref(),
        )?;
    } else {
        let votes = cert
            .as_list()
            .ok_or_else(|| err("invalid certificate"))?;
        if votes.len() > validator_set.len() {
            return Err(err("invalid certificate"));
        }
        let mut seen: Vec<(String, String)> = Vec::new();
        let mut message = DOMAIN_VOTE.to_vec();
        message.extend_from_slice(block_hash.as_bytes());
        for vote in votes {
            if !vote.key_set_eq(&["algorithm", "public_key", "signature"]) {
                return Err(err("malformed vote"));
            }
            let key = (
                vote.get("algorithm").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                vote.get("public_key").and_then(|v| v.as_str()).unwrap_or("").to_string(),
            );
            if !validator_set.contains(&key) || seen.contains(&key) {
                return Err(err("unauthorized or duplicated vote"));
            }
            let sig = vote.get("signature").and_then(|v| v.as_str()).unwrap_or("");
            if !verify(&key.0, &key.1, &message, sig) {
                return Err(err("bad validator signature"));
            }
            seen.push(key);
        }
        if let Some(weights) = &weights {
            let total: i128 = validator_set
                .iter()
                .map(|m| weights.get(m).copied().unwrap_or(0))
                .sum();
            let got: i128 = seen.iter().map(|m| weights.get(m).copied().unwrap_or(0)).sum();
            if got < staking::weighted_quorum(total)? {
                return Err(err("weighted quorum not reached"));
            }
        } else if seen.len() < min_quorum(validator_set.len()) {
            return Err(err("quorum not reached"));
        }
    }
    // Supply conservation (core.commit's exact accounting identity).
    let total = |field: &str| -> i128 {
        next_state
            .get(field)
            .and_then(|m| m.as_map())
            .map(|m| m.values().filter_map(|v| v.as_int()).sum())
            .unwrap_or(0)
    };
    let unbonding_total: i128 = next_state
        .get("unbonding")
        .and_then(|m| m.as_map())
        .map(|m| {
            m.values()
                .filter_map(|entries| entries.as_list())
                .flat_map(|entries| {
                    entries
                        .iter()
                        .filter_map(|x| x.get("amount").and_then(|v| v.as_int()))
                })
                .sum()
        })
        .unwrap_or(0);
    let delegations_total: i128 = next_state
        .get("delegations")
        .and_then(|m| m.as_map())
        .map(|m| {
            m.values()
                .filter_map(|rows| rows.as_map())
                .flat_map(|rows| rows.values().filter_map(|v| v.as_int()))
                .sum()
        })
        .unwrap_or(0);
    let delegation_unbonding_total: i128 = next_state
        .get("delegation_unbonding")
        .and_then(|m| m.as_map())
        .map(|m| {
            m.values()
                .filter_map(|entries| entries.as_list())
                .flat_map(|entries| {
                    entries
                        .iter()
                        .filter_map(|x| x.get("amount").and_then(|v| v.as_int()))
                })
                .sum()
        })
        .unwrap_or(0);
    let supply = total("balances")
        + total("evm_balances")
        + fee_pool_of(&next_state)
        + total("stakes")
        + unbonding_total
        + delegations_total
        + delegation_unbonding_total
        + total("staking_rewards")
        + (next_state.get("bridge_escrow").and_then(|v| v.as_int()).unwrap_or(0)
            - next_state.get("bridge_wrapped").and_then(|v| v.as_int()).unwrap_or(0));
    if supply != chain.get("total_supply").and_then(|v| v.as_int()).unwrap_or(0) {
        return Err(err("supply conservation violated"));
    }
    if let Some(blocks) = chain.get_mut("blocks").and_then(|b| b.as_list_mut()) {
        blocks.push(block.clone());
    }
    if let Some(map) = chain.as_map_mut() {
        map.insert("state".into(), next_state);
    }
    Ok(())
}

/// `core.local_finalize` — simulated votes with local validator wallets.
pub fn local_finalize(
    chain: &mut Json,
    txs: &[Json],
    demo_validators: &[Json],
) -> Result<Json, Reject> {
    let (mut block, _) = proposal(chain, txs)?;
    let block_hash = block
        .get("hash")
        .and_then(|h| h.as_str())
        .unwrap_or("")
        .to_string();
    let mut cert = Vec::new();
    for v in demo_validators {
        cert.push(sign_vote(v, &block_hash)?);
    }
    if let Some(map) = block.as_map_mut() {
        map.insert("certificate".into(), Json::List(cert));
    }
    commit(chain, &block)?;
    Ok(block)
}

/// `core.verify_chain` — full replay from the stored genesis origin.
pub fn verify_chain(chain: &Json) -> Result<(), Reject> {
    let genesis = chain.get("genesis").cloned().unwrap_or(Json::Null);
    let supply = chain.get("total_supply").and_then(|v| v.as_int()).unwrap_or(0);
    let origin = chain.get("origin").ok_or_else(|| err("missing trusted genesis origin"))?;
    if !origin.key_set_eq(&["initial_address", "supply"])
        || origin.get("supply").and_then(|v| v.as_int()) != Some(supply)
    {
        return Err(err("missing trusted genesis origin"));
    }
    let initial = origin
        .get("initial_address")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let validators = genesis
        .get("validator_set")
        .and_then(|v| v.as_list())
        .cloned()
        .unwrap_or_default();
    let native_symbol = genesis.get("native_symbol").and_then(|v| v.as_str());
    let tx_format = genesis.get("tx_format").and_then(|v| v.as_str());
    let evm_mode = genesis.get("evm_mode").and_then(|v| v.as_str());
    let forte_resources = genesis.get("forte_resources").and_then(|v| v.as_str());
    let ecdsa_mode = genesis.get("ecdsa_mode").and_then(|v| v.as_str());
    let mut replay = make_genesis_ext(
        initial,
        &validators,
        supply,
        native_symbol,
        tx_format,
        evm_mode,
        forte_resources,
        ecdsa_mode,
    )?;
    if replay.get("genesis") != Some(&genesis) {
        return Err(err("genesis tampered"));
    }
    // STAGE4: the replay chain must carry the trusted origin record
    // so the height-gated starkx activation hook can resolve the pool
    // admin during replay (same pattern as the EVM RPC follower).
    if let Some(map) = replay.as_map_mut() {
        map.insert("origin".into(), origin.clone());
    }
    let blocks = chain.get("blocks").and_then(|b| b.as_list()).cloned().unwrap_or_default();
    for block in &blocks {
        commit(&mut replay, block)?;
    }
    if replay.get("state") != chain.get("state") {
        return Err(err("final state mismatch"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ed_wallet(seed: u8) -> Json {
        use ed25519_dalek::SigningKey;
        let sk = SigningKey::from_bytes(&[seed; 32]);
        let public = hex::encode(sk.verifying_key().to_bytes());
        let mut w = BTreeMap::new();
        w.insert("algorithm".into(), Json::Str(crypto::DEMO.to_string()));
        w.insert("public_key".into(), Json::Str(public.clone()));
        w.insert("private_key".into(), Json::Str(hex::encode([seed; 32])));
        w.insert(
            "address".into(),
            Json::Str(crypto::address(crypto::DEMO, &public).unwrap()),
        );
        Json::Object(w)
    }

    fn addr(wallet: &Json) -> String {
        wallet.get("address").and_then(|v| v.as_str()).unwrap().to_string()
    }

    fn transfer(from: &Json, to: &Json, nonce: i128) -> Json {
        create_signed_tx(from, &addr(to), 10, nonce, "transfer", Json::obj(), None, None).unwrap()
    }

    fn tamper_signature(tx: &mut Json) {
        let mut auth = tx.get("auth").unwrap().as_map().unwrap().clone();
        auth.insert("signature".into(), Json::Str("00".repeat(64)));
        tx.as_map_mut().unwrap().insert("auth".into(), Json::Object(auth));
    }

    fn test_chain(faucet: &Json) -> Json {
        let validators: Vec<Json> = (0..4)
            .map(|i| {
                let v = ed_wallet(40 + i);
                let mut identity = BTreeMap::new();
                identity.insert(
                    "algorithm".into(),
                    v.get("algorithm").cloned().unwrap_or(Json::Null),
                );
                identity.insert(
                    "public_key".into(),
                    v.get("public_key").cloned().unwrap_or(Json::Null),
                );
                Json::Object(identity)
            })
            .collect();
        make_genesis(&addr(faucet), &validators, 1_000_000, None, None).unwrap()
    }

    #[test]
    fn preverify_parallel_matches_sequential() {
        let faucet = ed_wallet(7);
        let bob = ed_wallet(9);
        let mut txs: Vec<Json> = (1..=24).map(|n| transfer(&faucet, &bob, n)).collect();
        tamper_signature(&mut txs[5]);
        tamper_signature(&mut txs[11]);
        crypto::clear_verification_cache();
        let sequential = preverify_block_signatures_with(&txs, 1);
        crypto::clear_verification_cache();
        let parallel = preverify_block_signatures_with(&txs, 4);
        assert_eq!(sequential.len(), 24, "one job per tx (no guardian votes)");
        assert_eq!(sequential, parallel, "verdicts must not depend on thread count");
        for (i, ok) in sequential.iter().enumerate() {
            assert_eq!(*ok, i != 5 && i != 11, "job {i}");
        }
        // And the verdicts agree with a direct sequential verify of the
        // exact inputs apply_tx derives.
        let jobs = signature_jobs(&txs);
        for (job, ok) in jobs.iter().zip(sequential.iter()) {
            assert_eq!(verify(&job.0, &job.1, &job.2, &job.3), *ok);
        }
    }

    #[test]
    fn preverify_includes_guardian_votes_in_order() {
        let faucet = ed_wallet(3);
        let bob = ed_wallet(4);
        let guardian = ed_wallet(5);
        let tx = create_signed_tx(
            &faucet,
            &addr(&bob),
            10,
            1,
            "transfer",
            Json::obj(),
            None,
            Some(std::slice::from_ref(&guardian)),
        )
        .unwrap();
        crypto::clear_verification_cache();
        let results = preverify_block_signatures_with(&[tx.clone()], 4);
        assert_eq!(results, vec![true, true], "sender job first, guardian job second");
        // Tamper only the guardian vote: job 0 stays valid, job 1 fails.
        let mut bad = tx;
        let mut auth = bad.get("auth").unwrap().as_map().unwrap().clone();
        let mut votes = auth.get("guardian_votes").unwrap().as_list().unwrap().clone();
        let mut vote = votes[0].as_map().unwrap().clone();
        vote.insert("signature".into(), Json::Str("00".repeat(64)));
        votes[0] = Json::Object(vote);
        auth.insert("guardian_votes".into(), Json::List(votes));
        bad.as_map_mut().unwrap().insert("auth".into(), Json::Object(auth));
        crypto::clear_verification_cache();
        let results = preverify_block_signatures_with(&[bad], 4);
        assert_eq!(results, vec![true, false]);
    }

    #[test]
    fn proposal_first_failure_order_is_mode_independent() {
        let faucet = ed_wallet(21);
        let bob = ed_wallet(22);
        let chain = test_chain(&faucet);
        let good = transfer(&faucet, &bob, 1);
        let mut bad_sig = transfer(&faucet, &bob, 2);
        tamper_signature(&mut bad_sig);
        let bad_nonce = transfer(&faucet, &bob, 99);
        std::env::set_var("FORTRESS_PROPOSAL_MEMO", "0");
        for threads in ["1", "4"] {
            std::env::set_var("FORTYX_VERIFY_THREADS", threads);
            // The nonce failure at index 0 must surface, not the
            // signature failure at index 1 — in both modes.
            let err = proposal(&chain, &[bad_nonce.clone(), bad_sig.clone()]).unwrap_err();
            assert_eq!(err.0, "nonce mismatch / replay", "threads={threads}");
            // A signature failure surfaces with its exact error string.
            let err = proposal(&chain, &[good.clone(), bad_sig.clone()]).unwrap_err();
            assert_eq!(err.0, "invalid signature", "threads={threads}");
            // The all-valid block proposes identically in both modes.
            let ok1 = proposal(&chain, &[good.clone()]).unwrap();
            std::env::set_var("FORTYX_VERIFY_THREADS", "1");
            let ok2 = proposal(&chain, &[good.clone()]).unwrap();
            assert_eq!(ok1, ok2, "threads={threads}");
            std::env::set_var("FORTYX_VERIFY_THREADS", threads);
        }
        std::env::remove_var("FORTYX_VERIFY_THREADS");
        std::env::remove_var("FORTRESS_PROPOSAL_MEMO");
    }

    /// v1.7.8 (fix 5): the spliced header digest, the tx_root from the
    /// pre-encoded transactions and the content-bound memo give exactly
    /// the v1.7.7 results (reference computed the v1.7.7 way here).
    #[test]
    fn fix5_proposal_bytes_identical_to_reference() {
        let faucet = ed_wallet(51);
        let bob = ed_wallet(52);
        for chain in [test_chain(&faucet), test_chain_v2(&faucet)] {
            let v2 = chain.get("genesis").and_then(|g| g.get("tx_format")).is_some();
            for n in [0usize, 1, 2, 3, 7] {
                let txs: Vec<Json> = (1..=n as i128)
                    .map(|i| if v2 { transfer_v2(&faucet, &bob, i, i == 1) } else { transfer(&faucet, &bob, i) })
                    .collect();
                let (encoded, ranges) = encode_tx_list(&txs);
                assert_eq!(encoded, Json::List(txs.clone()).canonical());
                for (tx, (a, b)) in txs.iter().zip(&ranges) {
                    assert_eq!(&encoded[*a..*b], tx.canonical().as_slice());
                }
                let (header, candidate) = proposal_uncached(&chain, txs.clone(), &encoded, &ranges)
                    .unwrap_or_else(|e| panic!("valid batch v2={v2} n={n}: {}", e.0));
                let mut reference = header.as_map().unwrap().clone();
                let hash = reference.remove("hash").unwrap();
                assert_eq!(hash, Json::Str(digest(&Json::Object(reference.clone()))));
                assert_eq!(reference.get("tx_root"), Some(&Json::Str(merkle_root(&txs).unwrap())));
                assert_eq!(reference.get("state_root"), Some(&Json::Str(state_root(&candidate))));
                assert_eq!(reference.get("transactions"), Some(&Json::List(txs.clone())));
                // memo path returns the same result, twice (miss then hit)
                assert_eq!(proposal(&chain, &txs).unwrap(), (header.clone(), candidate.clone()));
                assert_eq!(proposal(&chain, &txs).unwrap(), (header.clone(), candidate.clone()));
                // same genesis/height/parent/txs but different parent state:
                // the memo must not return the entry above
                let mut other = chain.clone();
                if let Some(Json::Object(state)) = other.as_map_mut().unwrap().get_mut("state") {
                    state.insert("zz_fix5_probe".into(), Json::Int(1));
                }
                let (e2, r2) = encode_tx_list(&txs);
                let expect = proposal_uncached(&other, txs.clone(), &e2, &r2);
                let got = proposal(&other, &txs);
                assert_eq!(got.is_ok(), expect.is_ok());
                if let (Ok(got), Ok(expect)) = (got, expect) {
                    assert_eq!(got, expect);
                    assert_ne!(got.0.get("state_root"), header.get("state_root"));
                }
            }
        }
    }

    fn test_chain_v2(faucet: &Json) -> Json {
        let validators: Vec<Json> = (0..4)
            .map(|i| {
                let v = ed_wallet(60 + i);
                let mut identity = BTreeMap::new();
                identity.insert(
                    "algorithm".into(),
                    v.get("algorithm").cloned().unwrap_or(Json::Null),
                );
                identity.insert(
                    "public_key".into(),
                    v.get("public_key").cloned().unwrap_or(Json::Null),
                );
                Json::Object(identity)
            })
            .collect();
        make_genesis(&addr(faucet), &validators, 1_000_000, None, Some("slim-v2")).unwrap()
    }

    fn transfer_v2(from: &Json, to: &Json, nonce: i128, include_pk: bool) -> Json {
        create_signed_tx_v2(
            from,
            &addr(to),
            10,
            nonce,
            "transfer",
            Json::obj(),
            None,
            None,
            include_pk,
        )
        .unwrap()
    }

    #[test]
    fn v2_genesis_preregisters_validators_only() {
        let faucet = ed_wallet(31);
        let chain = test_chain_v2(&faucet);
        let genesis = chain.get("genesis").unwrap();
        assert_eq!(
            genesis.get("tx_format").and_then(|v| v.as_str()),
            Some("slim-v2")
        );
        let state = chain.get("state").unwrap();
        let keys = state.get("keys").unwrap();
        assert_eq!(keys.as_map().unwrap().len(), 4, "one entry per validator");
        assert!(
            keys.get(&addr(&faucet)).is_none(),
            "allocation address is not pre-registered"
        );
        // v1 genesis is unchanged: no flag, no registry.
        let v1 = test_chain(&faucet);
        assert!(v1.get("genesis").unwrap().get("tx_format").is_none());
        assert!(v1.get("state").unwrap().get("keys").is_none());
        assert!(v1.get("state").unwrap().get("tx_format").is_none());
    }

    #[test]
    fn v2_registration_lifecycle_and_cross_format() {
        let faucet = ed_wallet(33);
        let bob = ed_wallet(34);
        let chain = test_chain_v2(&faucet);
        let mut state = chain.get("state").unwrap().clone();
        // Unregistered sender without carriage rejects.
        let tx = transfer_v2(&faucet, &bob, 1, false);
        let mut scratch = state.clone();
        let err = apply_tx(&mut scratch, &tx, 1, None).unwrap_err();
        assert_eq!(err.0, "sender key not registered");
        // Carriage registers on success.
        let tx = transfer_v2(&faucet, &bob, 1, true);
        apply_tx(&mut state, &tx, 1, None).unwrap();
        let entry = state
            .get("keys")
            .and_then(|k| k.get(&addr(&faucet)))
            .cloned()
            .unwrap();
        assert_eq!(
            entry.get("public_key"),
            faucet.get("public_key"),
            "registry records the carried key"
        );
        // Registry-referenced spend, then idempotent re-carriage.
        apply_tx(&mut state, &transfer_v2(&faucet, &bob, 2, false), 1, None).unwrap();
        apply_tx(&mut state, &transfer_v2(&faucet, &bob, 3, true), 1, None).unwrap();
        // A rejected registration leaves no trace (bad nonce).
        let mut scratch = state.clone();
        let bad = transfer_v2(&bob, &faucet, 99, true);
        let err = apply_tx(&mut scratch, &bad, 1, None).unwrap_err();
        assert_eq!(err.0, "nonce mismatch / replay");
        assert!(scratch.get("keys").and_then(|k| k.get(&addr(&bob))).is_none());
        // A v1 tx on the v2 chain dies at the v2 domain.
        let mut scratch = state.clone();
        let v1tx = transfer(&faucet, &bob, 4);
        let err = apply_tx(&mut scratch, &v1tx, 1, None).unwrap_err();
        assert_eq!(err.0, "invalid signature");
        // A v2 no-carriage tx on a v1 chain fails the v1 shape check.
        let v1_chain = test_chain(&faucet);
        let mut v1_state = v1_chain.get("state").unwrap().clone();
        let err = apply_tx(&mut v1_state, &transfer_v2(&faucet, &bob, 1, false), 1, None)
            .unwrap_err();
        assert_eq!(err.0, "invalid auth structure");
        // Unknown format fails closed.
        let mut bogus = state.clone();
        bogus
            .as_map_mut()
            .unwrap()
            .insert("tx_format".into(), Json::Str("bogus-v9".to_string()));
        let err = apply_tx(&mut bogus, &transfer_v2(&faucet, &bob, 4, false), 1, None)
            .unwrap_err();
        assert_eq!(err.0, "unknown tx format");
    }

    #[test]
    fn v2_guardian_address_votes() {
        let faucet = ed_wallet(35);
        let bob = ed_wallet(36);
        let guardian = ed_wallet(37);
        let chain = test_chain_v2(&faucet);
        let mut state = chain.get("state").unwrap().clone();
        apply_tx(&mut state, &transfer_v2(&faucet, &bob, 1, true), 1, None).unwrap();
        // set_policy with one guardian, threshold 1.
        let mut g = BTreeMap::new();
        g.insert(
            "algorithm".into(),
            guardian.get("algorithm").cloned().unwrap_or(Json::Null),
        );
        g.insert(
            "public_key".into(),
            guardian.get("public_key").cloned().unwrap_or(Json::Null),
        );
        let mut policy = BTreeMap::new();
        policy.insert("max_transfer".into(), Json::Int(100_000));
        policy.insert("allow_recipients".into(), Json::List(Vec::new()));
        policy.insert("guardians".into(), Json::List(vec![Json::Object(g)]));
        policy.insert("guardian_threshold".into(), Json::Int(1));
        let setp = create_signed_tx_v2(
            &faucet,
            &addr(&faucet),
            0,
            2,
            "set_policy",
            Json::Object(policy),
            None,
            None,
            false,
        )
        .unwrap();
        apply_tx(&mut state, &setp, 1, None).unwrap();
        // Without a vote the threshold is not reached.
        let mut scratch = state.clone();
        let err = apply_tx(&mut scratch, &transfer_v2(&faucet, &bob, 3, false), 1, None)
            .unwrap_err();
        assert_eq!(err.0, "guardian approval threshold not reached");
        // With the guardian's address-form vote it applies.
        let guarded = create_signed_tx_v2(
            &faucet,
            &addr(&bob),
            10,
            3,
            "transfer",
            Json::obj(),
            None,
            Some(std::slice::from_ref(&guardian)),
            false,
        )
        .unwrap();
        apply_tx(&mut state, &guarded, 1, None).unwrap();
    }

    #[test]
    fn v2_agent_resolution_from_state() {
        let faucet = ed_wallet(38);
        let bob = ed_wallet(39);
        let agent = ed_wallet(40);
        let chain = test_chain_v2(&faucet);
        let mut state = chain.get("state").unwrap().clone();
        apply_tx(&mut state, &transfer_v2(&faucet, &bob, 1, true), 1, None).unwrap();
        let mut grant = BTreeMap::new();
        grant.insert(
            "algorithm".into(),
            agent.get("algorithm").cloned().unwrap_or(Json::Null),
        );
        grant.insert(
            "public_key".into(),
            agent.get("public_key").cloned().unwrap_or(Json::Null),
        );
        grant.insert("max_transfer".into(), Json::Int(500));
        grant.insert("max_total".into(), Json::Int(1_000));
        grant.insert("expires_height".into(), Json::Int(10_000));
        grant.insert("allow_recipients".into(), Json::List(Vec::new()));
        let grant_tx = create_signed_tx_v2(
            &faucet,
            &addr(&faucet),
            0,
            2,
            "grant_agent",
            Json::Object(grant),
            None,
            None,
            false,
        )
        .unwrap();
        apply_tx(&mut state, &grant_tx, 1, None).unwrap();
        // Agent transfer resolves the key from state; no carriage.
        let agent_tx = create_signed_tx_v2(
            &agent,
            &addr(&bob),
            10,
            3,
            "agent_transfer",
            Json::obj(),
            Some(&addr(&faucet)),
            None,
            false,
        )
        .unwrap();
        apply_tx(&mut state, &agent_tx, 1, None).unwrap();
        // Carriage on an agent kind is a shape error.
        let bad = create_signed_tx_v2(
            &agent,
            &addr(&bob),
            10,
            4,
            "agent_transfer",
            Json::obj(),
            Some(&addr(&faucet)),
            None,
            true,
        )
        .unwrap();
        let mut scratch = state.clone();
        let err = apply_tx(&mut scratch, &bad, 1, None).unwrap_err();
        assert_eq!(err.0, "invalid auth structure");
    }

    #[test]
    fn v2_preverify_jobs_match_apply_verdicts() {
        let faucet = ed_wallet(41);
        let bob = ed_wallet(42);
        let chain = test_chain_v2(&faucet);
        let state = chain.get("state").unwrap().clone();
        // Register (carriage) then spend (registry reference) in one
        // block: the in-block overlay must resolve the second job.
        let txs = vec![
            transfer_v2(&faucet, &bob, 1, true),
            transfer_v2(&faucet, &bob, 2, false),
        ];
        crypto::clear_verification_cache();
        let results = preverify_block_signatures_with_state(&state, &txs, 1);
        assert_eq!(results, vec![true, true]);
        let jobs = signature_jobs_v2(&state, &txs);
        assert_eq!(jobs.len(), 2);
        for (job, ok) in jobs.iter().zip(results.iter()) {
            assert_eq!(verify(&job.0, &job.1, &job.2, &job.3), *ok);
        }
        // And the block itself applies.
        let mut scratch = state.clone();
        for tx in &txs {
            apply_tx(&mut scratch, tx, 1, None).unwrap();
        }
    }

    #[test]
    fn verify_threads_knob_parsing() {
        std::env::remove_var("FORTYX_VERIFY_THREADS");
        assert_eq!(verify_threads(), default_verify_threads());
        std::env::set_var("FORTYX_VERIFY_THREADS", "1");
        assert_eq!(verify_threads(), 1);
        std::env::set_var("FORTYX_VERIFY_THREADS", "4");
        assert_eq!(verify_threads(), 4);
        std::env::set_var("FORTYX_VERIFY_THREADS", "0");
        assert_eq!(verify_threads(), default_verify_threads());
        std::env::set_var("FORTYX_VERIFY_THREADS", "junk");
        assert_eq!(verify_threads(), default_verify_threads());
        std::env::remove_var("FORTYX_VERIFY_THREADS");
    }
}
