//! Port of `fortress.admission`: cheap-first transaction admission for
//! proposal envelopes (steps 1–10 of the Python module, in order).  Runs
//! before any signature verification inside the proposal handlers; it
//! only ever rejects earlier and cheaper, never accepts anything the
//! ledger would reject on the checked dimensions.  The security-log
//! side effect of the Python module is omitted (local file, not wire
//! visible); reason strings match the Python messages.

use fortress_core::core::{CHAIN_ID, ECDSA_MODE_V1, MIN_FEE};
use fortress_core::policy::MAX_AMOUNT;
use fortress_core::crypto;
use fortress_core::json::Json;
use fortress_core::Reject;
use std::collections::{HashMap, HashSet};
use std::sync::Mutex;
use std::time::Instant;

const TX_FIELDS: [&str; 9] = [
    "chain_id", "kind", "sender", "recipient", "amount", "nonce", "fee", "policy", "auth",
];
const KINDS: [&str; 37] = [
    "transfer", "set_policy", "grant_agent", "revoke_agent", "agent_transfer",
    "agent_call_contract", "deploy_contract", "call_contract", "evm_fund", "stake",
    "unstake", "withdraw_stake", "delegate", "undelegate", "withdraw_delegated",
    "distribute_staking_rewards", "claim_staking_rewards", "slash_equivocation",
    "bridge_lock", "bridge_mint", "bridge_burn", "bridge_release", "stark_deposit",
    "stark_spend", "stark_withdraw", "stark_v2_deposit", "stark_v2_transfer",
    "stark_v2_withdraw", "amm_create_pool", "amm_add_liquidity", "amm_remove_liquidity",
    "amm_swap", "starkx_configure", "starkx_deposit", "starkx_sync", "starkx_transfer",
    "starkx_withdraw",
];
const AGENT_KINDS: [&str; 2] = ["agent_transfer", "agent_call_contract"];

fn env_float(name: &str, default: f64) -> f64 {
    match std::env::var(name) {
        Ok(v) if !v.is_empty() => v.parse().unwrap_or(default),
        _ => default,
    }
}

fn env_int(name: &str, default: i128) -> i128 {
    match std::env::var(name) {
        Ok(v) if !v.is_empty() => v.parse().unwrap_or(default),
        _ => default,
    }
}

pub fn max_tx_bytes() -> usize {
    env_int("FORTYX_ADMISSION_MAX_TX_BYTES", 262_144).max(0) as usize
}

/// `admission.SenderRateLimiter` (token bucket per sender).
pub struct SenderRateLimiter {
    rate: f64,
    burst: f64,
    buckets: Mutex<HashMap<String, (f64, Instant)>>,
}

impl SenderRateLimiter {
    pub fn new(per_minute: f64) -> SenderRateLimiter {
        SenderRateLimiter {
            rate: per_minute.max(0.0) / 60.0,
            burst: (if per_minute > 0.0 { per_minute } else { 1.0 }).max(1.0),
            buckets: Mutex::new(HashMap::new()),
        }
    }

    pub fn default_limiter() -> SenderRateLimiter {
        SenderRateLimiter::new(env_float("FORTYX_ADMISSION_RATE_PER_MIN", 6000.0))
    }

    pub fn allow(&self, sender: &str) -> bool {
        let now = Instant::now();
        let mut buckets = self.buckets.lock().unwrap();
        let (tokens, last) = buckets.get(sender).copied().unwrap_or((self.burst, now));
        let tokens = (tokens + now.duration_since(last).as_secs_f64() * self.rate).min(self.burst);
        if tokens < 1.0 {
            buckets.insert(sender.to_string(), (tokens, now));
            false
        } else {
            buckets.insert(sender.to_string(), (tokens - 1.0, now));
            true
        }
    }
}

fn fail(message: &str) -> Reject {
    Reject::new(message.to_string())
}

fn check_int(value: &Json, name: &str, zero: bool) -> Result<i128, Reject> {
    match value.as_int() {
        Some(v) if v >= (if zero { 0 } else { 1 }) && v <= MAX_AMOUNT => Ok(v),
        _ => Err(fail(&format!("invalid {name}"))),
    }
}

fn is_fort_address(text: &str) -> bool {
    let bytes = text.as_bytes();
    bytes.len() == 45
        && text.starts_with("fort1")
        && bytes[5..].iter().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
}

pub fn precheck_tx(
    state: &Json,
    tx: &Json,
    limiter: &SenderRateLimiter,
    expected_nonce: Option<i128>,
    check_balance: bool,
) -> Result<(), Reject> {
    precheck_tx_inner(state, tx, limiter, expected_nonce, check_balance, None)
}

/// `precheck_tx` with the TX-SLIM v2 batch-local registration overlay
/// (sender -> (algorithm, public_key)) maintained by
/// `precheck_transactions`; it is consulted before the state registry
/// by the v2 step 5.
fn precheck_tx_inner(
    state: &Json,
    tx: &Json,
    limiter: &SenderRateLimiter,
    expected_nonce: Option<i128>,
    check_balance: bool,
    key_overlay: Option<&HashMap<String, (String, String)>>,
) -> Result<(), Reject> {
    // 1. size
    let tx_map = tx
        .as_map()
        .ok_or_else(|| fail("transaction must be an object"))?;
    if tx.canonical().len() > max_tx_bytes() {
        return Err(fail("transaction exceeds admission size cap"));
    }
    // evm_raw_transfer envelope-level checks only; v1.8.0 adds the
    // evm_raw_contract envelope on flag-on (evm_mode) states only.
    let envelope_kind = tx.get("kind").and_then(|v| v.as_str());
    let evm_contract_envelope = envelope_kind == Some("evm_raw_contract")
        && state.get("evm_mode").is_some();
    if envelope_kind == Some("evm_raw_transfer") || evm_contract_envelope {
        if !tx.key_set_eq(&["chain_id", "kind", "raw"])
            || tx.get("chain_id").and_then(|v| v.as_str()) != Some(CHAIN_ID)
        {
            return Err(fail(if evm_contract_envelope {
                "invalid evm_raw_contract envelope"
            } else {
                "invalid evm_raw_transfer envelope"
            }));
        }
        let raw = tx.get("raw").and_then(|v| v.as_str()).unwrap_or("");
        // STAGE4 PORT (Stage 1 lab patch): was 524_288 hex chars.
        if !raw.starts_with("0x") || raw.len() > 2_097_152 {
            return Err(fail("invalid evm raw payload"));
        }
        return Ok(());
    }
    // 2. schema
    if !tx.key_set_eq(&TX_FIELDS) {
        return Err(fail("unknown or missing tx fields"));
    }
    // 3. chain / kind
    let kind = tx.get("kind").and_then(|v| v.as_str()).unwrap_or("");
    if tx.get("chain_id").and_then(|v| v.as_str()) != Some(CHAIN_ID) || !KINDS.contains(&kind) {
        return Err(fail("invalid chain or tx kind"));
    }
    // 3.5 TX-SLIM format gate (design §2.1/§2.6): an unknown present
    // tx_format fails closed, exactly as in core.apply_tx.
    let tx_format = state.get("tx_format");
    if tx_format.is_some() && tx_format.and_then(|v| v.as_str()) != Some("slim-v2") {
        return Err(fail("unknown tx format"));
    }
    // 3.6 Native ECDSA gate: an unknown present ecdsa_mode fails
    // closed, exactly as in core.apply_tx; while the flag is absent,
    // ECDSA identities fail at the same resolution points (and with
    // the same errors) as in core.
    let ecdsa_enabled = match state.get("ecdsa_mode") {
        None => false,
        Some(Json::Str(s)) if s == ECDSA_MODE_V1 => true,
        Some(_) => return Err(fail("unknown ecdsa mode")),
    };
    let auth = tx.get("auth").cloned().unwrap_or(Json::Null);
    let sender_json = tx.get("sender").cloned().unwrap_or(Json::Null);
    let sender: String;
    if tx_format.and_then(|v| v.as_str()) == Some("slim-v2") {
        // ---- v2 steps 4–5 (design §2.6): auth shape, then key
        // resolution WITHOUT cryptography.  Resolution order for the
        // registry is batch overlay first, then state `keys`.
        let auth_ok = auth.key_set_eq(&["algorithm", "signature"])
            || auth.key_set_eq(&["algorithm", "public_key", "signature"])
            || auth.key_set_eq(&["algorithm", "signature", "guardian_votes"])
            || auth.key_set_eq(&["algorithm", "public_key", "signature", "guardian_votes"]);
        if !auth_ok || (AGENT_KINDS.contains(&kind) && auth.get("public_key").is_some()) {
            return Err(fail("invalid auth structure"));
        }
        let alg = auth.get("algorithm").and_then(|v| v.as_str());
        let sig = auth.get("signature").and_then(|v| v.as_str());
        let pk = auth.get("public_key").and_then(|v| v.as_str());
        if alg.is_none() || sig.is_none() || (auth.get("public_key").is_some() && pk.is_none()) {
            return Err(fail("invalid auth field types"));
        }
        let alg = alg.unwrap();
        sender = match sender_json.as_str() {
            Some(s) => s.to_string(),
            None => return Err(fail("invalid sender")),
        };
        let entry = |addr: &str| -> Option<(String, String)> {
            if let Some(overlay) = key_overlay {
                if let Some(e) = overlay.get(addr) {
                    return Some(e.clone());
                }
            }
            state
                .get("keys")
                .and_then(|k| k.get(addr))
                .and_then(|record| {
                    Some((
                        record.get("algorithm")?.as_str()?.to_string(),
                        record.get("public_key")?.as_str()?.to_string(),
                    ))
                })
        };
        if AGENT_KINDS.contains(&kind) {
            let grant = state.get("agents").and_then(|a| a.get(&sender));
            if grant.is_none() {
                return Err(fail("AI agent key not authorized"));
            }
            if grant.and_then(|g| g.get("algorithm")).and_then(|v| v.as_str())
                == Some(crypto::ECDSA)
                && !ecdsa_enabled
            {
                return Err(fail("invalid sender/public key"));
            }
        } else if let Some(carried_pk) = pk {
            if alg == crypto::ECDSA && !ecdsa_enabled {
                return Err(fail("invalid sender/public key"));
            }
            let signer_addr = crypto::address(alg, carried_pk)
                .map_err(|_| fail("invalid sender/public key"))?;
            if sender != signer_addr {
                return Err(fail("public key does not own sender address"));
            }
            if let Some(e) = entry(&sender) {
                if e != (alg.to_string(), carried_pk.to_string()) {
                    return Err(fail("public key does not match registered key"));
                }
            }
        } else {
            let e = match entry(&sender) {
                Some(e) => e,
                None => return Err(fail("sender key not registered")),
            };
            if alg != e.0 {
                return Err(fail("algorithm does not match registered key"));
            }
        }
    } else {
        // 4. auth shape
        let auth_ok = auth.key_set_eq(&["algorithm", "public_key", "signature"])
            || auth.key_set_eq(&["algorithm", "public_key", "signature", "guardian_votes"]);
        if !auth_ok {
            return Err(fail("invalid auth structure"));
        }
        let alg = auth.get("algorithm").and_then(|v| v.as_str());
        let pk = auth.get("public_key").and_then(|v| v.as_str());
        let sig = auth.get("signature").and_then(|v| v.as_str());
        if alg.is_none() || pk.is_none() || sig.is_none() {
            return Err(fail("invalid auth field types"));
        }
        // 5. sender derivation + binding
        if alg.unwrap() == crypto::ECDSA && !ecdsa_enabled {
            return Err(fail("invalid sender/public key"));
        }
        let signer_addr = crypto::address(alg.unwrap(), pk.unwrap())
            .map_err(|_| fail("invalid sender/public key"))?;
        if !AGENT_KINDS.contains(&kind) && sender_json != Json::Str(signer_addr.clone()) {
            return Err(fail("public key does not own sender address"));
        }
        sender = match sender_json.as_str() {
            Some(s) => s.to_string(),
            None => return Err(fail("invalid sender")),
        };
    }
    // 6. recipient format
    let recipient = tx.get("recipient").and_then(|v| v.as_str()).unwrap_or("");
    if !is_fort_address(recipient) {
        return Err(fail("invalid recipient"));
    }
    // 7. integer ranges + fee equality
    let nonce = check_int(tx.get("nonce").unwrap_or(&Json::Null), "nonce", false)?;
    let fee = check_int(tx.get("fee").unwrap_or(&Json::Null), "fee", true)?;
    if fee != MIN_FEE {
        return Err(fail("fee must equal 1 for this prototype"));
    }
    let amount = check_int(tx.get("amount").unwrap_or(&Json::Null), "amount", true)?;
    if tx.get("policy").and_then(|v| v.as_map()).is_none() {
        return Err(fail("invalid policy"));
    }
    let _ = tx_map;
    // 8. nonce window
    let want = expected_nonce.unwrap_or_else(|| {
        state
            .get("nonces")
            .and_then(|n| n.get(&sender))
            .and_then(|v| v.as_int())
            .unwrap_or(0)
            + 1
    });
    if nonce != want {
        return Err(fail("nonce mismatch / replay"));
    }
    // 9. balance precheck (pure pre-state rules only)
    if check_balance {
        let balance = state
            .get("balances")
            .and_then(|b| b.get(&sender))
            .and_then(|v| v.as_int())
            .unwrap_or(0);
        match kind {
            "transfer" | "agent_transfer" | "evm_fund" => {
                if amount <= 0 {
                    return Err(fail("invalid transfer amount"));
                }
                if balance < amount + MIN_FEE {
                    return Err(fail("insufficient funds"));
                }
            }
            "stake" => {
                if amount <= 0 || balance < amount + MIN_FEE {
                    return Err(fail("invalid stake amount or insufficient balance"));
                }
            }
            "unstake" | "withdraw_stake" => {
                if balance < MIN_FEE {
                    return Err(fail("insufficient fee balance"));
                }
            }
            "delegate" | "undelegate" | "withdraw_delegated" | "distribute_staking_rewards"
            | "claim_staking_rewards" | "slash_equivocation" => {}
            _ => {
                if balance < MIN_FEE {
                    return Err(fail("insufficient admin fee"));
                }
            }
        }
    }
    // 10. per-sender rate
    if !limiter.allow(&sender) {
        return Err(fail("per-sender admission rate exceeded"));
    }
    Ok(())
}

pub fn precheck_transactions(
    state: &Json,
    txs: &Json,
    limiter: &SenderRateLimiter,
) -> Result<(), Reject> {
    let list = txs
        .as_list()
        .ok_or_else(|| fail("batch must contain 1..100 signed transactions"))?;
    if list.is_empty() || list.len() > 100 {
        return Err(fail("batch must contain 1..100 signed transactions"));
    }
    let mut nonces: HashMap<String, i128> = HashMap::new();
    let mut seen: HashSet<String> = HashSet::new();
    // TX-SLIM v2 batch overlay (design §2.6/D15): registrations
    // carried by earlier txs of this batch are visible to later
    // same-batch step-5 resolution, the exact analogue of the nonce
    // progression below.
    let mut key_overlay: HashMap<String, (String, String)> = HashMap::new();
    for tx in list {
        let sender = tx.get("sender").and_then(|v| v.as_str()).map(|s| s.to_string());
        let expected = sender.as_ref().and_then(|s| nonces.get(s).copied());
        let check_balance = sender.as_ref().map(|s| !seen.contains(s)).unwrap_or(true);
        precheck_tx_inner(state, tx, limiter, expected, check_balance, Some(&key_overlay))?;
        if let (Some(sender), Some(nonce)) =
            (sender.clone(), tx.get("nonce").and_then(|v| v.as_int()))
        {
            nonces.insert(sender.clone(), nonce + 1);
            seen.insert(sender);
        }
        if let Some(sender) = &sender {
            let auth = tx.get("auth");
            let carried = auth.and_then(|a| {
                Some((
                    a.get("algorithm")?.as_str()?.to_string(),
                    a.get("public_key")?.as_str()?.to_string(),
                ))
            });
            let registered = state
                .get("keys")
                .and_then(|k| k.get(sender))
                .is_some();
            if let Some(carried) = carried {
                if !registered && !key_overlay.contains_key(sender) {
                    key_overlay.insert(sender.clone(), carried);
                }
            }
        }
    }
    Ok(())
}

/// `admission.guard_proposal`: extract a proposal's tx list from a vote /
/// BFT envelope and run the cheap checks against the node's state.
pub fn guard_proposal(chain: &Json, data: &Json, limiter: &SenderRateLimiter) -> Result<(), Reject> {
    if data.as_map().is_none() {
        return Ok(());
    }
    let proposal = match data.get("proposal") {
        Some(p) if p.as_map().is_some() => p,
        _ => return Ok(()),
    };
    let txs = match proposal.get("transactions") {
        Some(t) => t,
        None => return Ok(()),
    };
    let state = chain.get("state").cloned().unwrap_or_else(Json::obj);
    precheck_transactions(&state, txs, limiter)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn state_with(address: &str, balance: i128) -> Json {
        let mut balances = BTreeMap::new();
        balances.insert(address.to_string(), Json::Int(balance));
        let mut state = BTreeMap::new();
        state.insert("balances".into(), Json::Object(balances));
        state.insert("nonces".into(), Json::Object(BTreeMap::new()));
        Json::Object(state)
    }

    #[test]
    fn precheck_accepts_valid_and_rejects_tampered() {
        let wallet = crate::wallet::new_wallet(crypto::DEMO).unwrap();
        let address = wallet.get("address").and_then(|v| v.as_str()).unwrap().to_string();
        let recipient = crate::wallet::new_wallet(crypto::DEMO).unwrap();
        let recipient = recipient.get("address").and_then(|v| v.as_str()).unwrap().to_string();
        let state = state_with(&address, 1_000);
        let limiter = SenderRateLimiter::default_limiter();
        let tx = fortress_core::core::create_signed_tx(
            &wallet, &recipient, 10, 1, "transfer", Json::obj(), None, None,
        )
        .unwrap();
        assert!(precheck_tx(&state, &tx, &limiter, None, true).is_ok());
        // Wrong nonce (replay / gap).
        let bad_nonce = fortress_core::core::create_signed_tx(
            &wallet, &recipient, 10, 2, "transfer", Json::obj(), None, None,
        )
        .unwrap();
        assert!(precheck_tx(&state, &bad_nonce, &limiter, None, true).is_err());
        // Fee tampering.
        let mut tampered = tx.clone();
        if let Some(map) = tampered.as_map_mut() {
            map.insert("fee".into(), Json::Int(2));
        }
        assert!(precheck_tx(&state, &tampered, &limiter, None, true).is_err());
        // Overspend.
        let overspend = fortress_core::core::create_signed_tx(
            &wallet, &recipient, 100_000, 1, "transfer", Json::obj(), None, None,
        )
        .unwrap();
        assert!(precheck_tx(&state, &overspend, &limiter, None, true).is_err());
        // Batch progression: tx nonce 1 then nonce 2 from the same sender.
        let tx2 = fortress_core::core::create_signed_tx(
            &wallet, &recipient, 10, 2, "transfer", Json::obj(), None, None,
        )
        .unwrap();
        let batch = Json::List(vec![tx, tx2]);
        assert!(precheck_transactions(&state, &batch, &limiter).is_ok());
    }

    #[test]
    fn precheck_v2_registration_and_batch_overlay() {
        let wallet = crate::wallet::new_wallet(crypto::DEMO).unwrap();
        let address = wallet.get("address").and_then(|v| v.as_str()).unwrap().to_string();
        let recipient = crate::wallet::new_wallet(crypto::DEMO).unwrap();
        let recipient = recipient.get("address").and_then(|v| v.as_str()).unwrap().to_string();
        // v2 state: registry present but empty; the sender is funded.
        let mut state = state_with(&address, 1_000);
        if let Some(map) = state.as_map_mut() {
            map.insert("tx_format".into(), Json::Str("slim-v2".to_string()));
            map.insert("keys".into(), Json::Object(BTreeMap::new()));
        }
        let limiter = SenderRateLimiter::default_limiter();
        let carriage = fortress_core::core::create_signed_tx_v2(
            &wallet, &recipient, 10, 1, "transfer", Json::obj(), None, None, true,
        )
        .unwrap();
        let plain = fortress_core::core::create_signed_tx_v2(
            &wallet, &recipient, 10, 2, "transfer", Json::obj(), None, None, false,
        )
        .unwrap();
        // Carriage from an unregistered sender is admissible.
        assert!(precheck_tx(&state, &carriage, &limiter, None, true).is_ok());
        // The same sender without carriage and without a registry
        // entry is not — on its own.
        let err = precheck_tx(&state, &plain, &limiter, None, true).unwrap_err();
        assert_eq!(err.0, "sender key not registered");
        // In a batch, the carriage registers the sender for the later
        // no-carriage tx (batch-local registration overlay).
        let batch = Json::List(vec![carriage, plain]);
        assert!(precheck_transactions(&state, &batch, &limiter).is_ok());
        // Unknown format fails closed.
        let mut bogus = state.clone();
        if let Some(map) = bogus.as_map_mut() {
            map.insert("tx_format".into(), Json::Str("bogus-v9".to_string()));
        }
        let any_tx = fortress_core::core::create_signed_tx_v2(
            &wallet, &recipient, 10, 1, "transfer", Json::obj(), None, None, true,
        )
        .unwrap();
        let err = precheck_tx(&bogus, &any_tx, &limiter, None, true).unwrap_err();
        assert_eq!(err.0, "unknown tx format");
    }
}
