//! bridge-attester: the FORTYX-side attestation service for the public
//! Solana bridge.
//!
//! The resident chain's internal bridge (`bridge_mint` / `bridge_release`)
//! requires attestations signed by the genesis validator set
//! (fortress-core::bridge::check_attestations, quorum 3 of 4). Those keys
//! live in the validator homes and have no rotation path -- the registry
//! is created at genesis and no transaction kind can add members -- so
//! this service loads the four validator key files IN PLACE (read-only,
//! never copied) and signs an attestation ONLY when every policy gate
//! passes:
//!
//!   * the referenced lock exists on the resident chain and is in the
//!     required status ("locked" for mint, "burned" for release);
//!   * the lock's destination is the Solana gateway EVM address;
//!   * a valid owner intent (fortress-core verified signature, signer ==
//!     lock owner) matches lock id / amount / owner;
//!   * for release, the Solana burn is independently verified (burn
//!     transaction + one-shot BurnRecord account + burner match);
//!   * amount is within the per-transaction and per-day caps; each
//!     (action, lock_id) is volume-counted once, so replays cannot drain
//!     the daily budget and re-signing the same lock is idempotent.
//!
//! Loopback only. Every decision (signed or refused) is appended to an
//! audit log. Key material is never logged. Setting the STOP file in
//! BRIDGE_DIR disables signing immediately.

use std::collections::BTreeMap;
use std::io::Write;
use std::sync::Mutex;

use fortress_bridge_relay as lib;
use lib::{Conf, Req, Resp};
use serde_json::{json, Value};

use fortress_bridge_tools::Result as BridgeResult;
use fortress_bridge_tools::solana::{
    burn_record_pda, decode_burn_record,
};
use fortress_bridge_tools::solana_rpc::{SolanaRPC, SolanaRpcLike};
use fortress_bridge_tools::transport::HttpTransport;

struct ValidatorKey {
    algorithm: String,
    public_key: String,
    private_key: String,
}

struct State {
    conf: Conf,
    validators: Vec<ValidatorKey>,
    signed_path: String,
    signed: Mutex<BTreeMap<String, Value>>,
    audit: Mutex<std::fs::File>,
}

fn load_validators(conf: &Conf) -> Result<Vec<ValidatorKey>, String> {
    let mut out = Vec::new();
    for i in 0..4 {
        let path = format!("{}/node{i}/validator.json", conf.fortyx_home);
        let text = std::fs::read_to_string(&path)
            .map_err(|e| format!("cannot read validator home node{i}: {e}"))?;
        let value: Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
        let get = |k: &str| {
            value
                .get(k)
                .and_then(Value::as_str)
                .map(str::to_string)
                .ok_or_else(|| format!("validator node{i} missing {k}"))
        };
        out.push(ValidatorKey {
            algorithm: get("algorithm")?,
            public_key: get("public_key")?,
            private_key: get("private_key")?,
        });
    }
    Ok(out)
}

/// Fail-closed startup self-checks: the loaded keys must be exactly the
/// resident chain's genesis validator set, and each must round-trip a
/// signature over a bridge attestation message.
fn self_check(conf: &Conf, validators: &[ValidatorKey]) -> Result<(), String> {
    let chain_path = format!("{}/node0/chain.json", conf.fortyx_home);
    let text = std::fs::read_to_string(&chain_path)
        .map_err(|e| format!("cannot read resident chain state: {e}"))?;
    let chain: Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
    let genesis = chain
        .get("genesis")
        .and_then(|g| g.get("validator_set"))
        .and_then(Value::as_array)
        .ok_or("resident chain genesis validator_set missing")?;
    let mut genesis_keys: Vec<(String, String)> = genesis
        .iter()
        .filter_map(|v| {
            Some((
                v.get("algorithm")?.as_str()?.to_string(),
                v.get("public_key")?.as_str()?.to_string(),
            ))
        })
        .collect();
    genesis_keys.sort();
    let mut loaded_keys: Vec<(String, String)> = validators
        .iter()
        .map(|v| (v.algorithm.clone(), v.public_key.clone()))
        .collect();
    loaded_keys.sort();
    if genesis_keys != loaded_keys || genesis_keys.len() != 4 {
        return Err("loaded validator keys do not match the genesis validator set".into());
    }
    // Sign/verify probe per validator (dummy lock; message shape is the
    // real one). Nothing is submitted anywhere.
    let dummy = fortress_core::json::Json::from_serde(&json!({
        "id": "0000000000000000000000000000000000000000000000000000000000000000",
        "owner": "fort1000000000000000000000000000000000000000000",
        "dest_evm": lib::gateway_evm_address(),
        "amount": 1,
    }))
    .map_err(|e| e.to_string())?;
    let message = fortress_core::bridge::attestation_message(
        Some(lib::GENESIS_HASH),
        "mint",
        &dummy,
    )
    .map_err(|e| format!("attestation message probe failed: {e}"))?;
    for v in validators {
        let sig = fortress_core::crypto::sign(&v.algorithm, &v.private_key, &message)
            .map_err(|e| format!("validator sign probe failed: {e}"))?;
        if !fortress_core::crypto::verify(&v.algorithm, &v.public_key, &message, &sig) {
            return Err("validator verify probe failed".into());
        }
        let derived = fortress_core::crypto::address(&v.algorithm, &v.public_key)
            .map_err(|e| e.to_string())?;
        if derived.is_empty() {
            return Err("validator address derivation failed".into());
        }
    }
    Ok(())
}

impl State {
    fn audit(&self, event: Value) {
        if let Ok(mut file) = self.audit.lock() {
            let mut line = event;
            if let Some(obj) = line.as_object_mut() {
                obj.insert("at".into(), json!(lib::now_unix()));
            }
            let _ = writeln!(file, "{line}");
            let _ = file.flush();
        }
    }

    fn save_signed(&self, map: &BTreeMap<String, Value>) {
        if let Ok(text) = serde_json::to_string_pretty(&Value::Object(
            map.iter().map(|(k, v)| (k.clone(), v.clone())).collect(),
        )) {
            let tmp = format!("{}.tmp", self.signed_path);
            if std::fs::write(&tmp, text).is_ok() {
                let _ = std::fs::rename(&tmp, &self.signed_path);
            }
        }
    }
}

/// Independent Solana-side verification for the release action: the burn
/// transaction must be a successful bridge_burn instruction by the
/// intent's Solana address, and the one-shot BurnRecord account must
/// bind (lock_id, amount, owner, burner).
fn verify_solana_burn(
    conf: &Conf,
    intent: &lib::IntentRec,
    burn_tx_signature: &str,
) -> BridgeResult<()> {
    use fortress_bridge_tools::BridgeError;
    let mut rpc = SolanaRPC::new(&conf.solana_rpc_url, HttpTransport::new())?;
    let tx = rpc
        .get_transaction(burn_tx_signature)?
        .ok_or_else(|| BridgeError::new("burn transaction not found on Solana"))?;
    if !tx.err.is_null() {
        return Err(BridgeError::new("burn transaction failed on Solana"));
    }
    let burner = fortress_bridge_tools::base58::b58decode_pubkey(&intent.dest_address)?;
    let (record_pda, _) = burn_record_pda(&lib::program_id(), &intent.lock_id)?;
    let mut seen = false;
    for ix in &tx.parsed.instructions {
        if ix.program_id != lib::program_id() || ix.data.first() != Some(&3u8) {
            continue;
        }
        if ix.accounts.len() >= 5 && ix.accounts[0] == burner && ix.accounts[4] == record_pda {
            seen = true;
        }
    }
    if !seen {
        return Err(BridgeError::new(
            "transaction is not a bridge burn by the intent's Solana address for this lock",
        ));
    }
    let info = rpc
        .get_account_info(&record_pda)?
        .ok_or_else(|| BridgeError::new("burn record account does not exist"))?;
    if info.owner != lib::program_id() {
        return Err(BridgeError::new("burn record account is foreign-owned"));
    }
    let record = decode_burn_record(&info.data)?;
    if record.lock_id != intent.lock_id
        || record.amount != intent.amount as u64
        || record.owner != intent.owner
        || record.burner != burner
    {
        return Err(BridgeError::new("burn record does not match the intent"));
    }
    Ok(())
}

fn handle_attest(state: &State, req: &Req) -> Resp {
    let conf = &state.conf;
    if conf.stopped() {
        return Resp::err(503, "bridge is stopped by the emergency switch");
    }
    let body = match req.json() {
        Ok(v) => v,
        Err(e) => return Resp::err(400, &e),
    };
    let action = body.get("action").and_then(Value::as_str).unwrap_or("");
    let lock_id = body.get("lock_id").and_then(Value::as_str).unwrap_or("");
    let refuse = |state: &State, status: u16, reason: &str| {
        state.audit(json!({
            "service": "attester", "decision": "refused", "action": action,
            "lock_id": lock_id, "reason": reason,
        }));
        Resp::err(status, reason)
    };
    if action != "mint" && action != "release" {
        return refuse(state, 400, "action must be mint or release");
    }
    let intent_raw = match body.get("intent") {
        Some(v) if !v.is_null() => v.clone(),
        _ => return refuse(state, 400, "intent is required"),
    };
    let intent = match lib::verify_intent(&intent_raw) {
        Ok(i) => i,
        Err(e) => return refuse(state, 422, &e),
    };
    if intent.lock_id != lock_id {
        return refuse(state, 409, "intent lock_id does not match the request");
    }
    // Resident-chain lock state is the ground truth for amount/owner.
    let locks = match lib::fetch_locks(conf) {
        Ok(l) => l,
        Err(e) => return refuse(state, 503, &format!("cannot read resident bridge state: {e}")),
    };
    let Some(lock) = locks.iter().find(|l| l.id == lock_id) else {
        return refuse(state, 404, "lock is not visible on the resident chain");
    };
    let required_status = if action == "mint" { "locked" } else { "burned" };
    if lock.status != required_status {
        return refuse(
            state,
            409,
            &format!("lock status is {}, need {required_status}", lock.status),
        );
    }
    if lock.dest_evm != lib::gateway_evm_address() {
        return refuse(state, 409, "lock destination is not the Solana gateway");
    }
    if lock.owner != intent.owner || lock.amount != intent.amount {
        return refuse(state, 409, "lock and intent disagree on owner or amount");
    }
    if lock.amount < 1 || lock.amount > conf.per_tx_cap {
        return refuse(state, 409, "amount is outside the per-transaction cap");
    }
    if action == "release" {
        let Some(sig) = body.get("burn_tx_signature").and_then(Value::as_str) else {
            return refuse(state, 400, "burn_tx_signature is required for release");
        };
        if let Err(e) = verify_solana_burn(conf, &intent, sig) {
            return refuse(state, 422, &format!("Solana burn verification failed: {e}"));
        }
    }
    // Caps: volume for (action, lock_id) counts once, so a retried or
    // replayed request for the same lock can re-sign (idempotent) but
    // cannot consume the daily budget twice.
    let key = format!("{action}:{lock_id}");
    {
        let signed = state.signed.lock().unwrap();
        if !signed.contains_key(&key) {
            let today = lib::today_utc();
            let spent: i128 = signed
                .values()
                .filter(|e| e.get("day").and_then(Value::as_str) == Some(today.as_str()))
                .map(|e| e.get("amount").and_then(Value::as_i64).unwrap_or(0) as i128)
                .sum();
            if spent + lock.amount > conf.daily_cap {
                return refuse(state, 429, "daily bridge cap reached");
            }
        }
    }
    let lock_json = match fortress_core::json::Json::from_serde(&json!({
        "id": lock.id, "owner": lock.owner, "dest_evm": lock.dest_evm, "amount": lock.amount,
    })) {
        Ok(j) => j,
        Err(e) => return refuse(state, 500, &e),
    };
    let message = match fortress_core::bridge::attestation_message(
        Some(lib::GENESIS_HASH),
        action,
        &lock_json,
    ) {
        Ok(m) => m,
        Err(e) => return refuse(state, 500, &format!("attestation message failed: {e}")),
    };
    let mut records = Vec::new();
    for v in &state.validators {
        match fortress_core::crypto::sign(&v.algorithm, &v.private_key, &message) {
            Ok(sig) => records.push(json!({
                "algorithm": v.algorithm, "public_key": v.public_key, "signature": sig,
            })),
            Err(e) => {
                return refuse(state, 500, &format!("validator signing failed: {e}"));
            }
        }
    }
    if records.len() < 3 {
        return refuse(state, 500, "fewer than quorum validators available");
    }
    records.truncate(3);
    {
        let mut signed = state.signed.lock().unwrap();
        if !signed.contains_key(&key) {
            signed.insert(
                key.clone(),
                json!({"amount": lock.amount, "day": lib::today_utc(), "at": lib::now_unix()}),
            );
            state.save_signed(&signed);
        }
    }
    state.audit(json!({
        "service": "attester", "decision": "signed", "action": action,
        "lock_id": lock_id, "amount": lock.amount, "owner": lock.owner,
    }));
    Resp::ok(json!({
        "attestations": records, "quorum": 3, "members": state.validators.len(),
    }))
}

fn main() {
    let conf = Conf::from_env();
    let validators = match load_validators(&conf) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("bridge-attester: {e}");
            std::process::exit(1);
        }
    };
    if let Err(e) = self_check(&conf, &validators) {
        eprintln!("bridge-attester self-check failed: {e}");
        std::process::exit(1);
    }
    let dir = format!("{}/attester", conf.bridge_dir);
    std::fs::create_dir_all(&dir).expect("create attester dir");
    let signed_path = format!("{dir}/signed.json");
    let signed: BTreeMap<String, Value> = std::fs::read_to_string(&signed_path)
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or_default();
    let audit = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(format!("{dir}/audit.jsonl"))
        .expect("open audit log");
    let state = std::sync::Arc::new(State {
        conf: conf.clone(),
        validators,
        signed_path,
        signed: Mutex::new(signed),
        audit: Mutex::new(audit),
    });
    println!(
        "bridge-attester: 4 genesis validators verified; signing on 127.0.0.1:{} (per-tx cap {}, daily cap {})",
        lib::ATTESTER_PORT,
        conf.per_tx_cap,
        conf.daily_cap
    );
    let bind = format!("127.0.0.1:{}", lib::ATTESTER_PORT);
    if let Err(e) = lib::serve(&bind, move |req| match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/health") => Resp::ok(json!({
            "ok": true, "members": 4, "quorum": 3, "genesis": lib::GENESIS_HASH,
            "stopped": state.conf.stopped(),
        })),
        ("POST", "/attest") => handle_attest(&state, req),
        _ => Resp::err(404, "not found"),
    }) {
        eprintln!("bridge-attester: {e}");
        std::process::exit(1);
    }
}
