//! bridge-relay: the public Solana bridge relay service.
//!
//! Responsibilities:
//!   * accept owner intents (fortress-core verified) via POST /intent
//!     (reached publicly only through the dashboard backend + public
//!     proxy, both of which keep their own gates);
//!   * watch resident-chain locks and drive the outbound flow:
//!     lock "locked" -> attestation service -> internal bridge_mint ->
//!     lock "minted" -> Solana wFYX mint via the bridge-tools
//!     coordinator/relayer (persistent production attester set);
//!   * drive the inbound flow: discover the user's Solana burn
//!     (burn-notify hint or burn-record PDA scan), verify the burn
//!     package with the coordinator, then once the owner has burned the
//!     escrow claim on FORTYX (lock "burned"), obtain release
//!     attestations and submit bridge_release from the relay account
//!     (the chain requires the releaser to differ from the lock owner).
//!
//! Every step is derived from on-chain state before acting, so a
//! restart at any point resumes safely; submissions that already landed
//! are detected by status and never repeated. State is persisted
//! atomically. The STOP file in BRIDGE_DIR halts all activity.
//!
//! The relay's own FORTYX account is a dedicated Ed25519 demo wallet
//! holding a small faucet-funded balance for the 1 FYX tx fees of
//! bridge_mint / bridge_release. It can never move escrowed funds: the
//! chain credits releases to the lock owner, not the submitter.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, Mutex};

use base64::Engine;
use fortress_bridge_relay as lib;
use lib::{Conf, Req, Resp};
use serde_json::{json, Value};

use fortress_bridge_tools::base58::{b58decode_pubkey, b58encode};
use fortress_bridge_tools::chain_state::{BridgeLock, ChainStateView};
use fortress_bridge_tools::solana::{
    associated_token_address, bridge_burn_instruction, burn_record_pda, compile_message,
    config_pda, decode_config, processed_lock_pda, AttesterSet,
};
use fortress_bridge_tools::solana_coord::SolanaBridgeCoordinator;
use fortress_bridge_tools::solana_relayer::{load_keypair, relay_mint, wait_status, Keypair};
use fortress_bridge_tools::solana_rpc::{SolanaRPC, SolanaRpcLike};
use fortress_bridge_tools::transport::HttpTransport;
use fortress_bridge_tools::wallet::Wallet;
use fortress_bridge_tools::hex_encode;

// ---------------------------------------------------------------------------
// Persistent state
// ---------------------------------------------------------------------------

#[derive(Default)]
struct RelayState {
    /// lock_id -> record (the intent JSON plus progress milestones).
    records: BTreeMap<String, Value>,
    daily_day: String,
    daily_solana_minted: i128,
}

struct Service {
    conf: Conf,
    state: Mutex<RelayState>,
    state_path: String,
    relay_wallet: fortress_core::json::Json,
    relay_address: String,
    payer: Keypair,
    attester_keypairs: Vec<Keypair>,
}

impl Service {
    fn save(&self, st: &RelayState) {
        let doc = json!({
            "records": st.records,
            "daily": {"day": st.daily_day, "solana_minted": st.daily_solana_minted},
        });
        if let Ok(text) = serde_json::to_string_pretty(&doc) {
            let tmp = format!("{}.tmp", self.state_path);
            if std::fs::write(&tmp, text).is_ok() {
                let _ = std::fs::rename(&tmp, &self.state_path);
            }
        }
    }

    fn rpc(&self) -> Result<SolanaRPC<HttpTransport>, String> {
        SolanaRPC::new(&self.conf.solana_rpc_url, HttpTransport::new())
            .map_err(|e| e.to_string())
    }

    /// Build the bridge-tools coordinator from the LIVE on-chain config
    /// (mirrors the CLI's coordinator_for): the provided attester
    /// keypairs must be a subset of the config set and meet threshold.
    fn coordinator(
        &self,
        rpc: &mut SolanaRPC<HttpTransport>,
    ) -> Result<(SolanaBridgeCoordinator, Vec<Wallet>), String> {
        let (config_addr, _) = config_pda(&lib::program_id());
        let info = rpc
            .get_account_info(&config_addr)
            .map_err(|e| e.to_string())?
            .ok_or("bridge config account not found on Solana")?;
        let config = decode_config(&info.data).map_err(|e| e.to_string())?;
        for kp in &self.attester_keypairs {
            if !config.attesters.contains(&kp.pubkey) {
                return Err(
                    "a loaded attester keypair is not in the on-chain config attester set"
                        .into(),
                );
            }
        }
        if self.attester_keypairs.len() < config.threshold as usize {
            return Err("fewer attester keypairs loaded than the on-chain threshold".into());
        }
        let hexes: Vec<String> = config.attesters.iter().map(|k| hex_encode(k)).collect();
        let refs: Vec<&str> = hexes.iter().map(String::as_str).collect();
        let onchain_set = AttesterSet::new(&refs).map_err(|e| e.to_string())?;
        if onchain_set.threshold != config.threshold as usize {
            return Err("on-chain config threshold is not the quorum of its set".into());
        }
        let coordinator = SolanaBridgeCoordinator::new(lib::program_id(), onchain_set, config.mint)
            .map_err(|e| e.to_string())?;
        let wallets: Vec<Wallet> = self
            .attester_keypairs
            .iter()
            .map(|kp| Wallet::from_demo_seed(&kp.seed))
            .collect();
        Ok((coordinator, wallets))
    }

    fn state_view(&self, locks: &[lib::Lock]) -> ChainStateView {
        let mut view = ChainStateView {
            genesis_hash: Some(lib::GENESIS_HASH.to_string()),
            ..Default::default()
        };
        for lock in locks {
            view.set_lock(BridgeLock {
                id: lock.id.clone(),
                owner: lock.owner.clone(),
                dest_evm: lock.dest_evm.clone(),
                amount: lock.amount as u64,
                status: lock.status.clone(),
                height: Some(lock.height),
            });
        }
        view
    }
}

// ---------------------------------------------------------------------------
// Internal (FORTYX) transaction submission
// ---------------------------------------------------------------------------

fn submit_internal(
    svc: &Service,
    kind: &str,
    amount: i128,
    policy: Value,
) -> Result<String, String> {
    let account = lib::fetch_account(&svc.conf, &svc.relay_address)?;
    let nonce = account.get("nonce").and_then(Value::as_i64).unwrap_or(0) as i128 + 1;
    let key_registered = account
        .get("key_registered")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let policy_json = fortress_core::json::Json::from_serde(&policy).map_err(|e| e.to_string())?;
    let tx = fortress_core::core::create_signed_tx_v2(
        &svc.relay_wallet,
        &svc.relay_address,
        amount,
        nonce,
        kind,
        policy_json,
        None,
        None,
        !key_registered,
    )
    .map_err(|e| format!("build {kind} tx: {e}"))?;
    let receipt = lib::submit_tx(&svc.conf, &tx)?;
    receipt
        .get("tx_hash")
        .and_then(Value::as_str)
        .map(str::to_string)
        .ok_or_else(|| "submit receipt missing tx_hash".to_string())
}

fn request_attestations(
    svc: &Service,
    action: &str,
    intent_raw: &Value,
    burn_tx_signature: Option<&str>,
) -> Result<Vec<Value>, String> {
    let mut body = json!({"action": action, "lock_id": intent_raw["lock_id"], "intent": intent_raw});
    if let Some(sig) = burn_tx_signature {
        body["burn_tx_signature"] = json!(sig);
    }
    let (status, value) = lib::post_json(&format!("{}/attest", svc.conf.attester_url), &body)?;
    if status != 200 {
        let msg = value
            .get("error")
            .and_then(Value::as_str)
            .unwrap_or("attester error")
            .to_string();
        return Err(format!("attester refused ({status}): {msg}"));
    }
    value
        .get("attestations")
        .and_then(Value::as_array)
        .cloned()
        .ok_or_else(|| "attester response missing attestations".to_string())
}

// ---------------------------------------------------------------------------
// Poll cycle: advance every tracked lock as far as on-chain state allows
// ---------------------------------------------------------------------------

fn set_field(svc: &Service, lock_id: &str, key: &str, value: Value) {
    let mut st = svc.state.lock().unwrap();
    if let Some(rec) = st.records.get_mut(lock_id) {
        rec[key] = value;
        rec["updated_at"] = json!(lib::now_unix());
    }
    svc.save(&st);
}

fn set_error(svc: &Service, st: &mut RelayState, lock_id: &str, error: Option<String>) {
    if let Some(rec) = st.records.get_mut(lock_id) {
        rec["last_error"] = match &error {
            Some(e) => json!(e),
            None => Value::Null,
        };
        rec["updated_at"] = json!(lib::now_unix());
    }
    let _ = svc;
}

fn poll_once(svc: &Service) {
    if svc.conf.stopped() {
        return;
    }
    let locks = match lib::fetch_locks(&svc.conf) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("bridge-relay: cannot fetch locks: {e}");
            return;
        }
    };
    let lock_ids: Vec<String> = {
        let st = svc.state.lock().unwrap();
        st.records.keys().cloned().collect()
    };
    for lock_id in lock_ids {
        if svc.conf.stopped() {
            return;
        }
        if let Err(e) = advance(svc, &locks, &lock_id) {
            let mut st = svc.state.lock().unwrap();
            set_error(svc, &mut st, &lock_id, Some(e));
            svc.save(&st);
        }
    }
}

fn advance(svc: &Service, locks: &[lib::Lock], lock_id: &str) -> Result<(), String> {
    let (intent_raw, rec) = {
        let st = svc.state.lock().unwrap();
        let rec = st
            .records
            .get(lock_id)
            .cloned()
            .ok_or("record vanished")?;
        (rec["intent"].clone(), rec)
    };
    let intent = lib::verify_intent(&intent_raw)?;
    let lock = locks.iter().find(|l| &l.id == lock_id);
    let mut changed = false;

    // Phase derivation from the resident lock status + milestones.
    let status = lock.map(|l| l.status.as_str()).unwrap_or("");
    match status {
        "locked" => {
            if rec.get("fortyx_mint_tx").and_then(Value::as_str).is_none() {
                let records = request_attestations(svc, "mint", &intent_raw, None)?;
                let policy = json!({"lock_id": lock_id, "attestations": records});
                let tx_hash = submit_internal(svc, "bridge_mint", intent.amount, policy)?;
                set_field(svc, lock_id, "fortyx_mint_tx", json!(tx_hash));
                changed = true;
            }
        }
        "minted" => {
            if rec.get("solana_mint_tx").and_then(Value::as_str).is_none() {
                // Crash recovery: if a previous attempt sent the Solana
                // mint but died before persisting its signature, the
                // processed-lock PDA already exists and re-minting
                // would fail forever with AccountAlreadyInitialized.
                // Adopt the original mint signature instead.
                if let Some(sig) = recover_mint_signature(svc, lock_id)? {
                    set_field(svc, lock_id, "solana_mint_tx", json!(sig));
                    let mut st = svc.state.lock().unwrap();
                    let today = lib::today_utc();
                    if st.daily_day != today {
                        st.daily_day = today;
                        st.daily_solana_minted = 0;
                    }
                    st.daily_solana_minted += intent.amount;
                    svc.save(&st);
                    changed = true;
                }
            }
            let mint_missing = svc
                .state
                .lock()
                .unwrap()
                .records
                .get(lock_id)
                .and_then(|r| r.get("solana_mint_tx"))
                .and_then(Value::as_str)
                .is_none();
            if mint_missing {
                // Relay-side daily cap (the attester's cap is the
                // binding one for the internal leg; this one guards the
                // Solana leg in the same budget window).
                {
                    let mut st = svc.state.lock().unwrap();
                    let today = lib::today_utc();
                    if st.daily_day != today {
                        st.daily_day = today.clone();
                        st.daily_solana_minted = 0;
                    }
                    if st.daily_solana_minted + intent.amount > svc.conf.daily_cap {
                        return Err("daily bridge cap reached (relay)".into());
                    }
                }
                let mut rpc = svc.rpc()?;
                let (mut coordinator, wallets) = svc.coordinator(&mut rpc)?;
                coordinator
                    .intents
                    .push((lock_id.to_string(), intent.coordinator_payload()));
                let view = svc.state_view(locks);
                let signature = relay_mint(
                    &mut rpc,
                    &mut coordinator,
                    &view,
                    lib::GENESIS_HASH,
                    lock_id,
                    &wallets,
                    &svc.payer,
                )
                .map_err(|e| e.to_string())?;
                wait_status(&mut rpc, &signature, 90.0).map_err(|e| e.to_string())?;
                {
                    let mut st = svc.state.lock().unwrap();
                    if let Some(rec) = st.records.get_mut(lock_id) {
                        rec["solana_mint_tx"] = json!(signature);
                        rec["updated_at"] = json!(lib::now_unix());
                    }
                    st.daily_solana_minted += intent.amount;
                    svc.save(&st);
                }
                changed = true;
            }
            // Burn discovery/verification can proceed in the same cycle
            // on later polls (needs the mint milestone persisted).
        }
        _ => {}
    }

    // Inbound: once the Solana mint exists, look for the burn.
    let rec_now = {
        let st = svc.state.lock().unwrap();
        st.records.get(lock_id).cloned().unwrap_or(rec.clone())
    };
    if rec_now.get("solana_mint_tx").and_then(Value::as_str).is_some()
        && rec_now.get("burn_verified").and_then(Value::as_bool) != Some(true)
        && status != "released"
    {
        verify_burn(svc, &intent, &rec_now)?;
        let mut st = svc.state.lock().unwrap();
        if let Some(rec) = st.records.get_mut(lock_id) {
            if rec.get("burn_verified").and_then(Value::as_bool) == Some(true) {
                changed = true;
            }
        }
        drop(st);
    }

    // Release: the owner has burned the escrow claim on FORTYX.
    if status == "burned" {
        let burn_sig = rec_now
            .get("burn_tx_signature")
            .and_then(Value::as_str)
            .map(str::to_string);
        let Some(burn_sig) = burn_sig else {
            return Err("lock is burned but no verified Solana burn is on record".into());
        };
        if rec_now.get("fortyx_release_tx").and_then(Value::as_str).is_none() {
            let records = request_attestations(svc, "release", &intent_raw, Some(&burn_sig))?;
            let policy = json!({"lock_id": lock_id, "attestations": records});
            let tx_hash = submit_internal(svc, "bridge_release", intent.amount, policy)?;
            set_field(svc, lock_id, "fortyx_release_tx", json!(tx_hash));
            changed = true;
        }
    }
    if changed {
        let mut st = svc.state.lock().unwrap();
        set_error(svc, &mut st, lock_id, None);
        svc.save(&st);
    }
    Ok(())
}

/// If the processed-lock PDA for this lock already exists on Solana,
/// the mint already happened in a previous attempt: adopt its earliest
/// successful signature instead of re-minting.
fn recover_mint_signature(svc: &Service, lock_id: &str) -> Result<Option<String>, String> {
    let mut rpc = svc.rpc()?;
    let (pda, _) = processed_lock_pda(&lib::program_id(), lock_id).map_err(|e| e.to_string())?;
    let exists = rpc
        .get_account_info(&pda)
        .map_err(|e| e.to_string())?
        .is_some();
    if !exists {
        return Ok(None);
    }
    let result = rpc
        .rpc(
            "getSignaturesForAddress",
            json!([b58encode(&pda), {"limit": 20, "commitment": "confirmed"}]),
        )
        .map_err(|e| e.to_string())?;
    let mut sigs: Vec<String> = Vec::new();
    if let Some(items) = result.as_array() {
        for item in items {
            if item.get("err").map(|e| !e.is_null()).unwrap_or(true) {
                continue;
            }
            if let Some(sig) = item.get("signature").and_then(Value::as_str) {
                sigs.push(sig.to_string());
            }
        }
    }
    // getSignaturesForAddress returns newest first; the mint is oldest.
    Ok(sigs.into_iter().last())
}

/// Discover candidate burn transactions (hint first, then a scan of the
/// burn-record PDA's signature history) and verify the first that
/// passes the coordinator's full burn-package verification.
fn verify_burn(svc: &Service, intent: &lib::IntentRec, rec: &Value) -> Result<(), String> {
    let mut rpc = svc.rpc()?;
    let (mut coordinator, wallets) = svc.coordinator(&mut rpc)?;
    coordinator
        .intents
        .push((intent.lock_id.clone(), intent.coordinator_payload()));
    let mut candidates: Vec<String> = Vec::new();
    if let Some(hint) = rec.get("burn_tx_hint").and_then(Value::as_str) {
        candidates.push(hint.to_string());
    }
    let (record_pda, _) = burn_record_pda(&lib::program_id(), &intent.lock_id)
        .map_err(|e| e.to_string())?;
    let result = rpc
        .rpc(
            "getSignaturesForAddress",
            json!([b58encode(&record_pda), {"limit": 20, "commitment": "confirmed"}]),
        )
        .map_err(|e| e.to_string())?;
    if let Some(items) = result.as_array() {
        for item in items {
            if item.get("err").map(|e| !e.is_null()).unwrap_or(true) {
                continue;
            }
            if let Some(sig) = item.get("signature").and_then(Value::as_str) {
                if !candidates.iter().any(|c| c == sig) {
                    candidates.push(sig.to_string());
                }
            }
        }
    }
    for sig in candidates {
        // Release attestations bind the burn transaction signature, so
        // they are produced per candidate.
        let mut records = Vec::new();
        let mut attested = true;
        for wallet in &wallets {
            match coordinator.attest_release_message(
                wallet,
                lib::GENESIS_HASH,
                &intent.lock_id,
                &sig,
            ) {
                Ok(record) => records.push(record.to_value()),
                Err(_) => {
                    attested = false;
                    break;
                }
            }
        }
        if !attested {
            continue;
        }
        let records_json = Value::Array(records);
        match coordinator.verify_burn_package(
            &mut rpc,
            lib::GENESIS_HASH,
            &intent.lock_id,
            &sig,
            &records_json,
        ) {
            Ok(package) => {
                let mut st = svc.state.lock().unwrap();
                if let Some(rec) = st.records.get_mut(&intent.lock_id) {
                    rec["burn_verified"] = json!(true);
                    rec["burn_tx_signature"] = json!(sig);
                    rec["burner"] = json!(package.burner);
                    rec["updated_at"] = json!(lib::now_unix());
                }
                svc.save(&st);
                return Ok(());
            }
            Err(_) => continue,
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// HTTP endpoints
// ---------------------------------------------------------------------------

fn handle_intent(svc: &Service, req: &Req) -> Resp {
    if svc.conf.stopped() {
        return Resp::err(503, "bridge is stopped by the emergency switch");
    }
    let body = match req.json() {
        Ok(v) => v,
        Err(e) => return Resp::err(400, &e),
    };
    let Some(intent_raw) = body.get("intent").cloned() else {
        return Resp::err(400, "missing intent");
    };
    let intent = match lib::verify_intent(&intent_raw) {
        Ok(i) => i,
        Err(e) => return Resp::err(422, &e),
    };
    if intent.amount > svc.conf.per_tx_cap {
        return Resp::err(409, "amount exceeds the per-transaction bridge cap");
    }
    let mut st = svc.state.lock().unwrap();
    if let Some(existing) = st.records.get(&intent.lock_id) {
        if existing["intent"] == intent_raw {
            return Resp::ok(json!({"ok": true, "lock_id": intent.lock_id, "duplicate": true}));
        }
        return Resp::err(409, "a different intent is already registered for this lock");
    }
    st.records.insert(
        intent.lock_id.clone(),
        json!({
            "intent": intent_raw,
            "registered_at": lib::now_unix(),
            "updated_at": lib::now_unix(),
        }),
    );
    svc.save(&st);
    Resp::ok(json!({"ok": true, "lock_id": intent.lock_id}))
}

fn handle_burn_tx(svc: &Service, req: &Req) -> Resp {
    if svc.conf.stopped() {
        return Resp::err(503, "bridge is stopped by the emergency switch");
    }
    let body = match req.json() {
        Ok(v) => v,
        Err(e) => return Resp::err(400, &e),
    };
    let lock_id = body.get("lock_id").and_then(Value::as_str).unwrap_or("");
    let user_b58 = body.get("user_pubkey").and_then(Value::as_str).unwrap_or("");
    let (intent_raw, minted) = {
        let st = svc.state.lock().unwrap();
        match st.records.get(lock_id) {
            Some(rec) => (
                rec["intent"].clone(),
                rec.get("solana_mint_tx").and_then(Value::as_str).is_some(),
            ),
            None => return Resp::err(404, "unknown lock_id (register the intent first)"),
        }
    };
    if !minted {
        return Resp::err(409, "the Solana mint for this lock has not completed yet");
    }
    let intent = match lib::verify_intent(&intent_raw) {
        Ok(i) => i,
        Err(e) => return Resp::err(422, &e),
    };
    if user_b58 != intent.dest_address {
        return Resp::err(409, "user_pubkey is not the intent's Solana address");
    }
    let user = match b58decode_pubkey(user_b58) {
        Ok(k) => k,
        Err(e) => return Resp::err(400, &e.to_string()),
    };
    let mut rpc = match svc.rpc() {
        Ok(r) => r,
        Err(e) => return Resp::err(503, &e),
    };
    let (config_addr, _) = config_pda(&lib::program_id());
    let info = match rpc.get_account_info(&config_addr) {
        Ok(Some(i)) => i,
        Ok(None) => return Resp::err(503, "bridge config account not found"),
        Err(e) => return Resp::err(503, &e.to_string()),
    };
    let config = match decode_config(&info.data) {
        Ok(c) => c,
        Err(e) => return Resp::err(503, &e.to_string()),
    };
    let (record_pda, _) = match burn_record_pda(&lib::program_id(), lock_id) {
        Ok(p) => p,
        Err(e) => return Resp::err(400, &e.to_string()),
    };
    if rpc.get_account_info(&record_pda).map(|o| o.is_some()).unwrap_or(false) {
        return Resp::err(409, "this lock has already been burned");
    }
    let ata = associated_token_address(&user, &config.mint);
    let ix = match bridge_burn_instruction(
        &lib::program_id(),
        &user,
        &config_addr,
        &config.mint,
        &ata,
        &record_pda,
        lock_id,
        intent.amount as u64,
        &intent.owner,
    ) {
        Ok(i) => i,
        Err(e) => return Resp::err(400, &e.to_string()),
    };
    let blockhash = match rpc.get_latest_blockhash() {
        Ok(b) => b,
        Err(e) => return Resp::err(503, &e.to_string()),
    };
    let (message, _keys) = compile_message(&[ix], &user, &blockhash);
    let mut tx = vec![1u8];
    tx.extend_from_slice(&[0u8; 64]);
    tx.extend_from_slice(&message);
    Resp::ok(json!({
        "tx_base64": base64::engine::general_purpose::STANDARD.encode(&tx),
        "burn_record": b58encode(&record_pda),
        "amount": intent.amount,
    }))
}

fn handle_burn_notify(svc: &Service, req: &Req) -> Resp {
    let body = match req.json() {
        Ok(v) => v,
        Err(e) => return Resp::err(400, &e),
    };
    let lock_id = body.get("lock_id").and_then(Value::as_str).unwrap_or("");
    let signature = body.get("signature").and_then(Value::as_str).unwrap_or("");
    let sig_ok = fortress_bridge_tools::base58::b58decode(signature)
        .map(|raw| raw.len() == 64)
        .unwrap_or(false);
    if !sig_ok {
        return Resp::err(400, "malformed signature");
    }
    let mut st = svc.state.lock().unwrap();
    let Some(rec) = st.records.get_mut(lock_id) else {
        return Resp::err(404, "unknown lock_id");
    };
    rec["burn_tx_hint"] = json!(signature);
    rec["updated_at"] = json!(lib::now_unix());
    svc.save(&st);
    Resp::ok(json!({"ok": true}))
}

fn handle_status(svc: &Service, req: &Req) -> Resp {
    let lock_id = req.query.get("lock_id").cloned().unwrap_or_default();
    let rec = {
        let st = svc.state.lock().unwrap();
        st.records.get(&lock_id).cloned()
    };
    let lock = lib::fetch_locks(&svc.conf)
        .ok()
        .and_then(|locks| locks.into_iter().find(|l| l.id == lock_id));
    let phase = phase_of(rec.as_ref(), lock.as_ref());
    Resp::ok(json!({
        "lock_id": lock_id,
        "phase": phase,
        "record": rec,
        "lock": lock.map(|l| json!({
            "owner": l.owner, "dest_evm": l.dest_evm, "amount": l.amount,
            "status": l.status, "height": l.height,
        })),
        "gateway_evm": lib::gateway_evm_address(),
        "wfyx_mint": lib::WFYZ_MINT_B58,
        "per_tx_cap": svc.conf.per_tx_cap,
        "daily_cap": svc.conf.daily_cap,
        "stopped": svc.conf.stopped(),
    }))
}

fn phase_of(rec: Option<&Value>, lock: Option<&lib::Lock>) -> &'static str {
    let status = lock.map(|l| l.status.as_str()).unwrap_or("");
    match status {
        "released" => return "released",
        "burned" => return "release_pending",
        _ => {}
    }
    let Some(rec) = rec else {
        return if lock.is_some() { "locked_unregistered" } else { "unknown" };
    };
    if rec.get("burn_verified").and_then(Value::as_bool) == Some(true) {
        return "burn_verified";
    }
    if rec.get("solana_mint_tx").and_then(Value::as_str).is_some() {
        return "solana_minted";
    }
    match status {
        "minted" => "internal_minted",
        "locked" => "locked",
        _ => "registered",
    }
}

// ---------------------------------------------------------------------------
// Wallet initialisation + main
// ---------------------------------------------------------------------------

fn init_wallet(path: &str) -> Result<String, String> {
    if Path::new(path).exists() {
        return Err(format!("{path} already exists; refusing to overwrite"));
    }
    // Ed25519 demo wallet: seed from /dev/urandom.
    let mut seed = [0u8; 32];
    {
        use std::io::Read;
        let mut f = std::fs::File::open("/dev/urandom").map_err(|e| e.to_string())?;
        f.read_exact(&mut seed).map_err(|e| e.to_string())?;
    }
    let wallet = Wallet::from_demo_seed(&seed);
    let doc = json!({
        "algorithm": wallet.algorithm,
        "public_key": wallet.public_key,
        "private_key": hex_encode(&seed),
        "address": wallet.address,
    });
    let text = serde_json::to_string_pretty(&doc).map_err(|e| e.to_string())?;
    std::fs::write(path, text).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(wallet.address)
}

fn load_relay_wallet(conf: &Conf) -> Result<(fortress_core::json::Json, String), String> {
    let path = format!("{}/keys/relay-wallet.json", conf.bridge_dir);
    let text = std::fs::read_to_string(&path)
        .map_err(|e| format!("cannot read relay wallet (run bridge-relay init-wallet first): {e}"))?;
    let value: Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
    let address = value
        .get("address")
        .and_then(Value::as_str)
        .ok_or("relay wallet missing address")?
        .to_string();
    let core = fortress_core::json::Json::from_serde(&value).map_err(|e| e.to_string())?;
    // Sanity: the stored private key must actually control the address.
    let algorithm = value.get("algorithm").and_then(Value::as_str).unwrap_or("");
    let public_key = value.get("public_key").and_then(Value::as_str).unwrap_or("");
    let derived = fortress_core::crypto::address(algorithm, public_key)
        .map_err(|e| format!("relay wallet key check failed: {e}"))?;
    if derived != address {
        return Err("relay wallet address does not match its public key".into());
    }
    Ok((core, address))
}

fn main() {
    let conf = Conf::from_env();
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("init-wallet") {
        let path = format!("{}/keys/relay-wallet.json", conf.bridge_dir);
        match init_wallet(&path) {
            Ok(address) => {
                println!("relay wallet created: {address}");
                return;
            }
            Err(e) => {
                eprintln!("bridge-relay init-wallet: {e}");
                std::process::exit(1);
            }
        }
    }
    let (relay_wallet, relay_address) = match load_relay_wallet(&conf) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("bridge-relay: {e}");
            std::process::exit(1);
        }
    };
    let payer = match load_keypair(Path::new(&format!("{}/keys/payer.json", conf.bridge_dir))) {
        Ok(k) => k,
        Err(e) => {
            eprintln!("bridge-relay: cannot load Solana payer keypair: {e}");
            std::process::exit(1);
        }
    };
    let mut attester_keypairs = Vec::new();
    for i in 0..4 {
        let path = format!("{}/keys/attester{i}.json", conf.bridge_dir);
        match load_keypair(Path::new(&path)) {
            Ok(k) => attester_keypairs.push(k),
            Err(e) => {
                eprintln!("bridge-relay: cannot load Solana attester keypair {i}: {e}");
                std::process::exit(1);
            }
        }
    }
    let dir = format!("{}/relay", conf.bridge_dir);
    std::fs::create_dir_all(&dir).expect("create relay dir");
    let state_path = format!("{dir}/state.json");
    let mut state = RelayState::default();
    if let Ok(text) = std::fs::read_to_string(&state_path) {
        if let Ok(doc) = serde_json::from_str::<Value>(&text) {
            if let Some(records) = doc.get("records").and_then(Value::as_object) {
                state.records = records.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
            }
            state.daily_day = doc
                .get("daily")
                .and_then(|d| d.get("day"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            state.daily_solana_minted = doc
                .get("daily")
                .and_then(|d| d.get("solana_minted"))
                .and_then(Value::as_i64)
                .unwrap_or(0) as i128;
        }
    }
    let svc = Arc::new(Service {
        conf: conf.clone(),
        state: Mutex::new(state),
        state_path,
        relay_wallet,
        relay_address: relay_address.clone(),
        payer,
        attester_keypairs,
    });
    println!(
        "bridge-relay: relay account {relay_address}; polling on 127.0.0.1:{} (per-tx cap {}, daily cap {})",
        lib::RELAY_PORT,
        conf.per_tx_cap,
        conf.daily_cap
    );
    let poll_svc = Arc::clone(&svc);
    std::thread::spawn(move || loop {
        poll_once(&poll_svc);
        std::thread::sleep(std::time::Duration::from_secs(15));
    });
    let bind = format!("127.0.0.1:{}", lib::RELAY_PORT);
    if let Err(e) = lib::serve(&bind, move |req| match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/health") => Resp::ok(json!({
            "ok": true, "relay_account": svc.relay_address,
            "genesis": lib::GENESIS_HASH, "stopped": svc.conf.stopped(),
        })),
        ("POST", "/intent") => handle_intent(&svc, req),
        ("POST", "/burn-tx") => handle_burn_tx(&svc, req),
        ("POST", "/burn-notify") => handle_burn_notify(&svc, req),
        ("GET", "/status") => handle_status(&svc, req),
        _ => Resp::err(404, "not found"),
    }) {
        eprintln!("bridge-relay: {e}");
        std::process::exit(1);
    }
}
