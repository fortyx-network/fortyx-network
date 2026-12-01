//! Coordinator state machine:
//!
//!   observe (finalized, 2-endpoint agreement) -> register intent ->
//!   collect validator attestations -> mint wETH on the lab chain ->
//!   burn -> collect attestations + bridge-attester ECDSA signatures
//!   -> submit release -> mark released.
//!
//! Fail-closed throughout: no mint without a finalized observation
//! agreed by two endpoints, no release submission without the
//! internal attestation threshold, and the gateway itself enforces
//! the external threshold on-chain.

use std::collections::BTreeMap;
use std::thread::sleep;
use std::time::Duration;

use ed25519_dalek::{SigningKey as EdSigningKey, VerifyingKey as EdVerifyingKey};
use k256::ecdsa::SigningKey;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::eth::{
    address_of_key, eip55, format_wei, hex_decode, hex_encode, keccak256, LegacyTx,
};
use crate::gateway;
use crate::lab::{attest, Attestation, LabChain, LabLock, LockRef, LockStatus, LAB_GENESIS};
use crate::rpc::{receipt_gas_used, receipt_succeeded, EthRpc};

pub const SEPOLIA_CHAIN_ID: u64 = 11155111;
/// Gas price cap protecting the lab budget: 10 gwei.
pub const GAS_PRICE_CAP: u128 = 10_000_000_000;
pub const VALIDATOR_THRESHOLD: usize = 3; // of 4
pub const ATTESTER_THRESHOLD: u128 = 2; // of 3

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CoordState {
    pub gateway: Option<String>,
    pub deploy_tx: Option<String>,
    pub setup_tx: Option<String>,
    /// destFortyx hash (hex, no 0x) -> FORTYX account that locks were
    /// created for. Observed locks with an unknown dest are recorded
    /// as skipped, never minted (fail-closed).
    pub dest_registry: BTreeMap<String, String>,
    pub skipped_unknown_dest: Vec<String>,
    pub lock_txs: BTreeMap<String, String>, // lock_id -> lock tx hash
    pub release_txs: BTreeMap<String, String>, // lock_id -> release tx hash
    pub last_finalized_seen: u64,
    /// First block to scan for Locked events (the gateway deployment
    /// block). Public endpoints cap eth_getLogs ranges (~50k blocks),
    /// so scanning from genesis is not an option.
    #[serde(default)]
    pub scan_from_block: u64,
}

pub struct Keys {
    pub deployer: SigningKey,
    pub validators: Vec<EdSigningKey>,
    pub attesters: Vec<SigningKey>,
}

impl Keys {
    pub fn validator_pubkeys(&self) -> Vec<EdVerifyingKey> {
        self.validators.iter().map(|k| k.verifying_key()).collect()
    }
    pub fn attester_addresses(&self) -> Vec<crate::eth::Address> {
        self.attesters.iter().map(address_of_key).collect()
    }
}

/// Gas limit from the node's own estimate (x1.3 headroom), falling
/// back to `fallback` if estimation fails. The public Sepolia
/// endpoints' estimates proved accurate to ~1% for the deploy,
/// while vanilla EVM gas models under-predict this chain's actual
/// charges by a large factor — never trust a hardcoded limit here.
pub fn gas_limit_for(
    rpc: &dyn EthRpc,
    from: &crate::eth::Address,
    to: Option<&crate::eth::Address>,
    value: u128,
    data: &[u8],
    fallback: u64,
) -> u64 {
    match rpc.estimate_gas(from, to, value, data) {
        Ok(est) => {
            let with_headroom = est.saturating_mul(13) / 10;
            with_headroom.min(12_000_000).max(100_000) as u64
        }
        Err(_) => fallback,
    }
}

pub fn gas_price_capped(rpc: &dyn EthRpc) -> Result<u128, String> {
    let network = rpc.gas_price()?;
    let price = network.saturating_mul(2).max(1_000_000_000);
    if price > GAS_PRICE_CAP {
        return Err(format!(
            "gas price {price} wei exceeds lab cap {GAS_PRICE_CAP} wei; refusing to proceed"
        ));
    }
    Ok(price)
}

/// Send a signed tx and wait for its receipt.
pub fn send_and_wait(
    rpc: &dyn EthRpc,
    key: &SigningKey,
    chain_id: u64,
    tx: LegacyTx,
    max_polls: usize,
) -> Result<(String, Value), String> {
    let raw = tx.sign(key, chain_id);
    let hash = format!("0x{}", hex_encode(&LegacyTx::tx_hash(&raw)));
    rpc.send_raw_transaction(&raw)?;
    for _ in 0..max_polls {
        if let Some(receipt) = rpc.get_receipt(&hash)? {
            return Ok((hash, receipt));
        }
        sleep(Duration::from_secs(3));
    }
    Err(format!("tx {hash} not mined after {max_polls} polls"))
}

pub fn deploy_gateway(
    rpc: &dyn EthRpc,
    keys: &Keys,
    chain_id: u64,
    bytecode: &[u8],
) -> Result<(String, String, Value), String> {
    let deployer = address_of_key(&keys.deployer);
    let nonce = rpc.transaction_count(&deployer)?;
    let price = gas_price_capped(rpc)?;
    // NOTE: Sepolia as served by the public endpoints charges far
    // more for creation than a vanilla EVM model predicts (measured:
    // a 196-byte creation used 470,935 gas on-chain; estimators put
    // this gateway at ~6.38M). The limit is set generously; only
    // gasUsed is ever charged.
    let tx = LegacyTx {
        nonce,
        gas_price: price,
        gas_limit: 7_500_000,
        to: None,
        value: 0,
        data: bytecode.to_vec(),
    };
    let (hash, receipt) = send_and_wait(rpc, &keys.deployer, chain_id, tx, 40)?;
    if !receipt_succeeded(&receipt) {
        return Err(format!("gateway deploy reverted: tx {hash}"));
    }
    let addr = receipt
        .get("contractAddress")
        .and_then(|a| a.as_str())
        .ok_or("deploy receipt missing contractAddress")?
        .to_string();
    Ok((addr, hash, receipt))
}

pub fn setup_attesters(
    rpc: &dyn EthRpc,
    keys: &Keys,
    chain_id: u64,
    gateway: &crate::eth::Address,
) -> Result<(String, Value), String> {
    let deployer = address_of_key(&keys.deployer);
    let nonce = rpc.transaction_count(&deployer)?;
    let price = gas_price_capped(rpc)?;
    let data = gateway::encode_set_attesters(&keys.attester_addresses(), ATTESTER_THRESHOLD);
    let gas_limit = gas_limit_for(rpc, &deployer, Some(gateway), 0, &data, 600_000);
    let tx = LegacyTx {
        nonce,
        gas_price: price,
        gas_limit,
        to: Some(*gateway),
        value: 0,
        data,
    };
    let (hash, receipt) = send_and_wait(rpc, &keys.deployer, chain_id, tx, 40)?;
    if !receipt_succeeded(&receipt) {
        return Err(format!("setAttesters reverted: tx {hash}"));
    }
    Ok((hash, receipt))
}

/// The deployer (acting as the lab test user) locks ETH. Returns
/// (lock_id hex, tx hash, receipt).
pub fn submit_lock(
    rpc: &dyn EthRpc,
    keys: &Keys,
    chain_id: u64,
    gateway: &crate::eth::Address,
    amount_wei: u128,
    fortyx_owner: &str,
    state: &mut CoordState,
) -> Result<(String, String, Value), String> {
    let dest = keccak256(fortyx_owner.as_bytes());
    state
        .dest_registry
        .insert(hex_encode(&dest), fortyx_owner.to_string());
    let deployer = address_of_key(&keys.deployer);
    let balance = rpc.get_balance(&deployer)?;
    if balance < amount_wei {
        return Err(format!(
            "deployer balance {} wei < lock amount {} wei",
            balance, amount_wei
        ));
    }
    let nonce = rpc.transaction_count(&deployer)?;
    let price = gas_price_capped(rpc)?;
    let data = gateway::encode_lock(&dest);
    let gas_limit = gas_limit_for(rpc, &deployer, Some(gateway), amount_wei, &data, 400_000);
    let tx = LegacyTx {
        nonce,
        gas_price: price,
        gas_limit,
        to: Some(*gateway),
        value: amount_wei,
        data,
    };
    let (hash, receipt) = send_and_wait(rpc, &keys.deployer, chain_id, tx, 40)?;
    if !receipt_succeeded(&receipt) {
        return Err(format!("lock reverted: tx {hash}"));
    }
    // Extract the lock id from the Locked log in the receipt.
    let logs = receipt
        .get("logs")
        .and_then(|l| l.as_array())
        .cloned()
        .unwrap_or_default();
    for log in &logs {
        if let Ok(ev) = gateway::parse_locked_log(log) {
            let lock_id = format!("0x{}", hex_encode(&ev.lock_id));
            state.lock_txs.insert(lock_id.clone(), hash.clone());
            return Ok((lock_id, hash, receipt));
        }
    }
    Err("lock receipt contains no Locked event".into())
}

/// Fetch finalized Locked events, requiring two endpoints to agree on
/// the finalized block hash (EthereumObserver rule). Returns the
/// events and the agreed finalized block number.
pub fn observe_finalized_locks(
    primary: &dyn EthRpc,
    secondary: &dyn EthRpc,
    gateway: &crate::eth::Address,
    from_block: u64,
) -> Result<(u64, Vec<gateway::LockedEvent>), String> {
    let (n1, h1) = primary.finalized_block()?;
    let (n2, h2) = secondary.finalized_block()?;
    let scan = |target: u64| -> Result<Vec<gateway::LockedEvent>, String> {
        // Nothing finalized at or after the scan start yet: the
        // empty result is a normal state, not an error.
        if from_block > target {
            return Ok(Vec::new());
        }
        // Window the log scan: public endpoints cap the range.
        let mut all = Vec::new();
        let mut from = from_block;
        loop {
            let to = (from + 49_000).min(target);
            let logs = primary.get_logs(gateway, &gateway::locked_topic(), from, to)?;
            all.extend(parse_events(&logs)?);
            if to >= target {
                break;
            }
            from = to + 1;
        }
        Ok(all)
    };
    if n1 != n2 || h1 != h2 {
        // Endpoints may be a block apart transiently; require the
        // hash of the *lower* finalized height to agree instead.
        let lower = n1.min(n2);
        let b1 = primary.block_by_number(&format!("0x{lower:x}"))?;
        let b2 = secondary.block_by_number(&format!("0x{lower:x}"))?;
        let bh1 = b1.get("hash").and_then(|h| h.as_str()).unwrap_or("");
        let bh2 = b2.get("hash").and_then(|h| h.as_str()).unwrap_or("");
        if bh1.is_empty() || bh1 != bh2 {
            return Err(format!(
                "finalized observation disagreement: {n1}/{h1} vs {n2}/{h2}"
            ));
        }
        let events = scan(lower)?;
        return Ok((lower, events));
    }
    let events = scan(n1)?;
    Ok((n1, events))
}

fn parse_events(logs: &[Value]) -> Result<Vec<gateway::LockedEvent>, String> {
    let mut out = Vec::new();
    for log in logs {
        out.push(gateway::parse_locked_log(log)?);
    }
    Ok(out)
}

pub struct InboundOutcome {
    pub minted: Vec<String>,
    pub skipped_unknown_dest: Vec<String>,
    pub already_known: Vec<String>,
}

/// Observe finalized locks and mint wETH for the known ones.
/// Replay-safe: locks already in the lab chain are never re-minted.
pub fn run_inbound(
    primary: &dyn EthRpc,
    secondary: &dyn EthRpc,
    keys: &Keys,
    gateway: &crate::eth::Address,
    lab: &mut LabChain,
    state: &mut CoordState,
) -> Result<InboundOutcome, String> {
    let (finalized, events) =
        observe_finalized_locks(primary, secondary, gateway, state.scan_from_block)?;
    state.last_finalized_seen = finalized;
    let gateway_evm = eip55(gateway);
    let mut outcome = InboundOutcome {
        minted: Vec::new(),
        skipped_unknown_dest: Vec::new(),
        already_known: Vec::new(),
    };
    for ev in events {
        let lock_id = format!("0x{}", hex_encode(&ev.lock_id));
        if lab.locks.contains_key(&lock_id) {
            outcome.already_known.push(lock_id);
            continue;
        }
        let dest_key = hex_encode(&ev.dest_fortyx);
        let owner = match state.dest_registry.get(&dest_key) {
            Some(o) => o.clone(),
            None => {
                if !state.skipped_unknown_dest.contains(&lock_id) {
                    state.skipped_unknown_dest.push(lock_id.clone());
                }
                outcome.skipped_unknown_dest.push(lock_id);
                continue;
            }
        };
        lab.register_lock(LabLock {
            lock_id: lock_id.clone(),
            amount: ev.amount,
            owner: owner.clone(),
            sepolia_sender: eip55(&ev.sender),
            dest_fortyx_hash: dest_key,
            source_tx: ev.tx_hash.clone(),
            status: LockStatus::Observed,
        })?;
        let lref = LockRef {
            lock_id: lock_id.clone(),
            amount: ev.amount,
            owner: owner.clone(),
            dest_evm: gateway_evm.clone(),
        };
        let attestations: Vec<Attestation> = keys
            .validators
            .iter()
            .map(|v| attest(v, LAB_GENESIS, "mint", &lref))
            .collect();
        lab.mint(
            &lock_id,
            &keys.validator_pubkeys(),
            VALIDATOR_THRESHOLD,
            &gateway_evm,
            &attestations,
        )?;
        outcome.minted.push(lock_id);
    }
    lab.verify_invariants()?;
    Ok(outcome)
}

/// Collect the bridge-attester ECDSA signatures (65-byte r||s||v)
/// over the gateway release digest.
pub fn collect_release_signatures(
    keys: &Keys,
    chain_id: u64,
    gateway: &crate::eth::Address,
    lock_id: &[u8; 32],
    recipient: &crate::eth::Address,
    amount: u128,
) -> Vec<Vec<u8>> {
    let digest = gateway::release_digest(chain_id, gateway, lock_id, recipient, amount);
    keys.attesters
        .iter()
        .map(|k| {
            let (r, s, v) = crate::eth::sign_digest(k, &digest);
            let mut sig = Vec::with_capacity(65);
            sig.extend_from_slice(&r);
            sig.extend_from_slice(&s);
            sig.push(v);
            sig
        })
        .collect()
}

/// Execute the release for a burned lock: internal attestations ->
/// bridge-attester signatures -> on-chain release -> mark released.
/// Returns (tx hash, receipt).
pub fn execute_release(
    rpc: &dyn EthRpc,
    keys: &Keys,
    chain_id: u64,
    gateway: &crate::eth::Address,
    lab: &mut LabChain,
    state: &mut CoordState,
    lock_id_hex: &str,
) -> Result<(String, Value), String> {
    let lock = lab
        .locks
        .get(lock_id_hex)
        .ok_or_else(|| format!("unknown lock: {lock_id_hex}"))?
        .clone();
    if lock.status != LockStatus::Burned {
        return Err(format!("lock not in Burned state: {lock_id_hex}"));
    }
    let recipient = crate::eth::parse_address(&lock.sepolia_sender)?;
    let lock_id_bytes = {
        let raw = hex_decode(lock_id_hex)?;
        if raw.len() != 32 {
            return Err("lock id must be 32 bytes".into());
        }
        let mut b = [0u8; 32];
        b.copy_from_slice(&raw);
        b
    };

    // Cross-check the locally computed digest against the contract.
    let view = rpc.call_view(
        gateway,
        &gateway::encode_release_digest_call(&lock_id_bytes, &recipient, lock.amount),
    )?;
    let local_digest = gateway::release_digest(
        chain_id,
        gateway,
        &lock_id_bytes,
        &recipient,
        lock.amount,
    );
    if view.len() != 32 || view[..] != local_digest[..] {
        return Err("release digest mismatch between coordinator and gateway".into());
    }

    // Internal layer: validator attestations (verified inside
    // lab.mark_released after the on-chain step succeeds).
    let lref = LockRef {
        lock_id: lock_id_hex.to_string(),
        amount: lock.amount,
        owner: lock.owner.clone(),
        dest_evm: lock.sepolia_sender.clone(),
    };
    let attestations: Vec<Attestation> = keys
        .validators
        .iter()
        .map(|v| attest(v, LAB_GENESIS, "release", &lref))
        .collect();
    // Verify the internal threshold BEFORE sending anything on-chain.
    crate::lab::verify_attestations(
        &keys.validator_pubkeys(),
        VALIDATOR_THRESHOLD,
        LAB_GENESIS,
        "release",
        &lref,
        &attestations,
    )?;

    let signatures = collect_release_signatures(
        keys,
        chain_id,
        gateway,
        &lock_id_bytes,
        &recipient,
        lock.amount,
    );
    let data = gateway::encode_release(&lock_id_bytes, &signatures);
    let deployer = address_of_key(&keys.deployer);
    let nonce = rpc.transaction_count(&deployer)?;
    let price = gas_price_capped(rpc)?;
    let gas_limit = gas_limit_for(rpc, &deployer, Some(gateway), 0, &data, 600_000);
    let tx = LegacyTx {
        nonce,
        gas_price: price,
        gas_limit,
        to: Some(*gateway),
        value: 0,
        data,
    };
    let (hash, receipt) = send_and_wait(rpc, &keys.deployer, chain_id, tx, 40)?;
    if !receipt_succeeded(&receipt) {
        return Err(format!("release reverted on-chain: tx {hash}"));
    }
    lab.mark_released(
        lock_id_hex,
        &keys.validator_pubkeys(),
        VALIDATOR_THRESHOLD,
        &attestations,
    )?;
    state
        .release_txs
        .insert(lock_id_hex.to_string(), hash.clone());
    lab.verify_invariants()?;
    Ok((hash, receipt))
}

/// Resubmit the release for an already-released lock to prove the
/// gateway rejects replays on-chain. Returns the receipt (expected
/// to show a revert).
pub fn attempt_replay_release(
    rpc: &dyn EthRpc,
    keys: &Keys,
    chain_id: u64,
    gateway: &crate::eth::Address,
    lab: &LabChain,
    lock_id_hex: &str,
) -> Result<(String, Value), String> {
    let lock = lab
        .locks
        .get(lock_id_hex)
        .ok_or_else(|| format!("unknown lock: {lock_id_hex}"))?
        .clone();
    let recipient = crate::eth::parse_address(&lock.sepolia_sender)?;
    let raw = hex_decode(lock_id_hex)?;
    let mut lock_id_bytes = [0u8; 32];
    lock_id_bytes.copy_from_slice(&raw);
    let signatures = collect_release_signatures(
        keys,
        chain_id,
        gateway,
        &lock_id_bytes,
        &recipient,
        lock.amount,
    );
    let data = gateway::encode_release(&lock_id_bytes, &signatures);
    let deployer = address_of_key(&keys.deployer);
    let nonce = rpc.transaction_count(&deployer)?;
    let price = gas_price_capped(rpc)?;
    let gas_limit = gas_limit_for(rpc, &deployer, Some(gateway), 0, &data, 600_000);
    let tx = LegacyTx {
        nonce,
        gas_price: price,
        gas_limit,
        to: Some(*gateway),
        value: 0,
        data,
    };
    send_and_wait(rpc, &keys.deployer, chain_id, tx, 40)
}

pub fn describe_balances(
    rpc: &dyn EthRpc,
    keys: &Keys,
    gateway: Option<&crate::eth::Address>,
    lab: &LabChain,
) -> Result<Vec<String>, String> {
    let deployer = address_of_key(&keys.deployer);
    let mut lines = vec![format!(
        "deployer {}: {} wei ({} ETH)",
        eip55(&deployer),
        rpc.get_balance(&deployer)?,
        format_wei(rpc.get_balance(&deployer)?)
    )];
    if let Some(gw) = gateway {
        lines.push(format!(
            "gateway {}: {} wei ({} ETH)",
            eip55(gw),
            rpc.get_balance(gw)?,
            format_wei(rpc.get_balance(gw)?)
        ));
    }
    for (account, _) in &lab.balances {
        lines.push(format!(
            "lab wETH {account}: {} wei",
            lab.balance(account)
        ));
    }
    Ok(lines)
}

pub fn receipt_summary(receipt: &Value) -> String {
    format!(
        "status={} gasUsed={}",
        if receipt_succeeded(receipt) { "ok" } else { "REVERTED" },
        receipt_gas_used(receipt)
    )
}
