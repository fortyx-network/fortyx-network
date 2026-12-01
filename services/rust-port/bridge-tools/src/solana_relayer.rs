//! Solana bridge relayer / operational layer -- port of
//! `solana/wfyx-bridge/client/relayer.py`, plus the cluster-wait
//! helpers of `solana/wfyx-bridge/client/live_roundtrip.py`.
//!
//! This is plan phase 4 (the D layer: keys + sending) for the Solana
//! leg, ported after the 2026-11-29 devnet round trip (gate G1)
//! proved the flow end to end with the Python originals, and under
//! the owner's 2026-11-30 instruction to bring the Solana bridge to
//! production as far as it can work (NEAR stays parked, gate G2
//! untouched).  All cryptography, message formats and transaction
//! serialisation live in [`crate::solana`] / [`crate::solana_coord`];
//! this module is the operational glue: keypair files, the setup /
//! attester-rotation transactions, and the mint / burn relays against
//! a live [`SolanaRpcLike`] endpoint.
//!
//! Keypairs are Solana CLI JSON files (arrays of 64 bytes: 32-byte
//! seed || 32-byte public key).  Nothing here ever touches a real
//! asset: the functions take whatever RPC endpoint the caller hands
//! them, and the operator tooling points them at devnet only.

use std::path::Path;
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use crate::base58::b58encode;
use crate::chain_state::ChainStateView;
use crate::solana::{
    associated_token_address, ata_create_instruction, bridge_initialize_instruction,
    bridge_update_attesters_instruction, build_transaction, config_pda, mint_authority_pda,
    system_create_account, token_program_id, AttesterSet, MINT_ACCOUNT_SIZE,
    TOKEN_ACCOUNT_SIZE,
};
use crate::solana_coord::SolanaBridgeCoordinator;
use crate::solana_rpc::SolanaRpcLike;
use crate::wallet::{ed25519_public_from_seed, Wallet};
use crate::{BridgeError, Result};

/// A Solana keypair: `(public key, seed)`, the Python
/// `load_keypair` return value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Keypair {
    pub pubkey: [u8; 32],
    pub seed: [u8; 32],
}

/// `relayer.load_keypair`: read a Solana CLI keypair JSON file and
/// verify the stored public half matches the seed.  Error strings
/// mirror the Python `ValueError` messages.
pub fn load_keypair(path: &Path) -> Result<Keypair> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| BridgeError::new(format!("cannot read keypair file: {e}")))?;
    let doc: Value = serde_json::from_str(&text)
        .map_err(|e| BridgeError::new(format!("keypair file is not valid JSON: {e}")))?;
    let items = doc
        .as_array()
        .ok_or_else(|| BridgeError::new("keypair file must contain 64 bytes"))?;
    if items.len() != 64 {
        return Err(BridgeError::new("keypair file must contain 64 bytes"));
    }
    let mut raw = [0u8; 64];
    for (i, item) in items.iter().enumerate() {
        let byte = item
            .as_u64()
            .filter(|v| *v <= 255)
            .ok_or_else(|| BridgeError::new("keypair file must contain 64 bytes"))?;
        raw[i] = byte as u8;
    }
    let mut seed = [0u8; 32];
    let mut pubkey = [0u8; 32];
    seed.copy_from_slice(&raw[..32]);
    pubkey.copy_from_slice(&raw[32..]);
    if ed25519_public_from_seed(&seed) != pubkey {
        return Err(BridgeError::new(
            "keypair file public half does not match its seed",
        ));
    }
    Ok(Keypair { pubkey, seed })
}

/// Serialise a keypair back to the Solana CLI JSON shape (used by the
/// operator CLI's `gen-keypair`; the Python tools only ever read).
pub fn keypair_json(keypair: &Keypair) -> String {
    let mut bytes = Vec::with_capacity(64);
    bytes.extend_from_slice(&keypair.seed);
    bytes.extend_from_slice(&keypair.pubkey);
    let parts: Vec<String> = bytes.iter().map(|b| b.to_string()).collect();
    format!("[{}]", parts.join(","))
}

/// `relayer.setup_bridge` outcome (the Python result dict).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetupOutcome {
    pub config: String,
    pub mint: String,
    pub mint_authority: String,
    pub signature: String,
}

impl SetupOutcome {
    pub fn to_value(&self) -> Value {
        json!({
            "config": self.config,
            "mint": self.mint,
            "mint_authority": self.mint_authority,
            "signature": self.signature,
        })
    }
}

/// `relayer.setup_bridge`: create the wFYX mint account and
/// initialise the bridge config in one transaction.  Fails when the
/// config already exists, exactly like the Python original.
pub fn setup_bridge<R: SolanaRpcLike>(
    rpc: &mut R,
    program_id: &[u8; 32],
    payer: &Keypair,
    mint_keypair: &Keypair,
    attesters: &AttesterSet,
) -> Result<SetupOutcome> {
    let (config, _) = config_pda(program_id);
    if rpc.get_account_info(&config)?.is_some() {
        return Err(BridgeError::new("bridge config already initialised"));
    }
    // RPC call order mirrors the Python original exactly (blockhash
    // first, then rent): the mock cluster derives blockhashes from a
    // call counter, so the order is observable in the tx bytes.
    let blockhash = rpc.get_latest_blockhash()?;
    let rent = rpc.get_minimum_balance_for_rent_exemption(MINT_ACCOUNT_SIZE as u64)?;
    let instructions = vec![
        system_create_account(
            &payer.pubkey,
            &mint_keypair.pubkey,
            rent,
            MINT_ACCOUNT_SIZE as u64,
            &token_program_id(),
        ),
        bridge_initialize_instruction(
            program_id,
            &payer.pubkey,
            &config,
            &mint_keypair.pubkey,
            attesters,
        ),
    ];
    let (tx, _sig) = build_transaction(
        &instructions,
        &payer.pubkey,
        &blockhash,
        &[
            (payer.pubkey, payer.seed),
            (mint_keypair.pubkey, mint_keypair.seed),
        ],
    )?;
    let sent = rpc.send_transaction(&tx)?;
    Ok(SetupOutcome {
        config: b58encode(&config),
        mint: b58encode(&mint_keypair.pubkey),
        mint_authority: b58encode(&mint_authority_pda(program_id).0),
        signature: sent,
    })
}

/// Rotate the on-chain attester set (program instruction 1; the
/// config authority -- the payer -- must sign).  The Python
/// `bridge_update_attesters_instruction` builder existed since the
/// library port; the 2026-11-29 recovery driver drove it inline.
/// This is the operational form: build, sign, send in one call.
pub fn update_attesters<R: SolanaRpcLike>(
    rpc: &mut R,
    program_id: &[u8; 32],
    payer: &Keypair,
    attesters: &AttesterSet,
) -> Result<String> {
    let (config, _) = config_pda(program_id);
    let blockhash = rpc.get_latest_blockhash()?;
    let ix = bridge_update_attesters_instruction(program_id, &payer.pubkey, &config, attesters);
    let (tx, _sig) = build_transaction(&[ix], &payer.pubkey, &blockhash, &[(payer.pubkey, payer.seed)])?;
    rpc.send_transaction(&tx)
}

/// `relayer.ensure_ata`: create the owner's associated token account
/// (paid by `payer`) when it does not exist yet; returns the ATA.
pub fn ensure_ata<R: SolanaRpcLike>(
    rpc: &mut R,
    payer: &Keypair,
    owner: &[u8; 32],
    mint: &[u8; 32],
) -> Result<[u8; 32]> {
    let ata = associated_token_address(owner, mint);
    if rpc.get_account_info(&ata)?.is_none() {
        let ix = ata_create_instruction(&payer.pubkey, &ata, owner, mint);
        let blockhash = rpc.get_latest_blockhash()?;
        let (tx, _sig) =
            build_transaction(&[ix], &payer.pubkey, &blockhash, &[(payer.pubkey, payer.seed)])?;
        rpc.send_transaction(&tx)?;
    }
    Ok(ata)
}

/// `relayer.relay_mint`: relay one internally-minted lock to a
/// Solana wFYX mint.  `attester_wallets` are the attester set's
/// DEMO wallets (Ed25519), as in the Python original.
pub fn relay_mint<R: SolanaRpcLike>(
    rpc: &mut R,
    coordinator: &mut SolanaBridgeCoordinator,
    state: &ChainStateView,
    genesis_hash: &str,
    lock_id: &str,
    attester_wallets: &[Wallet],
    payer: &Keypair,
) -> Result<String> {
    let intent = coordinator
        .intents
        .iter()
        .find(|(id, _)| id == lock_id)
        .map(|(_, payload)| payload.clone())
        .ok_or_else(|| BridgeError::new("no registered intent for lock"))?;
    let dest_owner = crate::base58::b58decode_pubkey(&intent.dest_address)?;
    ensure_ata(rpc, payer, &dest_owner, &coordinator.wfyx_mint)?;
    let blockhash = rpc.get_latest_blockhash()?;
    let (tx, _sig, _pkg) = coordinator.build_mint_transaction(
        state,
        genesis_hash,
        lock_id,
        attester_wallets,
        &payer.seed,
        &blockhash,
    )?;
    let signature = rpc.send_transaction(&tx)?;
    coordinator.note_mint_relayed(lock_id, &signature)?;
    Ok(signature)
}

/// `relayer.relay_burn`: build and send the user's wFYX burn.
pub fn relay_burn<R: SolanaRpcLike>(
    rpc: &mut R,
    coordinator: &SolanaBridgeCoordinator,
    lock_id: &str,
    amount: u64,
    fortyx_owner: &str,
    user_seed: &[u8; 32],
) -> Result<String> {
    let blockhash = rpc.get_latest_blockhash()?;
    let (tx, _sig) =
        coordinator.build_burn_transaction(lock_id, amount, fortyx_owner, user_seed, &blockhash)?;
    rpc.send_transaction(&tx)
}

/// `live_roundtrip.wait_status`: poll until the transaction is
/// confirmed/finalized, it fails, or the timeout expires.  Error
/// strings mirror the Python `RuntimeError` messages.
pub fn wait_status<R: SolanaRpcLike>(
    rpc: &mut R,
    signature: &str,
    timeout_secs: f64,
) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs_f64(timeout_secs);
    loop {
        if let Some(status) = rpc.get_signature_status(signature)? {
            if !status.get("err").map(|e| e.is_null()).unwrap_or(true) {
                return Err(BridgeError::new(format!(
                    "transaction failed: {}",
                    status.get("err").cloned().unwrap_or(Value::Null)
                )));
            }
            if let Some(conf) = status.get("confirmationStatus").and_then(Value::as_str) {
                if conf == "confirmed" || conf == "finalized" {
                    return Ok(());
                }
            }
        }
        if Instant::now() >= deadline {
            return Err(BridgeError::new(
                "timed out waiting for transaction confirmation",
            ));
        }
        std::thread::sleep(Duration::from_secs(1));
    }
}

/// `live_roundtrip.token_amount`: the wFYX balance of a token
/// account (0 when the account does not exist).
pub fn token_amount<R: SolanaRpcLike>(rpc: &mut R, ata: &[u8; 32]) -> Result<u64> {
    let info = rpc.get_account_info(ata)?;
    let info = match info {
        None => return Ok(0),
        Some(info) => info,
    };
    if info.data.len() != TOKEN_ACCOUNT_SIZE {
        return Err(BridgeError::new("unexpected token account size"));
    }
    Ok(u64::from_le_bytes(
        info.data[64..72].try_into().expect("token amount slice"),
    ))
}
