//! Paced, resumable BPF-loader program deployer -- port of
//! `solana/wfyx-bridge/client/deploy_program.py` (plan phase 4,
//! Solana leg).
//!
//! `solana program deploy` bursts buffer writes; on constrained
//! hosts that can wedge the cluster.  This deployer writes the
//! buffer in small chunks, confirms each one, paces itself, and
//! records progress in a state file so an interrupted deploy resumes
//! where it stopped (the buffer account persists on-chain).  The
//! resume point is re-verified against the on-chain bytes before any
//! further write, exactly like the Python original.
//!
//! The wire formats reproduce the two fixes the 2026-11-29 live
//! deploy proved against the real loader: the Write instruction
//! carries the chunk length as a u64 (Bincode), and the Deploy step
//! first creates the 36-byte loader-owned program account in the
//! same transaction (the loader rejects a Deploy for a program
//! account it does not already own).

use std::time::{Duration, Instant};

use serde_json::Value;

use crate::base58::{b58decode_pubkey, b58encode};
use crate::solana::{
    build_transaction, find_program_address, system_create_account, Instruction,
    SYSTEM_PROGRAM_ID,
};
use crate::solana_relayer::Keypair;
use crate::solana_rpc::SolanaRpcLike;
use crate::{BridgeError, Result};

/// `BPFLoaderUpgradeab1e11111111111111111111111`.
pub fn loader_id() -> [u8; 32] {
    b58decode_pubkey("BPFLoaderUpgradeab1e11111111111111111111111").expect("loader id")
}

/// `SysvarC1ock11111111111111111111111111111111`.
pub fn clock_sysvar_id() -> [u8; 32] {
    b58decode_pubkey("SysvarC1ock11111111111111111111111111111111").expect("clock sysvar")
}

/// Buffer account header: 4 account-type + 1 option + 32 authority.
pub const BUFFER_HEADER: usize = 37;
/// Write chunk size of the Python deployer.
pub const CHUNK: usize = 850;

/// `deploy_program.loader_ix`.
pub fn loader_instruction(data: Vec<u8>, accounts: Vec<([u8; 32], bool, bool)>) -> Instruction {
    Instruction {
        program_id: loader_id(),
        accounts,
        data,
    }
}

/// CreateBuffer's companion InitializeBuffer instruction
/// (u32 LE discriminant 0).
pub fn initialize_buffer_instruction(buffer: &[u8; 32], authority: &[u8; 32]) -> Instruction {
    loader_instruction(
        0u32.to_le_bytes().to_vec(),
        vec![(*buffer, false, true), (*authority, true, false)],
    )
}

/// A Write instruction (discriminant 1, u32 offset, u64 length,
/// chunk bytes) -- the u64 length is the 2026-11-29 live fix.
pub fn write_instruction(
    buffer: &[u8; 32],
    authority: &[u8; 32],
    offset: u32,
    chunk: &[u8],
) -> Instruction {
    let mut data = Vec::with_capacity(4 + 4 + 8 + chunk.len());
    data.extend_from_slice(&1u32.to_le_bytes());
    data.extend_from_slice(&offset.to_le_bytes());
    data.extend_from_slice(&(chunk.len() as u64).to_le_bytes());
    data.extend_from_slice(chunk);
    loader_instruction(
        data,
        vec![(*buffer, false, true), (*authority, true, false)],
    )
}

/// The Deploy instruction (discriminant 2, u64 max data length)
/// with the canonical account layout the 2026-11-29 fix established.
pub fn deploy_instruction(
    program_len: u64,
    payer: &[u8; 32],
    programdata: &[u8; 32],
    program: &[u8; 32],
    buffer: &[u8; 32],
) -> Instruction {
    let mut data = Vec::with_capacity(12);
    data.extend_from_slice(&2u32.to_le_bytes());
    data.extend_from_slice(&program_len.to_le_bytes());
    loader_instruction(
        data,
        vec![
            (*payer, true, true),
            (*programdata, false, true),
            (*program, true, true),
            (*buffer, false, true),
            (crate::solana::sysvar_rent_id(), false, false),
            (clock_sysvar_id(), false, false),
            (SYSTEM_PROGRAM_ID, false, false),
            (*payer, true, false),
        ],
    )
}

/// The resumable progress record (the Python state-file JSON:
/// `{"offset": n, "deployed": signature}`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DeployState {
    pub offset: usize,
    pub deployed: Option<String>,
}

impl DeployState {
    pub fn from_value(doc: &Value) -> Self {
        DeployState {
            offset: doc.get("offset").and_then(Value::as_u64).unwrap_or(0) as usize,
            deployed: doc
                .get("deployed")
                .and_then(Value::as_str)
                .map(str::to_string),
        }
    }

    pub fn to_value(&self) -> Value {
        let mut doc = serde_json::json!({"offset": self.offset});
        if let Some(sig) = &self.deployed {
            doc["deployed"] = Value::String(sig.clone());
        }
        doc
    }
}

/// `deploy_program.confirm`: wait for the first non-None signature
/// status; a failed transaction raises.  (Unlike
/// [`crate::solana_relayer::wait_status`] this does not require a
/// confirmed/finalized status -- the Python deployer returns on any
/// status record, and this port keeps that behaviour visible rather
/// than silently tightening it.)
pub fn confirm<R: SolanaRpcLike>(rpc: &mut R, signature: &str, timeout_secs: f64) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs_f64(timeout_secs);
    loop {
        if let Some(status) = rpc.get_signature_status(signature)? {
            if !status.get("err").map(|e| e.is_null()).unwrap_or(true) {
                return Err(BridgeError::new(format!(
                    "transaction failed: {}",
                    status.get("err").cloned().unwrap_or(Value::Null)
                )));
            }
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(BridgeError::new(format!(
                "confirmation timed out: {signature}"
            )));
        }
        std::thread::sleep(Duration::from_secs(1));
    }
}

fn send<R: SolanaRpcLike>(
    rpc: &mut R,
    instructions: &[Instruction],
    payer: &Keypair,
    signers: &[([u8; 32], [u8; 32])],
    pace_secs: f64,
) -> Result<String> {
    let blockhash = rpc.get_latest_blockhash()?;
    let (tx, _sig) = build_transaction(instructions, &payer.pubkey, &blockhash, signers)?;
    let signature = rpc.send_transaction(&tx)?;
    confirm(rpc, &signature, 90.0)?;
    if pace_secs > 0.0 {
        std::thread::sleep(Duration::from_secs_f64(pace_secs));
    }
    Ok(signature)
}

/// The deploy outcome (the Python final print).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeployOutcome {
    pub program: String,
    pub offset: usize,
    pub deployed_signature: Option<String>,
}

/// `deploy_program.main`'s driver: create + initialise the buffer if
/// needed, write all chunks (resuming from `state.offset` after
/// re-verifying the on-chain bytes), then deploy if the program
/// account does not exist yet.  `save` is invoked at exactly the
/// points the Python original rewrites its state file.
pub fn deploy_program<R: SolanaRpcLike>(
    rpc: &mut R,
    program_bytes: &[u8],
    program: &Keypair,
    buffer: &Keypair,
    payer: &Keypair,
    state: &mut DeployState,
    pace_secs: f64,
    save: &mut dyn FnMut(&DeployState),
) -> Result<DeployOutcome> {
    let space = BUFFER_HEADER + program_bytes.len();
    if rpc.get_account_info(&buffer.pubkey)?.is_none() {
        let rent = rpc.get_minimum_balance_for_rent_exemption(space as u64)?;
        send(
            rpc,
            &[system_create_account(
                &payer.pubkey,
                &buffer.pubkey,
                rent,
                space as u64,
                &loader_id(),
            )],
            payer,
            &[(payer.pubkey, payer.seed), (buffer.pubkey, buffer.seed)],
            pace_secs,
        )?;
        send(
            rpc,
            &[initialize_buffer_instruction(&buffer.pubkey, &payer.pubkey)],
            payer,
            &[(payer.pubkey, payer.seed)],
            pace_secs,
        )?;
        state.offset = 0;
        save(state);
    }

    let mut offset = state.offset;
    // Re-verify the resume point against on-chain bytes.
    if offset > 0 {
        let current = rpc
            .get_account_info(&buffer.pubkey)?
            .ok_or_else(|| BridgeError::new("buffer account missing at resume"))?;
        let onchain = &current.data[BUFFER_HEADER..BUFFER_HEADER + offset];
        if onchain != &program_bytes[..offset] {
            return Err(BridgeError::new(
                "buffer contents diverged from local progress; aborting",
            ));
        }
    }
    while offset < program_bytes.len() {
        let end = (offset + CHUNK).min(program_bytes.len());
        let chunk = &program_bytes[offset..end];
        send(
            rpc,
            &[write_instruction(&buffer.pubkey, &payer.pubkey, offset as u32, chunk)],
            payer,
            &[(payer.pubkey, payer.seed)],
            pace_secs,
        )?;
        offset += chunk.len();
        state.offset = offset;
        save(state);
    }

    if rpc.get_account_info(&program.pubkey)?.is_none() {
        let (programdata, _) = find_program_address(&[&program.pubkey], &loader_id())?;
        let create_program = system_create_account(
            &payer.pubkey,
            &program.pubkey,
            rpc.get_minimum_balance_for_rent_exemption(36)?,
            36,
            &loader_id(),
        );
        let deploy = deploy_instruction(
            program_bytes.len() as u64,
            &payer.pubkey,
            &programdata,
            &program.pubkey,
            &buffer.pubkey,
        );
        let signature = send(
            rpc,
            &[create_program, deploy],
            payer,
            &[(payer.pubkey, payer.seed), (program.pubkey, program.seed)],
            pace_secs,
        )?;
        state.deployed = Some(signature);
        save(state);
    }
    Ok(DeployOutcome {
        program: b58encode(&program.pubkey),
        offset,
        deployed_signature: state.deployed.clone(),
    })
}
