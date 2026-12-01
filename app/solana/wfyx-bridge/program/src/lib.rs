//! wFYX bridge program — FORTYX <-> Solana devnet (RESEARCH PROTOTYPE).
//!
//! DEVNET ONLY, NO REAL ASSETS.  Mints a wrapped SPL token (wFYX, 0
//! decimals, 1 unit == 1 FYX) against FORTYX escrow locks attested by an
//! M-of-N Ed25519 attester set, and records one-shot burns that the
//! FORTYX-side coordinator uses to authorise escrow releases.
//! Trust model: docs/SOLANA_BRIDGE_DESIGN_20261117.md.
//!
//! The byte layouts of the mint message and of every account are shared
//! with `fortress/solana_bridge.py`; both sides have tests pinning them.
//!
//! Instructions (data[0] = discriminator):
//!   0 Initialize      [threshold u8, count u8, attesters 32*n]
//!   1 UpdateAttesters [threshold u8, count u8, attesters 32*n] (authority)
//!   2 MintWrapped     [genesis 32, lock_id 32, amount u64 LE, dest_owner 32]
//!   3 BurnForRelease  [lock_id 32, amount u64 LE, owner_len u8, owner bytes]

use solana_program::{
    account_info::{next_account_info, AccountInfo},
    entrypoint,
    entrypoint::ProgramResult,
    instruction::{AccountMeta, Instruction},
    program::{invoke, invoke_signed},
    program_error::ProgramError,
    pubkey::Pubkey,
    rent::Rent,
    system_instruction,
    sysvar::{instructions as ix_sysvar, Sysvar},
};
use std::str;

pub mod id {
    use solana_program::pubkey::Pubkey;
    // Devnet prototype program id (keypair lives outside the shipped tree).
    pub const ID: Pubkey = solana_program::pubkey!("D2jASDJWy22rbddpv7TyhbCwP8oEU2VAanwxorK2YJPD");
}

pub const MINT_MESSAGE_PREFIX: &[u8] = b"FORTYX/SOL-BRIDGE-MINT/V1";
pub const CONFIG_DISC: &[u8; 8] = b"WFYXCFG1";
pub const LOCK_DISC: &[u8; 8] = b"WFYXLCK1";
pub const BURN_DISC: &[u8; 8] = b"WFYXBRN1";
pub const MAX_ATTESTERS: usize = 16;
pub const CONFIG_SIZE: usize = 76 + 32 * MAX_ATTESTERS; // 588
pub const LOCK_RECORD_SIZE: usize = 8 + 32 + 8 + 32; // 80
pub const BURN_RECORD_SIZE: usize = 8 + 32 + 8 + 32 + 1 + 64; // 145
pub const WFYX_DECIMALS: u8 = 0;

#[cfg(not(test))]
entrypoint!(process_instruction);

// ---------------------------------------------------------------------------
// Pure helpers (unit-tested on the host)
// ---------------------------------------------------------------------------

/// The exact byte string attesters sign; mirrors fortress/solana_bridge.py.
pub fn build_mint_message(
    genesis: &[u8; 32],
    lock_id: &[u8; 32],
    amount: u64,
    dest_owner: &Pubkey,
    mint: &Pubkey,
) -> Vec<u8> {
    let mut msg = Vec::with_capacity(MINT_MESSAGE_PREFIX.len() + 136);
    msg.extend_from_slice(MINT_MESSAGE_PREFIX);
    msg.extend_from_slice(genesis);
    msg.extend_from_slice(lock_id);
    msg.extend_from_slice(&amount.to_le_bytes());
    msg.extend_from_slice(dest_owner.as_ref());
    msg.extend_from_slice(mint.as_ref());
    msg
}

#[derive(Debug, PartialEq)]
pub struct Ed25519Entry<'a> {
    pub pubkey: &'a [u8],
    pub signature: &'a [u8],
    pub message: &'a [u8],
}

/// Parse an Ed25519 signature-verification instruction's data.
/// Mirrors `parse_ed25519_instruction` in fortress/solana_bridge.py:
/// entries must reference the instruction itself (index 0xFFFF).
pub fn parse_ed25519_instruction_data(data: &[u8]) -> Result<Vec<Ed25519Entry<'_>>, ProgramError> {
    if data.len() < 2 {
        return Err(ProgramError::InvalidInstructionData);
    }
    let count = data[0] as usize;
    let mut entries = Vec::with_capacity(count);
    for i in range_count(count) {
        let base = 2 + 14 * i;
        if base + 14 > data.len() {
            return Err(ProgramError::InvalidInstructionData);
        }
        let rd = |off: usize| -> u16 {
            u16::from_le_bytes([data[base + off], data[base + off + 1]])
        };
        let sig_off = rd(0) as usize;
        let sig_ix = rd(2);
        let pk_off = rd(4) as usize;
        let pk_ix = rd(6);
        let msg_off = rd(8) as usize;
        let msg_len = rd(10) as usize;
        let msg_ix = rd(12);
        if sig_ix != 0xFFFF || pk_ix != 0xFFFF || msg_ix != 0xFFFF {
            return Err(ProgramError::InvalidInstructionData);
        }
        let slice = |off: usize, len: usize| -> Result<&[u8], ProgramError> {
            data.get(off..off + len).ok_or(ProgramError::InvalidInstructionData)
        };
        entries.push(Ed25519Entry {
            signature: slice(sig_off, 64)?,
            pubkey: slice(pk_off, 32)?,
            message: slice(msg_off, msg_len)?,
        });
    }
    Ok(entries)
}

fn range_count(n: usize) -> std::ops::Range<usize> {
    0..n
}

/// Count DISTINCT attester pubkeys that signed exactly `expected`.
pub fn count_attester_signatures(
    entries: &[Ed25519Entry<'_>],
    attesters: &[[u8; 32]],
    expected: &[u8],
) -> usize {
    let mut seen: Vec<&[u8]> = Vec::new();
    for entry in entries {
        if entry.message != expected {
            continue;
        }
        if !attesters.iter().any(|k| k.as_slice() == entry.pubkey) {
            continue;
        }
        if !seen.contains(&entry.pubkey) {
            seen.push(entry.pubkey);
        }
    }
    seen.len()
}

#[derive(Debug, PartialEq)]
pub struct Config {
    pub authority: Pubkey,
    pub mint: Pubkey,
    pub threshold: u8,
    pub attesters: Vec<[u8; 32]>,
    pub config_bump: u8,
    pub mint_authority_bump: u8,
}

pub fn serialize_config(cfg: &Config, out: &mut [u8]) -> Result<(), ProgramError> {
    if out.len() != CONFIG_SIZE || cfg.attesters.len() > MAX_ATTESTERS {
        return Err(ProgramError::InvalidAccountData);
    }
    out[0..8].copy_from_slice(CONFIG_DISC);
    out[8..40].copy_from_slice(cfg.authority.as_ref());
    out[40..72].copy_from_slice(cfg.mint.as_ref());
    out[72] = cfg.threshold;
    out[73] = cfg.attesters.len() as u8;
    out[74] = cfg.config_bump;
    out[75] = cfg.mint_authority_bump;
    for (i, key) in cfg.attesters.iter().enumerate() {
        out[76 + 32 * i..76 + 32 * (i + 1)].copy_from_slice(key);
    }
    Ok(())
}

pub fn parse_config(data: &[u8]) -> Result<Config, ProgramError> {
    if data.len() != CONFIG_SIZE || &data[0..8] != CONFIG_DISC {
        return Err(ProgramError::InvalidAccountData);
    }
    let count = data[73] as usize;
    if count > MAX_ATTESTERS {
        return Err(ProgramError::InvalidAccountData);
    }
    let mut attesters = Vec::with_capacity(count);
    for i in 0..count {
        let mut key = [0u8; 32];
        key.copy_from_slice(&data[76 + 32 * i..76 + 32 * (i + 1)]);
        attesters.push(key);
    }
    Ok(Config {
        authority: Pubkey::new_from_array(data[8..40].try_into().unwrap()),
        mint: Pubkey::new_from_array(data[40..72].try_into().unwrap()),
        threshold: data[72],
        attesters,
        config_bump: data[74],
        mint_authority_bump: data[75],
    })
}

fn parse_attester_list(data: &[u8]) -> Result<(u8, Vec<[u8; 32]>), ProgramError> {
    if data.len() < 3 {
        return Err(ProgramError::InvalidInstructionData);
    }
    let threshold = data[1];
    let count = data[2] as usize;
    if count == 0 || count > MAX_ATTESTERS || data.len() != 3 + 32 * count {
        return Err(ProgramError::InvalidInstructionData);
    }
    if threshold == 0 || threshold as usize > count {
        return Err(ProgramError::InvalidInstructionData);
    }
    let mut attesters = Vec::with_capacity(count);
    for i in 0..count {
        let mut key = [0u8; 32];
        key.copy_from_slice(&data[3 + 32 * i..3 + 32 * (i + 1)]);
        if attesters.contains(&key) {
            return Err(ProgramError::InvalidInstructionData);
        }
        attesters.push(key);
    }
    Ok((threshold, attesters))
}

// ---------------------------------------------------------------------------
// Processor
// ---------------------------------------------------------------------------

fn pda(seeds: &[&[u8]], program_id: &Pubkey) -> (Pubkey, u8) {
    Pubkey::find_program_address(seeds, program_id)
}

fn create_pda_account<'a>(
    payer: &AccountInfo<'a>,
    account: &AccountInfo<'a>,
    system: &AccountInfo<'a>,
    program_id: &Pubkey,
    seeds: &[&[u8]],
    bump: u8,
    space: usize,
) -> ProgramResult {
    let rent = Rent::get()?;
    let lamports = rent.minimum_balance(space);
    let bump_seed: &[u8] = &[bump];
    let mut signer_seeds: Vec<&[u8]> = seeds.to_vec();
    signer_seeds.push(bump_seed);
    invoke_signed(
        &system_instruction::create_account(
            payer.key, account.key, lamports, space as u64, program_id),
        &[payer.clone(), account.clone(), system.clone()],
        &[&signer_seeds],
    )
}

fn token_instruction(
    tag: u8,
    amount: u64,
    accounts: Vec<AccountMeta>,
    infos: Vec<AccountInfo<'_>>,
    signer_seeds: Option<&[&[&[u8]]]>,
) -> ProgramResult {
    let mut data = vec![tag];
    data.extend_from_slice(&amount.to_le_bytes());
    let ix = Instruction {
        program_id: spl_token_id(),
        accounts,
        data,
    };
    match signer_seeds {
        Some(seeds) => invoke_signed(&ix, &infos, seeds),
        None => invoke(&ix, &infos),
    }
}

fn spl_token_id() -> Pubkey {
    solana_program::pubkey!("TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA")
}

fn process_initialize(program_id: &Pubkey, accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    let (threshold, attesters) = parse_attester_list(data)?;
    let iter = &mut accounts.iter();
    let payer = next_account_info(iter)?;
    let config_ai = next_account_info(iter)?;
    let mint_ai = next_account_info(iter)?;
    let mint_authority_ai = next_account_info(iter)?;
    let token_ai = next_account_info(iter)?;
    let rent_ai = next_account_info(iter)?;
    let system_ai = next_account_info(iter)?;
    if !payer.is_signer {
        return Err(ProgramError::MissingRequiredSignature);
    }
    let (config_key, config_bump) = pda(&[b"config"], program_id);
    let (mint_authority_key, ma_bump) = pda(&[b"mint-authority"], program_id);
    if *config_ai.key != config_key || *mint_authority_ai.key != mint_authority_key {
        return Err(ProgramError::InvalidAccountData);
    }
    if *token_ai.key != spl_token_id() || *mint_ai.owner != spl_token_id() {
        return Err(ProgramError::InvalidAccountData);
    }
    if config_ai.lamports() != 0 || !config_ai.data_is_empty() {
        return Err(ProgramError::AccountAlreadyInitialized);
    }
    create_pda_account(payer, config_ai, system_ai, program_id,
                       &[b"config"], config_bump, CONFIG_SIZE)?;
    let cfg = Config {
        authority: *payer.key,
        mint: *mint_ai.key,
        threshold,
        attesters,
        config_bump,
        mint_authority_bump: ma_bump,
    };
    serialize_config(&cfg, &mut config_ai.data.borrow_mut())?;
    // Initialise the SPL mint: authority = mint-authority PDA, no freeze authority.
    let mut ix_data = vec![0u8, WFYX_DECIMALS];
    ix_data.extend_from_slice(mint_authority_key.as_ref());
    ix_data.push(0);
    let ix = Instruction {
        program_id: spl_token_id(),
        accounts: vec![
            AccountMeta::new(*mint_ai.key, false),
            AccountMeta::new_readonly(*rent_ai.key, false),
        ],
        data: ix_data,
    };
    invoke(&ix, &[mint_ai.clone(), rent_ai.clone()])
}

fn process_update_attesters(program_id: &Pubkey, accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    let (threshold, attesters) = parse_attester_list(data)?;
    let iter = &mut accounts.iter();
    let authority = next_account_info(iter)?;
    let config_ai = next_account_info(iter)?;
    let (config_key, _) = pda(&[b"config"], program_id);
    if *config_ai.key != config_key || !config_ai.is_writable {
        return Err(ProgramError::InvalidAccountData);
    }
    let mut cfg = parse_config(&config_ai.data.borrow())?;
    if !authority.is_signer || *authority.key != cfg.authority {
        return Err(ProgramError::MissingRequiredSignature);
    }
    cfg.threshold = threshold;
    cfg.attesters = attesters;
    serialize_config(&cfg, &mut config_ai.data.borrow_mut())
}

fn process_mint_wrapped(program_id: &Pubkey, accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    if data.len() != 1 + 32 + 32 + 8 + 32 {
        return Err(ProgramError::InvalidInstructionData);
    }
    let mut genesis = [0u8; 32];
    genesis.copy_from_slice(&data[1..33]);
    let mut lock_id = [0u8; 32];
    lock_id.copy_from_slice(&data[33..65]);
    let amount = u64::from_le_bytes(data[65..73].try_into().unwrap());
    let dest_owner = Pubkey::new_from_array(data[73..105].try_into().unwrap());
    if amount == 0 {
        return Err(ProgramError::InvalidInstructionData);
    }
    let iter = &mut accounts.iter();
    let payer = next_account_info(iter)?;
    let config_ai = next_account_info(iter)?;
    let mint_ai = next_account_info(iter)?;
    let dest_ai = next_account_info(iter)?;
    let mint_authority_ai = next_account_info(iter)?;
    let lock_ai = next_account_info(iter)?;
    let token_ai = next_account_info(iter)?;
    let system_ai = next_account_info(iter)?;
    let sysvar_ai = next_account_info(iter)?;
    if !payer.is_signer {
        return Err(ProgramError::MissingRequiredSignature);
    }
    let cfg = parse_config(&config_ai.data.borrow())?;
    let (config_key, _) = pda(&[b"config"], program_id);
    let (ma_key, ma_bump) = pda(&[b"mint-authority"], program_id);
    let (lock_key, lock_bump) = pda(&[b"lock", &lock_id], program_id);
    if *config_ai.key != config_key || *mint_ai.key != cfg.mint
        || *mint_authority_ai.key != ma_key || *lock_ai.key != lock_key
        || *token_ai.key != spl_token_id() || *sysvar_ai.key != ix_sysvar::ID {
        return Err(ProgramError::InvalidAccountData);
    }
    if lock_ai.lamports() != 0 || !lock_ai.data_is_empty() {
        return Err(ProgramError::AccountAlreadyInitialized); // replay
    }
    // Verify the attester threshold from the Ed25519 instruction at index 0.
    // (The Ed25519 program itself verifies the signatures; a bad signature
    // fails the whole transaction before this instruction runs.)
    let ed_ix = ix_sysvar::load_instruction_at_checked(0, sysvar_ai)?;
    if ed_ix.program_id != solana_program::ed25519_program::id() {
        return Err(ProgramError::InvalidInstructionData);
    }
    let entries = parse_ed25519_instruction_data(&ed_ix.data)?;
    let expected = build_mint_message(&genesis, &lock_id, amount, &dest_owner, &cfg.mint);
    let signed = count_attester_signatures(&entries, &cfg.attesters, &expected);
    if signed < cfg.threshold as usize {
        return Err(ProgramError::InvalidInstructionData);
    }
    // Record the processed lock (one-shot) and mint via the authority PDA.
    create_pda_account(payer, lock_ai, system_ai, program_id,
                       &[b"lock", &lock_id], lock_bump, LOCK_RECORD_SIZE)?;
    {
        let mut blob = lock_ai.data.borrow_mut();
        blob[0..8].copy_from_slice(LOCK_DISC);
        blob[8..40].copy_from_slice(&lock_id);
        blob[40..48].copy_from_slice(&amount.to_le_bytes());
        blob[48..80].copy_from_slice(dest_owner.as_ref());
    }
    let bump_seed: &[u8] = &[ma_bump];
    let seeds: &[&[u8]] = &[b"mint-authority", bump_seed];
    token_instruction(
        7, // MintTo
        amount,
        vec![
            AccountMeta::new(*mint_ai.key, false),
            AccountMeta::new(*dest_ai.key, false),
            AccountMeta::new_readonly(ma_key, true),
        ],
        vec![mint_ai.clone(), dest_ai.clone(), mint_authority_ai.clone()],
        Some(&[seeds]),
    )
}

fn process_burn_for_release(program_id: &Pubkey, accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    if data.len() < 1 + 32 + 8 + 1 {
        return Err(ProgramError::InvalidInstructionData);
    }
    let mut lock_id = [0u8; 32];
    lock_id.copy_from_slice(&data[1..33]);
    let amount = u64::from_le_bytes(data[33..41].try_into().unwrap());
    let owner_len = data[41] as usize;
    if owner_len == 0 || owner_len > 64 || data.len() != 42 + owner_len {
        return Err(ProgramError::InvalidInstructionData);
    }
    let owner = str::from_utf8(&data[42..42 + owner_len])
        .map_err(|_| ProgramError::InvalidInstructionData)?;
    if amount == 0 {
        return Err(ProgramError::InvalidInstructionData);
    }
    let iter = &mut accounts.iter();
    let user = next_account_info(iter)?;
    let config_ai = next_account_info(iter)?;
    let mint_ai = next_account_info(iter)?;
    let user_token_ai = next_account_info(iter)?;
    let burn_ai = next_account_info(iter)?;
    let token_ai = next_account_info(iter)?;
    let system_ai = next_account_info(iter)?;
    if !user.is_signer {
        return Err(ProgramError::MissingRequiredSignature);
    }
    let cfg = parse_config(&config_ai.data.borrow())?;
    let (config_key, _) = pda(&[b"config"], program_id);
    let (burn_key, burn_bump) = pda(&[b"burn", &lock_id], program_id);
    if *config_ai.key != config_key || *mint_ai.key != cfg.mint
        || *burn_ai.key != burn_key || *token_ai.key != spl_token_id() {
        return Err(ProgramError::InvalidAccountData);
    }
    if burn_ai.lamports() != 0 || !burn_ai.data_is_empty() {
        return Err(ProgramError::AccountAlreadyInitialized); // replay
    }
    // Burn first (fails if the user's balance is insufficient), then record.
    token_instruction(
        8, // Burn
        amount,
        vec![
            AccountMeta::new(*user_token_ai.key, false),
            AccountMeta::new(*mint_ai.key, false),
            AccountMeta::new_readonly(*user.key, true),
        ],
        vec![user_token_ai.clone(), mint_ai.clone(), user.clone()],
        None,
    )?;
    create_pda_account(user, burn_ai, system_ai, program_id,
                       &[b"burn", &lock_id], burn_bump, BURN_RECORD_SIZE)?;
    let mut blob = burn_ai.data.borrow_mut();
    blob[0..8].copy_from_slice(BURN_DISC);
    blob[8..40].copy_from_slice(&lock_id);
    blob[40..48].copy_from_slice(&amount.to_le_bytes());
    blob[48..80].copy_from_slice(user.key.as_ref());
    blob[80] = owner_len as u8;
    blob[81..81 + owner_len].copy_from_slice(owner.as_bytes());
    Ok(())
}

pub fn process_instruction(
    program_id: &Pubkey,
    accounts: &[AccountInfo],
    data: &[u8],
) -> ProgramResult {
    if data.is_empty() {
        return Err(ProgramError::InvalidInstructionData);
    }
    match data[0] {
        0 => process_initialize(program_id, accounts, data),
        1 => process_update_attesters(program_id, accounts, data),
        2 => process_mint_wrapped(program_id, accounts, data),
        3 => process_burn_for_release(program_id, accounts, data),
        _ => Err(ProgramError::InvalidInstructionData),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex32(byte: u8) -> [u8; 32] {
        [byte; 32]
    }

    fn ed25519_data(entries: &[([u8; 32], [u8; 64], &[u8])]) -> Vec<u8> {
        // Mirror the Python ed25519_verify_instruction serialisation.
        let header = 2 + 14 * entries.len();
        let mut data = vec![entries.len() as u8, 0u8];
        let mut blobs = Vec::new();
        let mut cursor = header;
        let mut offsets = Vec::new();
        for (pk, sig, msg) in entries {
            let sig_off = cursor;
            cursor += 64;
            let pk_off = cursor;
            cursor += 32;
            let msg_off = cursor;
            cursor += msg.len();
            offsets.push((sig_off, pk_off, msg_off, msg.len()));
            let mut blob = Vec::new();
            blob.extend_from_slice(sig);
            blob.extend_from_slice(pk);
            blob.extend_from_slice(msg);
            blobs.push(blob);
        }
        for (sig_off, pk_off, msg_off, msg_len) in offsets {
            for v in [sig_off as u16, 0xFFFFu16, pk_off as u16, 0xFFFF,
                      msg_off as u16, msg_len as u16, 0xFFFF] {
                data.extend_from_slice(&v.to_le_bytes());
            }
        }
        for blob in blobs {
            data.extend_from_slice(&blob);
        }
        data
    }

    #[test]
    fn mint_message_layout_matches_python() {
        // Golden vector produced by fortress.solana_bridge.mint_message:
        // prefix || genesis(0x11*32) || lock(0x22*32) || amount=400 LE ||
        // dest(0x33*32) || mint(0x44*32).
        let genesis = hex32(0x11);
        let lock = hex32(0x22);
        let dest = Pubkey::new_from_array(hex32(0x33));
        let mint = Pubkey::new_from_array(hex32(0x44));
        let msg = build_mint_message(&genesis, &lock, 400, &dest, &mint);
        let mut expected = b"FORTYX/SOL-BRIDGE-MINT/V1".to_vec();
        expected.extend_from_slice(&[0x11u8; 32]);
        expected.extend_from_slice(&[0x22u8; 32]);
        expected.extend_from_slice(&400u64.to_le_bytes());
        expected.extend_from_slice(&[0x33u8; 32]);
        expected.extend_from_slice(&[0x44u8; 32]);
        assert_eq!(msg, expected);
        assert_eq!(msg.len(), 25 + 136);
    }

    #[test]
    fn ed25519_parse_and_threshold_count() {
        let attesters = vec![hex32(1), hex32(2), hex32(3), hex32(4)];
        let msg = b"the mint message".as_slice();
        let other = b"a different message".as_slice();
        let data = ed25519_data(&[
            (hex32(1), [7u8; 64], msg),
            (hex32(2), [8u8; 64], msg),
            (hex32(2), [9u8; 64], msg),      // duplicate pubkey: counts once
            (hex32(3), [10u8; 64], other),   // wrong message: ignored
            (hex32(9), [11u8; 64], msg),     // non-attester: ignored
        ]);
        let entries = parse_ed25519_instruction_data(&data).unwrap();
        assert_eq!(entries.len(), 5);
        assert_eq!(count_attester_signatures(&entries, &attesters, msg), 2);
        assert_eq!(count_attester_signatures(&entries, &attesters, other), 1);
    }

    #[test]
    fn ed25519_parse_rejects_foreign_instruction_reference() {
        let mut data = ed25519_data(&[(hex32(1), [7u8; 64], b"m".as_slice())]);
        data[4] = 0; // signature_instruction_index low byte: no longer 0xFFFF
        data[5] = 0;
        assert!(parse_ed25519_instruction_data(&data).is_err());
    }

    #[test]
    fn config_round_trip_matches_python_layout() {
        let cfg = Config {
            authority: Pubkey::new_from_array(hex32(0xAA)),
            mint: Pubkey::new_from_array(hex32(0xBB)),
            threshold: 3,
            attesters: vec![hex32(1), hex32(2), hex32(3), hex32(4)],
            config_bump: 254,
            mint_authority_bump: 253,
        };
        let mut blob = vec![0u8; CONFIG_SIZE];
        serialize_config(&cfg, &mut blob).unwrap();
        assert_eq!(&blob[0..8], b"WFYXCFG1");
        assert_eq!(blob[72], 3);
        assert_eq!(blob[73], 4);
        assert_eq!(blob[74], 254);
        assert_eq!(blob[75], 253);
        assert_eq!(parse_config(&blob).unwrap(), cfg);
    }

    #[test]
    fn attester_list_validation() {
        let mut data = vec![0u8, 3, 2];
        data.extend_from_slice(&hex32(1));
        data.extend_from_slice(&hex32(1)); // duplicate
        assert!(parse_attester_list(&data).is_err());
        let mut data = vec![0u8, 5, 2]; // threshold > count
        data.extend_from_slice(&hex32(1));
        data.extend_from_slice(&hex32(2));
        assert!(parse_attester_list(&data).is_err());
    }
}
