//! `MockSolanaRPC` -- port of the in-process Solana cluster + wFYX
//! bridge-program model in `fortress/solana_bridge.py`.
//!
//! Like the Python mock it consumes REAL serialised transactions,
//! verifies the Ed25519 signatures cryptographically, enforces the
//! attester threshold, one-shot PDAs and SPL balances.  It is not a
//! validator and proves nothing about the real program beyond
//! message-format compatibility.
//!
//! Faithful quirks (kept on purpose, they are observable through the
//! Python mock): a failed transaction does NOT roll back earlier
//! instructions' effects (the Python mock applies instructions in
//! place and only skips recording the transaction), and the config
//! account is written before the mint-owner check in Initialize.

use std::collections::HashMap;

use base64::Engine;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::base58::{b58decode_pubkey, b58encode};
use crate::solana::{
    associated_token_address, ata_program_id, burn_record_pda, config_pda, decode_config,
    ed25519_program_id, encode_config, mint_authority_pda, mint_message,
    parse_ed25519_instruction, parse_transaction, processed_lock_pda, token_program_id,
    ParsedInstruction,
};
use crate::solana_rpc::SolanaRpcLike;
use crate::wallet::ed25519_verify;
use crate::{BridgeError, Result};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MockAccount {
    pub lamports: u64,
    pub owner: Vec<u8>,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MockTokenAccount {
    pub mint: [u8; 32],
    pub owner: [u8; 32],
    pub amount: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MockTxRecord {
    pub raw: Vec<u8>,
    pub slot: u64,
}

pub struct MockSolanaRPC {
    pub program_id: [u8; 32],
    pub accounts: HashMap<[u8; 32], MockAccount>,
    pub token_accounts: HashMap<[u8; 32], MockTokenAccount>,
    pub transactions: HashMap<String, MockTxRecord>,
    pub slot: u64,
    pub mint: Option<[u8; 32]>,
    blockhash_counter: u64,
}

fn fail<T>(message: &str) -> Result<T> {
    Err(BridgeError::new(format!(
        "mock transaction failed: {message}"
    )))
}

impl MockSolanaRPC {
    pub fn new(program_id: [u8; 32]) -> Self {
        MockSolanaRPC {
            program_id,
            accounts: HashMap::new(),
            token_accounts: HashMap::new(),
            transactions: HashMap::new(),
            slot: 1,
            mint: None,
            blockhash_counter: 0,
        }
    }

    fn account(&mut self, pubkey: &[u8; 32]) -> &mut MockAccount {
        self.accounts.entry(*pubkey).or_insert_with(|| MockAccount {
            lamports: 0,
            owner: vec![0u8; 32],
            data: Vec::new(),
        })
    }

    /// Test-setup helper (not an RPC): credit lamports.
    pub fn fund(&mut self, pubkey: &[u8; 32], lamports: u64) {
        self.account(pubkey).lamports += lamports;
    }

    /// Token balance probe (the Python tests read
    /// `rpc.token_accounts[ata]["amount"]` directly).
    pub fn token_amount(&self, ata: &[u8; 32]) -> Option<u64> {
        self.token_accounts.get(ata).map(|t| t.amount)
    }

    fn apply_transaction(&mut self, raw: &[u8]) -> Result<String> {
        let parsed = parse_transaction(raw)?;
        for i in 0..parsed.num_signers as usize {
            let key = parsed.keys[i];
            if !ed25519_verify(&key, &parsed.message, &parsed.signatures[i]) {
                return fail("transaction signature verification failed");
            }
        }
        let mut ed25519_entries: Vec<([u8; 32], [u8; 64], Vec<u8>)> = Vec::new();
        for ix in &parsed.instructions {
            let program = ix.program_id;
            if program == ed25519_program_id() {
                let entries = parse_ed25519_instruction(&ix.data)?;
                for (pub_key, sig, msg) in &entries {
                    if !ed25519_verify(pub_key, msg, sig) {
                        return fail("ed25519 instruction signature invalid");
                    }
                }
                ed25519_entries = entries;
            } else if program == [0u8; 32] {
                self.apply_system(ix)?;
            } else if program == ata_program_id() {
                self.apply_ata(ix)?;
            } else if program == self.program_id {
                self.apply_bridge_program(ix, &ed25519_entries)?;
            } else if program == token_program_id() {
                return fail("direct token instructions are not used by the bridge client");
            } else {
                return fail(&format!("unknown program {}", b58encode(&program)));
            }
        }
        let signature = b58encode(&parsed.signatures[0]);
        self.slot += 1;
        let slot = self.slot;
        self.transactions.insert(
            signature.clone(),
            MockTxRecord {
                raw: raw.to_vec(),
                slot,
            },
        );
        Ok(signature)
    }

    fn apply_system(&mut self, ix: &ParsedInstruction) -> Result<()> {
        let data = &ix.data;
        let tag = if data.len() >= 4 {
            u32::from_le_bytes(data[0..4].try_into().unwrap())
        } else {
            u32::MAX
        };
        if tag == 0 {
            if data.len() < 20 {
                return Err(BridgeError::new("unpack requires a buffer of 16 bytes"));
            }
            let lamports = u64::from_le_bytes(data[4..12].try_into().unwrap());
            let space = u64::from_le_bytes(data[12..20].try_into().unwrap());
            let owner: Vec<u8> = data[20..data.len().min(52)].to_vec();
            let new_account_key = ix.accounts[1];
            let existing = self.account(&new_account_key);
            if existing.lamports != 0 || !existing.data.is_empty() {
                return fail("account already in use");
            }
            let payer_key = ix.accounts[0];
            if self.account(&payer_key).lamports < lamports {
                return fail("insufficient lamports for create_account");
            }
            self.account(&payer_key).lamports -= lamports;
            let account = self.account(&new_account_key);
            account.lamports = lamports;
            account.owner = owner;
            account.data = vec![0u8; space as usize];
            Ok(())
        } else if tag == 2 {
            if data.len() < 12 {
                return Err(BridgeError::new("unpack requires a buffer of 8 bytes"));
            }
            let lamports = u64::from_le_bytes(data[4..12].try_into().unwrap());
            let source_key = ix.accounts[0];
            if self.account(&source_key).lamports < lamports {
                return fail("insufficient lamports for transfer");
            }
            self.account(&source_key).lamports -= lamports;
            let dest_key = ix.accounts[1];
            self.account(&dest_key).lamports += lamports;
            Ok(())
        } else {
            fail("unsupported system instruction")
        }
    }

    fn apply_ata(&mut self, ix: &ParsedInstruction) -> Result<()> {
        let ata = ix.accounts[1];
        let owner = ix.accounts[2];
        let mint = ix.accounts[3];
        if self.token_accounts.contains_key(&ata) {
            return Ok(()); // CreateIdempotent
        }
        let expected = associated_token_address(&owner, &mint);
        if ata != expected {
            return fail("ATA address mismatch");
        }
        let account = self.account(&ata);
        account.owner = token_program_id().to_vec();
        account.data = vec![0u8; crate::solana::TOKEN_ACCOUNT_SIZE];
        self.token_accounts.insert(
            ata,
            MockTokenAccount {
                mint,
                owner,
                amount: 0,
            },
        );
        Ok(())
    }

    fn bridge_config(&self, ix: &ParsedInstruction) -> Result<crate::solana::BridgeConfig> {
        let config_account = self.accounts.get(&ix.accounts[1]);
        match config_account {
            Some(account) if account.owner == self.program_id.to_vec() => {
                decode_config(&account.data)
            }
            _ => fail("bridge config account missing"),
        }
    }

    fn apply_bridge_program(
        &mut self,
        ix: &ParsedInstruction,
        ed25519_entries: &[([u8; 32], [u8; 64], Vec<u8>)],
    ) -> Result<()> {
        let program_id = self.program_id;
        let data = &ix.data;
        if data.is_empty() {
            return Err(BridgeError::new("index out of range"));
        }
        // Truncated instruction data: Python slices silently and the
        // downstream decoders reject; never panic here.
        let truncated = BridgeError::new("index out of range");
        match data[0] {
            0 => {
                // Initialize
                let payer = ix.accounts[0];
                let config_key = ix.accounts[1];
                let mint_key = ix.accounts[2];
                let (expected_config, config_bump) = config_pda(&self.program_id);
                let (_, ma_bump) = mint_authority_pda(&self.program_id);
                if config_key != expected_config {
                    return fail("config PDA mismatch");
                }
                if self
                    .accounts
                    .get(&config_key)
                    .map_or(false, |a| !a.data.is_empty())
                {
                    return fail("config already initialised");
                }
                let threshold = data[1];
                let count = data[2] as usize;
                if data.len() < 3 + 32 * count {
                    return Err(truncated.clone());
                }
                let mut attesters = Vec::with_capacity(count);
                for i in 0..count {
                    let start = 3 + 32 * i;
                    let mut key = [0u8; 32];
                    key.copy_from_slice(&data[start..start + 32]);
                    attesters.push(key);
                }
                let account = self.account(&config_key);
                account.owner = program_id.to_vec();
                account.data = encode_config(
                    &payer,
                    &mint_key,
                    threshold,
                    &attesters,
                    config_bump,
                    ma_bump,
                );
                let mint_account = self.account(&mint_key);
                if mint_account.owner != token_program_id().to_vec() {
                    return fail("mint account is not token-owned");
                }
                mint_account.data = vec![0u8; crate::solana::MINT_ACCOUNT_SIZE];
                self.mint = Some(mint_key);
                Ok(())
            }
            1 => {
                // UpdateAttesters
                let config = self.bridge_config(ix)?;
                if ix.accounts[0] != config.authority {
                    return fail("attester update requires the config authority");
                }
                let threshold = data[1];
                let count = data[2] as usize;
                if data.len() < 3 + 32 * count {
                    return Err(truncated.clone());
                }
                let mut attesters = Vec::with_capacity(count);
                for i in 0..count {
                    let start = 3 + 32 * i;
                    let mut key = [0u8; 32];
                    key.copy_from_slice(&data[start..start + 32]);
                    attesters.push(key);
                }
                let config_key = ix.accounts[1];
                let account = self.account(&config_key);
                account.data = encode_config(
                    &config.authority,
                    &config.mint,
                    threshold,
                    &attesters,
                    config.config_bump,
                    config.mint_authority_bump,
                );
                Ok(())
            }
            2 => {
                // MintWrapped
                if data.len() < 105 {
                    return Err(truncated.clone());
                }
                let config = self.bridge_config(ix)?;
                let genesis = crate::hex_encode(&data[1..33]);
                let lock_id = crate::hex_encode(&data[33..65]);
                let amount = u64::from_le_bytes(data[65..73].try_into().unwrap());
                let dest_owner: [u8; 32] = data[73..105].try_into().unwrap();
                let mint_key = ix.accounts[2];
                if mint_key != config.mint {
                    return fail("mint mismatch");
                }
                let expected = mint_message(&genesis, &lock_id, amount, &dest_owner, &mint_key)?;
                let mut seen: Vec<[u8; 32]> = Vec::new();
                for (pub_key, _sig, msg) in ed25519_entries {
                    if *msg == expected
                        && config.attesters.contains(pub_key)
                        && !seen.contains(pub_key)
                    {
                        seen.push(*pub_key);
                    }
                }
                if seen.len() < config.threshold as usize {
                    return fail("attester threshold not reached in ed25519 instruction");
                }
                let (lock_pda, _) = processed_lock_pda(&self.program_id, &lock_id)?;
                if ix.accounts[5] != lock_pda {
                    return fail("processed-lock PDA mismatch");
                }
                if self
                    .accounts
                    .get(&lock_pda)
                    .map_or(false, |a| !a.data.is_empty())
                {
                    return fail("lock already processed (replay)");
                }
                let account = self.account(&lock_pda);
                account.owner = program_id.to_vec();
                let mut blob = vec![0u8; crate::solana::LOCK_RECORD_SIZE];
                blob[0..8].copy_from_slice(crate::solana::LOCK_DISC);
                blob[8..40].copy_from_slice(&crate::hex_decode(&lock_id).unwrap());
                blob[40..48].copy_from_slice(&amount.to_le_bytes());
                blob[48..80].copy_from_slice(&dest_owner);
                account.data = blob;
                let dest_ata = ix.accounts[3];
                let token = self.token_accounts.get_mut(&dest_ata);
                match token {
                    Some(token)
                        if token.owner == dest_owner && token.mint == mint_key =>
                    {
                        token.amount += amount;
                        Ok(())
                    }
                    _ => fail("destination token account mismatch"),
                }
            }
            3 => {
                // BurnForRelease
                if data.len() < 42 || data.len() < 42 + data[41] as usize {
                    return Err(truncated.clone());
                }
                let config = self.bridge_config(ix)?;
                let lock_id = crate::hex_encode(&data[1..33]);
                let amount = u64::from_le_bytes(data[33..41].try_into().unwrap());
                let owner_len = data[41] as usize;
                let owner_bytes = &data[42..42 + owner_len];
                let owner = std::str::from_utf8(owner_bytes)
                    .map_err(|_| BridgeError::new("invalid utf-8 in burn owner"))?
                    .to_string();
                let user = ix.accounts[0];
                let user_ata = ix.accounts[3];
                let record_pda = ix.accounts[4];
                let (expected_pda, _) = burn_record_pda(&self.program_id, &lock_id)?;
                if record_pda != expected_pda {
                    return fail("burn record PDA mismatch");
                }
                if self
                    .accounts
                    .get(&record_pda)
                    .map_or(false, |a| !a.data.is_empty())
                {
                    return fail("burn record already exists (replay)");
                }
                let token = self.token_accounts.get_mut(&user_ata);
                let token = match token {
                    Some(token) if token.owner == user && token.mint == config.mint => token,
                    _ => return fail("burn source token account mismatch"),
                };
                if token.amount < amount {
                    return fail("insufficient wFYX balance to burn");
                }
                token.amount -= amount;
                let account = self.account(&record_pda);
                account.owner = program_id.to_vec();
                let mut blob = vec![0u8; crate::solana::BURN_RECORD_SIZE];
                blob[0..8].copy_from_slice(crate::solana::BURN_DISC);
                blob[8..40].copy_from_slice(&crate::hex_decode(&lock_id).unwrap());
                blob[40..48].copy_from_slice(&amount.to_le_bytes());
                blob[48..80].copy_from_slice(&user);
                blob[80] = owner_len as u8;
                blob[81..81 + owner_len].copy_from_slice(owner.as_bytes());
                account.data = blob;
                Ok(())
            }
            disc => fail(&format!("unknown bridge instruction {disc}")),
        }
    }
}

impl SolanaRpcLike for MockSolanaRPC {
    fn rpc(&mut self, method: &str, params: Value) -> Result<Value> {
        match method {
            "getLatestBlockhash" => {
                self.blockhash_counter += 1;
                let mut hasher = Sha256::new();
                hasher.update(b"mock-blockhash");
                hasher.update(self.blockhash_counter.to_le_bytes());
                let blockhash: [u8; 32] = hasher.finalize().into();
                Ok(json!({"value": {"blockhash": b58encode(&blockhash)}}))
            }
            "getBalance" => {
                let pubkey = b58decode_pubkey(params[0].as_str().unwrap_or(""))?;
                let lamports = self.accounts.get(&pubkey).map_or(0, |a| a.lamports);
                Ok(json!({"value": lamports}))
            }
            "getMinimumBalanceForRentExemption" => {
                let space = params[0].as_u64().unwrap_or(0);
                Ok(json!(890_880u64 + space * 6960))
            }
            "requestAirdrop" => {
                let pubkey = b58decode_pubkey(params[0].as_str().unwrap_or(""))?;
                let lamports = params[1].as_u64().unwrap_or(0);
                self.fund(&pubkey, lamports);
                let mut sig = Vec::with_capacity(64);
                let mut h1 = Sha256::new();
                h1.update(b"airdrop");
                h1.update(pubkey);
                sig.extend_from_slice(&h1.finalize());
                let mut h2 = Sha256::new();
                h2.update(b"airdrop2");
                h2.update(pubkey);
                sig.extend_from_slice(&h2.finalize());
                Ok(json!(b58encode(&sig)))
            }
            "sendTransaction" => {
                let encoded = params[0].as_str().unwrap_or("");
                let raw = base64::engine::general_purpose::STANDARD
                    .decode(encoded)
                    .map_err(|_| BridgeError::new("invalid base64 transaction"))?;
                let signature = self.apply_transaction(&raw)?;
                Ok(json!(signature))
            }
            "getAccountInfo" => {
                let pubkey = b58decode_pubkey(params[0].as_str().unwrap_or(""))?;
                match self.accounts.get(&pubkey) {
                    None => Ok(json!({"value": null})),
                    Some(account) => Ok(json!({"value": {
                        "lamports": account.lamports,
                        "owner": b58encode(&account.owner),
                        "data": [base64::engine::general_purpose::STANDARD.encode(&account.data), "base64"],
                        "executable": account.owner == self.program_id.to_vec(),
                    }})),
                }
            }
            "getTransaction" => {
                let signature = params[0].as_str().unwrap_or("");
                match self.transactions.get(signature) {
                    None => Ok(Value::Null),
                    Some(record) => Ok(json!({
                        "slot": record.slot,
                        "meta": {"err": null},
                        "transaction": [base64::engine::general_purpose::STANDARD.encode(&record.raw), "base64"],
                    })),
                }
            }
            "getSignatureStatuses" => {
                let values: Vec<Value> = params[0]
                    .as_array()
                    .cloned()
                    .unwrap_or_default()
                    .iter()
                    .map(|sig| {
                        if sig.as_str().map_or(false, |s| self.transactions.contains_key(s)) {
                            json!({"confirmationStatus": "confirmed", "err": null})
                        } else {
                            Value::Null
                        }
                    })
                    .collect();
                Ok(json!({"value": values}))
            }
            other => Err(BridgeError::new(format!("mock does not implement {other}"))),
        }
    }
}
