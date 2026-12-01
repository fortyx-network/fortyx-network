//! `SolanaBridgeCoordinator` -- port of the coordinator state
//! machine in `fortress/solana_bridge.py`.
//!
//! The coordinator never moves FORTYX funds itself; it produces and
//! verifies the packages relayers attach to the ordinary internal
//! bridge transactions, and the Solana transactions for the external
//! leg.  The internal chain state enters as a
//! [`crate::chain_state::ChainStateView`] (the Python coordinator
//! reads the same fields out of the live state dict).

use serde_json::Value;

use crate::base58::{b58decode, b58decode_pubkey, b58encode};
use crate::chain_state::ChainStateView;
use crate::internal::{self, LockRef};
use crate::solana::{
    associated_token_address, attest_message, bridge_burn_instruction, bridge_mint_instruction,
    burn_record_pda, check_attestations, config_pda, decode_burn_record,
    ed25519_verify_instruction, mint_message, processed_lock_pda, release_message, verify_intent,
    AttesterSet, IntentPayload,
};
use crate::solana_rpc::SolanaRpcLike;
use crate::wallet::Wallet;
use crate::{hex_decode, BridgeError, Result};

/// Verified burn package (the Python dict of `verify_burn_package`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BurnPackage {
    pub lock_id: String,
    pub amount: u64,
    pub owner: String,
    pub burn_tx_signature: String,
    pub burner: String,
}

/// The mint package of `build_mint_package`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MintPackage {
    pub message: Vec<u8>,
    pub attestations: Vec<crate::solana::AttestationRecord>,
    pub dest_owner: [u8; 32],
    pub amount: u64,
}

pub struct SolanaBridgeCoordinator {
    pub program_id: [u8; 32],
    pub attesters: AttesterSet,
    pub wfyx_mint: [u8; 32],
    /// lock_id -> verified intent payload (insertion-ordered).
    pub intents: Vec<(String, IntentPayload)>,
    /// lock_id -> {"solana_signature": ...}
    pub minted: Vec<(String, String)>,
    /// lock_id -> verified burn package.
    pub burns: Vec<(String, BurnPackage)>,
}

impl SolanaBridgeCoordinator {
    pub fn new(
        program_id: [u8; 32],
        attesters: AttesterSet,
        wfyx_mint: [u8; 32],
    ) -> Result<Self> {
        // The Python constructor's length checks are structural in
        // Rust ([u8; 32] fields); the error path is unreachable.
        Ok(SolanaBridgeCoordinator {
            program_id,
            attesters,
            wfyx_mint,
            intents: Vec::new(),
            minted: Vec::new(),
            burns: Vec::new(),
        })
    }

    fn intent(&self, lock_id: &str) -> Option<&IntentPayload> {
        self.intents
            .iter()
            .find(|(id, _)| id == lock_id)
            .map(|(_, payload)| payload)
    }

    fn get_lock<'a>(&self, state: &'a ChainStateView, lock_id: &str) -> Result<&'a crate::chain_state::BridgeLock> {
        state
            .get_lock(lock_id)
            .ok_or_else(|| BridgeError::new("unknown bridge lock on FORTYX"))
    }

    // -- outbound ------------------------------------------------------

    /// `register_intent`
    pub fn register_intent(&mut self, intent: &Value) -> Result<IntentPayload> {
        let payload = verify_intent(intent)?;
        if payload.dest_mint != b58encode(&self.wfyx_mint) {
            return Err(BridgeError::new("intent mint is not the wFYX mint"));
        }
        let lid = payload.lock_id.clone();
        if let Some(existing) = self.intent(&lid) {
            if *existing != payload {
                return Err(BridgeError::new("conflicting intent for lock"));
            }
        } else {
            self.intents.push((lid, payload.clone()));
        }
        Ok(payload)
    }

    /// `expected_lock_id`
    pub fn expected_lock_id(&self, genesis_hash: &str, owner: &str, nonce: i128) -> String {
        internal::lock_id_for(Some(genesis_hash), owner, nonce)
    }

    /// `check_lock_for_solana`: the lock must be internally minted
    /// to the gateway before the Solana mint.
    pub fn check_lock_for_solana<'a>(
        &self,
        state: &'a ChainStateView,
        genesis_hash: &str,
        lock_id: &str,
    ) -> Result<&'a crate::chain_state::BridgeLock> {
        let intent = self
            .intent(lock_id)
            .ok_or_else(|| BridgeError::new("no registered intent for lock"))?;
        if intent.genesis != genesis_hash {
            return Err(BridgeError::new("intent genesis mismatch"));
        }
        let lock = self.get_lock(state, lock_id)?;
        if lock.dest_evm != internal::solana_gateway_evm_address() {
            return Err(BridgeError::new(
                "lock destination is not the Solana gateway",
            ));
        }
        if lock.owner != intent.owner || lock.amount != intent.amount {
            return Err(BridgeError::new(
                "lock does not match the registered intent",
            ));
        }
        if lock.status != "minted" {
            return Err(BridgeError::new(format!(
                "lock must be internally minted before Solana mint (status={})",
                lock.status
            )));
        }
        Ok(lock)
    }

    /// `build_mint_package`
    pub fn build_mint_package(
        &self,
        state: &ChainStateView,
        genesis_hash: &str,
        lock_id: &str,
        attester_wallets: &[Wallet],
    ) -> Result<MintPackage> {
        let lock = self.check_lock_for_solana(state, genesis_hash, lock_id)?;
        let intent = self.intent(lock_id).expect("intent checked above");
        let dest = b58decode_pubkey(&intent.dest_address)?;
        let message = mint_message(genesis_hash, lock_id, lock.amount, &dest, &self.wfyx_mint)?;
        let mut records = Vec::with_capacity(attester_wallets.len());
        for wallet in attester_wallets {
            records.push(attest_message(wallet, &message)?);
        }
        let records_value = Value::Array(
            records.iter().map(|r| r.to_value()).collect(),
        );
        check_attestations(&self.attesters, &message, &records_value)?;
        Ok(MintPackage {
            message,
            attestations: records,
            dest_owner: dest,
            amount: lock.amount,
        })
    }

    /// `build_mint_transaction` -- returns (tx bytes, signature b58,
    /// package).
    pub fn build_mint_transaction(
        &self,
        state: &ChainStateView,
        genesis_hash: &str,
        lock_id: &str,
        attester_wallets: &[Wallet],
        payer_seed: &[u8; 32],
        blockhash: &[u8; 32],
    ) -> Result<(Vec<u8>, String, MintPackage)> {
        let package = self.build_mint_package(state, genesis_hash, lock_id, attester_wallets)?;
        let payer = crate::wallet::ed25519_public_from_seed(payer_seed);
        let mut entries: Vec<([u8; 32], [u8; 64], &[u8])> = Vec::new();
        for record in &package.attestations {
            let pub_key = hex_decode(&record.public_key)
                .map_err(|_| BridgeError::new("malformed attestation encoding"))?;
            let sig = hex_decode(&record.signature)
                .map_err(|_| BridgeError::new("malformed attestation encoding"))?;
            let pub_key: [u8; 32] = pub_key
                .try_into()
                .map_err(|_| BridgeError::new("malformed attestation encoding"))?;
            let sig: [u8; 64] = sig
                .try_into()
                .map_err(|_| BridgeError::new("malformed attestation encoding"))?;
            entries.push((pub_key, sig, &package.message));
        }
        let (config, _) = config_pda(&self.program_id);
        let (lock_pda, _) = processed_lock_pda(&self.program_id, lock_id)?;
        let dest_ata = associated_token_address(&package.dest_owner, &self.wfyx_mint);
        let instructions = vec![
            ed25519_verify_instruction(&entries),
            bridge_mint_instruction(
                &self.program_id,
                &payer,
                &config,
                &self.wfyx_mint,
                &dest_ata,
                &lock_pda,
                genesis_hash,
                lock_id,
                package.amount,
                &package.dest_owner,
            )?,
        ];
        let (tx, signature) = crate::solana::build_transaction(
            &instructions,
            &payer,
            blockhash,
            &[ (payer, *payer_seed) ],
        )?;
        Ok((tx, signature, package))
    }

    /// `note_mint_relayed`
    pub fn note_mint_relayed(&mut self, lock_id: &str, solana_signature: &str) -> Result<()> {
        if self.intent(lock_id).is_none() {
            return Err(BridgeError::new("mint relayed for unknown lock"));
        }
        if let Some(slot) = self.minted.iter_mut().find(|(id, _)| id == lock_id) {
            slot.1 = solana_signature.to_string();
        } else {
            self.minted
                .push((lock_id.to_string(), solana_signature.to_string()));
        }
        Ok(())
    }

    // -- inbound -------------------------------------------------------

    /// `build_burn_transaction` -- returns (tx bytes, signature b58).
    pub fn build_burn_transaction(
        &self,
        lock_id: &str,
        amount: u64,
        fortyx_owner: &str,
        user_seed: &[u8; 32],
        blockhash: &[u8; 32],
    ) -> Result<(Vec<u8>, String)> {
        let user = crate::wallet::ed25519_public_from_seed(user_seed);
        let (config, _) = config_pda(&self.program_id);
        let (record_pda, _) = burn_record_pda(&self.program_id, lock_id)?;
        let user_ata = associated_token_address(&user, &self.wfyx_mint);
        let ix = bridge_burn_instruction(
            &self.program_id,
            &user,
            &config,
            &self.wfyx_mint,
            &user_ata,
            &record_pda,
            lock_id,
            amount,
            fortyx_owner,
        )?;
        crate::solana::build_transaction(&[ix], &user, blockhash, &[(user, *user_seed)])
    }

    /// `verify_burn_package`
    pub fn verify_burn_package<R: SolanaRpcLike>(
        &mut self,
        rpc: &mut R,
        genesis_hash: &str,
        lock_id: &str,
        burn_tx_signature_b58: &str,
        attester_records: &Value,
    ) -> Result<BurnPackage> {
        let intent = self
            .intent(lock_id)
            .cloned()
            .ok_or_else(|| BridgeError::new("no registered intent for lock"))?;
        let burn_sig = match b58decode(burn_tx_signature_b58) {
            Ok(raw) => raw,
            Err(_) => return Err(BridgeError::new("invalid burn transaction signature")),
        };
        if burn_sig.len() != 64 {
            return Err(BridgeError::new(
                "invalid burn transaction signature length",
            ));
        }
        let burn_sig: [u8; 64] = burn_sig.try_into().unwrap();
        let tx = rpc.get_transaction(burn_tx_signature_b58)?;
        let tx = match tx {
            Some(tx) if tx.err.is_null() => tx,
            _ => {
                return Err(BridgeError::new(
                    "burn transaction not found or failed",
                ))
            }
        };
        let (record_pda, _) = burn_record_pda(&self.program_id, lock_id)?;
        let mut found = false;
        for ix in &tx.parsed.instructions {
            if ix.program_id != self.program_id || ix.data.is_empty() || ix.data[0] != 3 {
                continue;
            }
            if ix.data.len() < 41 {
                continue;
            }
            let parsed_lock = crate::hex_encode(&ix.data[1..33]);
            let parsed_amount = u64::from_le_bytes(ix.data[33..41].try_into().unwrap());
            if parsed_lock == lock_id
                && parsed_amount == intent.amount
                && ix.accounts.contains(&record_pda)
            {
                found = true;
            }
        }
        if !found {
            return Err(BridgeError::new(
                "transaction contains no matching burn instruction",
            ));
        }
        let info = rpc.get_account_info(&record_pda)?;
        let info = match info {
            Some(info) if info.owner == self.program_id => info,
            _ => {
                return Err(BridgeError::new(
                    "burn record account missing or foreign-owned",
                ))
            }
        };
        let record = decode_burn_record(&info.data)?;
        if record.lock_id != lock_id
            || record.amount != intent.amount
            || record.owner != intent.owner
        {
            return Err(BridgeError::new(
                "burn record does not match the lock/intent",
            ));
        }
        let message = release_message(
            genesis_hash,
            lock_id,
            intent.amount,
            &burn_sig,
            &intent.owner,
        )?;
        check_attestations(&self.attesters, &message, attester_records)?;
        let package = BurnPackage {
            lock_id: lock_id.to_string(),
            amount: intent.amount,
            owner: intent.owner.clone(),
            burn_tx_signature: burn_tx_signature_b58.to_string(),
            burner: b58encode(&record.burner),
        };
        if let Some(slot) = self.burns.iter_mut().find(|(id, _)| id == lock_id) {
            slot.1 = package.clone();
        } else {
            self.burns.push((lock_id.to_string(), package.clone()));
        }
        Ok(package)
    }

    /// `attest_release_message` -- attester-side helper.
    pub fn attest_release_message(
        &self,
        wallet: &Wallet,
        genesis_hash: &str,
        lock_id: &str,
        burn_tx_signature_b58: &str,
    ) -> Result<crate::solana::AttestationRecord> {
        let intent = self
            .intent(lock_id)
            .ok_or_else(|| BridgeError::new("no registered intent for lock"))?;
        let burn_sig = b58decode(burn_tx_signature_b58)?;
        let burn_sig: [u8; 64] = burn_sig
            .try_into()
            .map_err(|_| BridgeError::new("invalid burn transaction signature length"))?;
        let message = release_message(
            genesis_hash,
            lock_id,
            intent.amount,
            &burn_sig,
            &intent.owner,
        )?;
        attest_message(wallet, &message)
    }

    /// `build_release_policy`: internal bridge_release attestations,
    /// gated on a verified burn package.
    pub fn build_release_policy(
        &self,
        state: &ChainStateView,
        genesis_hash: &str,
        lock_id: &str,
        validator_wallets: &[Wallet],
    ) -> Result<internal::ReleasePolicy> {
        if !self.burns.iter().any(|(id, _)| id == lock_id) {
            return Err(BridgeError::new("no verified Solana burn for this lock"));
        }
        let lock = self.get_lock(state, lock_id)?;
        if lock.status != "burned" {
            return Err(BridgeError::new(format!(
                "internal lock must be burned before release (status={})",
                lock.status
            )));
        }
        let lock_ref = LockRef {
            id: &lock.id,
            amount: lock.amount,
            owner: &lock.owner,
            dest_evm: &lock.dest_evm,
        };
        let mut records = Vec::with_capacity(validator_wallets.len());
        for wallet in validator_wallets {
            records.push(internal::attest(
                wallet,
                Some(genesis_hash),
                "release",
                &lock_ref,
            )?);
        }
        Ok(internal::ReleasePolicy {
            lock_id: lock_id.to_string(),
            attestations: records,
        })
    }
}
