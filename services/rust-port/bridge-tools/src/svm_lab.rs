//! Solana-style System Program transfer *subset*, independently
//! authenticated -- port of `fortress/svm_transfer_lab.py`.
//!
//! Only native lamport transfers with an Ed25519 signature,
//! writable account metas, and a strictly increasing nonce are
//! modeled.  No SBF, CPI, rent, recent blockhash, transaction wire
//! format, consensus, or Solana RPC.  Off-consensus research only.

use crate::base58::b58encode;
use crate::canonical::{canonical, Json};
use crate::interop::b58_decode_raw;
use crate::wallet::ed25519_verify;
use crate::{BridgeError, Result};

pub const SYSTEM_PROGRAM: &str = "11111111111111111111111111111111";
pub const DOMAIN: &str = "FORTRESS/SVM-TRANSFER-LAB/V1";
pub const MAX_U64: u64 = u64::MAX;

/// The lab's `b58decode` (32-byte pubkeys only).
pub fn b58decode_pubkey(value: &str) -> Result<[u8; 32]> {
    let len = value.chars().count();
    if !(32..=44).contains(&len) {
        return Err(BridgeError::new("invalid base58 pubkey length"));
    }
    let raw = b58_decode_raw(value)
        .ok_or_else(|| BridgeError::new("invalid base58 character"))?;
    if raw.len() != 32 {
        return Err(BridgeError::new(
            "Solana public key must contain exactly 32 bytes",
        ));
    }
    Ok(raw.try_into().unwrap())
}

/// The lab's `b58encode` (32-byte values only).
pub fn b58encode_pubkey(value: &[u8]) -> Result<String> {
    if value.len() != 32 {
        return Err(BridgeError::new("expected 32-byte pubkey"));
    }
    Ok(b58encode(value))
}

/// `transfer_message`
pub fn transfer_message(
    sender: &str,
    recipient: &str,
    lamports: u64,
    nonce: u64,
    chain: &str,
) -> Result<Vec<u8>> {
    b58decode_pubkey(sender)?;
    b58decode_pubkey(recipient)?;
    if sender == recipient || sender == SYSTEM_PROGRAM || recipient == SYSTEM_PROGRAM {
        return Err(BridgeError::new(
            "self-transfer and System Program account not supported",
        ));
    }
    if lamports == 0 {
        return Err(BridgeError::new("invalid lamport transfer amount"));
    }
    let chain_len = chain.chars().count();
    if chain_len == 0 || chain_len > 80 {
        return Err(BridgeError::new("invalid chain domain"));
    }
    let payload = Json::Object(vec![
        ("domain".into(), Json::from(DOMAIN)),
        ("chain".into(), Json::from(chain)),
        ("program_id".into(), Json::from(SYSTEM_PROGRAM)),
        ("from".into(), Json::from(sender)),
        ("to".into(), Json::from(recipient)),
        ("lamports".into(), Json::from(lamports)),
        ("nonce".into(), Json::from(nonce)),
        (
            "required_signers".into(),
            Json::Array(vec![Json::from(sender)]),
        ),
        (
            "writable_accounts".into(),
            Json::Array(vec![Json::from(sender), Json::from(recipient)]),
        ),
    ]);
    Ok(canonical(&payload))
}

/// `SVMReceipt`
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SVMReceipt {
    pub sender: String,
    pub recipient: String,
    pub lamports: u64,
    pub nonce: u64,
    pub post_balance: u64,
    pub simulated: bool,
}

/// `SVMTransferLab` -- not an SVM VM; a single-host signed-account
/// and account-lock baseline.  (The Python `RLock` has no
/// observable effect in this single-threaded port.)
pub struct SVMTransferLab {
    /// account -> lamports (insertion-ordered).
    pub balances: Vec<(String, u64)>,
    /// account -> next expected nonce (insertion-ordered).
    pub nonces: Vec<(String, u128)>,
    pub chain: String,
    supply: u128,
}

impl SVMTransferLab {
    /// `SVMTransferLab.__init__`
    pub fn new(balances: &[(String, u64)], chain: &str) -> Result<Self> {
        if balances.len() > 10_000 {
            return Err(BridgeError::new("invalid accounts fixture"));
        }
        let mut supply: u128 = 0;
        for (key, value) in balances {
            b58decode_pubkey(key)?;
            if key == SYSTEM_PROGRAM {
                return Err(BridgeError::new("invalid account balance"));
            }
            supply += *value as u128;
        }
        Ok(SVMTransferLab {
            nonces: balances.iter().map(|(k, _)| (k.clone(), 0u128)).collect(),
            balances: balances.to_vec(),
            chain: chain.to_string(),
            supply,
        })
    }

    fn balance_of(&self, account: &str) -> u64 {
        self.balances
            .iter()
            .find(|(k, _)| k == account)
            .map(|(_, v)| *v)
            .unwrap_or(0)
    }

    fn set_balance(&mut self, account: &str, value: u64) {
        if let Some(slot) = self.balances.iter_mut().find(|(k, _)| k == account) {
            slot.1 = value;
        } else {
            self.balances.push((account.to_string(), value));
        }
    }

    /// `submit`
    pub fn submit(
        &mut self,
        sender: &str,
        recipient: &str,
        lamports: u64,
        nonce: u64,
        signature: &[u8],
        writable_accounts: Option<&[String]>,
    ) -> Result<SVMReceipt> {
        let message = transfer_message(sender, recipient, lamports, nonce, &self.chain)?;
        if signature.len() != 64 {
            return Err(BridgeError::new("invalid Ed25519 signature encoding"));
        }
        let writable_ok = match writable_accounts {
            Some(wa) if wa.len() == 2 => {
                (wa[0] == sender && wa[1] == recipient)
                    || (wa[0] == recipient && wa[1] == sender)
            }
            _ => false,
        };
        if !writable_ok {
            return Err(BridgeError::new(
                "source and destination must both be writable",
            ));
        }
        let sender_key = b58decode_pubkey(sender)?;
        let signature_arr: [u8; 64] = signature.try_into().unwrap();
        if !ed25519_verify(&sender_key, &message, &signature_arr) {
            return Err(BridgeError::new("invalid transfer signer/signature"));
        }
        let expected_nonce = self
            .nonces
            .iter()
            .find(|(k, _)| k == sender)
            .map(|(_, v)| *v)
            .unwrap_or(0);
        if nonce as u128 != expected_nonce {
            return Err(BridgeError::new("nonce replay or gap"));
        }
        let current = self.balance_of(sender);
        if current < lamports {
            return Err(BridgeError::new("insufficient lamports"));
        }
        let credited = self
            .balance_of(recipient)
            .checked_add(lamports)
            .ok_or_else(|| BridgeError::new("lamport overflow"))?;
        self.set_balance(sender, current - lamports);
        self.set_balance(recipient, credited);
        if let Some(slot) = self.nonces.iter_mut().find(|(k, _)| k == sender) {
            slot.1 = nonce as u128 + 1;
        }
        let total: u128 = self.balances.iter().map(|(_, v)| *v as u128).sum();
        debug_assert_eq!(total, self.supply);
        Ok(SVMReceipt {
            sender: sender.to_string(),
            recipient: recipient.to_string(),
            lamports,
            nonce,
            post_balance: self.balance_of(sender),
            simulated: true,
        })
    }

    /// `snapshot`
    pub fn snapshot(&self) -> Json {
        Json::Object(vec![
            (
                "balances".into(),
                Json::Object(
                    self.balances
                        .iter()
                        .map(|(k, v)| (k.clone(), Json::from(*v)))
                        .collect(),
                ),
            ),
            (
                "nonces".into(),
                Json::Object(
                    self.nonces
                        .iter()
                        .map(|(k, v)| (k.clone(), Json::Int(*v as i128)))
                        .collect(),
                ),
            ),
            ("total_lamports".into(), Json::Int(self.supply as i128)),
            ("svm_bytecode_supported".into(), Json::Bool(false)),
            ("on_fortress_consensus".into(), Json::Bool(false)),
        ])
    }
}
