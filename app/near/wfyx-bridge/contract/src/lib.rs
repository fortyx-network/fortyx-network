//! wFYX bridge contract — FORTYX <-> NEAR testnet (RESEARCH PROTOTYPE).
//!
//! TESTNET ONLY, NO REAL ASSETS.  This contract is the NEAR-side leg of
//! the FORTYX external bridge (see docs/NEAR_BRIDGE_20261117.md).  It is
//! both the wrapped token (wFYX, NEP-141, 0 decimals, 1 unit == 1 FYX)
//! and the bridge verifier:
//!
//!   * `mint_wrapped` mints wFYX against a FORTYX escrow lock, gated by
//!     an M-of-N Ed25519 attester threshold over the binary mint message
//!     (domain `FORTRESS/BRIDGE-ATTEST-NEAR/V1`).  A processed-lock record
//!     makes every lock mintable exactly once.
//!   * `burn_for_release` burns the caller's wFYX and writes a one-shot
//!     burn record that the FORTYX-side coordinator verifies (together
//!     with the transaction that contains the call) before authorising
//!     the escrow release.
//!
//! The attester set guards the EXTERNAL presentation of the FORTYX
//! validator threshold: NEAR cannot verify ML-DSA-65 on-chain, so the
//! signatures verified here are the validators' registered Ed25519
//! bridge keys, exactly as in the Solana leg.  The coordinator
//! additionally requires the validators' native (ML-DSA-65) threshold
//! over the same message bytes before relaying.
//!
//! The byte layout of the mint/release messages is shared with
//! `fortress/near_bridge.py`; both sides pin it with golden vectors.

use near_sdk::borsh::{self, BorshDeserialize, BorshSerialize};
use near_sdk::json_types::U128;
use near_sdk::store::LookupMap;
use near_sdk::{
    env, near, require, AccountId, BorshStorageKey, Gas, NearToken, PanicOnDefault, Promise,
    PromiseOrValue,
};

// ---------------------------------------------------------------------------
// Shared message format (must match fortress/near_bridge.py exactly)
// ---------------------------------------------------------------------------

/// Domain prefix of every NEAR bridge attestation message.
pub const ATTEST_DOMAIN: &[u8] = b"FORTRESS/BRIDGE-ATTEST-NEAR/V1";
pub const ACTION_MINT: u8 = 0x01;
pub const ACTION_RELEASE: u8 = 0x02;
pub const MAX_ATTESTERS: usize = 16;
pub const WFYX_DECIMALS: u8 = 0;

/// Storage bytes charged per registered token account (the
/// near-contract-standards fungible-token figure).
pub const ACCOUNT_STORAGE_BYTES: u128 = 125;

const GAS_FOR_RESOLVE_TRANSFER: Gas = Gas::from_tgas(5);
const GAS_FOR_FT_ON_TRANSFER: Gas = Gas::from_tgas(25);

/// The exact byte string attesters sign for a mint; mirrors
/// `fortress.near_bridge.mint_message`.  The destination and the
/// contract are bound as sha256(account_id) because NEAR account ids
/// are variable-length strings, not fixed 32-byte keys.
pub fn build_mint_message(
    genesis: &[u8; 32],
    lock_id: &[u8; 32],
    amount: u64,
    dest: &AccountId,
    contract: &AccountId,
) -> Vec<u8> {
    let mut msg = Vec::with_capacity(ATTEST_DOMAIN.len() + 1 + 32 + 32 + 8 + 32 + 32);
    msg.extend_from_slice(ATTEST_DOMAIN);
    msg.push(ACTION_MINT);
    msg.extend_from_slice(genesis);
    msg.extend_from_slice(lock_id);
    msg.extend_from_slice(&amount.to_le_bytes());
    msg.extend_from_slice(&env::sha256(dest.as_bytes()));
    msg.extend_from_slice(&env::sha256(contract.as_bytes()));
    msg
}

// ---------------------------------------------------------------------------
// Small hex helpers (no extra dependency; fail-closed on malformed input)
// ---------------------------------------------------------------------------

fn hex_decode(value: &str) -> Option<Vec<u8>> {
    let bytes = value.as_bytes();
    if bytes.len() % 2 != 0 {
        return None;
    }
    let nibble = |c: u8| -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            b'A'..=b'F' => Some(c - b'A' + 10),
            _ => None,
        }
    };
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        out.push((nibble(pair[0])? << 4) | nibble(pair[1])?);
    }
    Some(out)
}

fn hex_decode_32(value: &str, what: &str) -> [u8; 32] {
    let raw = hex_decode(value).unwrap_or_else(|| env::panic_str(&format!("invalid {what} hex")));
    if raw.len() != 32 {
        env::panic_str(&format!("invalid {what} length"));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&raw);
    out
}

fn hex_encode(data: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(data.len() * 2);
    for byte in data {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

fn parse_attester_keys(attesters: &[String]) -> Vec<[u8; 32]> {
    require!(
        !attesters.is_empty() && attesters.len() <= MAX_ATTESTERS,
        "attester set size out of range"
    );
    let mut keys: Vec<[u8; 32]> = Vec::with_capacity(attesters.len());
    for item in attesters {
        let key = hex_decode_32(item, "attester public key");
        require!(!keys.contains(&key), "duplicate attester key");
        keys.push(key);
    }
    keys
}

// ---------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------

#[derive(BorshSerialize, BorshDeserialize)]
pub struct ProcessedLock {
    pub amount: u128,
    pub dest: AccountId,
}

#[derive(BorshSerialize, BorshDeserialize)]
pub struct BurnRecord {
    pub amount: u128,
    pub burner: AccountId,
    pub fortyx_owner: String,
}

#[near(serializers = [json])]
pub struct ProcessedLockView {
    pub lock_id: String,
    pub amount: U128,
    pub dest: AccountId,
}

#[near(serializers = [json])]
pub struct BurnRecordView {
    pub lock_id: String,
    pub amount: U128,
    pub burner: AccountId,
    pub fortyx_owner: String,
}

#[near(serializers = [json])]
#[derive(Clone)]
pub struct Attestation {
    pub public_key: String,
    pub signature: String,
}

#[derive(BorshSerialize, BorshStorageKey)]
enum StorageKey {
    Balances,
    StorageDeposits,
    ProcessedLocks,
    BurnRecords,
}

#[derive(PanicOnDefault)]
#[near(contract_state)]
pub struct WfyxBridge {
    /// Governance account: the only account allowed to rotate attesters.
    pub owner_id: AccountId,
    /// Ed25519 bridge keys of the attester set (validators' registered
    /// bridge keys; see the module docstring for the trust model).
    pub attesters: Vec<[u8; 32]>,
    pub threshold: u8,
    pub total_supply: u128,
    pub balances: LookupMap<AccountId, u128>,
    /// YoctoNEAR held per registered account (NEP-145).
    pub storage_deposits: LookupMap<AccountId, u128>,
    pub processed_locks: LookupMap<String, ProcessedLock>,
    pub burn_records: LookupMap<String, BurnRecord>,
}

// ---------------------------------------------------------------------------
// Contract
// ---------------------------------------------------------------------------

#[near]
impl WfyxBridge {
    #[init]
    pub fn new(owner_id: AccountId, attesters: Vec<String>, threshold: u8) -> Self {
        require!(!env::state_exists(), "already initialised");
        let keys = parse_attester_keys(&attesters);
        require!(
            threshold >= 1 && (threshold as usize) <= keys.len(),
            "threshold out of range"
        );
        Self {
            owner_id,
            attesters: keys,
            threshold,
            total_supply: 0,
            balances: LookupMap::new(StorageKey::Balances),
            storage_deposits: LookupMap::new(StorageKey::StorageDeposits),
            processed_locks: LookupMap::new(StorageKey::ProcessedLocks),
            burn_records: LookupMap::new(StorageKey::BurnRecords),
        }
    }

    // -- governance ---------------------------------------------------------

    /// Replace the attester set (config authority only).  A divergence
    /// between this set and the FORTYX validator registry halts the
    /// bridge on the safe side: mints fail the threshold check.
    pub fn update_attesters(&mut self, attesters: Vec<String>, threshold: u8) {
        require!(
            env::predecessor_account_id() == self.owner_id,
            "attester update requires the contract owner"
        );
        let keys = parse_attester_keys(&attesters);
        require!(
            threshold >= 1 && (threshold as usize) <= keys.len(),
            "threshold out of range"
        );
        self.attesters = keys;
        self.threshold = threshold;
    }

    pub fn get_attesters(&self) -> Vec<String> {
        self.attesters.iter().map(|k| hex_encode(k)).collect()
    }

    pub fn get_threshold(&self) -> u8 {
        self.threshold
    }

    pub fn get_owner(&self) -> AccountId {
        self.owner_id.clone()
    }

    // -- bridge: mint --------------------------------------------------------

    /// Mint wFYX for one FORTYX escrow lock.  The caller (a keyless
    /// relayer) presents >= threshold distinct attester signatures over
    /// the mint message; the destination must already be registered for
    /// storage (NEP-145), which the relayer arranges beforehand.
    pub fn mint_wrapped(
        &mut self,
        genesis: String,
        lock_id: String,
        amount: U128,
        dest: AccountId,
        attestations: Vec<Attestation>,
    ) {
        let genesis_b = hex_decode_32(&genesis, "genesis hash");
        let lock_b = hex_decode_32(&lock_id, "lock id");
        let amount_u128: u128 = amount.into();
        require!(amount_u128 > 0, "mint amount must be positive");
        require!(amount_u128 <= u64::MAX as u128, "mint amount exceeds u64");
        let message = build_mint_message(
            &genesis_b,
            &lock_b,
            amount_u128 as u64,
            &dest,
            &env::current_account_id(),
        );
        let signed = self.count_valid_attestations(&message, &attestations);
        require!(
            signed >= self.threshold as usize,
            "attestation threshold not reached"
        );
        require!(
            !self.processed_locks.contains_key(&lock_id),
            "lock already processed (replay)"
        );
        require!(
            self.storage_deposits.contains_key(&dest),
            "destination account is not registered for storage"
        );
        let balance = self.balances.get(&dest).copied().unwrap_or(0);
        let balance = balance
            .checked_add(amount_u128)
            .unwrap_or_else(|| env::panic_str("wrapped balance overflow"));
        self.balances.insert(dest.clone(), balance);
        self.total_supply = self
            .total_supply
            .checked_add(amount_u128)
            .unwrap_or_else(|| env::panic_str("total supply overflow"));
        self.processed_locks.insert(
            lock_id,
            ProcessedLock {
                amount: amount_u128,
                dest,
            },
        );
    }

    /// Count DISTINCT attester keys with a valid Ed25519 signature over
    /// exactly `message`.  Non-attester keys and invalid signatures do
    /// not count; malformed encodings abort the call (fail-closed).
    fn count_valid_attestations(&self, message: &[u8], attestations: &[Attestation]) -> usize {
        let mut seen: Vec<[u8; 32]> = Vec::new();
        for record in attestations {
            let public_key = hex_decode_32(&record.public_key, "attester public key");
            if !self.attesters.contains(&public_key) || seen.contains(&public_key) {
                continue;
            }
            let raw_sig = hex_decode(&record.signature)
                .unwrap_or_else(|| env::panic_str("invalid attestation signature hex"));
            require!(raw_sig.len() == 64, "invalid attestation signature length");
            let mut signature = [0u8; 64];
            signature.copy_from_slice(&raw_sig);
            if env::ed25519_verify(&signature, message, &public_key) {
                seen.push(public_key);
            }
        }
        seen.len()
    }

    pub fn get_processed_lock(&self, lock_id: String) -> Option<ProcessedLockView> {
        self.processed_locks.get(&lock_id).map(|record| ProcessedLockView {
            lock_id,
            amount: U128(record.amount),
            dest: record.dest.clone(),
        })
    }

    // -- bridge: burn --------------------------------------------------------

    /// Burn the caller's wFYX and record the one-shot burn that the
    /// FORTYX coordinator will verify before releasing the escrow.
    pub fn burn_for_release(&mut self, lock_id: String, amount: U128, fortyx_owner: String) {
        hex_decode_32(&lock_id, "lock id");
        let amount_u128: u128 = amount.into();
        require!(amount_u128 > 0, "burn amount must be positive");
        require!(
            !fortyx_owner.is_empty()
                && fortyx_owner.len() <= 64
                && fortyx_owner.bytes().all(|b| b.is_ascii_alphanumeric()),
            "invalid FORTYX owner address"
        );
        require!(
            !self.burn_records.contains_key(&lock_id),
            "burn record already exists (replay)"
        );
        let burner = env::predecessor_account_id();
        let balance = self.balances.get(&burner).copied().unwrap_or(0);
        require!(balance >= amount_u128, "insufficient wFYX balance to burn");
        self.balances.insert(burner.clone(), balance - amount_u128);
        self.total_supply -= amount_u128;
        self.burn_records.insert(
            lock_id,
            BurnRecord {
                amount: amount_u128,
                burner,
                fortyx_owner,
            },
        );
    }

    pub fn get_burn_record(&self, lock_id: String) -> Option<BurnRecordView> {
        self.burn_records.get(&lock_id).map(|record| BurnRecordView {
            lock_id,
            amount: U128(record.amount),
            burner: record.burner.clone(),
            fortyx_owner: record.fortyx_owner.clone(),
        })
    }

    // -- NEP-141 fungible token ----------------------------------------------

    fn internal_balance(&self, account_id: &AccountId) -> u128 {
        self.balances.get(account_id).copied().unwrap_or(0)
    }

    fn internal_credit(&mut self, account_id: &AccountId, amount: u128) {
        let balance = self
            .internal_balance(account_id)
            .checked_add(amount)
            .unwrap_or_else(|| env::panic_str("balance overflow"));
        self.balances.insert(account_id.clone(), balance);
    }

    fn internal_debit(&mut self, account_id: &AccountId, amount: u128) {
        let balance = self.internal_balance(account_id);
        require!(balance >= amount, "insufficient wFYX balance");
        self.balances.insert(account_id.clone(), balance - amount);
    }

    #[payable]
    pub fn ft_transfer(&mut self, receiver_id: AccountId, amount: U128, memo: Option<String>) {
        let _ = memo;
        assert_one_yocto();
        let amount: u128 = amount.into();
        require!(amount > 0, "transfer amount must be positive");
        require!(
            self.storage_deposits.contains_key(&receiver_id),
            "receiver account is not registered for storage"
        );
        let sender = env::predecessor_account_id();
        require!(sender != receiver_id, "transfer to self is not allowed");
        self.internal_debit(&sender, amount);
        self.internal_credit(&receiver_id, amount);
    }

    #[payable]
    pub fn ft_transfer_call(
        &mut self,
        receiver_id: AccountId,
        amount: U128,
        memo: Option<String>,
        msg: String,
    ) -> PromiseOrValue<U128> {
        let _ = memo;
        assert_one_yocto();
        let amount: u128 = amount.into();
        require!(amount > 0, "transfer amount must be positive");
        require!(
            self.storage_deposits.contains_key(&receiver_id),
            "receiver account is not registered for storage"
        );
        let sender = env::predecessor_account_id();
        require!(sender != receiver_id, "transfer to self is not allowed");
        self.internal_debit(&sender, amount);
        self.internal_credit(&receiver_id, amount);
        let args = near_sdk::serde_json::json!({
            "sender_id": sender,
            "amount": U128(amount),
            "msg": msg,
        });
        PromiseOrValue::Promise(
            Promise::new(receiver_id.clone())
                .function_call(
                    "ft_on_transfer".to_string(),
                    near_sdk::serde_json::to_vec(&args)
                        .unwrap_or_else(|_| env::panic_str("failed to serialise ft_on_transfer args")),
                    NearToken::from_yoctonear(0),
                    GAS_FOR_FT_ON_TRANSFER,
                )
                .then(
                    Promise::new(env::current_account_id()).function_call(
                        "ft_resolve_transfer".to_string(),
                        near_sdk::serde_json::to_vec(&near_sdk::serde_json::json!({
                            "sender_id": sender,
                            "receiver_id": receiver_id,
                            "amount": U128(amount),
                        }))
                        .unwrap_or_else(|_| env::panic_str("failed to serialise resolve args")),
                        NearToken::from_yoctonear(0),
                        GAS_FOR_RESOLVE_TRANSFER,
                    ),
                ),
        )
    }

    #[private]
    pub fn ft_resolve_transfer(
        &mut self,
        sender_id: AccountId,
        receiver_id: AccountId,
        amount: U128,
    ) -> U128 {
        let amount: u128 = amount.into();
        require!(env::promise_results_count() == 1, "expected one promise result");
        let unused = match env::promise_result(0) {
            near_sdk::PromiseResult::Successful(value) => {
                let parsed: Result<U128, _> =
                    near_sdk::serde_json::from_slice::<U128>(&value);
                match parsed {
                    Ok(unused) => core::cmp::min(u128::from(unused), amount),
                    Err(_) => amount,
                }
            }
            _ => amount,
        };
        if unused > 0 {
            // Refund the unused part receiver -> sender.  The receiver's
            // balance may have moved on; clamp to what it still holds
            // (the standard near-contract-standards behaviour).
            let refund = core::cmp::min(self.internal_balance(&receiver_id), unused);
            if refund > 0 {
                self.internal_debit(&receiver_id, refund);
                self.internal_credit(&sender_id, refund);
            }
            U128(refund)
        } else {
            U128(0)
        }
    }

    pub fn ft_total_supply(&self) -> U128 {
        U128(self.total_supply)
    }

    pub fn ft_balance_of(&self, account_id: AccountId) -> U128 {
        U128(self.internal_balance(&account_id))
    }

    pub fn ft_metadata(&self) -> FtMetadata {
        FtMetadata {
            spec: "ft-1.0.0".to_string(),
            name: "Wrapped FYX".to_string(),
            symbol: "wFYX".to_string(),
            icon: None,
            reference: None,
            reference_hash: None,
            decimals: WFYX_DECIMALS,
        }
    }

    // -- NEP-145 storage management -------------------------------------------

    fn storage_min_deposit() -> u128 {
        ACCOUNT_STORAGE_BYTES * env::storage_byte_cost().as_yoctonear()
    }

    #[payable]
    pub fn storage_deposit(
        &mut self,
        account_id: Option<AccountId>,
    ) -> StorageBalanceView {
        let account = account_id.unwrap_or_else(|| env::predecessor_account_id());
        let attached = env::attached_deposit().as_yoctonear();
        let min = Self::storage_min_deposit();
        let mut total = self.storage_deposits.get(&account).copied().unwrap_or(0);
        if total == 0 {
            require!(attached >= min, "attached deposit below the storage minimum");
            total = attached;
        } else {
            total += attached;
        }
        self.storage_deposits.insert(account.clone(), total);
        // Refund anything above the locked minimum on repeat deposits is
        // NOT done here: the full deposit stays withdrawable via
        // storage_withdraw down to the minimum while registered.
        self.storage_view(&account, total, min)
    }

    pub fn storage_withdraw(&mut self, amount: Option<U128>) -> StorageBalanceView {
        let account = env::predecessor_account_id();
        let total = self
            .storage_deposits
            .get(&account)
            .copied()
            .unwrap_or_else(|| env::panic_str("account is not registered"));
        let min = Self::storage_min_deposit();
        let available = total.saturating_sub(min);
        let withdraw = amount.map(u128::from).unwrap_or(available);
        require!(withdraw <= available, "withdraw exceeds the available storage balance");
        require!(withdraw > 0, "nothing to withdraw");
        self.storage_deposits.insert(account.clone(), total - withdraw);
        Promise::new(account.clone()).transfer(NearToken::from_yoctonear(withdraw));
        self.storage_view(&account, total - withdraw, min)
    }

    pub fn storage_unregister(&mut self, force: Option<bool>) -> bool {
        let account = env::predecessor_account_id();
        let total = match self.storage_deposits.get(&account) {
            Some(total) => *total,
            None => return false,
        };
        let balance = self.internal_balance(&account);
        if balance > 0 {
            if force != Some(true) {
                return false;
            }
            // Forced unregister burns the remaining token balance.
            self.total_supply -= balance;
        }
        self.balances.remove(&account);
        self.storage_deposits.remove(&account);
        if total > 0 {
            Promise::new(account).transfer(NearToken::from_yoctonear(total));
        }
        true
    }

    pub fn storage_balance_of(&self, account_id: AccountId) -> Option<StorageBalanceView> {
        let min = Self::storage_min_deposit();
        self.storage_deposits
            .get(&account_id)
            .map(|total| self.storage_view(&account_id, *total, min))
    }

    pub fn storage_balance_bounds(&self) -> StorageBalanceBoundsView {
        let min = Self::storage_min_deposit();
        StorageBalanceBoundsView {
            min: U128(min),
            max: None,
        }
    }

    fn storage_view(&self, _account: &AccountId, total: u128, min: u128) -> StorageBalanceView {
        StorageBalanceView {
            total: U128(total),
            available: U128(total.saturating_sub(min)),
        }
    }
}

#[near(serializers = [json])]
pub struct FtMetadata {
    pub spec: String,
    pub name: String,
    pub symbol: String,
    pub icon: Option<String>,
    pub reference: Option<String>,
    pub reference_hash: Option<String>,
    pub decimals: u8,
}

#[near(serializers = [json])]
pub struct StorageBalanceView {
    pub total: U128,
    pub available: U128,
}

#[near(serializers = [json])]
pub struct StorageBalanceBoundsView {
    pub min: U128,
    pub max: Option<U128>,
}

fn assert_one_yocto() {
    require!(
        env::attached_deposit() == NearToken::from_yoctonear(1),
        "exactly one yoctoNEAR must be attached"
    );
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use near_sdk::test_utils::{accounts, get_logs, VMContextBuilder};
    use near_sdk::testing_env;

    const GENESIS: &str = "1111111111111111111111111111111111111111111111111111111111111111";
    const LOCK: &str = "2222222222222222222222222222222222222222222222222222222222222222";

    fn attester_key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn attestation(key: &SigningKey, message: &[u8]) -> Attestation {
        Attestation {
            public_key: hex_encode(key.verifying_key().as_bytes()),
            signature: hex_encode(&key.sign(message).to_bytes()),
        }
    }

    fn context(
        predecessor: AccountId,
        current: AccountId,
        deposit: u128,
    ) -> VMContextBuilder {
        let mut builder = VMContextBuilder::new();
        builder
            .predecessor_account_id(predecessor)
            .current_account_id(current)
            .attached_deposit(NearToken::from_yoctonear(deposit))
            .is_view(false);
        builder
    }

    fn setup() -> (WfyxBridge, Vec<SigningKey>) {
        let keys: Vec<SigningKey> = (1u8..=4).map(attester_key).collect();
        let pubs: Vec<String> = keys
            .iter()
            .map(|k| hex_encode(k.verifying_key().as_bytes()))
            .collect();
        testing_env!(context(accounts(0), accounts(0), 0).build());
        let contract = WfyxBridge::new(accounts(0), pubs, 3);
        (contract, keys)
    }

    fn register(contract: &mut WfyxBridge, who: AccountId) {
        let min = 125 * 10u128.pow(19);
        testing_env!(context(who.clone(), accounts(0), min).build());
        contract.storage_deposit(Some(who));
    }

    fn mint_message_for(contract_account: &AccountId, dest: &AccountId, amount: u64) -> Vec<u8> {
        let genesis = hex_decode_32(GENESIS, "genesis");
        let lock = hex_decode_32(LOCK, "lock");
        build_mint_message(&genesis, &lock, amount, dest, contract_account)
    }

    #[test]
    fn mint_message_layout_matches_python() {
        // Golden vector shared with fortress.near_bridge.mint_message:
        // domain || 0x01 || genesis(0x11*32) || lock(0x22*32) ||
        // amount=400 u64 LE || sha256("dest.testnet") ||
        // sha256("wfyx.testnet").
        use sha2::{Digest, Sha256};
        let dest: AccountId = "dest.testnet".parse().unwrap();
        let contract_id: AccountId = "wfyx.testnet".parse().unwrap();
        let msg = mint_message_for(&contract_id, &dest, 400);
        let mut expected = b"FORTRESS/BRIDGE-ATTEST-NEAR/V1".to_vec();
        expected.push(0x01);
        expected.extend_from_slice(&[0x11u8; 32]);
        expected.extend_from_slice(&[0x22u8; 32]);
        expected.extend_from_slice(&400u64.to_le_bytes());
        expected.extend_from_slice(&Sha256::digest(b"dest.testnet"));
        expected.extend_from_slice(&Sha256::digest(b"wfyx.testnet"));
        assert_eq!(msg, expected);
        assert_eq!(msg.len(), 30 + 1 + 32 + 32 + 8 + 32 + 32);
    }

    #[test]
    fn new_and_metadata() {
        let (contract, _keys) = setup();
        assert_eq!(contract.get_threshold(), 3);
        assert_eq!(contract.get_attesters().len(), 4);
        let meta = contract.ft_metadata();
        assert_eq!(meta.symbol, "wFYX");
        assert_eq!(meta.decimals, 0);
        assert_eq!(contract.ft_total_supply(), U128(0));
    }

    #[test]
    fn mint_requires_threshold_then_succeeds_once() {
        let (mut contract, keys) = setup();
        let dest = accounts(1);
        register(&mut contract, dest.clone());
        testing_env!(context(accounts(2), accounts(0), 0).build());
        let message = mint_message_for(&accounts(0), &dest, 400);
        let two: Vec<Attestation> = keys[..2].iter().map(|k| attestation(k, &message)).collect();
        let three: Vec<Attestation> =
            keys[..3].iter().map(|k| attestation(k, &message)).collect();
        // Below threshold: rejected.
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            contract.mint_wrapped(
                GENESIS.to_string(),
                LOCK.to_string(),
                U128(400),
                dest.clone(),
                two,
            )
        }));
        assert!(result.is_err());
        // Threshold reached: mints.
        contract.mint_wrapped(
            GENESIS.to_string(),
            LOCK.to_string(),
            U128(400),
            dest.clone(),
            three.clone(),
        );
        assert_eq!(contract.ft_balance_of(dest.clone()), U128(400));
        assert_eq!(contract.ft_total_supply(), U128(400));
        let record = contract.get_processed_lock(LOCK.to_string()).unwrap();
        assert_eq!(record.amount, U128(400));
        assert_eq!(record.dest, dest);
        // Replay: rejected.
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            contract.mint_wrapped(
                GENESIS.to_string(),
                LOCK.to_string(),
                U128(400),
                dest.clone(),
                three,
            )
        }));
        assert!(result.is_err());
    }

    #[test]
    fn mint_rejects_signatures_over_a_different_amount() {
        let (mut contract, keys) = setup();
        let dest = accounts(1);
        register(&mut contract, dest.clone());
        testing_env!(context(accounts(2), accounts(0), 0).build());
        let wrong = mint_message_for(&accounts(0), &dest, 401);
        let sigs: Vec<Attestation> =
            keys[..3].iter().map(|k| attestation(k, &wrong)).collect();
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            contract.mint_wrapped(
                GENESIS.to_string(),
                LOCK.to_string(),
                U128(400),
                dest.clone(),
                sigs,
            )
        }));
        assert!(result.is_err());
        assert_eq!(contract.ft_balance_of(dest), U128(0));
    }

    #[test]
    fn mint_rejects_unregistered_destination() {
        let (mut contract, keys) = setup();
        let dest = accounts(1);
        testing_env!(context(accounts(2), accounts(0), 0).build());
        let message = mint_message_for(&accounts(0), &dest, 400);
        let sigs: Vec<Attestation> =
            keys[..3].iter().map(|k| attestation(k, &message)).collect();
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            contract.mint_wrapped(GENESIS.to_string(), LOCK.to_string(), U128(400), dest, sigs)
        }));
        assert!(result.is_err());
    }

    #[test]
    fn burn_records_once_and_rejects_replay() {
        let (mut contract, keys) = setup();
        let dest = accounts(1);
        register(&mut contract, dest.clone());
        testing_env!(context(accounts(2), accounts(0), 0).build());
        let message = mint_message_for(&accounts(0), &dest, 400);
        let sigs: Vec<Attestation> =
            keys[..3].iter().map(|k| attestation(k, &message)).collect();
        contract.mint_wrapped(GENESIS.to_string(), LOCK.to_string(), U128(400), dest.clone(), sigs);
        // The holder burns.
        testing_env!(context(dest.clone(), accounts(0), 0).build());
        contract.burn_for_release(LOCK.to_string(), U128(400), "fort1abc".to_string());
        assert_eq!(contract.ft_balance_of(dest.clone()), U128(0));
        assert_eq!(contract.ft_total_supply(), U128(0));
        let record = contract.get_burn_record(LOCK.to_string()).unwrap();
        assert_eq!(record.amount, U128(400));
        assert_eq!(record.burner, dest);
        assert_eq!(record.fortyx_owner, "fort1abc");
        // Replay of the same lock id: rejected even with fresh funds.
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            contract.burn_for_release(LOCK.to_string(), U128(1), "fort1abc".to_string())
        }));
        assert!(result.is_err());
        let _ = get_logs();
    }

    #[test]
    fn ft_transfer_moves_balance_with_one_yocto() {
        let (mut contract, keys) = setup();
        let alice = accounts(1);
        let bob = accounts(2);
        register(&mut contract, alice.clone());
        register(&mut contract, bob.clone());
        testing_env!(context(accounts(3), accounts(0), 0).build());
        let message = mint_message_for(&accounts(0), &alice, 100);
        let sigs: Vec<Attestation> =
            keys[..3].iter().map(|k| attestation(k, &message)).collect();
        contract.mint_wrapped(GENESIS.to_string(), LOCK.to_string(), U128(100), alice.clone(), sigs);
        testing_env!(context(alice.clone(), accounts(0), 1).build());
        contract.ft_transfer(bob.clone(), U128(30), None);
        assert_eq!(contract.ft_balance_of(alice), U128(70));
        assert_eq!(contract.ft_balance_of(bob), U128(30));
    }
}
