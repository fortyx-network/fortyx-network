//! NEAR leg -- port of `fortress/near_bridge.py` (deterministic core:
//! account ids, cross-chain messages, Borsh serialisation of NEAR
//! transactions, signing and parsing).  The JSON-RPC client, the
//! coordinator and the mock RPC are not ported (see the port report).

use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};

use crate::base58::{b58decode, b58encode};
use crate::canonical::Json;
use crate::{check_amount, hex32, BridgeError, Result};

pub const DEST_CHAIN: &str = "near-testnet";
pub const NEAR_CLUSTER: &str = "testnet";

pub const DOMAIN_INTENT: &[u8] = b"FORTYX/NEAR-BRIDGE/INTENT/V1\0";

/// Attestation domain for the NEAR leg (30 bytes).
pub const ATTEST_DOMAIN: &[u8] = b"FORTRESS/BRIDGE-ATTEST-NEAR/V1";
pub const ACTION_MINT: u8 = 0x01;
pub const ACTION_RELEASE: u8 = 0x02;

pub const WFYX_DECIMALS: u32 = 0;
pub const MAX_ATTESTERS: usize = 16;
pub const STORAGE_BYTE_COST: u128 = 10_000_000_000_000_000_000; // 10**19
pub const ACCOUNT_STORAGE_BYTES: u128 = 125;
pub const MIN_STORAGE_DEPOSIT: u128 = ACCOUNT_STORAGE_BYTES * STORAGE_BYTE_COST;
pub const YOCTO_PER_NEAR: u128 = 1_000_000_000_000_000_000_000_000; // 10**24
pub const DEFAULT_GAS: u64 = 30_000_000_000_000; // 30 TGas
pub const MINT_GAS: u64 = 100_000_000_000_000; // 100 TGas

// ---------------------------------------------------------------------------
// Account ids and hashes
// ---------------------------------------------------------------------------

/// Port of `validate_account_id` (the nearcore AccountId grammar:
/// dot-separated labels of lowercase alphanumerics joined by single
/// '-'/'_' separators).  One deliberate deviation: CPython's `$`
/// anchor also matches before a trailing newline, so the Python
/// version accepts e.g. "ab\n"; this port rejects it (documented in
/// the port report).
pub fn validate_account_id(value: &str) -> Result<&str> {
    let len = value.chars().count();
    if !(2..=64).contains(&len) || !account_id_grammar(value) {
        return Err(BridgeError::new(format!(
            "invalid NEAR account id: {value:?}"
        )));
    }
    Ok(value)
}

fn account_id_grammar(value: &str) -> bool {
    // Each dot-separated label must match ([a-z0-9]+[-_])*[a-z0-9]+ :
    // alnum runs joined by exactly one separator, starting and ending
    // with an alphanumeric.
    if value.is_empty() {
        return false;
    }
    value.split('.').all(|label| {
        if label.is_empty() {
            return false;
        }
        let bytes = label.as_bytes();
        let alnum = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
        if !alnum(bytes[0]) || !alnum(bytes[bytes.len() - 1]) {
            return false;
        }
        let mut prev_sep = false;
        for &b in bytes {
            if alnum(b) {
                prev_sep = false;
            } else if b == b'-' || b == b'_' {
                if prev_sep {
                    return false;
                }
                prev_sep = true;
            } else {
                return false;
            }
        }
        true
    })
}

/// sha256 of the account id string -- how messages bind NEAR accounts.
pub fn account_hash(account_id: &str) -> Result<[u8; 32]> {
    validate_account_id(account_id)?;
    Ok(Sha256::digest(account_id.as_bytes()).into())
}

fn b58_pubkey(value: &str) -> Result<[u8; 32]> {
    let raw = b58decode(value)
        .map_err(|_| BridgeError::new("invalid base58 public key"))?;
    if raw.len() != 32 {
        return Err(BridgeError::new("NEAR public key must decode to 32 bytes"));
    }
    Ok(raw.try_into().unwrap())
}

fn b58_hash32(value: &str, name: &str) -> Result<[u8; 32]> {
    let raw = b58decode(value).map_err(|_| BridgeError::new(format!("invalid {name}")))?;
    if raw.len() != 32 {
        return Err(BridgeError::new(format!("invalid {name} length")));
    }
    Ok(raw.try_into().unwrap())
}

/// Used by the coordinator-side helpers in Python (`_b58_pubkey` /
/// `_b58_hash32`); kept for parity of the validation behaviour.
pub fn parse_b58_pubkey(value: &str) -> Result<[u8; 32]> {
    b58_pubkey(value)
}
pub fn parse_b58_hash32(value: &str, name: &str) -> Result<[u8; 32]> {
    b58_hash32(value, name)
}

// ---------------------------------------------------------------------------
// Cross-chain binary messages (must match the NEAR contract exactly)
// ---------------------------------------------------------------------------

/// Layout: ATTEST_DOMAIN || 0x01 || genesis(32) || lock_id(32) ||
/// amount(u64 LE) || sha256(dest_account) || sha256(contract_account).
pub fn mint_message(
    genesis_hash: &str,
    lock_id: &str,
    amount: u64,
    dest_account: &str,
    contract_account: &str,
) -> Result<Vec<u8>> {
    check_amount(amount, "mint amount")?;
    let mut out = Vec::with_capacity(ATTEST_DOMAIN.len() + 137);
    out.extend_from_slice(ATTEST_DOMAIN);
    out.push(ACTION_MINT);
    out.extend_from_slice(&hex32(genesis_hash, "genesis hash")?);
    out.extend_from_slice(&hex32(lock_id, "lock id")?);
    out.extend_from_slice(&amount.to_le_bytes());
    out.extend_from_slice(&account_hash(dest_account)?);
    out.extend_from_slice(&account_hash(contract_account)?);
    Ok(out)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MintMessage {
    pub genesis: String,
    pub lock_id: String,
    pub amount: u64,
    pub dest_hash: [u8; 32],
    pub contract_hash: [u8; 32],
}

pub fn parse_mint_message(message: &[u8]) -> Result<MintMessage> {
    let size = ATTEST_DOMAIN.len() + 1 + 32 + 32 + 8 + 32 + 32;
    if message.len() != size {
        return Err(BridgeError::new("malformed mint message"));
    }
    if !message.starts_with(ATTEST_DOMAIN) || message[ATTEST_DOMAIN.len()] != ACTION_MINT {
        return Err(BridgeError::new("mint message domain/action mismatch"));
    }
    let off = ATTEST_DOMAIN.len() + 1;
    Ok(MintMessage {
        genesis: crate::hex_encode(&message[off..off + 32]),
        lock_id: crate::hex_encode(&message[off + 32..off + 64]),
        amount: u64::from_le_bytes(message[off + 64..off + 72].try_into().unwrap()),
        dest_hash: message[off + 72..off + 104].try_into().unwrap(),
        contract_hash: message[off + 104..off + 136].try_into().unwrap(),
    })
}

/// Layout: ATTEST_DOMAIN || 0x02 || genesis(32) || lock_id(32) ||
/// amount(u64 LE) || burn_tx_hash(32) || owner_len(u8) || owner.
pub fn release_message(
    genesis_hash: &str,
    lock_id: &str,
    amount: u64,
    burn_tx_hash: &[u8; 32],
    fortyx_owner: &str,
) -> Result<Vec<u8>> {
    check_amount(amount, "release amount")?;
    let owner = fortyx_owner.as_bytes();
    if owner.is_empty() || owner.len() > 64 || !fortyx_owner.is_ascii() {
        return Err(BridgeError::new("invalid FORTYX owner address"));
    }
    let mut out = Vec::with_capacity(ATTEST_DOMAIN.len() + 1 + 72 + 32 + 1 + owner.len());
    out.extend_from_slice(ATTEST_DOMAIN);
    out.push(ACTION_RELEASE);
    out.extend_from_slice(&hex32(genesis_hash, "genesis hash")?);
    out.extend_from_slice(&hex32(lock_id, "lock id")?);
    out.extend_from_slice(&amount.to_le_bytes());
    out.extend_from_slice(burn_tx_hash);
    out.push(owner.len() as u8);
    out.extend_from_slice(owner);
    Ok(out)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseMessage {
    pub genesis: String,
    pub lock_id: String,
    pub amount: u64,
    pub burn_tx_hash: [u8; 32],
    pub owner: String,
}

pub fn parse_release_message(message: &[u8]) -> Result<ReleaseMessage> {
    let head = ATTEST_DOMAIN.len() + 1 + 32 + 32 + 8 + 32;
    if message.len() < head + 1 {
        return Err(BridgeError::new("malformed release message"));
    }
    if !message.starts_with(ATTEST_DOMAIN) || message[ATTEST_DOMAIN.len()] != ACTION_RELEASE {
        return Err(BridgeError::new("release message domain/action mismatch"));
    }
    let off = ATTEST_DOMAIN.len() + 1;
    let owner_len = message[head] as usize;
    if message.len() != head + 1 + owner_len {
        return Err(BridgeError::new("malformed release message length"));
    }
    let owner = std::str::from_utf8(&message[head + 1..])
        .map_err(|_| BridgeError::new("malformed release message owner"))?
        .to_string();
    Ok(ReleaseMessage {
        genesis: crate::hex_encode(&message[off..off + 32]),
        lock_id: crate::hex_encode(&message[off + 32..off + 64]),
        amount: u64::from_le_bytes(message[off + 64..off + 72].try_into().unwrap()),
        burn_tx_hash: message[off + 72..off + 104].try_into().unwrap(),
        owner,
    })
}

// ---------------------------------------------------------------------------
// Borsh serialisation (NEAR transaction V0 layout)
// ---------------------------------------------------------------------------

fn b_u32(n: u32) -> [u8; 4] {
    n.to_le_bytes()
}
fn b_u64(n: u64) -> [u8; 8] {
    n.to_le_bytes()
}
fn b_u128(n: u128) -> [u8; 16] {
    n.to_le_bytes()
}
fn b_str(value: &str) -> Vec<u8> {
    let raw = value.as_bytes();
    let mut out = Vec::with_capacity(4 + raw.len());
    out.extend_from_slice(&b_u32(raw.len() as u32));
    out.extend_from_slice(raw);
    out
}
fn b_bytes(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + raw.len());
    out.extend_from_slice(&b_u32(raw.len() as u32));
    out.extend_from_slice(raw);
    out
}
fn b_public_key(pubkey: &[u8; 32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(33);
    out.push(0); // KeyType ED25519
    out.extend_from_slice(pubkey);
    out
}

pub fn full_access_key_borsh(nonce: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(9);
    out.extend_from_slice(&b_u64(nonce));
    out.push(1); // FullAccess
    out
}

pub fn function_call_key_borsh(
    nonce: u64,
    allowance: Option<u128>,
    receiver_id: &str,
    method_names: &[&str],
) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&b_u64(nonce));
    out.push(0); // FunctionCall permission
    match allowance {
        None => out.push(0),
        Some(value) => {
            out.push(1);
            out.extend_from_slice(&b_u128(value));
        }
    }
    out.extend_from_slice(&b_str(receiver_id));
    out.extend_from_slice(&b_u32(method_names.len() as u32));
    for name in method_names {
        out.extend_from_slice(&b_str(name));
    }
    out
}

/// Mirror of the Python action tuples.  Note the Python *builder*
/// does not support Stake (tag 4) although the parser accepts it;
/// that asymmetry is preserved here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    CreateAccount,
    DeployContract(Vec<u8>),
    FunctionCall {
        method: String,
        args: Vec<u8>,
        gas: u64,
        deposit: u128,
    },
    Transfer(u128),
    Stake {
        stake: u128,
        public_key: [u8; 32],
    },
    AddKey {
        public_key: [u8; 32],
        /// Pre-serialised AccessKey borsh (the Python tuple carries
        /// the already-encoded access key as its third element).
        access_key_borsh: Vec<u8>,
    },
    DeleteKey([u8; 32]),
    DeleteAccount(String),
}

pub fn action_borsh(action: &Action) -> Result<Vec<u8>> {
    Ok(match action {
        Action::CreateAccount => vec![0],
        Action::DeployContract(code) => {
            let mut out = vec![1];
            out.extend_from_slice(&b_bytes(code));
            out
        }
        Action::FunctionCall {
            method,
            args,
            gas,
            deposit,
        } => {
            let mut out = vec![2];
            out.extend_from_slice(&b_str(method));
            out.extend_from_slice(&b_bytes(args));
            out.extend_from_slice(&b_u64(*gas));
            out.extend_from_slice(&b_u128(*deposit));
            out
        }
        Action::Transfer(deposit) => {
            let mut out = vec![3];
            out.extend_from_slice(&b_u128(*deposit));
            out
        }
        Action::Stake { .. } => {
            return Err(BridgeError::new("unsupported action kind 'stake'"));
        }
        Action::AddKey {
            public_key,
            access_key_borsh,
        } => {
            let mut out = vec![5];
            out.extend_from_slice(&b_public_key(public_key));
            out.extend_from_slice(access_key_borsh);
            out
        }
        Action::DeleteKey(public_key) => {
            let mut out = vec![6];
            out.extend_from_slice(&b_public_key(public_key));
            out
        }
        Action::DeleteAccount(beneficiary) => {
            let mut out = vec![7];
            out.extend_from_slice(&b_str(beneficiary));
            out
        }
    })
}

/// `function_call_action`: args are the canonical JSON of the args
/// object (CPython `json.dumps(..., sort_keys=True, separators)` --
/// the same encoding as `fortress/crypto.py::canonical`).
pub fn function_call_action(
    method: &str,
    args: &Json,
    gas: u64,
    deposit: u128,
) -> Action {
    Action::FunctionCall {
        method: method.to_string(),
        args: crate::canonical::canonical(args),
        gas,
        deposit,
    }
}

pub fn build_unsigned_transaction(
    signer_id: &str,
    signer_pubkey: &[u8; 32],
    nonce: u64,
    receiver_id: &str,
    block_hash: &[u8; 32],
    actions: &[Action],
) -> Result<Vec<u8>> {
    validate_account_id(signer_id)?;
    validate_account_id(receiver_id)?;
    let mut out = Vec::new();
    out.extend_from_slice(&b_str(signer_id));
    out.extend_from_slice(&b_public_key(signer_pubkey));
    out.extend_from_slice(&b_u64(nonce));
    out.extend_from_slice(&b_str(receiver_id));
    out.extend_from_slice(block_hash);
    out.extend_from_slice(&b_u32(actions.len() as u32));
    for action in actions {
        out.extend_from_slice(&action_borsh(action)?);
    }
    Ok(out)
}

/// Sign a transaction; returns (signed borsh, base58 tx hash).  The
/// signature is Ed25519 over sha256(borsh(unsigned transaction)),
/// which is also the transaction hash (near-primitives semantics).
/// The seed is caller-supplied; nothing is read from disk.
pub fn sign_transaction(
    seed: &[u8; 32],
    signer_id: &str,
    nonce: u64,
    receiver_id: &str,
    block_hash: &[u8; 32],
    actions: &[Action],
) -> Result<(Vec<u8>, String)> {
    let signing_key = SigningKey::from_bytes(seed);
    let pubkey = signing_key.verifying_key().to_bytes();
    let unsigned = build_unsigned_transaction(signer_id, &pubkey, nonce, receiver_id, block_hash, actions)?;
    let tx_hash: [u8; 32] = Sha256::digest(&unsigned).into();
    let signature = signing_key.sign(&tx_hash);
    let mut signed = unsigned;
    signed.push(0); // KeyType ED25519
    signed.extend_from_slice(&signature.to_bytes());
    Ok((signed, b58encode(&tx_hash)))
}

// ---------------------------------------------------------------------------
// Borsh parsing (mirror of the Python _Reader / parse_signed_transaction)
// ---------------------------------------------------------------------------

struct Reader<'a> {
    data: &'a [u8],
    off: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        if self.off + n > self.data.len() {
            return Err(BridgeError::new("truncated borsh data"));
        }
        let out = &self.data[self.off..self.off + n];
        self.off += n;
        Ok(out)
    }
    fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }
    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }
    fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }
    fn u128(&mut self) -> Result<u128> {
        Ok(u128::from_le_bytes(self.take(16)?.try_into().unwrap()))
    }
    fn string(&mut self) -> Result<String> {
        let len = self.u32()? as usize;
        let raw = self.take(len)?;
        String::from_utf8(raw.to_vec())
            .map_err(|_| BridgeError::new("invalid UTF-8 in borsh string"))
    }
    fn byte_vec(&mut self) -> Result<Vec<u8>> {
        let len = self.u32()? as usize;
        Ok(self.take(len)?.to_vec())
    }
    fn public_key(&mut self) -> Result<[u8; 32]> {
        if self.u8()? != 0 {
            return Err(BridgeError::new("only ED25519 keys are supported"));
        }
        Ok(self.take(32)?.try_into().unwrap())
    }
    fn done(&self) -> bool {
        self.off == self.data.len()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AccessKeyPermission {
    FullAccess,
    FunctionCall {
        allowance: Option<u128>,
        receiver_id: String,
        method_names: Vec<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccessKey {
    pub nonce: u64,
    pub permission: AccessKeyPermission,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParsedAction {
    CreateAccount,
    DeployContract {
        code: Vec<u8>,
        code_hash: String,
    },
    FunctionCall {
        method_name: String,
        args: Vec<u8>,
        gas: u64,
        deposit: u128,
    },
    Transfer {
        deposit: u128,
    },
    Stake {
        stake: u128,
        public_key: [u8; 32],
    },
    AddKey {
        public_key: [u8; 32],
        access_key: AccessKey,
    },
    DeleteKey {
        public_key: [u8; 32],
    },
    DeleteAccount {
        beneficiary_id: String,
    },
}

fn parse_action(reader: &mut Reader) -> Result<ParsedAction> {
    let tag = reader.u8()?;
    Ok(match tag {
        0 => ParsedAction::CreateAccount,
        1 => {
            let code = reader.byte_vec()?;
            let code_hash = crate::hex_encode(&Sha256::digest(&code));
            ParsedAction::DeployContract { code, code_hash }
        }
        2 => ParsedAction::FunctionCall {
            method_name: reader.string()?,
            args: reader.byte_vec()?,
            gas: reader.u64()?,
            deposit: reader.u128()?,
        },
        3 => ParsedAction::Transfer {
            deposit: reader.u128()?,
        },
        4 => ParsedAction::Stake {
            stake: reader.u128()?,
            public_key: reader.public_key()?,
        },
        5 => {
            let public_key = reader.public_key()?;
            let nonce = reader.u64()?;
            let permission = match reader.u8()? {
                1 => AccessKeyPermission::FullAccess,
                0 => {
                    let flag = reader.u8()?;
                    let allowance = if flag == 1 { Some(reader.u128()?) } else { None };
                    let receiver_id = reader.string()?;
                    let count = reader.u32()?;
                    let mut method_names = Vec::with_capacity(count as usize);
                    for _ in 0..count {
                        method_names.push(reader.string()?);
                    }
                    AccessKeyPermission::FunctionCall {
                        allowance,
                        receiver_id,
                        method_names,
                    }
                }
                _ => return Err(BridgeError::new("invalid access key permission tag")),
            };
            ParsedAction::AddKey {
                public_key,
                access_key: AccessKey { nonce, permission },
            }
        }
        6 => ParsedAction::DeleteKey {
            public_key: reader.public_key()?,
        },
        7 => ParsedAction::DeleteAccount {
            beneficiary_id: reader.string()?,
        },
        other => {
            return Err(BridgeError::new(format!(
                "unsupported action tag {other}"
            )))
        }
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedSignedTransaction {
    pub signer_id: String,
    pub public_key: [u8; 32],
    pub nonce: u64,
    pub receiver_id: String,
    pub block_hash: [u8; 32],
    pub actions: Vec<ParsedAction>,
    pub signature: [u8; 64],
    pub unsigned: Vec<u8>,
    pub tx_hash: [u8; 32],
}

/// Parse a borsh SignedTransaction (V0); also returns the unsigned
/// prefix bytes and the transaction hash (sha256 of the unsigned part).
pub fn parse_signed_transaction(data: &[u8]) -> Result<ParsedSignedTransaction> {
    if data.len() < 65 {
        return Err(BridgeError::new("malformed signed transaction"));
    }
    let (unsigned, sig_tail) = data.split_at(data.len() - 65);
    if sig_tail[0] != 0 {
        return Err(BridgeError::new("only ED25519 signatures are supported"));
    }
    let mut reader = Reader { data: unsigned, off: 0 };
    let signer_id = reader.string()?;
    let public_key = reader.public_key()?;
    let nonce = reader.u64()?;
    let receiver_id = reader.string()?;
    let block_hash: [u8; 32] = reader.take(32)?.try_into().unwrap();
    let count = reader.u32()?;
    let mut actions = Vec::with_capacity(count as usize);
    for _ in 0..count {
        actions.push(parse_action(&mut reader)?);
    }
    if !reader.done() {
        return Err(BridgeError::new("trailing bytes in transaction"));
    }
    Ok(ParsedSignedTransaction {
        signer_id,
        public_key,
        nonce,
        receiver_id,
        block_hash,
        actions,
        signature: sig_tail[1..].try_into().unwrap(),
        unsigned: unsigned.to_vec(),
        tx_hash: Sha256::digest(unsigned).into(),
    })
}


// ---------------------------------------------------------------------------
// Intents and attester sets (B layer)
// ---------------------------------------------------------------------------

use crate::canonical::canonical as canonical_bytes;
use crate::chain_state::ChainStateView;
use crate::wallet::{
    fortress_address, fortress_sign, fortress_verify, VerifyOutcome, Wallet, PQ_UNSUPPORTED,
};
use crate::{hex_decode, hex_encode, min_quorum, MAX_AMOUNT};

fn obj_get<'a>(value: &'a Json, key: &str) -> Option<&'a Json> {
    match value {
        Json::Object(pairs) => pairs.iter().find(|(k, _)| k == key).map(|(_, v)| v),
        _ => None,
    }
}

fn obj_exact_keys(value: &Json, keys: &[&str]) -> bool {
    match value {
        Json::Object(pairs) => {
            pairs.len() == keys.len()
                && keys
                    .iter()
                    .all(|k| pairs.iter().any(|(pk, _)| pk.as_str() == *k))
        }
        _ => false,
    }
}

fn as_str(value: Option<&Json>) -> Option<&str> {
    match value {
        Some(Json::Str(s)) => Some(s.as_str()),
        _ => None,
    }
}

/// `intent_payload` -- the signable NEAR bridge intent dict.
pub fn intent_payload(
    genesis_hash: &str,
    lock_id: &str,
    amount: u64,
    owner: &str,
    dest_account: &str,
    dest_contract: &str,
) -> Json {
    Json::Object(vec![
        ("dest_chain".into(), Json::from(DEST_CHAIN)),
        ("cluster".into(), Json::from(NEAR_CLUSTER)),
        ("genesis".into(), Json::from(genesis_hash)),
        ("lock_id".into(), Json::from(lock_id)),
        ("amount".into(), Json::from(amount)),
        ("owner".into(), Json::from(owner)),
        ("dest_account".into(), Json::from(dest_account)),
        ("dest_contract".into(), Json::from(dest_contract)),
    ])
}

/// `sign_intent`
pub fn sign_intent(
    wallet: &Wallet,
    genesis_hash: &str,
    lock_id: &str,
    amount: u64,
    dest_account: &str,
    dest_contract: &str,
) -> Result<Json> {
    let payload = intent_payload(
        genesis_hash,
        lock_id,
        amount,
        &wallet.address,
        dest_account,
        dest_contract,
    );
    let mut message = DOMAIN_INTENT.to_vec();
    message.extend_from_slice(&canonical_bytes(&payload));
    let signature = fortress_sign(&wallet.algorithm, &wallet.private_key, &message)?;
    let mut pairs = match payload {
        Json::Object(pairs) => pairs,
        _ => unreachable!(),
    };
    pairs.push((
        "auth".into(),
        Json::Object(vec![
            ("algorithm".into(), Json::from(wallet.algorithm.as_str())),
            ("public_key".into(), Json::from(wallet.public_key.as_str())),
            ("signature".into(), Json::from(signature)),
        ]),
    ));
    Ok(Json::Object(pairs))
}

/// `verify_intent` -- returns the verified payload dict.
pub fn verify_intent(intent: &Json) -> Result<Json> {
    if !matches!(intent, Json::Object(_)) {
        return Err(BridgeError::new("malformed bridge intent"));
    }
    let field = |key: &str| obj_get(intent, key).cloned().unwrap_or(Json::Null);
    let payload = Json::Object(vec![
        ("dest_chain".into(), field("dest_chain")),
        ("cluster".into(), field("cluster")),
        ("genesis".into(), field("genesis")),
        ("lock_id".into(), field("lock_id")),
        ("amount".into(), field("amount")),
        ("owner".into(), field("owner")),
        ("dest_account".into(), field("dest_account")),
        ("dest_contract".into(), field("dest_contract")),
    ]);
    if as_str(obj_get(&payload, "dest_chain")) != Some(DEST_CHAIN)
        || as_str(obj_get(&payload, "cluster")) != Some(NEAR_CLUSTER)
    {
        return Err(BridgeError::new("intent is not for NEAR testnet"));
    }
    match obj_get(&payload, "amount") {
        Some(Json::Int(a)) if *a > 0 && *a <= MAX_AMOUNT as i128 => {}
        _ => return Err(BridgeError::new("invalid intent amount")),
    }
    match as_str(obj_get(&payload, "genesis")) {
        Some(s) => {
            hex32(s, "genesis hash")?;
        }
        None => return Err(BridgeError::new("invalid genesis hash")),
    }
    match as_str(obj_get(&payload, "lock_id")) {
        Some(s) => {
            hex32(s, "lock id")?;
        }
        None => return Err(BridgeError::new("invalid lock id")),
    }
    validate_account_id(as_str(obj_get(&payload, "dest_account")).unwrap_or(""))?;
    validate_account_id(as_str(obj_get(&payload, "dest_contract")).unwrap_or(""))?;
    let auth = obj_get(intent, "auth").cloned().unwrap_or(Json::Null);
    if !obj_exact_keys(&auth, &["algorithm", "public_key", "signature"]) {
        return Err(BridgeError::new("malformed intent auth"));
    }
    let algorithm = as_str(obj_get(&auth, "algorithm")).unwrap_or("");
    let public_key = as_str(obj_get(&auth, "public_key")).unwrap_or("");
    let signature = as_str(obj_get(&auth, "signature")).unwrap_or("");
    let owner = as_str(obj_get(&payload, "owner")).unwrap_or("");
    if fortress_address(algorithm, public_key)? != owner {
        return Err(BridgeError::new("intent signer is not the stated owner"));
    }
    let mut message = DOMAIN_INTENT.to_vec();
    message.extend_from_slice(&canonical_bytes(&payload));
    match fortress_verify(algorithm, public_key, &message, signature) {
        VerifyOutcome::Valid => Ok(payload),
        VerifyOutcome::Invalid => Err(BridgeError::new("invalid intent signature")),
        VerifyOutcome::Unsupported => Err(BridgeError::new(PQ_UNSUPPORTED)),
    }
}

/// `NearAttesterSet` -- M-of-N attesters in two presentations:
/// native chain keys plus Ed25519 bridge keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NearAttesterSet {
    /// (algorithm, public_key hex) pairs.
    pub native: Vec<(String, String)>,
    /// Ed25519 bridge public keys.
    pub bridge: Vec<[u8; 32]>,
    pub threshold: usize,
}

impl NearAttesterSet {
    /// `NearAttesterSet.__init__` (members as JSON dicts with exactly
    /// the keys algorithm / public_key / bridge_public_key).
    pub fn new(members: &[Json]) -> Result<Self> {
        let mut native: Vec<(String, String)> = Vec::new();
        let mut bridge: Vec<[u8; 32]> = Vec::new();
        for member in members {
            if !obj_exact_keys(member, &["algorithm", "public_key", "bridge_public_key"]) {
                return Err(BridgeError::new("malformed attester member"));
            }
            let algorithm = as_str(obj_get(member, "algorithm"));
            let public_key = as_str(obj_get(member, "public_key"));
            let (algorithm, public_key) = match (algorithm, public_key) {
                (Some(a), Some(p)) => (a.to_string(), p.to_string()),
                _ => return Err(BridgeError::new("malformed attester member")),
            };
            let bridge_hex = as_str(obj_get(member, "bridge_public_key"));
            let bridge_key = match bridge_hex.and_then(|h| hex_decode(h).ok()) {
                Some(raw) => raw,
                None => return Err(BridgeError::new("invalid bridge public key")),
            };
            if bridge_key.len() != 32 {
                return Err(BridgeError::new(
                    "bridge keys must be Ed25519 (32 bytes)",
                ));
            }
            let bridge_key: [u8; 32] = bridge_key.try_into().unwrap();
            let key = (algorithm, public_key);
            if native.contains(&key) {
                return Err(BridgeError::new("duplicate attester"));
            }
            if bridge.contains(&bridge_key) {
                return Err(BridgeError::new("duplicate bridge key"));
            }
            native.push(key);
            bridge.push(bridge_key);
        }
        if native.is_empty() || native.len() > MAX_ATTESTERS {
            return Err(BridgeError::new("attester set size out of range"));
        }
        let threshold = min_quorum(native.len());
        Ok(NearAttesterSet {
            native,
            bridge,
            threshold,
        })
    }

    /// `NearAttesterSet.from_chain_state`; `bridge_keys` maps a
    /// validator's native public key hex to its Ed25519 bridge
    /// public key hex.
    pub fn from_chain_state(
        state: &ChainStateView,
        bridge_keys: Option<&[(String, String)]>,
    ) -> Result<Self> {
        if state.registry.is_empty() {
            return Err(BridgeError::new("chain state has no validator registry"));
        }
        let lookup = |public_key: &str| -> Option<&str> {
            bridge_keys.and_then(|pairs| {
                pairs
                    .iter()
                    .find(|(k, _)| k == public_key)
                    .map(|(_, v)| v.as_str())
            })
        };
        let mut members = Vec::with_capacity(state.registry.len());
        for (_, member) in &state.registry {
            let bridge_hex: String = if member.algorithm == crate::wallet::DEMO {
                let raw = hex_decode(&member.public_key)
                    .map_err(|_| BridgeError::new("invalid hexadecimal"))?;
                if raw.len() != 32 {
                    return Err(BridgeError::new(
                        "Ed25519 validator key is not 32 bytes",
                    ));
                }
                lookup(&member.public_key)
                    .map(str::to_string)
                    .unwrap_or_else(|| member.public_key.clone())
            } else {
                match lookup(&member.public_key) {
                    Some(v) => v.to_string(),
                    None => {
                        return Err(BridgeError::new(
                            "registry contains a PQ validator with no registered \
                             NEAR bridge key; supply bridge_keys explicitly",
                        ))
                    }
                }
            };
            members.push(Json::Object(vec![
                ("algorithm".into(), Json::from(member.algorithm.as_str())),
                ("public_key".into(), Json::from(member.public_key.as_str())),
                ("bridge_public_key".into(), Json::from(bridge_hex)),
            ]));
        }
        NearAttesterSet::new(&members)
    }

    /// `bridge_pubkeys_hex`
    pub fn bridge_pubkeys_hex(&self) -> Vec<String> {
        self.bridge.iter().map(|k| hex_encode(k)).collect()
    }
}

/// `attest_native` -- sign with the validator's native chain key.
pub fn attest_native(wallet: &Wallet, message: &[u8]) -> Result<Json> {
    let signature = fortress_sign(&wallet.algorithm, &wallet.private_key, message)?;
    Ok(Json::Object(vec![
        ("algorithm".into(), Json::from(wallet.algorithm.as_str())),
        ("public_key".into(), Json::from(wallet.public_key.as_str())),
        ("signature".into(), Json::from(signature)),
    ]))
}

/// `check_native_attestations` -- strict, returns the signer count.
pub fn check_native_attestations(
    attesters: &NearAttesterSet,
    message: &[u8],
    records: &Json,
) -> Result<usize> {
    let records = match records {
        Json::Array(items) if !items.is_empty() && items.len() <= attesters.native.len() => {
            items
        }
        _ => return Err(BridgeError::new("bad native attestation list")),
    };
    let mut seen: Vec<(String, String)> = Vec::new();
    for record in records {
        if !obj_exact_keys(record, &["algorithm", "public_key", "signature"]) {
            return Err(BridgeError::new("malformed native attestation"));
        }
        let member = (
            as_str(obj_get(record, "algorithm")).unwrap_or("").to_string(),
            as_str(obj_get(record, "public_key")).unwrap_or("").to_string(),
        );
        if !attesters.native.contains(&member) || seen.contains(&member) {
            return Err(BridgeError::new(
                "duplicate or unauthorized native attester",
            ));
        }
        let signature = as_str(obj_get(record, "signature")).unwrap_or("");
        match fortress_verify(&member.0, &member.1, message, signature) {
            VerifyOutcome::Valid => {}
            VerifyOutcome::Invalid => {
                return Err(BridgeError::new("invalid native attestation signature"))
            }
            VerifyOutcome::Unsupported => {
                return Err(BridgeError::new(PQ_UNSUPPORTED))
            }
        }
        seen.push(member);
    }
    if seen.len() < attesters.threshold {
        return Err(BridgeError::new(
            "native attestation threshold not reached",
        ));
    }
    Ok(seen.len())
}

/// `attest_bridge` -- sign with the Ed25519 bridge key.
pub fn attest_bridge(bridge_seed: &[u8], message: &[u8]) -> Result<Json> {
    if bridge_seed.len() != 32 {
        return Err(BridgeError::new("bridge seed must be 32 bytes"));
    }
    let seed: [u8; 32] = bridge_seed.try_into().unwrap();
    let public = crate::wallet::ed25519_public_from_seed(&seed);
    let signature = crate::wallet::ed25519_sign(&seed, message);
    Ok(Json::Object(vec![
        ("public_key".into(), Json::from(hex_encode(&public))),
        ("signature".into(), Json::from(hex_encode(&signature))),
    ]))
}

/// `check_bridge_attestations` -- strict, returns the signer count.
pub fn check_bridge_attestations(
    attesters: &NearAttesterSet,
    message: &[u8],
    records: &Json,
) -> Result<usize> {
    let records = match records {
        Json::Array(items) if !items.is_empty() && items.len() <= attesters.bridge.len() => {
            items
        }
        _ => return Err(BridgeError::new("bad bridge attestation list")),
    };
    let mut seen: Vec<[u8; 32]> = Vec::new();
    for record in records {
        if !obj_exact_keys(record, &["public_key", "signature"]) {
            return Err(BridgeError::new("malformed bridge attestation"));
        }
        let pub_hex = as_str(obj_get(record, "public_key"));
        let sig_hex = as_str(obj_get(record, "signature"));
        let (pub_raw, sig_raw) = match (
            pub_hex.and_then(|h| hex_decode(h).ok()),
            sig_hex.and_then(|h| hex_decode(h).ok()),
        ) {
            (Some(p), Some(s)) => (p, s),
            _ => return Err(BridgeError::new("malformed bridge attestation encoding")),
        };
        let pub_arr: [u8; 32] = match pub_raw.try_into() {
            Ok(a) => a,
            Err(_) => {
                return Err(BridgeError::new(
                    "duplicate or unauthorized bridge attester",
                ))
            }
        };
        if !attesters.bridge.contains(&pub_arr) || seen.contains(&pub_arr) {
            return Err(BridgeError::new(
                "duplicate or unauthorized bridge attester",
            ));
        }
        let sig_arr: [u8; 64] = match sig_raw.try_into() {
            Ok(a) => a,
            Err(_) => {
                return Err(BridgeError::new("invalid bridge attestation signature"))
            }
        };
        if !crate::wallet::ed25519_verify(&pub_arr, message, &sig_arr) {
            return Err(BridgeError::new("invalid bridge attestation signature"));
        }
        seen.push(pub_arr);
    }
    if seen.len() < attesters.threshold {
        return Err(BridgeError::new(
            "bridge attestation threshold not reached",
        ));
    }
    Ok(seen.len())
}
