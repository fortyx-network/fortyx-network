//! ABI coding for FortyXSepoliaGateway and the release-digest
//! construction, kept byte-identical to the Solidity implementation.

use crate::eth::{
    abi_address, abi_bytes32, abi_call, abi_u256, keccak256, Address,
};

pub fn locked_topic() -> [u8; 32] {
    keccak256(b"Locked(bytes32,address,uint256,bytes32)")
}

pub fn released_topic() -> [u8; 32] {
    keccak256(b"Released(bytes32,address,uint256)")
}

pub fn encode_lock(dest_fortyx: &[u8; 32]) -> Vec<u8> {
    abi_call("lock(bytes32)", &abi_bytes32(dest_fortyx))
}

pub fn encode_set_attesters(attesters: &[Address], threshold: u128) -> Vec<u8> {
    // setAttesters(address[],uint256): head = offset(0x40) || threshold,
    // tail = length || elements.
    let mut args = Vec::new();
    args.extend_from_slice(&abi_u256(64));
    args.extend_from_slice(&abi_u256(threshold));
    args.extend_from_slice(&abi_u256(attesters.len() as u128));
    for a in attesters {
        args.extend_from_slice(&abi_address(a));
    }
    abi_call("setAttesters(address[],uint256)", &args)
}

pub fn encode_release(lock_id: &[u8; 32], signatures: &[Vec<u8>]) -> Vec<u8> {
    // release(bytes32,bytes[]): head = lockId || offset(0x40),
    // tail = array encoding.
    let mut args = Vec::new();
    args.extend_from_slice(&abi_bytes32(lock_id));
    args.extend_from_slice(&abi_u256(64));
    args.extend_from_slice(&crate::eth::abi_bytes_array(signatures));
    abi_call("release(bytes32,bytes[])", &args)
}

pub fn encode_release_digest_call(
    lock_id: &[u8; 32],
    recipient: &Address,
    amount: u128,
) -> Vec<u8> {
    let mut args = Vec::new();
    args.extend_from_slice(&abi_bytes32(lock_id));
    args.extend_from_slice(&abi_address(recipient));
    args.extend_from_slice(&abi_u256(amount));
    abi_call("releaseDigest(bytes32,address,uint256)", &args)
}

pub fn encode_locks_call(lock_id: &[u8; 32]) -> Vec<u8> {
    abi_call("locks(bytes32)", &abi_bytes32(lock_id))
}

pub fn encode_threshold_call() -> Vec<u8> {
    abi_call("threshold()", &[])
}

/// The exact digest the gateway verifies for a release:
/// keccak256("\x19Ethereum Signed Message:\n32" ||
///           keccak256(abi.encode(chainId, gateway, lockId, recipient, amount)))
pub fn release_digest(
    chain_id: u64,
    gateway: &Address,
    lock_id: &[u8; 32],
    recipient: &Address,
    amount: u128,
) -> [u8; 32] {
    let mut inner_pre = Vec::new();
    inner_pre.extend_from_slice(&abi_u256(chain_id as u128));
    inner_pre.extend_from_slice(&abi_address(gateway));
    inner_pre.extend_from_slice(&abi_bytes32(lock_id));
    inner_pre.extend_from_slice(&abi_address(recipient));
    inner_pre.extend_from_slice(&abi_u256(amount));
    let inner = keccak256(&inner_pre);
    let mut outer_pre = Vec::new();
    outer_pre.extend_from_slice(b"\x19Ethereum Signed Message:\n32");
    outer_pre.extend_from_slice(&inner);
    keccak256(&outer_pre)
}

/// A parsed Locked event.
#[derive(Debug, Clone, PartialEq)]
pub struct LockedEvent {
    pub lock_id: [u8; 32],
    pub sender: Address,
    pub amount: u128,
    pub dest_fortyx: [u8; 32],
    pub block_number: u64,
    pub tx_hash: String,
}

pub fn parse_locked_log(log: &serde_json::Value) -> Result<LockedEvent, String> {
    let topics = log
        .get("topics")
        .and_then(|t| t.as_array())
        .ok_or("log missing topics")?;
    if topics.len() < 3 {
        return Err("Locked log has too few topics".into());
    }
    let topic_bytes = |i: usize| -> Result<[u8; 32], String> {
        let s = topics[i].as_str().ok_or("topic not a string")?;
        let raw = crate::eth::hex_decode(s)?;
        if raw.len() != 32 {
            return Err("topic not 32 bytes".into());
        }
        let mut out = [0u8; 32];
        out.copy_from_slice(&raw);
        Ok(out)
    };
    if topic_bytes(0)? != locked_topic() {
        return Err("not a Locked event".into());
    }
    let lock_id = topic_bytes(1)?;
    let sender_word = topic_bytes(2)?;
    let mut sender = [0u8; 20];
    sender.copy_from_slice(&sender_word[12..]);

    let data_hex = log
        .get("data")
        .and_then(|d| d.as_str())
        .ok_or("log missing data")?;
    let data = crate::eth::hex_decode(data_hex)?;
    if data.len() < 64 {
        return Err("Locked log data too short".into());
    }
    let amount = word_u128(&data[0..32])?;
    let mut dest = [0u8; 32];
    dest.copy_from_slice(&data[32..64]);

    let block_number = log
        .get("blockNumber")
        .map(|v| crate::rpc::parse_u64(v))
        .transpose()?
        .unwrap_or(0);
    let tx_hash = log
        .get("transactionHash")
        .and_then(|t| t.as_str())
        .unwrap_or("")
        .to_string();
    Ok(LockedEvent {
        lock_id,
        sender,
        amount,
        dest_fortyx: dest,
        block_number,
        tx_hash,
    })
}

pub fn word_u128(word: &[u8]) -> Result<u128, String> {
    if word.len() != 32 {
        return Err("word must be 32 bytes".into());
    }
    if word[..16].iter().any(|&b| b != 0) {
        return Err("value exceeds u128".into());
    }
    let mut b = [0u8; 16];
    b.copy_from_slice(&word[16..]);
    Ok(u128::from_be_bytes(b))
}

pub fn word_address(word: &[u8]) -> Result<Address, String> {
    if word.len() != 32 {
        return Err("word must be 32 bytes".into());
    }
    let mut a = [0u8; 20];
    a.copy_from_slice(&word[12..]);
    Ok(a)
}

pub fn word_bool(word: &[u8]) -> bool {
    word.len() == 32 && word[31] != 0
}
