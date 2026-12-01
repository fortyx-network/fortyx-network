//! In-memory revm compatibility experiment for disposable test balances.
use revm::{
    context::{result::ExecutionResult, TxEnv},
    database::InMemoryDB,
    primitives::{hardfork::SpecId, hex, keccak256, Address, Bytes, TxKind, U256},
    state::AccountInfo,
    Context, ExecuteCommitEvm, MainBuilder, MainContext,
};
use serde_json::{json, Value};

const CHAIN_ID: u64 = 913702;
const SENDER: Address = Address::new([0x11; 20]);
const RECEIVER: Address = Address::new([0x22; 20]);

fn transaction(kind: TxKind, data: Bytes, nonce: u64, chain_id: u64) -> TxEnv {
    TxEnv::builder()
        .caller(SENDER)
        .kind(kind)
        .data(data)
        .nonce(nonce)
        .chain_id(Some(chain_id))
        .gas_limit(1_000_000)
        .gas_price(3)
        .gas_priority_fee(Some(1))
        .build()
        .expect("static EIP-1559 fixture")
}

fn calldata(signature: &str, address: Address, quantity: Option<u64>) -> Bytes {
    let mut bytes = keccak256(signature)[..4].to_vec();
    bytes.extend_from_slice(&[0; 12]);
    bytes.extend_from_slice(address.as_slice());
    if let Some(quantity) = quantity {
        bytes.extend_from_slice(&U256::from(quantity).to_be_bytes::<32>());
    }
    bytes.into()
}

fn lab() -> Result<Value, String> {
    let mut db = InMemoryDB::default();
    db.insert_account_info(
        SENDER,
        AccountInfo {
            balance: U256::from(100_000_000),
            ..Default::default()
        },
    );
    let mut evm = Context::mainnet()
        .modify_cfg_chained(|cfg| {
            cfg.set_spec_and_mainnet_gas_params(SpecId::CANCUN);
            cfg.chain_id = CHAIN_ID;
        })
        .modify_block_chained(|block| block.basefee = 1)
        .with_db(db)
        .build_mainnet();
    let code = hex::decode(include_str!("../fixtures/LabToken.hex").trim())
        .map_err(|err| err.to_string())?;
    let mut run = |kind, data, nonce, chain| {
        evm.transact_commit(transaction(kind, data, nonce, chain))
            .map_err(|err| format!("{err:?}"))
    };

    let deployment = run(TxKind::Create, code.into(), 0, CHAIN_ID)?;
    let address = deployment
        .created_address()
        .ok_or("token creation failed")?;
    let transfer_data = calldata("transfer(address,uint256)", RECEIVER, Some(25));
    let kind = TxKind::Call(address);
    if run(kind, transfer_data.clone(), 1, CHAIN_ID + 1).is_ok() {
        return Err("wrong chain ID was accepted".into());
    }
    let transfer = run(kind, transfer_data.clone(), 1, CHAIN_ID)?;
    if !transfer.is_success() || transfer.logs().len() != 1 {
        return Err("token transfer or event emission failed".into());
    }
    let log = &transfer.logs()[0];
    let padded_address =
        |address: Address| U256::from_be_slice(address.as_slice()).to_be_bytes::<32>();
    if log.address != address
        || log
            .data
            .topics()
            .iter()
            .map(|topic| topic.0)
            .collect::<Vec<_>>()
            != [
                keccak256("Transfer(address,address,uint256)").0,
                padded_address(SENDER),
                padded_address(RECEIVER),
            ]
        || log.data.data.as_ref() != U256::from(25).to_be_bytes::<32>()
    {
        return Err("token Transfer log did not match".into());
    }
    if run(kind, transfer_data, 1, CHAIN_ID).is_ok() {
        return Err("replayed nonce was accepted".into());
    }
    let overdraft = calldata("transfer(address,uint256)", RECEIVER, Some(101));
    let reverted = run(kind, overdraft, 2, CHAIN_ID)?;
    if !matches!(reverted, ExecutionResult::Revert { .. }) || !reverted.logs().is_empty() {
        return Err("overdraft did not revert cleanly".into());
    }
    for (nonce, account, expected) in [(3, SENDER, 75), (4, RECEIVER, 25)] {
        let balance = run(
            kind,
            calldata("balanceOf(address)", account, None),
            nonce,
            CHAIN_ID,
        )?;
        if !balance.is_success()
            || balance
                .output()
                .is_none_or(|bytes| bytes.as_ref() != U256::from(expected).to_be_bytes::<32>())
        {
            return Err("unexpected token balance after transfer and revert".into());
        }
    }
    Ok(json!({
        "engine": "revm",
        "hardfork": "Cancun",
        "chain_id": CHAIN_ID,
        "contract": address.to_string(),
        "deployment_gas": deployment.tx_gas_used(),
        "transfer_gas": transfer.tx_gas_used(),
        "transfer_logs": transfer.logs().len(),
        "sender_tokens": 75,
        "receiver_tokens": 25,
        "wrong_chain_id_rejected": true,
        "replayed_nonce_rejected": true,
        "overdraft_reverted": true,
        "consensus_integrated": false,
    }))
}

fn main() -> Result<(), String> {
    println!("{}", lab()?);
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn solidity_token_executes_and_replays_deterministically() {
        let outcome = super::lab().unwrap();
        assert_eq!(outcome, super::lab().unwrap());
    }
}
