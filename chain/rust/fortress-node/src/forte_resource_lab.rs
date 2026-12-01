use crate::{core, get_str, sjson, Coordinator, Json, Reject, Timings};
use fortress_core::{forte, json::digest};
use std::path::Path;

fn check(ok: bool, why: &str) -> Result<(), Reject> {
    if ok { Ok(()) } else { Err(Reject::new(why)) }
}

pub fn addresses(home: &Path) -> Result<Json, Reject> {
    let coord = Coordinator::open(home)?;
    let owner = get_str(&coord.faucet, "address").ok_or_else(|| Reject::new("missing test faucet"))?;
    Json::from_serde(&serde_json::json!({
        "sender": forte::derived_address(owner, 2)?,
        "receiver": forte::derived_address(owner, 1)?,
        "owner": owner,
    })).map_err(Reject::new)
}

pub fn run(home: &Path, fixture: &Path) -> Result<Json, Reject> {
    let mut coord = Coordinator::open(home)?;
    let chain = coord.verified_chain()?;
    check(
        get_str(chain.get("genesis").unwrap_or(&Json::Null), "chain_id") == Some(core::CHAIN_ID)
            && core::CHAIN_ID == "fortyx-forte-resource-isolated-v1"
            && chain.get("blocks").and_then(Json::as_list).is_some_and(Vec::is_empty)
            && coord.ports.len() == 4,
        "resource lab requires a new four-validator isolated genesis",
    )?;
    let faucet = coord.faucet.clone();
    let owner = get_str(&faucet, "address").ok_or_else(|| Reject::new("missing test faucet"))?;
    let receiver = forte::derived_address(owner, 1)?;
    let sender = forte::derived_address(owner, 2)?;
    let programs = sjson::load_file(fixture)?;
    let from_json = |value: serde_json::Value| Json::from_serde(&value).map_err(Reject::new);
    let sign = |recipient: &str, nonce, kind, policy| {
        core::create_signed_tx(&faucet, recipient, 0, nonce, kind, policy, None, None)
    };
    let deploy = |key: &str, nonce, sources: Vec<&str>| -> Result<Json, Reject> {
        let program = programs.get(key).ok_or_else(|| Reject::new("missing test program"))?;
        sign(owner, nonce, "deploy_contract", from_json(serde_json::json!({
            "program": program.to_serde().map_err(Reject::new)?,
            "asset_policy": {"asset": "Gold", "accept_from": sources}
        }))?)
    };
    // Deployment order allowlists the precomputed address of the later sender.
    let operations = [deploy("receiver", 1, vec![&sender])?, deploy("sender", 2, vec![])?];
    let mut timings = Timings::default();
    let receipt = coord.finalize_bft(&operations, &mut timings, None, None)?;
    check(receipt.get("quorum_committed") == Some(&Json::Bool(true)), "FORTE deployment did not reach quorum")?;
    let call = |function: &str, amount: u64| -> Result<Json, Reject> {
        sign(&sender, 3, "call_contract", from_json(serde_json::json!({
            "function": function, "args": {"amount": amount}, "gas_limit": 200
        }))?)
    };
    let deployed = coord.verified_chain()?;
    let root = digest(deployed.get("state").ok_or_else(|| Reject::new("missing deployment state"))?);
    let injected = sign(&sender, 3, "call_contract", from_json(serde_json::json!({
        "function": "pay", "args": {"amount": 3}, "gas_limit": 200,
        "asset_policy": {"asset": "Forged", "accept_from": []}
    }))?)?;
    for (signed, reason) in [
        (call("fail_after", 3)?, "require failed"),
        (call("pay", 9)?, "invariant failed"),
        (injected, "invalid FORTE call payload"),
    ] {
        let error = coord.finalize_bft(&[signed], &mut timings, None, None)
            .err().ok_or_else(|| Reject::new("invalid resource call reached quorum"))?;
        check(error.0.contains(reason), &error.0)?;
        let rejected = coord.verified_chain()?;
        check(
            rejected.get("blocks") == deployed.get("blocks")
                && rejected.get("state").map(digest).as_deref() == Some(root.as_str()),
            "resource rollback changed verified state",
        )?;
    }
    let receipt = coord.finalize_bft(&[call("pay", 3)?], &mut timings, None, None)?;
    check(receipt.get("quorum_committed") == Some(&Json::Bool(true)), "resource transfer did not reach quorum")?;
    let chain = coord.verified_chain()?;
    let state = chain.get("state").ok_or_else(|| Reject::new("missing final state"))?;
    let contracts = state.get("contracts").ok_or_else(|| Reject::new("missing contracts"))?;
    let (source, target) = (
        contracts.get(&sender).ok_or_else(|| Reject::new("missing sender"))?,
        contracts.get(&receiver).ok_or_else(|| Reject::new("missing receiver"))?,
    );
    for (record, balance) in [(source, 7), (target, 3)] {
        check(record.get("storage").and_then(|s| s.get("vault")) == Some(&Json::Int(balance)),
            "unexpected committed vault balance")?;
    }
    let last_call = source.get("last_call").ok_or_else(|| Reject::new("missing committed call result"))?;
    check(last_call.get("return_value") == Some(&Json::Int(7))
        && last_call.get("gas_used").and_then(Json::as_int).is_some_and(|gas| (1..=200).contains(&gas))
        && last_call.get("events").and_then(Json::as_list).is_some_and(|events| events.len() == 1),
        "unexpected gas, return value or events")?;
    from_json(serde_json::json!({
        "sender": sender, "receiver": receiver, "sender_balance": 7, "receiver_balance": 3,
        "gas_used": last_call.get("gas_used").and_then(Json::as_int).map(|gas| gas as u64),
        "return_value": last_call.get("return_value").unwrap().to_serde().map_err(Reject::new)?,
        "events": last_call.get("events").unwrap().to_serde().map_err(Reject::new)?,
        "rollback_cases": 3, "state_digest": digest(state),
    }))
}
