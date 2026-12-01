//! Atomic contract execution — the composition of
//! `fortress/forte_runtime.py::execute_atomic_call` (Python backend, the
//! reference) on top of the `fortress-engine` crate's full VM.
//!
//! Only invoked contract records are converted to the engine representation.
//! The node applies their storage writes after successful execution.

use crate::forte::{self, MAX_GAS};
use crate::json::Json;
use crate::Reject;
use std::collections::{BTreeMap, BTreeSet};

/// `forte_runtime.execute_atomic_call` (Python backend semantics).
/// Returns (new_contracts_registry, gas_used, return_value, events).
/// `resource_sends_enabled` is the consensus gate (genesis flag
/// `forte_resources`): when false, SEND_RESOURCE faults in the engine as
/// an unsupported opcode — the pre-Stage-4 behaviour.
pub fn execute_atomic_call(
    contracts: &Json,
    address: &str,
    function: &str,
    args: &Json,
    caller: &str,
    block_height: i128,
    gas_limit: &Json,
    resource_sends_enabled: bool,
) -> Result<(Json, i128, Json, Vec<Json>), Reject> {
    let (writes, gas_used, return_value, events) = execute_call_writes(
        contracts,
        address,
        function,
        args,
        caller,
        block_height,
        gas_limit,
        resource_sends_enabled,
    )?;
    let mut merged = contracts.clone();
    apply_writes(&mut merged, writes);
    Ok((merged, gas_used, return_value, events))
}

pub(crate) type StorageWrites = BTreeMap<String, Json>;

pub(crate) fn apply_writes(contracts: &mut Json, writes: StorageWrites) {
    for (address, storage) in writes {
        if let Some(record) = contracts.get_mut(&address).and_then(Json::as_map_mut) {
            record.insert("storage".into(), storage);
        }
    }
}

pub(crate) fn validate_asset_policy(policy: &Json, program: &Json, address: &str) -> Result<(), Reject> {
    let invalid = || Reject::new("invalid deployed asset policy");
    let sources = policy.get("accept_from").and_then(Json::as_list).ok_or_else(invalid)?;
    let resource_fields = program.get("state").and_then(Json::as_map).ok_or_else(invalid)?;
    if !policy.key_set_eq(&["asset", "accept_from"])
        || !policy.get("asset").is_some_and(forte::identifier)
        || sources.len() > 32
        || !resource_fields.values().any(|field| field.get("type").and_then(Json::as_str) == Some("resource"))
    {
        return Err(invalid());
    }
    let mut unique = BTreeSet::new();
    for source in sources {
        if !forte::typed(source, "address") || source.as_str() == Some(address)
            || !unique.insert(source.as_str().unwrap())
        {
            return Err(invalid());
        }
    }
    Ok(())
}

pub(crate) fn execute_call_writes(
    contracts: &Json,
    address: &str,
    function: &str,
    args: &Json,
    caller: &str,
    block_height: i128,
    gas_limit: &Json,
    resource_sends_enabled: bool,
) -> Result<(StorageWrites, i128, Json, Vec<Json>), Reject> {
    let registry = contracts
        .as_map()
        .ok_or_else(|| Reject::new("invalid contract registry/target"))?;
    if !forte::typed(&Json::Str(address.to_string()), "address") {
        return Err(Reject::new("invalid contract registry/target"));
    }
    let gas = gas_limit
        .as_int()
        .filter(|g| *g >= 1 && *g <= MAX_GAS)
        .ok_or_else(|| Reject::new("invalid aggregate gas budget"))?;
    // Preserve validation of the complete registry, including offline callers
    // that may supply records which never passed on-chain deployment.
    for record in registry.values() {
        let program = record
            .get("program")
            .ok_or_else(|| Reject::new("invalid contract registry/target"))?;
        forte::verify_program(program)
            .map_err(|e| Reject::new(format!("invalid program: {}", e.0)))?;
    }
    let load = |target: &str| {
        let record = registry
            .get(target)
            .ok_or_else(|| "cross-contract target not found".to_owned())?;
        let mut fields = serde_json::Map::new();
        for (name, default) in [
            ("program", Json::Null),
            ("storage", Json::obj()),
            ("owner", Json::Null),
        ] {
            fields.insert(name.into(), record.get(name).unwrap_or(&default).to_serde()?);
        }
        Ok(serde_json::Value::Object(fields))
    };
    let mut request = BTreeMap::new();
    request.insert("address".into(), Json::Str(address.to_string()));
    request.insert("function".into(), Json::Str(function.to_string()));
    request.insert("args".into(), args.clone());
    request.insert("caller".into(), Json::Str(caller.to_string()));
    request.insert("block_height".into(), Json::Int(block_height));
    request.insert("gas_limit".into(), Json::Int(gas));
    let request_serde = Json::Object(request)
        .to_serde()
        .map_err(Reject::new)?;
    let load_policy = |address: &str| {
        registry.get(address)
            .and_then(|record| record.get("asset_policy"))
            .ok_or_else(|| "no authenticated asset policy".to_owned())?
            .to_serde()
    };
    let result = fortress_engine::full_vm::execute_with_settlement(
        &request_serde,
        &load,
        &load_policy,
        resource_sends_enabled,
    )
    .map_err(Reject::new)?;
    let result = Json::from_serde(&result)
        .map_err(Reject::new)?;
    let mut result = result;
    let writes = match result.as_map_mut().and_then(|fields| fields.remove("writes")) {
        Some(Json::Object(writes)) => writes,
        _ => return Err(Reject::new("FORTE call reverted: malformed engine result")),
    };
    let gas_used = result
        .get("gas_used")
        .and_then(|g| g.as_int())
        .ok_or_else(|| Reject::new("FORTE call reverted: malformed engine result"))?;
    let return_value = result
        .get("return_value")
        .cloned()
        .unwrap_or(Json::Null);
    let events = result
        .get("events")
        .and_then(|e| e.as_list())
        .cloned()
        .unwrap_or_default();
    Ok((writes, gas_used, return_value, events))
}
