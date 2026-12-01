//! Policy validation and the FORTE policy VM — ports of
//! `fortress/core.py::validate_policy` / `validate_agent`,
//! `fortress/vm.py` (compile_policy / execute_policy) and
//! `fortress/forte_expr.py::verify_require_code`.

use crate::capability::AgentCallScope;
use crate::crypto::address;
use crate::forte::{is_address, U64_MAX};
use crate::json::Json;
use crate::Reject;
use std::collections::BTreeSet;

pub const MAX_AMOUNT: i128 = (1i128 << 63) - 1;

/// `core._int` (zero=True unless stated).
pub fn check_int(value: &Json, name: &str, zero: bool) -> Result<i128, Reject> {
    let v = value
        .as_int()
        .ok_or_else(|| Reject::new(format!("invalid {name}")))?;
    if v < if zero { 0 } else { 1 } || v > MAX_AMOUNT {
        return Err(Reject::new(format!("invalid {name}")));
    }
    Ok(v)
}

/// `core.validate_policy`.
pub fn validate_policy(policy: &Json) -> Result<(), Reject> {
    let err = |msg: &str| Reject::new(msg.to_string());
    let map = policy
        .as_map()
        .ok_or_else(|| err("unrecognized FORTE policy fields"))?;
    let required = ["max_transfer", "allow_recipients"];
    let optional = [
        "cooldown_blocks",
        "guardians",
        "guardian_threshold",
        "require_version",
        "require_code",
    ];
    if !required.iter().all(|k| map.contains_key(*k))
        || !map
            .keys()
            .all(|k| required.contains(&k.as_str()) || optional.contains(&k.as_str()))
    {
        return Err(err("unrecognized FORTE policy fields"));
    }
    if map.contains_key("require_version") != map.contains_key("require_code") {
        return Err(err("FORTE custom requirements need matching version and code"));
    }
    if let Some(code) = map.get("require_code") {
        if map["require_version"].as_int() != Some(1) {
            return Err(err("FORTE script version unsupported"));
        }
        verify_require_code(code)
            .map_err(|e| Reject::new(format!("invalid FORTE bytecode: {}", e.0)))?;
    }
    if map.contains_key("guardian_threshold") != map.contains_key("guardians") {
        return Err(err("guardian_threshold and guardians must be configured together"));
    }
    if let Some(guardians) = map.get("guardians") {
        let list = guardians
            .as_list()
            .ok_or_else(|| err("invalid guardian count"))?;
        if list.is_empty() || list.len() > 5 {
            return Err(err("invalid guardian count"));
        }
        let threshold = check_int(&map["guardian_threshold"], "guardian threshold", false)?;
        if threshold > list.len() as i128 {
            return Err(err("guardian threshold exceeds count"));
        }
        let mut ids = BTreeSet::new();
        for g in list {
            let entry = g.as_map().ok_or_else(|| err("invalid guardian identity"))?;
            if entry.len() != 2
                || !entry.contains_key("algorithm")
                || !entry.contains_key("public_key")
            {
                return Err(err("invalid guardian identity"));
            }
            let alg = entry["algorithm"].as_str().unwrap_or("");
            let pk = entry["public_key"].as_str().unwrap_or("");
            address(alg, pk).map_err(|_| err("invalid guardian key"))?;
            if !ids.insert((alg.to_string(), pk.to_string())) {
                return Err(err("duplicate guardians"));
            }
        }
    }
    if let Some(cooldown) = map.get("cooldown_blocks") {
        check_int(cooldown, "cooldown_blocks", true)?;
        if cooldown.as_int().unwrap_or(0) > 1_000_000 {
            return Err(err("cooldown too large"));
        }
    }
    check_int(&map["max_transfer"], "max_transfer", true)?;
    let allowed = map["allow_recipients"]
        .as_list()
        .ok_or_else(|| err("bad recipient allowlist"))?;
    if allowed.len() > 32 {
        return Err(err("bad recipient allowlist"));
    }
    let mut seen = BTreeSet::new();
    for a in allowed {
        // Python: len(set(map(str, allowed))) — str() of a JSON value; for
        // the duplicate check only string values can also pass the address
        // check below, and non-strings fail there, so tracking the string
        // form of scalars is sufficient for identical outcomes.
        seen.insert(match a {
            Json::Str(s) => s.clone(),
            other => format!("{other:?}"),
        });
    }
    if seen.len() != allowed.len() {
        return Err(err("bad recipient allowlist"));
    }
    if allowed
        .iter()
        .any(|a| !matches!(a, Json::Str(s) if is_address(s)))
    {
        return Err(err("bad recipient address"));
    }
    Ok(())
}

/// `core.validate_agent`.
pub fn validate_agent(agent: &Json, block_height: i128) -> Result<(), Reject> {
    let err = |msg: &str| Reject::new(msg.to_string());
    let map = agent
        .as_map()
        .ok_or_else(|| err("invalid AI agent delegation schema"))?;
    let required = [
        "algorithm",
        "public_key",
        "max_transfer",
        "expires_height",
        "allow_recipients",
    ];
    let optional = ["max_total", "allowed_calls", "max_calls", "max_call_gas"];
    if !required.iter().all(|k| map.contains_key(*k))
        || !map
            .keys()
            .all(|k| required.contains(&k.as_str()) || optional.contains(&k.as_str()))
    {
        return Err(err("invalid AI agent delegation schema"));
    }
    if let Some(max_total) = map.get("max_total") {
        check_int(max_total, "agent max_total", false)?;
    }
    let alg = map["algorithm"].as_str().unwrap_or("");
    let pk = map["public_key"].as_str().unwrap_or("");
    address(alg, pk).map_err(|_| err("invalid AI agent public key"))?;
    check_int(&map["max_transfer"], "agent max_transfer", false)?;
    check_int(&map["expires_height"], "agent expires_height", false)?;
    if map["expires_height"].as_int().unwrap_or(0) < block_height {
        return Err(err("AI agent authorization already expired"));
    }
    let mut pseudo = std::collections::BTreeMap::new();
    pseudo.insert("max_transfer".into(), map["max_transfer"].clone());
    pseudo.insert("allow_recipients".into(), map["allow_recipients"].clone());
    validate_policy(&Json::Object(pseudo))?;
    AgentCallScope::from_grant(agent)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// forte_expr.verify_require_code
// ---------------------------------------------------------------------------

const FIELD_TYPES: &[(&str, &str)] = &[
    ("amount", "u64"),
    ("block_height", "u64"),
    ("sender_balance", "u64"),
    ("fee", "u64"),
    ("recipient", "address"),
    ("cooldown_ok", "bool"),
];

fn field_type(name: &str) -> Option<&'static str> {
    FIELD_TYPES.iter().find(|(k, _)| *k == name).map(|(_, t)| *t)
}

/// `forte_expr.verify_require_code`.
pub fn verify_require_code(code: &Json) -> Result<(), Reject> {
    let err = |msg: &str| Reject::new(msg.to_string());
    let items = code
        .as_list()
        .ok_or_else(|| err("FORTE bytecode length invalid"))?;
    if items.len() < 2 || items.len() > 128 {
        return Err(err("FORTE bytecode length invalid"));
    }
    let mut stack: Vec<&str> = Vec::new();
    let mut requires = 0usize;
    for inst in items {
        let parts = inst
            .as_list()
            .filter(|p| !p.is_empty())
            .ok_or_else(|| err("FORTE bytecode instruction malformed"))?;
        let op = parts[0]
            .as_str()
            .ok_or_else(|| err("FORTE bytecode instruction malformed"))?;
        match op {
            "LOAD" if parts.len() == 2 => {
                let name = parts[1].as_str().ok_or_else(|| err("FORTE bytecode instruction malformed"))?;
                stack.push(field_type(name).ok_or_else(|| err("FORTE bytecode instruction malformed"))?);
            }
            "PUSH_UINT" if parts.len() == 2 => {
                let v = parts[1]
                    .as_int()
                    .ok_or_else(|| err("FORTE bytecode instruction malformed"))?;
                if !(0..=U64_MAX).contains(&v) {
                    return Err(err("FORTE bytecode instruction malformed"));
                }
                stack.push("u64");
            }
            "PUSH_BOOL" if parts.len() == 2 => {
                if !matches!(parts[1], Json::Bool(_)) {
                    return Err(err("FORTE bytecode instruction malformed"));
                }
                stack.push("bool");
            }
            "PUSH_ADDRESS" if parts.len() == 2 => {
                if !matches!(&parts[1], Json::Str(s) if is_address(s)) {
                    return Err(err("FORTE bytecode instruction malformed"));
                }
                stack.push("address");
            }
            "NOT" if parts.len() == 1 => {
                if stack.pop() != Some("bool") {
                    return Err(err("FORTE bytecode instruction malformed"));
                }
                stack.push("bool");
            }
            "LE" | "LT" | "GE" | "GT" | "EQ" | "NE" | "AND" | "OR" if parts.len() == 1 => {
                if stack.len() < 2 {
                    return Err(err("FORTE bytecode stack underflow"));
                }
                let right = stack.pop().unwrap();
                let left = stack.pop().unwrap();
                if matches!(op, "LE" | "LT" | "GE" | "GT") && (left != "u64" || right != "u64") {
                    return Err(err("FORTE bytecode expected two u64 values"));
                }
                if matches!(op, "AND" | "OR") && (left != "bool" || right != "bool") {
                    return Err(err("FORTE bytecode expected two booleans"));
                }
                if matches!(op, "EQ" | "NE") && left != right {
                    return Err(err("FORTE bytecode type mismatch"));
                }
                stack.push("bool");
            }
            "REQUIRE" if parts.len() == 2 => {
                if parts[1].as_str() != Some("FORTE require failed") {
                    return Err(err("FORTE bytecode instruction malformed"));
                }
                if stack.pop() != Some("bool") || !stack.is_empty() {
                    return Err(err("FORTE REQUIRE expects exactly one bool"));
                }
                requires += 1;
                if requires > 8 {
                    return Err(err("FORTE too many requirements"));
                }
            }
            _ => return Err(err("FORTE forbidden or malformed opcode")),
        }
        if stack.len() > 32 {
            return Err(err("FORTE stack limit"));
        }
    }
    let last_op = items[items.len() - 1]
        .as_list()
        .and_then(|p| p.first())
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if !stack.is_empty() || requires == 0 || last_op != "REQUIRE" {
        return Err(err("FORTE script must end with REQUIRE and empty stack"));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// vm.compile_policy / vm.execute_policy
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq)]
enum PolicyValue {
    Int(i128),
    Bool(bool),
    Str(String),
    AllowList(Vec<String>),
}

#[derive(Clone, Debug)]
enum PolicyInsn {
    Load(String),
    PushUint(i128),
    PushAllowList(Vec<String>),
    PushBool(bool),
    PushAddress(String),
    Require(String),
    Le,
    In,
    Lt,
    Gt,
    Ge,
    Eq,
    Ne,
    And,
    Or,
    Not,
    Halt,
}

fn compile_policy(policy: &Json) -> Result<Vec<PolicyInsn>, Reject> {
    let map = policy.as_map().ok_or_else(|| Reject::new("invalid policy"))?;
    let mut program = vec![
        PolicyInsn::Load("amount".into()),
        PolicyInsn::PushUint(map["max_transfer"].as_int().unwrap_or(0)),
        PolicyInsn::Le,
        PolicyInsn::Require("transfer exceeds limit".into()),
    ];
    let allow: Vec<String> = map["allow_recipients"]
        .as_list()
        .map(|items| {
            items
                .iter()
                .filter_map(|v| v.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default();
    if !allow.is_empty() {
        program.push(PolicyInsn::Load("recipient".into()));
        program.push(PolicyInsn::PushAllowList(allow));
        program.push(PolicyInsn::In);
        program.push(PolicyInsn::Require("recipient not allowed".into()));
    }
    if map.get("cooldown_blocks").and_then(|v| v.as_int()).unwrap_or(0) != 0 {
        program.push(PolicyInsn::Load("cooldown_ok".into()));
        program.push(PolicyInsn::Require("cooldown not elapsed".into()));
    }
    if let Some(code) = map.get("require_code") {
        verify_require_code(code)?;
        for inst in code.as_list().unwrap() {
            program.push(policy_insn_from_json(inst)?);
        }
    }
    program.push(PolicyInsn::Halt);
    Ok(program)
}

fn policy_insn_from_json(inst: &Json) -> Result<PolicyInsn, Reject> {
    let parts = inst
        .as_list()
        .filter(|p| !p.is_empty())
        .ok_or_else(|| Reject::new("FORTE bytecode instruction malformed"))?;
    let op = parts[0].as_str().unwrap_or("");
    Ok(match op {
        "LOAD" => PolicyInsn::Load(parts[1].as_str().unwrap_or("").to_string()),
        "PUSH_UINT" => PolicyInsn::PushUint(parts[1].as_int().unwrap_or(0)),
        "PUSH_BOOL" => PolicyInsn::PushBool(parts[1].as_bool().unwrap_or(false)),
        "PUSH_ADDRESS" => PolicyInsn::PushAddress(parts[1].as_str().unwrap_or("").to_string()),
        "REQUIRE" => PolicyInsn::Require(parts[1].as_str().unwrap_or("").to_string()),
        "LE" => PolicyInsn::Le,
        "LT" => PolicyInsn::Lt,
        "GT" => PolicyInsn::Gt,
        "GE" => PolicyInsn::Ge,
        "EQ" => PolicyInsn::Eq,
        "NE" => PolicyInsn::Ne,
        "AND" => PolicyInsn::And,
        "OR" => PolicyInsn::Or,
        "NOT" => PolicyInsn::Not,
        _ => return Err(Reject::new("FORTE forbidden or malformed opcode")),
    })
}

/// `vm.execute_policy` with the default gas limit of 256. Python raises
/// VMFault; core converts it to Reject with the same message.
pub fn execute_policy(
    policy: &Json,
    amount: i128,
    recipient: &str,
    block_height: i128,
    last_transfer_height: Option<i128>,
    sender_balance: i128,
    fee: i128,
) -> Result<i64, Reject> {
    validate_policy(policy)?;
    let code = compile_policy(policy)?;
    let cooldown = policy
        .get("cooldown_blocks")
        .and_then(|v| v.as_int())
        .unwrap_or(0);
    let cooldown_ok =
        last_transfer_height.is_none() || block_height > last_transfer_height.unwrap() + cooldown;
    let gas_limit = 256i64;
    let mut stack: Vec<PolicyValue> = Vec::new();
    let mut gas: i64 = 0;
    let mut halted = false;
    for insn in &code {
        gas += 1;
        if gas > gas_limit {
            return Err(Reject::new("FORTE gas exceeded"));
        }
        match insn {
            PolicyInsn::Load(field) => {
                let value = match field.as_str() {
                    "amount" => PolicyValue::Int(amount),
                    "recipient" => PolicyValue::Str(recipient.to_string()),
                    "cooldown_ok" => PolicyValue::Bool(cooldown_ok),
                    "block_height" => PolicyValue::Int(block_height),
                    "sender_balance" => PolicyValue::Int(sender_balance),
                    "fee" => PolicyValue::Int(fee),
                    _ => return Err(Reject::new("FORTE opcode invalid")),
                };
                stack.push(value);
            }
            PolicyInsn::PushUint(v) => stack.push(PolicyValue::Int(*v)),
            PolicyInsn::PushAllowList(list) => {
                stack.push(PolicyValue::AllowList(list.clone()))
            }
            PolicyInsn::PushBool(b) => stack.push(PolicyValue::Bool(*b)),
            PolicyInsn::PushAddress(a) => stack.push(PolicyValue::Str(a.clone())),
            PolicyInsn::Require(message) => {
                if stack.pop() != Some(PolicyValue::Bool(true)) {
                    return Err(Reject::new(format!("FORTE policy: {message}")));
                }
            }
            PolicyInsn::Not => {
                match stack.pop() {
                    Some(PolicyValue::Bool(b)) => stack.push(PolicyValue::Bool(!b)),
                    _ => return Err(Reject::new("FORTE NOT type error")),
                }
            }
            PolicyInsn::Halt => {
                if !stack.is_empty() {
                    return Err(Reject::new("FORTE stack not empty"));
                }
                halted = true;
            }
            PolicyInsn::Le
            | PolicyInsn::In
            | PolicyInsn::Lt
            | PolicyInsn::Gt
            | PolicyInsn::Ge
            | PolicyInsn::Eq
            | PolicyInsn::Ne
            | PolicyInsn::And
            | PolicyInsn::Or => {
                if stack.len() < 2 {
                    return Err(Reject::new("FORTE stack underflow"));
                }
                let right = stack.pop().unwrap();
                let left = stack.pop().unwrap();
                let value = match (insn, &left, &right) {
                    (PolicyInsn::Le, PolicyValue::Int(l), PolicyValue::Int(r)) => {
                        PolicyValue::Bool(l <= r)
                    }
                    (PolicyInsn::Lt, PolicyValue::Int(l), PolicyValue::Int(r)) => {
                        PolicyValue::Bool(l < r)
                    }
                    (PolicyInsn::Gt, PolicyValue::Int(l), PolicyValue::Int(r)) => {
                        PolicyValue::Bool(l > r)
                    }
                    (PolicyInsn::Ge, PolicyValue::Int(l), PolicyValue::Int(r)) => {
                        PolicyValue::Bool(l >= r)
                    }
                    (PolicyInsn::In, PolicyValue::Str(l), PolicyValue::AllowList(list)) => {
                        PolicyValue::Bool(list.contains(l))
                    }
                    (PolicyInsn::Eq, _, _) => PolicyValue::Bool(policy_values_eq(&left, &right)),
                    (PolicyInsn::Ne, _, _) => {
                        PolicyValue::Bool(!policy_values_eq(&left, &right))
                    }
                    (PolicyInsn::And, PolicyValue::Bool(l), PolicyValue::Bool(r)) => {
                        PolicyValue::Bool(*l && *r)
                    }
                    (PolicyInsn::Or, PolicyValue::Bool(l), PolicyValue::Bool(r)) => {
                        PolicyValue::Bool(*l || *r)
                    }
                    // Python would raise TypeError on mismatched operand
                    // types here; verify_require_code makes that unreachable
                    // for require_code, and the fixed prefix is well-typed.
                    _ => return Err(Reject::new("FORTE opcode invalid")),
                };
                stack.push(value);
            }
        }
        if stack.len() > 32 {
            return Err(Reject::new("FORTE stack too deep"));
        }
        if halted {
            break;
        }
    }
    if !halted {
        return Err(Reject::new("FORTE no HALT"));
    }
    Ok(gas)
}

fn policy_values_eq(a: &PolicyValue, b: &PolicyValue) -> bool {
    match (a, b) {
        (PolicyValue::Int(x), PolicyValue::Int(y)) => x == y,
        (PolicyValue::Bool(x), PolicyValue::Bool(y)) => x == y,
        (PolicyValue::Str(x), PolicyValue::Str(y)) => x == y,
        _ => false,
    }
}
