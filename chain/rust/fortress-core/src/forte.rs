//! FORTE program verification — faithful port of the verifier half of
//! `fortress/forte_contract.py` (`verify_program`, `_check_code`,
//! `count_instructions`, `analyze_effects`, `always_returns`,
//! `check_invariants` in its deploy-time form, `typed`, `identifier`,
//! `derived_address`).
//!
//! The FORTE *compiler* is not ported: transactions carry compiled
//! programs, and compilation stays a Python client-side concern in
//! stage 1. Execution of verified programs is delegated to the
//! `fortress-engine` crate (see contract.rs).

use crate::json::{digest, Json};
use crate::Reject;
use std::collections::{BTreeMap, BTreeSet, HashMap};

pub const U64_MAX: i128 = (1i128 << 64) - 1;
pub const MAX_GAS: i128 = 2048;
pub const MAX_FIELDS: usize = 32;
pub const MAX_FUNCTIONS: usize = 24;
pub const MAX_EVENTS: usize = 16;
pub const MAX_EVENT_FIELDS: usize = 6;
pub const MAX_EVENTS_PER_CALL: usize = 16;
pub const MAX_INVARIANTS: usize = 16;
pub const MAX_INVARIANT_GAS: i64 = 1024;
pub const MAX_INSTRUCTIONS: usize = 512;
pub const MAX_NESTING: usize = 5;
pub const MAX_STACK: usize = 64;

pub const TYPES: [&str; 3] = ["u64", "bool", "address"];
pub const STATE_TYPES: [&str; 4] = ["u64", "bool", "address", "resource"];

const RESERVED: &[&str] = &[
    "contract", "state", "fn", "pub", "view", "event", "emit", "return", "invariant", "let",
    "set", "require", "if", "else", "true", "false", "u64", "bool", "address", "resource",
    "move", "balance", "take", "put", "invoke", "borrow", "borrow_mut", "signatures",
    "parallel", "auto", "compact_proof", "prefer", "fn_dsa_1024", "caller", "block_height",
];

pub fn is_address(text: &str) -> bool {
    let bytes = text.as_bytes();
    bytes.len() == 45
        && text.starts_with("fort1")
        && bytes[5..]
            .iter()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

/// `forte_contract.typed`.
pub fn typed(value: &Json, kind: &str) -> bool {
    match kind {
        "u64" | "resource" => matches!(value, Json::Int(i) if *i >= 0 && *i <= U64_MAX),
        "bool" => matches!(value, Json::Bool(_)),
        "address" => matches!(value, Json::Str(s) if is_address(s)),
        _ => false,
    }
}

/// `forte_contract.identifier`.
pub fn identifier(token: &Json) -> bool {
    let token = match token {
        Json::Str(s) => s.as_str(),
        _ => return false,
    };
    if token.is_empty() || token.len() > 64 || RESERVED.contains(&token) {
        return false;
    }
    let bytes = token.as_bytes();
    (bytes[0].is_ascii_alphabetic() || bytes[0] == b'_')
        && bytes.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'_')
}

/// `forte_contract.derived_address`.
pub fn derived_address(owner: &str, nonce: i128) -> Result<String, Reject> {
    if !is_address(owner) || nonce < 1 || nonce > (1i128 << 63) - 1 {
        return Err(Reject::new("invalid contract creation identity"));
    }
    let payload = format!("FORTRESS/FORTE/CONTRACT/V1\0{owner}\0{nonce}");
    Ok(format!(
        "fort1{}",
        &crate::json::sha3_256_hex(payload.as_bytes())[..40]
    ))
}

fn inst_op(inst: &Json) -> Result<&str, Reject> {
    match inst {
        Json::List(items) if !items.is_empty() => items[0]
            .as_str()
            .ok_or_else(|| Reject::new("malformed bytecode instruction")),
        _ => Err(Reject::new("malformed bytecode instruction")),
    }
}

/// `forte_contract.count_instructions` (iterative budget check).
pub fn count_instructions(code: &Json) -> Result<usize, Reject> {
    let mut count = 0usize;
    let mut pending: Vec<(&Json, usize)> = vec![(code, 0)];
    while let Some((block, depth)) = pending.pop() {
        let items = match block {
            Json::List(items) if depth <= MAX_NESTING => items,
            _ => return Err(Reject::new("invalid or deeply nested bytecode block")),
        };
        for inst in items {
            inst_op(inst)?;
            count += 1;
            if count > MAX_INSTRUCTIONS {
                return Err(Reject::new("instruction budget exceeded"));
            }
            if let Json::List(parts) = inst {
                let op = parts.first().and_then(Json::as_str).unwrap_or("");
                if (op == "IF" && parts.len() == 3) || (op == "IF_RESULT" && parts.len() == 4) {
                    pending.push((&parts[1], depth + 1));
                    pending.push((&parts[2], depth + 1));
                } else if (matches!(op, "SC_AND" | "SC_OR") && parts.len() == 2)
                    || (op == "BORROW_LOCAL" && parts.len() == 4) {
                    pending.push((&parts[1], depth + 1));
                }
            }
        }
    }
    Ok(count)
}

/// `forte_contract._flatten_code` (order is immaterial to all callers).
pub fn flatten_code<'a>(code: &'a Json, out: &mut Vec<&'a Json>) {
    let mut pending = vec![code];
    while let Some(block) = pending.pop() {
        if let Json::List(items) = block {
            for inst in items {
                out.push(inst);
                if let Json::List(parts) = inst {
                    match parts.first().and_then(Json::as_str).unwrap_or("") {
                        "IF" | "IF_RESULT" if parts.len() >= 3 => {
                            pending.push(&parts[1]);
                            pending.push(&parts[2]);
                        }
                        "SC_AND" | "SC_OR" | "BORROW_LOCAL" if parts.len() >= 2 => {
                            pending.push(&parts[1]);
                        }
                        _ => {}
                    }
                }
            }
        }
    }
}

/// `forte_contract.always_returns`.
pub fn always_returns(code: &Json) -> bool {
    if let Json::List(items) = code {
        for inst in items {
            if let Json::List(parts) = inst {
                match parts.first().and_then(Json::as_str).unwrap_or("") {
                    "RETURN" => return true,
                    "BORROW_LOCAL" if parts.len() == 4 && always_returns(&parts[1]) => return true,
                    "IF" if parts.len() == 3 => {
                        if always_returns(&parts[1]) && always_returns(&parts[2]) {
                            return true;
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    false
}

#[derive(Clone, Debug, PartialEq)]
pub struct Effects {
    pub reads: Vec<String>,
    pub writes: Vec<String>,
    pub events: Vec<String>,
}

impl Effects {
    pub fn to_json(&self) -> Json {
        let mut map = BTreeMap::new();
        map.insert(
            "reads".into(),
            Json::List(self.reads.iter().cloned().map(Json::Str).collect()),
        );
        map.insert(
            "writes".into(),
            Json::List(self.writes.iter().cloned().map(Json::Str).collect()),
        );
        map.insert(
            "events".into(),
            Json::List(self.events.iter().cloned().map(Json::Str).collect()),
        );
        Json::Object(map)
    }
}

/// `forte_contract.analyze_effects`.
pub fn analyze_effects(code: &Json) -> Effects {
    let mut reads = BTreeSet::new();
    let mut writes = BTreeSet::new();
    let mut events = BTreeSet::new();
    let mut pending = vec![code];
    while let Some(block) = pending.pop() {
        if let Json::List(items) = block {
            for inst in items {
                if let Json::List(parts) = inst {
                    let op = parts.first().and_then(Json::as_str).unwrap_or("");
                    let arg = |i: usize| parts.get(i).and_then(|v| v.as_str()).unwrap_or("");
                    match op {
                        "LOAD_STATE" | "LOAD_RESOURCE_BALANCE" => {
                            reads.insert(arg(1).to_string());
                        }
                        "MOVE_RESOURCE" => {
                            reads.insert(arg(1).to_string());
                            reads.insert(arg(2).to_string());
                            writes.insert(arg(1).to_string());
                            writes.insert(arg(2).to_string());
                        }
                        "STORE_STATE" => {
                            writes.insert(arg(1).to_string());
                        }
                        "EMIT" => {
                            events.insert(arg(1).to_string());
                        }
                        "TAKE_RESOURCE" => {
                            reads.insert(arg(1).to_string());
                            writes.insert(arg(1).to_string());
                        }
                        "PUT_RESOURCE" | "DRAIN_LOCAL" => {
                            reads.insert(arg(2).to_string());
                            writes.insert(arg(2).to_string());
                        }
                        "SEND_RESOURCE" => {
                            reads.insert(arg(1).to_string());
                            writes.insert(arg(1).to_string());
                            writes.insert(format!("@external:{}", arg(2)));
                        }
                        "INVOKE" => {
                            writes.insert(format!("@external:{}", arg(1)));
                        }
                        "IF" | "IF_RESULT" if parts.len() >= 3 => {
                            pending.push(&parts[1]);
                            pending.push(&parts[2]);
                        }
                        "SC_AND" | "SC_OR" | "BORROW_LOCAL" if parts.len() >= 2 => {
                            pending.push(&parts[1]);
                        }
                        _ => {}
                    }
                }
            }
        }
    }
    Effects {
        reads: reads.into_iter().collect(),
        writes: writes.into_iter().collect(),
        events: events.into_iter().collect(),
    }
}

type TypeMap = BTreeMap<String, String>;

#[allow(clippy::too_many_arguments)]
fn check_code(
    code: &Json,
    fields: &TypeMap,
    params: &TypeMap,
    env: &TypeMap,
    depth: usize,
    expression_result: Option<&str>,
    events: Option<&BTreeMap<String, Vec<(String, String)>>>,
    return_type: Option<&str>,
    view: bool,
    version: i128,
    live_in: &BTreeSet<String>,
    borrows: &[(&str, &str)],
    export: Option<(&str, &str)>,
) -> Result<BTreeSet<String>, Reject> {
    let items = match code {
        Json::List(items) if depth <= MAX_NESTING => items,
        _ => return Err(Reject::new("invalid code block")),
    };
    let mut stack: Vec<String> = Vec::new();
    let mut local_env: TypeMap = env.clone();
    let mut live: BTreeSet<String> = live_in.clone();
    let err = |msg: &str| Reject::new(msg.to_string());
    let mut terminated = false;
    for inst in items {
        if terminated {
            return Err(err("unreachable instruction after guaranteed return"));
        }
        let parts = match inst {
            Json::List(parts) if !parts.is_empty() => parts,
            _ => return Err(err("malformed instruction")),
        };
        let op = parts[0]
            .as_str()
            .ok_or_else(|| err("malformed instruction"))?;
        if expression_result.is_some() && matches!(op,
            "STORE_LOCAL" | "UPDATE_LOCAL" | "STORE_STATE" | "TAKE_RESOURCE" | "PUT_RESOURCE" |
            "MOVE_RESOURCE" | "SEND_RESOURCE" | "INVOKE" | "EMIT" | "REQUIRE" | "RETURN" | "IF" |
            "IF_RESULT" | "BORROW_LOCAL" | "DRAIN_LOCAL") {
            return Err(err("statement forbidden in short-circuit expression"));
        }
        let name_arg = |i: usize| parts.get(i).and_then(|v| v.as_str());
        if op.starts_with("PUSH_") && parts.len() == 2 {
            let kind = match op {
                "PUSH_UINT" => "u64",
                "PUSH_BOOL" => "bool",
                "PUSH_ADDRESS" => "address",
                _ => return Err(err("bad PUSH instruction")),
            };
            if !typed(&parts[1], kind) {
                return Err(err("bad PUSH instruction"));
            }
            stack.push(kind.to_string());
        } else if matches!(op, "LOAD_STATE" | "LOAD_ARG" | "LOAD_LOCAL" | "LOAD_CTX")
            && parts.len() == 2
        {
            let name = name_arg(1).ok_or_else(|| err("invalid load name"))?;
            let source: &TypeMap = match op {
                "LOAD_STATE" => fields,
                "LOAD_ARG" => params,
                "LOAD_LOCAL" => &local_env,
                _ => {
                    // CONTEXT = {caller: address, block_height: u64}
                    static CTX_KEYS: &[(&str, &str)] = &[
                        ("caller", "address"),
                        ("block_height", "u64"),
                    ];
                    let found = CTX_KEYS.iter().find(|(k, _)| *k == name);
                    match found {
                        Some((_, t)) => {
                            stack.push(t.to_string());
                            if stack.len() > MAX_STACK {
                                return Err(err("stack overflow"));
                            }
                            continue;
                        }
                        None => return Err(err("invalid load name")),
                    }
                }
            };
            let kind = source
                .get(name)
                .ok_or_else(|| err("invalid load name"))?;
            if (op == "LOAD_STATE" || op == "LOAD_LOCAL") && kind == "resource" {
                return Err(err("raw resource loads are forbidden"));
            }
            stack.push(kind.clone());
        } else if op == "LOAD_RESOURCE_BALANCE" && parts.len() == 2 {
            let name = name_arg(1).ok_or_else(|| err("invalid resource balance access"))?;
            if fields.get(name).map(|t| t.as_str()) != Some("resource") {
                return Err(err("invalid resource balance access"));
            }
            stack.push("u64".to_string());
        } else if op == "BORROW_LOCAL" && parts.len() == 4 && [3, 4, 5].contains(&version) {
            let slot = name_arg(2).ok_or_else(|| err("invalid bytecode borrow slot"))?;
            let mode = name_arg(3).ok_or_else(|| err("invalid bytecode borrow mode"))?;
            if view || !live.contains(slot) || !matches!(mode, "shared" | "exclusive")
                || borrows.iter().any(|&(name, held)| name == slot && (mode == "exclusive" || held == "exclusive"))
            {
                return Err(err("invalid or conflicting bytecode borrow"));
            }
            let mut nested = borrows.to_vec();
            nested.push((slot, mode));
            live = check_code(&parts[1], fields, params, &local_env, depth + 1, None,
                              events, return_type, view, version, &live, &nested, None)?;
        } else if matches!(op, "LOAD_BORROWED_BALANCE" | "READ_LOCAL_REF") && parts.len() == 2
            && [3, 4, 5].contains(&version)
        {
            let slot = name_arg(1).ok_or_else(|| err("invalid borrow slot"))?;
            if !live.contains(slot) || local_env.get(slot).map(String::as_str) != Some("resource")
                || (op == "READ_LOCAL_REF" && !borrows.iter().any(|&(name, _)| name == slot))
            {
                return Err(err("borrowed balance requires a live resource slot"));
            }
            stack.push("u64".into());
        } else if op == "DRAIN_LOCAL" && parts.len() == 3 && [3, 4, 5].contains(&version) {
            let slot = name_arg(1).ok_or_else(|| err("invalid exclusive resource drain"))?;
            let dst = name_arg(2).ok_or_else(|| err("invalid exclusive resource drain"))?;
            if view || !live.contains(slot) || !borrows.contains(&(slot, "exclusive"))
                || fields.get(dst).map(String::as_str) != Some("resource")
                || stack.pop().as_deref() != Some("u64")
            {
                return Err(err("invalid exclusive resource drain"));
            }
        } else if op == "TAKE_RESOURCE" && parts.len() == 3 && [3, 4, 5].contains(&version) {
            let src = name_arg(1).ok_or_else(|| err("invalid resource acquisition"))?;
            let name = name_arg(2).ok_or_else(|| err("invalid resource acquisition"))?;
            let name_json = &parts[2];
            if view
                || fields.get(src).map(|t| t.as_str()) != Some("resource")
                || !identifier(name_json)
                || local_env.contains_key(name)
                || fields.contains_key(name)
                || params.contains_key(name)
                || name == "caller"
                || name == "block_height"
                || stack.pop().as_deref() != Some("u64")
            {
                return Err(err("invalid resource acquisition"));
            }
            local_env.insert(name.to_string(), "resource".to_string());
            live.insert(name.to_string());
        } else if op == "PUT_RESOURCE" && parts.len() == 3 && [3, 4, 5].contains(&version) {
            let name = name_arg(1).ok_or_else(|| err("linear resource already consumed or invalid destination"))?;
            let dst = name_arg(2).ok_or_else(|| err("linear resource already consumed or invalid destination"))?;
            if view
                || !live.contains(name)
                || fields.get(dst).map(|t| t.as_str()) != Some("resource")
            {
                return Err(err("linear resource already consumed or invalid destination"));
            }
            if borrows.iter().any(|&(slot, _)| slot == name) {
                return Err(err("cannot consume resource during bytecode borrow"));
            }
            live.remove(name);
        } else if op == "SEND_RESOURCE" && parts.len() == 4 && [3, 4, 5].contains(&version) {
            if view || !live.is_empty() || !borrows.is_empty()
                || name_arg(1).and_then(|name| fields.get(name)).map(String::as_str) != Some("resource")
                || !typed(&parts[2], "address") || !identifier(&parts[3])
                || stack.pop().as_deref() != Some("u64")
            {
                return Err(err("invalid cross-contract resource send"));
            }
        } else if op == "INVOKE" && parts.len() == 4 && [3, 4, 5].contains(&version) {
            if !live.is_empty() { return Err(err("cross-contract invoke forbidden with live linear resource")); }
            let target = &parts[1];
            let method = &parts[2];
            let arg_spec = match &parts[3] {
                Json::List(items) => items,
                _ => return Err(err("invalid contract invocation")),
            };
            if view
                || !typed(target, "address")
                || !identifier(method)
                || arg_spec.len() > 8
            {
                return Err(err("invalid contract invocation"));
            }
            let mut names = BTreeSet::new();
            let mut malformed = false;
            for item in arg_spec {
                match item {
                    Json::List(pair) if pair.len() == 2 => {
                        if let Some(n) = pair[0].as_str() {
                            names.insert(n.to_string());
                        } else {
                            malformed = true;
                        }
                    }
                    _ => malformed = true,
                }
            }
            if malformed || names.len() != arg_spec.len() {
                return Err(err("duplicate/malformed invoke arguments"));
            }
            let mut expected: Vec<String> = Vec::new();
            for item in arg_spec {
                let pair = item.as_list().unwrap();
                if !identifier(&pair[0])
                    || !matches!(pair[1].as_str(), Some(t) if TYPES.contains(&t))
                {
                    return Err(err("malformed invoke argument"));
                }
                expected.push(pair[1].as_str().unwrap().to_string());
            }
            if stack.len() < expected.len() {
                return Err(err("invoke argument type mismatch"));
            }
            let popped: Vec<String> = (0..expected.len())
                .map(|_| stack.pop().unwrap())
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .collect();
            if popped != expected {
                return Err(err("invoke argument type mismatch"));
            }
        } else if op == "MOVE_RESOURCE" && parts.len() == 3 {
            let src = name_arg(1).ok_or_else(|| err("invalid linear resource move"))?;
            let dst = name_arg(2).ok_or_else(|| err("invalid linear resource move"))?;
            if view || stack.pop().as_deref() != Some("u64") {
                return Err(err("invalid resource move quantity or effect"));
            }
            if src == dst
                || fields.get(src).map(|t| t.as_str()) != Some("resource")
                || fields.get(dst).map(|t| t.as_str()) != Some("resource")
            {
                return Err(err("invalid linear resource move"));
            }
        } else if op == "UPDATE_LOCAL" && parts.len() == 2 && version >= 2 {
            let name = name_arg(1).ok_or_else(|| err("invalid scalar local update"))?;
            let value = stack.pop().ok_or_else(|| err("stack underflow"))?;
            if !matches!(value.as_str(), "u64" | "bool" | "address")
                || local_env.get(name) != Some(&value)
            {
                return Err(err("invalid scalar local update"));
            }
        } else if matches!(op, "STORE_STATE" | "STORE_LOCAL") && parts.len() == 2 {
            let val = stack.pop().ok_or_else(|| err("stack underflow"))?;
            if op == "STORE_LOCAL" && val == "resource" {
                return Err(err("resource values cannot be copied to locals"));
            }
            let name = name_arg(1).ok_or_else(|| err("invalid local declaration"))?;
            if op == "STORE_STATE" {
                if view {
                    return Err(err("view cannot write state"));
                }
                if fields.get(name).map(|t| t.as_str()) != Some(val.as_str())
                    || fields.get(name).map(|t| t.as_str()) == Some("resource")
                {
                    return Err(err("state assignment type mismatch"));
                }
            } else {
                if !identifier(&parts[1])
                    || local_env.contains_key(name)
                    || params.contains_key(name)
                    || fields.contains_key(name)
                    || name == "caller"
                    || name == "block_height"
                {
                    return Err(err("invalid local declaration"));
                }
                local_env.insert(name.to_string(), val);
            }
        } else if matches!(
            op,
            "ADD" | "SUB" | "MUL" | "DIV" | "MOD" | "LT" | "LE" | "GT" | "GE" | "EQ" | "NE"
                | "AND" | "OR"
        ) && parts.len() == 1
        {
            if stack.len() < 2 {
                return Err(err("stack underflow"));
            }
            let right = stack.pop().unwrap();
            let left = stack.pop().unwrap();
            if matches!(op, "ADD" | "SUB" | "MUL" | "DIV" | "MOD" | "LT" | "LE" | "GT" | "GE")
                && (left != "u64" || right != "u64")
            {
                return Err(err("bad numeric op"));
            }
            if matches!(op, "AND" | "OR") && (left != "bool" || right != "bool") {
                return Err(err("bad boolean op"));
            }
            if matches!(op, "EQ" | "NE") && left != right {
                return Err(err("bad equality op"));
            }
            stack.push(
                if matches!(op, "LT" | "LE" | "GT" | "GE" | "EQ" | "NE" | "AND" | "OR") {
                    "bool"
                } else {
                    "u64"
                }
                .to_string(),
            );
        } else if op == "NOT" && parts.len() == 1 {
            if stack.pop().as_deref() != Some("bool") {
                return Err(err("bad NOT"));
            }
            stack.push("bool".to_string());
        } else if op == "REQUIRE" && parts.len() == 1 {
            if stack.pop().as_deref() != Some("bool") {
                return Err(err("bad REQUIRE"));
            }
        } else if matches!(op, "SC_AND" | "SC_OR") && parts.len() == 2 {
            if stack.pop().as_deref() != Some("bool") {
                return Err(err("short-circuit operator requires boolean left operand"));
            }
            check_code(
                &parts[1], fields, params, &local_env, depth + 1, Some("bool"), events,
                return_type, view, version, &live, borrows, None,
            )?;
            stack.push("bool".to_string());
        } else if op == "RETURN" && parts.len() == 1 {
            if !live.is_empty()
                || return_type.is_none()
                || stack.pop().as_deref() != return_type
            {
                return Err(err("invalid return type"));
            }
        } else if op == "EMIT" && parts.len() == 3 {
            if view {
                return Err(err("view cannot emit events"));
            }
            let events = events.ok_or_else(|| err("invalid event emission"))?;
            let name = name_arg(1).ok_or_else(|| err("invalid event emission"))?;
            let spec = events
                .get(name)
                .ok_or_else(|| err("invalid event emission"))?;
            if !matches!(&parts[2], Json::Int(_)) {
                return Err(err("invalid event emission"));
            }
            let expected: Vec<String> = spec.iter().map(|(_, t)| t.clone()).collect();
            if parts[2].as_int() != Some(expected.len() as i128)
                || stack.len() < expected.len()
            {
                return Err(err("event argument count mismatch"));
            }
            let observed: Vec<String> = (0..expected.len())
                .map(|_| stack.pop().unwrap())
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .collect();
            if observed != expected {
                return Err(err("event argument type mismatch"));
            }
        } else if op == "IF_RESULT" && parts.len() == 4 {
            if stack.pop().as_deref() != Some("bool") {
                return Err(err("bad IF condition"));
            }
            let info = parts[3].as_list().filter(|items| items.len() == 4)
                .ok_or_else(|| err("invalid branch result descriptor"))?;
            let get = |index: usize| info[index].as_str()
                .ok_or_else(|| err("invalid branch result descriptor"));
            let dst = get(0)?;
            let kind = get(1)?;
            if !identifier(&info[0]) || !identifier(&info[2]) || !identifier(&info[3])
                || !STATE_TYPES.contains(&kind)
                || local_env.contains_key(dst) || fields.contains_key(dst) || params.contains_key(dst)
                || matches!(dst, "caller" | "block_height")
                || (kind == "resource" && (version < 3 || view))
            {
                return Err(err("invalid branch result descriptor"));
            }
            let first = check_code(&parts[1], fields, params, &local_env, depth + 1, None,
                                   events, None, view, version, &live, borrows, Some((get(2)?, kind)))?;
            let second = check_code(&parts[2], fields, params, &local_env, depth + 1, None,
                                    events, None, view, version, &live, borrows, Some((get(3)?, kind)))?;
            if first != second {
                return Err(err("linear branch ownership mismatch"));
            }
            local_env.insert(dst.to_owned(), kind.to_owned());
            live = first;
            if kind == "resource" {
                live.insert(dst.to_owned());
            }
        } else if op == "IF" && parts.len() == 3 {
            if stack.pop().as_deref() != Some("bool") {
                return Err(err("bad IF condition"));
            }
            let first = check_code(
                &parts[1], fields, params, &local_env, depth + 1, None, events, return_type,
                view, version, &live, borrows, None,
            )?;
            let second = check_code(
                &parts[2], fields, params, &local_env, depth + 1, None, events, return_type,
                view, version, &live, borrows, None,
            )?;
            let first_continues = !always_returns(&parts[1]);
            let second_continues = !always_returns(&parts[2]);
            if first_continues && second_continues && first != second {
                return Err(err("linear branch ownership mismatch"));
            }
            live = if first_continues { first } else if second_continues { second } else { BTreeSet::new() };
        } else {
            return Err(err("forbidden or malformed opcode"));
        }
        terminated = op == "RETURN"
            || (op == "BORROW_LOCAL" && always_returns(&parts[1]))
            || (op == "IF" && always_returns(&parts[1]) && always_returns(&parts[2]));
        if stack.len() > MAX_STACK {
            return Err(err("stack overflow"));
        }
    }
    let expected_stack: Vec<String> = match expression_result {
        Some(t) => vec![t.to_string()],
        None => Vec::new(),
    };
    if stack != expected_stack {
        return Err(err("bad stack result at statement boundary"));
    }
    if let Some((slot, kind)) = export {
        if local_env.get(slot).map(String::as_str) != Some(kind)
            || (kind == "resource" && (!live.contains(slot) || borrows.iter().any(|&(name, _)| name == slot)))
        {
            return Err(err("invalid or consumed branch result"));
        }
        if kind == "resource" {
            live.remove(slot);
        }
    }
    if depth > 0 && !live.is_subset(live_in) {
        return Err(err("linear resource cannot escape its lexical scope"));
    }
    if depth == 0 && !live.is_empty() {
        return Err(err("linear resource left unconsumed"));
    }
    Ok(live)
}

/// `forte_contract.verify_program` (via `_verify_program`).
pub fn contains_resource_send(code: &Json) -> bool {
    let mut instructions = Vec::new();
    flatten_code(code, &mut instructions);
    instructions.iter().any(|inst| {
        inst.as_list().and_then(|items| items.first()).and_then(Json::as_str) == Some("SEND_RESOURCE")
    })
}

pub fn verify_program(program: &Json) -> Result<(), Reject> {
    let raw_len = program.canonical().len();
    if raw_len > 32_768 {
        return Err(Reject::new("compiled program too large"));
    }
    let err = |msg: &str| Reject::new(msg.to_string());
    let map = program
        .as_map()
        .ok_or_else(|| err("malformed program"))?;
    let version = map
        .get("version")
        .and_then(|v| v.as_int())
        .ok_or_else(|| err("malformed program"))?;
    if !(1..=5).contains(&version) {
        return Err(err("malformed program"));
    }
    let mut expected: BTreeSet<&str> = ["version", "name", "state", "functions", "code_hash"]
        .into_iter()
        .collect();
    if version >= 2 {
        expected.insert("events");
        expected.insert("invariants");
    }
    if version >= 4 {
        expected.insert("signatures");
        expected.insert("parallel");
    }
    if version == 5 {
        expected.insert("compact_proof");
    }
    if map.len() != expected.len()
        || !expected.iter().all(|k| map.contains_key(*k))
    {
        return Err(err("malformed program"));
    }
    if version >= 4
        && (map.get("signatures").and_then(|v| v.as_str()) != Some("auto")
            || map.get("parallel").and_then(|v| v.as_str()) != Some("auto"))
    {
        return Err(err("invalid FORTE v4/v5 security/execution manifest"));
    }
    if version == 5 && map.get("compact_proof").and_then(|v| v.as_str()) != Some("prefer_fn_dsa_1024") {
        return Err(err("invalid FORTE v5 compact proof preference"));
    }
    if !identifier(&map["name"]) {
        return Err(err("unsupported program version/name"));
    }
    let state_map = map
        .get("state")
        .and_then(|v| v.as_map())
        .ok_or_else(|| err("bad state layout"))?;
    if state_map.len() > MAX_FIELDS {
        return Err(err("bad state layout"));
    }
    let mut fields: TypeMap = BTreeMap::new();
    for (name, entry) in state_map {
        let entry_map = entry.as_map().ok_or_else(|| err("bad state descriptor"))?;
        if !identifier(&Json::Str(name.clone()))
            || entry_map.len() != 2
            || !entry_map.contains_key("type")
            || !entry_map.contains_key("initial")
        {
            return Err(err("bad state descriptor"));
        }
        let kind = entry_map["type"]
            .as_str()
            .ok_or_else(|| err("bad state initializer"))?;
        if !STATE_TYPES.contains(&kind) || !typed(&entry_map["initial"], kind) {
            return Err(err("bad state initializer"));
        }
        fields.insert(name.clone(), kind.to_string());
    }
    let mut events: BTreeMap<String, Vec<(String, String)>> = BTreeMap::new();
    if version >= 2 {
        let events_map = map
            .get("events")
            .and_then(|v| v.as_map())
            .ok_or_else(|| err("invalid event table"))?;
        if events_map.len() > MAX_EVENTS {
            return Err(err("invalid event table"));
        }
        for (event, event_fields) in events_map {
            let list = event_fields
                .as_list()
                .ok_or_else(|| err("invalid event descriptor"))?;
            if !identifier(&Json::Str(event.clone()))
                || fields.contains_key(event)
                || list.len() > MAX_EVENT_FIELDS
            {
                return Err(err("invalid event descriptor"));
            }
            let mut seen = BTreeSet::new();
            let mut parsed = Vec::new();
            for entry in list {
                let pair = entry
                    .as_list()
                    .filter(|p| p.len() == 2)
                    .ok_or_else(|| err("invalid event field descriptor"))?;
                let (n, t) = (&pair[0], &pair[1]);
                if !identifier(n)
                    || !matches!(t.as_str(), Some(k) if TYPES.contains(&k))
                    || !seen.insert(n.as_str().unwrap().to_string())
                {
                    return Err(err("invalid/duplicate event field"));
                }
                parsed.push((n.as_str().unwrap().to_string(), t.as_str().unwrap().to_string()));
            }
            events.insert(event.clone(), parsed);
        }
        let invariants = map
            .get("invariants")
            .and_then(|v| v.as_list())
            .ok_or_else(|| err("invalid invariant table"))?;
        if invariants.len() > MAX_INVARIANTS {
            return Err(err("invalid invariant table"));
        }
        for rule in invariants {
            if count_instructions(rule)? > MAX_INSTRUCTIONS {
                return Err(err("invariant instruction limit exceeded"));
            }
            check_code(
                rule,
                &fields,
                &TypeMap::new(),
                &TypeMap::new(),
                0,
                None,
                Some(&events),
                None,
                true,
                2,
                &BTreeSet::new(),
                &[],
                None,
            )?;
            let mut flat = Vec::new();
            flatten_code(rule, &mut flat);
            if flat.iter().any(|inst| {
                matches!(inst, Json::List(p) if matches!(p[0].as_str(), Some("LOAD_CTX" | "IF_RESULT")))
            }) {
                return Err(err("invariant cannot depend on execution context"));
            }
        }
    }
    let functions = map
        .get("functions")
        .and_then(|v| v.as_map())
        .ok_or_else(|| err("bad function table"))?;
    if functions.is_empty() || functions.len() > MAX_FUNCTIONS {
        return Err(err("bad function table"));
    }
    for (fun, entry) in functions {
        let entry_map = entry.as_map().ok_or_else(|| err("bad function descriptor"))?;
        let mut expected_fn: BTreeSet<&str> = ["visibility", "params", "code"].into_iter().collect();
        if version >= 2 {
            expected_fn.insert("return_type");
            expected_fn.insert("mode");
            expected_fn.insert("effects");
        }
        if !identifier(&Json::Str(fun.clone()))
            || fields.contains_key(fun)
            || events.contains_key(fun)
            || entry_map.len() != expected_fn.len()
            || !expected_fn.iter().all(|k| entry_map.contains_key(*k))
        {
            return Err(err("bad function descriptor"));
        }
        let params_map = entry_map
            .get("params")
            .and_then(|v| v.as_map())
            .ok_or_else(|| err("bad function signature"))?;
        if !matches!(
            entry_map["visibility"].as_str(),
            Some("owner") | Some("public")
        ) || params_map.len() > 8
        {
            return Err(err("bad function signature"));
        }
        let mut params: TypeMap = BTreeMap::new();
        for (p, kind) in params_map {
            if !identifier(&Json::Str(p.clone()))
                || fields.contains_key(p)
                || !matches!(kind.as_str(), Some(t) if TYPES.contains(&t))
            {
                return Err(err("bad parameter"));
            }
            params.insert(p.clone(), kind.as_str().unwrap().to_string());
        }
        let code = &entry_map["code"];
        if count_instructions(code)? > MAX_INSTRUCTIONS {
            return Err(err("function bytecode too long"));
        }
        if entry_map["visibility"].as_str() != Some("owner") && contains_resource_send(code) {
            return Err(err("resource send requires owner-only function"));
        }
        if version >= 2 {
            let return_type = match &entry_map["return_type"] {
                Json::Null => None,
                Json::Str(t) if TYPES.contains(&t.as_str()) => Some(t.as_str()),
                _ => return Err(err("bad return type")),
            };
            let mode = entry_map["mode"]
                .as_str()
                .ok_or_else(|| err("bad function effect mode"))?;
            if mode != "write" && mode != "view" {
                return Err(err("bad function effect mode"));
            }
            let effects = analyze_effects(code);
            if entry_map["effects"] != effects.to_json() {
                return Err(err("effect manifest mismatch"));
            }
            if mode == "view" && (!effects.writes.is_empty() || !effects.events.is_empty()) {
                return Err(err("view effect violation"));
            }
            if return_type.is_some() && !always_returns(code) {
                return Err(err("missing return on some control flow path"));
            }
            check_code(
                code,
                &fields,
                &params,
                &TypeMap::new(),
                0,
                None,
                Some(&events),
                return_type,
                mode == "view",
                version,
                &BTreeSet::new(),
                &[],
                None,
            )?;
        } else {
            check_code(
                code,
                &fields,
                &params,
                &TypeMap::new(),
                0,
                None,
                None,
                None,
                false,
                2,
                &BTreeSet::new(),
                &[],
                None,
            )?;
        }
    }
    let code_hash = map
        .get("code_hash")
        .and_then(|v| v.as_str())
        .ok_or_else(|| err("compiled program hash mismatch"))?;
    let mut without = map.clone();
    without.remove("code_hash");
    if digest(&Json::Object(without)) != code_hash {
        return Err(err("compiled program hash mismatch"));
    }
    Ok(())
}

fn arith(op: &str, l: i128, r: i128) -> Result<i128, Reject> {
    let result = match op {
        "ADD" => l.checked_add(r),
        "SUB" => l.checked_sub(r),
        "MUL" => l.checked_mul(r),
        "DIV" => {
            if r == 0 {
                return Err(Reject::new("division by zero"));
            }
            Some(l / r)
        }
        "MOD" => {
            if r == 0 {
                return Err(Reject::new("modulo by zero"));
            }
            Some(l % r)
        }
        _ => return Err(Reject::new("unknown arithmetic opcode")),
    };
    match result {
        Some(v) if (0..=U64_MAX).contains(&v) => Ok(v),
        _ => Err(Reject::new("checked u64 overflow/underflow")),
    }
}

/// `forte_contract.check_invariants` in its deploy-time form
/// (already_verified=True, no shared meter): invariants are re-checked
/// with the dedicated 1024-instruction cap. Storage schema/type errors
/// raise the same faults.
pub fn check_invariants(program: &Json, storage: &Json) -> Result<(), Reject> {
    let version = program.get("version").and_then(|v| v.as_int()).unwrap_or(0);
    if !(2..=5).contains(&version) {
        return Ok(());
    }
    let fields = program
        .get("state")
        .and_then(|v| v.as_map())
        .ok_or_else(|| Reject::new("invariant storage schema mismatch"))?;
    let storage_map = storage
        .as_map()
        .ok_or_else(|| Reject::new("invariant storage schema mismatch"))?;
    if storage_map.len() != fields.len()
        || !fields.keys().all(|k| storage_map.contains_key(k))
    {
        return Err(Reject::new("invariant storage schema mismatch"));
    }
    for (name, desc) in fields {
        let kind = desc.get("type").and_then(|v| v.as_str()).unwrap_or("");
        if !typed(&storage_map[name], kind) {
            return Err(Reject::new("invariant storage type mismatch"));
        }
    }
    let mut gas: i64 = 0;
    if let Some(invariants) = program.get("invariants").and_then(|v| v.as_list()) {
        for rule in invariants {
            run_invariant(rule, storage_map, &mut gas, false)?;
        }
    }
    Ok(())
}

fn run_invariant(
    code: &Json,
    storage: &BTreeMap<String, Json>,
    gas: &mut i64,
    expect_bool: bool,
) -> Result<Option<Json>, Reject> {
    let items = code
        .as_list()
        .ok_or_else(|| Reject::new("invalid invariant opcode"))?;
    let mut stack: Vec<Json> = Vec::new();
    for inst in items {
        *gas += 1;
        if *gas > MAX_INVARIANT_GAS {
            return Err(Reject::new("invariant gas exceeded"));
        }
        let parts = inst
            .as_list()
            .filter(|p| !p.is_empty())
            .ok_or_else(|| Reject::new("invalid invariant opcode"))?;
        let op = parts.first().and_then(Json::as_str).unwrap_or("");
        if op.starts_with("PUSH_") {
            stack.push(parts[1].clone());
        } else if op == "LOAD_STATE" || op == "LOAD_RESOURCE_BALANCE" {
            let name = parts[1].as_str().unwrap_or("");
            stack.push(
                storage
                    .get(name)
                    .cloned()
                    .ok_or_else(|| Reject::new("invalid invariant opcode"))?,
            );
        } else if op == "NOT" {
            let v = stack.pop().ok_or_else(|| Reject::new("invalid invariant opcode"))?;
            stack.push(Json::Bool(v.as_bool() != Some(true)));
        } else if op == "REQUIRE" {
            if stack.pop() != Some(Json::Bool(true)) {
                return Err(Reject::new("FORTE invariant failed"));
            }
        } else if op == "SC_AND" || op == "SC_OR" {
            let lhs = stack
                .pop()
                .ok_or_else(|| Reject::new("invalid invariant opcode"))?;
            let stop = (op == "SC_AND" && lhs == Json::Bool(false))
                || (op == "SC_OR" && lhs == Json::Bool(true));
            if stop {
                stack.push(lhs);
            } else {
                let value = run_invariant(&parts[1], storage, gas, true)?;
                stack.push(value.ok_or_else(|| Reject::new("invalid invariant opcode"))?);
            }
        } else {
            let right = stack
                .pop()
                .ok_or_else(|| Reject::new("invalid invariant opcode"))?;
            let left = stack
                .pop()
                .ok_or_else(|| Reject::new("invalid invariant opcode"))?;
            let value = match op {
                "ADD" | "SUB" | "MUL" | "DIV" | "MOD" => Json::Int(arith(
                    op,
                    left.as_int().unwrap_or(0),
                    right.as_int().unwrap_or(0),
                )?),
                "EQ" => Json::Bool(left == right),
                "NE" => Json::Bool(left != right),
                "LT" => Json::Bool(left.as_int().unwrap_or(0) < right.as_int().unwrap_or(0)),
                "LE" => Json::Bool(left.as_int().unwrap_or(0) <= right.as_int().unwrap_or(0)),
                "GT" => Json::Bool(left.as_int().unwrap_or(0) > right.as_int().unwrap_or(0)),
                "GE" => Json::Bool(left.as_int().unwrap_or(0) >= right.as_int().unwrap_or(0)),
                "AND" => Json::Bool(
                    left.as_bool() == Some(true) && right.as_bool() == Some(true),
                ),
                "OR" => Json::Bool(
                    left.as_bool() == Some(true) || right.as_bool() == Some(true),
                ),
                _ => return Err(Reject::new("invalid invariant opcode")),
            };
            stack.push(value);
        }
    }
    if expect_bool {
        if stack.len() != 1 || !matches!(stack[0], Json::Bool(_)) {
            return Err(Reject::new("invalid invariant expression"));
        }
        return Ok(Some(stack.pop().unwrap()));
    }
    if !stack.is_empty() {
        return Err(Reject::new("unbalanced invariant stack"));
    }
    Ok(None)
}

/// Helper for contract.rs: program version gate for crypto_router —
/// v4/v5 programs require ML-DSA-65 for deploy/call (the Python
/// `required_algorithm_for_contract` returns ML-DSA-65 for every v4/v5
/// program that passed verify_program, None otherwise).
pub fn required_algorithm(program: &Json) -> Option<&'static str> {
    match program.get("version").and_then(|v| v.as_int()) {
        Some(4) | Some(5) => Some(crate::crypto::PQC),
        _ => None,
    }
}

pub fn program_version(program: &Json) -> i128 {
    program.get("version").and_then(|v| v.as_int()).unwrap_or(0)
}

/// Field type map of a verified program (name -> type).
pub fn field_types(program: &Json) -> HashMap<String, String> {
    let mut out = HashMap::new();
    if let Some(state) = program.get("state").and_then(|v| v.as_map()) {
        for (name, desc) in state {
            if let Some(t) = desc.get("type").and_then(|v| v.as_str()) {
                out.insert(name.clone(), t.to_string());
            }
        }
    }
    out
}

#[cfg(test)]
mod sdk019_verifier_cases {
    use super::*;

    #[test]
    fn verifies_sdk_resource_programs() {
        let cases: serde_json::Value = serde_json::from_str(r#"[{"name":"true-arm","request":{"address":"fort11111111111111111111111111111111111111111","contracts":{"fort11111111111111111111111111111111111111111":{"program":{"version":3,"name":"Vault","state":{"bank":{"type":"resource","initial":10},"escrow":{"type":"resource","initial":0}},"events":{},"invariants":[],"functions":{"run":{"visibility":"public","params":{"on":"bool","qty":"u64"},"code":[["LOAD_ARG","on"],["STORE_LOCAL","_forte_slot_1"],["LOAD_LOCAL","_forte_slot_1"],["IF_RESULT",[["PUSH_UINT",4],["TAKE_RESOURCE","bank","item"]],[["PUSH_UINT",2],["TAKE_RESOURCE","bank","item"]],["_forte_slot_2","resource","item","item"]],["BORROW_LOCAL",[["READ_LOCAL_REF","_forte_slot_2"],["LOAD_ARG","qty"],["GE"],["REQUIRE"],["LOAD_ARG","qty"],["DRAIN_LOCAL","_forte_slot_2","escrow"]],"_forte_slot_2","exclusive"],["PUT_RESOURCE","_forte_slot_2","bank"],["LOAD_RESOURCE_BALANCE","escrow"],["RETURN"]],"return_type":"u64","mode":"write","effects":{"reads":["bank","escrow"],"writes":["bank","escrow"],"events":[]}}},"code_hash":"2a40db2cf163fd77bf5a2b13d0cc2b3cf9d8263f77dd99d99fd17b594a0c1971"},"owner":"fort12222222222222222222222222222222222222222","storage":{"bank":10,"escrow":0}}},"caller":"fort12222222222222222222222222222222222222222","function":"run","args":{"on":true,"qty":3},"gas_limit":200,"block_height":1},"expected":{"writes":{"fort11111111111111111111111111111111111111111":{"bank":7,"escrow":3}},"gas_used":16,"return_value":3,"events":[]}},{"name":"false-arm","request":{"address":"fort11111111111111111111111111111111111111111","contracts":{"fort11111111111111111111111111111111111111111":{"program":{"version":3,"name":"Vault","state":{"bank":{"type":"resource","initial":10},"escrow":{"type":"resource","initial":0}},"events":{},"invariants":[],"functions":{"run":{"visibility":"public","params":{"on":"bool","qty":"u64"},"code":[["LOAD_ARG","on"],["STORE_LOCAL","_forte_slot_1"],["LOAD_LOCAL","_forte_slot_1"],["IF_RESULT",[["PUSH_UINT",4],["TAKE_RESOURCE","bank","item"]],[["PUSH_UINT",2],["TAKE_RESOURCE","bank","item"]],["_forte_slot_2","resource","item","item"]],["BORROW_LOCAL",[["READ_LOCAL_REF","_forte_slot_2"],["LOAD_ARG","qty"],["GE"],["REQUIRE"],["LOAD_ARG","qty"],["DRAIN_LOCAL","_forte_slot_2","escrow"]],"_forte_slot_2","exclusive"],["PUT_RESOURCE","_forte_slot_2","bank"],["LOAD_RESOURCE_BALANCE","escrow"],["RETURN"]],"return_type":"u64","mode":"write","effects":{"reads":["bank","escrow"],"writes":["bank","escrow"],"events":[]}}},"code_hash":"2a40db2cf163fd77bf5a2b13d0cc2b3cf9d8263f77dd99d99fd17b594a0c1971"},"owner":"fort12222222222222222222222222222222222222222","storage":{"bank":10,"escrow":0}}},"caller":"fort12222222222222222222222222222222222222222","function":"run","args":{"on":false,"qty":2},"gas_limit":200,"block_height":1},"expected":{"writes":{"fort11111111111111111111111111111111111111111":{"bank":8,"escrow":2}},"gas_used":16,"return_value":2,"events":[]}},{"name":"legacy-read","request":{"address":"fort11111111111111111111111111111111111111111","contracts":{"fort11111111111111111111111111111111111111111":{"program":{"version":3,"name":"Vault","state":{"bank":{"type":"resource","initial":10},"escrow":{"type":"resource","initial":0}},"events":{},"invariants":[],"functions":{"run":{"visibility":"public","params":{"on":"bool","qty":"u64"},"code":[["PUSH_UINT",3],["TAKE_RESOURCE","bank","old"],["LOAD_BORROWED_BALANCE","old"],["STORE_LOCAL","saved"],["PUT_RESOURCE","old","bank"],["LOAD_LOCAL","saved"],["RETURN"]],"return_type":"u64","mode":"write","effects":{"reads":["bank"],"writes":["bank"],"events":[]}}},"code_hash":"25798836df97e124873857bda1dc50ddbc61e3ab239a98905ce5e7379567d6d3"},"owner":"fort12222222222222222222222222222222222222222","storage":{"bank":10,"escrow":0}}},"caller":"fort12222222222222222222222222222222222222222","function":"run","args":{"on":false,"qty":0},"gas_limit":200,"block_height":1},"expected":{"writes":{"fort11111111111111111111111111111111111111111":{"bank":10,"escrow":0}},"gas_used":7,"return_value":3,"events":[]}}]"#).unwrap();
        for case in cases.as_array().unwrap() {
            let request = &case["request"];
            let address = request["address"].as_str().unwrap();
            let program = Json::from_serde(&request["contracts"][address]["program"]).unwrap();
            assert!(verify_program(&program).is_ok(), "{}", case["name"]);
        }
        let request = &cases[0]["request"];
        let address = request["address"].as_str().unwrap();
        let mut program = request["contracts"][address]["program"].clone();
        let code = program["functions"]["run"]["code"].as_array_mut().unwrap();
        let borrow = code.iter_mut().find(|inst| inst[0] == "BORROW_LOCAL").unwrap();
        borrow[3] = serde_json::json!("shared");
        let parsed = Json::from_serde(&program).unwrap();
        assert_eq!(verify_program(&parsed).unwrap_err().0, "invalid exclusive resource drain");
    }
}
