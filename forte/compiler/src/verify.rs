//! Program verifier: a port of SDK-2057's `verify_program` / `_check_code`
//! (the Python reference of the chain-standard verifier, Rust-S lineage).
//! Used both as the compiler's self-check (compile() ends with
//! verify_program) and as the standalone `verify` operation.
//!
//! The port covers the full opcode set of the reference checker, including
//! BORROW_LOCAL / READ_LOCAL_REF / DRAIN_LOCAL / LOAD_BORROWED_BALANCE so
//! that serialized programs using them verify identically.

use crate::codeutil::{always_returns, analyze_effects, count_instructions, flatten_code};
use crate::error::CompileError;
use crate::json::Value;
use std::collections::HashSet;

pub const MAX_FIELDS: usize = 32;
pub const MAX_FUNCTIONS: usize = 24;
pub const MAX_EVENTS: usize = 16;
pub const MAX_EVENT_FIELDS: usize = 6;
pub const MAX_INVARIANTS: usize = 16;
pub const MAX_STACK: usize = 64;
pub const MAX_PARAMS: usize = 8;

pub const TYPES: [&str; 3] = ["u64", "bool", "address"];
pub const STATE_TYPES: [&str; 4] = ["u64", "bool", "address", "resource"];

pub fn context_type(name: &str) -> Option<&'static str> {
    match name {
        "caller" => Some("address"),
        "block_height" => Some("u64"),
        _ => None,
    }
}

pub const RESERVED: &[&str] = &[
    "contract", "state", "fn", "pub", "view", "event", "emit", "return", "invariant", "let",
    "set", "require", "if", "else", "true", "false", "u64", "bool", "address", "resource",
    "move", "balance", "take", "put", "invoke", "borrow", "borrow_mut", "signatures",
    "parallel", "auto", "compact_proof", "prefer", "fn_dsa_1024", "caller", "block_height",
];

/// Python `identifier()`: NAME_RE fullmatch and not reserved.
pub fn identifier(token: &str) -> bool {
    let bytes = token.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 {
        return false;
    }
    let first = bytes[0];
    if !(first.is_ascii_alphabetic() || first == b'_') {
        return false;
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
    {
        return false;
    }
    !RESERVED.contains(&token)
}

/// Python `ADDRESS_RE.fullmatch`: fort1 followed by exactly 40 lowercase
/// hex characters, whole string.
pub fn is_address(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.len() != 45 || !value.starts_with("fort1") {
        return false;
    }
    bytes[5..]
        .iter()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
}

/// Python `typed(value, kind)` over JSON values. Note Python `bool` is not
/// an `int` for this check (type() identity), matching Value::Bool vs Int.
pub fn typed(value: &Value, kind: &str) -> bool {
    match kind {
        "u64" | "resource" => match value {
            Value::Int(n) => *n >= 0 && *n <= u64::MAX as i128,
            _ => false,
        },
        "bool" => matches!(value, Value::Bool(_)),
        "address" => match value {
            Value::Str(s) => is_address(s),
            _ => false,
        },
        _ => false,
    }
}

type Fields = Vec<(String, String)>;
type Events = Vec<(String, Vec<(String, String)>)>;

fn map_get<'a>(map: &'a [(String, String)], key: &str) -> Option<&'a str> {
    map.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str())
}

struct CheckCtx<'a> {
    fields: &'a Fields,
    params: &'a Fields,
    events: Option<&'a Events>,
    return_type: Option<&'a str>,
    view: bool,
    version: i128,
}

/// Port of `_check_code`. Returns the live set at block end.
#[allow(clippy::too_many_arguments)]
fn check_code(
    code: &[Value],
    ctx: &CheckCtx,
    env: &Fields,
    depth: usize,
    expression_result: Option<&str>,
    live_in: &HashSet<String>,
    export: Option<(&str, &str)>,
    borrows: &[(String, String)],
) -> Result<HashSet<String>, CompileError> {
    if depth > crate::codeutil::MAX_NESTING {
        return Err(CompileError::new("invalid code block"));
    }
    let mut stack: Vec<String> = Vec::new();
    let mut local_env: Fields = env.to_vec();
    let mut live: HashSet<String> = live_in.clone();
    let entry_live: HashSet<String> = live_in.clone();
    let mut terminated = false;

    for inst in code {
        if terminated {
            return Err(CompileError::new(
                "unreachable instruction after guaranteed return",
            ));
        }
        let parts = match inst {
            Value::Array(parts) if !parts.is_empty() && parts[0].as_str().is_some() => parts,
            _ => return Err(CompileError::new("malformed instruction")),
        };
        let op = parts[0].as_str().unwrap();
        if expression_result.is_some()
            && matches!(
                op,
                "STORE_LOCAL"
                    | "UPDATE_LOCAL"
                    | "STORE_STATE"
                    | "TAKE_RESOURCE"
                    | "PUT_RESOURCE"
                    | "MOVE_RESOURCE"
                    | "INVOKE"
                    | "SEND_RESOURCE"
                    | "EMIT"
                    | "REQUIRE"
                    | "RETURN"
                    | "IF"
                    | "IF_RESULT"
                    | "BORROW_LOCAL"
                    | "DRAIN_LOCAL"
            )
        {
            return Err(CompileError::new(
                "statement forbidden in short-circuit expression",
            ));
        }
        let version = ctx.version;
        if op.starts_with("PUSH_") && parts.len() == 2 {
            let kind = match op {
                "PUSH_UINT" => Some("u64"),
                "PUSH_BOOL" => Some("bool"),
                "PUSH_ADDRESS" => Some("address"),
                _ => None,
            };
            match kind {
                Some(kind) if typed(&parts[1], kind) => stack.push(kind.to_string()),
                _ => return Err(CompileError::new("bad PUSH instruction")),
            }
        } else if matches!(op, "LOAD_STATE" | "LOAD_ARG" | "LOAD_LOCAL" | "LOAD_CTX")
            && parts.len() == 2
        {
            let name = parts[1].as_str().unwrap_or("");
            let typ: Option<String> = match op {
                "LOAD_STATE" => map_get(ctx.fields, name).map(str::to_string),
                "LOAD_ARG" => map_get(ctx.params, name).map(str::to_string),
                "LOAD_LOCAL" => map_get(&local_env, name).map(str::to_string),
                _ => context_type(name).map(str::to_string),
            };
            let typ = match typ {
                Some(t) => t,
                None => return Err(CompileError::new("invalid load name")),
            };
            if (op == "LOAD_STATE" || op == "LOAD_LOCAL") && typ == "resource" {
                return Err(CompileError::new("raw resource loads are forbidden"));
            }
            stack.push(typ);
        } else if op == "LOAD_RESOURCE_BALANCE" && parts.len() == 2 {
            let name = parts[1].as_str().unwrap_or("");
            if map_get(ctx.fields, name) != Some("resource") {
                return Err(CompileError::new("invalid resource balance access"));
            }
            stack.push("u64".to_string());
        } else if op == "BORROW_LOCAL" && parts.len() == 4 && (3..=5).contains(&version) {
            let body = sub(parts, 1)?;
            let slot = parts[2].as_str().unwrap_or("");
            let mode = parts[3].as_str().unwrap_or("");
            let conflict = borrows.iter().any(|(name, held)| {
                name == slot && (mode == "exclusive" || held == "exclusive")
            });
            if !live.contains(slot)
                || !matches!(mode, "shared" | "exclusive")
                || ctx.view
                || conflict
            {
                return Err(CompileError::new("invalid or conflicting bytecode borrow"));
            }
            let mut nested_borrows = borrows.to_vec();
            nested_borrows.push((slot.to_string(), mode.to_string()));
            live = check_code(
                body,
                ctx,
                &local_env,
                depth + 1,
                None,
                &live,
                None,
                &nested_borrows,
            )?;
        } else if op == "READ_LOCAL_REF" && parts.len() == 2 && (3..=5).contains(&version) {
            let name = parts[1].as_str().unwrap_or("");
            if !live.contains(name) || !borrows.iter().any(|(n, _)| n == name) {
                return Err(CompileError::new(
                    "borrowed balance requires a live resource slot and active borrow",
                ));
            }
            stack.push("u64".to_string());
        } else if op == "DRAIN_LOCAL" && parts.len() == 3 && (3..=5).contains(&version) {
            let slot = parts[1].as_str().unwrap_or("");
            let dst = parts[2].as_str().unwrap_or("");
            if ctx.view
                || !live.contains(slot)
                || !borrows
                    .iter()
                    .any(|(n, m)| n == slot && m == "exclusive")
                || map_get(ctx.fields, dst) != Some("resource")
                || stack.pop().as_deref() != Some("u64")
            {
                return Err(CompileError::new("invalid exclusive resource drain"));
            }
        } else if op == "LOAD_BORROWED_BALANCE" && parts.len() == 2 && (3..=5).contains(&version)
        {
            let name = parts[1].as_str().unwrap_or("");
            if !live.contains(name) || map_get(&local_env, name) != Some("resource") {
                return Err(CompileError::new(
                    "borrowed balance requires a live resource slot",
                ));
            }
            stack.push("u64".to_string());
        } else if op == "TAKE_RESOURCE" && parts.len() == 3 && (3..=5).contains(&version) {
            let src = parts[1].as_str().unwrap_or("");
            let name = parts[2].as_str().unwrap_or("");
            if ctx.view
                || map_get(ctx.fields, src) != Some("resource")
                || !identifier(name)
                || map_get(&local_env, name).is_some()
                || map_get(ctx.fields, name).is_some()
                || map_get(ctx.params, name).is_some()
                || context_type(name).is_some()
                || stack.pop().as_deref() != Some("u64")
            {
                return Err(CompileError::new("invalid resource acquisition"));
            }
            local_env.push((name.to_string(), "resource".to_string()));
            live.insert(name.to_string());
        } else if op == "PUT_RESOURCE" && parts.len() == 3 && (3..=5).contains(&version) {
            let name = parts[1].as_str().unwrap_or("");
            let dst = parts[2].as_str().unwrap_or("");
            if ctx.view
                || !live.contains(name)
                || map_get(ctx.fields, dst) != Some("resource")
            {
                return Err(CompileError::new(
                    "linear resource already consumed or invalid destination",
                ));
            }
            if borrows.iter().any(|(slot, _)| slot == name) {
                return Err(CompileError::new(
                    "cannot consume resource during bytecode borrow",
                ));
            }
            live.remove(name);
        } else if op == "SEND_RESOURCE" && parts.len() == 4 && (3..=5).contains(&version) {
            let source = parts[1].as_str().unwrap_or("");
            let target = &parts[2];
            let destination = parts[3].as_str().unwrap_or("");
            if ctx.view
                || !live.is_empty()
                || !borrows.is_empty()
                || !identifier(source)
                || map_get(ctx.fields, source) != Some("resource")
                || !typed(target, "address")
                || !identifier(destination)
                || stack.pop().as_deref() != Some("u64")
            {
                return Err(CompileError::new("invalid cross-contract resource send"));
            }
        } else if op == "INVOKE" && parts.len() == 4 && (3..=5).contains(&version) {
            if !live.is_empty() {
                return Err(CompileError::new(
                    "cross-contract invoke forbidden with live linear resource",
                ));
            }
            let target = &parts[1];
            let method = parts[2].as_str().unwrap_or("");
            let arg_spec = match &parts[3] {
                Value::Array(items) => items,
                _ => {
                    return Err(CompileError::new("invalid contract invocation"));
                }
            };
            if ctx.view || !typed(target, "address") || !identifier(method) || arg_spec.len() > 8
            {
                return Err(CompileError::new("invalid contract invocation"));
            }
            let well_formed = arg_spec.iter().filter(|item| {
                matches!(item, Value::Array(pair) if pair.len() == 2)
            });
            let distinct_names: HashSet<&str> = well_formed
                .filter_map(|item| match item {
                    Value::Array(pair) => pair[0].as_str(),
                    _ => None,
                })
                .collect();
            if distinct_names.len() != arg_spec.len() {
                return Err(CompileError::new("duplicate/malformed invoke arguments"));
            }
            let mut expected: Vec<String> = Vec::new();
            for item in arg_spec {
                let pair = match item {
                    Value::Array(pair) if pair.len() == 2 => pair,
                    _ => return Err(CompileError::new("malformed invoke argument")),
                };
                let arg_name = pair[0].as_str().unwrap_or("");
                let arg_type = pair[1].as_str().unwrap_or("");
                if !identifier(arg_name) || !TYPES.contains(&arg_type) {
                    return Err(CompileError::new("malformed invoke argument"));
                }
                expected.push(arg_type.to_string());
            }
            if stack.len() < expected.len() {
                return Err(CompileError::new("invoke argument type mismatch"));
            }
            let popped: Vec<String> = (0..expected.len())
                .map(|_| stack.pop().unwrap())
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .collect();
            if popped != expected {
                return Err(CompileError::new("invoke argument type mismatch"));
            }
        } else if op == "MOVE_RESOURCE" && parts.len() == 3 {
            if ctx.view || stack.pop().as_deref() != Some("u64") {
                return Err(CompileError::new(
                    "invalid resource move quantity or effect",
                ));
            }
            let src = parts[1].as_str().unwrap_or("");
            let dst = parts[2].as_str().unwrap_or("");
            if src == dst
                || map_get(ctx.fields, src) != Some("resource")
                || map_get(ctx.fields, dst) != Some("resource")
            {
                return Err(CompileError::new("invalid linear resource move"));
            }
        } else if op == "UPDATE_LOCAL" && parts.len() == 2 && version >= 2 {
            let slot = parts[1].as_str().unwrap_or("");
            let declared = map_get(&local_env, slot);
            if !identifier(slot)
                || !matches!(declared, Some(t) if TYPES.contains(&t))
                || stack.pop().as_deref() != declared
            {
                return Err(CompileError::new("invalid scalar local update"));
            }
        } else if matches!(op, "STORE_STATE" | "STORE_LOCAL") && parts.len() == 2 {
            if stack.is_empty() {
                return Err(CompileError::new("stack underflow"));
            }
            let val = stack.pop().unwrap();
            if op == "STORE_LOCAL" && val == "resource" {
                return Err(CompileError::new(
                    "resource values cannot be copied to locals",
                ));
            }
            if op == "STORE_STATE" {
                if ctx.view {
                    return Err(CompileError::new("view cannot write state"));
                }
                let field = parts[1].as_str().unwrap_or("");
                let field_type = map_get(ctx.fields, field);
                if field_type.is_none()
                    || field_type == Some("resource")
                    || field_type != Some(val.as_str())
                {
                    return Err(CompileError::new("state assignment type mismatch"));
                }
            } else {
                let name = parts[1].as_str().unwrap_or("");
                if !identifier(name)
                    || map_get(&local_env, name).is_some()
                    || map_get(ctx.params, name).is_some()
                    || map_get(ctx.fields, name).is_some()
                    || context_type(name).is_some()
                {
                    return Err(CompileError::new("invalid local declaration"));
                }
                local_env.push((name.to_string(), val));
            }
        } else if matches!(
            op,
            "ADD" | "SUB" | "MUL" | "DIV" | "MOD" | "LT" | "LE" | "GT" | "GE" | "EQ" | "NE"
                | "AND" | "OR"
        ) && parts.len() == 1
        {
            if stack.len() < 2 {
                return Err(CompileError::new("stack underflow"));
            }
            let right = stack.pop().unwrap();
            let left = stack.pop().unwrap();
            if matches!(op, "ADD" | "SUB" | "MUL" | "DIV" | "MOD" | "LT" | "LE" | "GT" | "GE")
                && (left != "u64" || right != "u64")
            {
                return Err(CompileError::new("bad numeric op"));
            }
            if matches!(op, "AND" | "OR") && (left != "bool" || right != "bool") {
                return Err(CompileError::new("bad boolean op"));
            }
            if matches!(op, "EQ" | "NE") && left != right {
                return Err(CompileError::new("bad equality op"));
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
                return Err(CompileError::new("bad NOT"));
            }
            stack.push("bool".to_string());
        } else if op == "REQUIRE" && parts.len() == 1 {
            if stack.pop().as_deref() != Some("bool") {
                return Err(CompileError::new("bad REQUIRE"));
            }
        } else if matches!(op, "SC_AND" | "SC_OR") && parts.len() == 2 {
            if stack.pop().as_deref() != Some("bool") {
                return Err(CompileError::new(
                    "short-circuit operator requires boolean left operand",
                ));
            }
            let body = sub(parts, 1)?;
            // The reference discards the returned live set for SC bodies.
            check_code(body, ctx, &local_env, depth + 1, Some("bool"), &live, None, borrows)?;
            stack.push("bool".to_string());
        } else if op == "RETURN" && parts.len() == 1 {
            if !live.is_empty()
                || ctx.return_type.is_none()
                || stack.pop().as_deref() != ctx.return_type
            {
                return Err(CompileError::new("invalid return type"));
            }
        } else if op == "EMIT" && parts.len() == 3 {
            if ctx.view {
                return Err(CompileError::new("view cannot emit events"));
            }
            let name = parts[1].as_str().unwrap_or("");
            let event_fields = match ctx.events {
                Some(events) => events.iter().find(|(n, _)| n == name).map(|(_, f)| f),
                None => None,
            };
            let event_fields = match (event_fields, &parts[2]) {
                (Some(f), Value::Int(_)) => f,
                _ => return Err(CompileError::new("invalid event emission")),
            };
            let expected: Vec<String> =
                event_fields.iter().map(|(_, t)| t.clone()).collect();
            if parts[2].as_int() != Some(expected.len() as i128) || stack.len() < expected.len() {
                return Err(CompileError::new("event argument count mismatch"));
            }
            let observed: Vec<String> = (0..expected.len())
                .map(|_| stack.pop().unwrap())
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .collect();
            if observed != expected {
                return Err(CompileError::new("event argument type mismatch"));
            }
        } else if op == "IF_RESULT" && parts.len() == 4 {
            if stack.pop().as_deref() != Some("bool") {
                return Err(CompileError::new("bad IF condition"));
            }
            let descriptor = match &parts[3] {
                Value::Array(d) if d.len() == 4 => d,
                _ => return Err(CompileError::new("invalid branch result descriptor")),
            };
            let dst = descriptor[0].as_str().unwrap_or("");
            let kind = descriptor[1].as_str().unwrap_or("");
            let yes_slot = descriptor[2].as_str().unwrap_or("");
            let no_slot = descriptor[3].as_str().unwrap_or("");
            if !identifier(dst)
                || !identifier(yes_slot)
                || !identifier(no_slot)
                || !(TYPES.contains(&kind) || kind == "resource")
                || map_get(&local_env, dst).is_some()
                || map_get(ctx.params, dst).is_some()
                || map_get(ctx.fields, dst).is_some()
                || context_type(dst).is_some()
                || (kind == "resource" && (version < 3 || ctx.view))
            {
                return Err(CompileError::new("invalid branch result descriptor"));
            }
            let first = check_code(
                sub(parts, 1)?,
                ctx,
                &local_env,
                depth + 1,
                None,
                &live,
                Some((yes_slot, kind)),
                borrows,
            )?;
            let second = check_code(
                sub(parts, 2)?,
                ctx,
                &local_env,
                depth + 1,
                None,
                &live,
                Some((no_slot, kind)),
                borrows,
            )?;
            if first != second {
                return Err(CompileError::new("linear branch ownership mismatch"));
            }
            local_env.push((dst.to_string(), kind.to_string()));
            live = first;
            if kind == "resource" {
                live.insert(dst.to_string());
            }
        } else if op == "IF" && parts.len() == 3 {
            if stack.pop().as_deref() != Some("bool") {
                return Err(CompileError::new("bad IF condition"));
            }
            let then_code = sub(parts, 1)?;
            let else_code = sub(parts, 2)?;
            let first = check_code(
                then_code,
                ctx,
                &local_env,
                depth + 1,
                None,
                &live,
                None,
                borrows,
            )?;
            let second = check_code(
                else_code,
                ctx,
                &local_env,
                depth + 1,
                None,
                &live,
                None,
                borrows,
            )?;
            let first_continues = !always_returns(then_code);
            let second_continues = !always_returns(else_code);
            if first_continues && second_continues && first != second {
                return Err(CompileError::new("linear branch ownership mismatch"));
            }
            live = if first_continues {
                first
            } else if second_continues {
                second
            } else {
                HashSet::new()
            };
        } else {
            return Err(CompileError::new("forbidden or malformed opcode"));
        }
        if op == "RETURN"
            || (op == "BORROW_LOCAL"
                && sub(parts, 1).map(|b| always_returns(b)).unwrap_or(false))
            || (op == "IF"
                && sub(parts, 1).map(|b| always_returns(b)).unwrap_or(false)
                && sub(parts, 2).map(|b| always_returns(b)).unwrap_or(false))
        {
            terminated = true;
        }
        if stack.len() > MAX_STACK {
            return Err(CompileError::new("stack overflow"));
        }
    }
    let expected_stack: Vec<String> = match expression_result {
        Some(kind) => vec![kind.to_string()],
        None => Vec::new(),
    };
    if stack != expected_stack {
        return Err(CompileError::new("bad stack result at statement boundary"));
    }
    if let Some((slot, kind)) = export {
        if map_get(&local_env, slot) != Some(kind) || (kind == "resource" && !live.contains(slot))
        {
            return Err(CompileError::new("invalid or consumed branch result"));
        }
        if kind == "resource" {
            if borrows.iter().any(|(name, _)| name == slot) {
                return Err(CompileError::new(
                    "cannot export resource during bytecode borrow",
                ));
            }
            live.remove(slot);
        }
    }
    if live.difference(&entry_live).next().is_some() && depth > 0 {
        return Err(CompileError::new(
            "linear resource cannot escape its lexical scope",
        ));
    }
    if depth == 0 && !live.is_empty() {
        return Err(CompileError::new("linear resource left unconsumed"));
    }
    Ok(live)
}

fn sub<'a>(parts: &'a [Value], index: usize) -> Result<&'a [Value], CompileError> {
    // The reference recurses into _check_code, whose first check rejects a
    // non-list block with 'invalid code block'.
    match parts.get(index) {
        Some(Value::Array(items)) => Ok(items),
        _ => Err(CompileError::new("invalid code block")),
    }
}

/// Order-insensitive object equality (Python dict ==).
fn value_eq(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Object(pa), Value::Object(pb)) => {
            if pa.len() != pb.len() {
                return false;
            }
            pa.iter()
                .all(|(k, v)| pb.iter().find(|(k2, _)| k2 == k).map(|(_, v2)| value_eq(v, v2)) == Some(true))
        }
        (Value::Array(aa), Value::Array(ab)) => {
            aa.len() == ab.len() && aa.iter().zip(ab.iter()).all(|(x, y)| value_eq(x, y))
        }
        _ => a == b,
    }
}

fn key_set(value: &Value) -> Option<HashSet<String>> {
    match value {
        Value::Object(pairs) => Some(pairs.iter().map(|(k, _)| k.clone()).collect()),
        _ => None,
    }
}

fn keys_match(value: &Value, expected: &[&str]) -> bool {
    match key_set(value) {
        Some(set) => {
            set.len() == expected.len()
                && expected.iter().all(|k| set.contains(&k.to_string()))
        }
        None => false,
    }
}

/// Port of `verify_program` (SDK-2057 `_verify_program`).
pub fn verify_program(program: &Value) -> Result<(), CompileError> {
    let raw = program.canonical();
    if raw.len() > 32_768 {
        return Err(CompileError::new("compiled program too large"));
    }
    let malformed = || CompileError::new("malformed program");
    if !matches!(program, Value::Object(_)) {
        return Err(malformed());
    }
    let version = match program.get("version") {
        Some(Value::Int(n)) => *n,
        _ => return Err(malformed()),
    };
    let mut expected: Vec<&str> = vec!["version", "name", "state", "functions", "code_hash"];
    if (2..=5).contains(&version) {
        expected.extend(["events", "invariants"]);
    }
    if (4..=5).contains(&version) {
        expected.extend(["signatures", "parallel"]);
    }
    if version == 5 {
        expected.push("compact_proof");
    }
    if !(1..=5).contains(&version) || !keys_match(program, &expected) {
        return Err(malformed());
    }
    if (4..=5).contains(&version)
        && (program.get("signatures").and_then(|v| v.as_str()) != Some("auto")
            || program.get("parallel").and_then(|v| v.as_str()) != Some("auto"))
    {
        return Err(CompileError::new(
            "invalid FORTE v4/v5 security/execution manifest",
        ));
    }
    if version == 5
        && program.get("compact_proof").and_then(|v| v.as_str())
            != Some("prefer_fn_dsa_1024")
    {
        return Err(CompileError::new(
            "invalid FORTE v5 compact proof preference",
        ));
    }
    let name = program.get("name").and_then(|v| v.as_str()).unwrap_or("");
    if !identifier(name) {
        return Err(CompileError::new("unsupported program version/name"));
    }
    // State layout.
    let state = match program.get("state") {
        Some(Value::Object(pairs)) if pairs.len() <= MAX_FIELDS => pairs.clone(),
        _ => return Err(CompileError::new("bad state layout")),
    };
    let mut fields: Fields = Vec::new();
    for (field_name, entry) in &state {
        if !identifier(field_name) || !keys_match(entry, &["type", "initial"]) {
            return Err(CompileError::new("bad state descriptor"));
        }
        let typ = entry.get("type").and_then(|v| v.as_str()).unwrap_or("");
        let initial = entry.get("initial").cloned().unwrap_or(Value::Null);
        if !STATE_TYPES.contains(&typ) || !typed(&initial, typ) {
            return Err(CompileError::new("bad state initializer"));
        }
        fields.push((field_name.clone(), typ.to_string()));
    }
    // Events.
    let mut events: Events = Vec::new();
    if (2..=5).contains(&version) {
        let event_table = match program.get("events") {
            Some(Value::Object(pairs)) if pairs.len() <= MAX_EVENTS => pairs.clone(),
            _ => return Err(CompileError::new("invalid event table")),
        };
        for (event_name, event_fields) in &event_table {
            let list = match event_fields {
                Value::Array(items) if items.len() <= MAX_EVENT_FIELDS => items,
                _ => return Err(CompileError::new("invalid event descriptor")),
            };
            if !identifier(event_name) || map_get(&fields, event_name).is_some() {
                return Err(CompileError::new("invalid event descriptor"));
            }
            let mut seen: HashSet<String> = HashSet::new();
            let mut parsed_fields: Vec<(String, String)> = Vec::new();
            for entry in list {
                let pair = match entry {
                    Value::Array(pair) if pair.len() == 2 => pair,
                    _ => {
                        return Err(CompileError::new("invalid event field descriptor"));
                    }
                };
                let fname = pair[0].as_str().unwrap_or("");
                let ftype = pair[1].as_str().unwrap_or("");
                if !identifier(fname) || !TYPES.contains(&ftype) || seen.contains(fname) {
                    return Err(CompileError::new("invalid/duplicate event field"));
                }
                seen.insert(fname.to_string());
                parsed_fields.push((fname.to_string(), ftype.to_string()));
            }
            events.push((event_name.clone(), parsed_fields));
        }
    }
    // Invariants.
    if (2..=5).contains(&version) {
        let invariants = match program.get("invariants") {
            Some(Value::Array(items)) if items.len() <= MAX_INVARIANTS => items.clone(),
            _ => return Err(CompileError::new("invalid invariant table")),
        };
        for rule in &invariants {
            let rule_code = match rule {
                Value::Array(items) => items.clone(),
                _ => {
                    return Err(CompileError::new("invalid or deeply nested bytecode block"));
                }
            };
            if count_instructions(&rule_code)? > crate::codeutil::MAX_INSTRUCTIONS {
                return Err(CompileError::new("invariant instruction limit exceeded"));
            }
            let mut flat: Vec<&Value> = Vec::new();
            flatten_code(&rule_code, &mut flat);
            if flat.iter().any(|inst| crate::codeutil::op_of(inst) == "IF_RESULT") {
                return Err(CompileError::new(
                    "branch result is unsupported in invariants",
                ));
            }
            let ctx = CheckCtx {
                fields: &fields,
                params: &Vec::new(),
                events: Some(&events),
                return_type: None,
                view: true,
                version: 2,
            };
            check_code(
                &rule_code,
                &ctx,
                &Vec::new(),
                0,
                None,
                &HashSet::new(),
                None,
                &[],
            )?;
            if flat.iter().any(|inst| crate::codeutil::op_of(inst) == "LOAD_CTX") {
                return Err(CompileError::new(
                    "invariant cannot depend on execution context",
                ));
            }
        }
    }
    // Functions.
    let functions = match program.get("functions") {
        Some(Value::Object(pairs)) if !pairs.is_empty() && pairs.len() <= MAX_FUNCTIONS => {
            pairs.clone()
        }
        _ => return Err(CompileError::new("bad function table")),
    };
    for (fun, entry) in &functions {
        let mut expected_fn: Vec<&str> = vec!["visibility", "params", "code"];
        if (2..=5).contains(&version) {
            expected_fn.extend(["return_type", "mode", "effects"]);
        }
        if !identifier(fun)
            || map_get(&fields, fun).is_some()
            || events.iter().any(|(n, _)| n == fun)
            || !keys_match(entry, &expected_fn)
        {
            return Err(CompileError::new("bad function descriptor"));
        }
        let visibility = entry.get("visibility").and_then(|v| v.as_str()).unwrap_or("");
        let params_obj = match entry.get("params") {
            Some(Value::Object(pairs)) if pairs.len() <= MAX_PARAMS => pairs.clone(),
            _ => return Err(CompileError::new("bad function signature")),
        };
        if !matches!(visibility, "owner" | "public") {
            return Err(CompileError::new("bad function signature"));
        }
        let mut params: Fields = Vec::new();
        for (pname, pkind) in &params_obj {
            let pkind = pkind.as_str().unwrap_or("");
            if !identifier(pname) || map_get(&fields, pname).is_some() || !TYPES.contains(&pkind)
            {
                return Err(CompileError::new("bad parameter"));
            }
            params.push((pname.clone(), pkind.to_string()));
        }
        let code = match entry.get("code") {
            Some(Value::Array(items)) => items.clone(),
            _ => {
                return Err(CompileError::new("invalid or deeply nested bytecode block"));
            }
        };
        if count_instructions(&code)? > crate::codeutil::MAX_INSTRUCTIONS {
            return Err(CompileError::new("function bytecode too long"));
        }
        let mut flat: Vec<&Value> = Vec::new();
        flatten_code(&code, &mut flat);
        if visibility == "public"
            && flat
                .iter()
                .any(|inst| crate::codeutil::op_of(inst) == "SEND_RESOURCE")
        {
            return Err(CompileError::new(
                "cross-contract resource send requires an owner-only function",
            ));
        }
        if (2..=5).contains(&version) {
            let return_type = entry.get("return_type").cloned().unwrap_or(Value::Null);
            let return_type_str = match &return_type {
                Value::Null => None,
                Value::Str(s) if TYPES.contains(&s.as_str()) => Some(s.as_str()),
                _ => return Err(CompileError::new("bad return type")),
            };
            let mode = entry.get("mode").and_then(|v| v.as_str()).unwrap_or("");
            if !matches!(mode, "write" | "view") {
                return Err(CompileError::new("bad function effect mode"));
            }
            let effects = analyze_effects(&code);
            let declared_effects = entry.get("effects").cloned().unwrap_or(Value::Null);
            if !value_eq(&declared_effects, &effects.to_value()) {
                return Err(CompileError::new("effect manifest mismatch"));
            }
            if mode == "view" && (!effects.writes.is_empty() || !effects.events.is_empty()) {
                return Err(CompileError::new("view effect violation"));
            }
            if return_type_str.is_some() && !always_returns(&code) {
                return Err(CompileError::new(
                    "missing return on some control flow path",
                ));
            }
            let ctx = CheckCtx {
                fields: &fields,
                params: &params,
                events: Some(&events),
                return_type: return_type_str,
                view: mode == "view",
                version,
            };
            check_code(&code, &ctx, &Vec::new(), 0, None, &HashSet::new(), None, &[])?;
        } else {
            let ctx = CheckCtx {
                fields: &fields,
                params: &params,
                events: None,
                return_type: None,
                view: false,
                version: 2,
            };
            check_code(&code, &ctx, &Vec::new(), 0, None, &HashSet::new(), None, &[])?;
        }
    }
    // Hash.
    match program.get("code_hash") {
        Some(Value::Str(stored)) if *stored == crate::json::program_digest(program) => {}
        _ => return Err(CompileError::new("compiled program hash mismatch")),
    }
    Ok(())
}
