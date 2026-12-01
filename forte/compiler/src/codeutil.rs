//! Bytecode representation and the shared analyzers, ported from the
//! reference module-level helpers (`count_instructions`, `always_returns`,
//! `analyze_effects`, `_flatten_code`). Instructions are JSON arrays
//! (`crate::json::Value`), identical in shape to the program JSON, so code
//! generation needs no separate serialization step.

use crate::error::CompileError;
use crate::json::Value;
use std::collections::BTreeSet;

pub type Inst = Value;
pub type Code = Vec<Value>;

pub const MAX_INSTRUCTIONS: usize = 512;
pub const MAX_NESTING: usize = 5;

pub fn inst(parts: Vec<Value>) -> Inst {
    Value::Array(parts)
}

pub fn inst0(op: &str) -> Inst {
    inst(vec![Value::Str(op.to_string())])
}

pub fn inst_s(op: &str, arg: &str) -> Inst {
    inst(vec![Value::Str(op.to_string()), Value::Str(arg.to_string())])
}

pub fn inst_u(op: &str, arg: u64) -> Inst {
    inst(vec![Value::Str(op.to_string()), Value::Int(arg as i128)])
}

pub fn inst_b(op: &str, arg: bool) -> Inst {
    inst(vec![Value::Str(op.to_string()), Value::Bool(arg)])
}

pub fn inst_ss(op: &str, a: &str, b: &str) -> Inst {
    inst(vec![
        Value::Str(op.to_string()),
        Value::Str(a.to_string()),
        Value::Str(b.to_string()),
    ])
}

pub fn inst_code(op: &str, code: Code) -> Inst {
    inst(vec![Value::Str(op.to_string()), Value::Array(code)])
}

pub fn inst_if(then: Code, els: Code) -> Inst {
    inst(vec![
        Value::Str("IF".to_string()),
        Value::Array(then),
        Value::Array(els),
    ])
}

pub fn op_of(inst: &Inst) -> &str {
    match inst {
        Value::Array(parts) if !parts.is_empty() => parts[0].as_str().unwrap_or(""),
        _ => "",
    }
}

pub fn arg_str(inst: &Inst, index: usize) -> Option<&str> {
    match inst {
        Value::Array(parts) => parts.get(index).and_then(|v| v.as_str()),
        _ => None,
    }
}

pub fn sub_code(inst: &Inst, index: usize) -> Option<&[Value]> {
    match inst {
        Value::Array(parts) => match parts.get(index) {
            Some(Value::Array(items)) => Some(items),
            _ => None,
        },
        _ => None,
    }
}

/// Port of the reference `count_instructions` (SDK-2057 form: IF/IF_RESULT
/// with >= 3 elements descend into both branches; SC_AND/SC_OR and
/// BORROW_LOCAL descend into element 1). Raises `instruction budget
/// exceeded` the moment the running count passes MAX_INSTRUCTIONS.
pub fn count_instructions(code: &[Value]) -> Result<usize, CompileError> {
    let mut count = 0usize;
    let mut pending: Vec<(&[Value], usize)> = vec![(code, 0)];
    while let Some((block, depth)) = pending.pop() {
        if depth > MAX_NESTING {
            return Err(CompileError::new("invalid or deeply nested bytecode block"));
        }
        for inst in block {
            let parts = match inst {
                Value::Array(parts) if !parts.is_empty() && parts[0].as_str().is_some() => parts,
                _ => return Err(CompileError::new("malformed bytecode instruction")),
            };
            count += 1;
            if count > MAX_INSTRUCTIONS {
                return Err(CompileError::new("instruction budget exceeded"));
            }
            let op = parts[0].as_str().unwrap();
            if (op == "IF" || op == "IF_RESULT") && parts.len() >= 3 {
                match (sub_code(inst, 1), sub_code(inst, 2)) {
                    (Some(a), Some(b)) => {
                        pending.push((a, depth + 1));
                        pending.push((b, depth + 1));
                    }
                    _ => {
                        return Err(CompileError::new(
                            "invalid or deeply nested bytecode block",
                        ));
                    }
                }
            } else if (op == "SC_AND" || op == "SC_OR") && parts.len() == 2 {
                match sub_code(inst, 1) {
                    Some(a) => pending.push((a, depth + 1)),
                    None => {
                        return Err(CompileError::new(
                            "invalid or deeply nested bytecode block",
                        ));
                    }
                }
            } else if op == "BORROW_LOCAL" && parts.len() == 4 {
                match sub_code(inst, 1) {
                    Some(a) => pending.push((a, depth + 1)),
                    None => {
                        return Err(CompileError::new(
                            "invalid or deeply nested bytecode block",
                        ));
                    }
                }
            }
        }
    }
    Ok(count)
}

/// Port of `always_returns` (SDK-2057 form, including BORROW_LOCAL).
pub fn always_returns(code: &[Value]) -> bool {
    for inst in code {
        match op_of(inst) {
            "RETURN" => return true,
            "BORROW_LOCAL" => {
                if let Some(body) = sub_code(inst, 1) {
                    if always_returns(body) {
                        return true;
                    }
                }
            }
            "IF" => {
                if let (Some(a), Some(b)) = (sub_code(inst, 1), sub_code(inst, 2)) {
                    if always_returns(a) && always_returns(b) {
                        return true;
                    }
                }
            }
            _ => {}
        }
    }
    false
}

/// Port of `_flatten_code`: yields every instruction, descending into
/// IF/IF_RESULT branches and SC_AND/SC_OR/BORROW_LOCAL bodies.
pub fn flatten_code<'a>(code: &'a [Value], out: &mut Vec<&'a Inst>) {
    let mut queue: Vec<&[Value]> = vec![code];
    while let Some(block) = queue.pop() {
        for inst in block {
            out.push(inst);
            match op_of(inst) {
                "IF" | "IF_RESULT" => {
                    if let Some(a) = sub_code(inst, 1) {
                        queue.push(a);
                    }
                    if let Some(b) = sub_code(inst, 2) {
                        queue.push(b);
                    }
                }
                "SC_AND" | "SC_OR" | "BORROW_LOCAL" => {
                    if let Some(a) = sub_code(inst, 1) {
                        queue.push(a);
                    }
                }
                _ => {}
            }
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Effects {
    pub reads: Vec<String>,
    pub writes: Vec<String>,
    pub events: Vec<String>,
}

impl Effects {
    pub fn to_value(&self) -> Value {
        Value::obj(vec![
            (
                "reads".to_string(),
                Value::Array(self.reads.iter().cloned().map(Value::Str).collect()),
            ),
            (
                "writes".to_string(),
                Value::Array(self.writes.iter().cloned().map(Value::Str).collect()),
            ),
            (
                "events".to_string(),
                Value::Array(self.events.iter().cloned().map(Value::Str).collect()),
            ),
        ])
    }
}

/// Port of `analyze_effects` (SDK-2057 form).
pub fn analyze_effects(code: &[Value]) -> Effects {
    let mut reads: BTreeSet<String> = BTreeSet::new();
    let mut writes: BTreeSet<String> = BTreeSet::new();
    let mut events: BTreeSet<String> = BTreeSet::new();
    let mut pending: Vec<&[Value]> = vec![code];
    while let Some(block) = pending.pop() {
        for inst in block {
            let parts = match inst {
                Value::Array(parts) => parts,
                _ => continue,
            };
            match op_of(inst) {
                "LOAD_STATE" | "LOAD_RESOURCE_BALANCE" => {
                    if let Some(a) = arg_str(inst, 1) {
                        reads.insert(a.to_string());
                    }
                }
                "MOVE_RESOURCE" => {
                    for idx in [1, 2] {
                        if let Some(a) = arg_str(inst, idx) {
                            reads.insert(a.to_string());
                            writes.insert(a.to_string());
                        }
                    }
                }
                "STORE_STATE" => {
                    if let Some(a) = arg_str(inst, 1) {
                        writes.insert(a.to_string());
                    }
                }
                "EMIT" => {
                    if let Some(a) = arg_str(inst, 1) {
                        events.insert(a.to_string());
                    }
                }
                "TAKE_RESOURCE" => {
                    if let Some(a) = arg_str(inst, 1) {
                        reads.insert(a.to_string());
                        writes.insert(a.to_string());
                    }
                }
                "PUT_RESOURCE" | "DRAIN_LOCAL" => {
                    if let Some(a) = arg_str(inst, 2) {
                        reads.insert(a.to_string());
                        writes.insert(a.to_string());
                    }
                }
                "INVOKE" => {
                    if let Some(a) = arg_str(inst, 1) {
                        writes.insert(format!("@external:{a}"));
                    }
                }
                "SEND_RESOURCE" => {
                    if parts.len() == 4
                        && parts[1].as_str().is_some()
                        && parts[2].as_str().is_some()
                        && parts[3].as_str().is_some()
                    {
                        let source = parts[1].as_str().unwrap().to_string();
                        let target = parts[2].as_str().unwrap().to_string();
                        reads.insert(source.clone());
                        writes.insert(source);
                        writes.insert(format!("@external:{target}"));
                    }
                }
                "IF" | "IF_RESULT" => {
                    if let Some(a) = sub_code(inst, 1) {
                        pending.push(a);
                    }
                    if let Some(b) = sub_code(inst, 2) {
                        pending.push(b);
                    }
                }
                "SC_AND" | "SC_OR" | "BORROW_LOCAL" => {
                    if let Some(a) = sub_code(inst, 1) {
                        pending.push(a);
                    }
                }
                _ => {}
            }
        }
    }
    Effects {
        reads: reads.into_iter().collect(),
        writes: writes.into_iter().collect(),
        events: events.into_iter().collect(),
    }
}
