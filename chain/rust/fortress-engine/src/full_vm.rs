//! Experimental FORTE v3/v4/v5 JSON bytecode executor.
//! This is an INDEPENDENT parity implementation, not an audited consensus VM.
//! Untrusted programs must first pass the Python canonical bytecode verifier.
//! Contract calls share an isolated storage overlay and an aggregate gas budget.
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};

fn err(why: &str) -> String {
    why.to_owned()
}
fn obj(v: &Value) -> Result<&Map<String, Value>, String> {
    v.as_object().ok_or_else(|| err("expected JSON object"))
}
fn arr(v: &Value) -> Result<&Vec<Value>, String> {
    v.as_array().ok_or_else(|| err("expected JSON array"))
}
fn strval(v: &Value) -> Result<&str, String> {
    v.as_str().ok_or_else(|| err("expected string"))
}
fn uval(v: &Value) -> Result<u64, String> {
    v.as_u64().ok_or_else(|| err("expected u64"))
}
fn bval(v: &Value) -> Result<bool, String> {
    v.as_bool().ok_or_else(|| err("expected bool"))
}
fn field<'a>(v: &'a Value, key: &str) -> Result<&'a Value, String> {
    obj(v)?.get(key).ok_or_else(|| format!("missing {key}"))
}
fn fieldname(inst: &[Value], i: usize) -> Result<&str, String> {
    strval(inst.get(i).ok_or_else(|| err("missing opcode argument"))?)
}
fn pop(stack: &mut Vec<Value>) -> Result<Value, String> {
    stack.pop().ok_or_else(|| err("stack underflow"))
}
fn numeric(v: &Value, op: &str) -> Result<u64, String> {
    uval(v).map_err(|_| format!("{op}: u64 type required"))
}
fn take_u64(storage: &mut Map<String, Value>, name: &str) -> Result<u64, String> {
    let value = storage.get(name).ok_or_else(|| err("unknown state"))?;
    uval(value)
}
fn check_kind(v: &Value, kind: &str) -> bool {
    match kind {
        "resource" | "u64" => v.as_u64().is_some(),
        "bool" => v.is_boolean(),
        "address" => v.as_str().is_some_and(|s| {
            s.len() == 45
                && s.starts_with("fort1")
                && s[5..]
                    .bytes()
                    .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
        }),
        _ => false,
    }
}
fn arith(op: &str, a: u64, b: u64) -> Result<u64, String> {
    match op {
        "ADD" => a.checked_add(b),
        "SUB" => a.checked_sub(b),
        "MUL" => a.checked_mul(b),
        "DIV" => a.checked_div(b),
        "MOD" => a.checked_rem(b),
        _ => None,
    }
    .ok_or_else(|| format!("checked arithmetic failed: {op}"))
}
const MAX_CALL_DEPTH: usize = 4;
const MAX_EVENTS_PER_CALL: usize = 16;

type LoadContract<'a> = dyn Fn(&str) -> Result<Value, String> + 'a;

struct CallState<'a> {
    load_contract: &'a LoadContract<'a>,
    storage: Map<String, Value>,
    stack: Vec<String>,
    asset_policies: Option<&'a LoadContract<'a>>,
    /// Production gate (genesis flag `forte_resources`): when false the
    /// SEND_RESOURCE instruction faults exactly like an unknown opcode —
    /// the pre-Stage-3 behaviour. Only the chain-authenticated entry
    /// (`execute_with_settlement`) receives this from consensus state.
    resource_sends_enabled: bool,
}

impl CallState<'_> {
    fn settle_resource(
        &mut self,
        receiver: &str,
        field_name: &str,
        quantity: u64,
        gas_limit: u64,
    ) -> Result<u64, String> {
        let policies = self.asset_policies
            .ok_or_else(|| err("cross-contract resource settlement environment is required"))?;
        let sender = self.stack.last().ok_or_else(|| err("missing settlement sender"))?;
        if self.stack.iter().any(|address| address == receiver) {
            return Err(err("resource send to an active contract is denied"));
        }
        let denied = || err("resource destination or asset is not authorized");
        let src = policies(sender).map_err(|_| denied())?;
        let dst = policies(receiver).map_err(|_| denied())?;
        let asset = strval(field(&src, "asset")?)?;
        if asset.is_empty() || Some(asset) != field(&dst, "asset")?.as_str()
            || !arr(field(&dst, "accept_from")?)?.iter().any(|a| a.as_str() == Some(sender.as_str()))
        {
            return Err(denied());
        }

        let contract = (self.load_contract)(receiver)?;
        let program = field(&contract, "program")?;
        let schema = obj(field(program, "state")?)?;
        let mut storage = obj(self.storage.get(receiver).unwrap_or(field(&contract, "storage")?))?.clone();
        if storage.len() != schema.len() || schema.iter().any(|(key, def)| {
            !storage.get(key).zip(def.get("type").and_then(Value::as_str))
                .is_some_and(|(value, kind)| check_kind(value, kind))
        }) {
            return Err(err("resource receiver storage schema mismatch"));
        }
        if schema.get(field_name).and_then(|f| f.get("type")).and_then(Value::as_str) != Some("resource") {
            return Err(denied());
        }
        let credit = take_u64(&mut storage, field_name)?.checked_add(quantity)
            .ok_or_else(|| err("resource destination overflow"))?;
        storage.insert(field_name.to_owned(), json!(credit));
        let mut verifier = Engine::new(storage, gas_limit);
        if let Some(invariants) = program.get("invariants") {
            let mut invariant_gas = 0;
            for expression in arr(invariants)? {
                verifier.run(expression, false, 0, true, &mut invariant_gas, self)?;
            }
        }
        self.storage.insert(receiver.to_owned(), Value::Object(verifier.storage));
        Ok(verifier.gas)
    }

    fn invoke(
        &mut self,
        target: &str,
        function: &str,
        args: &Value,
        caller: &str,
        height: u64,
        gas_limit: u64,
    ) -> Result<Value, String> {
        if self.stack.iter().any(|active| active == target) {
            return Err(err("cross-contract reentrancy denied"));
        }
        if self.stack.len() >= MAX_CALL_DEPTH {
            return Err(err("cross-contract call depth exceeded"));
        }
        let contract = (self.load_contract)(target)?;
        let storage = self
            .storage
            .get(target)
            .unwrap_or(field(&contract, "storage")?);
        let request = json!({
            "program": field(&contract, "program")?,
            "owner": field(&contract, "owner")?,
            "storage": storage,
            "function": function,
            "args": args,
            "caller": caller,
            "block_height": height,
            "gas_limit": gas_limit,
        });
        self.stack.push(target.to_owned());
        let result = execute_frame(&request, self);
        self.stack.pop();
        let mut result = result?;
        self.storage
            .insert(target.to_owned(), result["storage"].take());
        if !self.stack.is_empty() {
            for event in result["events"].as_array_mut().expect("frame event list") {
                let fields = event.as_object_mut().expect("frame event object");
                fields.entry("contract").or_insert_with(|| json!(target));
            }
        }
        Ok(result)
    }
}

struct Engine {
    storage: Map<String, Value>,
    args: Map<String, Value>,
    locals: Map<String, Value>,
    caller: String,
    height: u64,
    tickets: BTreeMap<String, u64>,
    borrows: Vec<(String, bool)>,
    events: Vec<Value>,
    gas: u64,
    limit: u64,
    returned: Option<Value>,
    did_return: bool,
    event_defs: Value,
    resource_fields: BTreeSet<String>,
    sent_resource: u128,
    can_send: bool,
}
impl Engine {
    fn new(storage: Map<String, Value>, limit: u64) -> Self {
        Self {
            storage,
            args: Map::new(),
            locals: Map::new(),
            caller: String::new(),
            height: 0,
            tickets: BTreeMap::new(),
            borrows: Vec::new(),
            events: Vec::new(),
            gas: 0,
            limit,
            returned: None,
            did_return: false,
            event_defs: json!({}),
            resource_fields: BTreeSet::new(),
            sent_resource: 0,
            can_send: false,
        }
    }

    fn charge(&mut self) -> Result<(), String> {
        self.gas = self.gas.checked_add(1).ok_or_else(|| err("gas overflow"))?;
        if self.gas > self.limit {
            return Err(err("out of gas"));
        }
        Ok(())
    }
    fn binary(&mut self, op: &str, stack: &mut Vec<Value>) -> Result<(), String> {
        let right = pop(stack)?;
        let left = pop(stack)?;
        let result = match op {
            "ADD" | "SUB" | "MUL" | "DIV" | "MOD" => {
                json!(arith(op, numeric(&left, op)?, numeric(&right, op)?)?)
            }
            "EQ" => json!(left == right),
            "NE" => json!(left != right),
            "LT" => json!(numeric(&left, op)? < numeric(&right, op)?),
            "LE" => json!(numeric(&left, op)? <= numeric(&right, op)?),
            "GT" => json!(numeric(&left, op)? > numeric(&right, op)?),
            "GE" => json!(numeric(&left, op)? >= numeric(&right, op)?),
            "AND" => json!(bval(&left)? && bval(&right)?),
            "OR" => json!(bval(&left)? || bval(&right)?),
            _ => return Err(err("invalid binary opcode")),
        };
        stack.push(result);
        Ok(())
    }
    fn run(
        &mut self,
        code: &Value,
        expression: bool,
        depth: usize,
        invariant: bool,
        invgas: &mut u64,
        calls: &mut CallState<'_>,
    ) -> Result<Option<Value>, String> {
        if depth > 5 {
            return Err(err("maximum nested expression depth exceeded"));
        }
        let mut stack: Vec<Value> = Vec::new();
        for raw in arr(code)? {
            self.charge()?;
            if invariant {
                *invgas += 1;
                if *invgas > 1024 {
                    return Err(err("invariant gas exceeded"));
                }
            }
            let inst = arr(raw)?;
            let op = fieldname(inst, 0)?;
            if expression && matches!(op, "STORE_LOCAL" | "UPDATE_LOCAL" | "STORE_STATE" | "TAKE_RESOURCE"
                | "PUT_RESOURCE" | "MOVE_RESOURCE" | "SEND_RESOURCE" | "INVOKE" | "EMIT" | "REQUIRE"
                | "RETURN" | "IF" | "IF_RESULT" | "BORROW_LOCAL" | "DRAIN_LOCAL")
            {
                return Err(err("statement forbidden in short-circuit expression"));
            }
            match op {
                "PUSH_UINT" | "PUSH_BOOL" | "PUSH_ADDRESS" => {
                    stack.push(
                        inst.get(1)
                            .ok_or_else(|| err("missing push value"))?
                            .clone(),
                    );
                }
                "LOAD_STATE" | "LOAD_RESOURCE_BALANCE" => {
                    let key = fieldname(inst, 1)?;
                    stack.push(
                        self.storage
                            .get(key)
                            .ok_or_else(|| err("unknown state"))?
                            .clone(),
                    );
                }
                "LOAD_ARG" => {
                    let key = fieldname(inst, 1)?;
                    stack.push(
                        self.args
                            .get(key)
                            .ok_or_else(|| err("unknown argument"))?
                            .clone(),
                    );
                }
                "LOAD_LOCAL" => {
                    let key = fieldname(inst, 1)?;
                    stack.push(
                        self.locals
                            .get(key)
                            .ok_or_else(|| err("unknown local"))?
                            .clone(),
                    );
                }
                "LOAD_CTX" => {
                    let key = fieldname(inst, 1)?;
                    stack.push(match key {
                        "caller" => json!(self.caller),
                        "block_height" => json!(self.height),
                        _ => return Err(err("unknown context")),
                    });
                }
                "STORE_STATE" => {
                    if invariant {
                        return Err(err("invariant attempted write"));
                    }
                    let name = fieldname(inst, 1)?;
                    let value = pop(&mut stack)?;
                    if !self.storage.contains_key(name) {
                        return Err(err("unknown storage field"));
                    }
                    self.storage.insert(name.to_owned(), value);
                }
                "STORE_LOCAL" => {
                    if invariant {
                        return Err(err("invariant attempted local write"));
                    }
                    let name = fieldname(inst, 1)?;
                    self.locals.insert(name.to_owned(), pop(&mut stack)?);
                }
                "UPDATE_LOCAL" => {
                    if invariant || inst.len() != 2 {
                        return Err(err("invalid scalar local update"));
                    }
                    let name = fieldname(inst, 1)?;
                    let next = pop(&mut stack)?;
                    let value = self.locals.get_mut(name)
                        .ok_or_else(|| err("missing scalar local"))?;
                    if !["u64", "bool", "address"].into_iter()
                        .any(|kind| check_kind(value, kind) && check_kind(&next, kind))
                    {
                        return Err(err("invalid scalar local update type"));
                    }
                    *value = next;
                }
                "NOT" => {
                    let value = pop(&mut stack)?;
                    stack.push(json!(!bval(&value)?));
                }
                "REQUIRE" => {
                    if !bval(&pop(&mut stack)?)? {
                        let reason = if invariant {
                            "FORTE invariant failed"
                        } else {
                            "require failed"
                        };
                        return Err(err(reason));
                    }
                }
                "SC_AND" | "SC_OR" => {
                    let lhs = bval(&pop(&mut stack)?)?;
                    let short = if op == "SC_AND" { !lhs } else { lhs };
                    let result = if short {
                        lhs
                    } else {
                        bval(
                            &self
                                .run(
                                    inst.get(1).ok_or_else(|| err("missing branch"))?,
                                    true,
                                    depth + 1,
                                    invariant,
                                    invgas,
                                    calls,
                                )?
                                .ok_or_else(|| err("missing expression result"))?,
                        )?
                    };
                    stack.push(json!(result));
                }
                "IF" | "IF_RESULT" | "BORROW_LOCAL" => {
                    if invariant {
                        return Err(err("invariant contains a statement block"));
                    }
                    let allowed = if op == "IF" { 3 } else { 4 };
                    if inst.len() != allowed {
                        return Err(err("invalid statement block"));
                    }
                    let arm = if op == "BORROW_LOCAL" || bval(&pop(&mut stack)?)? { 1 } else { 2 };
                    let before_locals: BTreeSet<String> = self.locals.keys().cloned().collect();
                    let before_tickets: BTreeSet<String> = self.tickets.keys().cloned().collect();
                    if op == "BORROW_LOCAL" {
                        let slot = fieldname(inst, 2)?;
                        let exclusive = match fieldname(inst, 3)? {
                            "shared" => false,
                            "exclusive" => true,
                            _ => return Err(err("invalid borrow kind")),
                        };
                        if !self.tickets.contains_key(slot)
                            || self.borrows.iter().any(|(name, held)| name == slot && (*held || exclusive))
                        {
                            return Err(err("invalid or conflicting bytecode borrow"));
                        }
                        self.borrows.push((slot.to_owned(), exclusive));
                    }
                    let nested = self.run(&inst[arm], false, depth + 1, false, invgas, calls);
                    if op == "BORROW_LOCAL" {
                        self.borrows.pop();
                    }
                    nested?;
                    if self.did_return {
                        if op == "IF_RESULT" {
                            return Err(err("branch result cannot return from the contract"));
                        }
                        return Ok(None);
                    }
                    let mut result = None;
                    if op == "IF_RESULT" {
                        let info = arr(&inst[3])?;
                        if info.len() != 4 {
                            return Err(err("invalid branch result descriptor"));
                        }
                        let dst = fieldname(info, 0)?;
                        let kind = fieldname(info, 1)?;
                        let source = fieldname(info, arm + 1)?;
                        if before_locals.contains(dst) || before_tickets.contains(dst) {
                            return Err(err("branch result destination already exists"));
                        }
                        let value = if kind == "resource" {
                            if self.borrows.iter().any(|(name, _)| name == source) {
                                return Err(err("cannot export borrowed resource"));
                            }
                            json!(self.tickets.remove(source).ok_or_else(|| err("resource result consumed"))?)
                        } else {
                            let value = self.locals.get(source).ok_or_else(|| err("missing branch result"))?;
                            if !check_kind(value, kind) {
                                return Err(err("invalid branch result kind"));
                            }
                            value.clone()
                        };
                        result = Some((dst, kind, value));
                    }
                    self.locals.retain(|name, _| before_locals.contains(name));
                    if self.tickets.keys().any(|name| !before_tickets.contains(name)) {
                        return Err(err("linear resource cannot escape its lexical scope"));
                    }
                    if let Some((dst, kind, value)) = result {
                        if kind == "resource" {
                            self.tickets.insert(dst.to_owned(), uval(&value)?);
                        } else {
                            self.locals.insert(dst.to_owned(), value);
                        }
                    }
                }
                "LOAD_BORROWED_BALANCE" | "READ_LOCAL_REF" => {
                    let slot = fieldname(inst, 1)?;
                    if invariant || inst.len() != 2
                        || (op == "READ_LOCAL_REF" && !self.borrows.iter().any(|(name, _)| name == slot))
                    {
                        return Err(err("invalid borrowed balance read"));
                    }
                    stack.push(json!(*self.tickets.get(slot).ok_or_else(|| err("missing borrowed ticket"))?));
                }
                "DRAIN_LOCAL" => {
                    let slot = fieldname(inst, 1)?;
                    let to = fieldname(inst, 2)?;
                    if invariant || inst.len() != 3
                        || !self.borrows.iter().any(|(name, exclusive)| name == slot && *exclusive)
                    {
                        return Err(err("invalid exclusive resource drain"));
                    }
                    let qty = uval(&pop(&mut stack)?)?;
                    let remaining = self.tickets.get(slot).and_then(|value| value.checked_sub(qty))
                        .ok_or_else(|| err("insufficient borrowed resource"))?;
                    let new_balance = take_u64(&mut self.storage, to)?.checked_add(qty)
                        .ok_or_else(|| err("resource overflow"))?;
                    self.tickets.insert(slot.to_owned(), remaining);
                    self.storage.insert(to.to_owned(), json!(new_balance));
                }
                "RETURN" => {
                    if invariant {
                        return Err(err("return in invariant"));
                    }
                    self.returned = Some(pop(&mut stack)?);
                    self.did_return = true;
                    if !self.tickets.is_empty() {
                        return Err(err("live resource escaped"));
                    }
                    return Ok(None);
                }
                "MOVE_RESOURCE" => {
                    if invariant {
                        return Err(err("invariant attempted resource write"));
                    }
                    let qty = uval(&pop(&mut stack)?)?;
                    let from = fieldname(inst, 1)?;
                    let to = fieldname(inst, 2)?;
                    if from == to {
                        return Err(err("invalid self resource move"));
                    }
                    let a = take_u64(&mut self.storage, from)?
                        .checked_sub(qty)
                        .ok_or_else(|| err("resource underflow"))?;
                    let b = take_u64(&mut self.storage, to)?
                        .checked_add(qty)
                        .ok_or_else(|| err("resource overflow"))?;
                    self.storage.insert(from.to_owned(), json!(a));
                    self.storage.insert(to.to_owned(), json!(b));
                }
                "TAKE_RESOURCE" => {
                    if invariant {
                        return Err(err("invariant attempted take"));
                    }
                    let qty = uval(&pop(&mut stack)?)?;
                    let from = fieldname(inst, 1)?;
                    let ticket = fieldname(inst, 2)?;
                    if self.tickets.contains_key(ticket) || self.locals.contains_key(ticket) {
                        return Err(err("duplicate resource ticket"));
                    }
                    let available = take_u64(&mut self.storage, from)?
                        .checked_sub(qty)
                        .ok_or_else(|| err("insufficient resource"))?;
                    self.storage.insert(from.to_owned(), json!(available));
                    self.tickets.insert(ticket.to_owned(), qty);
                }
                "PUT_RESOURCE" => {
                    if invariant {
                        return Err(err("invariant attempted put"));
                    }
                    let ticket = fieldname(inst, 1)?;
                    let to = fieldname(inst, 2)?;
                    if self.borrows.iter().any(|(name, _)| name == ticket) {
                        return Err(err("cannot consume resource during bytecode borrow"));
                    }
                    let qty = *self
                        .tickets
                        .get(ticket)
                        .ok_or_else(|| err("resource consumed"))?;
                    let dest = take_u64(&mut self.storage, to)?
                        .checked_add(qty)
                        .ok_or_else(|| err("resource overflow"))?;
                    self.storage.insert(to.to_owned(), json!(dest));
                    self.tickets.remove(ticket);
                }
                "EMIT" => {
                    if invariant {
                        return Err(err("invariant attempted event"));
                    }
                    if self.events.len() >= MAX_EVENTS_PER_CALL {
                        return Err(err("event limit exceeded"));
                    }
                    let event = fieldname(inst, 1)?;
                    let n = inst
                        .get(2)
                        .ok_or_else(|| err("missing event field count"))?
                        .as_u64()
                        .ok_or_else(|| err("invalid event arity"))?
                        as usize;
                    let defs = arr(field(&self.event_defs, event)?)?;
                    if n != defs.len() || n > stack.len() {
                        return Err(err("event argument mismatch"));
                    }
                    let mut fields = Map::new();
                    let values = stack.split_off(stack.len() - n);
                    for (d, val) in defs.iter().zip(values.into_iter()) {
                        fields.insert(
                            strval(arr(d)?.first().ok_or_else(|| err("missing event name"))?)?
                                .to_owned(),
                            val,
                        );
                    }
                    self.events.push(json!({"event":event,"fields":fields}));
                }
                "SEND_RESOURCE" => {
                    if !calls.resource_sends_enabled {
                        return Err(format!("unsupported opcode: {op}"));
                    }
                    if invariant || !self.can_send || !self.tickets.is_empty() || !self.borrows.is_empty() {
                        return Err(err("resource send requires an owner-only frame without live borrows or tickets"));
                    }
                    if inst.len() != 4 {
                        return Err(err("invalid SEND_RESOURCE operands"));
                    }
                    let source = fieldname(inst, 1)?;
                    let receiver = fieldname(inst, 2)?;
                    let destination = fieldname(inst, 3)?;
                    if !self.resource_fields.contains(source) {
                        return Err(err("resource source field is not declared"));
                    }
                    let quantity = uval(&pop(&mut stack)?)?;
                    let balance = take_u64(&mut self.storage, source)?;
                    if quantity == 0 || quantity > balance {
                        return Err(err("resource send amount must be positive and available"));
                    }
                    let used = calls.settle_resource(receiver, destination, quantity, self.limit - self.gas)?;
                    self.gas += used;
                    self.storage.insert(source.to_owned(), json!(balance - quantity));
                    self.sent_resource += u128::from(quantity);
                }
                "INVOKE" => {
                    if !self.tickets.is_empty() || !self.borrows.is_empty() {
                        return Err(err("cross-contract invoke forbidden with live linear resource"));
                    }
                    if invariant {
                        return Err(err("invariant attempted invocation"));
                    }
                    let target = fieldname(inst, 1)?;
                    let method = fieldname(inst, 2)?;
                    let spec = arr(inst
                        .get(3)
                        .ok_or_else(|| err("missing invocation arguments"))?)?;
                    let mut args = Map::new();
                    for param in spec.iter().rev() {
                        let param = arr(param)?;
                        let name = fieldname(param, 0)?;
                        let value = pop(&mut stack)?;
                        if !check_kind(&value, fieldname(param, 1)?)
                            || args.insert(name.to_owned(), value).is_some()
                        {
                            return Err(err("invalid invocation arguments"));
                        }
                    }
                    let remaining = self.limit - self.gas;
                    if remaining == 0 {
                        return Err(err("no gas for nested call"));
                    }
                    let caller = calls
                        .stack
                        .last()
                        .ok_or_else(|| err("missing invocation environment"))?
                        .clone();
                    let child = calls.invoke(
                        target,
                        method,
                        &Value::Object(args),
                        &caller,
                        self.height,
                        remaining,
                    )?;
                    let gas = uval(field(&child, "gas_used")?)?;
                    if gas == 0 || gas > remaining {
                        return Err(err("invalid child gas usage"));
                    }
                    self.gas += gas;
                    let events = arr(field(&child, "events")?)?;
                    if self.events.len() + events.len() > MAX_EVENTS_PER_CALL {
                        return Err(err("event emission limit exceeded"));
                    }
                    self.events.extend(events.iter().cloned());
                }
                "ADD" | "SUB" | "MUL" | "DIV" | "MOD" | "EQ" | "NE" | "LT" | "LE" | "GT" | "GE"
                | "AND" | "OR" => self.binary(op, &mut stack)?,
                _ => return Err(format!("unsupported opcode: {op}")),
            }
            if stack.len() > 64 {
                return Err(err("stack depth exceeded"));
            }
        }
        if expression {
            if stack.len() != 1 {
                return Err(err("invalid expression stack"));
            }
            let result = stack.remove(0);
            bval(&result)?;
            return Ok(Some(result));
        }
        if !stack.is_empty() {
            return Err(err("unbalanced statement stack"));
        }
        Ok(None)
    }
}

/// Execute either a standalone frame or a transaction with a contract snapshot.
pub fn execute(request: &Value) -> Result<Value, String> {
    let contracts = request.get("contracts").map(obj).transpose()?;
    let load = |target: &str| {
        contracts
            .and_then(|registry| registry.get(target))
            .cloned()
            .ok_or_else(|| err("cross-contract target not found"))
    };
    if let Some(registry) = contracts {
        let policies = request.get("asset_policies").map(obj).transpose()?;
        if let Some(policies) = policies {
            validate_asset_policies(registry, policies)?;
            let policy_lookup = |address: &str| {
                policies.get(address).cloned().ok_or_else(|| err("unknown asset policy"))
            };
            return execute_transaction(request, &load, Some(&policy_lookup), true);
        }
        return execute_transaction(request, &load, None, true);
    }
    let mut calls = CallState {
        load_contract: &load,
        storage: Map::new(),
        stack: Vec::new(),
        asset_policies: None,
        resource_sends_enabled: true,
    };
    execute_frame(request, &mut calls)
}

fn validate_asset_policies(
    contracts: &Map<String, Value>,
    policies: &Map<String, Value>,
) -> Result<(), String> {
    if contracts.len() > 32 {
        return Err(err("too many offline contracts"));
    }
    for (address, policy) in policies {
        let record = contracts.get(address).ok_or_else(|| err("unknown resource deployment"))?;
        let fields = obj(field(field(record, "program")?, "state")?)?;
        let asset = strval(field(policy, "asset")?)?;
        let sources = arr(field(policy, "accept_from")?)?;
        let unique: BTreeSet<_> = sources.iter().map(strval).collect::<Result<_, _>>()?;
        if !check_kind(&json!(address), "address")
            || obj(policy)?.len() != 2 || asset.is_empty() || sources.len() > 32
            || unique.len() != sources.len()
            || unique.iter().any(|source| *source == address.as_str() || !policies.contains_key(*source))
            || !fields.values().any(|def| def.get("type").and_then(Value::as_str) == Some("resource"))
        {
            return Err(err("invalid asset deployment policy"));
        }
    }
    Ok(())
}

/// Execute one atomic call with contract records loaded on demand.
pub fn execute_with_loader(
    request: &Value,
    load_contract: &dyn Fn(&str) -> Result<Value, String>,
) -> Result<Value, String> {
    // Consensus records have no authenticated asset settlement metadata yet.
    execute_transaction(request, load_contract, None, false)
}

/// Only use this path with policy records authenticated by chain state.
/// `resource_sends_enabled` is the consensus gate (genesis flag
/// `forte_resources`): false faults SEND_RESOURCE as an unsupported opcode.
pub fn execute_with_settlement(
    request: &Value,
    load_contract: &dyn Fn(&str) -> Result<Value, String>,
    load_policy: &dyn Fn(&str) -> Result<Value, String>,
    resource_sends_enabled: bool,
) -> Result<Value, String> {
    execute_transaction(request, load_contract, Some(load_policy), resource_sends_enabled)
}

fn execute_transaction(
    request: &Value,
    load_contract: &dyn Fn(&str) -> Result<Value, String>,
    asset_policies: Option<&dyn Fn(&str) -> Result<Value, String>>,
    resource_sends_enabled: bool,
) -> Result<Value, String> {
    let mut calls = CallState {
        load_contract,
        storage: Map::new(),
        stack: Vec::new(),
        asset_policies,
        resource_sends_enabled,
    };
    let target = field(request, "address")?;
    if !check_kind(target, "address") {
        return Err(err("invalid contract address"));
    }
    let result = calls.invoke(
        strval(target)?,
        strval(field(request, "function")?)?,
        field(request, "args")?,
        strval(field(request, "caller")?)?,
        uval(field(request, "block_height")?)?,
        uval(field(request, "gas_limit")?)?,
    )?;
    Ok(json!({
        "writes": calls.storage,
        "gas_used": result["gas_used"],
        "return_value": result["return_value"],
        "events": result["events"],
    }))
}

fn execute_frame(request: &Value, calls: &mut CallState<'_>) -> Result<Value, String> {
    let prog = field(request, "program")?;
    let version = uval(field(prog, "version")?)?;
    if !(1..=5).contains(&version) {
        return Err(err("unsupported FORTE native parity manifest"));
    }
    if version >= 4 {
        if strval(field(prog, "signatures")?)? != "auto"
            || strval(field(prog, "parallel")?)? != "auto"
        {
            return Err(err("invalid native quantum/parallel manifest"));
        }
    }
    if version == 5 && strval(field(prog, "compact_proof")?)? != "prefer_fn_dsa_1024" {
        return Err(err("invalid native compact-proof manifest"));
    }
    let funcs = field(prog, "functions")?;
    let name = strval(field(request, "function")?)?;
    let spec = field(funcs, name)?;
    let storage = obj(field(request, "storage")?)?.clone();
    let before_storage = storage.clone();
    let args = obj(field(request, "args")?)?.clone();
    let owner = strval(field(request, "owner")?)?;
    let caller = strval(field(request, "caller")?)?;
    let limit = uval(field(request, "gas_limit")?)?;
    let height = uval(field(request, "block_height")?)?;
    if !check_kind(&json!(caller), "address") || !check_kind(&json!(owner), "address") {
        return Err(err("bad execution context"));
    }
    if limit == 0 || limit > 2048 {
        return Err(err("gas limit outside protocol range"));
    }
    if strval(field(spec, "visibility")?)? == "owner" && owner != caller {
        return Err(err("owner-only function"));
    }
    if args.len() != obj(field(spec, "params")?)?.len() {
        return Err(err("argument count mismatch"));
    }
    for (key, kind) in obj(field(spec, "params")?)? {
        let supplied = args
            .get(key)
            .ok_or_else(|| err("missing function argument"))?;
        if !check_kind(supplied, strval(kind)?) {
            return Err(err("argument type mismatch"));
        }
    }
    let mut resource_before: u128 = 0;
    let mut resource_fields = BTreeSet::new();
    if storage.len() != obj(field(prog, "state")?)?.len() {
        return Err(err("storage schema mismatch"));
    }
    for (name, def) in obj(field(prog, "state")?)? {
        let kind = strval(field(def, "type")?)?;
        let item = storage
            .get(name)
            .ok_or_else(|| err("unknown storage field"))?;
        if !check_kind(item, kind) {
            return Err(err("storage type mismatch"));
        }
        if kind == "resource" {
            resource_before += uval(item)? as u128;
            resource_fields.insert(name.clone());
        }
    }
    let mut vm = Engine::new(storage, limit);
    vm.args = args;
    vm.caller = caller.to_owned();
    vm.height = height;
    vm.event_defs = prog.get("events").cloned().unwrap_or_else(|| json!({}));
    vm.resource_fields = resource_fields;
    vm.can_send = version >= 3 && spec.get("visibility").and_then(Value::as_str) == Some("owner")
        && spec.get("mode").and_then(Value::as_str) != Some("view");
    vm.run(field(spec, "code")?, false, 0, false, &mut 0, calls)?;
    if !vm.tickets.is_empty() {
        return Err(err("unconsumed resource"));
    }
    if spec.get("return_type").is_some_and(|kind| !kind.is_null()) && !vm.did_return {
        return Err(err("required return missing"));
    }
    let mut after: u128 = 0;
    for (key, def) in obj(field(prog, "state")?)? {
        let kind = strval(field(def, "type")?)?;
        let item = vm
            .storage
            .get(key)
            .ok_or_else(|| err("missing storage field"))?;
        if !check_kind(item, kind) {
            return Err(err("storage type violated"));
        }
        if kind == "resource" {
            after += uval(item)? as u128;
        }
    }
    if after + vm.sent_resource != resource_before {
        return Err(err("resource conservation violated"));
    }
    if spec.get("mode").and_then(Value::as_str) == Some("view")
        && (vm.storage != before_storage || !vm.events.is_empty())
    {
        return Err(err("native view function produced side effects"));
    }
    let mut invariant_gas = 0;
    if let Some(invariants) = prog.get("invariants") {
        for expression in arr(invariants)? {
            vm.run(expression, false, 0, true, &mut invariant_gas, calls)?;
        }
    }
    Ok(
        json!({"storage":vm.storage,"gas_used":vm.gas,"return_value":vm.returned,"events":vm.events}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn linear_take_put_and_invariants() {
        let prog = json!({"version":3,"state":{"free":{"type":"resource"},"escrow":{"type":"resource"}},
          "events":{},"invariants":[[["LOAD_RESOURCE_BALANCE","free"],["LOAD_RESOURCE_BALANCE","escrow"],["ADD"],["PUSH_UINT",100],["EQ"],["REQUIRE"]]],
          "functions":{"lock":{"visibility":"public","mode":"entry","params":{"n":"u64"},"return_type":"u64",
            "code":[["LOAD_ARG","n"],["TAKE_RESOURCE","free","ticket"],["PUT_RESOURCE","ticket","escrow"],["LOAD_RESOURCE_BALANCE","escrow"],["RETURN"]]}}});
        let req = json!({"program":prog,"storage":{"free":100,"escrow":0},"args":{"n":7},"function":"lock", "owner":"fort1aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","caller":"fort1aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","block_height":2,"gas_limit":500});
        let result = execute(&req).unwrap();
        assert_eq!(result["storage"]["free"], 93);
        assert_eq!(result["storage"]["escrow"], 7);
        assert_eq!(result["return_value"], 7);
        assert_eq!(result["gas_used"], 11);
    }
    #[test]
    fn reject_unbalanced_resources_and_out_of_gas() {
        let prog = json!({"version":3,"state":{"free":{"type":"resource"}},"events":{},"invariants":[],"functions":{"f":{"visibility":"public","mode":"entry","params":{},"return_type":null,"code":[["PUSH_UINT",1],["TAKE_RESOURCE","free","x"]]}}});
        let mut req = json!({"program":prog,"storage":{"free":5},"args":{},"function":"f","owner":"fort1aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","caller":"fort1aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","block_height":1,"gas_limit":500});
        assert!(execute(&req).is_err());
        req["gas_limit"] = json!(1);
        assert!(execute(&req).is_err());
    }
}

#[cfg(test)]
mod sdk019_parity {
    use super::*;

    #[test]
    fn matches_sdk_resource_results_and_gas() {
        let cases: Value = serde_json::from_str(r#"[{"name":"true-arm","request":{"address":"fort11111111111111111111111111111111111111111","contracts":{"fort11111111111111111111111111111111111111111":{"program":{"version":3,"name":"Vault","state":{"bank":{"type":"resource","initial":10},"escrow":{"type":"resource","initial":0}},"events":{},"invariants":[],"functions":{"run":{"visibility":"public","params":{"on":"bool","qty":"u64"},"code":[["LOAD_ARG","on"],["STORE_LOCAL","_forte_slot_1"],["LOAD_LOCAL","_forte_slot_1"],["IF_RESULT",[["PUSH_UINT",4],["TAKE_RESOURCE","bank","item"]],[["PUSH_UINT",2],["TAKE_RESOURCE","bank","item"]],["_forte_slot_2","resource","item","item"]],["BORROW_LOCAL",[["READ_LOCAL_REF","_forte_slot_2"],["LOAD_ARG","qty"],["GE"],["REQUIRE"],["LOAD_ARG","qty"],["DRAIN_LOCAL","_forte_slot_2","escrow"]],"_forte_slot_2","exclusive"],["PUT_RESOURCE","_forte_slot_2","bank"],["LOAD_RESOURCE_BALANCE","escrow"],["RETURN"]],"return_type":"u64","mode":"write","effects":{"reads":["bank","escrow"],"writes":["bank","escrow"],"events":[]}}},"code_hash":"2a40db2cf163fd77bf5a2b13d0cc2b3cf9d8263f77dd99d99fd17b594a0c1971"},"owner":"fort12222222222222222222222222222222222222222","storage":{"bank":10,"escrow":0}}},"caller":"fort12222222222222222222222222222222222222222","function":"run","args":{"on":true,"qty":3},"gas_limit":200,"block_height":1},"expected":{"writes":{"fort11111111111111111111111111111111111111111":{"bank":7,"escrow":3}},"gas_used":16,"return_value":3,"events":[]}},{"name":"false-arm","request":{"address":"fort11111111111111111111111111111111111111111","contracts":{"fort11111111111111111111111111111111111111111":{"program":{"version":3,"name":"Vault","state":{"bank":{"type":"resource","initial":10},"escrow":{"type":"resource","initial":0}},"events":{},"invariants":[],"functions":{"run":{"visibility":"public","params":{"on":"bool","qty":"u64"},"code":[["LOAD_ARG","on"],["STORE_LOCAL","_forte_slot_1"],["LOAD_LOCAL","_forte_slot_1"],["IF_RESULT",[["PUSH_UINT",4],["TAKE_RESOURCE","bank","item"]],[["PUSH_UINT",2],["TAKE_RESOURCE","bank","item"]],["_forte_slot_2","resource","item","item"]],["BORROW_LOCAL",[["READ_LOCAL_REF","_forte_slot_2"],["LOAD_ARG","qty"],["GE"],["REQUIRE"],["LOAD_ARG","qty"],["DRAIN_LOCAL","_forte_slot_2","escrow"]],"_forte_slot_2","exclusive"],["PUT_RESOURCE","_forte_slot_2","bank"],["LOAD_RESOURCE_BALANCE","escrow"],["RETURN"]],"return_type":"u64","mode":"write","effects":{"reads":["bank","escrow"],"writes":["bank","escrow"],"events":[]}}},"code_hash":"2a40db2cf163fd77bf5a2b13d0cc2b3cf9d8263f77dd99d99fd17b594a0c1971"},"owner":"fort12222222222222222222222222222222222222222","storage":{"bank":10,"escrow":0}}},"caller":"fort12222222222222222222222222222222222222222","function":"run","args":{"on":false,"qty":2},"gas_limit":200,"block_height":1},"expected":{"writes":{"fort11111111111111111111111111111111111111111":{"bank":8,"escrow":2}},"gas_used":16,"return_value":2,"events":[]}},{"name":"legacy-read","request":{"address":"fort11111111111111111111111111111111111111111","contracts":{"fort11111111111111111111111111111111111111111":{"program":{"version":3,"name":"Vault","state":{"bank":{"type":"resource","initial":10},"escrow":{"type":"resource","initial":0}},"events":{},"invariants":[],"functions":{"run":{"visibility":"public","params":{"on":"bool","qty":"u64"},"code":[["PUSH_UINT",3],["TAKE_RESOURCE","bank","old"],["LOAD_BORROWED_BALANCE","old"],["STORE_LOCAL","saved"],["PUT_RESOURCE","old","bank"],["LOAD_LOCAL","saved"],["RETURN"]],"return_type":"u64","mode":"write","effects":{"reads":["bank"],"writes":["bank"],"events":[]}}},"code_hash":"25798836df97e124873857bda1dc50ddbc61e3ab239a98905ce5e7379567d6d3"},"owner":"fort12222222222222222222222222222222222222222","storage":{"bank":10,"escrow":0}}},"caller":"fort12222222222222222222222222222222222222222","function":"run","args":{"on":false,"qty":0},"gas_limit":200,"block_height":1},"expected":{"writes":{"fort11111111111111111111111111111111111111111":{"bank":10,"escrow":0}},"gas_used":7,"return_value":3,"events":[]}}]"#).unwrap();
        for case in cases.as_array().unwrap() {
            let request = &case["request"];
            assert_eq!(execute(request).unwrap(), case["expected"], "{}", case["name"]);
        }
        let mut request = cases[0]["request"].clone();
        request["args"]["qty"] = json!(5);
        assert!(execute(&request).is_err());
    }
}
