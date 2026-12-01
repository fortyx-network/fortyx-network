//! The FORTE compiler proper: a streaming recursive-descent port of
//! SDK-2057's `Compiler` (with L1 behaviour kept wherever the two reference
//! lineages agree, and the DECISIONS.md rulings J1/J2 applied). The
//! traversal order of the reference is preserved statement by statement so
//! that error precedence — which error fires first on a faulty source —
//! matches the reference exactly.
//!
//! Scope (plan 案B): language core + send (E1) + helper (E4) + bounded
//! repeat/while (E5) + span errors (E6). Reference types / NLL / local
//! borrows (E2/E3) are out of scope: their syntax is parsed where the
//! reference parses it, but semantic paths unique to them are not
//! implemented (see the stage reports for the exact divergence list).

use crate::codeutil::{
    always_returns, analyze_effects, count_instructions, inst, inst0, inst_b, inst_code, inst_if,
    inst_s, inst_ss, inst_u, Code,
};
use crate::error::{CResult, CompileError};
use crate::json::Value;
use crate::lexer::{self, Token};
use crate::verify::{
    context_type, identifier, is_address, verify_program, STATE_TYPES, TYPES,
};
use std::collections::HashSet;

pub const MAX_FIELDS: usize = 32;
pub const MAX_FUNCTIONS: usize = 24;
pub const MAX_EVENTS: usize = 16;
pub const MAX_EVENT_FIELDS: usize = 6;
pub const MAX_INVARIANTS: usize = 16;
pub const MAX_PARAMS: usize = 8;
pub const MAX_REPEAT: u64 = 32;
pub const MAX_INSTRUCTIONS: usize = 512;
pub const MAX_NESTING: usize = 5;
pub const U64_MAX: u64 = u64::MAX;

#[derive(Clone, Debug, PartialEq)]
pub enum EnvEntry {
    /// ('arg', type)
    Arg(String),
    /// ('local', type, slot)
    Local(String, String),
    /// (slot, 'resource')
    Resource(String),
}

impl EnvEntry {
    pub fn typ(&self) -> &str {
        match self {
            EnvEntry::Arg(t) => t,
            EnvEntry::Local(t, _) => t,
            EnvEntry::Resource(_) => "resource",
        }
    }
    /// The VM slot for resource/local entries (entry[0] in the reference).
    pub fn slot(&self, name: &str) -> String {
        match self {
            EnvEntry::Resource(slot) => slot.clone(),
            EnvEntry::Local(_, slot) => slot.clone(),
            EnvEntry::Arg(_) => name.to_string(),
        }
    }
}

pub type Env = Vec<(String, EnvEntry)>;

pub fn env_get<'a>(env: &'a Env, name: &str) -> Option<&'a EnvEntry> {
    env.iter().find(|(k, _)| k == name).map(|(_, v)| v)
}

fn env_set(env: &mut Env, name: &str, entry: EnvEntry) {
    if let Some(slot) = env.iter_mut().find(|(k, _)| k == name) {
        slot.1 = entry;
    } else {
        env.push((name.to_string(), entry));
    }
}

pub fn is_reference_type(typ: &str) -> bool {
    typ.starts_with("ref ") || typ.starts_with("ref mut ")
}

fn is_mutable_scalar_reference(typ: &str) -> bool {
    matches!(typ, "ref mut u64" | "ref mut bool" | "ref mut address")
}

#[derive(Clone, Debug)]
struct FieldDef {
    typ: String,
    initial: Value,
}

#[derive(Clone, Debug)]
struct HelperDef {
    params: Vec<(String, String)>,
    body_start: usize,
    return_type: Option<String>,
}

#[derive(Clone, Debug)]
struct FnDef {
    visibility: String,
    params: Vec<(String, String)>,
    code: Code,
    return_type: Option<String>,
    mode: String,
    effects: crate::codeutil::Effects,
}

pub struct TypedCode {
    pub typ: String,
    pub ops: Code,
}

pub struct Compiler {
    toks: Vec<Token>,
    source_length: usize,
    source_names: HashSet<String>,
    slot_index: usize,
    pos: usize,
    fields: Vec<(String, FieldDef)>,
    functions: Vec<(String, FnDef)>,
    helpers: Vec<(String, HelperDef)>,
    helper_depth: Option<usize>,
    helper_start: Option<usize>,
    helper_expansions: usize,
    helper_return_type: Option<String>,
    helper_result: Option<String>,
    events: Vec<(String, Vec<(String, String)>)>,
    invariants: Vec<Code>,
    extended: bool,
    v3_used: bool,
    signature_policy: Option<String>,
    parallel_policy: Option<String>,
    compact_proof_profile: Option<String>,
    function_return: Option<String>,
    function_view: bool,
    expr_depth: usize,
    borrow_stack: Vec<(String, String)>,
}

impl Compiler {
    pub fn new(source: &str) -> CResult<Compiler> {
        let toks = lexer::tokenize(source)?;
        let source_names: HashSet<String> = toks.iter().map(|t| t.text.clone()).collect();
        Ok(Compiler {
            toks,
            source_length: lexer::source_length(source),
            source_names,
            slot_index: 0,
            pos: 0,
            fields: Vec::new(),
            functions: Vec::new(),
            helpers: Vec::new(),
            helper_depth: None,
            helper_start: None,
            helper_expansions: 0,
            helper_return_type: None,
            helper_result: None,
            events: Vec::new(),
            invariants: Vec::new(),
            extended: false,
            v3_used: false,
            signature_policy: None,
            parallel_policy: None,
            compact_proof_profile: None,
            function_return: None,
            function_view: false,
            expr_depth: 0,
            borrow_stack: Vec::new(),
        })
    }

    // ----- token stream primitives (reference: peek/take/eat/need/name) -----

    fn peek(&self) -> Option<&str> {
        self.toks.get(self.pos).map(|t| t.text.as_str())
    }

    fn peek_at(&self, index: usize) -> Option<&str> {
        self.toks.get(index).map(|t| t.text.as_str())
    }

    fn take(&mut self) -> CResult<String> {
        if self.pos >= self.toks.len() {
            return Err(CompileError::new(format!(
                "unexpected end of FORTE source at offset {}",
                self.source_length
            )));
        }
        let text = self.toks[self.pos].text.clone();
        self.pos += 1;
        Ok(text)
    }

    fn eat(&mut self, expected: &str) -> bool {
        if self.peek() == Some(expected) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn offset_of(&self, token_index: usize) -> usize {
        self.toks
            .get(token_index)
            .map(|t| t.start)
            .unwrap_or(self.source_length)
    }

    fn need(&mut self, expected: &str) -> CResult<()> {
        if self.eat(expected) {
            return Ok(());
        }
        let got = self.peek().unwrap_or("None").to_string();
        Err(CompileError::new(format!(
            "expected {expected}, got {got} at offset {}",
            self.offset_of(self.pos)
        )))
    }

    fn error_at(&self, message: &str, token_index: Option<usize>) -> CompileError {
        let index = token_index.unwrap_or(self.pos);
        CompileError::new(format!("{message} at offset {}", self.offset_of(index)))
    }

    fn name(&mut self) -> CResult<String> {
        let token = self.take()?;
        if !identifier(&token) {
            return Err(CompileError::new(format!(
                "invalid or reserved identifier {token} at offset {}",
                self.offset_of(self.pos - 1)
            )));
        }
        Ok(token)
    }

    /// Reference `type()`. Reference-type syntax is parsed (helper/let
    /// positions) even though E3 semantics are out of scope.
    fn typ(
        &mut self,
        allow_resource: bool,
        allow_reference: bool,
        allow_mutable_reference: bool,
    ) -> CResult<String> {
        if allow_reference && self.eat("ref") {
            if allow_mutable_reference && self.eat("mut") {
                let inner = self.typ(false, false, false)?;
                return Ok(format!("ref mut {inner}"));
            }
            let inner = self.typ(true, false, false)?;
            return Ok(format!("ref {inner}"));
        }
        let token = self.take()?;
        let allowed: &[&str] = if allow_resource { &STATE_TYPES } else { &TYPES };
        if !allowed.contains(&token.as_str()) {
            return Err(CompileError::new(format!(
                "unknown type {token} at offset {}",
                self.offset_of(self.pos - 1)
            )));
        }
        Ok(token)
    }

    fn uint_literal(&mut self, token: &str, token_index: usize) -> CResult<u64> {
        let digits = token.trim_start_matches('0');
        let digits = if digits.is_empty() { "0" } else { digits };
        if digits.len() > 20 {
            return Err(self.error_at("u64 literal overflow", Some(token_index)));
        }
        let value: u128 = digits.parse().unwrap_or(u128::MAX);
        if value > U64_MAX as u128 {
            return Err(self.error_at("u64 literal overflow", Some(token_index)));
        }
        Ok(value as u64)
    }

    /// Reference `literal()` for state initializers.
    fn literal(&mut self) -> CResult<(Value, String)> {
        let token = self.take()?;
        if token == "true" {
            return Ok((Value::Bool(true), "bool".to_string()));
        }
        if token == "false" {
            return Ok((Value::Bool(false), "bool".to_string()));
        }
        if token.bytes().all(|b| b.is_ascii_digit()) && !token.is_empty() {
            let value = self.uint_literal(&token, self.pos - 1)?;
            return Ok((Value::Int(value as i128), "u64".to_string()));
        }
        if token.len() >= 2 && token.starts_with('"') && token.ends_with('"') {
            let inner = &token[1..token.len() - 1];
            if is_address(inner) {
                return Ok((Value::Str(inner.to_string()), "address".to_string()));
            }
        }
        Err(CompileError::new("state initializer must be a typed literal"))
    }

    // ----- slot allocation (reference: generated_slot / local_slot) -----

    fn generated_slot(&mut self, slots: &mut HashSet<String>) -> String {
        loop {
            self.slot_index += 1;
            let candidate = format!("_forte_slot_{}", self.slot_index);
            if !self.source_names.contains(&candidate) {
                slots.insert(candidate.clone());
                return candidate;
            }
        }
    }

    fn local_slot(&mut self, name: &str, slots: &mut HashSet<String>) -> String {
        if !slots.contains(name) {
            slots.insert(name.to_string());
            return name.to_string();
        }
        self.generated_slot(slots)
    }

    // ----- borrow guard (reference: _guard_write, core modes only) -----

    fn guard_write(&self, fields: &[&str]) -> CResult<()> {
        for field in fields {
            if self
                .borrow_stack
                .iter()
                .any(|(name, mode)| name == field && mode == "shared")
            {
                return Err(CompileError::new(format!(
                    "cannot mutate state while immutably borrowed: {field}"
                )));
            }
        }
        Ok(())
    }

    fn field_type(&self, name: &str) -> Option<&str> {
        self.fields
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.typ.as_str())
    }

    // ----- top level (S-2: declarations) -----

    pub fn compile(mut self) -> CResult<Value> {
        self.need("contract")?;
        let contract_name = self.name()?;
        self.need("{")?;
        let mut seen_func = false;
        loop {
            if self.eat("}") {
                break;
            }
            if self.peek().is_none() {
                return Err(CompileError::new(format!(
                    "missing contract closing brace at offset {}",
                    self.source_length
                )));
            }
            if self.eat("signatures") {
                if seen_func {
                    return Err(CompileError::new(
                        "signature policies must precede functions",
                    ));
                }
                if self.eat("auto") {
                    if self.signature_policy.is_some() {
                        return Err(CompileError::new("duplicate signatures auto policy"));
                    }
                    self.need(";")?;
                    self.signature_policy = Some("auto".to_string());
                } else if self.eat("compact_proof") {
                    if self.compact_proof_profile.is_some() {
                        return Err(CompileError::new("duplicate compact_proof policy"));
                    }
                    self.need("prefer")?;
                    self.need("fn_dsa_1024")?;
                    self.need(";")?;
                    self.compact_proof_profile = Some("prefer_fn_dsa_1024".to_string());
                } else {
                    return Err(CompileError::new("unsupported signatures directive"));
                }
                self.extended = true;
            } else if self.eat("parallel") {
                if seen_func || self.parallel_policy.is_some() {
                    return Err(CompileError::new(
                        "parallel policy must appear once before functions",
                    ));
                }
                self.need("auto")?;
                self.need(";")?;
                self.parallel_policy = Some("auto".to_string());
                self.extended = true;
            } else if self.eat("state") {
                if seen_func {
                    return Err(CompileError::new(
                        "state declarations must precede functions",
                    ));
                }
                let field = self.name()?;
                if self.field_type(&field).is_some() {
                    return Err(CompileError::new("duplicate state field"));
                }
                self.need(":")?;
                let typ = self.typ(true, false, false)?;
                self.need("=")?;
                let (initial, actual) = self.literal()?;
                if typ != actual && !(typ == "resource" && actual == "u64") {
                    return Err(CompileError::new("state initializer type mismatch"));
                }
                self.need(";")?;
                self.fields.push((field, FieldDef { typ, initial }));
                if self.fields.len() > MAX_FIELDS {
                    return Err(CompileError::new("too many state fields"));
                }
            } else if self.eat("invariant") {
                self.extended = true;
                if seen_func {
                    return Err(CompileError::new("invariants must precede functions"));
                }
                self.need("(")?;
                let empty_env: Env = Vec::new();
                let condition = self.expr(&empty_env, 1)?;
                self.need(")")?;
                self.need(";")?;
                if condition.typ != "bool" {
                    return Err(CompileError::new("invariant must be boolean"));
                }
                if condition
                    .ops
                    .iter()
                    .any(|inst| crate::codeutil::op_of(inst) == "LOAD_CTX")
                {
                    return Err(CompileError::new(
                        "invariants must depend only on contract state",
                    ));
                }
                let mut flat: Vec<&Value> = Vec::new();
                crate::codeutil::flatten_code(&condition.ops, &mut flat);
                if flat
                    .iter()
                    .any(|inst| crate::codeutil::op_of(inst) == "LOAD_CTX")
                {
                    return Err(CompileError::new(
                        "invariants cannot use caller or block height",
                    ));
                }
                let mut rule = condition.ops;
                rule.push(inst0("REQUIRE"));
                self.invariants.push(rule);
                if self.invariants.len() > MAX_INVARIANTS {
                    return Err(CompileError::new("too many invariants"));
                }
            } else if self.eat("event") {
                self.extended = true;
                if seen_func {
                    return Err(CompileError::new(
                        "event declarations must precede functions",
                    ));
                }
                let event_name = self.name()?;
                if self.events.iter().any(|(n, _)| n == &event_name)
                    || self.field_type(&event_name).is_some()
                {
                    return Err(CompileError::new("duplicate event name"));
                }
                self.need("(")?;
                let mut event_fields: Vec<(String, String)> = Vec::new();
                if !self.eat(")") {
                    loop {
                        let field = self.name()?;
                        if event_fields.iter().any(|(n, _)| n == &field) {
                            return Err(CompileError::new("duplicate event field"));
                        }
                        self.need(":")?;
                        let field_type = self.typ(false, false, false)?;
                        event_fields.push((field, field_type));
                        if event_fields.len() > MAX_EVENT_FIELDS {
                            return Err(CompileError::new("too many event fields"));
                        }
                        if self.eat(")") {
                            break;
                        }
                        self.need(",")?;
                    }
                }
                self.need(";")?;
                self.events.push((event_name, event_fields));
                if self.events.len() > MAX_EVENTS {
                    return Err(CompileError::new("too many event declarations"));
                }
            } else if self.eat("helper") {
                seen_func = true;
                self.helper_declaration()?;
            } else {
                seen_func = true;
                let public = self.eat("pub");
                let view = self.eat("view");
                if view {
                    self.extended = true;
                }
                self.need("fn")?;
                let fun = self.name()?;
                if self.field_type(&fun).is_some()
                    || self.functions.iter().any(|(n, _)| n == &fun)
                    || self.events.iter().any(|(n, _)| n == &fun)
                    || self.helpers.iter().any(|(n, _)| n == &fun)
                {
                    return Err(CompileError::new("duplicate name"));
                }
                self.need("(")?;
                let mut params: Vec<(String, String)> = Vec::new();
                if !self.eat(")") {
                    loop {
                        let param = self.name()?;
                        if params.iter().any(|(n, _)| n == &param)
                            || self.field_type(&param).is_some()
                        {
                            return Err(CompileError::new("duplicate parameter"));
                        }
                        self.need(":")?;
                        let param_type = self.typ(false, false, false)?;
                        params.push((param, param_type));
                        if params.len() > MAX_PARAMS {
                            return Err(CompileError::new("too many parameters"));
                        }
                        if self.eat(")") {
                            break;
                        }
                        self.need(",")?;
                    }
                }
                let result_type = if self.eat("->") {
                    self.extended = true;
                    Some(self.typ(false, false, false)?)
                } else {
                    None
                };
                self.borrow_stack.clear();
                self.function_return = result_type.clone();
                self.function_view = view;
                let mut env: Env = params
                    .iter()
                    .map(|(p, t)| (p.clone(), EnvEntry::Arg(t.clone())))
                    .collect();
                let mut declared: HashSet<String> = params
                    .iter()
                    .map(|(p, _)| p.clone())
                    .chain(self.fields.iter().map(|(f, _)| f.clone()))
                    .collect();
                let mut live: HashSet<String> = HashSet::new();
                let mut slots: HashSet<String> =
                    params.iter().map(|(p, _)| p.clone()).collect();
                let code = self.block(
                    &mut env,
                    &mut declared,
                    0,
                    &mut live,
                    &mut slots,
                    false,
                )?;
                if result_type.is_some() && !always_returns(&code) {
                    return Err(CompileError::new(
                        "typed function must return on every path",
                    ));
                }
                let effects = analyze_effects(&code);
                if view && (!effects.writes.is_empty() || !effects.events.is_empty()) {
                    return Err(CompileError::new(
                        "view functions cannot mutate state or emit events",
                    ));
                }
                self.functions.push((
                    fun,
                    FnDef {
                        visibility: if public { "public" } else { "owner" }.to_string(),
                        params,
                        code,
                        return_type: result_type.clone(),
                        mode: if view { "view" } else { "write" }.to_string(),
                        effects,
                    },
                ));
                if self.functions.len() > MAX_FUNCTIONS {
                    return Err(CompileError::new("too many functions"));
                }
            }
        }
        if self.peek().is_some() {
            return Err(CompileError::new("trailing FORTE source"));
        }
        if self.functions.is_empty() {
            return Err(CompileError::new("contract needs at least one function"));
        }
        let program = self.assemble_program(contract_name)?;
        verify_program(&program)?;
        Ok(program)
    }

    /// S-5: program assembly, version determination, code_hash.
    fn assemble_program(self, contract_name: String) -> CResult<Value> {
        let state = Value::Object(
            self.fields
                .iter()
                .map(|(name, def)| {
                    (
                        name.clone(),
                        Value::obj(vec![
                            ("type".to_string(), Value::Str(def.typ.clone())),
                            ("initial".to_string(), def.initial.clone()),
                        ]),
                    )
                })
                .collect(),
        );
        let functions_full: Vec<(String, Value)> = self
            .functions
            .iter()
            .map(|(name, def)| {
                let params = Value::Object(
                    def.params
                        .iter()
                        .map(|(p, t)| (p.clone(), Value::Str(t.clone())))
                        .collect(),
                );
                let entry = Value::obj(vec![
                    (
                        "visibility".to_string(),
                        Value::Str(def.visibility.clone()),
                    ),
                    ("params".to_string(), params),
                    (
                        "code".to_string(),
                        Value::Array(def.code.clone()),
                    ),
                    (
                        "return_type".to_string(),
                        match &def.return_type {
                            Some(t) => Value::Str(t.clone()),
                            None => Value::Null,
                        },
                    ),
                    ("mode".to_string(), Value::Str(def.mode.clone())),
                    ("effects".to_string(), def.effects.to_value()),
                ]);
                (name.clone(), entry)
            })
            .collect();
        let mut program;
        if self.extended {
            let version: i128 =
                if self.signature_policy.is_some()
                    || self.parallel_policy.is_some()
                    || self.compact_proof_profile.is_some()
                {
                    if self.compact_proof_profile.is_some() {
                        5
                    } else {
                        4
                    }
                } else if self.v3_used {
                    3
                } else {
                    2
                };
            let events = Value::Object(
                self.events
                    .iter()
                    .map(|(name, fields)| {
                        (
                            name.clone(),
                            Value::Array(
                                fields
                                    .iter()
                                    .map(|(f, t)| {
                                        Value::Array(vec![
                                            Value::Str(f.clone()),
                                            Value::Str(t.clone()),
                                        ])
                                    })
                                    .collect(),
                            ),
                        )
                    })
                    .collect(),
            );
            let invariants = Value::Array(
                self.invariants
                    .iter()
                    .map(|rule| Value::Array(rule.clone()))
                    .collect(),
            );
            let mut pairs = vec![
                ("version".to_string(), Value::Int(version)),
                ("name".to_string(), Value::Str(contract_name)),
                ("state".to_string(), state),
                ("events".to_string(), events),
                ("invariants".to_string(), invariants),
                ("functions".to_string(), Value::Object(functions_full)),
            ];
            if version == 4 || version == 5 {
                if self.signature_policy.as_deref() != Some("auto") {
                    return Err(CompileError::new(
                        "v4 requires explicit signatures auto declaration",
                    ));
                }
                pairs.push((
                    "signatures".to_string(),
                    Value::Str(self.signature_policy.clone().unwrap()),
                ));
                pairs.push((
                    "parallel".to_string(),
                    Value::Str(
                        self.parallel_policy.clone().unwrap_or_else(|| "auto".to_string()),
                    ),
                ));
                if version == 5 {
                    pairs.push((
                        "compact_proof".to_string(),
                        Value::Str(self.compact_proof_profile.clone().unwrap()),
                    ));
                }
            }
            program = Value::Object(pairs);
        } else {
            let legacy: Vec<(String, Value)> = self
                .functions
                .iter()
                .map(|(name, def)| {
                    let params = Value::Object(
                        def.params
                            .iter()
                            .map(|(p, t)| (p.clone(), Value::Str(t.clone())))
                            .collect(),
                    );
                    (
                        name.clone(),
                        Value::obj(vec![
                            (
                                "visibility".to_string(),
                                Value::Str(def.visibility.clone()),
                            ),
                            ("params".to_string(), params),
                            ("code".to_string(), Value::Array(def.code.clone())),
                        ]),
                    )
                })
                .collect();
            program = Value::obj(vec![
                ("version".to_string(), Value::Int(1)),
                ("name".to_string(), Value::Str(contract_name)),
                ("state".to_string(), state),
                ("functions".to_string(), Value::Object(legacy)),
            ]);
        }
        let digest = crate::json::program_digest(&program);
        if let Value::Object(pairs) = &mut program {
            pairs.push(("code_hash".to_string(), Value::Str(digest)));
        }
        Ok(program)
    }

    // ----- helpers (E4) -----

    fn helper_declaration(&mut self) -> CResult<()> {
        self.need("fn")?;
        let name = self.name()?;
        if self.field_type(&name).is_some()
            || self.functions.iter().any(|(n, _)| n == &name)
            || self.events.iter().any(|(n, _)| n == &name)
            || self.helpers.iter().any(|(n, _)| n == &name)
        {
            return Err(self.error_at("duplicate helper name", Some(self.pos - 1)));
        }
        if self.helpers.len() >= MAX_FUNCTIONS {
            return Err(CompileError::new("too many helpers"));
        }
        let mut params: Vec<(String, String)> = Vec::new();
        self.need("(")?;
        if !self.eat(")") {
            loop {
                let param = self.name()?;
                if params.iter().any(|(n, _)| n == &param)
                    || self.field_type(&param).is_some()
                {
                    return Err(self.error_at(
                        "duplicate or reserved helper parameter",
                        Some(self.pos - 1),
                    ));
                }
                self.need(":")?;
                let kind = self.typ(true, true, true)?;
                params.push((param, kind));
                if params.len() > MAX_PARAMS {
                    return Err(CompileError::new("too many helper parameters"));
                }
                if self.eat(")") {
                    break;
                }
                self.need(",")?;
            }
        }
        let return_type = if self.eat("->") {
            Some(self.typ(true, true, true)?)
        } else {
            None
        };
        let body_start = self.pos;
        let mut env: Env = Vec::new();
        for (param, kind) in &params {
            if kind == "resource" {
                env.push((param.clone(), EnvEntry::Resource(param.clone())));
            } else if is_reference_type(kind) {
                env.push((param.clone(), EnvEntry::Local(kind.clone(), param.clone())));
            } else {
                env.push((param.clone(), EnvEntry::Arg(kind.clone())));
            }
        }
        let ownership: HashSet<String> = params
            .iter()
            .filter(|(_, kind)| kind == "resource")
            .map(|(param, _)| param.clone())
            .collect();
        let saved = (
            self.extended,
            self.v3_used,
            self.slot_index,
            self.function_view,
        );
        self.function_view = false;
        let mut slots: HashSet<String> = params.iter().map(|(p, _)| p.clone()).collect();
        let result = self.helper_body(
            &mut env,
            ownership,
            0,
            &mut slots,
            return_type.clone(),
        );
        self.extended = saved.0;
        self.v3_used = saved.1;
        self.slot_index = saved.2;
        self.function_view = saved.3;
        result?;
        self.helpers.push((
            name,
            HelperDef {
                params,
                body_start,
                return_type,
            },
        ));
        Ok(())
    }

    /// Reference `helper_body`: walks the helper's token range with the
    /// given environment; returns (code, result slot).
    fn helper_body(
        &mut self,
        env: &mut Env,
        mut live: HashSet<String>,
        depth: usize,
        slots: &mut HashSet<String>,
        return_type: Option<String>,
    ) -> CResult<(Code, Option<String>)> {
        let saved = (
            self.helper_depth,
            self.helper_start,
            self.helper_return_type.clone(),
            self.helper_result.clone(),
        );
        self.helper_depth = Some(depth);
        self.helper_start = Some(self.pos);
        self.helper_return_type = return_type.clone();
        self.helper_result = None;
        let mut declared: HashSet<String> = env
            .iter()
            .map(|(n, _)| n.clone())
            .chain(self.fields.iter().map(|(f, _)| f.clone()))
            .collect();
        let outcome = self.block(env, &mut declared, depth, &mut live, slots, true);
        let result = outcome.and_then(|code| {
            count_instructions(&code)?;
            if !live.is_empty() {
                return Err(CompileError::new(
                    "helper must consume every resource parameter",
                ));
            }
            if return_type.is_some() && self.helper_result.is_none() {
                return Err(CompileError::new("typed helper requires a tail return"));
            }
            Ok((code, self.helper_result.clone()))
        });
        self.helper_depth = saved.0;
        self.helper_start = saved.1;
        self.helper_return_type = saved.2;
        self.helper_result = saved.3;
        result
    }

    /// Reference `helper_call`. Returns (code, result slot, return type).
    fn helper_call(
        &mut self,
        env: &Env,
        depth: usize,
        live: &mut HashSet<String>,
        slots: &mut HashSet<String>,
        binding: bool,
        expected: Option<&str>,
    ) -> CResult<(Code, Option<String>, Option<String>)> {
        let name = self.name()?;
        let helper = match self.helpers.iter().find(|(n, _)| n == &name) {
            Some((_, def)) => def.clone(),
            None => {
                return Err(self.error_at(
                    &format!("unknown or not-yet-declared helper: {name}"),
                    Some(self.pos - 1),
                ));
            }
        };
        if let Some(start) = self.helper_start {
            if helper.body_start >= start {
                return Err(self.error_at(
                    "helper can only call an earlier declaration",
                    Some(self.pos - 1),
                ));
            }
        }
        let return_type = helper.return_type.clone();
        let mismatch = binding != return_type.is_some()
            || (expected.is_some() && expected != return_type.as_deref())
            || (matches!(&return_type, Some(rt) if rt == "resource" || is_reference_type(rt))
                && expected.is_none());
        if mismatch {
            return Err(self.error_at(
                "helper return type does not match call binding",
                Some(self.pos - 1),
            ));
        }
        self.need("(")?;
        let mut helper_env: Env = Vec::new();
        let mut moved: HashSet<String> = HashSet::new();
        let mut setup: Code = Vec::new();
        for (index, (param, kind)) in helper.params.iter().enumerate() {
            if index > 0 {
                self.need(",")?;
            }
            let arg_index = self.pos;
            if kind == "resource" {
                let source = self.name()?;
                if !live.contains(&source) || moved.contains(&source) {
                    return Err(self.error_at(
                        "helper requires one live resource per argument",
                        Some(arg_index),
                    ));
                }
                moved.insert(source.clone());
                let entry = env_get(env, &source).cloned().unwrap_or(EnvEntry::Resource(
                    source.clone(),
                ));
                helper_env.push((param.clone(), entry));
            } else if is_reference_type(kind) {
                let source = self.name()?;
                let entry = env_get(env, &source).cloned();
                if entry.as_ref().map(|e| e.typ()) != Some(kind.as_str()) {
                    let message = if kind == "ref resource" {
                        "helper requires a borrowed resource alias".to_string()
                    } else {
                        format!("helper requires {kind} alias")
                    };
                    return Err(self.error_at(&message, Some(arg_index)));
                }
                helper_env.push((param.clone(), entry.unwrap()));
            } else {
                let value = self.expr(env, 1)?;
                if value.typ != *kind {
                    return Err(self.error_at("helper argument type mismatch", Some(arg_index)));
                }
                let slot = self.generated_slot(slots);
                setup.extend(value.ops);
                setup.push(inst_s("STORE_LOCAL", &slot));
                helper_env.push((param.clone(), EnvEntry::Local(kind.clone(), slot)));
            }
        }
        self.need(")")?;
        self.need(";")?;
        self.helper_expansions += 1;
        if self.helper_expansions > MAX_INSTRUCTIONS {
            return Err(CompileError::new("helper expansion budget exceeded"));
        }
        let resume = self.pos;
        let ownership: HashSet<String> = helper
            .params
            .iter()
            .filter(|(_, kind)| kind == "resource")
            .map(|(param, _)| param.clone())
            .collect();
        self.pos = helper.body_start;
        let outcome = self.helper_body(
            &mut helper_env,
            ownership,
            depth + 1,
            slots,
            return_type.clone(),
        );
        self.pos = resume;
        let (body, result_slot) = outcome?;
        for name in &moved {
            live.remove(name);
        }
        let mut code = setup;
        code.extend(body);
        Ok((code, result_slot, return_type))
    }
}

// ---------------------------------------------------------------------------
// Statement and expression compilation (second impl block)
// ---------------------------------------------------------------------------

enum Flow {
    /// Run the per-statement instruction count check at the loop bottom.
    Normal,
    /// Python `continue`: skip the per-statement count check.
    SkipCount,
}

impl Compiler {
    /// Reference `block()`. S-2/S-3/S-4 checks run in the reference's
    /// traversal order; `live` is the linear-resource set (S-4).
    #[allow(clippy::too_many_arguments)]
    fn block(
        &mut self,
        env: &mut Env,
        declared: &mut HashSet<String>,
        depth: usize,
        live: &mut HashSet<String>,
        slots: &mut HashSet<String>,
        helper_tail: bool,
    ) -> CResult<Code> {
        if depth > MAX_NESTING {
            return Err(CompileError::new("too deeply nested"));
        }
        self.need("{")?;
        let entry_live: HashSet<String> = live.clone();
        let mut code: Code = Vec::new();
        loop {
            let previous_token = self.pos;
            if self.eat("}") {
                break;
            }
            // J1 (DECISIONS.md): a statement after a guaranteed return is
            // rejected, in helpers via the result slot as well.
            if self.helper_result.is_some() || (!code.is_empty() && always_returns(&code)) {
                return Err(CompileError::new(
                    "unreachable statement after guaranteed return",
                ));
            }
            if self.peek().is_none() {
                return Err(CompileError::new("unterminated block"));
            }
            let flow = self.statement(
                env,
                declared,
                depth,
                live,
                slots,
                helper_tail,
                &mut code,
                previous_token,
            )?;
            if matches!(flow, Flow::Normal) {
                count_instructions(&code)?;
            }
        }
        if live.difference(&entry_live).next().is_some() {
            return Err(CompileError::new(
                "linear resource cannot escape its lexical scope",
            ));
        }
        if depth == 0 && !live.is_empty() {
            return Err(CompileError::new("linear resource left unconsumed"));
        }
        Ok(code)
    }

    #[allow(clippy::too_many_arguments)]
    fn statement(
        &mut self,
        env: &mut Env,
        declared: &mut HashSet<String>,
        depth: usize,
        live: &mut HashSet<String>,
        slots: &mut HashSet<String>,
        helper_tail: bool,
        code: &mut Code,
        previous_token: usize,
    ) -> CResult<Flow> {
        // borrow / borrow_mut (state-field borrows; local borrows are E3)
        if matches!(self.peek(), Some("borrow") | Some("borrow_mut")) {
            let keyword = self.take()?;
            let mode = if keyword == "borrow_mut" {
                "exclusive"
            } else {
                "shared"
            };
            let field = self.name()?;
            if env_get(env, &field).is_some() || self.field_type(&field).is_none() {
                // In the core language a borrow names a state field; local
                // borrows (E3) are out of scope, matching the L1 message.
                return Err(CompileError::new("borrow requires an existing state field"));
            }
            if mode == "exclusive" && self.function_view {
                return Err(CompileError::new("view cannot take exclusive borrow"));
            }
            if self.borrow_stack.iter().any(|(name, held)| {
                name == &field && (mode == "exclusive" || held != "shared")
            }) {
                return Err(CompileError::new(format!(
                    "conflicting state field borrow: {field}"
                )));
            }
            self.extended = true;
            self.borrow_stack
                .push((field.clone(), mode.to_string()));
            let mut nested_env = env.clone();
            let mut nested_declared = declared.clone();
            let inner = self.block(
                &mut nested_env,
                &mut nested_declared,
                depth + 1,
                live,
                slots,
                false,
            );
            self.borrow_stack.pop();
            code.extend(inner?);
            return Ok(Flow::Normal);
        }
        if self.eat("let") {
            return self.stmt_let(env, declared, depth, live, slots, code);
        }
        if self.eat("set") {
            let field = self.name()?;
            if self.field_type(&field).is_none() {
                return Err(CompileError::new(
                    "set only writes declared state or a mutable state alias",
                ));
            }
            let expected = self.field_type(&field).unwrap().to_string();
            if expected == "resource" {
                return Err(CompileError::new(
                    "resource cannot be copied or directly assigned; use move",
                ));
            }
            self.guard_write(&[&field])?;
            if self.function_view {
                return Err(CompileError::new("view function cannot write state"));
            }
            self.need("=")?;
            let expr_start = self.pos;
            let value = self.expr(env, 1)?;
            if value.typ != expected {
                return Err(self.error_at("state assignment type mismatch", Some(expr_start)));
            }
            self.need(";")?;
            code.extend(value.ops);
            code.push(inst_s("STORE_STATE", &field));
            return Ok(Flow::Normal);
        }
        if self.eat("move") {
            if self.function_view {
                return Err(CompileError::new("view function cannot move resources"));
            }
            let source = self.name()?;
            self.need("->")?;
            let destination = self.name()?;
            if source == destination
                || self.field_type(&source) != Some("resource")
                || self.field_type(&destination) != Some("resource")
            {
                return Err(CompileError::new(
                    "move requires two different resource state fields",
                ));
            }
            self.need("(")?;
            let quantity = self.expr(env, 1)?;
            self.need(")")?;
            self.need(";")?;
            if quantity.typ != "u64" {
                return Err(CompileError::new("move quantity must be u64"));
            }
            self.guard_write(&[&source, &destination])?;
            code.extend(quantity.ops);
            code.push(inst_ss("MOVE_RESOURCE", &source, &destination));
            return Ok(Flow::Normal);
        }
        if self.eat("drain") {
            // E3: no core environment can hold a 'ref mut resource' entry,
            // so the reference's first check always fires.
            let alias_index = self.pos;
            let _alias = self.name()?;
            return Err(self.error_at(
                "drain requires an exclusive resource alias",
                Some(alias_index),
            ));
        }
        if self.eat("put") {
            self.extended = true;
            self.v3_used = true;
            if self.function_view {
                return Err(CompileError::new("view cannot move assets"));
            }
            let item_index = self.pos;
            let item = self.name()?;
            self.need("->")?;
            let dst = self.name()?;
            self.need(";")?;
            if !live.contains(&item) {
                return Err(self.error_at(
                    "put must consume one live resource (unknown or already moved)",
                    Some(item_index),
                ));
            }
            if self.field_type(&dst) != Some("resource") {
                return Err(self.error_at(
                    "put requires a resource state destination",
                    Some(item_index + 2),
                ));
            }
            self.guard_write(&[&dst])?;
            live.remove(&item);
            let slot = env_get(env, &item)
                .map(|e| e.slot(&item))
                .unwrap_or_else(|| item.clone());
            code.push(inst_ss("PUT_RESOURCE", &slot, &dst));
            return Ok(Flow::Normal);
        }
        if self.eat("call") {
            let (call_code, _, _) =
                self.helper_call(env, depth, live, slots, false, None)?;
            code.extend(call_code);
            return Ok(Flow::Normal);
        }
        if self.eat("send") {
            if self.helper_depth.is_some()
                || self.function_view
                || !live.is_empty()
                || !self.borrow_stack.is_empty()
            {
                return Err(self.error_at(
                    "resource send requires a write function with no live locals or borrows",
                    Some(previous_token),
                ));
            }
            self.extended = true;
            self.v3_used = true;
            let source_index = self.pos;
            let source = self.name()?;
            if self.field_type(&source) != Some("resource") {
                return Err(self.error_at(
                    "send requires a resource state field",
                    Some(source_index),
                ));
            }
            self.need("->")?;
            let target = self.take()?;
            let target_inner = strip_quotes(&target);
            if !target.starts_with('"') || !is_address(target_inner) {
                return Err(self.error_at(
                    "send requires a literal contract address",
                    Some(self.pos - 1),
                ));
            }
            self.need(".")?;
            let destination = self.name()?;
            self.need("(")?;
            let quantity = self.expr(env, 1)?;
            self.need(")")?;
            self.need(";")?;
            if quantity.typ != "u64" {
                return Err(self.error_at("send quantity must be u64", Some(source_index)));
            }
            code.extend(quantity.ops);
            code.push(inst(vec![
                Value::Str("SEND_RESOURCE".to_string()),
                Value::Str(source),
                Value::Str(target_inner.to_string()),
                Value::Str(destination),
            ]));
            return Ok(Flow::Normal);
        }
        if self.eat("invoke") {
            if self.helper_depth.is_some() {
                return Err(CompileError::new(
                    "cross-contract invoke forbidden in helper",
                ));
            }
            self.extended = true;
            self.v3_used = true;
            if self.function_view {
                return Err(CompileError::new("view cannot invoke another contract"));
            }
            if !self.borrow_stack.is_empty() {
                return Err(CompileError::new(
                    "cross-contract invoke forbidden while borrowed",
                ));
            }
            if !live.is_empty() {
                return Err(CompileError::new(
                    "cross-contract invoke forbidden with live linear resource",
                ));
            }
            let target = self.take()?;
            let target_inner = strip_quotes(&target);
            if !target.starts_with('"') || !is_address(target_inner) {
                return Err(CompileError::new(
                    "invoke requires a literal contract address",
                ));
            }
            self.need(".")?;
            let method = self.name()?;
            self.need("(")?;
            let mut arg_spec: Vec<Value> = Vec::new();
            if !self.eat(")") {
                loop {
                    let arg_name = self.name()?;
                    if arg_spec.iter().any(|pair| {
                        matches!(pair, Value::Array(p) if p[0].as_str() == Some(arg_name.as_str()))
                    }) {
                        return Err(CompileError::new("duplicate invoke argument"));
                    }
                    self.need("=")?;
                    let value = self.expr(env, 1)?;
                    code.extend(value.ops);
                    arg_spec.push(Value::Array(vec![
                        Value::Str(arg_name),
                        Value::Str(value.typ),
                    ]));
                    if arg_spec.len() > MAX_PARAMS {
                        return Err(CompileError::new("too many invoke arguments"));
                    }
                    if self.eat(")") {
                        break;
                    }
                    self.need(",")?;
                }
            }
            self.need(";")?;
            code.push(inst(vec![
                Value::Str("INVOKE".to_string()),
                Value::Str(target_inner.to_string()),
                Value::Str(method),
                Value::Array(arg_spec),
            ]));
            return Ok(Flow::Normal);
        }
        if self.eat("require") {
            self.need("(")?;
            let value = self.expr(env, 1)?;
            self.need(")")?;
            self.need(";")?;
            if value.typ != "bool" {
                return Err(CompileError::new("require expects bool"));
            }
            code.extend(value.ops);
            code.push(inst0("REQUIRE"));
            return Ok(Flow::Normal);
        }
        if self.eat("emit") {
            self.extended = true;
            if self.function_view {
                return Err(CompileError::new("view function cannot emit events"));
            }
            let event_name = self.name()?;
            let event_fields = match self.events.iter().find(|(n, _)| n == &event_name) {
                Some((_, fields)) => fields.clone(),
                None => return Err(CompileError::new("unknown event")),
            };
            self.need("(")?;
            for (i, (_, field_type)) in event_fields.iter().enumerate() {
                if i > 0 {
                    self.need(",")?;
                }
                let expr_start = self.pos;
                let value = self.expr(env, 1)?;
                if value.typ != *field_type {
                    return Err(self.error_at(
                        "event argument type mismatch",
                        Some(expr_start),
                    ));
                }
                code.extend(value.ops);
            }
            self.need(")")?;
            self.need(";")?;
            code.push(inst(vec![
                Value::Str("EMIT".to_string()),
                Value::Str(event_name),
                Value::Int(event_fields.len() as i128),
            ]));
            return Ok(Flow::Normal);
        }
        if self.eat("return") {
            return self.stmt_return(env, live, slots, helper_tail, code);
        }
        if matches!(self.peek(), Some("repeat") | Some("while")) {
            let expansion = self.bounded_loop(env, declared, depth, live, slots, code)?;
            code.extend(expansion);
            return Ok(Flow::Normal);
        }
        if self.eat("if") {
            return self.stmt_if(env, declared, depth, live, slots, helper_tail, code);
        }
        let peeked = self.peek().unwrap_or("None").to_string();
        Err(CompileError::new(format!("unsupported statement {peeked}")))
    }

    fn stmt_let(
        &mut self,
        env: &mut Env,
        declared: &mut HashSet<String>,
        depth: usize,
        live: &mut HashSet<String>,
        slots: &mut HashSet<String>,
        code: &mut Code,
    ) -> CResult<Flow> {
        let var = self.name()?;
        if declared.contains(&var)
            || context_type(&var).is_some()
            || self.field_type(&var).is_some()
        {
            return Err(self.error_at("duplicate or reserved local", Some(self.pos - 1)));
        }
        let kind: Option<String> = if self.eat(":") {
            Some(self.typ(true, true, true)?)
        } else {
            None
        };
        self.need("=")?;
        // Contextual `call`: a helper invocation binding.
        if self.peek() == Some("call")
            && self.peek_at(self.pos + 2) == Some("(")
        {
            self.take()?;
            let (call_code, slot, actual) =
                self.helper_call(env, depth, live, slots, true, kind.as_deref())?;
            code.extend(call_code);
            declared.insert(var.clone());
            let slot = slot.unwrap_or_default();
            if actual.as_deref() == Some("resource") {
                env_set(env, &var, EnvEntry::Resource(slot));
                live.insert(var);
            } else {
                let actual = actual.unwrap_or_default();
                env_set(env, &var, EnvEntry::Local(actual, slot));
            }
            return Ok(Flow::Normal);
        }
        if let Some(kind) = &kind {
            if is_mutable_scalar_reference(kind) {
                return Err(self.error_at(
                    "mutable reference binding requires a helper call",
                    None,
                ));
            }
            if is_reference_type(kind) {
                // E3 reference binding (`let x: ref T = ref y;`): the
                // reference's own checks run in the reference's order.
                self.need("ref")?;
                let source_index = self.pos;
                let source = self.name()?;
                self.need(";")?;
                let referent = kind.strip_prefix("ref ").unwrap_or(kind);
                let entry = env_get(env, &source).cloned();
                let entry = match entry {
                    Some(e) if e.typ() == kind || e.typ() == referent => e,
                    _ => {
                        return Err(self.error_at(
                            &format!("reference binding requires an in-scope {referent}"),
                            Some(source_index),
                        ));
                    }
                };
                if kind == "ref resource" && entry.typ() != kind {
                    return Err(self.error_at(
                        "owned resources require a scoped borrow",
                        Some(source_index),
                    ));
                }
                let entry = if entry.typ() == kind {
                    entry
                } else {
                    EnvEntry::Local(kind.clone(), entry.slot(&source))
                };
                env_set(env, &var, entry);
                declared.insert(var);
                return Ok(Flow::Normal);
            }
            if kind == "resource" {
                if self.function_view {
                    return Err(CompileError::new("view function cannot take resources"));
                }
                self.extended = true;
                self.v3_used = true;
                if self.eat("move") {
                    let source_index = self.pos;
                    let source = self.name()?;
                    self.need(";")?;
                    if !live.contains(&source) {
                        return Err(self.error_at(
                            "move requires one live resource (unknown or already moved)",
                            Some(source_index),
                        ));
                    }
                    let entry = env_get(env, &source).cloned().unwrap();
                    env_set(env, &var, entry);
                    declared.insert(var.clone());
                    live.remove(&source);
                    live.insert(var);
                    return Ok(Flow::SkipCount);
                }
                self.need("take")?;
                let src = self.name()?;
                if self.field_type(&src) != Some("resource") {
                    return Err(CompileError::new("take needs resource state"));
                }
                self.need("(")?;
                let quantity = self.expr(env, 1)?;
                self.need(")")?;
                self.need(";")?;
                if quantity.typ != "u64" {
                    return Err(CompileError::new("take quantity must be u64"));
                }
                self.guard_write(&[&src])?;
                code.extend(quantity.ops);
                let slot = self.local_slot(&var, slots);
                code.push(inst_ss("TAKE_RESOURCE", &src, &slot));
                env_set(env, &var, EnvEntry::Resource(slot));
                declared.insert(var.clone());
                live.insert(var);
                return Ok(Flow::Normal);
            }
        }
        let expr_start = self.pos;
        let value = self.expr(env, 1)?;
        if let Some(kind) = &kind {
            if value.typ != *kind {
                return Err(self.error_at("let initializer type mismatch", Some(expr_start)));
            }
        }
        let kind = kind.unwrap_or_else(|| value.typ.clone());
        self.need(";")?;
        code.extend(value.ops);
        let slot = self.local_slot(&var, slots);
        code.push(inst_s("STORE_LOCAL", &slot));
        env_set(env, &var, EnvEntry::Local(kind, slot));
        declared.insert(var);
        Ok(Flow::Normal)
    }

    fn stmt_return(
        &mut self,
        env: &mut Env,
        live: &mut HashSet<String>,
        slots: &mut HashSet<String>,
        helper_tail: bool,
        code: &mut Code,
    ) -> CResult<Flow> {
        if self.helper_depth.is_some() {
            let result_type = match self.helper_return_type.clone() {
                Some(t) => t,
                None => {
                    return Err(CompileError::new("return requires a declared return type"));
                }
            };
            if !helper_tail {
                return Err(CompileError::new(format!(
                    "{result_type} helper return must be at the end of its outermost block"
                )));
            }
            let result_index = self.pos;
            if result_type == "resource" {
                let item = self.name()?;
                self.need(";")?;
                if !live.contains(&item) {
                    return Err(self.error_at(
                        "helper must return a live resource",
                        Some(result_index),
                    ));
                }
                if live.len() != 1 {
                    return Err(self.error_at(
                        "other resources must be consumed before helper return",
                        Some(result_index),
                    ));
                }
                live.remove(&item);
                let slot = env_get(env, &item)
                    .map(|e| e.slot(&item))
                    .unwrap_or_else(|| item.clone());
                self.helper_result = Some(slot);
            } else if is_reference_type(&result_type) {
                let item = self.name()?;
                self.need(";")?;
                let entry = env_get(env, &item).cloned();
                match entry {
                    Some(e) if e.typ() == result_type => {
                        if !live.is_empty() {
                            return Err(self.error_at(
                                "resources must be consumed before helper return",
                                Some(result_index),
                            ));
                        }
                        self.helper_result = Some(e.slot(&item));
                    }
                    _ => {
                        return Err(self.error_at(
                            "reference return type mismatch",
                            Some(result_index),
                        ));
                    }
                }
            } else {
                let value = self.expr(env, 1)?;
                self.need(";")?;
                if value.typ != result_type {
                    return Err(self.error_at(
                        "helper return type mismatch",
                        Some(result_index),
                    ));
                }
                if !live.is_empty() {
                    return Err(self.error_at(
                        "resources must be consumed before helper return",
                        Some(result_index),
                    ));
                }
                let slot = self.generated_slot(slots);
                code.extend(value.ops);
                code.push(inst_s("STORE_LOCAL", &slot));
                self.helper_result = Some(slot);
            }
            return Ok(Flow::SkipCount);
        }
        self.extended = true;
        if self.function_return.is_none() {
            return Err(CompileError::new("return requires a declared return type"));
        }
        let expected = self.function_return.clone().unwrap();
        let expr_start = self.pos;
        let value = self.expr(env, 1)?;
        if value.typ != expected {
            return Err(self.error_at("return type mismatch", Some(expr_start)));
        }
        self.need(";")?;
        if !live.is_empty() {
            return Err(CompileError::new(
                "linear resource must be consumed before return",
            ));
        }
        code.extend(value.ops);
        code.push(inst0("RETURN"));
        Ok(Flow::Normal)
    }

    fn stmt_if(
        &mut self,
        env: &mut Env,
        declared: &mut HashSet<String>,
        depth: usize,
        live: &mut HashSet<String>,
        slots: &mut HashSet<String>,
        helper_tail: bool,
        code: &mut Code,
    ) -> CResult<Flow> {
        self.need("(")?;
        let condition = self.expr(env, 1)?;
        self.need(")")?;
        if condition.typ != "bool" {
            return Err(CompileError::new("if expects bool"));
        }
        let mut live1 = live.clone();
        let mut live2 = live.clone();
        let mut env1 = env.clone();
        let mut declared1 = declared.clone();
        let mut slots1 = slots.clone();
        let branch1 = self.block(
            &mut env1,
            &mut declared1,
            depth + 1,
            &mut live1,
            &mut slots1,
            helper_tail,
        )?;
        let returned1 = self.helper_result.take();
        let branch2 = if self.eat("else") {
            let mut env2 = env.clone();
            let mut declared2 = declared.clone();
            let mut slots2 = slots.clone();
            let code2 = self.block(
                &mut env2,
                &mut declared2,
                depth + 1,
                &mut live2,
                &mut slots2,
                helper_tail,
            )?;
            code2
        } else {
            Vec::new()
        };
        let returned2 = self.helper_result.take();
        if returned1.is_some() || returned2.is_some() {
            if returned1.is_none() || returned2.is_none() {
                return Err(CompileError::new(
                    "helper branch return must be at the end and occur in both arms",
                ));
            }
            let returned1 = returned1.unwrap();
            let returned2 = returned2.unwrap();
            live.clear();
            code.extend(condition.ops);
            if self
                .helper_return_type
                .as_deref()
                .map(is_reference_type)
                .unwrap_or(false)
            {
                if returned1 != returned2 {
                    return Err(CompileError::new(
                        "reference branches must return the same referent",
                    ));
                }
                self.helper_result = Some(returned1);
                code.push(inst_if(branch1, branch2));
            } else {
                let result_slot = self.generated_slot(slots);
                let return_type = self.helper_return_type.clone().unwrap_or_default();
                self.helper_result = Some(result_slot.clone());
                code.push(inst(vec![
                    Value::Str("IF_RESULT".to_string()),
                    Value::Array(branch1),
                    Value::Array(branch2),
                    Value::Array(vec![
                        Value::Str(result_slot),
                        Value::Str(return_type),
                        Value::Str(returned1),
                        Value::Str(returned2),
                    ]),
                ]));
            }
            count_instructions(code)?;
            return Ok(Flow::SkipCount);
        }
        // J2 (DECISIONS.md): only continuing paths must agree on live
        // linear resources; a returned branch drops out of the merge.
        let continues1 = !always_returns(&branch1);
        let continues2 = !always_returns(&branch2);
        if continues1 && continues2 && live1 != live2 {
            return Err(CompileError::new(
                "linear resource must be consumed on all continuing branches",
            ));
        }
        live.clear();
        if continues1 {
            live.extend(live1);
        } else if continues2 {
            live.extend(live2);
        }
        code.extend(condition.ops);
        code.push(inst_if(branch1, branch2));
        Ok(Flow::Normal)
    }

    /// Reference `bounded_loop` (E5), non-borrow path.
    fn bounded_loop(
        &mut self,
        env: &mut Env,
        declared: &mut HashSet<String>,
        depth: usize,
        live: &mut HashSet<String>,
        slots: &mut HashSet<String>,
        prefix: &Code,
    ) -> CResult<Code> {
        let keyword = self.take()?;
        let mut condition: Option<TypedCode> = None;
        if keyword == "while" {
            self.need("(")?;
            let condition_index = self.pos;
            let parsed = self.expr(env, 1)?;
            self.need(")")?;
            if parsed.typ != "bool" {
                return Err(self.error_at("while condition must be bool", Some(condition_index)));
            }
            condition = Some(parsed);
            self.need("limit")?;
        }
        let count_index = self.pos;
        let token = self.take()?;
        let count_label = if condition.is_some() {
            "while limit"
        } else {
            "repeat count"
        };
        let message = format!(
            "{count_label} must be an integer literal between 1 and {MAX_REPEAT}"
        );
        if token.is_empty() || !token.bytes().all(|b| b.is_ascii_digit()) {
            return Err(self.error_at(&message, Some(count_index)));
        }
        let count = self.uint_literal(&token, count_index)?;
        if count == 0 || count > MAX_REPEAT {
            return Err(self.error_at(&message, Some(count_index)));
        }
        let mut iteration_live = live.clone();
        let mut body_env = env.clone();
        let mut body_declared = declared.clone();
        let mut body_slots = slots.clone();
        let body = self.block(
            &mut body_env,
            &mut body_declared,
            depth + 1,
            &mut iteration_live,
            &mut body_slots,
            false,
        )?;
        if always_returns(&body) {
            return Err(self.error_at(
                &format!("{keyword} body must have a continuing path"),
                Some(count_index),
            ));
        }
        if iteration_live != *live {
            return Err(self.error_at(
                &format!("{keyword} must preserve outer resource ownership on continuing paths"),
                Some(count_index),
            ));
        }
        let mut iteration_cost = count_instructions(&body)? + 2;
        if let Some(condition) = &condition {
            iteration_cost = count_instructions(&body)? + count_instructions(&condition.ops)? + 5;
        }
        let mut expanded_cost = count as usize * iteration_cost;
        if condition.is_some() {
            expanded_cost -= 2;
        }
        if count_instructions(prefix)? + expanded_cost > MAX_INSTRUCTIONS {
            return Err(self.error_at(
                &format!("expanded {keyword} exceeds instruction budget"),
                Some(count_index),
            ));
        }
        let mut code: Code = Vec::new();
        let mut previous_gate: Option<String> = None;
        for _ in 0..count {
            match &condition {
                None => {
                    code.push(inst_b("PUSH_BOOL", true));
                }
                Some(condition) => {
                    let predicate = condition.ops.clone();
                    match &previous_gate {
                        None => code.extend(predicate),
                        Some(gate) => {
                            code.push(inst_s("LOAD_LOCAL", gate));
                            code.push(inst_code("SC_AND", predicate));
                        }
                    }
                    let gate = self.generated_slot(slots);
                    code.push(inst_s("STORE_LOCAL", &gate));
                    code.push(inst_s("LOAD_LOCAL", &gate));
                    previous_gate = Some(gate);
                }
            }
            code.push(inst_if(body.clone(), Vec::new()));
        }
        Ok(code)
    }

    /// Reference `expr` / `_expr_impl` (S-3): Pratt parser with the
    /// reference precedence table; produces typed code fragments.
    pub fn expr(&mut self, env: &Env, minprec: u8) -> CResult<TypedCode> {
        self.expr_depth += 1;
        if self.expr_depth > 64 {
            self.expr_depth -= 1;
            return Err(CompileError::new("expression nesting limit exceeded"));
        }
        let result = self.expr_impl(env, minprec);
        self.expr_depth -= 1;
        result
    }

    fn expr_impl(&mut self, env: &Env, minprec: u8) -> CResult<TypedCode> {
        let token_index = self.pos;
        let mut left: TypedCode;
        if self.eat("!") {
            let rhs = self.expr(env, 7)?;
            if rhs.typ != "bool" {
                return Err(self.error_at("! requires bool", Some(token_index)));
            }
            let mut ops = rhs.ops;
            ops.push(inst0("NOT"));
            left = TypedCode {
                typ: "bool".to_string(),
                ops,
            };
        } else if self.eat("(") {
            let inner = self.expr(env, 1)?;
            self.need(")")?;
            left = inner;
        } else {
            let token = self.take()?;
            if token == "true" || token == "false" {
                left = TypedCode {
                    typ: "bool".to_string(),
                    ops: vec![inst_b("PUSH_BOOL", token == "true")],
                };
            } else if !token.is_empty() && token.bytes().all(|b| b.is_ascii_digit()) {
                let number = self.uint_literal(&token, token_index)?;
                left = TypedCode {
                    typ: "u64".to_string(),
                    ops: vec![inst_u("PUSH_UINT", number)],
                };
            } else if token.len() >= 2 && token.starts_with('"') && token.ends_with('"')
                && is_address(&token[1..token.len() - 1])
            {
                left = TypedCode {
                    typ: "address".to_string(),
                    ops: vec![inst_s("PUSH_ADDRESS", &token[1..token.len() - 1])],
                };
            } else if token == "read" && self.eat("(") {
                // E3: reading through a reference. No core environment can
                // hold a scalar reference, so the reference's check fires.
                let reference_index = self.pos;
                let _alias = self.name()?;
                self.need(")")?;
                return Err(self.error_at(
                    "read requires a scalar reference",
                    Some(reference_index),
                ));
            } else if token == "balance" {
                self.need("(")?;
                let field = self.name()?;
                self.need(")")?;
                if self.field_type(&field) != Some("resource") {
                    return Err(CompileError::new(
                        "balance() requires a resource state field or borrowed alias",
                    ));
                }
                left = TypedCode {
                    typ: "u64".to_string(),
                    ops: vec![inst_s("LOAD_RESOURCE_BALANCE", &field)],
                };
            } else if self.field_type(&token).is_some() {
                let field_type = self.field_type(&token).unwrap().to_string();
                if field_type == "resource" {
                    return Err(CompileError::new(
                        "resource values cannot be copied; use balance() or move",
                    ));
                }
                left = TypedCode {
                    typ: field_type.clone(),
                    ops: vec![inst_s("LOAD_STATE", &token)],
                };
            } else if let Some(entry) = env_get(env, &token) {
                let typ = entry.typ().to_string();
                if typ == "resource" || is_reference_type(&typ) {
                    return Err(CompileError::new(
                        "linear resource cannot be copied or used as value",
                    ));
                }
                let ops = match entry {
                    EnvEntry::Arg(_) => vec![inst_s("LOAD_ARG", &token)],
                    EnvEntry::Local(_, slot) => vec![inst_s("LOAD_LOCAL", slot)],
                    EnvEntry::Resource(_) => unreachable!(),
                };
                left = TypedCode { typ, ops };
            } else if let Some(ctx_type) = context_type(&token) {
                left = TypedCode {
                    typ: ctx_type.to_string(),
                    ops: vec![inst_s("LOAD_CTX", &token)],
                };
            } else {
                return Err(self.error_at(
                    &format!("unknown identifier/literal {token}"),
                    Some(token_index),
                ));
            }
        }
        loop {
            let op = match self.peek() {
                Some(op) if prec_of(op) >= minprec => op.to_string(),
                _ => break,
            };
            let operator_index = self.pos;
            self.take()?;
            let right = self.expr(env, prec_of(&op) + 1)?;
            let result_type: &str;
            if matches!(op.as_str(), "+" | "-" | "*" | "/" | "%" | "<" | "<=" | ">" | ">=") {
                if left.typ != "u64" || right.typ != "u64" {
                    return Err(self.error_at(
                        "arithmetic and ordered comparisons require u64",
                        Some(operator_index),
                    ));
                }
                result_type = if matches!(op.as_str(), "<" | "<=" | ">" | ">=") {
                    "bool"
                } else {
                    "u64"
                };
            } else if matches!(op.as_str(), "&&" | "||") {
                if left.typ != "bool" || right.typ != "bool" {
                    return Err(self.error_at("logic requires bool", Some(operator_index)));
                }
                result_type = "bool";
            } else {
                if left.typ != right.typ {
                    return Err(self.error_at(
                        "equality requires matching types",
                        Some(operator_index),
                    ));
                }
                result_type = "bool";
            }
            if op == "&&" || op == "||" {
                let mut ops = left.ops;
                ops.push(inst_code(
                    if op == "&&" { "SC_AND" } else { "SC_OR" },
                    right.ops,
                ));
                left = TypedCode {
                    typ: "bool".to_string(),
                    ops,
                };
            } else {
                let mut ops = left.ops;
                ops.extend(right.ops);
                ops.push(inst0(opcode_of(&op)));
                left = TypedCode {
                    typ: result_type.to_string(),
                    ops,
                };
            }
        }
        Ok(left)
    }
}

fn prec_of(op: &str) -> u8 {
    match op {
        "||" => 1,
        "&&" => 2,
        "==" | "!=" => 3,
        "<" | "<=" | ">" | ">=" => 4,
        "+" | "-" => 5,
        "*" | "/" | "%" => 6,
        _ => 0,
    }
}

fn opcode_of(op: &str) -> &'static str {
    match op {
        "||" => "OR",
        "&&" => "AND",
        "==" => "EQ",
        "!=" => "NE",
        "<" => "LT",
        "<=" => "LE",
        ">" => "GT",
        ">=" => "GE",
        "+" => "ADD",
        "-" => "SUB",
        "*" => "MUL",
        "/" => "DIV",
        "%" => "MOD",
        _ => unreachable!(),
    }
}

/// Python `token[1:-1]` for the send/invoke address token.
fn strip_quotes(token: &str) -> &str {
    let bytes = token.as_bytes();
    if bytes.len() >= 2 {
        &token[1..token.len() - 1]
    } else {
        ""
    }
}
