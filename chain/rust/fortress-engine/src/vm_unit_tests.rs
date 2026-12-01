//! In-crate unit coverage for the full FORTE VM (`full_vm::execute`).
//!
//! Mirrors the Python reference semantics (fortress/forte_contract.py and
//! fortress/forte_runtime.py) at the JSON bytecode level: per-opcode success
//! and fault cases, exact gas accounting, u64 boundaries, INVOKE depth /
//! reentrancy / shared-gas behaviour, and rollback-on-fault (a failed
//! `execute` returns no writes and never mutates its input request).
use super::full_vm::execute;
use serde_json::{json, Value};

const MAXU: u64 = u64::MAX;

fn addr(c: char) -> String {
    format!("fort1{}", c.to_string().repeat(40))
}

fn a() -> String {
    addr('a')
}

/// Build a one-contract program (version 3 manifest).
fn prog(state: Value, events: Value, invariants: Value, functions: Value) -> Value {
    json!({"version": 3, "state": state, "events": events,
           "invariants": invariants, "functions": functions})
}

fn func(params: Value, return_type: Value, code: Value) -> Value {
    json!({"visibility": "public", "mode": "entry", "params": params,
           "return_type": return_type, "code": code})
}

fn req(program: Value, storage: Value, function: &str, args: Value, gas: u64) -> Value {
    json!({"program": program, "storage": storage, "function": function, "args": args,
           "caller": a(), "owner": a(), "block_height": 7, "gas_limit": gas})
}

fn ok(request: &Value) -> Value {
    execute(request).unwrap_or_else(|e| panic!("expected success, got error: {e}"))
}

fn err(request: &Value) -> String {
    match execute(request) {
        Ok(v) => panic!("expected fault, got success: {v}"),
        Err(e) => e,
    }
}

/// Calc contract: state n:u64, flag:bool; one function `f` with given code/params.
fn calc(code: Value, params: Value, return_type: Value) -> Value {
    prog(
        json!({"n": {"type": "u64"}, "flag": {"type": "bool"}}),
        json!({}),
        json!([]),
        json!({"f": func(params, return_type, code)}),
    )
}

fn calc_req(code: Value, params: Value, return_type: Value, args: Value, gas: u64) -> Value {
    req(
        calc(code, params, return_type),
        json!({"n": 10, "flag": false}),
        "f",
        args,
        gas,
    )
}

// ---------------------------------------------------------------- arithmetic

#[test]
fn add_at_u64_max_boundary() {
    let r = calc_req(
        json!([["LOAD_ARG", "x"], ["LOAD_ARG", "y"], ["ADD"], ["RETURN"]]),
        json!({"x": "u64", "y": "u64"}),
        json!("u64"),
        json!({"x": MAXU, "y": 0}),
        100,
    );
    let out = ok(&r);
    assert_eq!(out["return_value"], json!(MAXU));
    assert_eq!(out["gas_used"], json!(4));
}

#[test]
fn add_overflow_faults() {
    let r = calc_req(
        json!([["LOAD_ARG", "x"], ["LOAD_ARG", "y"], ["ADD"], ["RETURN"]]),
        json!({"x": "u64", "y": "u64"}),
        json!("u64"),
        json!({"x": MAXU, "y": 1}),
        100,
    );
    assert!(err(&r).contains("checked arithmetic failed"), "{}", err(&r));
}

#[test]
fn sub_underflow_and_boundary() {
    let code = json!([["LOAD_ARG", "x"], ["LOAD_ARG", "y"], ["SUB"], ["RETURN"]]);
    let p = json!({"x": "u64", "y": "u64"});
    let under = calc_req(code.clone(), p.clone(), json!("u64"), json!({"x": 0, "y": 1}), 100);
    assert!(err(&under).contains("checked arithmetic failed"));
    let edge = calc_req(code, p, json!("u64"), json!({"x": MAXU, "y": MAXU}), 100);
    assert_eq!(ok(&edge)["return_value"], json!(0));
}

#[test]
fn mul_overflow_and_boundary() {
    let code = json!([["LOAD_ARG", "x"], ["LOAD_ARG", "y"], ["MUL"], ["RETURN"]]);
    let p = json!({"x": "u64", "y": "u64"});
    let over = calc_req(
        code.clone(),
        p.clone(),
        json!("u64"),
        json!({"x": 4294967296u64, "y": 4294967296u64}),
        100,
    );
    assert!(err(&over).contains("checked arithmetic failed"));
    let edge = calc_req(
        code,
        p,
        json!("u64"),
        json!({"x": 4294967295u64, "y": 4294967295u64}),
        100,
    );
    assert_eq!(ok(&edge)["return_value"], json!(18446744065119617025u64));
}

#[test]
fn div_and_mod_by_zero_fault_and_boundaries() {
    let p = json!({"x": "u64", "y": "u64"});
    for op in ["DIV", "MOD"] {
        let code = json!([["LOAD_ARG", "x"], ["LOAD_ARG", "y"], [op], ["RETURN"]]);
        let zero = calc_req(code.clone(), p.clone(), json!("u64"), json!({"x": 7, "y": 0}), 100);
        assert!(err(&zero).contains("checked arithmetic failed"), "{op}");
        let fine = calc_req(code, p.clone(), json!("u64"), json!({"x": MAXU, "y": 1}), 100);
        let expect = if op == "DIV" { MAXU } else { 0 };
        assert_eq!(ok(&fine)["return_value"], json!(expect), "{op}");
    }
    let code = json!([["LOAD_ARG", "x"], ["LOAD_ARG", "y"], ["MOD"], ["RETURN"]]);
    let r = calc_req(code, p, json!("u64"), json!({"x": 7, "y": 3}), 100);
    assert_eq!(ok(&r)["return_value"], json!(1));
}

#[test]
fn comparison_opcodes() {
    let p = json!({"x": "u64", "y": "u64"});
    let cases: Vec<(&str, u64, u64, bool)> = vec![
        ("EQ", 5, 5, true),
        ("EQ", 5, 6, false),
        ("NE", 5, 6, true),
        ("LT", 5, 6, true),
        ("LT", MAXU, MAXU, false),
        ("LE", 6, 6, true),
        ("GT", 7, 6, true),
        ("GE", 6, 7, false),
    ];
    for (op, x, y, want) in cases {
        let code = json!([["LOAD_ARG", "x"], ["LOAD_ARG", "y"], [op], ["RETURN"]]);
        let r = calc_req(code, p.clone(), json!("bool"), json!({"x": x, "y": y}), 100);
        assert_eq!(ok(&r)["return_value"], json!(want), "{op} {x} {y}");
    }
}

#[test]
fn boolean_opcodes_truth_table() {
    let p = json!({"x": "bool", "y": "bool"});
    for (x, y) in [(false, false), (false, true), (true, false), (true, true)] {
        for (op, want) in [("AND", x && y), ("OR", x || y)] {
            let code = json!([["LOAD_ARG", "x"], ["LOAD_ARG", "y"], [op], ["RETURN"]]);
            let r = calc_req(code, p.clone(), json!("bool"), json!({"x": x, "y": y}), 100);
            assert_eq!(ok(&r)["return_value"], json!(want), "{op} {x} {y}");
        }
    }
    let code = json!([["LOAD_ARG", "x"], ["NOT"], ["RETURN"]]);
    let r = calc_req(code, json!({"x": "bool"}), json!("bool"), json!({"x": true}), 100);
    assert_eq!(ok(&r)["return_value"], json!(false));
}

#[test]
fn arithmetic_type_mismatch_faults() {
    let add = calc_req(
        json!([["PUSH_BOOL", true], ["PUSH_UINT", 1], ["ADD"], ["RETURN"]]),
        json!({}),
        json!("u64"),
        json!({}),
        100,
    );
    assert!(err(&add).contains("u64 type required"));
    let and = calc_req(
        json!([["PUSH_UINT", 1], ["PUSH_BOOL", true], ["AND"], ["RETURN"]]),
        json!({}),
        json!("bool"),
        json!({}),
        100,
    );
    assert!(err(&and).contains("expected bool"));
    let not = calc_req(
        json!([["PUSH_UINT", 1], ["NOT"], ["RETURN"]]),
        json!({}),
        json!("bool"),
        json!({}),
        100,
    );
    assert!(err(&not).contains("expected bool"));
}

// ---------------------------------------------------------------- stack/control

#[test]
fn stack_underflow_faults() {
    let r = calc_req(json!([["ADD"]]), json!({}), Value::Null, json!({}), 100);
    assert!(err(&r).contains("stack underflow"));
}

#[test]
fn unbalanced_statement_stack_faults() {
    let r = calc_req(json!([["PUSH_UINT", 1]]), json!({}), Value::Null, json!({}), 100);
    assert!(err(&r).contains("unbalanced statement stack"));
}

#[test]
fn stack_depth_limit_faults() {
    let code: Vec<Value> = (0..65).map(|_| json!(["PUSH_UINT", 1])).collect();
    let r = calc_req(Value::Array(code), json!({}), Value::Null, json!({}), 500);
    assert!(err(&r).contains("stack depth exceeded"));
}

#[test]
fn unsupported_opcode_faults() {
    let r = calc_req(json!([["WARP"]]), json!({}), Value::Null, json!({}), 100);
    assert!(err(&r).contains("unsupported opcode"));
}

#[test]
fn sc_and_short_circuits_and_charges_exact_gas() {
    // rhs would divide by zero; with lhs=false it must never run.
    let rhs = json!([["PUSH_UINT", 10], ["PUSH_UINT", 0], ["DIV"], ["PUSH_UINT", 1], ["GT"]]);
    let code = json!([["PUSH_BOOL", false], ["SC_AND", rhs], ["RETURN"]]);
    let r = calc_req(code, json!({}), json!("bool"), json!({}), 100);
    let out = ok(&r);
    assert_eq!(out["return_value"], json!(false));
    assert_eq!(out["gas_used"], json!(3)); // PUSH + SC_AND + RETURN; rhs untouched
}

#[test]
fn sc_and_evaluates_rhs_when_lhs_true() {
    let rhs = json!([["PUSH_UINT", 10], ["PUSH_UINT", 2], ["DIV"], ["PUSH_UINT", 1], ["GT"]]);
    let code = json!([["PUSH_BOOL", true], ["SC_AND", rhs], ["RETURN"]]);
    let r = calc_req(code, json!({}), json!("bool"), json!({}), 100);
    let out = ok(&r);
    assert_eq!(out["return_value"], json!(true));
    assert_eq!(out["gas_used"], json!(8)); // 1 + 1 + 5 rhs + 1 return
}

#[test]
fn sc_or_short_circuits() {
    let rhs = json!([["PUSH_UINT", 10], ["PUSH_UINT", 0], ["DIV"], ["PUSH_UINT", 1], ["GT"]]);
    let code = json!([["PUSH_BOOL", true], ["SC_OR", rhs], ["RETURN"]]);
    let r = calc_req(code, json!({}), json!("bool"), json!({}), 100);
    let out = ok(&r);
    assert_eq!(out["return_value"], json!(true));
    assert_eq!(out["gas_used"], json!(3));
}

#[test]
fn nested_expression_depth_faults() {
    // 10 nested SC_AND layers exceed the depth cap of 8.
    let mut expr = json!([["PUSH_BOOL", true]]);
    for _ in 0..10 {
        expr = json!([["PUSH_BOOL", true], ["SC_AND", expr]]);
    }
    let mut code = expr.as_array().unwrap().clone();
    code.push(json!(["RETURN"]));
    let r = calc_req(Value::Array(code), json!({}), json!("bool"), json!({}), 500);
    assert!(err(&r).contains("maximum nested expression depth exceeded"));
}

#[test]
fn if_branches_and_gas() {
    let code = json!([
        ["LOAD_ARG", "b"],
        ["IF", [["PUSH_UINT", 5], ["STORE_STATE", "n"]], [["PUSH_UINT", 9], ["STORE_STATE", "n"]]]
    ]);
    let p = json!({"b": "bool"});
    let then_r = calc_req(code.clone(), p.clone(), Value::Null, json!({"b": true}), 100);
    let out = ok(&then_r);
    assert_eq!(out["storage"]["n"], json!(5));
    assert_eq!(out["gas_used"], json!(4));
    let else_r = calc_req(code, p, Value::Null, json!({"b": false}), 100);
    let out = ok(&else_r);
    assert_eq!(out["storage"]["n"], json!(9));
    assert_eq!(out["gas_used"], json!(4));
}

#[test]
fn require_pass_and_fail() {
    let code = json!([["LOAD_ARG", "x"], ["PUSH_UINT", 100], ["GT"], ["REQUIRE"]]);
    let p = json!({"x": "u64"});
    let pass = calc_req(code.clone(), p.clone(), Value::Null, json!({"x": 101}), 100);
    ok(&pass);
    let fail = calc_req(code, p, Value::Null, json!({"x": 5}), 100);
    assert!(err(&fail).contains("require failed"));
}

// ---------------------------------------------------------------- state access

#[test]
fn load_store_state_and_local_roundtrip() {
    let code = json!([
        ["LOAD_ARG", "x"], ["STORE_LOCAL", "tmp"], ["LOAD_LOCAL", "tmp"],
        ["STORE_STATE", "n"], ["LOAD_STATE", "n"], ["RETURN"]
    ]);
    let r = calc_req(code, json!({"x": "u64"}), json!("u64"), json!({"x": 42}), 100);
    let out = ok(&r);
    assert_eq!(out["storage"]["n"], json!(42));
    assert_eq!(out["return_value"], json!(42));
}

#[test]
fn load_unknown_local_faults() {
    let r = calc_req(
        json!([["LOAD_LOCAL", "nope"], ["RETURN"]]),
        json!({}),
        json!("u64"),
        json!({}),
        100,
    );
    assert!(err(&r).contains("unknown local"));
}

#[test]
fn store_unknown_state_field_faults() {
    let r = calc_req(
        json!([["PUSH_UINT", 1], ["STORE_STATE", "ghost"]]),
        json!({}),
        Value::Null,
        json!({}),
        100,
    );
    assert!(err(&r).contains("unknown storage field"));
}

#[test]
fn load_ctx_caller_and_height() {
    let who = calc_req(
        json!([["LOAD_CTX", "caller"], ["PUSH_ADDRESS", a()], ["EQ"], ["RETURN"]]),
        json!({}),
        json!("bool"),
        json!({}),
        100,
    );
    assert_eq!(ok(&who)["return_value"], json!(true));
    let h = calc_req(
        json!([["LOAD_CTX", "block_height"], ["RETURN"]]),
        json!({}),
        json!("u64"),
        json!({}),
        100,
    );
    assert_eq!(ok(&h)["return_value"], json!(7));
    let bad = calc_req(
        json!([["LOAD_CTX", "timestamp"], ["RETURN"]]),
        json!({}),
        json!("u64"),
        json!({}),
        100,
    );
    assert!(err(&bad).contains("unknown context"));
}

#[test]
fn argument_count_and_type_mismatch_fault() {
    let code = json!([["LOAD_ARG", "x"], ["RETURN"]]);
    let p = json!({"x": "u64"});
    let missing = calc_req(code.clone(), p.clone(), json!("u64"), json!({}), 100);
    assert!(err(&missing).contains("argument count mismatch"));
    let wrong = calc_req(code, p, json!("u64"), json!({"x": true}), 100);
    assert!(err(&wrong).contains("argument type mismatch"));
}

#[test]
fn owner_only_function_enforced() {
    let mut f = func(json!({}), Value::Null, json!([]));
    f["visibility"] = json!("owner");
    let program = prog(
        json!({"n": {"type": "u64"}}),
        json!({}),
        json!([]),
        json!({"f": f}),
    );
    let mut r = req(program, json!({"n": 1}), "f", json!({}), 100);
    r["caller"] = json!(addr('b'));
    assert!(err(&r).contains("owner-only function"));
    let r2 = req(
        prog(
            json!({"n": {"type": "u64"}}),
            json!({}),
            json!([]),
            json!({"f": func(json!({}), Value::Null, json!([]))}),
        ),
        json!({"n": 1}),
        "f",
        json!({}),
        100,
    );
    ok(&r2);
}

#[test]
fn missing_return_for_typed_function_faults() {
    let r = calc_req(json!([["PUSH_UINT", 1], ["STORE_STATE", "n"]]), json!({}), json!("u64"), json!({}), 100);
    assert!(err(&r).contains("required return missing"));
}

#[test]
fn storage_schema_and_type_validation() {
    let program = calc(json!([]), json!({}), Value::Null);
    let missing = req(program.clone(), json!({"n": 1}), "f", json!({}), 100);
    assert!(err(&missing).contains("storage schema mismatch"));
    let wrong_type = req(program.clone(), json!({"n": 1, "flag": 3}), "f", json!({}), 100);
    assert!(err(&wrong_type).contains("storage type mismatch"));
    // Writing a bool into a u64 field passes STORE but fails the post-check.
    let bad_write = calc_req(
        json!([["PUSH_BOOL", true], ["STORE_STATE", "n"]]),
        json!({}),
        Value::Null,
        json!({}),
        100,
    );
    assert!(err(&bad_write).contains("storage type violated"));
}

#[test]
fn view_function_side_effects_rejected() {
    let mut f = func(json!({}), Value::Null, json!([["PUSH_UINT", 3], ["STORE_STATE", "n"]]));
    f["mode"] = json!("view");
    let program = prog(
        json!({"n": {"type": "u64"}, "flag": {"type": "bool"}}),
        json!({}),
        json!([]),
        json!({"f": f}),
    );
    let r = req(program, json!({"n": 10, "flag": false}), "f", json!({}), 100);
    assert!(err(&r).contains("view function produced side effects"));
    // A pure view is fine.
    let mut g = func(json!({}), json!("u64"), json!([["LOAD_STATE", "n"], ["RETURN"]]));
    g["mode"] = json!("view");
    let program2 = prog(
        json!({"n": {"type": "u64"}, "flag": {"type": "bool"}}),
        json!({}),
        json!([]),
        json!({"f": g}),
    );
    let r2 = req(program2, json!({"n": 10, "flag": false}), "f", json!({}), 100);
    assert_eq!(ok(&r2)["return_value"], json!(10));
}

// ---------------------------------------------------------------- gas edges

#[test]
fn gas_exact_minimum_succeeds() {
    // 4 instructions: LOAD_ARG, PUSH, ADD, RETURN
    let program = calc(
        json!([["LOAD_ARG", "x"], ["PUSH_UINT", 1], ["ADD"], ["RETURN"]]),
        json!({"x": "u64"}),
        json!("u64"),
    );
    let r = req(program, json!({"n": 10, "flag": false}), "f", json!({"x": 1}), 4);
    let out = ok(&r);
    assert_eq!(out["gas_used"], json!(4));
    assert_eq!(out["return_value"], json!(2));
}

#[test]
fn gas_one_short_faults() {
    let program = calc(
        json!([["LOAD_ARG", "x"], ["PUSH_UINT", 1], ["ADD"], ["RETURN"]]),
        json!({"x": "u64"}),
        json!("u64"),
    );
    let r = req(program, json!({"n": 10, "flag": false}), "f", json!({"x": 1}), 3);
    assert!(err(&r).contains("out of gas"));
}

#[test]
fn gas_zero_and_above_protocol_max_rejected() {
    let program = calc(json!([]), json!({}), Value::Null);
    let zero = req(program.clone(), json!({"n": 10, "flag": false}), "f", json!({}), 0);
    assert!(err(&zero).contains("gas limit outside protocol range"));
    let big = req(program.clone(), json!({"n": 10, "flag": false}), "f", json!({}), 2049);
    assert!(err(&big).contains("gas limit outside protocol range"));
    let max = req(program, json!({"n": 10, "flag": false}), "f", json!({}), 2048);
    ok(&max);
}

// ---------------------------------------------------------------- resources

fn resource_prog(code: Value, params: Value, return_type: Value) -> Value {
    prog(
        json!({"free": {"type": "resource"}, "esc": {"type": "resource"}}),
        json!({}),
        json!([]),
        json!({"f": func(params, return_type, code)}),
    )
}

fn resource_req(code: Value, storage: Value, gas: u64) -> Value {
    req(
        resource_prog(code, json!({}), Value::Null),
        storage,
        "f",
        json!({}),
        gas,
    )
}

#[test]
fn move_resource_ok_and_self_move_faults() {
    let code = json!([["PUSH_UINT", 30], ["MOVE_RESOURCE", "free", "esc"]]);
    let r = resource_req(code, json!({"free": 100, "esc": 0}), 100);
    let out = ok(&r);
    assert_eq!(out["storage"]["free"], json!(70));
    assert_eq!(out["storage"]["esc"], json!(30));
    let self_move = json!([["PUSH_UINT", 1], ["MOVE_RESOURCE", "free", "free"]]);
    let r2 = resource_req(self_move, json!({"free": 100, "esc": 0}), 100);
    assert!(err(&r2).contains("invalid self resource move"));
}

#[test]
fn move_resource_underflow_and_overflow_fault() {
    let under = json!([["PUSH_UINT", 101], ["MOVE_RESOURCE", "free", "esc"]]);
    let r = resource_req(under, json!({"free": 100, "esc": 0}), 100);
    assert!(err(&r).contains("resource underflow"));
    let over = json!([["PUSH_UINT", 1], ["MOVE_RESOURCE", "free", "esc"]]);
    let r2 = resource_req(over, json!({"free": 100, "esc": MAXU}), 100);
    assert!(err(&r2).contains("resource overflow"));
}

#[test]
fn take_insufficient_and_duplicate_ticket_fault() {
    let too_much = json!([["PUSH_UINT", 11], ["TAKE_RESOURCE", "free", "t"]]);
    let r = resource_req(too_much, json!({"free": 10, "esc": 0}), 100);
    assert!(err(&r).contains("insufficient resource"));
    let dup = json!([
        ["PUSH_UINT", 1], ["TAKE_RESOURCE", "free", "t"],
        ["PUSH_UINT", 1], ["TAKE_RESOURCE", "free", "t"]
    ]);
    let r2 = resource_req(dup, json!({"free": 10, "esc": 0}), 100);
    assert!(err(&r2).contains("duplicate resource ticket"));
}

#[test]
fn put_without_take_and_unconsumed_ticket_fault() {
    let put = json!([["PUT_RESOURCE", "t", "esc"]]);
    let r = resource_req(put, json!({"free": 10, "esc": 0}), 100);
    assert!(err(&r).contains("resource consumed"));
    let leak = json!([["PUSH_UINT", 1], ["TAKE_RESOURCE", "free", "t"]]);
    let r2 = resource_req(leak, json!({"free": 10, "esc": 0}), 100);
    assert!(err(&r2).contains("unconsumed resource"));
}

#[test]
fn return_with_live_resource_faults() {
    let code = json!([
        ["PUSH_UINT", 1], ["TAKE_RESOURCE", "free", "t"], ["PUSH_UINT", 0], ["RETURN"]
    ]);
    let program = resource_prog(code, json!({}), json!("u64"));
    let r = req(program, json!({"free": 10, "esc": 0}), "f", json!({}), 100);
    assert!(err(&r).contains("live resource escaped"));
}

#[test]
fn store_state_cannot_forge_resources() {
    // STORE_STATE can write the field, but conservation must catch the forgery.
    let code = json!([["PUSH_UINT", 999], ["STORE_STATE", "free"]]);
    let r = resource_req(code, json!({"free": 100, "esc": 0}), 100);
    assert!(err(&r).contains("resource conservation violated"));
}

// ---------------------------------------------------------------- events

fn event_prog(code: Value) -> Value {
    prog(
        json!({"n": {"type": "u64"}}),
        json!({"Tick": [["v", "u64"]]}),
        json!([]),
        json!({"f": func(json!({}), Value::Null, code)}),
    )
}

#[test]
fn emit_event_ok_and_arity_fault() {
    let code = json!([["PUSH_UINT", 7], ["EMIT", "Tick", 1]]);
    let r = req(event_prog(code), json!({"n": 0}), "f", json!({}), 100);
    let out = ok(&r);
    assert_eq!(out["events"], json!([{"event": "Tick", "fields": {"v": 7}}]));
    let bad = json!([["PUSH_UINT", 7], ["EMIT", "Tick", 2]]);
    let r2 = req(event_prog(bad), json!({"n": 0}), "f", json!({}), 100);
    assert!(err(&r2).contains("event argument mismatch"));
    let unknown = json!([["PUSH_UINT", 7], ["EMIT", "Nope", 1]]);
    let r3 = req(event_prog(unknown), json!({"n": 0}), "f", json!({}), 100);
    assert!(err(&r3).contains("missing Nope") || err(&r3).contains("unknown"));
}

#[test]
fn emit_event_limit_faults() {
    let mut code: Vec<Value> = Vec::new();
    for _ in 0..17 {
        code.push(json!(["PUSH_UINT", 1]));
        code.push(json!(["EMIT", "Tick", 1]));
    }
    let r = req(event_prog(Value::Array(code)), json!({"n": 0}), "f", json!({}), 500);
    assert!(err(&r).contains("event limit exceeded"));
}

// ---------------------------------------------------------------- invariants

#[test]
fn invariant_failure_and_write_attempt_fault() {
    let inv = json!([[["LOAD_STATE", "n"], ["PUSH_UINT", 5], ["LT"], ["REQUIRE"]]]);
    let program = prog(
        json!({"n": {"type": "u64"}}),
        json!({}),
        inv,
        json!({"f": func(json!({}), Value::Null, json!([]))}),
    );
    let r = req(program, json!({"n": 10}), "f", json!({}), 100);
    assert!(err(&r).contains("FORTE invariant failed"));
    let inv_write = json!([[["PUSH_UINT", 1], ["STORE_STATE", "n"]]]);
    let program2 = prog(
        json!({"n": {"type": "u64"}}),
        json!({}),
        inv_write,
        json!({"f": func(json!({}), Value::Null, json!([]))}),
    );
    let r2 = req(program2, json!({"n": 10}), "f", json!({}), 100);
    assert!(err(&r2).contains("invariant attempted write"));
}

#[test]
fn invariant_gas_cap_faults() {
    let mut body: Vec<Value> = Vec::new();
    for _ in 0..600 {
        body.push(json!(["PUSH_BOOL", true]));
        body.push(json!(["REQUIRE"]));
    }
    let program = prog(
        json!({"n": {"type": "u64"}}),
        json!({}),
        json!([body]),
        json!({"f": func(json!({}), Value::Null, json!([]))}),
    );
    let r = req(program, json!({"n": 1}), "f", json!({}), 2048);
    assert!(err(&r).contains("invariant gas exceeded"));
}

// ---------------------------------------------------------------- manifest

#[test]
fn manifest_version_checks() {
    let mut p = calc(json!([]), json!({}), Value::Null);
    p["version"] = json!(6);
    let r = req(p, json!({"n": 1, "flag": false}), "f", json!({}), 100);
    assert!(err(&r).contains("unsupported FORTE native parity manifest"));
    let mut p4 = calc(json!([]), json!({}), Value::Null);
    p4["version"] = json!(4);
    // Missing v4 manifest fields are rejected before any value check.
    let r4 = req(p4.clone(), json!({"n": 1, "flag": false}), "f", json!({}), 100);
    assert!(err(&r4).contains("missing signatures"), "{}", err(&r4));
    p4["signatures"] = json!("manual");
    p4["parallel"] = json!("auto");
    let r4b = req(p4.clone(), json!({"n": 1, "flag": false}), "f", json!({}), 100);
    assert!(err(&r4b).contains("invalid native quantum/parallel manifest"));
    p4["signatures"] = json!("auto");
    ok(&req(p4, json!({"n": 1, "flag": false}), "f", json!({}), 100));
    let mut p5 = calc(json!([]), json!({}), Value::Null);
    p5["version"] = json!(5);
    p5["signatures"] = json!("auto");
    p5["parallel"] = json!("auto");
    let r5 = req(p5.clone(), json!({"n": 1, "flag": false}), "f", json!({}), 100);
    assert!(err(&r5).contains("missing compact_proof"), "{}", err(&r5));
    p5["compact_proof"] = json!("prefer_ed25519");
    let r5b = req(p5.clone(), json!({"n": 1, "flag": false}), "f", json!({}), 100);
    assert!(err(&r5b).contains("invalid native compact-proof manifest"));
    p5["compact_proof"] = json!("prefer_fn_dsa_1024");
    ok(&req(p5, json!({"n": 1, "flag": false}), "f", json!({}), 100));
}

// ---------------------------------------------------------------- INVOKE

fn contract_entry(program: Value, storage: Value) -> Value {
    json!({"program": program, "owner": a(), "storage": storage})
}

fn vault_program() -> Value {
    // B: free/esc resources; lock(n) moves n free->esc and returns esc balance.
    prog(
        json!({"free": {"type": "resource"}, "esc": {"type": "resource"}}),
        json!({"Locked": [["v", "u64"]]}),
        json!([]),
        json!({"lock": func(
            json!({"n": "u64"}),
            json!("u64"),
            json!([
                ["LOAD_ARG", "n"], ["TAKE_RESOURCE", "free", "t"],
                ["PUT_RESOURCE", "t", "esc"],
                ["LOAD_RESOURCE_BALANCE", "esc"], ["STORE_LOCAL", "r"],
                ["LOAD_LOCAL", "r"], ["EMIT", "Locked", 1],
                ["LOAD_LOCAL", "r"], ["RETURN"]
            ]),
        )}),
    )
}

fn caller_program(code: Value) -> Value {
    prog(
        json!({"count": {"type": "u64"}}),
        json!({}),
        json!([]),
        json!({"perform": func(json!({}), Value::Null, code)}),
    )
}

fn two_contracts(a_code: Value, b_program: Value) -> Value {
    let mut contracts = serde_json::Map::new();
    contracts.insert(
        a(),
        contract_entry(caller_program(a_code), json!({"count": 0})),
    );
    contracts.insert(
        addr('b'),
        contract_entry(b_program, json!({"free": 100, "esc": 0})),
    );
    Value::Object(contracts)
}

fn invoke_req(contracts: Value, gas: u64) -> Value {
    json!({"contracts": contracts, "address": a(), "function": "perform", "args": {},
           "caller": a(), "block_height": 7, "gas_limit": gas})
}

#[test]
fn invoke_basic_moves_resources_and_shares_gas() {
    let code = json!([["PUSH_UINT", 7], ["INVOKE", addr('b'), "lock", [["n", "u64"]]]]);
    let r = invoke_req(two_contracts(code, vault_program()), 2048);
    let out = ok(&r);
    assert_eq!(out["writes"][addr('b')]["free"], json!(93));
    assert_eq!(out["writes"][addr('b')]["esc"], json!(7));
    // parent: PUSH(1) + INVOKE(1) + child gas 9 = 11
    assert_eq!(out["gas_used"], json!(11));
    // child event is tagged with the emitting contract address
    assert_eq!(out["events"][0]["contract"], json!(addr('b')));
    assert_eq!(out["events"][0]["event"], json!("Locked"));
}

#[test]
fn invoke_missing_target_faults() {
    let code = json!([["PUSH_UINT", 1], ["INVOKE", addr('c'), "lock", [["n", "u64"]]]]);
    let r = invoke_req(two_contracts(code, vault_program()), 2048);
    assert!(err(&r).contains("cross-contract target not found"));
}

#[test]
fn invoke_reentrancy_denied() {
    // A.go -> B.go -> A.go : A is already on the call stack.
    let b_prog = prog(
        json!({"x": {"type": "u64"}}),
        json!({}),
        json!([]),
        json!({"go": func(json!({}), Value::Null, json!([["INVOKE", a(), "go", []]]))}),
    );
    let a_prog = prog(
        json!({"x": {"type": "u64"}}),
        json!({}),
        json!([]),
        json!({"go": func(json!({}), Value::Null, json!([["INVOKE", addr('b'), "go", []]]))}),
    );
    let mut contracts = serde_json::Map::new();
    contracts.insert(a(), contract_entry(a_prog, json!({"x": 0})));
    contracts.insert(addr('b'), contract_entry(b_prog, json!({"x": 0})));
    let r = json!({"contracts": Value::Object(contracts), "address": a(), "function": "go",
                   "args": {}, "caller": a(), "block_height": 7, "gas_limit": 2048});
    assert!(err(&r).contains("cross-contract reentrancy denied"));
}

fn chain_contracts(n: usize) -> Value {
    // Contracts a,b,c,d,e... each `go` invokes the next one's `go`.
    let names: Vec<String> = ['a', 'b', 'c', 'd', 'e'].iter().map(|c| addr(*c)).collect();
    let mut contracts = serde_json::Map::new();
    for i in 0..n {
        let code = if i + 1 < n {
            json!([["INVOKE", names[i + 1], "go", []]])
        } else {
            json!([["PUSH_UINT", 1], ["STORE_STATE", "x"]])
        };
        let p = prog(
            json!({"x": {"type": "u64"}}),
            json!({}),
            json!([]),
            json!({"go": func(json!({}), Value::Null, code)}),
        );
        contracts.insert(names[i].clone(), contract_entry(p, json!({"x": 0})));
    }
    Value::Object(contracts)
}

#[test]
fn invoke_depth_chain_of_four_ok_five_exceeds() {
    let r4 = json!({"contracts": chain_contracts(4), "address": a(), "function": "go",
                    "args": {}, "caller": a(), "block_height": 7, "gas_limit": 2048});
    ok(&r4);
    let r5 = json!({"contracts": chain_contracts(5), "address": a(), "function": "go",
                    "args": {}, "caller": a(), "block_height": 7, "gas_limit": 2048});
    assert!(err(&r5).contains("cross-contract call depth exceeded"));
}

#[test]
fn invoke_callee_fault_rolls_back_everything() {
    // A writes its own state, then calls B.fail_after which writes then REQUIRE-fails.
    let b_prog = prog(
        json!({"free": {"type": "resource"}, "esc": {"type": "resource"}}),
        json!({}),
        json!([]),
        json!({"fail_after": func(
            json!({"n": "u64"}),
            Value::Null,
            json!([
                ["LOAD_ARG", "n"], ["TAKE_RESOURCE", "free", "t"],
                ["PUT_RESOURCE", "t", "esc"],
                ["PUSH_BOOL", false], ["REQUIRE"]
            ]),
        )}),
    );
    let a_code = json!([
        ["PUSH_UINT", 99], ["STORE_STATE", "count"],
        ["PUSH_UINT", 10], ["INVOKE", addr('b'), "fail_after", [["n", "u64"]]]
    ]);
    let contracts = two_contracts(a_code, b_prog);
    let r = invoke_req(contracts.clone(), 2048);
    let before = r.clone();
    assert!(err(&r).contains("require failed"));
    // Rollback semantics: execute() yields no writes on fault and the input
    // request (the only state the caller holds) is untouched.
    assert_eq!(r, before);
}

#[test]
fn standalone_fault_leaves_input_untouched() {
    let r = calc_req(
        json!([["PUSH_UINT", 5], ["STORE_STATE", "n"], ["PUSH_BOOL", false], ["REQUIRE"]]),
        json!({}),
        Value::Null,
        json!({}),
        100,
    );
    let before = r.clone();
    assert!(err(&r).contains("require failed"));
    assert_eq!(r, before);
}

#[test]
fn invoke_owner_only_target_faults() {
    // B.lock is owner-only and B's owner is a third party, not the caller contract.
    let mut b_prog = vault_program();
    b_prog["functions"]["lock"]["visibility"] = json!("owner");
    let mut contracts = serde_json::Map::new();
    contracts.insert(a(), contract_entry(caller_program(json!([
        ["PUSH_UINT", 1], ["INVOKE", addr('b'), "lock", [["n", "u64"]]]
    ])), json!({"count": 0})));
    let mut b_entry = contract_entry(b_prog, json!({"free": 100, "esc": 0}));
    b_entry["owner"] = json!(addr('c'));
    contracts.insert(addr('b'), b_entry);
    let r = invoke_req(Value::Object(contracts), 2048);
    assert!(err(&r).contains("owner-only function"));
}

#[test]
fn invoke_arg_type_mismatch_faults() {
    let code = json!([["PUSH_BOOL", true], ["INVOKE", addr('b'), "lock", [["n", "u64"]]]]);
    let r = invoke_req(two_contracts(code, vault_program()), 2048);
    assert!(err(&r).contains("invalid invocation arguments"));
}

#[test]
fn invoke_empty_child_code_faults_on_gas() {
    // A child that executes zero instructions reports gas_used == 0, which the
    // parent must reject (mirrors the Python reference).
    let b_prog = prog(
        json!({"x": {"type": "u64"}}),
        json!({}),
        json!([]),
        json!({"noop": func(json!({}), Value::Null, json!([]))}),
    );
    let mut contracts = serde_json::Map::new();
    contracts.insert(
        a(),
        contract_entry(
            caller_program(json!([["INVOKE", addr('b'), "noop", []]])),
            json!({"count": 0}),
        ),
    );
    contracts.insert(addr('b'), contract_entry(b_prog, json!({"x": 0})));
    let r = invoke_req(Value::Object(contracts), 2048);
    assert!(err(&r).contains("invalid child gas usage"));
}

#[test]
fn invoke_shared_gas_exhaustion() {
    // Child lock() costs 9 gas. Parent: PUSH(1) + INVOKE(1) + child(9) = 11,
    // then one more instruction needs gas 12.
    let code = json!([
        ["PUSH_UINT", 7], ["INVOKE", addr('b'), "lock", [["n", "u64"]]],
        ["PUSH_UINT", 1], ["STORE_STATE", "count"]
    ]);
    let r = invoke_req(two_contracts(code.clone(), vault_program()), 11);
    assert!(err(&r).contains("out of gas"));
    let r2 = invoke_req(two_contracts(code, vault_program()), 13);
    let out = ok(&r2);
    assert_eq!(out["gas_used"], json!(13));
    assert_eq!(out["writes"][a()]["count"], json!(1));
}

#[test]
fn invoke_child_sees_same_block_height() {
    let b_prog = prog(
        json!({"h": {"type": "u64"}}),
        json!({}),
        json!([]),
        json!({"stamp": func(
            json!({}),
            Value::Null,
            json!([["LOAD_CTX", "block_height"], ["STORE_STATE", "h"]]),
        )}),
    );
    let mut contracts = serde_json::Map::new();
    contracts.insert(
        a(),
        contract_entry(
            caller_program(json!([["INVOKE", addr('b'), "stamp", []]])),
            json!({"count": 0}),
        ),
    );
    contracts.insert(addr('b'), contract_entry(b_prog, json!({"h": 0})));
    let r = invoke_req(Value::Object(contracts), 2048);
    let out = ok(&r);
    assert_eq!(out["writes"][addr('b')]["h"], json!(7));
}
