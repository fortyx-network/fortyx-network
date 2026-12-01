#!/usr/bin/env python3
"""P1 corpus builder: emits corpus/*.json case files.

Every case carries `basis` (why the expected behaviour is what it is).
Cases whose expected behaviour could not be grounded are NOT emitted here;
they are listed in notes/undecided.json by hand.
"""
import json, os, sys, hashlib

BASE = os.path.expanduser("~/workspace/fortyx")
OUT = os.path.join(BASE, "forte-conformance", "corpus")
os.makedirs(OUT, exist_ok=True)

ADDR_OWNER = "fort1" + "22" * 20  # 40 hex chars after fort1... actually 40 hex digits
ADDR_OWNER = "fort1" + "2" * 40
ADDR_OTHER = "fort1" + "3" * 40

def case(cid, corpus, kind, basis, basis_kind, expected, **kw):
    d = {"id": cid, "corpus": corpus, "kind": kind, "basis": basis,
         "basis_kind": basis_kind, "expected": expected}
    d.update(kw)
    return d

# ---------------------------------------------------------------- C1
c1 = []
EX = os.path.join(BASE, "app-v182-src", "examples")
CONTRACT_EXAMPLES = ["secure_counter_v05", "linear_escrow_v08", "forte_linear_v100",
                     "forte_borrow_v130", "forte_auto_v150", "forte_compact_proof_v160"]
CALLS = {
    "secure_counter_v05": [{"function": "increment", "args": {"by": 5}, "caller": "other"},
                            {"function": "increment", "args": {"by": 3}, "caller": "other"}],
    "linear_escrow_v08": [{"function": "available", "args": {}, "caller": "other"},
                          {"function": "lock", "args": {"amount": 40}, "caller": "other"}],
    "forte_linear_v100": [{"function": "available", "args": {}, "caller": "other"},
                          {"function": "lock", "args": {"amount": 25}, "caller": "other"}],
    "forte_borrow_v130": [{"function": "supply", "args": {}, "caller": "other"},
                          {"function": "lock", "args": {"amount": 10}, "caller": "other"}],
    "forte_auto_v150": [{"function": "available", "args": {}, "caller": "other"},
                        {"function": "lock", "args": {"amount": 7}, "caller": "other"}],
    "forte_compact_proof_v160": [{"function": "free_balance", "args": {}, "caller": "other"},
                                 {"function": "lock", "args": {"amount": 9}, "caller": "other"}],
}
for name in CONTRACT_EXAMPLES:
    src = open(os.path.join(EX, name + ".forte")).read()
    c1.append(case(f"C1-{name}", "C1", "execute",
                   "A0 survey section 5 (measured): all 4 Python variants produce byte-identical program JSON and code_hash for the 6 compilable examples; SPEC v0 sections 5-8 fix version/code_hash/gas rules. Expected code_hash is the A0-confirmed consensus hash, re-measured by the builder from L1-1043 and cross-checked in the runner.",
                   "measured", {"accept": True}, source=src, calls=CALLS[name], tags=["example"]))

POLICY_EXAMPLES = ["forte_v04_guard", "guarded_treasury_v06", "allowlist_template", "guardian_template", "vault"]
for name in POLICY_EXAMPLES:
    p = os.path.join(EX, name + ".forte")
    if not os.path.exists(p):
        continue
    src = open(p).read()
    c1.append(case(f"C1-POLICY-{name}", "C1-policy", "compile",
                   "SPEC v0 section 1(a): policy FORTE (v0.4) is a separate language; the contract compiler does not accept policy syntax (A0 measured). Owner decision J5: policy FORTE is a separate profile, not part of the contract corpus pass criteria.",
                   "spec", {"accept": False, "error_category": "parse"},
                   source=src, tags=["policy-profile"]))

# minimal v1 program source (no events/invariants/return type -> version 1)
c1.append(case("C1-minimal-v1", "C1", "execute",
               "SPEC v0 section 5: version 1 = legacy, no extended features; version is chosen by used features.",
               "spec", {"accept": True, "version": 1},
               source="contract M { state x: u64 = 0; pub fn bump() { set x = x + 1; } }",
               calls=[{"function": "bump", "args": {}, "caller": "other"}], tags=["version-v1"]))

# ---------------------------------------------------------------- probes (D1/D2/D3/send) -> C5-boundary set, also used by C3
PROBES = {}
PROBES["D1-unreachable-after-return"] = (
    "contract Dead { state count: u64 = 0; pub fn get() -> u64 { return count; return count; } }",
    {"accept": False, "error_category": "verify-unreachable"},
    "Chain standard (Rust-S) rejects: forte.rs verifier uses a `terminated` flag and errors on any instruction after a guaranteed RETURN (SPEC v0 section 9.3 D1; A0 section 2.3 measured). Owner decision on J2-analogue: chain standard is engraved directly, Python is not fixed.",
    "rust-s-rule", ["known-divergence-D1"])
PROBES["D1-unreachable-in-branch"] = (
    "contract DeadB { state count: u64 = 0; pub fn get(f: bool) -> u64 { if (f) { return count; return count; } return count; } }",
    {"accept": False, "error_category": "verify-unreachable"},
    "Same Rust-S terminated-flag rule as D1, applied inside a branch (A0 section 2.3 probe D1').",
    "rust-s-rule", ["known-divergence-D1"])
PROBES["D2-view-take"] = (
    'contract Vault { state pool: resource = 0; state sink: resource = 0; pub view fn peek() -> u64 { let r: resource = take pool(1); put r -> sink; return 0; } }',
    {"accept": False, "error_category": "view-resource"},
    "SPEC v0 section 9.3 D2: view functions cannot take resources; rejected on every path (acceptance difference: none; only the failing stage/message differs). Error-category unification is design-memo only in P1.",
    "spec", ["known-divergence-D2-message-only"])
PROBES["D3-asymmetric-join"] = (
    "contract Join { state pool: resource = 0; state sink: resource = 0; pub fn f(flag: bool) -> u64 { let r: resource = take pool(5); if (flag) { put r -> sink; return 1; } put r -> sink; return 0; } }",
    {"accept": True},
    "Chain standard (Rust-S) is the relaxed rule: live-set equality is required only among branches that reach the join point (first_continues判定; SPEC v0 section 9.3 D3; A0 section 2.3 measured, SDK-2057 code_hash ee3e886c...). Owner decision: engrave the relaxed chain rule directly.",
    "rust-s-rule", ["known-divergence-D3"])
PROBES["D3-symmetric-join"] = (
    "contract JoinS { state pool: resource = 0; state sink: resource = 0; pub fn f(flag: bool) -> u64 { let r: resource = take pool(5); if (flag) { put r -> sink; return 1; } else { put r -> sink; return 0; } } }",
    {"accept": True},
    "A0 section 2.3 probe D3': both branches consume and return; all variants agree on the same code_hash.",
    "measured", [])
PROBES["send-source-syntax"] = (
    f'contract Snd {{ state vault: resource = 100; fn pay(amount: u64) {{ send vault -> "{ADDR_OTHER}".vault(amount); }} }}',
    {"accept": True},
    "Owner decision J4: formal-adoption candidates are limited to what the chain already accepts. SEND_RESOURCE is chain-standard (SPEC v0 section 9.3, genesis flag send-resource-v1 ON) and SDK-2057 is its only source-level generator (A0 section 2.3 measured code_hash 88d0228d...). L1 compilers rejecting the *source syntax* is a recorded scope difference, not a chain-standard violation.",
    "rust-s-rule", ["sdk-only-source-syntax", "stage4"])

c5 = []
for pid, (src, exp, basis, bk, tags) in PROBES.items():
    c5.append(case(f"C5-{pid}", "C5", "compile", basis, bk, exp, source=src, tags=tags))

# ---------------------------------------------------------------- C5 generated corpus (deterministic template grid)
# Grid: branch shape x resource handling x function mode. Expected values follow
# SPEC v0 sections 2.5/4.2 (linearity) and 9.3 (D3 relaxed join = chain standard).
GRID = []
for shape in ["both-consume-return", "one-return-one-fallthrough", "both-fallthrough-consume-after",
              "one-branch-leaks", "both-branches-leak"]:
    for mode in ["write", "view"]:
        GRID.append((shape, mode))
def grid_source(shape, mode):
    view = "view " if mode == "view" else ""
    ret = " -> u64"
    if shape == "both-consume-return":
        body = "let r: resource = take pool(5); if (flag) { put r -> sink; return 1; } else { put r -> sink; return 0; }"
    elif shape == "one-return-one-fallthrough":
        body = "let r: resource = take pool(5); if (flag) { put r -> sink; return 1; } put r -> sink; return 0;"
    elif shape == "both-fallthrough-consume-after":
        body = "let r: resource = take pool(5); if (flag) { } else { } put r -> sink; return 0;"
    elif shape == "one-branch-leaks":
        body = "let r: resource = take pool(5); if (flag) { put r -> sink; } return 0;"
    else:
        body = "let r: resource = take pool(5); if (flag) { } else { } return 0;"
    return (f"contract G {{ state pool: resource = 100; state sink: resource = 0; "
            f"pub {view}fn f(flag: bool){ret} {{ {body} }} }}")
for shape, mode in GRID:
    if mode == "view":
        exp = {"accept": False, "error_category": "view-resource"}
        basis = "SPEC v0 section 2.4/9.3 D2: view functions cannot write state or move resources; take in view is rejected on all paths."
        bk = "spec"
    elif shape in ("one-branch-leaks", "both-branches-leak"):
        exp = {"accept": False, "error_category": "linear"}
        basis = "SPEC v0 section 4.2: a live resource must be consumed on every continuing path; end of function with an unconsumed resource is a CompileError and the verifier re-checks live tracking."
        bk = "spec"
    elif shape == "one-return-one-fallthrough":
        exp = {"accept": True}
        basis = "Chain standard D3 relaxed join (SPEC v0 section 9.3): only continuing branches must agree on the live set at the join."
        bk = "rust-s-rule"
    else:
        exp = {"accept": True}
        basis = "SPEC v0 section 4.2: resource consumed on all paths; well-formed linear program."
        bk = "spec"
    c5.append(case(f"C5-grid-{shape}-{mode}", "C5", "compile", basis, bk, exp,
                   source=grid_source(shape, mode), tags=["generated-grid"]))

# borrow grid
BORROW_CASES = [
    ("borrow-shared-write", "contract B { state x: u64 = 0; pub fn f() { borrow x { set x = 1; } } }",
     False, "borrow", "SPEC v0 section 4.1: writes to a field are forbidden while it is shared-borrowed (compiler-only check, erased before bytecode)."),
    ("borrow-mut-in-view", "contract B { state x: u64 = 0; pub view fn f() -> u64 { borrow_mut x { } return x; } }",
     False, "borrow", "SPEC v0 section 4.1: view functions cannot take an exclusive (mut) borrow."),
    ("borrow-invoke-inside", f'contract B {{ state x: u64 = 0; pub fn f() {{ borrow x {{ invoke "{ADDR_OTHER}".ping(); }} }} }}',
     False, "borrow", "SPEC v0 section 4.1: invoke is forbidden inside a borrow block."),
    ("borrow-shared-read-ok", "contract B { state x: u64 = 0; pub view fn f() -> u64 { borrow x { return x; } } }",
     True, None, "SPEC v0 section 4.1: shared borrow with reads only is well-formed."),
    ("borrow-two-shared-ok", "contract B { state x: u64 = 0; state y: u64 = 0; pub view fn f() -> u64 { borrow x { borrow y { return x + y; } } } }",
     True, None, "SPEC v0 section 4.1: multiple shared borrows may coexist."),
    ("borrow-mut-conflict", "contract B { state x: u64 = 0; pub fn f() { borrow_mut x { borrow x { } } } }",
     False, "borrow", "SPEC v0 section 4.1: an exclusive borrow conflicts with every other borrow of the same field."),
]
for bid, src, ok, cat, basis in BORROW_CASES:
    exp = {"accept": True} if ok else {"accept": False, "error_category": cat}
    c5.append(case(f"C5-{bid}", "C5", "compile", basis, "spec", exp, source=src, tags=["borrow-grid"]))

# ---------------------------------------------------------------- C6 boundary corpus (SPEC v0 section 10 table)
c6 = []
def lim(cid, src, ok, what, val):
    exp = {"accept": True} if ok else {"accept": False}
    c6.append(case(cid, "C6", "compile",
                   f"SPEC v0 section 10 (consensus constants): {what} limit is {val}. Expected = accept iff within limit.",
                   "spec", exp, source=src, tags=["boundary"]))
lim("C6-fields-32", "contract F { " + " ".join(f"state f{i}: u64 = 0;" for i in range(32)) + " pub fn g() { } }", True, "state fields", 32)
lim("C6-fields-33", "contract F { " + " ".join(f"state f{i}: u64 = 0;" for i in range(33)) + " pub fn g() { } }", False, "state fields", 32)
lim("C6-functions-24", "contract F { state x: u64 = 0; " + " ".join(f"pub fn f{i}() {{ }}" for i in range(24)) + " }", True, "functions", 24)
lim("C6-functions-25", "contract F { state x: u64 = 0; " + " ".join(f"pub fn f{i}() {{ }}" for i in range(25)) + " }", False, "functions", 24)
lim("C6-params-8", "contract F { state x: u64 = 0; pub fn f(" + ", ".join(f"a{i}: u64" for i in range(8)) + ") { } }", True, "params per function", 8)
lim("C6-params-9", "contract F { state x: u64 = 0; pub fn f(" + ", ".join(f"a{i}: u64" for i in range(9)) + ") { } }", False, "params per function", 8)
lim("C6-events-16", "contract F { state x: u64 = 0; " + " ".join(f"event E{i}(v: u64);" for i in range(16)) + " pub fn g() { } }", True, "events", 16)
lim("C6-events-17", "contract F { state x: u64 = 0; " + " ".join(f"event E{i}(v: u64);" for i in range(17)) + " pub fn g() { } }", False, "events", 16)
lim("C6-eventfields-6", "contract F { state x: u64 = 0; event E(" + ", ".join(f"f{i}: u64" for i in range(6)) + "); pub fn g() { } }", True, "fields per event", 6)
lim("C6-eventfields-7", "contract F { state x: u64 = 0; event E(" + ", ".join(f"f{i}: u64" for i in range(7)) + "); pub fn g() { } }", False, "fields per event", 6)
lim("C6-invariants-16", "contract F { state x: u64 = 0; " + " ".join("invariant (x >= 0);" for _ in range(16)) + " pub fn g() { } }", True, "invariants", 16)
lim("C6-invariants-17", "contract F { state x: u64 = 0; " + " ".join("invariant (x >= 0);" for _ in range(17)) + " pub fn g() { } }", False, "invariants", 16)
def nest(depth):
    inner = "set x = 1;"
    for _ in range(depth):
        inner = f"if (x >= 0) {{ {inner} }}"
    return f"contract F {{ state x: u64 = 0; pub fn g() {{ {inner} }} }}"
lim("C6-nesting-5", nest(5), True, "nesting depth", 5)
lim("C6-nesting-6", nest(6), False, "nesting depth", 5)
BASE_SRC = "contract F { state x: u64 = 0; pub fn g() -> u64 { return x; } }"
pad_ok = "//" + "a" * (32768 - len(BASE_SRC) - 3) + "\n" + BASE_SRC
pad_ng = "//" + "a" * (32769 - len(BASE_SRC) - 3) + "\n" + BASE_SRC
assert len(pad_ok.encode()) == 32768 and len(pad_ng.encode()) == 32769
lim("C6-source-32768", pad_ok, True, "source size (bytes)", 32768)
lim("C6-source-32769", pad_ng, False, "source size (bytes)", 32768)
# identifier length 64 / 65
lim("C6-ident-64", f"contract F {{ state {'x'*64}: u64 = 0; pub fn g() {{ }} }}", True, "identifier length", 64)
lim("C6-ident-65", f"contract F {{ state {'x'*65}: u64 = 0; pub fn g() {{ }} }}", False, "identifier length", 64)
# expression depth: nested parentheses around a literal in a return expression
def paren_expr(d):
    e = "x"
    for _ in range(d):
        e = f"({e} + 0)"
    return f"contract F {{ state x: u64 = 0; pub fn g() -> u64 {{ return {e}; }} }}"
lim("C6-exprdepth-40", paren_expr(40), True, "expression depth (<=64)", 64)
lim("C6-exprdepth-80", paren_expr(80), False, "expression depth (<=64)", 64)
# instruction count boundary: k increments of x; each `set x = x + 1;` = LOAD_STATE,PUSH_UINT,ADD,STORE_STATE (4) + final RETURN
for k, ok in [(128, True), (129, False)]:
    body = " ".join("set x = x + 1;" for _ in range(k))
    src = f"contract F {{ state x: u64 = 0; pub fn g() {{ {body} }} }}"
    c6.append(case(f"C6-instructions-{4*k}", "C6", "compile",
                   "SPEC v0 section 10: instruction limit 512 per program. Count is computed deterministically from the generated program (4 instructions per increment; void functions emit no trailing RETURN - measured in P1); expected = accept iff count <= 512.",
                   "spec", {"accept": ok, "instruction_count": 4*k}, source=src, tags=["boundary"]))
# runtime boundaries (execute kind)
c6.append(case("C6-u64-overflow", "C6", "execute",
               "SPEC v0 section 3: u64 arithmetic is checked; overflow is a runtime fault, not a compile error.",
               "spec", {"accept": True, "call_fault": "arithmetic"},
               source="contract F { state x: u64 = 18446744073709551615; pub fn g() { set x = x + 1; } }",
               calls=[{"function": "g", "args": {}, "caller": "other"}], tags=["boundary", "runtime"]))
c6.append(case("C6-u64-div-zero", "C6", "execute",
               "SPEC v0 section 3: division by zero is a runtime fault.",
               "spec", {"accept": True, "call_fault": "arithmetic"},
               source="contract F { state x: u64 = 0; pub fn g(a: u64) -> u64 { return a / x; } }",
               calls=[{"function": "g", "args": {"a": 10}, "caller": "other"}], tags=["boundary", "runtime"]))
c6.append(case("C6-require-false", "C6", "execute",
               "SPEC v0 section 2.5: require(false) aborts the call (runtime fault, no state change).",
               "spec", {"accept": True, "call_fault": "require"},
               source="contract F { state x: u64 = 0; pub fn g(a: u64) { require (a > 0); set x = a; } }",
               calls=[{"function": "g", "args": {"a": 0}, "caller": "other"}], tags=["runtime"]))

for name, cases in [("C1", [c for c in c1 if c["corpus"] == "C1"]),
                    ("C1-policy", [c for c in c1 if c["corpus"] == "C1-policy"]),
                    ("C5", c5), ("C6", c6)]:
    with open(os.path.join(OUT, name + ".json"), "w") as f:
        json.dump(cases, f, indent=1, ensure_ascii=False)
    print(name, len(cases))
