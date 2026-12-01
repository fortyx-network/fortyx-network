#!/usr/bin/env python3
"""build_cases.py — generate the FORTE conformance corpus data files.

Writes (under ~/workspace/fortyx/forte-corpus/):
  sources/*.forte        copied examples + probe/boundary sources
  programs/*.json        canonical program fixtures + tampered variants (C3)
  cases/c1.json          existing contract sources (compile/verify/execute)
  cases/c3.json          program-JSON verification cases
  cases/c5.json          boundary acceptance cases (D1/D2/D3 family, borrow, linearity)
  cases/c6.json          limit/boundary-value cases (SPEC v0 §10)
  cases/policy.json      policy FORTE sources (separate; scope pending, G7)
  undetermined/undetermined.json   cases whose standard behaviour is not grounded

Expectations embedded in cases are grounded in FORTE_A0_SURVEY.md measurements,
FORTE_SPEC_V0.md rules, or the Rust-S verifier source. Cases whose expectation
could not be grounded are written with expect=null (record-only) and are also
listed in undetermined/ when they are not part of the standard at all.

Run with the corpus venv python (needs `cryptography` for fortress imports):
  /tmp/a0venv/bin/python runner/build_cases.py
"""
import json
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
CORPUS = HERE.parent
ROOT = Path.home() / "workspace" / "fortyx"
VENV_PY = "/tmp/a0venv/bin/python"
DRIVER = str(HERE / "py_driver.py")

OWNER = "fort1" + "3" * 40
OTHER = "fort1" + "4" * 40
ADDR = "fort1" + "5" * 40

sys.path.insert(0, str(ROOT / "app-v182-src"))
from fortress.crypto import canonical, digest  # noqa: E402  (code_hash recompute)


def compile_batch(variant, sources):
    """sources: dict id->source text. Returns dict id->driver result."""
    ops = [{"id": k, "op": "compile", "source": v} for k, v in sources.items()]
    tmp = Path("/tmp/p1build/ops.json")
    tmp.parent.mkdir(parents=True, exist_ok=True)
    tmp.write_text(json.dumps({"ops": ops}))
    out = Path(f"/tmp/p1build/out-{variant}.json")
    subprocess.run([VENV_PY, DRIVER, "--variant", variant, "--ops", str(tmp),
                    "--out", str(out)], check=True)
    data = json.loads(out.read_text())
    return {r["id"]: r for r in data["results"]}


def canon(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"))


def count_instructions(program):
    def walk(code):
        n = 0
        for inst in code:
            n += 1
            if inst[0] == "IF":
                n += walk(inst[1]) + walk(inst[2])
        return n
    return sum(walk(fn["code"]) for fn in program["functions"].values())


def initial_storage(program):
    out = {}
    for name, desc in program["state"].items():
        if "initial" in desc:
            out[name] = desc["initial"]
        else:
            out[name] = {"u64": 0, "resource": 0, "bool": False,
                         "address": "fort1" + "0" * 40}[desc["type"]]
    return out


def write_source(name, text):
    p = CORPUS / "sources" / name
    p.write_text(text)
    return f"sources/{name}"


def write_program(name, program):
    p = CORPUS / "programs" / name
    p.write_text(json.dumps(program, indent=1, sort_keys=True))
    return f"programs/{name}"


# ---------------------------------------------------------------- C1 sources
L1_EX = ROOT / "app-v182-src" / "examples"
SDK_EX = ROOT / "work-ecdsa" / "tree" / "tools" / "forte-sdk" / "examples"

C1_DEFS = [
    # id, file, origin, calls [(function, args, caller, expect)]
    ("c1-secure-counter-v05", "secure_counter_v05.forte", L1_EX, [
        ("increment", {"by": 5}, "other", "ok"),
        ("increment", {"by": 0}, "other", "fault"),
        ("set_paused", {"value": True}, "other", "fault"),
        ("set_paused", {"value": True}, "owner", "ok"),
    ]),
    ("c1-linear-escrow-v08", "linear_escrow_v08.forte", L1_EX, [
        ("available", {}, "owner", "ok"),
        ("lock", {"amount": 7}, "owner", "ok"),
        ("lock", {"amount": 0}, "owner", "fault"),
    ]),
    ("c1-forte-linear-v100", "forte_linear_v100.forte", L1_EX, [
        ("available", {}, "owner", "ok"),
        ("lock", {"amount": 7}, "owner", "ok"),
    ]),
    ("c1-forte-borrow-v130", "forte_borrow_v130.forte", L1_EX, [
        ("supply", {}, "owner", "ok"),
        ("lock", {"amount": 7}, "owner", "ok"),
        ("lock", {"amount": 0}, "owner", "fault"),
    ]),
    ("c1-forte-auto-v150", "forte_auto_v150.forte", L1_EX, [
        ("available", {}, "owner", "ok"),
        ("lock", {"amount": 7}, "owner", "ok"),
    ]),
    ("c1-forte-compact-proof-v160", "forte_compact_proof_v160.forte", L1_EX, [
        ("free_balance", {}, "owner", "ok"),
        ("lock", {"amount": 7}, "owner", "ok"),
    ]),
    ("c1-guarded-treasury-v06", "guarded_treasury_v06.forte", L1_EX, [
        ("balance", {}, "owner", "ok"),
        ("reduce", {"by": 30}, "owner", "ok"),
        ("reduce", {"by": 1000}, "owner", "fault"),
    ]),
    ("c1-portable-counter", "portable_counter.forte", SDK_EX, [
        ("increment", {"by": 5, "guarded": True}, "owner", "ok"),
        ("increment", {"by": 0, "guarded": True}, "owner", "fault"),
        ("increment", {"by": 0, "guarded": False}, "owner", "ok"),
        ("current", {}, "owner", "ok"),
    ]),
    ("c1-offline-asset-receiver", "offline_asset_receiver.forte", SDK_EX, [
        ("total", {}, "owner", "ok"),
    ]),
]

C1_SDK_ONLY = [
    ("c1-offline-asset-sender", "offline_asset_sender.forte",
     "send source syntax exists only in SDK-2057 (SPEC v0 §11 E1)"),
    ("c1-portable-references", "portable_references.forte",
     "helper/reference types exist only in SDK-2057 (SPEC v0 §11 E3/E4)"),
    ("c1-portable-mutable-state", "portable_mutable_state.forte",
     "helper/reference types exist only in SDK-2057 (SPEC v0 §11 E3/E4)"),
]

POLICY_DEFS = [
    ("policy-v04-guard", "forte_v04_guard.forte", L1_EX),
    ("policy-vault", "vault.forte", L1_EX),
    ("policy-allowlist-template", "allowlist_template.forte", L1_EX),
    ("policy-guardian-template", "guardian_template.forte", L1_EX),
]

# ---------------------------------------------------------------- C5 sources
PROBE_D1 = """contract ProbeD1 {
  state count: u64 = 0;
  pub fn get() -> u64 {
    return count;
    return count;
  }
}
"""
PROBE_D1P = """contract ProbeD1p {
  state count: u64 = 0;
  pub fn get(flag: bool) -> u64 {
    if (flag) {
      return count;
      set count = count;
    }
    return count;
  }
}
"""
PROBE_D1_CONTROL = """contract ProbeD1Control {
  state count: u64 = 0;
  pub fn get(flag: bool) -> u64 {
    if (flag) {
      return count;
    }
    set count = count + 1;
    return count;
  }
}
"""
PROBE_D2 = """contract ProbeD2 {
  state vault: resource = 10;
  state other: resource = 0;
  pub view fn peek() -> u64 {
    let t: resource = take vault(1);
    put t -> other;
    return balance(other);
  }
}
"""
PROBE_D2_MOVE = """contract ProbeD2Move {
  state vault: resource = 10;
  state other: resource = 0;
  pub view fn peek() -> u64 {
    move vault -> other (1);
    return balance(other);
  }
}
"""
PROBE_D3 = """contract ProbeD3 {
  state vault: resource = 10;
  state other: resource = 0;
  pub fn f(flag: bool) -> u64 {
    let t: resource = take vault(5);
    if (flag) {
      put t -> other;
      return 1;
    }
    put t -> other;
    return 2;
  }
}
"""
PROBE_D3SYM = """contract ProbeD3Sym {
  state vault: resource = 10;
  state other: resource = 0;
  pub fn f(flag: bool) -> u64 {
    let t: resource = take vault(5);
    if (flag) {
      put t -> other;
      return 1;
    } else {
      put t -> other;
      return 2;
    }
  }
}
"""
PROBE_D3_LIVE_RETURN = """contract ProbeD3LiveReturn {
  state vault: resource = 10;
  state other: resource = 0;
  pub fn f(flag: bool) -> u64 {
    let t: resource = take vault(5);
    if (flag) {
      return 1;
    }
    put t -> other;
    return 2;
  }
}
"""
PROBE_SEND = """
contract Source {
    state vault: resource = 10;
    event Sent(amount: u64);
    fn pay(amount: u64) -> u64 {
        send vault -> "TARGETADDR".vault(amount);
        emit Sent(amount);
        return balance(vault);
    }
}
""".replace("TARGETADDR", "fort1" + "2" * 40)
PROBE_UNCONSUMED = """contract ProbeUnconsumed {
  state vault: resource = 10;
  state other: resource = 0;
  pub fn f() -> u64 {
    let t: resource = take vault(5);
    return balance(vault);
  }
}
"""
PROBE_DOUBLE_PUT = """contract ProbeDoublePut {
  state vault: resource = 10;
  state other: resource = 0;
  pub fn f() -> u64 {
    let t: resource = take vault(5);
    put t -> other;
    put t -> other;
    return balance(other);
  }
}
"""
PROBE_BORROW_WRITE = """contract ProbeBorrowWrite {
  state count: u64 = 0;
  pub fn f() {
    borrow count {
      set count = 1;
    }
  }
}
"""
PROBE_BORROW_MUT_VIEW = """contract ProbeBorrowMutView {
  state count: u64 = 0;
  pub view fn get() -> u64 {
    borrow_mut count {
      return count;
    }
  }
}
"""
PROBE_MISSING_RETURN = """contract ProbeMissingReturn {
  state count: u64 = 0;
  pub fn get(flag: bool) -> u64 {
    if (flag) {
      return count;
    }
  }
}
"""
PROBE_TYPE_MISMATCH = """contract ProbeTypeMismatch {
  state flag: bool = false;
  pub fn f() {
    set flag = 1;
  }
}
"""
PROBE_UNKNOWN_NAME = """contract ProbeUnknownName {
  state count: u64 = 0;
  pub fn f() -> u64 {
    return missing;
  }
}
"""

# ---------------------------------------------------------------- C6 generators
def gen_fields(n):
    decls = "\n".join(f"  state f{i}: u64 = 0;" for i in range(n))
    return (f"contract Gen {{\n{decls}\n"
            "  pub view fn get() -> u64 { return f0; }\n}\n")


def gen_functions(n):
    fns = "\n".join(f"  pub view fn f{i}() -> u64 {{ return count; }}"
                    for i in range(n))
    return f"contract Gen {{\n  state count: u64 = 0;\n{fns}\n}}\n"


def gen_params(n):
    params = ", ".join(f"p{i}: u64" for i in range(n))
    return (f"contract Gen {{\n  state count: u64 = 0;\n"
            f"  pub fn f({params}) -> u64 {{ return p0; }}\n}}\n")


def gen_events(n, fields=1):
    decls = "\n".join(
        "  event E%d(%s);" % (i, ", ".join(f"a{j}: u64" for j in range(fields)))
        for i in range(n))
    args = ", ".join("1" for _ in range(fields))
    return (f"contract Gen {{\n  state count: u64 = 0;\n{decls}\n"
            f"  pub fn f() {{ emit E0({args}); }}\n}}\n")


def gen_invariants(n):
    decls = "\n".join("  invariant (count >= 0);" for _ in range(n))
    return (f"contract Gen {{\n  state count: u64 = 0;\n{decls}\n"
            "  pub view fn get() -> u64 { return count; }\n}\n")


def gen_nesting(depth):
    body = "set count = count;"
    for _ in range(depth):
        body = f"if (count >= 0) {{ {body} }}"
    return (f"contract Gen {{\n  state count: u64 = 0;\n"
            f"  pub fn f() {{ {body} }}\n}}\n")


def gen_ident(n):
    name = "f" + "x" * (n - 1)
    return (f"contract Gen {{\n  state {name}: u64 = 0;\n"
            f"  pub view fn get() -> u64 {{ return {name}; }}\n}}\n")


def gen_instructions(target):
    """One function whose total program instruction count equals `target`.

    Unit costs (validated against L1-1043 below):
      'set count = count + 1;'  -> LOAD_STATE, PUSH_UINT, ADD, STORE_STATE = 4
      'let y: bool = !true;'    -> PUSH_BOOL, NOT, STORE_LOCAL            = 3
      'let z: u64 = count;'     -> LOAD_STATE, STORE_LOCAL                = 2
    """
    n4, rem = divmod(target, 4)
    extras = {0: [], 1: None, 2: ["let z: u64 = count;"],
              3: ["let y: bool = !true;"]}[rem]
    if extras is None:  # 1 = 3 - 2: use one 3-unit and drop one 4-unit, add 2-unit
        n4 -= 1
        extras = ["let y: bool = !true;", "let z: u64 = count;"]
    stmts = ["set count = count + 1;"] * n4 + extras
    src = ("contract Gen {\n  state count: u64 = 0;\n  pub fn f() {\n"
           + "\n".join("    " + s for s in stmts) + "\n  }\n}\n")
    res = compile_batch("L1-1043", {"g": src})["g"]
    if target <= 512:
        assert res["status"] == "accept", (target, res)
        cnt = count_instructions(res["program"])
        assert cnt == target, (target, cnt)
    else:
        assert res["status"] == "reject", (target, res)
    return src, target


def gen_source_size(target_bytes):
    base = ("contract Pad {\n  state count: u64 = 0;\n"
            "  pub view fn get() -> u64 { return count; }\n}\n//")
    pad = target_bytes - len(base.encode())
    return base + "x" * pad


def gen_stack_program(pushes):
    code = [["PUSH_UINT", 1]] * pushes + [["ADD"]] * (pushes - 1) + [["RETURN"]]
    program = {
        "version": 2,
        "name": "StackProbe",
        "state": {},
        "events": {},
        "invariants": [],
        "functions": {
            "f": {
                "visibility": "public",
                "params": {},
                "code": code,
                "return_type": "u64",
                "mode": "view",
                "effects": {"reads": [], "writes": [], "events": []},
            }
        },
    }
    program["code_hash"] = digest({k: v for k, v in program.items()
                                   if k != "code_hash"})
    return program


# ---------------------------------------------------------------- main build
def main():
    cases = {"c1": [], "c3": [], "c5": [], "c6": [], "policy": [], "und": []}
    programs = {}  # case-id -> canonical program (from compile calibration)

    # ---- compile all C1/C5 sources with all four Python variants
    src_texts = {}
    for cid, fname, origin, _calls in C1_DEFS:
        text = (origin / fname).read_text()
        src_texts[cid] = (write_source(fname, text), text)
    for cid, fname, _note in C1_SDK_ONLY:
        text = (SDK_EX / fname).read_text()
        src_texts[cid] = (write_source(fname, text), text)
    probes = {
        "c5-d1-straight": ("probe_d1.forte", PROBE_D1),
        "c5-d1-branch": ("probe_d1_branch.forte", PROBE_D1P),
        "c5-d1-control": ("probe_d1_control.forte", PROBE_D1_CONTROL),
        "c5-d2-view-take": ("probe_d2.forte", PROBE_D2),
        "c5-d2-view-move": ("probe_d2_move.forte", PROBE_D2_MOVE),
        "c5-d3-asym": ("probe_d3.forte", PROBE_D3),
        "c5-d3-sym": ("probe_d3sym.forte", PROBE_D3SYM),
        "c5-d3-live-return": ("probe_d3_live_return.forte", PROBE_D3_LIVE_RETURN),
        "c5-send-source": ("probe_send.forte", PROBE_SEND),
        "c5-linear-unconsumed": ("probe_unconsumed.forte", PROBE_UNCONSUMED),
        "c5-linear-double-put": ("probe_double_put.forte", PROBE_DOUBLE_PUT),
        "c5-borrow-write-shared": ("probe_borrow_write.forte", PROBE_BORROW_WRITE),
        "c5-borrow-mut-view": ("probe_borrow_mut_view.forte", PROBE_BORROW_MUT_VIEW),
        "c5-missing-return": ("probe_missing_return.forte", PROBE_MISSING_RETURN),
        "c5-type-mismatch": ("probe_type_mismatch.forte", PROBE_TYPE_MISMATCH),
        "c5-unknown-name": ("probe_unknown_name.forte", PROBE_UNKNOWN_NAME),
    }
    for cid, (fname, text) in probes.items():
        src_texts[cid] = (write_source(fname, text), text)
    for cid, fname, origin in POLICY_DEFS:
        text = (origin / fname).read_text()
        src_texts[cid] = (write_source(fname, text), text)

    variants = ["L1-1043", "L1-1076", "SDK-1059", "SDK-2057"]
    compiled = {}
    for variant in variants:
        compiled[variant] = compile_batch(
            variant, {cid: t for cid, (_p, t) in src_texts.items()})

    def agreement(cid):
        """(all_agree_on_hash, hash_or_none, statuses per variant)"""
        hashes = {}
        status = {}
        for v in variants:
            r = compiled[v][cid]
            status[v] = r["status"]
            if r["status"] == "accept":
                hashes[v] = r["program"]["code_hash"]
        ok_hashes = set(hashes.values())
        return (len(ok_hashes) == 1 and len(hashes) == 4,
                next(iter(ok_hashes)) if len(ok_hashes) == 1 else None,
                status)

    def canonical_program(cid):
        for v in variants:
            if compiled[v][cid]["status"] == "accept":
                return compiled[v][cid]["program"]
        return None

    # ---- C1 cases
    A0_EXAMPLES = {  # A0 §5: identical program JSON + code_hash across 4 variants
        "c1-secure-counter-v05", "c1-linear-escrow-v08", "c1-forte-linear-v100",
        "c1-forte-borrow-v130", "c1-forte-auto-v150", "c1-forte-compact-proof-v160",
    }
    for cid, fname, _origin, calls in C1_DEFS:
        agree, chash, _st = agreement(cid)
        prog = canonical_program(cid)
        if prog is not None:
            programs[cid] = prog
        grounded = cid in A0_EXAMPLES or cid in (
            "c1-portable-counter", "c1-offline-asset-receiver")
        if cid == "c1-guarded-treasury-v06":
            # P1 finding: the shipped example declares a function named
            # `balance`, which every lineage reserves for the balance()
            # builtin -> unanimous compile reject (identifier rule).
            cases["c1"].append({
                "id": cid, "corpus": "C1", "kind": "source",
                "source": src_texts[cid][0], "calls": [],
                "expect": {"compile": "reject", "code_hash": None,
                           "verify_standard": None, "unanimous": True},
                "initial_storage": None,
                "grounding": "P1 corpus build measurement: all 4 Python "
                             "compilers reject this example with 'invalid "
                             "or reserved identifier balance' (the example "
                             "names a function `balance`); consistent with "
                             "A0 counting only 6 compilable L1 examples",
                "notes": "stale example file; kept in the corpus as a "
                         "unanimous-reject case",
            })
            continue
        cases["c1"].append({
            "id": cid, "corpus": "C1", "kind": "source",
            "source": src_texts[cid][0],
            "calls": [{"function": f, "args": a, "caller": c, "expect": e}
                      for f, a, c, e in calls],
            "expect": {
                "compile": "accept",
                "code_hash": chash if (agree and grounded) else None,
                "verify_standard": "accept",
                "unanimous": True if grounded else None,
            },
            "initial_storage": initial_storage(prog) if prog else None,
            "grounding": ("A0 survey §5: identical program JSON and code_hash "
                          "across all 4 Python variants" if cid in A0_EXAMPLES
                          else "plain contract FORTE using only SPEC v0 core "
                               "features; cross-variant agreement measured at "
                               "P1 corpus build time"),
            "notes": "" if agree else
                     "P1 build-time calibration found a divergence; see report",
        })
    for cid, _fname, note in C1_SDK_ONLY:
        prog = canonical_program(cid)
        if prog is not None:
            programs[cid] = prog
        cases["c1"].append({
            "id": cid, "corpus": "C1", "kind": "source",
            "source": src_texts[cid][0],
            "calls": [],
            "expect": {"compile": None, "code_hash": None,
                       "verify_standard": "accept", "unanimous": False},
            "initial_storage": initial_storage(prog) if prog else None,
            "grounding": note + "; chain-standard acceptance of the emitted "
                                "instructions is per FORTE_SPEC_V0 §9.2/§11",
            "notes": "compile expectation is per-variant (SDK-2057 only); "
                     "recorded in baseline results",
        })

    # ---- C5 cases
    C5_EXPECT = {
        "c5-d1-straight": ("reject", "SPEC v0 §9.3 D1: the resident chain "
                           "(Rust-S) rejects unreachable instructions; "
                           "spec §9.1 code_hash identity is not the standard. "
                           "OWNER DECISION J1 (2026-11-29, option A): "
                           "unreachable code is rejected per the chain "
                           "standard; the new Rust compiler must reject it. "
                           "The chain's acceptance rules are unchanged"),
        "c5-d1-branch": ("reject", "SPEC v0 §9.3 D1 (branch form). "
                         "OWNER DECISION J1 (2026-11-29, option A): "
                         "reject per the chain standard"),
        "c5-d1-control": ("accept", "a statement after an if whose branch "
                          "returns is reachable; `terminated` requires a "
                          "guaranteed return on the path (Rust-S forte.rs)"),
        "c5-d2-view-take": ("reject", "SPEC v0 §9.3 D2 + §2.5: view functions "
                            "cannot take/move resources (all implementations "
                            "reject; only the failing stage differs)"),
        "c5-d2-view-move": ("reject", "SPEC v0 §2.5 view restrictions"),
        "c5-d3-asym": ("accept", "SPEC v0 §9.3 D3: resident chain runs the "
                       "relaxed branch-merge rule (first_continues). "
                       "OWNER DECISION J2 (2026-11-29, option A): the "
                       "relaxed rule (chain standard / SDK-2057) is "
                       "authoritative and is to be implemented in the new "
                       "Rust compiler. The L1 Python compilers are NOT "
                       "modified; their stricter merge rule is a KNOWN "
                       "CONSTRAINT (divergence D3 remains recorded for the "
                       "Python lineages until retirement)"),
        "c5-d3-sym": ("accept", "A0 §5 probe: accepted by all 4 variants "
                      "with identical code_hash"),
        "c5-send-source": (None, "SPEC v0 §11 E1: send syntax is SDK-2057 "
                           "only; the emitted SEND_RESOURCE program is a "
                           "chain-standard case (see C3)"),
        "c5-linear-unconsumed": ("reject", "SPEC v0 §4.2: a function must "
                                 "not end with a live resource local"),
        "c5-linear-double-put": ("reject", "SPEC v0 §4.2: a consumed local "
                                 "cannot be put twice"),
        "c5-borrow-write-shared": ("reject", "SPEC v0 §4.1: writes are "
                                   "forbidden inside a shared borrow block"),
        "c5-borrow-mut-view": ("reject", "SPEC v0 §4.1: view functions "
                               "cannot use borrow_mut"),
        "c5-missing-return": ("reject", "SPEC v0 §2.4: every path of a "
                              "value-returning function must return"),
        "c5-type-mismatch": ("reject", "SPEC v0 §3: state assignment is "
                             "type-checked"),
        "c5-unknown-name": ("reject", "SPEC v0 §3: undeclared names are "
                            "rejected"),
    }
    for cid, (exp_compile, grounding) in C5_EXPECT.items():
        prog = canonical_program(cid)
        if prog is not None:
            programs[cid] = prog
        cases["c5"].append({
            "id": cid, "corpus": "C5", "kind": "source",
            "source": src_texts[cid][0], "calls": [],
            "expect": {"compile": exp_compile, "code_hash": None,
                       "verify_standard": exp_compile, "unanimous": None},
            "initial_storage": initial_storage(prog) if prog else None,
            "grounding": grounding, "notes": "",
        })
    # c5-d3-live-return: standard behaviour NOT grounded a priori -> record
    prog = canonical_program("c5-d3-live-return")
    if prog is not None:
        programs["c5-d3-live-return"] = prog
    cases["c5"].append({
        "id": "c5-d3-live-return", "corpus": "C5", "kind": "source",
        "source": src_texts["c5-d3-live-return"][0], "calls": [],
        "expect": {"compile": None, "code_hash": None,
                   "verify_standard": None, "unanimous": None},
        "initial_storage": initial_storage(prog) if prog else None,
        "grounding": "UNDETERMINED: whether a path may return while a "
                     "resource local is still live is not stated in SPEC v0 "
                     "and was not measured in A0; recorded only, not part of "
                     "the standard (see undetermined/u-live-return) ",
        "notes": "record-only case",
    })

    # ---- C3 cases (program fixtures)
    def c3_from_program(cid, prog, producer, expect_std, unanimous, grounding,
                        notes=""):
        path = write_program(cid + ".json", prog)
        cases["c3"].append({
            "id": cid, "corpus": "C3", "kind": "program", "program": path,
            "producer": producer, "calls": [],
            "expect": {"verify_standard": expect_std, "unanimous": unanimous},
            "grounding": grounding, "notes": notes,
        })

    for cid in ["c1-secure-counter-v05", "c1-linear-escrow-v08",
                "c1-forte-linear-v100", "c1-forte-borrow-v130",
                "c1-forte-auto-v150", "c1-forte-compact-proof-v160"]:
        c3_from_program("c3-" + cid[3:], programs[cid], "any (4-variant "
                        "identical)", "accept", True,
                        "A0 §5 + SPEC v0 §5: canonical programs of versions "
                        "1-5 must verify on the chain standard")
    c3_from_program("c3-d1-program", programs["c5-d1-straight"], "L1-1043",
                    "reject", False,
                    "SPEC v0 §9.3 D1: Rust-S rejects unreachable "
                    "instructions; L1 compilers can emit such programs. "
                    "OWNER DECISION J1 (2026-11-29, option A): reject per "
                    "the chain standard; chain acceptance rules unchanged",
                    "known divergence D1: acceptance differs by lineage")
    c3_from_program("c3-d3-program", programs["c5-d3-asym"], "SDK-2057",
                    "accept", False,
                    "SPEC v0 §9.3 D3: resident chain accepts the relaxed "
                    "branch-merge form. OWNER DECISION J2 (2026-11-29, "
                    "option A): the relaxed rule is authoritative for the "
                    "new Rust compiler; L1 Python is not modified",
                    "known divergence D3; KNOWN CONSTRAINT under J2: the "
                    "L1 Python compilers keep the stricter merge rule and "
                    "reject this program (recorded, not to be fixed)")
    c3_from_program("c3-send-program", programs["c5-send-source"], "SDK-2057",
                    "accept", False,
                    "SPEC v0 §9.2/§11 E1: SEND_RESOURCE (v3) is part of the "
                    "chain acceptance standard",
                    "known divergence: L1-1043 / SDK-1059 / Rust-L verifiers "
                    "predate SEND_RESOURCE")
    # tamper cases (grounded in SPEC v0 §5/§9.2)
    counter = json.loads(json.dumps(programs["c1-secure-counter-v05"]))
    bad = json.loads(json.dumps(counter))
    bad["code_hash"] = ("0" if bad["code_hash"][0] != "0" else "1") \
        + bad["code_hash"][1:]
    c3_from_program("c3-tamper-codehash", bad, "mutation of "
                    "c1-secure-counter-v05", "reject", True,
                    "SPEC v0 §9.2: verifiers recompute code_hash")
    bad = json.loads(json.dumps(programs["c1-linear-escrow-v08"]))
    del bad["events"]
    c3_from_program("c3-tamper-missing-events-key", bad, "mutation of "
                    "c1-linear-escrow-v08", "reject", True,
                    "SPEC v0 §5: version 2 programs require the events key")
    bad = json.loads(json.dumps(counter))
    bad["version"] = 2
    c3_from_program("c3-tamper-version-up", bad, "mutation of "
                    "c1-secure-counter-v05", "reject", True,
                    "SPEC v0 §5: version 2 requires events/invariants keys "
                    "the v1 program does not carry")
    bad = json.loads(json.dumps(programs["c1-forte-linear-v100"]))
    bad["version"] = 2
    c3_from_program("c3-tamper-version-opcode", bad, "mutation of "
                    "c1-forte-linear-v100", "reject", True,
                    "SPEC v0 §9.2: TAKE_RESOURCE is not a version-2 opcode")
    bad = json.loads(json.dumps(counter))
    code = bad["functions"]["increment"]["code"]
    for i, inst in enumerate(code):
        if inst[0] == "STORE_STATE":
            code[i] = ["STORE_STATE", "paused"]  # u64 value into bool field
            break
    bad["code_hash"] = digest({k: v for k, v in bad.items()
                               if k != "code_hash"})
    c3_from_program("c3-tamper-recomputed-typebreak", bad, "mutation of "
                    "c1-secure-counter-v05 with recomputed code_hash",
                    "reject", True,
                    "SPEC v0 §9.2: with a valid code_hash the verifier's own "
                    "type/stack simulation must still reject (STORE_STATE "
                    "of a u64 value into a bool field)")
    good = json.loads(json.dumps(counter))
    good["code_hash"] = digest({k: v for k, v in good.items()
                                if k != "code_hash"})
    c3_from_program("c3-recomputed-valid", good, "c1-secure-counter-v05 "
                    "with recomputed code_hash", "accept", True,
                    "control case: proves the recompute procedure used for "
                    "c3-tamper-recomputed-typebreak is correct")

    # ---- undetermined program fixture: return with a live resource local
    # Mutate the SDK-2057 D3 program: drop the PUT_RESOURCE from the IF
    # then-branch, so that path returns while local `t` is still live.
    # Effects are unchanged (the post-merge PUT_RESOURCE remains, and
    # analyze_effects is path-insensitive); code_hash is recomputed.
    live = json.loads(json.dumps(programs["c5-d3-asym"]))
    fcode = live["functions"]["f"]["code"]
    for inst in fcode:
        if inst[0] == "IF":
            inst[1] = [x for x in inst[1] if x[0] != "PUT_RESOURCE"]
    live["code_hash"] = digest({k: v for k, v in live.items()
                                if k != "code_hash"})
    path = write_program("u-live-return-program.json", live)
    cases["und"].append({
        "id": "u-live-return-program", "corpus": "UND", "kind": "program",
        "program": path, "producer": "mutation of c3-d3-program (PUT_RESOURCE "
        "removed from the returning branch; code_hash recomputed)",
        "calls": [],
        "expect": {"verify_standard": None, "unanimous": None},
        "grounding": "UNDETERMINED (u-live-return): SPEC v0 does not state "
                     "whether a verifier must reject a path that returns "
                     "with a live resource local; all 4 compilers reject "
                     "the equivalent source (see c5-d3-live-return) but no "
                     "compiler can emit this program. Recorded only; NOT "
                     "part of the standard.",
        "notes": "record-only",
    })

    # ---- C6 cases
    c6_defs = []
    simple = [
        ("c6-fields-32", gen_fields(32), "accept", "SPEC v0 §10: state fields <= 32"),
        ("c6-fields-33", gen_fields(33), "reject", "SPEC v0 §10: state fields <= 32"),
        ("c6-functions-24", gen_functions(24), "accept", "SPEC v0 §10: functions <= 24"),
        ("c6-functions-25", gen_functions(25), "reject", "SPEC v0 §10: functions <= 24"),
        ("c6-params-8", gen_params(8), "accept", "SPEC v0 §10: params <= 8 per function"),
        ("c6-params-9", gen_params(9), "reject", "SPEC v0 §10: params <= 8 per function"),
        ("c6-events-16", gen_events(16), "accept", "SPEC v0 §10: events <= 16"),
        ("c6-events-17", gen_events(17), "reject", "SPEC v0 §10: events <= 16"),
        ("c6-event-fields-6", gen_events(1, 6), "accept", "SPEC v0 §10: event fields <= 6"),
        ("c6-event-fields-7", gen_events(1, 7), "reject", "SPEC v0 §10: event fields <= 6"),
        ("c6-invariants-16", gen_invariants(16), "accept", "SPEC v0 §10: invariants <= 16"),
        ("c6-invariants-17", gen_invariants(17), "reject", "SPEC v0 §10: invariants <= 16"),
        ("c6-nesting-5", gen_nesting(5), "accept", "SPEC v0 §10: nesting depth <= 5"),
        ("c6-nesting-6", gen_nesting(6), "reject", "SPEC v0 §10: nesting depth <= 5"),
        ("c6-ident-64", gen_ident(64), "accept", "SPEC v0 §10: identifiers <= 64 chars"),
        ("c6-ident-65", gen_ident(65), "reject", "SPEC v0 §10: identifiers <= 64 chars"),
        ("c6-source-32768", gen_source_size(32768), "accept", "SPEC v0 §10: source <= 32,768 bytes"),
        ("c6-source-32769", gen_source_size(32769), "reject", "SPEC v0 §10: source <= 32,768 bytes"),
    ]
    for cid, text, exp, grounding in simple:
        path = write_source(cid + ".forte", text)
        c6_defs.append((cid, path, exp, grounding))
    for target, exp in ((512, "accept"), (513, "reject")):
        got = gen_instructions(target)
        cid = f"c6-instructions-{target}"
        if got is None:
            continue
        text, cnt = got
        path = write_source(cid + ".forte", text)
        c6_defs.append((cid, path, exp,
                        f"SPEC v0 §10: instructions <= 512 (calibrated "
                        f"count={cnt} via L1-1043)"))
    for cid, path, exp, grounding in c6_defs:
        cases["c6"].append({
            "id": cid, "corpus": "C6", "kind": "source", "source": path,
            "calls": [],
            "expect": {"compile": exp, "code_hash": None,
                       "verify_standard": exp, "unanimous": None},
            "initial_storage": None, "grounding": grounding, "notes": "",
        })
    # stack-depth program cases (C6, program kind)
    for pushes, exp in ((64, "accept"), (65, "reject")):
        prog = gen_stack_program(pushes)
        path = write_program(f"c6-stack-{pushes}.json", prog)
        cases["c6"].append({
            "id": f"c6-stack-{pushes}", "corpus": "C6", "kind": "program",
            "program": path, "producer": "hand-built fixture (builder)",
            "calls": [],
            "expect": {"verify_standard": exp, "unanimous": True},
            "grounding": "SPEC v0 §10: operand stack <= 64; fixture is a "
                         "view function whose code pushes N values then "
                         "folds them with ADD (effects manifest empty)",
            "notes": "",
        })

    # ---- policy cases (record-only, separate scope)
    for cid, _fname, _origin in POLICY_DEFS:
        cases["policy"].append({
            "id": cid, "corpus": "POLICY", "kind": "source",
            "source": src_texts[cid][0], "calls": [],
            "expect": {"compile": None, "code_hash": None,
                       "verify_standard": None, "unanimous": None},
            "initial_storage": None,
            "grounding": "policy FORTE (SPEC v0 §1.3) is a separate language "
                         "profile; inclusion in conformance targets is "
                         "undecided (survey G7 / decision J5). A0 §3.1: "
                         "contract compilers reject policy syntax.",
            "notes": "record-only; not part of the conformance standard",
        })

    for key, lst in cases.items():
        fname = {"und": "undetermined"}.get(key, key)
        out = CORPUS / "cases" / (fname + ".json")
        out.write_text(json.dumps({"corpus": key.upper(), "cases": lst},
                                  indent=1, ensure_ascii=False))
        print(key, len(lst), "cases")

    undetermined = [
        {"id": "u-live-return",
         "subject": "returning from a branch while a resource local is live "
                    "(case c5-d3-live-return)",
         "reason": "SPEC v0 does not state the rule and A0 did not measure "
                   "it; the case is kept record-only in C5 and must not be "
                   "treated as the standard until adjudicated",
         "needed": "spec decision (G-spec) or a measured ruling from the "
                   "resident-chain standard"},
        {"id": "u-gas-invoke-boundary",
         "subject": "exact gas boundary 2048/2049 across an invoke chain",
         "reason": "single-call gas cannot exceed 2048 without nested "
                   "invoke (512-instruction cap per program); the Python "
                   "reference executor harness in this corpus does not wire "
                   "multi-contract call handlers, so a cross-implementation "
                   "grounded construction is not available in P1",
         "needed": "multi-contract execution harness shared by all six "
                   "implementations"},
        {"id": "u-serialized-exact-boundary",
         "subject": "program serialized size exactly 32,768 bytes",
         "reason": "an exactly-sized valid program cannot be calibrated "
                   "independently of the instruction/name limits with the "
                   "available generators; only the at-limit source-size "
                   "cases (C6) are registered",
         "needed": "a size-targeted program generator with byte-exact "
                   "canonical padding"},
        {"id": "u-token-boundary",
         "subject": "token count boundary 4096/4097 (SPEC v0 §10)",
         "reason": "reaching ~4096 tokens in a source that stays inside "
                   "the field/function/instruction limits could not be "
                   "calibrated during P1; no token-boundary case is "
                   "registered as standard",
         "needed": "a token-count-targeted source generator"},
        {"id": "u-deployed-fixtures",
         "subject": "real deployed v4/v5 program fixtures from the "
                    "resident chain (survey corpus C4)",
         "reason": "whether FORTE contracts are deployed on the resident "
                   "chain, and which compiler produced them, is unconfirmed "
                   "(A0 §9); P1 is sandbox-only and does not read the "
                   "resident environment",
         "needed": "C4 work under a separate approval"},
        {"id": "u-error-positions",
         "subject": "error position (line/column/span) conformance",
         "reason": "no unified position scheme exists (survey G6): only "
                   "SDK-2057 carries spans; the corpus compares error "
                   "categories (provisional mapping) and records raw "
                   "messages",
         "needed": "error classification/position standard (P2 design "
                   "decision)"},
        {"id": "u-policy-scope",
         "subject": "policy FORTE as a conformance target",
         "reason": "scope decision pending (survey G7 / J5); policy cases "
                   "are stored separately in cases/policy.json as "
                   "record-only",
         "needed": "owner decision on J5"},
        {"id": "u-sdk1059-target",
         "subject": "SDK-1059 as a conformance target",
         "reason": "no tests ship with SDK-1059 (survey G2) and its target "
                   "status is a J5 decision; its baseline results are "
                   "recorded like the other lineages",
         "needed": "owner decision on J5"},
    ]
    (CORPUS / "undetermined" / "undetermined.json").write_text(
        json.dumps({"undetermined": undetermined}, indent=1,
                   ensure_ascii=False))
    print("undetermined", len(undetermined))


if __name__ == "__main__":
    main()
