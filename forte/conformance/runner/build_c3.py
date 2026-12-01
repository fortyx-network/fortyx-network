#!/usr/bin/env python3
"""Build C3 (program JSON corpus). Programs are obtained by running the
existing compilers read-only; mutations are deterministic edits whose
expected verdict follows from SPEC v0 sections 5/6/9 (Rust-S rules)."""
import json, os, sys, copy, importlib

BASE = os.path.expanduser("~/workspace/fortyx")
OUT = os.path.join(BASE, "forte-conformance", "corpus", "C3.json")

sys.path.insert(0, os.path.join(BASE, "app-v182-src"))
L1 = importlib.import_module("fortress.forte_contract")
L1.compile_contract("contract T { state x: u64 = 0; pub fn g() { } }")  # force lazy imports
sys.path.insert(0, os.path.join(BASE, "work-ecdsa/tree/tools/forte-sdk/src"))
SDK = importlib.import_module("forte_lang.contract")

cases = []
def case(cid, basis, bk, expected, program, **kw):
    d = {"id": cid, "corpus": "C3", "kind": "program", "basis": basis,
         "basis_kind": bk, "expected": expected, "program": program}
    d.update(kw)
    return d

# version coverage v1..v5 from C1 sources
c1 = json.load(open(os.path.join(BASE, "forte-conformance/corpus/C1.json")))
for c in c1:
    p = L1.compile_contract(c["source"])
    cases.append(case(f"C3-prog-{c['id']}", 
                      "SPEC v0 sections 5-7: program JSON format per version, code_hash = SHA3-256 of canonical JSON without the code_hash field. Program produced by L1-1043; A0 measured all variants agree on these examples.",
                      "spec", {"accept": True, "version": p["version"], "code_hash": p["code_hash"]}, p,
                      tags=["version-v%d" % p["version"]]))

# D1 program (L1 accepts & hashes it; chain standard rejects at verify)
d1_src = [c for c in json.load(open(os.path.join(BASE, "forte-conformance/corpus/C5.json"))) if c["id"] == "C5-D1-unreachable-after-return"][0]["source"]
p_d1 = L1.compile_contract(d1_src)
cases.append(case("C3-prog-D1-unreachable",
                  "Rust-S verifier rejects any instruction after a guaranteed RETURN (terminated flag; SPEC v0 section 9.3 D1). The program itself is well-formed L1 output with a valid code_hash, so the rejection is purely the chain-standard unreachable rule.",
                  "rust-s-rule", {"accept": False, "error_category": "verify-unreachable"}, p_d1,
                  tags=["known-divergence-D1"]))

# D3 program (SDK-2057 output; chain standard accepts)
d3_src = [c for c in json.load(open(os.path.join(BASE, "forte-conformance/corpus/C5.json"))) if c["id"] == "C5-D3-asymmetric-join"][0]["source"]
p_d3 = SDK.compile_contract(d3_src)
cases.append(case("C3-prog-D3-relaxed-join",
                  "Rust-S verifier uses the relaxed join rule (live equality only among continuing branches; SPEC v0 section 9.3 D3). Program produced by SDK-2057, the compiler of the chain lineage.",
                  "rust-s-rule", {"accept": True, "code_hash": p_d3["code_hash"]}, p_d3,
                  tags=["known-divergence-D3"]))

# SEND_RESOURCE program (SDK-2057 send source)
send_src = [c for c in json.load(open(os.path.join(BASE, "forte-conformance/corpus/C5.json"))) if c["id"] == "C5-send-source-syntax"][0]["source"]
p_send = SDK.compile_contract(send_src)
cases.append(case("C3-prog-send-resource",
                  "SEND_RESOURCE is chain-standard: genesis flag forte_resources=send-resource-v1 is ON and Rust-S verifies/effects-analyses it (SPEC v0 section 9.3). Program produced by SDK-2057 (only source-level generator).",
                  "rust-s-rule", {"accept": True, "code_hash": p_send["code_hash"]}, p_send,
                  tags=["stage4", "send-resource"]))

# new-opcode program: the IF_RESULT/BORROW_LOCAL/DRAIN_LOCAL vector embedded in
# Rust-S full_vm.rs tests - extracted mechanically from the source file
# (a hand transcription in the first P1 draft diverged and failed code_hash
# verification; extraction is now part of the builder).
import re as _re
_vm_src = open(os.path.join(BASE, "work-ecdsa/tree/rust/fortress-engine/src/full_vm.rs")).read()
_vm_cases = json.loads(_re.search(r'let cases: Value = serde_json::from_str\(r#"(.*?)"#\)', _vm_src, _re.S).group(1))
vault_prog = _vm_cases[0]["request"]["contracts"]["fort1" + "1" * 40]["program"]
cases.append(case("C3-prog-new-opcodes",
                  "Owner decision J4: formal-adoption candidates are limited to what the chain already accepts. Rust-S accepts the 6 new opcodes (IF_RESULT/BORROW_LOCAL/DRAIN_LOCAL/READ_LOCAL_REF etc.); this exact program and its execution expectations are the test vector embedded in Rust-S full_vm.rs (true-arm: writes bank=7 escrow=3, gas 16, return 3).",
                  "rust-s-rule", {"accept": True, "code_hash": vault_prog["code_hash"]}, vault_prog,
                  kind="execute",
                  calls=[{"function": "run", "args": {"on": True, "qty": 3}, "caller": "owner"}],
                  expected_storage={"bank": 7, "escrow": 3}, expected_gas=16, expected_return=3,
                  tags=["new-opcodes", "sdk-format"]))

# mutations of the secure_counter program
base_prog = [c for c in cases if c["id"] == "C3-prog-C1-secure_counter_v05"][0]["program"]
m = copy.deepcopy(base_prog); m["code_hash"] = "0" * 64
cases.append(case("C3-mut-tampered-code-hash",
                  "SPEC v0 section 7/9.2: the verifier recomputes code_hash and compares; a tampered hash is rejected.",
                  "spec", {"accept": False, "error_category": "code-hash"}, m, tags=["mutation"]))
m = copy.deepcopy(base_prog)
fn0 = next(iter(m["functions"].values())); fn0["code"].append(["NO_SUCH_OPCODE"])
# recompute hash so only the opcode rule can reject it: use SDK hashing (identical scheme)
sys.path.insert(0, os.path.join(BASE, "work-ecdsa/tree/tools/forte-sdk/src"))
from forte_lang.hashing import digest, canonical  # noqa
body = {k: v for k, v in m.items() if k != "code_hash"}
m["code_hash"] = digest(body)
if m["code_hash"] is None:
    raise SystemExit("canonical/digest API mismatch - inspect forte_lang.hashing")
cases.append(case("C3-mut-unknown-opcode",
                  "SPEC v0 section 6: the verifier accepts only the opcode set allowed for the program version; an unknown opcode is rejected even with a self-consistent code_hash.",
                  "spec", {"accept": False, "error_category": "opcode"}, m, tags=["mutation"]))
# v4 program missing required key
auto_prog = [c for c in cases if c["id"] == "C3-prog-C1-forte_auto_v150"][0]["program"]
m = copy.deepcopy(auto_prog); del m["signatures"]
body = {k: v for k, v in m.items() if k != "code_hash"}; m["code_hash"] = digest(body)
cases.append(case("C3-mut-v4-missing-signatures-key",
                  "SPEC v0 section 5: version 4 requires the signatures key (value 'auto'); a v4 program without it is rejected.",
                  "spec", {"accept": False, "error_category": "version-keys"}, m, tags=["mutation"]))
# v5 wrong compact_proof value
cp_prog = [c for c in cases if c["id"] == "C3-prog-C1-forte_compact_proof_v160"][0]["program"]
m = copy.deepcopy(cp_prog); m["compact_proof"] = "prefer_something_else"
body = {k: v for k, v in m.items() if k != "code_hash"}; m["code_hash"] = digest(body)
cases.append(case("C3-mut-v5-wrong-compact-proof",
                  "SPEC v0 section 5: version 5 requires compact_proof == 'prefer_fn_dsa_1024'; any other value is rejected.",
                  "spec", {"accept": False, "error_category": "version-keys"}, m, tags=["mutation"]))
# version out of range
m = copy.deepcopy(base_prog); m["version"] = 9
body = {k: v for k, v in m.items() if k != "code_hash"}; m["code_hash"] = digest(body)
cases.append(case("C3-mut-version-9",
                  "SPEC v0 section 5: program versions are 1..5; version 9 is outside the defined range and rejected.",
                  "spec", {"accept": False, "error_category": "version-keys"}, m, tags=["mutation"]))

json.dump(cases, open(OUT, "w"), indent=1, ensure_ascii=False)
print("C3", len(cases), "versions:", sorted({c['program']['version'] for c in cases}))
