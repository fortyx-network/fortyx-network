#!/usr/bin/env python3
"""P1 conformance runner.

Runs the corpus against:
  Python (in scope per owner J5 decision): L1-1043, L1-1076, SDK-2057
    (SDK-1059 / SDK v0.7.3 is OUT of scope by owner decision; policy FORTE
     is a separate profile, C1-policy, reported separately)
  Rust-S: prebuilt fortress-core-cli of work-ecdsa/tree (forte-verify / forte-call)
  Rust-L: prebuilt/built fortress-core-cli of app-v182-src if available (verify only)

Pass criteria (COMPATIBILITY_SURVEY section 3.3): code_hash / execution
result / state root / gas byte-exact; errors by category + position.
State root here = digest(canonical(final storage)) computed with the
spec-identical canonical/digest scheme (SPEC v0 section 7).
"""
import json, os, subprocess, sys, hashlib

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
BASE = os.path.expanduser("~/workspace/fortyx")
PY = "/tmp/a0venv/bin/python"
ADDR_OWNER = "fort1" + "2" * 40
ADDR_OTHER = "fort1" + "3" * 40
ADDR_SELF = "fort1" + "1" * 40
RUST_S_CLI = os.path.join(BASE, "work-ecdsa/tree/rust/fortress-core/target/debug/fortress-core-cli")
RUST_L_CLI = os.path.join(ROOT, "rust-l-cli", "fortress-core-cli")

def canonical(v):
    return json.dumps(v, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode()

def digest(v):
    return hashlib.sha3_256(canonical(v)).hexdigest()

# ---- error categorisation (design memo: notes/error_categories.md) ----
CATEGORY_RULES = [
    ("verify-unreachable", ["unreachable"]),
    ("code-hash", ["code_hash", "code hash", "hash mismatch"]),
    ("opcode", ["opcode", "unknown instruction", "unsupported instruction"]),
    ("version-keys", ["version", "missing key", "required key", "signatures", "compact_proof", "malformed program"]),
    ("view-resource", ["view function cannot take", "view cannot move", "view function cannot", "view"]),
    ("linear", ["linear", "live", "branch ownership", "unconsumed", "resource must", "already owned", "already consumed"]),
    ("borrow", ["borrow"]),
    ("arithmetic", ["overflow", "underflow", "division by zero", "divide by zero", "arithmetic"]),
    ("require", ["requirement failed", "require failed", "require"]),
    ("gas", ["gas"]),
    ("limit", ["too large", "too many", "limit", "too deep", "exceed", "maximum", "max ", "identifier too long"]),
    ("type", ["type mismatch", "expected type", "unknown type", "argument type", "storage type"]),
    ("parse", ["expected", "unexpected", "unsupported statement", "unknown", "invalid", "syntax", "token"]),
]
def categorize(msg):
    if not msg:
        return None
    m = msg.lower()
    for cat, keys in CATEGORY_RULES:
        if any(k in m for k in keys):
            return cat
    return "other"

def rust_cli(cli, mode, payload):
    p = subprocess.run([cli, mode], input=json.dumps(payload), capture_output=True, text=True, timeout=120)
    try:
        out = json.loads(p.stdout) if p.stdout.strip() else {}
    except Exception:
        out = {}
    if p.returncode == 0 and out.get("ok"):
        return {"accept": True, "out": out}
    err = out.get("error") or p.stderr.strip()
    return {"accept": False, "error": err}

def main():
    cases = []
    for name in ["C1", "C1-policy", "C3", "C5", "C6"]:
        cases += json.load(open(os.path.join(ROOT, "corpus", name + ".json")))
    jobs = [{"id": c["id"], "kind": c["kind"], "source": c.get("source"),
             "program": c.get("program"), "calls": c.get("calls")} for c in cases]
    jobs_path = os.path.join(ROOT, "results", "jobs.json")
    json.dump(jobs, open(jobs_path, "w"))

    impl_results = {}
    for impl in ["L1-1043", "L1-1076", "SDK-2057"]:
        out_path = os.path.join(ROOT, "results", f"py-{impl}.json")
        subprocess.run([PY, os.path.join(HERE, "py_worker.py"), impl, jobs_path, out_path], check=True)
        impl_results[impl] = json.load(open(out_path))

    # Rust-S verify + execute; Rust-L verify (if binary present)
    rust_s, rust_l = {}, {}
    for c in cases:
        cid = c["id"]
        # program to verify: explicit program, else the program compiled by the
        # chain-lineage compiler available (prefer SDK-2057, else L1-1076/L1-1043)
        prog = c.get("program")
        if prog is None:
            for impl in ["SDK-2057", "L1-1076", "L1-1043"]:
                r = impl_results[impl].get(cid, {})
                if r.get("compile", {}).get("accept"):
                    # worker did not retain full program; recompile cheaply below
                    prog = None
                    break
        rust_s[cid] = {"note": "see rust_program_jobs"}
    # second pass: build program jobs from a dedicated compile dump
    dump_path = os.path.join(ROOT, "results", "programs.json")
    subprocess.run([PY, os.path.join(HERE, "dump_programs.py"), jobs_path, dump_path], check=True)
    programs = json.load(open(dump_path))
    for c in cases:
        cid = c["id"]
        prog = c.get("program") or programs.get(cid)
        entry = {}
        if prog is not None:
            v = rust_cli(RUST_S_CLI, "forte-verify", prog)
            entry["verify"] = {"accept": v["accept"], "error": v.get("error")}
            if os.path.exists(RUST_L_CLI):
                vl = rust_cli(RUST_L_CLI, "forte-verify", prog)
                entry["verify_rust_l"] = {"accept": vl["accept"], "error": vl.get("error")}
            if c["kind"] == "execute" and c.get("calls"):
                storage = {k: v2["initial"] for k, v2 in prog["state"].items()}
                calls_out = []
                for call in c["calls"]:
                    caller = ADDR_OWNER if call.get("caller") == "owner" else ADDR_OTHER
                    req = {"contracts": {ADDR_SELF: {"program": prog, "owner": ADDR_OWNER, "storage": storage}},
                           "address": ADDR_SELF, "function": call["function"], "args": call["args"],
                           "caller": caller, "block_height": 1, "gas_limit": 2048}
                    res = rust_cli(RUST_S_CLI, "forte-call", req)
                    if res["accept"]:
                        out = res["out"]
                        storage = out["contracts"][ADDR_SELF]["storage"]
                        calls_out.append({"ok": True, "gas": out["gas_used"], "return": out["return_value"],
                                          "events": out["events"], "storage": storage})
                    else:
                        calls_out.append({"ok": False, "error": res.get("error")})
                entry["calls"] = calls_out
                entry["final_storage"] = storage
        rust_s[cid] = entry
    json.dump(rust_s, open(os.path.join(ROOT, "results", "rust-s.json"), "w"), indent=1)

    # ---------------- scoring ----------------
    summary = {"cases": {}, "impls": ["L1-1043", "L1-1076", "SDK-2057", "Rust-S", "Rust-L"]}
    for c in cases:
        cid = c["id"]
        exp = c["expected"]
        row = {"corpus": c["corpus"], "expected_accept": exp["accept"], "per_impl": {}, "tags": c.get("tags", [])}
        for impl in ["L1-1043", "L1-1076", "SDK-2057"]:
            r = impl_results[impl].get(cid, {})
            if c["kind"] in ("compile", "execute") and "source" in c:
                got = r.get("compile", {})
                acc = got.get("accept")
                ent = {"accept": acc, "code_hash": got.get("code_hash"),
                       "error_category": categorize(got.get("error")), "error": got.get("error")}
            else:
                got = r.get("verify", {})
                acc = got.get("accept")
                ent = {"accept": acc, "error_category": categorize(got.get("error")), "error": got.get("error")}
            # for compile cases the chain-standard check for Python is compile+self-verify (compile_contract includes verify)
            ent["matches_expected"] = (acc == exp["accept"])
            if acc and exp.get("code_hash"):
                ent["code_hash_match"] = (r.get("program_code_hash") == exp["code_hash"])
            if c["kind"] == "execute" and r.get("calls") is not None:
                ent["calls"] = r["calls"]
                ent["state_root"] = digest(r["final_storage"]) if r.get("final_storage") is not None else None
            row["per_impl"][impl] = ent
        rs = rust_s.get(cid, {})
        if "verify" in rs:
            ent = {"accept": rs["verify"]["accept"],
                   "error_category": categorize(rs["verify"].get("error")), "error": rs["verify"].get("error")}
            ent["matches_expected"] = (rs["verify"]["accept"] == exp["accept"])
            if c["kind"] == "execute" and rs.get("calls") is not None:
                ent["calls"] = rs["calls"]
                ent["state_root"] = digest(rs["final_storage"]) if rs.get("final_storage") is not None else None
            row["per_impl"]["Rust-S"] = ent
        if "verify_rust_l" in rs:
            row["per_impl"]["Rust-L"] = {"accept": rs["verify_rust_l"]["accept"],
                                         "error_category": categorize(rs["verify_rust_l"].get("error")),
                                         "error": rs["verify_rust_l"].get("error"),
                                         "matches_expected": rs["verify_rust_l"]["accept"] == exp["accept"]}
        # cross-implementation execution agreement
        if c["kind"] == "execute":
            sigs = {}
            for impl, ent in row["per_impl"].items():
                if "calls" in ent:
                    sig = json.dumps([{k: cl.get(k) for k in ("ok", "gas", "return", "storage")} | {"events": cl.get("events")} for cl in ent["calls"]], sort_keys=True, default=str)
                    sigs[impl] = sig
            row["exec_agreement"] = (len(set(sigs.values())) <= 1) if sigs else None
            row["exec_sigs"] = list(sigs.keys())
        summary["cases"][cid] = row
    json.dump(summary, open(os.path.join(ROOT, "results", "summary.json"), "w"), indent=1, ensure_ascii=False)
    print("cases:", len(summary["cases"]))

if __name__ == "__main__":
    main()
