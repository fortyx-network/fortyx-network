#!/usr/bin/env python3
"""run_corpus.py — execute the FORTE conformance corpus against all six
implementations and record the baseline results.

Implementations:
  Python : L1-1043, L1-1076, SDK-1059, SDK-2057   (via runner/py_driver.py)
  Rust-S : runner/bin/fortress-core-cli-rust-s     (forte-verify / forte-call)
  Rust-L : runner/bin/forte-verify-l               (verify; harness over the
           unmodified app-v182-src forte.rs/json.rs)
           runner/bin/forte_runner                 (execute; unmodified
           fortress-engine build)

Comparisons (roadmap §3.3):
  - compile: program JSON byte-equality (canonical form) across compilers
  - verify : accept/reject per implementation; Rust-S is the chain standard
  - execute: (storage, gas, return_value, events) byte-equality per call;
             faults compared by provisional error category (classify.py)

Output: results/baseline-YYYYMMDD.json + a printed summary.
Run: /tmp/a0venv/bin/python runner/run_corpus.py
"""
import hashlib
import json
import os
import subprocess
import sys
from datetime import date
from pathlib import Path

HERE = Path(__file__).resolve().parent
CORPUS = HERE.parent
ROOT = Path.home() / "workspace" / "fortyx"
VENV_PY = "/tmp/a0venv/bin/python"
DRIVER = str(HERE / "py_driver.py")
RUST_S = str(HERE / "bin" / "fortress-core-cli-rust-s")
# FORTE_RUST_L_VERIFY overrides the Rust-L verify binary (e.g. the full
# fortress-core build forte-verify-l-full instead of the P1 harness);
# FORTE_BASELINE_NAME overrides the output file name so a re-baseline
# never overwrites an earlier baseline.
RUST_L_VERIFY = os.environ.get(
    "FORTE_RUST_L_VERIFY", str(HERE / "bin" / "forte-verify-l"))
RUST_L_EXEC = str(HERE / "bin" / "forte_runner")
sys.path.insert(0, str(HERE))
from classify import classify  # noqa: E402

PY_VARIANTS = ["L1-1043", "L1-1076", "SDK-1059", "SDK-2057"]
IMPLS = PY_VARIANTS + ["Rust-S", "Rust-L"]
OWNER = "fort1" + "3" * 40
OTHER = "fort1" + "4" * 40
ADDR = "fort1" + "5" * 40
CALLERS = {"owner": OWNER, "other": OTHER}


def canon(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"))


def md5(path):
    return hashlib.md5(Path(path).read_bytes()).hexdigest()


def py_batch(variant, ops):
    tmp = Path("/tmp/p1build/run-ops.json")
    tmp.write_text(json.dumps({"ops": ops}))
    out = Path("/tmp/p1build/run-out.json")
    subprocess.run([VENV_PY, DRIVER, "--variant", variant, "--ops", str(tmp),
                    "--out", str(out)], check=True)
    data = json.loads(out.read_text())
    return {r["id"]: r for r in data["results"]}


def rust_verify(binary, mode, program):
    if mode == "cli":
        cmd = [binary, "forte-verify"]
    else:
        cmd = [binary]
    p = subprocess.run(cmd, input=json.dumps(program), text=True,
                       capture_output=True, timeout=120)
    text = (p.stdout or "").strip()
    try:
        out = json.loads(text)
    except json.JSONDecodeError:
        return {"status": "reject", "error": (p.stderr or text)[:400]}
    if out.get("ok"):
        return {"status": "accept"}
    return {"status": "reject", "error": str(out.get("error"))[:400]}


def rust_s_call(program, storage, call, caller):
    req = {"contracts": {ADDR: {"program": program, "owner": OWNER,
                                "storage": storage}},
           "address": ADDR, "function": call["function"],
           "args": call["args"], "caller": caller,
           "block_height": 1, "gas_limit": 2048}
    p = subprocess.run([RUST_S, "forte-call"], input=json.dumps(req),
                       text=True, capture_output=True, timeout=120)
    if p.returncode != 0:
        return {"status": "fault",
                "error": (p.stderr or p.stdout).strip()[:400]}
    out = json.loads(p.stdout)
    return {"status": "ok", "storage": out["contracts"][ADDR]["storage"],
            "gas": out["gas_used"], "return_value": out["return_value"],
            "events": out["events"]}


def rust_l_call(program, storage, call, caller):
    req = {"program": program, "storage": storage,
           "function": call["function"], "args": call["args"],
           "caller": caller, "owner": OWNER,
           "block_height": 1, "gas_limit": 2048}
    p = subprocess.run([RUST_L_EXEC], input=json.dumps(req), text=True,
                       capture_output=True, timeout=120)
    if p.returncode != 0:
        return {"status": "fault",
                "error": (p.stderr or p.stdout).strip()[:400]}
    out = json.loads(p.stdout)
    return {"status": "ok", "storage": out["storage"], "gas": out["gas_used"],
            "return_value": out["return_value"], "events": out["events"]}


def exec_outcome(step):
    """Canonical comparison key for one execution step."""
    if step["status"] != "ok":
        return canon({"status": "fault",
                      "category": classify(step.get("error", ""))})
    return canon({"status": "ok", "storage": step["storage"],
                  "gas": step["gas"], "return_value": step["return_value"],
                  "events": step["events"]})


def main():
    cases = []
    for name in ["c1", "c3", "c5", "c6", "policy", "undetermined"]:
        data = json.loads((CORPUS / "cases" / f"{name}.json").read_text())
        cases.extend(data["cases"])
    by_id = {c["id"]: c for c in cases}

    # ---------- compile (Python variants, batched)
    compile_res = {v: {} for v in PY_VARIANTS}
    source_cases = [c for c in cases if c["kind"] == "source"]
    for v in PY_VARIANTS:
        ops = [{"id": c["id"], "op": "compile",
                "source": (CORPUS / c["source"]).read_text()}
               for c in source_cases]
        compile_res[v] = py_batch(v, ops)

    # ---------- canonical program per case
    def canonical_program(case):
        if case["kind"] == "program":
            return json.loads((CORPUS / case["program"]).read_text())
        for v in PY_VARIANTS:
            r = compile_res[v][case["id"]]
            if r["status"] == "accept":
                return r["program"]
        return None

    programs = {c["id"]: canonical_program(c) for c in cases}

    # ---------- verify (all six)
    verify_res = {impl: {} for impl in IMPLS}
    for v in PY_VARIANTS:
        ops = [{"id": c["id"], "op": "verify", "program": programs[c["id"]]}
               for c in cases if programs[c["id"]] is not None]
        verify_res[v] = py_batch(v, ops)
    for c in cases:
        prog = programs[c["id"]]
        if prog is None:
            continue
        verify_res["Rust-S"][c["id"]] = rust_verify(RUST_S, "cli", prog)
        verify_res["Rust-L"][c["id"]] = rust_verify(RUST_L_VERIFY, "harness",
                                                    prog)

    # ---------- execute (cases with calls; per-call, faults do not
    # advance storage — execution is atomic, so a faulted call leaves the
    # state untouched and later calls still run against the same storage)
    exec_res = {impl: {} for impl in IMPLS}
    for c in cases:
        if not c.get("calls") or programs[c["id"]] is None:
            continue
        prog = programs[c["id"]]
        storage0 = c.get("initial_storage")
        if storage0 is None:
            continue
        storage = json.loads(json.dumps(storage0))
        steps_by_impl = {impl: [] for impl in IMPLS}
        for k in c["calls"]:
            caller = CALLERS[k["caller"]]
            call = {"function": k["function"], "args": k["args"]}
            outcomes = {}
            for v in PY_VARIANTS:
                out = py_batch(v, [{"id": c["id"], "op": "sequence",
                                    "program": prog, "storage": storage,
                                    "owner": OWNER,
                                    "calls": [{**call, "caller": caller}]}])
                steps = out[c["id"]].get("steps", [])
                outcomes[v] = steps[0] if steps else {
                    "status": "fault", "error": "no step returned"}
            for impl, fn in (("Rust-S", rust_s_call),
                             ("Rust-L", rust_l_call)):
                outcomes[impl] = fn(prog, storage, call, caller)
            for impl in IMPLS:
                steps_by_impl[impl].append(outcomes[impl])
            oks = [outcomes[i] for i in IMPLS
                   if outcomes[i]["status"] == "ok"]
            if oks:
                storage = oks[0]["storage"]
        for impl in IMPLS:
            exec_res[impl][c["id"]] = steps_by_impl[impl]

    # ---------- assemble per-case records
    records = []
    for c in cases:
        rec = {"id": c["id"], "corpus": c["corpus"], "kind": c["kind"],
               "grounding": c.get("grounding", ""),
               "expect": c.get("expect", {})}
        # compile
        comp = {}
        hashes = set()
        progs_equal = None
        prog_canons = set()
        for v in PY_VARIANTS:
            if c["kind"] != "source":
                continue
            r = compile_res[v][c["id"]]
            entry = {"status": r["status"]}
            if r["status"] == "accept":
                entry["code_hash"] = r["program"]["code_hash"]
                hashes.add(r["program"]["code_hash"])
                prog_canons.add(canon(r["program"]))
            else:
                entry["error"] = r.get("error", "")[:300]
                entry["category"] = classify(r.get("error", ""))
            comp[v] = entry
        if comp:
            rec["compile"] = comp
            rec["compile_program_identical"] = len(prog_canons) <= 1
        # verify
        ver = {}
        for impl in IMPLS:
            r = verify_res[impl].get(c["id"])
            if r is None:
                ver[impl] = {"status": "n/a"}
                continue
            entry = {"status": r["status"]}
            if r["status"] != "accept":
                entry["error"] = r.get("error", "")[:300]
                entry["category"] = classify(r.get("error", ""))
            ver[impl] = entry
        rec["verify"] = ver
        std = c.get("expect", {}).get("verify_standard")
        if std is not None and programs[c["id"]] is not None:
            rec["rust_s_matches_standard"] = (
                verify_res["Rust-S"][c["id"]]["status"] ==
                ("accept" if std == "accept" else "reject"))
        ver_statuses = {i: ver[i]["status"] for i in IMPLS
                        if ver[i]["status"] != "n/a"}
        rec["verify_unanimous"] = (
            len(set(ver_statuses.values())) == 1 if ver_statuses else None)
        # execute
        if c["id"] in exec_res["Rust-S"] or any(
                c["id"] in exec_res[i] for i in IMPLS):
            steps_cmp = []
            n_calls = len(c["calls"])
            for idx in range(n_calls):
                outcomes = {}
                for impl in IMPLS:
                    steps = exec_res[impl].get(c["id"], [])
                    if idx < len(steps):
                        outcomes[impl] = exec_outcome(steps[idx])
                    else:
                        outcomes[impl] = "missing"
                steps_cmp.append({
                    "call": c["calls"][idx]["function"],
                    "expect": c["calls"][idx]["expect"],
                    "unanimous": len(set(outcomes.values())) == 1,
                    "outcomes": outcomes,
                    "detail": {impl: exec_res[impl][c["id"]][idx]
                               for impl in IMPLS
                               if idx < len(exec_res[impl].get(c["id"], []))},
                })
            rec["execute"] = steps_cmp
        records.append(rec)

    meta = {
        "date": date.today().isoformat(),
        "python": subprocess.run([VENV_PY, "--version"], capture_output=True,
                                 text=True).stdout.strip(),
        "openssl": subprocess.run(["openssl", "version"], capture_output=True,
                                  text=True).stdout.strip(),
        "variant_sources_md5": {
            "L1-1043": md5(ROOT / "app-v182-src/fortress/forte_contract.py"),
            "L1-1076": md5(ROOT / "work-ecdsa/tree/fortress/forte_contract.py"),
            "SDK-1059": md5(ROOT / "app-v182-src/tools/forte-sdk/src/forte_lang/contract.py"),
            "SDK-2057": md5(ROOT / "work-ecdsa/tree/tools/forte-sdk/src/forte_lang/contract.py"),
            "Rust-S forte.rs": md5(ROOT / "work-ecdsa/tree/rust/fortress-core/src/forte.rs"),
            "Rust-L forte.rs": md5(ROOT / "app-v182-src/rust/fortress-core/src/forte.rs"),
            "Rust-L json.rs": md5(ROOT / "app-v182-src/rust/fortress-core/src/json.rs"),
        },
        "binaries_md5": {
            "fortress-core-cli-rust-s": md5(RUST_S),
            Path(RUST_L_VERIFY).name: md5(RUST_L_VERIFY),
            "forte_runner": md5(RUST_L_EXEC),
        },
        "runner_md5": {
            "classify.py": md5(HERE / "classify.py"),
            "error_scheme": "ERROR_SCHEME.md v1",
        },
    }
    out_name = os.environ.get(
        "FORTE_BASELINE_NAME", f"baseline-{date.today():%Y%m%d}.json")
    out_path = CORPUS / "results" / out_name
    out_path.write_text(json.dumps({"meta": meta, "cases": records},
                                   indent=1, ensure_ascii=False))
    print("wrote", out_path)
    # summary
    for rec in records:
        ver = "/".join(rec["verify"][i]["status"][:3] for i in IMPLS)
        exe = ""
        if "execute" in rec:
            exe = " exec:" + ",".join(
                "OK" if s["unanimous"] else "SPLIT" for s in rec["execute"])
        std = rec.get("rust_s_matches_standard")
        print(f"{rec['id']:36s} verify[{ver}] std_match={std}{exe}")


if __name__ == "__main__":
    main()
