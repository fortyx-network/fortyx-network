#!/usr/bin/env python3
"""Worker: run corpus jobs against ONE Python implementation.
Usage: py_worker.py IMPL jobs.json out.json
IMPL in {L1-1043, L1-1076, SDK-2057}. Read-only use of the implementations."""
import json, os, sys, importlib, traceback

BASE = os.path.expanduser("~/workspace/fortyx")
IMPLS = {
    "L1-1043": (os.path.join(BASE, "app-v182-src"), "fortress.forte_contract"),
    "L1-1076": (os.path.join(BASE, "work-ecdsa/tree"), "fortress.forte_contract"),
    "SDK-2057": (os.path.join(BASE, "work-ecdsa/tree/tools/forte-sdk/src"), "forte_lang.contract"),
}
ADDR_OWNER = "fort1" + "2" * 40
ADDR_OTHER = "fort1" + "3" * 40
ADDR_SELF = "fort1" + "1" * 40

def main():
    impl, jobs_path, out_path = sys.argv[1], sys.argv[2], sys.argv[3]
    path, modname = IMPLS[impl]
    sys.path.insert(0, path)
    mod = importlib.import_module(modname)
    jobs = json.load(open(jobs_path))
    results = {}
    for job in jobs:
        cid = job["id"]
        r = {}
        program = job.get("program")
        if job["kind"] in ("compile", "execute") and job.get("source"):
            try:
                program = mod.compile_contract(job["source"])
                r["compile"] = {"accept": True, "code_hash": program["code_hash"],
                                "version": program["version"]}
            except Exception as e:
                r["compile"] = {"accept": False, "error": f"{type(e).__name__}: {e}"}
                program = None
        if program is not None:
            try:
                mod.verify_program(program)
                r["verify"] = {"accept": True}
            except Exception as e:
                r["verify"] = {"accept": False, "error": f"{type(e).__name__}: {e}"}
            r["program_code_hash"] = program.get("code_hash")
            if job["kind"] == "execute" and job.get("calls"):
                storage = {k: v["initial"] for k, v in program["state"].items()}
                calls_out = []
                for call in job["calls"]:
                    caller = ADDR_OWNER if call.get("caller") == "owner" else ADDR_OTHER
                    try:
                        ns, gas, ret, events = mod.execute_contract_result(
                            program, storage, call["function"], call["args"],
                            caller=caller, block_height=1, owner=ADDR_OWNER)
                        storage = ns
                        calls_out.append({"ok": True, "gas": gas, "return": ret,
                                          "events": events, "storage": ns})
                    except Exception as e:
                        calls_out.append({"ok": False, "error": f"{type(e).__name__}: {e}"})
                r["calls"] = calls_out
                r["final_storage"] = storage
        results[cid] = r
    json.dump(results, open(out_path, "w"), indent=1, ensure_ascii=False)

if __name__ == "__main__":
    main()
