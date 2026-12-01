#!/usr/bin/env python3
"""py_driver.py — per-variant Python adapter for the FORTE conformance corpus.

Runs ONE Python compiler variant in an isolated process and executes a batch
of operations (compile / verify / execute) described in a JSON file.

Usage:
  py_driver.py --variant L1-1043 --ops ops.json --out results.json

Variants:
  L1-1043   app-v182-src/fortress/forte_contract.py        (fortress.forte_contract)
  L1-1076   work-ecdsa/tree/fortress/forte_contract.py     (fortress.forte_contract)
  SDK-1059  app-v182-src/tools/forte-sdk/src/forte_lang/contract.py
  SDK-2057  work-ecdsa/tree/tools/forte-sdk/src/forte_lang/contract.py

Input ops JSON: {"ops": [ {"id": ..., "op": "compile", "source": "..."},
                          {"id": ..., "op": "verify",  "program": {...}},
                          {"id": ..., "op": "execute", "program": {...},
                           "storage": {...}, "function": "...", "args": {...},
                           "caller": "...", "owner": "...", "block_height": 1,
                           "gas_limit": 2048} ]}
Output JSON: {"variant": ..., "results": [ {"id": ..., ...} ]}

Result shapes:
  compile accept : {"status": "accept", "program": {...}, "code_hash": "..."}
  compile reject : {"status": "reject", "error_type": "...", "error": "..."}
  verify         : {"status": "accept"} | {"status": "reject", ...}
  execute ok     : {"status": "ok", "storage": {...}, "gas": n,
                    "return_value": ..., "events": [...]}
  execute fault  : {"status": "fault", "error_type": "...", "error": "..."}

The driver never writes outside its --out path. All trees are read-only inputs.
"""
import argparse
import json
import sys
from pathlib import Path

ROOT = Path.home() / "workspace" / "fortyx"

VARIANTS = {
    "L1-1043": ("fortress", ROOT / "app-v182-src"),
    "L1-1076": ("fortress", ROOT / "work-ecdsa" / "tree"),
    "SDK-1059": ("sdk", ROOT / "app-v182-src" / "tools" / "forte-sdk" / "src"),
    "SDK-2057": ("sdk", ROOT / "work-ecdsa" / "tree" / "tools" / "forte-sdk" / "src"),
}


def load_module(variant):
    kind, path = VARIANTS[variant]
    sys.path.insert(0, str(path))
    if kind == "fortress":
        from fortress.forte_contract import (
            compile_contract,
            verify_program,
            execute_contract_result,
        )
    else:
        from forte_lang.contract import (
            compile_contract,
            verify_program,
            execute_contract_result,
        )
    return compile_contract, verify_program, execute_contract_result


def jsonable(value):
    """Recursively convert tuples to lists so results are JSON-shaped."""
    if isinstance(value, tuple):
        return [jsonable(v) for v in value]
    if isinstance(value, list):
        return [jsonable(v) for v in value]
    if isinstance(value, dict):
        return {str(k): jsonable(v) for k, v in value.items()}
    return value


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--variant", required=True, choices=sorted(VARIANTS))
    ap.add_argument("--ops", required=True)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()

    compile_contract, verify_program, execute_contract_result = load_module(args.variant)
    ops = json.loads(Path(args.ops).read_text())["ops"]
    results = []
    for op in ops:
        rec = {"id": op["id"]}
        try:
            if op["op"] == "compile":
                program = compile_contract(op["source"])
                rec["status"] = "accept"
                rec["program"] = jsonable(program)
                rec["code_hash"] = program.get("code_hash")
            elif op["op"] == "verify":
                verify_program(op["program"])
                rec["status"] = "accept"
            elif op["op"] == "sequence":
                storage = op["storage"]
                steps = []
                for call in op["calls"]:
                    try:
                        storage, gas, ret, events = execute_contract_result(
                            op["program"],
                            storage,
                            call["function"],
                            call["args"],
                            caller=call["caller"],
                            block_height=call.get("block_height", 1),
                            owner=op["owner"],
                            gas_limit=call.get("gas_limit", 2048),
                        )
                        steps.append({
                            "status": "ok",
                            "storage": jsonable(storage),
                            "gas": gas,
                            "return_value": jsonable(ret),
                            "events": jsonable(events),
                        })
                    except Exception as exc:  # noqa: BLE001
                        steps.append({
                            "status": "fault",
                            "error_type": type(exc).__name__,
                            "error": str(exc),
                        })
                        break
                rec["status"] = "ok"
                rec["steps"] = steps
            elif op["op"] == "execute":
                storage, gas, ret, events = execute_contract_result(
                    op["program"],
                    op["storage"],
                    op["function"],
                    op["args"],
                    caller=op["caller"],
                    block_height=op.get("block_height", 1),
                    owner=op["owner"],
                    gas_limit=op.get("gas_limit", 2048),
                )
                rec["status"] = "ok"
                rec["storage"] = jsonable(storage)
                rec["gas"] = gas
                rec["return_value"] = jsonable(ret)
                rec["events"] = jsonable(events)
            else:
                rec["status"] = "driver_error"
                rec["error"] = f"unknown op {op['op']}"
        except Exception as exc:  # CompileError / ContractFault / anything else
            rec["status"] = "fault" if op["op"] == "execute" else "reject"
            rec["error_type"] = type(exc).__name__
            rec["error"] = str(exc)
        results.append(rec)
    Path(args.out).write_text(json.dumps({"variant": args.variant, "results": results}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
