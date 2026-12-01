#!/usr/bin/env python3
"""FAP Phase 3 bridge to the real FORTE contract compiler.

Reads one JSON request on stdin:
    {"source": "<FORTE source>"}
Writes one JSON reply on stdout:
    {"ok": true,  "program": {...compiled program...}}
    {"ok": false, "error_type": "CompileError", "error": "<message>"}

The compiler is the tree's own `fortress.forte_contract.compile_contract`
— the same compiler the chain's tooling uses. The tree root (the
directory containing the `fortress` package) is passed with --tree.
This bridge never writes files and never touches any chain state; it
is a pure source -> program (or structured error) function.
"""
import argparse
import json
import sys


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--tree", required=True, help="directory containing the fortress package")
    args = ap.parse_args()
    sys.path.insert(0, args.tree)

    try:
        from fortress.forte_contract import compile_contract
    except Exception as exc:  # import failure is a hard environment error
        print(json.dumps({"ok": False, "error_type": "BridgeImportError", "error": str(exc)}))
        return 0

    try:
        req = json.loads(sys.stdin.read())
        source = req["source"]
        if not isinstance(source, str):
            raise ValueError("source must be a string")
    except Exception as exc:
        print(json.dumps({"ok": False, "error_type": "BridgeRequestError", "error": str(exc)}))
        return 0

    try:
        program = compile_contract(source)
        print(json.dumps({"ok": True, "program": program}))
    except Exception as exc:
        print(json.dumps({
            "ok": False,
            "error_type": type(exc).__name__,
            "error": str(exc),
        }))
    return 0


if __name__ == "__main__":
    sys.exit(main())
