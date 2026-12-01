"""Offline FORTE toolchain. `fortec` has no chain/network/wallet operations."""
from __future__ import annotations

import argparse
import copy
import json
import sys
from pathlib import Path

from . import __version__
from .backends import (EVM_TARGETS, build_target, compile_evm, compile_sbf,
                       generated_sources, write_sources)
from .ir import make_ir, verify_ir
from .audit import audit_program, bounded_model_check
from .contract import (CompileError, ContractFault, check_invariants,
                       compile_contract, execute_contract_result, verify_program)
from .hashing import canonical

OWNER = "fort1" + "1" * 40
CHAIN_TARGETS = (*EVM_TARGETS, "solana", "near")
SUPPORTED_TARGETS = ("fortyx", "ir", *CHAIN_TARGETS)


def emit(data: object, *, stderr: bool = False) -> None:
    print(json.dumps(data, ensure_ascii=False, sort_keys=True, indent=2),
          file=sys.stderr if stderr else sys.stdout)


def load_source(path: Path) -> dict:
    source = path.read_text(encoding="utf-8")
    program = compile_contract(source)
    verify_program(program)
    return program


def metadata(program: dict) -> dict:
    return {
        "ok": True,
        "language": "FORTE",
        "version": program["version"],
        "name": program["name"],
        "code_hash": program["code_hash"],
        "state": {name: value["type"] for name, value in program["state"].items()},
        "functions": {
            name: {
                "visibility": item["visibility"],
                "params": item["params"],
                "mode": item.get("mode", "write"),
                "effects": item.get("effects", {}),
            }
            for name, item in program["functions"].items()
        },
        "signature_policy": program.get("signatures", "not-declared"),
        "parallel_policy": program.get("parallel", "not-declared"),
        "compact_proof": program.get("compact_proof", "not-declared"),
    }


def validate_json_dict(source: str, label: str) -> dict:
    data = json.loads(source)
    if type(data) is not dict:
        raise ValueError(label + " must be a JSON object")
    return data


def initial_state(program: dict) -> dict:
    return {name: copy.deepcopy(entry["initial"]) for name, entry in program["state"].items()}


def call(program: dict, storage: dict, method: str, args: dict, *,
         caller: str = OWNER, owner: str = OWNER, height: int = 1, gas: int = 2048,
         readonly: bool = False, trace: bool = False) -> dict:
    opcodes: list = []
    updated, used, value, events = execute_contract_result(
        program, storage, method, args, caller=caller, owner=owner,
        block_height=height, gas_limit=gas, readonly=readonly,
        trace_hook=opcodes.append if trace else None)
    return {"ok": True, "function": method, "state_before": copy.deepcopy(storage),
            "state_after": updated, "gas_used": used, "return_value": value,
            "events": events, **({"trace": opcodes} if trace else {})}


def cases_test(program: dict, path: Path) -> dict:
    fixture = json.loads(path.read_text(encoding="utf-8"))
    if type(fixture) is not dict or set(fixture) != {"cases"} or type(fixture["cases"]) is not list:
        raise ValueError("test fixture must contain only a cases array")
    if not 1 <= len(fixture["cases"]) <= 200:
        raise ValueError("test fixtures need 1..200 cases")
    state = initial_state(program)
    failures = []
    for index, case in enumerate(fixture["cases"], 1):
        if type(case) is not dict or "function" not in case:
            raise ValueError(f"case {index}: missing function")
        if type(case.get("expect_error", False)) is not bool:
            raise ValueError(f"case {index}: expect_error must be boolean")
        before = copy.deepcopy(state)
        err = None
        result = None
        try:
            result = call(program, state, case["function"], case.get("args", {}),
                          caller=case.get("caller", OWNER), owner=case.get("owner", OWNER),
                          height=case.get("height", 1), gas=case.get("gas", 2048),
                          readonly=case.get("readonly", False))
            if case.get("expect_error", False):
                raise AssertionError("expected error, but call succeeded")
            for actual, requested in (("state_after", "state"),
                                      ("return_value", "return"),
                                      ("events", "events"),
                                      ("gas_used", "gas_used")):
                if requested in case and result[actual] != case[requested]:
                    raise AssertionError(f"{actual}: expected {case[requested]!r}, got {result[actual]!r}")
            state = result["state_after"]
        except (CompileError, ContractFault, ValueError, TypeError, KeyError) as exc:
            err = exc
            if not case.get("expect_error", False):
                failures.append({"case": index, "reason": type(exc).__name__ + ": " + str(exc)})
            elif case.get("error_contains") and case["error_contains"] not in str(exc):
                failures.append({"case": index, "reason": "wrong error: " + str(exc)})
        except AssertionError as exc:
            failures.append({"case": index, "reason": str(exc)})
        if err is not None and state != before:
            failures.append({"case": index, "reason": "failed call modified fixture state"})
    return {"ok": not failures, "tests": len(fixture["cases"]),
            "passed": len(fixture["cases"]) - len({x["case"] for x in failures}),
            "failed": failures, "final_state": state,
            "mode": "offline in-memory VM fixture; not a chain test"}


def parser_factory() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="fortec", description="FORTE standalone research compiler + interpreter")
    parser.add_argument("--version", action="version", version="fortec " + __version__)
    sub = parser.add_subparsers(dest="command", required=True)
    for command in ("check", "build", "inspect", "run", "test", "audit"):
        p = sub.add_parser(command)
        p.add_argument("source", type=Path, help="local .forte source file")
        if command == "build":
            p.add_argument("--target", default="fortyx", help=", ".join(SUPPORTED_TARGETS))
            p.add_argument("--out", "--output", dest="out", type=Path, help="compiled JSON path")
            p.add_argument("--chain-actions", action="store_true", help="add Arc USDC or HyperCore contract entry points")
            p.add_argument("--solc", help="solc 0.8.28 executable for EVM bytecode")
            p.add_argument("--sbf-toolchain", type=Path, help="Anza platform-tools root for Solana ELF output")
            p.add_argument("--ir-input", action="store_true", help="read a verified FORTE IR JSON file")
            p.add_argument("--source-dir", type=Path, help="write generated target sources to a new directory")
        elif command == "run":
            p.add_argument("--function", required=True)
            p.add_argument("--args", default="{}", help="JSON object")
            p.add_argument("--storage", default="", help="initial storage override as JSON object")
            p.add_argument("--caller", default=OWNER)
            p.add_argument("--owner", default=OWNER)
            p.add_argument("--height", type=int, default=1)
            p.add_argument("--gas", type=int, default=2048)
            p.add_argument("--readonly", action="store_true")
            p.add_argument("--trace", action="store_true")
        elif command == "test":
            p.add_argument("--cases", type=Path, help="JSON fixture with sequential calls and expectations")
        elif command == "audit":
            p.add_argument("--depth", type=int, default=2, help="bounded search depth 0..5")
    p = sub.add_parser("near-rust", help="generate experimental NEAR Rust source project")
    p.add_argument("source", type=Path)
    p.add_argument("--out", required=True, type=Path)
    p = sub.add_parser("bitcoin-policy", help="compile restricted Bitcoin Taproot policy JSON (experimental)")
    p.add_argument("source", type=Path)
    p.add_argument("--out", required=True, type=Path)
    p = sub.add_parser("bitcoin-forte", help="compile restricted FORTE Bitcoin source to Tapscript (experimental)")
    p.add_argument("source", type=Path)
    p.add_argument("--out", required=True, type=Path)
    p = sub.add_parser("bitcoin-address", help="derive offline single-leaf Taproot address from restricted FORTE")
    p.add_argument("source", type=Path)
    p.add_argument("--internal-key", required=True, help="32-byte x-only public key hex (NOT a private key)")
    p.add_argument("--network", choices=["regtest","testnet","signet","mainnet"], default="regtest")
    p.add_argument("--out", required=True, type=Path)
    p = sub.add_parser("verify", help="verify compiled FORTE bytecode JSON")
    p.add_argument("artifact", type=Path)
    p = sub.add_parser("verify-ir", help="verify a FORTE IR JSON file")
    p.add_argument("artifact", type=Path)
    p = sub.add_parser("studio", help="start FORTE Studio on localhost")
    p.add_argument("--port", type=int, default=8765)
    return parser


def main(argv: list[str] | None = None) -> int:
    options = parser_factory().parse_args(argv)
    try:
        if options.command == "studio":
            from .studio import serve
            serve(options.port)
            return 0
        if options.command == "verify-ir":
            program = verify_ir(json.loads(options.artifact.read_text(encoding="utf-8")))
            emit({"ok": True, "code_hash": program["code_hash"], "verified": True})
            return 0
        if options.command == "verify":
            program = json.loads(options.artifact.read_text(encoding="utf-8"))
            verify_program(program)
            emit({"ok": True, "code_hash": program["code_hash"], "verified": True})
            return 0
        if options.command.startswith("bitcoin-") and options.out.resolve() == options.source.resolve():
            raise ValueError("refusing to overwrite the source")
        if options.command == "bitcoin-policy":
            from .bitcoin import compile_policy
            policy = json.loads(options.source.read_text(encoding="utf-8"))
            result = compile_policy(policy)
            options.out.parent.mkdir(parents=True, exist_ok=True)
            options.out.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
            emit({"ok": True, "output": str(options.out), **result})
            return 0
        if options.command == "bitcoin-forte":
            from .bitcoin import compile_forte_bitcoin
            result = compile_forte_bitcoin(options.source.read_text(encoding="utf-8"))
            options.out.parent.mkdir(parents=True, exist_ok=True)
            options.out.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
            emit({"ok": True, "output": str(options.out), **result})
            return 0
        if options.command == "bitcoin-address":
            from .bitcoin import compile_forte_address
            result = compile_forte_address(options.source.read_text(encoding="utf-8"), options.internal_key, options.network)
            options.out.parent.mkdir(parents=True, exist_ok=True)
            options.out.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
            emit({"ok": True, "output": str(options.out), **result})
            return 0
        if options.command == "build" and options.ir_input:
            program = verify_ir(json.loads(options.source.read_text(encoding="utf-8")))
        else:
            program = load_source(options.source)
        if options.command == "near-rust":
            from .near import write_project
            write_project(program, options.out)
            emit({"ok": True, "target": "near-rust-source", "output": str(options.out), "wasm_compiled": False})
        elif options.command == "check":
            emit(metadata(program))
        elif options.command == "inspect":
            emit({**metadata(program), "program": program})
        elif options.command == "build":
            if options.target not in SUPPORTED_TARGETS:
                raise ValueError(f"target '{options.target}' unsupported")
            chain_target = options.target in CHAIN_TARGETS
            if options.chain_actions and options.target not in ("arc", "hyperevm"):
                raise ValueError("--chain-actions requires --target arc or hyperevm")
            if options.solc and options.target not in EVM_TARGETS:
                raise ValueError("--solc requires an EVM target: " + ", ".join(EVM_TARGETS))
            if options.sbf_toolchain and options.target != "solana":
                raise ValueError("--sbf-toolchain requires --target solana")
            if options.source_dir and not chain_target:
                raise ValueError("--source-dir requires a chain target: " + ", ".join(CHAIN_TARGETS))
            if options.out and options.out.resolve() == options.source.resolve():
                raise ValueError("refusing to overwrite the source")
            artifact = program
            if options.target != "fortyx":
                artifact = make_ir(program)
            if chain_target:
                artifact = build_target(artifact, options.target, chain_actions=options.chain_actions)
            if options.solc:
                artifact = compile_evm(artifact, options.solc)
            binary = None
            if options.sbf_toolchain:
                artifact, binary = compile_sbf(artifact, options.sbf_toolchain)
            result = {"ok": True, "target": options.target, "code_hash": program["code_hash"]}
            if options.source_dir:
                folder = options.source_dir
                sources = generated_sources(artifact)
                generated = set(sources) | ({"forte_program.so"} if binary else set())
                if options.out and options.out.resolve() in {(folder / path).resolve() for path in generated}:
                    raise ValueError("--out would overwrite a generated artifact")
                folder.mkdir(parents=True, exist_ok=False)
                write_sources(folder, sources)
                if binary:
                    (folder / "forte_program.so").write_bytes(binary)
                result["source_dir"] = str(folder)
            if options.out:
                options.out.parent.mkdir(parents=True, exist_ok=True)
                options.out.write_text(json.dumps(artifact, ensure_ascii=True, sort_keys=True, indent=2) + "\n", encoding="utf-8")
                result["output"] = str(options.out)
            else:
                result["artifact"] = artifact
            emit(result)
        elif options.command == "run":
            storage = (validate_json_dict(options.storage, "storage") if options.storage
                       else initial_state(program))
            emit(call(program, storage, options.function, validate_json_dict(options.args, "args"),
                      caller=options.caller, owner=options.owner, height=options.height,
                      gas=options.gas, readonly=options.readonly, trace=options.trace))
        elif options.command == "test":
            if options.cases:
                result = cases_test(program, options.cases)
                emit(result)
                return 0 if result["ok"] else 1
            initial = initial_state(program)
            check_invariants(program, initial)
            emit({"ok": True, "verified": True, "initial_invariants": "pass",
                  "method_count": len(program["functions"]),
                  "note": "No behavioral tests executed. Supply --cases path.json for assertions."})
        elif options.command == "audit":
            emit({"ok": True, "audit": audit_program(program),
                  "bounded_model_check": bounded_model_check(program, depth=options.depth)})
        return 0
    except (OSError, UnicodeError, json.JSONDecodeError, ValueError, CompileError,
            ContractFault, TypeError, KeyError, OverflowError, RecursionError) as exc:
        emit({"ok": False, "error": type(exc).__name__, "detail": str(exc)[:500]}, stderr=True)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
