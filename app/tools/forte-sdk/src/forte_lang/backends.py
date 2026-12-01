"""Lower the FORTE IR scalar profile to Solidity or a Solana Rust program."""
import base64
from importlib.resources import files
import json
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory, TemporaryFile

from .contract import (CompileError, MAX_EVENTS_PER_CALL, _flatten_code,
                       always_returns, check_invariants)
from .ir import verify_ir

EVM_TARGETS = ("ethereum", "hyperevm", "arc")
EVM_VERSION = "paris"
EVM_TYPES = {"u64": "uint64", "bool": "bool"}
TYPES = {**dict.fromkeys(EVM_TARGETS, EVM_TYPES),
         "solana": {"u64": "u64", "bool": "bool"}}
EVM_NETWORKS = {
    "hyperevm": (
        "HYPE",
        ("mainnet", 999, "https://rpc.hyperliquid.xyz/evm"),
        ("testnet", 998, "https://rpc.hyperliquid-testnet.xyz/evm"),
    ),
    "arc": (
        "USDC",
        ("mainnet", 5042, "https://rpc.mainnet.arc.io"),
        ("testnet", 5042002, "https://rpc.testnet.arc.io"),
    ),
}
LITERALS = {"PUSH_UINT": "u64", "PUSH_BOOL": "bool"}
ARITHMETIC = {"ADD": ("+", "checked_add"), "SUB": ("-", "checked_sub"),
              "MUL": ("*", "checked_mul"), "DIV": ("/", "checked_div"),
              "MOD": ("%", "checked_rem")}
COMPARE = {"EQ": "==", "NE": "!=", "GT": ">", "GE": ">=",
           "LT": "<", "LE": "<=", "AND": "&&", "OR": "||"}
PORTABLE_OPS = set(LITERALS) | set(ARITHMETIC) | set(COMPARE) | {
    "LOAD_STATE", "LOAD_ARG", "LOAD_LOCAL", "STORE_STATE", "STORE_LOCAL",
    "IF", "SC_AND", "SC_OR", "NOT", "REQUIRE", "RETURN", "EMIT",
}
EXPRESSION_OPS = set(LITERALS) | set(ARITHMETIC) | set(COMPARE) | {
    "LOAD_STATE", "LOAD_ARG", "LOAD_LOCAL", "NOT", "SC_AND", "SC_OR",
}
SOLANA_CRATE = """[package]
name = "forte_program"
version = "0.1.0"
edition = "2021"

[lib]
crate-type = ["cdylib", "lib"]

[dependencies]
solana-program = "=2.1.0"
"""


def check_profile(program, target):
    def reject(feature, where):
        raise CompileError(f"{target}: unsupported {feature} in {where}")

    if program["version"] >= 4:
        reject("FORTYX signature/parallel/compact-proof directives", "contract")
    for name, field in program["state"].items():
        if field["type"] not in TYPES[target]:
            reject(field["type"], f"state {name}")
    for name, fields in program.get("events", {}).items():
        for _, kind in fields:
            if kind not in TYPES[target]:
                reject(kind, f"event {name}")
    for name, fn in program["functions"].items():
        kinds = list(fn["params"].values())
        if fn.get("return_type"):
            kinds.append(fn["return_type"])
        for kind in kinds:
            if kind not in TYPES[target]:
                reject(kind, f"function {name}")
    def check_block(code, where, allowed):
        for op, *args in code:
            if op not in allowed:
                reject(op, where)
            if op == "IF":
                check_block(args[0], where, allowed)
                check_block(args[1], where, allowed)
            elif op in ("SC_AND", "SC_OR"):
                check_block(args[0], where, EXPRESSION_OPS)

    for name, fn in program["functions"].items():
        check_block(fn["code"], name, PORTABLE_OPS)
    for code in program.get("invariants", []):
        check_block(code, "invariant", EXPRESSION_OPS | {"REQUIRE"})
    check_invariants(program, {name: field["initial"]
                               for name, field in program["state"].items()})


class Emitter:
    def __init__(self, target):
        self.rust = target == "solana"
        self.types = TYPES[target]
        self.lines = []
        self.indent = 0
        self.serial = 0

    def line(self, source):
        self.lines.append("    " * self.indent + source)

    def enter(self, head):
        self.line(head + " {")
        self.indent += 1

    def leave(self):
        self.indent -= 1
        self.line("}")

    def declare(self, name, kind, value, mutable=False):
        kind = self.types[kind]
        declaration = f"let {'mut ' if mutable else ''}{name}: {kind}" if self.rust else f"{kind} {name}"
        self.line(f"{declaration} = {value};")

    def value(self, kind, expression, mutable=False):
        self.serial += 1
        name = f"t_{self.serial}"
        self.declare(name, kind, expression, mutable)
        return kind, name

    def state(self, name):
        return ("state." if self.rust else "") + "s_" + name

    def require(self, condition):
        if self.rust:
            self.enter(f"if !({condition})")
            self.line("return Err(FAULT);")
            self.leave()
        else:
            self.line(f"require({condition});")

    def event(self, name, args):
        self.require(f"forte_events < {MAX_EVENTS_PER_CALL}")
        self.line("forte_events += 1;")
        if self.rust:
            parts = [f'b"forte:{name}" as &[u8]'] + [
                f"&{value}.to_le_bytes()" if kind == "u64" else f"&[u8::from({value})]"
                for kind, value in args]
            self.line(f"sol_log_data(&[{', '.join(parts)}]);")
        else:
            self.line(f"emit e_{name}({', '.join(value for _, value in args)});")

    def code(self, instructions, fields, params, locals_=None):
        stack = []
        locals_ = {} if locals_ is None else locals_.copy()
        for op, *operands in instructions:
            if op in LITERALS:
                stack.append(self.value(LITERALS[op], json.dumps(operands[0])))
            elif op == "LOAD_STATE":
                name = operands[0]
                stack.append(self.value(fields[name]["type"], self.state(name)))
            elif op == "LOAD_ARG":
                name = operands[0]
                stack.append((params[name], "a_" + name))
            elif op == "LOAD_LOCAL":
                stack.append(locals_[operands[0]])
            elif op == "STORE_STATE":
                self.line(f"{self.state(operands[0])} = {stack.pop()[1]};")
            elif op == "STORE_LOCAL":
                locals_[operands[0]] = stack.pop()
            elif op in ARITHMETIC:
                _, right = stack.pop()
                _, left = stack.pop()
                symbol, method = ARITHMETIC[op]
                expr = f"{left}.{method}({right}).ok_or(FAULT)?" if self.rust else f"{left} {symbol} {right}"
                stack.append(self.value("u64", expr))
            elif op in COMPARE:
                _, right = stack.pop()
                _, left = stack.pop()
                stack.append(self.value("bool", f"{left} {COMPARE[op]} {right}"))
            elif op == "NOT":
                stack.append(self.value("bool", f"!{stack.pop()[1]}"))
            elif op == "REQUIRE":
                self.require(stack.pop()[1])
            elif op == "RETURN":
                value = stack.pop()[1]
                self.line(f"return Ok({value});" if self.rust else f"return {value};")
                break
            elif op == "EMIT":
                args = [stack.pop() for _ in range(operands[1])]
                self.event(operands[0], args[::-1])
            elif op == "IF":
                self.enter(f"if ({stack.pop()[1]})")
                self.code(operands[0], fields, params, locals_)
                self.leave()
                if operands[1]:
                    self.enter("else")
                    self.code(operands[1], fields, params, locals_)
                    self.leave()
                if always_returns([[op, *operands]]):
                    break
            elif op in ("SC_AND", "SC_OR"):
                _, lhs = stack.pop()
                result = self.value("bool", lhs, mutable=True)
                condition = result[1] if op == "SC_AND" else "!" + result[1]
                self.enter(f"if ({condition})")
                rhs = self.code(operands[0], fields, params, locals_)[0][1]
                self.line(f"{result[1]} = {rhs};")
                self.leave()
                stack.append(result)
            else:
                raise CompileError(f"unsupported opcode {op}")
        return stack

    def source(self):
        return "\n".join(self.lines) + "\n"


def has_events(fn):
    return any(inst[0] == "EMIT" for inst in _flatten_code(fn["code"]))


def ethereum(program, actions=None):
    e = Emitter("ethereum")
    fields = program["state"]
    rules = program.get("invariants", [])
    e.line("// Generated from FORTE IR v1. Requires solc 0.8.28.")
    e.line("pragma solidity 0.8.28;")
    if actions:
        e.line(actions[0])
    e.enter("contract ForteContract")
    e.line("address private immutable forte_owner;")
    for name, field in fields.items():
        e.declare(e.state(name), field["type"], json.dumps(field["initial"]))
    for name, members in program.get("events", {}).items():
        args = ", ".join(f"{e.types[kind]} a_{field}" for field, kind in members)
        e.line(f"event e_{name}({args});")
    e.enter("constructor()")
    e.line("forte_owner = msg.sender;")
    if rules:
        e.line("forte_invariants();")
    e.leave()
    if rules:
        e.enter("function forte_invariants() private view")
        for rule in rules:
            e.code(rule, fields, {})
        e.leave()
    methods = {}
    for name, fn in program["functions"].items():
        params = fn["params"]
        args = ", ".join(f"{e.types[kind]} a_{arg}" for arg, kind in params.items())
        result = fn.get("return_type")
        returns = f" returns ({e.types[result]})" if result else ""
        view = " view" if fn.get("mode") == "view" else ""
        methods[name] = f"f_{name}"
        e.enter(f"function f_{name}({args}) external{view}{returns}")
        if fn["visibility"] == "owner":
            e.require("msg.sender == forte_owner")
        call = f"impl_{name}({', '.join('a_' + arg for arg in params)})"
        e.line(f"{e.types[result]} forte_result = {call};" if result else f"{call};")
        if rules:
            e.line("forte_invariants();")
        if result:
            e.line("return forte_result;")
        e.leave()
        e.enter(f"function impl_{name}({args}) private{view}{returns}")
        if has_events(fn):
            e.line("uint256 forte_events = 0;")
        e.code(fn["code"], fields, params)
        e.leave()
    if actions:
        e.lines.extend(actions[1].splitlines())
    e.leave()
    return {"file": "ForteContract.sol", "source": e.source(), "methods": methods,
            "events": {name: f"e_{name}" for name in program.get("events", {})}}


def solana(program):
    e = Emitter("solana")
    fields = program["state"]
    e.line("// Generated from FORTE IR v1.")
    e.line("#![allow(unused_variables, unused_mut, unused_parens)]")
    e.line("use solana_program::{account_info::AccountInfo, entrypoint,")
    e.line("    entrypoint::ProgramResult, log::sol_log_data, program::set_return_data,")
    e.line("    program_error::ProgramError, pubkey::Pubkey};")
    e.line("entrypoint!(process_instruction);")
    e.line("const FAULT: ProgramError = ProgramError::Custom(1);")
    offset = 33
    layout = {}
    for name, field in fields.items():
        kind = field["type"]
        size = 8 if kind == "u64" else 1
        layout[name] = {"offset": offset, "size": size, "type": kind}
        offset += size
    e.line(f"const STATE_SIZE: usize = {offset};")
    e.enter("struct State")
    for name, field in fields.items():
        e.line(f"s_{name}: {field['type']},")
    e.leave()
    for kind, result in (("u64", "u64::from_le_bytes(data.try_into().map_err(|_| FAULT)?)"),
                         ("bool", "match data { [0] => false, [1] => true, _ => return Err(FAULT) }")):
        e.enter(f"fn read_{kind}(data: &[u8]) -> Result<{kind}, ProgramError>")
        e.line(f"Ok({result})")
        e.leave()

    def encode(source, kind):
        return f"&{source}.to_le_bytes()" if kind == "u64" else f"&[u8::from({source})]"

    def save():
        for name, entry in layout.items():
            start, size, kind = entry["offset"], entry["size"], entry["type"]
            e.line(f"stored[{start}..{start + size}].copy_from_slice({encode(e.state(name), kind)});")

    e.enter("fn invariants(state: &State) -> ProgramResult")
    for rule in program.get("invariants", []):
        e.code(rule, fields, {})
    e.line("Ok(())")
    e.leave()
    methods = {}
    for tag, (name, fn) in enumerate(program["functions"].items(), 1):
        params = fn["params"]
        args = "".join(f", a_{arg}: {kind}" for arg, kind in params.items())
        result = fn.get("return_type")
        view = fn.get("mode") == "view"
        methods[name] = {"tag": tag, "params": list(map(list, params.items())),
                         "return_type": result, "visibility": fn["visibility"],
                         "writable": not view}
        state_ref = "&State" if view else "&mut State"
        e.enter(f"fn impl_{name}(state: {state_ref}{args}) -> Result<{result or '()'}, ProgramError>")
        if has_events(fn):
            e.line("let mut forte_events = 0u64;")
        e.code(fn["code"], fields, params)
        if not result:
            e.line("Ok(())")
        e.leave()

    e.enter("pub fn process_instruction(program_id: &Pubkey, accounts: &[AccountInfo], data: &[u8]) -> ProgramResult")
    e.line("let [state_account, signer] = accounts else { return Err(FAULT); };")
    e.require("state_account.owner == program_id && !state_account.executable && signer.is_signer")
    e.line("let (&tag, args) = data.split_first().ok_or(FAULT)?;")
    e.enter("let (owner, mut state) =")
    e.line("let stored = state_account.try_borrow_data()?;")
    e.require("stored.len() == STATE_SIZE")
    e.enter("if tag == 0")
    e.require("state_account.is_signer && state_account.is_writable && args.is_empty()")
    e.require("stored.iter().all(|byte| *byte == 0)")
    e.enter("let state = State")
    for name, field in fields.items():
        e.line(f"s_{name}: {json.dumps(field['initial'])},")
    e.indent -= 1
    e.line("};")
    e.line("invariants(&state)?;")
    e.line("drop(stored);")
    e.line("let mut stored = state_account.try_borrow_mut_data()?;")
    e.line("stored[0] = 1;")
    e.line("stored[1..33].copy_from_slice(signer.key.as_ref());")
    save()
    e.line("return Ok(());")
    e.leave()
    e.require("stored[0] == 1")
    e.line("let owner = Pubkey::new_from_array(stored[1..33].try_into().map_err(|_| FAULT)?);")
    e.enter("let state = State")
    for name, entry in layout.items():
        start, size, kind = entry["offset"], entry["size"], entry["type"]
        e.line(f"s_{name}: read_{kind}(&stored[{start}..{start + size}])?,")
    e.indent -= 1
    e.line("};")
    e.line("(owner, state)")
    e.indent -= 1
    e.line("};")
    e.enter("match tag")
    for name, method in methods.items():
        e.enter(f"{method['tag']} =>")
        if method["visibility"] == "owner":
            e.require("*signer.key == owner")
        if method["writable"]:
            e.require("state_account.is_writable")
        params = method["params"]
        length = sum(8 if kind == "u64" else 1 for _, kind in params)
        e.require(f"args.len() == {length}")
        start = 0
        for arg, kind in params:
            stop = start + (8 if kind == "u64" else 1)
            e.line(f"let a_{arg} = read_{kind}(&args[{start}..{stop}])?;")
            start = stop
        values = "".join(f", a_{arg}" for arg, _ in params)
        state_ref = "&mut state" if method["writable"] else "&state"
        e.line(f"let result = impl_{name}({state_ref}{values})?;")
        e.line("invariants(&state)?;")
        if method["writable"]:
            e.line("let mut stored = state_account.try_borrow_mut_data()?;")
            save()
        kind = method["return_type"]
        if kind:
            e.line(f"set_return_data({encode('result', kind)});")
        else:
            e.line("set_return_data(&[]);")
        e.leave()
    e.line("_ => return Err(ProgramError::InvalidInstructionData),")
    e.leave()
    e.line("Ok(())")
    e.leave()
    return {"file": "src/lib.rs", "source": e.source(), "cargo_toml": SOLANA_CRATE,
            "state_size": offset, "state_layout": layout, "init_tag": 0,
            "methods": methods, "events": program.get("events", {})}


def build_target(ir: dict, target: str, *, chain_actions: bool = False) -> dict:
    program = verify_ir(ir)
    actions = None
    if chain_actions:
        if target not in ("arc", "hyperevm"):
            raise CompileError("--chain-actions requires arc or hyperevm")
        from .evm_actions import action_source
        actions = action_source(target)
    if target == "near":
        from .near import generate
        return {"target": target, "format": "forte-near-source-v1",
                "code_hash": program["code_hash"], "files": generate(program),
                "wasm_compiled": False}
    if target not in TYPES:
        raise CompileError(f"unsupported target '{target}'")
    check_profile(program, target)
    artifact = ethereum(program, actions) if target in EVM_TARGETS else solana(program)
    if chain_actions:
        artifact["chain_actions"] = True
    if target in EVM_NETWORKS:
        gas_token, *networks = EVM_NETWORKS[target]
        artifact["networks"] = {
            name: {"chain_id": chain_id, "rpc_url": rpc, "gas_token": gas_token}
            for name, chain_id, rpc in networks
        }
        artifact["evm_version"] = EVM_VERSION
    return {"target": target, "format": f"forte-{target}-source-v1",
            "code_hash": program["code_hash"], **artifact}


def compile_evm(artifact: dict, solc: str) -> dict:
    """Invoke the explicitly selected Solidity compiler and validate its output."""
    target = artifact["target"]
    if target not in EVM_TARGETS:
        raise CompileError(f"{target}: not an EVM target")
    options = {"language": "Solidity",
               "sources": {artifact["file"]: {"content": artifact["source"]}},
               "settings": {"optimizer": {"enabled": True}, "viaIR": True,
                            "evmVersion": EVM_VERSION, "metadata": {"bytecodeHash": "none"},
                            "outputSelection": {"*": {"*": ["abi", "evm.bytecode.object",
                                                             "evm.deployedBytecode.object"]}}}}
    # Use files to accommodate solcjs, which can truncate piped stdout on exit.
    with TemporaryFile() as compiler_input, TemporaryFile() as compiler_output:
        compiler_input.write(json.dumps(options).encode("utf-8"))
        compiler_input.seek(0)
        try:
            process = subprocess.run([solc, "--standard-json"], stdin=compiler_input,
                                     stdout=compiler_output, stderr=subprocess.PIPE,
                                     encoding="utf-8", timeout=90, check=False)
        except subprocess.TimeoutExpired as exc:
            raise CompileError("Solidity compiler timed out") from exc
        if process.returncode:
            raise CompileError(process.stderr.strip() or "Solidity compiler failed")
        compiler_output.seek(0)
        result = compiler_output.read().decode("utf-8")
    start = result.find("{")
    if start < 0:
        raise CompileError(process.stderr.strip() or "Solidity compiler returned no JSON")
    output = json.loads(result[start:])
    errors = [item["message"] for item in output.get("errors", []) if item["severity"] == "error"]
    if errors:
        raise CompileError("Solidity compiler: " + errors[0])
    contract = output["contracts"][artifact["file"]]["ForteContract"]
    evm = contract["evm"]
    init = bytes.fromhex(evm["bytecode"]["object"])
    runtime = bytes.fromhex(evm["deployedBytecode"]["object"])
    if not init or not runtime or len(init) > 49152 or len(runtime) > 24576:
        raise CompileError(f"{target}: bytecode is empty or exceeds EVM deployment size limits")
    return {**artifact, "format": f"forte-{target}-bytecode-v1", "abi": contract["abi"],
            "bytecode": "0x" + init.hex(), "deployed_bytecode_template": "0x" + runtime.hex()}


def generated_sources(artifact):
    if artifact["target"] == "near":
        return artifact["files"]
    sources = {artifact["file"]: artifact["source"]}
    if artifact["target"] == "solana":
        sources["Cargo.toml"] = artifact["cargo_toml"]
        sources["Cargo.lock"] = files("forte_lang").joinpath("solana_assets", "Cargo.lock").read_text(encoding="utf-8")
    return sources


def write_sources(folder: Path, sources: dict):
    for name, content in sources.items():
        destination = folder / name
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(content, encoding="utf-8")
        if name == "build-near.sh" and os.name != "nt":
            destination.chmod(0o755)


def compile_sbf(artifact: dict, toolchain: Path) -> tuple[dict, bytes]:
    """Build with an explicitly selected Anza platform-tools installation."""
    platform = toolchain.resolve()
    executable = ".exe" if os.name == "nt" else ""
    rust_dir = platform / "rust" / "bin"
    llvm_dir = platform / "llvm" / "bin"
    cargo = rust_dir / f"cargo{executable}"
    rustc = rust_dir / f"rustc{executable}"
    if not cargo.is_file() or not rustc.is_file() or not llvm_dir.is_dir():
        raise CompileError("SBF toolchain must contain rust/bin and llvm/bin")
    target = "sbpf-solana-solana"
    env = {**os.environ, "RUSTC": str(rustc),
           "PATH": os.pathsep.join((str(rust_dir), str(llvm_dir), os.environ.get("PATH", "")))}
    with TemporaryDirectory(prefix="forte-sbf-") as folder:
        root = Path(folder)
        cargo_home = Path(env.get("CARGO_HOME", str(Path.home() / ".cargo"))).resolve()
        env["CARGO_ENCODED_RUSTFLAGS"] = "\x1f".join((
            f"--remap-path-prefix={root.resolve()}=/forte",
            f"--remap-path-prefix={cargo_home}=/cargo",
        ))
        write_sources(root, generated_sources(artifact))
        try:
            process = subprocess.run([str(cargo), "build", "--release", "--locked",
                                      "--target", target, "--target-dir", str(root / "target")],
                                     cwd=root, env=env, capture_output=True, encoding="utf-8",
                                     errors="replace", timeout=600, check=False)
        except subprocess.TimeoutExpired as exc:
            raise CompileError("SBF compiler timed out") from exc
        if process.returncode:
            lines = process.stderr.strip().splitlines()
            error = next((line for line in reversed(lines) if "error[" in line), "")
            raise CompileError(error or (lines[-1] if lines else "SBF compiler failed"))
        binary = (root / "target" / target / "release" / "forte_program.so").read_bytes()
    # Legacy BPF and newer Anza SBPF machine identifiers.
    if (not binary.startswith(b"\x7fELF\x02\x01")
            or int.from_bytes(binary[18:20], "little") not in (247, 263)):
        raise CompileError("SBF compiler did not produce a little-endian BPF ELF")
    return ({**artifact, "format": "forte-solana-sbpf-v1",
             "program_elf_base64": base64.b64encode(binary).decode("ascii")}, binary)
