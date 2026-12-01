# FORTE IR v1

The portable compiler consumes a typed, structured stack IR. Its JSON envelope is exactly:

```json
{"format":"forte-ir","ir_version":1,"module":{}}
```

`module` is a verified FORTE program (existing program versions 1–5). The example placeholder must be replaced with a complete program. It contains the contract name, state layout, function table, and its original `code_hash`. Versions 2 and newer also contain invariants, typed event descriptors, function return types, modes, and effects. Versions 4 and 5 additionally preserve their native policy declarations. This release reuses the native bytecode instruction set and type checker as the IR schema. The version numbers of the envelope and module evolve independently.

## Canonical representation

For hashing and reproducible interchange, use `forte_lang.hashing.canonical`. It serializes to compact UTF-8 JSON with recursively sorted object keys, ASCII escaping, and no NaN/Infinity. The module hash is SHA3-256 over the canonical module with the `code_hash` field removed. The envelope does not participate in the native hash. Array order is significant, including instruction order and event field order. Function, state and parameter object keys have no ordering semantics in the IR. Target ABIs use ascending ASCII order for those keys.

## Types and validation

- `u64` is unsigned with range 0 through 2^64−1. `bool` is true or false. The native profile also has `address` literals and checked linear `resource` state.
- The verifier reconstructs stack types, local scopes, declarations, branch effects and ownership where applicable. Each new structured block starts with an empty operand stack. Statements leave an empty stack and short-circuit RHS blocks yield exactly one boolean. `RETURN` exits the enclosing function.
- State loads read the value at the instruction. `ADD/SUB/MUL/DIV/MOD` fault on overflow, underflow or a zero divisor. `SC_AND` skips the RHS on false. `SC_OR` skips the RHS on true.
- `REQUIRE` faults on false. A failed call rolls back state. Invariants run at initialization and after successful function bodies, including early returns and views.
- Native VM gas charges one unit per executed opcode. Native resource semantics, event counts and invariant budgets follow the module version's verifier and VM. External chains use their own metering, so gas/CU and exhaustion behavior can differ.
- External backend validation checks declarations and nested instructions before code generation. Both backends accept the same scalar subset. `docs/CHAIN_ABI.md` defines its target-specific effects.

## API

```python
from forte_lang import compile_contract
from forte_lang.ir import make_ir, verify_ir
from forte_lang.backends import build_target

ir = make_ir(compile_contract("contract C { pub fn noop() {} }"))
program = verify_ir(ir)
artifact = build_target(ir, "solana")
```

Unknown IR versions, malformed modules and hash mismatches raise `CompileError`. If new instructions or semantics are introduced, their use is gated by module version and explicit target support.
