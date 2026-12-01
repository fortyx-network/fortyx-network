# Architecture

```text
.forte source
    |
    v
forte_lang.contract.Compiler (lexer/parser/type/lexical Borrow/resource checks)
    |
    v
canonical JSON bytecode + SHA3-256 code hash
    |
    v
forte_lang.contract.verify_program (independent serialized-bytecode verifier)
    |
    +--> fortyx JSON artifact (supported; no chain broadcast)
    |
    +--> VM execute_contract_result (offline deterministic simulation)
    |       \--> bounded gas, invariants, resource conservation, owner restrictions,
    |            effects, event list, atomic state copy+commit
    |
    +--> audit_program / bounded_model_check (heuristics + finite exploration)
```

The standalone package has **no dependency on** `fortress`, FORTYX consensus, crypto wallet stacks, `cryptography`, remote nodes, or `cargo`. Only Python standard library modules are imported.

`forte_lang.hashing` uses exactly the same SHA3-256 canonical JSON hash semantics as `fortress.crypto.digest`, preserving the original bytecode program hashes of five tested FORTE samples. The compiler/VM is a research interpreter copied with small import changes from the user's FORTYX project; it is **not** a rewrite claiming an audited new compiler.

FORTE contract addresses and builtin `fort1` address literals retain their upstream ABI. These must not be silently remapped to Ethereum/Solana address types.

## Trust boundaries

- Source text can be untrusted; compiler places bounds on bytes, tokens, program structure.
- Compiled JSON is untrusted; verifier checks shape, opcode types, effects and recomputed code hash before VM execution.
- VM's in-memory state is copied and not modified on failed calls. External INVOKE requires a chain-specific `call_handler` and fails closed when absent.
- `signatures auto`/`parallel auto` are metadata; **the standalone offline runtime cannot enforce validator signatures or network concurrency**.
- The tool does not read or store secret keys and does not send transactions.

## Package layout

```
src/forte_lang/contract.py      compiler and bytecode VM
src/forte_lang/hashing.py       chain-compatible canonical hashing (standard library)
src/forte_lang/audit.py         static warnings and bounded state exploration
src/forte_lang/type_lab.py      experimental off-chain type parsing
src/forte_lang/cli.py           standalone fortec CLI
examples/                      source and fixture samples
tests/                         self-tests + known upstream code-hash goldens
```
