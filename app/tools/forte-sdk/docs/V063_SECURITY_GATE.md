# FORTE v0.6.3 — Offline Security Gate

The `forte-audit` command compiles each FORTE source and runs a bounded opcode-level ordering review. It is **not** a complete Borrow Checker, formal verification, or security certification.

Run from the source tree:

```sh
PYTHONPATH=src python -m forte_lang.security_gate examples/example.forte
```

Or install the package and use `forte-audit file1.forte file2.forte`.

Exit status: 0 if every file passes the configured gate, 1 otherwise. JSON output includes per-file findings and limitations. By default, a possible external-call-before-state-write path is an error; `--allow-external-before-write` changes it to a warning. Paths are approximations and may be infeasible at runtime.

This update does **not** implement full lifetime inference, AST-level cross-file typing, a live debugger, or authenticated live AI service testing. No real-chain deployment was performed.
