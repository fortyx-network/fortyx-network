# FORTE v0.7.1: Resource sequence security gate

The offline `forte-audit` gate now includes compiler-verified, branch-aware resource/external-invocation ordering diagnostics. `EXTERNAL_BEFORE_RESOURCE` and `RESOURCE_BEFORE_EXTERNAL` are warnings by default. Use `--reject-external-before-resource` to fail CI on the former. Truncated resource analysis fails closed. Findings also appear in SARIF.

This is an opcode-level approximation, **not** a lifetime proof, reentrancy exploit proof, or a complete Borrow Checker. Runtime and real-chain behavior remain unverified.
