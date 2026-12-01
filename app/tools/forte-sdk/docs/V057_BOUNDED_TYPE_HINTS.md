# v0.5.7 — bounded expression type hints

The editor-only type hint engine now rejects constant U64 arithmetic that would overflow, underflow, or divide by zero (modulo). It evaluates only a small bounded Python AST subset; never uses eval or executes calls. Results are not compiler proofs and do not change consensus execution. Expressions containing variables and function calls remain unknown. This release does **not** implement flow-sensitive borrow checking or complete AST type inference.
