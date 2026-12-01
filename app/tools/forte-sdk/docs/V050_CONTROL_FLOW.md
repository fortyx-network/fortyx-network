# FORTE v0.5.0 — bounded control-flow effect review

`forte_lang.ownership.control_flow_effect_report(source, max_paths=256)`
compiles FORTE source with the canonical compiler and approximates effects
across conditional branches. It returns per-function possible external calls,
state mutations, their co-occurrence, an approximate path count, and whether
path exploration was truncated. A cap of 1–4096 paths is supported.

This is **not** a full Borrow Checker, reachability proof, reentrancy detector,
or formal verification. Early returns, expression feasibility, and
interprocedural effects are not modeled. Truncation can cause false negatives.
Never use the output alone as an authorization or deployment gate.
