# FORTE v0.4.9 — conservative effect-risk review

`forte_lang.ownership.effect_risk_report(source)` compiles source using the canonical compiler and produces structured review findings:

- `PUBLIC_STATE_MUTATION`: public function contains a state-mutating opcode.
- `EXTERNAL_CALL_WITH_STATE_MUTATION`: function contains both an external invocation and a state-mutating opcode.

Nested IF and short-circuit expression blocks are inspected. This is **path-insensitive**: the presence of both opcodes does not establish their execution order, exploitability, or even reachability on the same path. The tool does not prove authorization, lifetime safety, or reentrancy resistance. Compiler failures are returned as diagnostics.

Run tests: `PYTHONPATH=src python -m unittest discover -s tests -q`.
