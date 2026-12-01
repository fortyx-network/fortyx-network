# FORTE SDK v0.6.0 — Resource sequence analysis

`forte_lang.resource_sequence.resource_sequence_report(source, max_states=256)`
compiles a contract and examines resource opcodes (`TAKE_RESOURCE`, `PUT_RESOURCE`,
`MOVE_RESOURCE`) and external invocation (`INVOKE`) order on bounded abstract
execution paths. `IF`, short-circuit operators, and `RETURN` are handled.

The report contains `resource_before_external_call`,
`external_call_before_resource`, `resource_and_external_call_same_path`,
`abstract_states`, and `truncated` per function.

**Security limits:** This is a bounded opcode-level review hint, not a full
Borrow Checker, lifetime analysis, proof of path feasibility, reentrancy proof,
or runtime asset-balance analysis. When `truncated` is true, paths may be
missing. Never use this report alone to approve production contracts.

Run tests with `PYTHONPATH=src python -m unittest discover -s tests -q`.
