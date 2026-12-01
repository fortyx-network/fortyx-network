# FORTE v0.4.1 debugger updates

`debug_run` captures bounded pre-instruction traces with `total_steps` and an accurate `trace_truncated` flag, including on execution failure. `max_steps` is validated (1..100000). The caller-provided initial storage is copied.

`replay_trace(result, breakpoints=["LOAD_STATE"], start=0, limit=100)` pages through recorded trace entries and reports matching opcode indices. This is **offline trace replay**, not a live interactive debugger. Trace hooks deliberately do not expose stack values, secrets or mutable storage.

Validation: `PYTHONPATH=src pytest -q` (101 passed, 24 subtests). This does not prove security or production-chain compatibility.
