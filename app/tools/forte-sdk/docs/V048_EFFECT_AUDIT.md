# FORTE SDK v0.4.8: verified effect audit

`forte_lang.ownership.effect_report(source)` compiles the source with the canonical compiler and reports state reads, state writes, emitted events, external invocations, and review warnings per function. For older v1 programs, effects are recomputed from verified bytecode. Invalid source returns a structured error instead of a misleading clean report.

This is a **static review aid**, not a full Borrow Checker, a lifetime proof, an authorization audit, or a formal security verification. The existing v0.4.7 LSP and trace viewer are retained.
