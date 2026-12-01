# FORTE SDK v0.5.2 — ordered effect audit

`forte_lang.ownership.ordered_effect_report(source)` provides a conservative,
compiler-verified review of state mutations relative to external contract calls.

```python
from forte_lang.ownership import ordered_effect_report
report = ordered_effect_report(source)
```

Reports `external_call_before_state_write`, `state_write_before_external_call`,
`both_on_same_approximate_path`, and `abstract_states` per function. IF branches
are separated, RETURN ends the current path, and SC_AND/SC_OR are approximated.
The finite abstract state domain is bounded; this is **not** a vulnerability
proof, lifetime analysis, authorization check, or interprocedural audit.

The existing lexical compiler Borrow Checker and `safety_report` remain in use.
