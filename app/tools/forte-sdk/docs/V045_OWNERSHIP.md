# FORTE v0.4.5 — Ownership regression hardening

The existing compiler already enforces lexical state-field borrow conflicts and linear resource consumption. This update **does not claim** general reference lifetime inference or a new full Borrow Checker.

## Added

- `forte_lang.ownership.safety_report(source)` for editor-facing, compiler-backed structured diagnostics.
- Adversarial tests covering nested shared/exclusive borrows, mutation while borrowed, double consumption, unconsumed resources, state moves, and sequential scopes.
- Explicit report limitations to prevent treating a passing compile as a formal proof.

## Example

```python
from forte_lang.ownership import safety_report
print(safety_report('contract C { state a: resource = 5; state b: resource = 0; pub fn run() { move a -> b(1); } }'))
```

## Not yet covered

General lifetime inference, alias analysis across calls, whole-program ownership proofs, model-backed AI code generation, live VM pause/resume, and production-chain deployment validation.
