# FORTE SDK v0.5.1 — termination-aware effects

New `forte_lang.ownership.termination_aware_effect_report(source, max_states=256)`
tracks RETURN-terminated branches separately from active branches, while
conservatively tracking external invocation and state mutation on each path.

Example:

```python
from forte_lang.ownership import termination_aware_effect_report
report = termination_aware_effect_report('contract C { state x: u64 = 0; pub fn f() { set x = 1; } }')
print(report['functions']['f'])
```

This is an optional additive API. The previous
`control_flow_effect_report` API remains unchanged. The bounded analysis
is an approximation, not a full borrow checker, proof of reachability,
or vulnerability/security guarantee. No real-network deployment is tested.

Tests: `PYTHONPATH=src python -m unittest discover -s tests -q`
