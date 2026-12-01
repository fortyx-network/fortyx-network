# FORTE SDK v0.4.3 — Offline Trace Navigation

`forte_lang.trace_navigation` provides deterministic, bounded navigation over an already captured VM trace.

```python
from forte_lang.trace_navigation import navigate, trace_statistics
from forte_lang.debugger import debug_run

# result = debug_run(source, function, args, caller=..., owner=...)
# navigate(result, cursor=0, direction='next')
# navigate(result, cursor=0, breakpoints=['RETURN'])
# trace_statistics(result)
```

Limitations: this is not live VM pause/resume, and it cannot reconstruct omitted steps in a truncated trace. It does not expose local variables or infer gas usage from incomplete traces. Existing Borrow Checker, LSP, and offline rule-based AI Developer remain experimental.
