# FORTE v0.6.4 — SARIF / CI integration

`forte-audit` can now export SARIF 2.1.0 for code-scanning systems:

```sh
PYTHONPATH=src python -m forte_lang.security_gate examples/example.forte --format sarif --output audit.sarif
```

The process still returns nonzero if the gate rejects a file, even when it writes a report. CI scripts should preserve this exit code and upload the report separately.

Locations are **file-only**. The compiler currently does not expose reliable line/column spans for all findings; this exporter does not fabricate them. A passing report is **not** a security certification or complete lifetime proof.
