# FORTE v0.7.0 — Release gate and CI

This release adds deterministic recursive `.forte` discovery, fail-closed handling of empty/missing roots, baseline comparison, and a GitHub Actions Python test pipeline. It does **not** implement complete lifetime analysis, AST-wide type inference, live VM pause/resume, or real model network verification.

```bash
PYTHONPATH=src python -m unittest discover -s tests -q
PYTHONPATH=src python -m forte_lang.security_gate examples --format sarif --output audit.sarif
PYTHONPATH=src python -m forte_lang.security_gate examples --baseline previous-report.json --format json
```

Baseline comparison is a triage aid, not a waiver: a previously known error still fails the security gate. SARIF locations remain file-only because trustworthy source spans are not yet available. The workflow uploads SARIF as a build artifact; it does not automatically publish GitHub code-scanning alerts. GitHub-hosted CI must run separately to confirm integration.

**Completion percentage cannot be objectively certified without acceptance criteria, cross-chain end-to-end tests, and external security review.**
