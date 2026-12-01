# FORTE SDK v0.7.2 — Termination Safety

The compiler rejects statements following a guaranteed return, including cases where both arms of an `if` return. This prevents dead code from silently passing source audits.

This is narrowly scoped compiler hardening, not a complete control-flow Borrow Checker, lifetime proof, or live debugger.

Run: `PYTHONPATH=src python -m unittest discover -s tests -q`.
