# FORTE SDK v0.5.4 — LSP scope-aware completion

- Completion excludes future local declarations and other documents' local variables.
- Completion reports explicitly annotated `let`/`state` types (e.g. `U64`).
- Hover displays the declared type when the lexical resolver finds the symbol.
- LSP UTF-16 positions reject offsets inside surrogate pairs.
- This is heuristic lexical analysis, not AST-based type inference or a complete borrow checker.
- No blockchain live deployment or AI model integration is claimed.

Validation: `PYTHONPATH=src python -m unittest discover -s tests -q` (142 tests).
