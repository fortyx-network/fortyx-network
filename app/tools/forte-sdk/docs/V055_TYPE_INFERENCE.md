# FORTE v0.5.5 — conservative editor-only type inference

- LSP completion and hover now recognize whole boolean, unsigned 64-bit integer, and quoted string initializers on `let` declarations.
- Explicit type annotations take precedence over initializer guesses.
- Unsupported expressions, identifier references, calls, arithmetic, negative or out-of-range integers are not inferred.
- This is a lightweight lexical feature, **not** AST-wide type inference or compiler-enforced type checking. It does not affect the VM, chain consensus, or deployment.
- Run: `PYTHONPATH=src python -m unittest discover -s tests -q`.
