# FORTE v0.4.0 Developer Tools Preview

Four experimental tools are included:

- `forte_lang.ownership.check_source(source)` calls the canonical compiler's lexical state-field borrow checks. **Not** a Rust-equivalent lifetime checker.
- `forte_lang.lsp.workspace_symbols(documents, query)` searches open documents. LSP `workspace/symbol` is supported. Not a full project-wide index or semantic type inference.
- `forte_lang.debugger.debug_run(source, function, args, caller=..., owner=...)` executes a local VM trace, including opcode, step and stack depth; returns final state and gas, or error and rollback. The HTML trace viewer at `tools/debug_viewer.html` can visualize its JSON output. The trace hook intentionally does not expose per-instruction variable values.
- `forte_lang.ai_developer.suggest_fixes(source)` and `generate_tests(source)` provide **deterministic offline** suggestions and a test plan, not model-powered code repair or executable test synthesis.

All tools are experimental and unsuitable as a substitute for audits or chain-specific execution tests.
