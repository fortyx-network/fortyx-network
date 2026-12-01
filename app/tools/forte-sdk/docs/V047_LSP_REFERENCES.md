# FORTE v0.4.7: LSP references and document symbols

- `textDocument/references` supports declaration inclusion and searches open documents.
- `textDocument/documentSymbol` and `workspace/symbol` exclude comments and strings.
- Results are capped at 500 and do not scan files on disk.
- Reference resolution is heuristic; this is **not** full AST, type or lifetime analysis.
- No remote AI model or live debugger is included in this release.
