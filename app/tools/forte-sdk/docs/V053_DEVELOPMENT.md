# FORTE SDK v0.5.3 — Developer tooling

- LSP `textDocument/rename`: conservative symbol rename across **open** documents; resolves occurrences against declarations to reduce shadowing mistakes. It is not an AST-backed project-wide rename and must be reviewed before applying.
- `ai_developer.validate_candidate`: deterministic compiler check of proposed code. No AI provider, deployment, execution or automatic application. A compiling candidate is not proven secure or semantically equivalent.
- Existing compiler/VM and chain backends are unchanged.
- Run: `PYTHONPATH=src python -m unittest discover -s tests -q`.
