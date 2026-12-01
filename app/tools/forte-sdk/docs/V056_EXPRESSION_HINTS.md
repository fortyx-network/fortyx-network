# FORTE v0.5.6 — editor expression hints

The LSP can infer types from a restricted subset of literal-only expressions:
unsigned integer arithmetic (`+`, `-`, `*`, `%`), string concatenation (`+`),
and single comparisons between compatible literal expression types.

This is editor-only, not compiler typing or runtime evaluation. Expressions
with identifiers, function calls, unsupported operators or mixed types remain
unknown. Type inference is conservative and does not establish overflow safety,
reachability, lifetime safety, or network execution behavior.
