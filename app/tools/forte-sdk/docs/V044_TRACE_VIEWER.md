# FORTE v0.4.4 — Interactive offline Trace Inspector

Open `tools/debug_viewer.html` in a browser and paste JSON returned by `forte_lang.debugger.debug_run`.

The viewer now supports selecting a recorded instruction, previous/next navigation, exact-opcode next-breakpoint search, stack-depth/gas fields when available, rollback/error summary and truncated-trace warnings. JSON is parsed locally; trace strings are inserted with `textContent`, not interpreted as HTML. Input is capped at 100,000 entries.

This is **offline replay**, not live VM stepping. VM hooks currently do not expose full locals or stack values. Gas fields are displayed only when emitted by the underlying trace. This release does not implement stronger lifetime checking, model-backed AI, or type-aware LSP.

Run `PYTHONPATH=src python -m unittest discover -s tests -q` from the SDK root.
