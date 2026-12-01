# FORTE v0.4.2 — offline debugger inspection

`forte_lang.debug_inspector.inspect_trace` paginates and filters captured instruction traces; `compare_storage` computes a field-level before/after diff for successful runs. The debugger now validates `max_steps`, snapshots storage defensively, and only flags trace truncation when more steps occurred than were recorded.

These are **offline** inspection tools, not a live breakpoint/step/resume debugger. The existing Borrow Checker, LSP and AI Developer are unchanged and remain experimental.
