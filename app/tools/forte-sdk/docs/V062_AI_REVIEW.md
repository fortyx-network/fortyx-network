# FORTE SDK v0.6.2 — AI candidate effect review

`forte_lang.ai_developer.validate_candidate(original, candidate)` now reports `review_findings` from compiler-derived effect summaries. Findings include `NEW_STATE_WRITE`, `NEW_EXTERNAL_CALL`, `NEW_PUBLIC_ENTRYPOINT`, and `CALL_BEFORE_STATE_WRITE`.

`manual_review_required` is always true. `accepted_for_review` means only that the candidate compiled, **not** that it is safe or behaviorally equivalent. The comparison is limited to per-function static effects and approximate opcode ordering; it is not a borrow/lifetime proof, a security audit, or a live AI-service test. No candidate is applied or deployed.
