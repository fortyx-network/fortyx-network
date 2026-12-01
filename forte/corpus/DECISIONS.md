# FORTE Corpus — Owner Decision Register

Decisions by the owner that fix the standard expectations registered in
this corpus. Each entry records the decision, its date, and where it is
reflected in the case data. Case `grounding` fields carry the same
records inline (and `runner/build_cases.py` carries them in the
generator, so regeneration preserves them).

## J1 — Unreachable code (divergence D1) — DECIDED 2026-11-29, option A

- **Decision**: Unreachable code (statements after a terminating
  instruction on a path) is **rejected**, following the resident chain
  standard (Rust-S). The new Rust compiler must reject it.
- **Not changed**: the chain's acceptance rules themselves (the chain
  already rejects; nothing on-chain moves). Aligning the L1 Python
  compilers to also reject at compile time is the G-align track, not
  part of this registration.
- **Reflected in**: `cases/c5.json` (c5-d1-straight, c5-d1-branch),
  `cases/c3.json` (c3-d1-program), and the generator
  `runner/build_cases.py`.
- **Expectations**: compile = reject, verify_standard = reject
  (unchanged from the P1 registration; the decision confirms them).

## J2 — Branch-merge rule (divergence D3) — DECIDED 2026-11-29, option A

- **Decision**: The relaxed branch-merge rule — live-set agreement is
  required only among branches that actually reach the merge point
  (`first_continues`), as run by the resident chain and SDK-2057 — is
  **authoritative**. The new Rust compiler implements the relaxed rule.
- **Known constraint (explicitly recorded, NOT to be fixed)**: the L1
  Python compilers (L1-1043 / L1-1076, and SDK-1059) keep the older
  stricter rule (live-set agreement across both branches) and therefore
  **reject** sources that the chain standard accepts. Per the decision,
  the Python compilers are **not modified**; divergence D3 remains in
  the baseline as a recorded, known constraint of the Python lineages
  until their retirement (P4).
- **Reflected in**: `cases/c5.json` (c5-d3-asym), `cases/c3.json`
  (c3-d3-program, including its `notes`), and the generator
  `runner/build_cases.py`.
- **Expectations**: compile = accept, verify_standard = accept
  (unchanged from the P1 registration; the decision confirms them and
  freezes the Python-side divergence as out of scope).

## Implementation conditions attached to J1/J2 (owner, 2026-11-29)

1. The existing chain's acceptance rules are not changed.
2. Ownership/borrow safety is preserved.
3. Conformance testing against Rust-S is mandatory.
4. code_hash, execution results, and gas must be verified to match.
5. The J1/J2 expectations are reflected in this corpus (done, above).
6. The existing VM, validators, and public environment are not changed.

## Status of the P2 start

J1/J2 are decided. **P2 implementation itself is NOT yet approved**
(gate G-impl). The decision package for the start approval — J4 (SDK
porting scope), G-owner-model (ownership model), and the concrete P2
implementation plan with acceptance criteria — is in
`~/workspace/fortyx/FORTE_P2_PLAN.md`.

## P3 — Canonical source compiler switch (G-switch) — DECIDED AND EXECUTED 2026-11-30

- **Decision**: By owner instruction of 2026-11-30 05:41 JST
  ("FORTE言語活かして実装して！", following the confirmation that the
  FORTE language itself stays proprietary and only the compiler
  implementation is Rust), the canonical FORTE source compiler of the
  **development toolchain** is switched from the Python lineages to the
  Rust compiler in `~/workspace/fortyx/forte-compiler/` (the P2 port,
  scope 案B, ownership model 案1).
- **Scope of this switch**: sandbox development toolchain only —
  the corpus/compiler documentation references and the verification
  entry point (`forte-compiler/harness/run_canonical.py`, which judges
  the corpus with the Rust compiler's output as the canonical program
  of record). The acceptance standard is unchanged: the resident
  chain's Rust verifier lineage (**Rust-S**) remains the standard for
  acceptance rules; this switch changes which implementation is the
  canonical *source compiler*, not any acceptance rule, language
  semantics, or SPEC v0 text.
- **Not switched (explicitly out of scope, unchanged)**:
  - The Stage 4 production gate (`work-ecdsa/tree` tests) still
    compiles `send` sources with SDK-2057.
  - FAP and other consumers still compile via the L1 Python compilers.
  - Nothing on the resident chain / VPS (validators, VM, public
    environment) is changed or depends on this switch.
  - **C4 (real-chain replay of deployed programs) has NOT been
    executed**; per the roadmap it remains a separately approved
    prerequisite before any resident-side / production integration of
    the Rust compiler. This switch must not be read as that
    integration.
- **Python lineages preserved**: L1-1043 / L1-1076 / SDK-1059 /
  SDK-2057 sources are untouched (md5-verified against the A0 survey
  records at switch time) and remain in place as the differential
  reference and the rollback path. Their retirement is P4
  (gate G-retire), a separate future approval.
- **Verification at switch time** (report:
  `~/workspace/fortyx/FORTE_P3_SWITCH_REPORT.md`): pre- and post-switch
  runs of the full differential battery show zero mismatches on the
  judged corpus (acceptance criteria A1–A8 re-confirmed; canonical
  criteria K1–K4/K6 zero hard failures). The only divergences are the
  previously recorded ones: J1/J2 Python-side status divergences
  (7 lines) and the E2/E3 out-of-scope set (record-only 2 cases +
  suite-extracted 7 cases), all unchanged from P2.
- **`let` type annotation**: unchanged by this switch. SPEC v0 says
  annotations are required; SDK-2057 infers and accepts their omission;
  the Rust compiler continues to follow SDK-2057 (the differential
  standard). The discrepancy remains an open owner decision item and
  was NOT resolved here.
- **Rollback**: restore `forte-compiler/README.md.pre-p3` and
  `forte-corpus/README.md.pre-p3`, supersede this entry with a
  rollback entry, and return to `harness/run_p2.py` framing (Python
  SDK-2057 as the differential standard of record). No code or chain
  state is involved, so rollback is documentation-level only.
