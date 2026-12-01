# FORTE Conformance Corpus (P1)

A runnable conformance corpus for the FORTE language, built in phase P1 of
`~/workspace/fortyx/FORTE_RUST_PORT_ROADMAP.md`. It pins down the *current*
behaviour of all six implementations against the chain standard (the
resident chain's Rust verifier lineage, **Rust-S**), so the P2 Rust
compiler port can be developed and judged against recorded facts.

- Design: `~/workspace/fortyx/FORTE_COMPATIBILITY_SURVEY.md` (C1–C6, G1–G7)
- Frozen spec: `~/workspace/fortyx/FORTE_SPEC_V0.md`
- P1 report: `~/workspace/fortyx/FORTE_P1_CORPUS_REPORT.md`
- Owner decisions fixing registered expectations (J1/J2, 2026-11-29):
  `DECISIONS.md` in this directory

**Canonical source compiler (P3, 2026-11-30)**: by owner instruction,
the canonical FORTE source compiler of the development toolchain is
now the Rust compiler in `~/workspace/fortyx/forte-compiler/`
(switch recorded in `DECISIONS.md`, entry "P3"; report:
`~/workspace/fortyx/FORTE_P3_SWITCH_REPORT.md`). This corpus still
records all implementations against the chain standard (Rust-S) —
the acceptance standard is unchanged — and the Python compilers
remain in place as the differential reference and rollback path.
The canonical-mode verification entry point is
`forte-compiler/harness/run_canonical.py`.

## Layout

```
cases/       case definitions (JSON): c1, c3, c5, c6, policy, undetermined
sources/     .forte sources used by source-kind cases
programs/    program-JSON fixtures used by program-kind cases (C3, stack, UND)
suites/      copies of the existing pytest suites (C2) + PROVENANCE.md
runner/      py_driver.py (Python variant adapter), build_cases.py,
             run_corpus.py (data-case baseline), run_suites.py (C2 suites),
             classify.py (error categories, ERROR_SCHEME.md v1),
             bin/ (frozen Rust binaries + PROVENANCE.md),
             rust-l-harness/ (source of the Rust-L verify harness)
results/     baseline-20261129.json (P1, harness-based Rust-L),
             baseline-20261129-fullbuild.json (P2 prep: Rust-L verify
             re-baselined on the full fortress-core build; categories per
             ERROR_SCHEME.md v1), suites-20261129.json
undetermined/ cases whose standard behaviour is not grounded (never
             registered as the standard)
```

## Case model

Each case carries `expect` (grounded expectations; `null` = record-only)
and a `grounding` note naming its basis (A0 measurement, SPEC v0 section,
or Rust-S source). Source cases are compiled by all 4 Python compilers;
the resulting program is verified by all 6 implementations and, where the
case defines `calls`, executed by all 6. Program cases are verified by
all 6. Comparisons follow roadmap §3.3: program JSON / code_hash /
execution results / gas must be byte-identical; errors are compared by
category and position per `ERROR_SCHEME.md` (implemented by
`runner/classify.py`), with raw messages recorded.

## Running

Requirements: Python venv with `pytest` and `cryptography` (the corpus
was built with `/tmp/a0venv`), Rust binaries already frozen in
`runner/bin/` (no build needed to re-run the baselines).

```
# regenerate case data (calibrates boundary cases; rewrites cases/,
# sources/, programs/, undetermined/)
/tmp/a0venv/bin/python runner/build_cases.py

# data-case baseline -> results/baseline-<date>.json
/tmp/a0venv/bin/python runner/run_corpus.py

# re-baseline against a different Rust-L verify binary, without
# overwriting an existing baseline (used for the full-build baseline):
# FORTE_RUST_L_VERIFY=runner/bin/forte-verify-l-full \
# FORTE_BASELINE_NAME=baseline-20261129-fullbuild.json \
# /tmp/a0venv/bin/python runner/run_corpus.py

# pytest suites (C2) -> results/suites-<date>.json
# (runs in /tmp staging copies; originals untouched)
/tmp/a0venv/bin/python runner/run_suites.py

# canonical-mode judging (post-P3): the Rust compiler's output is the
# canonical program of record; Python variants cross-check it
/tmp/a0venv/bin/python ~/workspace/fortyx/forte-compiler/harness/run_canonical.py
```

Environment note: the sandbox OpenSSL is 3.0.13, which has no ML-DSA —
7 L1-suite tests fail for that environment reason only (they need
OpenSSL 3.5+). They are classified as environment failures in the suite
results, never as semantic failures.

## Grounding policy

A case is registered with a standard expectation only when the chain
standard's rule is grounded (SPEC v0 text, A0 measurement, or the Rust-S
source). Anything else is record-only and, where it is not part of the
standard at all, listed in `undetermined/undetermined.json` with the
reason and what would be needed to decide it.
