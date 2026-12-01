# forte-compiler — FORTE dedicated Rust compiler (canonical since P3)

A from-scratch Rust port of the FORTE compiler, built under the owner's
conditional approval of 2026-11-29 (plan 案B: core + send + helper +
repeat/while + span errors; ownership model 案1: lexical borrows + linear
resources; sandbox only).

**Status (2026-11-30, P3 / gate G-switch)**: by owner instruction of
2026-11-30, this crate is the **canonical FORTE source compiler of the
development toolchain**. The switch is recorded in
`~/workspace/fortyx/forte-corpus/DECISIONS.md` (entry "P3") with the
full report in `~/workspace/fortyx/FORTE_P3_SWITCH_REPORT.md`.
The acceptance standard is unchanged — the resident chain's Rust
verifier lineage (Rust-S) remains the standard for acceptance rules;
the FORTE language, its spec (SPEC v0), and its semantics are
untouched. The Python compilers (L1-1043 / L1-1076 / SDK-1059 /
SDK-2057) are kept untouched as the differential reference and the
rollback path until P4 (retirement, separate approval); this crate
never modifies them. C4 (real-chain replay) is not yet executed and
remains a prerequisite for any resident-side integration; the Stage 4
production gate and FAP still compile via the Python lineages.

## Layout

- `src/lexer.rs` — S-1 tokenizer (reference-identical token stream/spans)
- `src/compiler.rs` — S-2 declarations, S-3 type checking, S-4 ownership,
  S-5 code generation, in the reference's traversal order
- `src/verify.rs` — port of SDK-2057 `verify_program` / `_check_code`
  (also the compiler's self-check)
- `src/codeutil.rs` — instruction counting / always-returns / effects
- `src/json.rs` — canonical JSON byte-matching Python `json.dumps`
- `src/sha3.rs` — SHA3-256 (zero external dependencies overall)

## Usage

```sh
cargo build --release
./target/release/forte-compiler compile source.forte   # -> program JSON
./target/release/forte-compiler verify program.json
./target/release/forte-compiler tokens source.forte
./target/release/forte-compiler driver --ops ops.json --out results.json
```

## Verification

```sh
/tmp/a0venv/bin/python harness/run_canonical.py # canonical-mode corpus judging (K1-K4/K6, post-P3 entry point)
/tmp/a0venv/bin/python harness/run_p2.py        # corpus A1-A4/A6 judging (differential framing, regression guard)
/tmp/a0venv/bin/python harness/check_tokens.py  # S-1 token-stream check
/tmp/a0venv/bin/python harness/diff_suites.py   # suite-source differential
/tmp/a0venv/bin/python harness/diff_probes.py   # 案B feature probes + A7
cargo test
```

Environment note: the harnesses expect a Python venv at `/tmp/a0venv`
(pytest + cryptography) and scratch dir `/tmp/p1build`. On this
sandbox `/tmp` is wiped between sessions; a persistent venv is kept at
`forte-compiler/.p3-venv` — restore the expected paths with
`ln -sfn ~/workspace/fortyx/forte-compiler/.p3-venv /tmp/a0venv &&
mkdir -p /tmp/p1build` before running.

Stage reports: `STAGE_S1_REPORT.md` … `STAGE_S5_REPORT.md`.
Integrated report: `~/workspace/fortyx/FORTE_P2_IMPLEMENTATION_REPORT.md`.

## Scope boundary

Reference types / local borrows / NLL (E2/E3) are out of scope by the
approval; sources using them diverge from SDK-2057 knowingly and are
enumerated in the integrated report.
