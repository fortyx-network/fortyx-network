# Binary provenance — runner/bin/

All binaries were produced or copied on 2026-11-29 inside the sandbox.
No existing tree was modified: builds ran in /tmp copies, and the Rust-S
CLI is a byte copy of a prebuilt artifact.

| file | md5 | origin |
|---|---|---|
| `fortress-core-cli-rust-s` | `a7cd69b456b8cb0bc07f9341d6a40665` | Byte copy of `~/workspace/fortyx/work-ecdsa/tree/rust/fortress-core/target/release/fortress-core-cli` (Rust-S lineage; the resident chain's acceptance standard by tree lineage — byte-identity with the resident binary itself is unconfirmed, see FORTE_A0_SURVEY.md). Modes used: `forte-verify`, `forte-call`. |
| `forte-verify-l` | `93276b539c6a16c68251f9b1373d8e8d` | Minimal harness built from `runner/rust-l-harness/` (source included). It compiles the **unmodified** Rust-L verifier sources via `#[path]` includes: `app-v182-src/rust/fortress-core/src/json.rs` (md5 in baseline meta) and `.../src/forte.rs`, plus one-line scaffolding copied from the original `lib.rs` (`Reject`) and `crypto.rs` (`PQC = "ML-DSA-65"`). Exposes the same stdin/stdout protocol as `forte-verify`. Behavioural classification (D1 accept / D3 reject / SEND_RESOURCE reject / counter accept) matches the Rust-L lineage exactly. |
| `forte-verify-l-full` | `b3622fd6b3d2d19e69b064e929b9f176` | **Full build** of the Rust-L `fortress-core` crate (2026-11-29, P2 preparation). The unmodified `app-v182-src/rust/` crates (fortress-core + path deps fortress-engine / fortress-stark / fortress-evm) were copied to `~/workspace/.tmp-build/fortyx-fullbuild/` and built with `cargo build --release --offline` (rustc 1.100.1); the only added file is a thin bin, `src/bin/forte-verify-full.rs`, **inside the copy**, which links the complete fortress-core library (all modules, real `lib.rs` / `crypto.rs`) and calls `forte::verify_program` over the same stdin/stdout protocol as the harness. The same build's `fortress-core-cli` (md5 `55e8da9e2c464c6bd0f65cd88112fced`) was run as a control and still answers `unknown mode` to `forte-verify`, confirming the L-lineage CLI has no such mode. Re-baseline result: `results/baseline-20261129-fullbuild.json` — Rust-L verify agrees with the harness on **all** cases (status and raw error text identical, 0 diffs). |
| `forte_runner` | `99a3c8c480de65d688d832985969942c` | Built from an unmodified copy of `app-v182-src/rust/fortress-engine` (`cargo build --release --offline --bin forte_runner`). This is the execution engine the Rust-L lineage delegates verified programs to (see the header of Rust-L `forte.rs`). |

Why a harness for Rust-L: every prebuilt `fortress-core-cli` from the
L-lineage trees (app-current-20261120, work-fap-phase1, work/fortyx-v1.4-dev)
answers `unknown mode` to `forte-verify` — those builds predate the CLI
mode. A full `fortress-core` build was avoided in P1 (it pulls the revm
tree; P1 constraints: no heavy builds, serial execution alongside other
work). The full build has since been done (2026-11-29, P2 preparation):
see the `forte-verify-l-full` row above. Its results are identical to the
harness on every corpus case, so the P1 harness column stands confirmed;
new baselines should prefer `forte-verify-l-full`.
