# Native FORTE VM

`src/forte_vm.rs` holds the original straight-line Rust VM experiment.
`src/full_vm.rs` is the interpreter used by `forte_runner` for canonical FORTE
v1–v5 bytecode. The existing Python bytecode verifier checks program structure
and ownership rules, including lexical borrow checks that are lowered by the
compiler into ordinary opcodes.

The runner accepts a contract snapshot and stages all nested storage writes
in a transaction-local overlay. INVOKE uses the parent contract as the caller,
enforces the shared gas and event budgets, limits active stack depth, and
rejects reentrancy. An error produces no storage or event output.

The block path uses Python as the default. The optional `rust-verify` checks
the complete call and uses the Rust writes only after matching the Python
result. `rust-shadow` compares results and retains the Python output. Missing,
timed-out or divergent runners fail closed in either verification mode.
See `docs/STARTUP_CONTINUATION.md` and `docs/CONTINUATION_RESULTS.md`.

The experimental `rust-native` backend executes block contract calls and
replay without running the Python contract interpreter. Python retains
transaction admission and bytecode verification. Mixed-backend consensus
and limitations are documented in `docs/RUST_NATIVE_RESULTS.md`.
