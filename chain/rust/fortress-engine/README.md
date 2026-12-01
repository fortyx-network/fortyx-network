# Rust parallel engine (separate laboratory component)

A completely separate prototype of **deterministic, checked, wave-based parallel transfers** in Rust. It is not connected to Python chain consensus, does not check signatures, and may not be used for real funds. It has no dependencies besides the standard library.

```sh
cd rust/fortress-engine
cargo test --offline
cargo run --release --offline --bin bench -- 10000 4
```

The local packaging environment does **not** have `rustc` or `cargo` installed, so the Rust crate could not be compiled/tested here. CI has an additional Rust job to test it on GitHub. Its benchmark reports only preverified in-memory state execution, never end-to-end TPS. Cross-language canonical serialization, FORTE host API, cryptographic verification and differential tests are required before using this engine for consensus.
