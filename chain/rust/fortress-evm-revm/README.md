# revm 43.0.3 in-memory execution lab

Runs Solidity creation bytecode, calls and storage writes using the Cancun spec
and a disposable EVM database. Exercises an ERC-20 fixture with EIP-1559
execution parameters, logs, wrong chain ID, replayed nonce and transfer revert.
The replay test uses two independent in-memory databases. The inputs are
locally constructed `TxEnv` values. Signed raw transactions and the BFT ledger
use the existing Python value-transfer path.

Tested with Rust 1.100.0. The locked revm dependency graph requires at least
Rust 1.94.1 on Linux x86_64.

```bash
cargo +1.100.0 test --locked --manifest-path rust/fortress-evm-revm/Cargo.toml
cargo +1.100.0 run --locked --manifest-path rust/fortress-evm-revm/Cargo.toml
```

`fixtures/LabToken.hex` is the creation bytecode for `fixtures/LabToken.sol`,
generated with solc 0.8.30+commit.73712a01, Cancun, optimizer enabled with
200 runs, and the source unit name `LabToken.sol`. The test embeds this bytecode
so building and running the lab does not require solc.

Full Ethereum state persistence, signed revm admission, consensus integration
and MetaMask conformance remain release gates.

## revm_transfer (2026-11-17, FORTYX EVM rules v2)

`src/bin/revm_transfer.rs` re-executes FORTYX native-subledger EIP-1559 simple
transfers (own RLP decoder, k256 sender recovery, revm Cancun). Used by
`fortress/revm_ledger.py` when `FORTRESS_EVM_BACKEND=revm-verify` (opt-in;
Python stays default). Strict Ethereum-mode differential:
`scripts/test_revm_ledger_differential.py` -> `docs/REVM_LEDGER_DIFFERENTIAL_20261117.json`.
The ERC-20 lab binary above still reports `consensus_integrated: false` because
contract execution is not integrated.
