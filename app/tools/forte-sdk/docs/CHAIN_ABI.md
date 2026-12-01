# Ethereum, HyperEVM, Arc and Solana ABI

The EVM and Solana backends support scalar `u64` and `bool`, fixed state, public and owner-only entry points, views, typed returns, checked arithmetic, lexical local values, branching, short-circuiting, invariants, and events. They reject native addresses, context loads, resource operations, invocations, and FORTYX-specific manifests during code generation. State changes and invariants use the target runtime's transaction semantics and metering.

## Ethereum

`--target ethereum` emits `ForteContract.sol`. Set `--solc` to a native solc 0.8.28 or compatible solcjs executable to emit the ABI, Paris creation bytecode and a deployed bytecode template. The constructor captures `msg.sender` as the immutable owner and checks initial invariants. Deployers using a factory make the factory the owner. The deployed bytecode template has Solidity immutable placeholders before the constructor fills them.

The generated ABI prefixes functions with `f_` and events with `e_`. Source parameter names use `a_`, with argument positions ordered by ascending ASCII name. Event fields preserve declaration order and are unindexed. Scalars map to Solidity `uint64` and `bool`. The compiler wrapper uses Solidity's [standard JSON interface](https://docs.solidity.org/en/latest/using-the-compiler.html).

## HyperEVM

`--target hyperevm` uses the EVM scalar backend. The Solidity source, ABI and
Paris bytecode are identical to the Ethereum target for the same IR. The
artifact labels HyperEVM as the target and includes network metadata for mainnet
(999) and testnet (998). The target needs no RPC to compile.

HyperEVM runs Cancun without blobs. See the [official HyperEVM chain configuration](https://hyperliquid.gitbook.io/hyperliquid-docs/for-developers/hyperevm).
The opt-in chain actions provide CoreWriter bindings. See `CHAIN_ACTIONS.md`.
Studio emits the source artifact and the CLI's `--solc` option emits bytecode.

## Arc

`--target arc` uses the same EVM scalar backend and Paris bytecode as Ethereum.
It adds chain configuration for Arc mainnet (5042) and testnet (5042002)
with USDC as the gas currency. Compilation works offline. Use `--solc` for
ABI and bytecode output or `--source-dir` to export Solidity.

Arc's native-value units use 18 decimals and the ERC-20 USDC interface
uses 6 decimals. The opt-in chain actions expose native and ERC-20 USDC entry points. See `CHAIN_ACTIONS.md`. See the [Arc EVM compatibility guide](https://community.arc.io/public/externals/arc-compatibility-guide-for-existing-evm-apps-2026-09-10).

## Solana

A generated crate uses `solana-program` 2.1.0 with a pinned transitive dependency lockfile. `--sbf-toolchain` was verified with Anza platform-tools v1.52 on Linux x86-64. It expects `rust/bin` and `llvm/bin` in the extracted directory and runs a locked release build for `sbpf-solana-solana`. On a suitably configured Agave installation, `cargo build-sbf -- --locked` from the generated crate is the standard build workflow. See [Solana's deployment documentation](https://solana.com/docs/programs/deploying).

| Item | Layout |
| --- | --- |
| Instruction | 1-byte tag followed by scalar arguments without padding |
| Tag 0 | Initialize, no arguments |
| Tags 1–24 | Function order by ascending ASCII name |
| Account 0 | State account owned by the executing program, writable for init and mutations |
| Account 1 | Caller signer, compared with recorded owner for owner-only functions |
| State header | Initialization flag at byte 0, owner public key at bytes 1–32 |
| State fields | Packed scalars starting at byte 33, sorted by ascending ASCII name |
| Scalar encoding | `u64` is 8-byte little-endian, `bool` is one byte limited to 0 or 1 |
| Return data | Packed scalar or empty for void instructions |
| Events | `sol_log_data` fields consist of UTF-8 `forte:<event name>` and one packed field per declared member |

Allocate a rent-exempt account of exactly `state_size` with the program as owner using the System Program. Submit initialization in the same transaction with the new state account and intended owner both signing. Initialization requires all-zero data and can run once. Each account represents a separate contract instance. Subsequent calls use the signer and the instance's account. The JSON artifact includes `methods`, `state_layout` and `events` for client encoding. Failed transactions can contain logs in their metadata, so index events only from successful transactions.

Both backends roll back state on a failing guard, arithmetic fault or invariant. Ethereum uses revert and panic data. Solana reports `Custom(1)` for most FORTE and ABI faults.
