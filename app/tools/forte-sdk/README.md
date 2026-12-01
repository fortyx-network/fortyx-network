# v0.3.3 addition: experimental offline LSP diagnostics (see docs/LSP_V033.md).

# FORTE Language SDK — v0.3.1 alpha

**Standalone, offline smart-contract language research SDK.** It can compile and run FORTE v0.5–v5 smart contracts **without installing or starting FORTYX Network**. Source derived from the FORTE interpreter in the user-provided `FORTYX_NETWORK_SERVICES_v1.3_honest_boundaries.zip` (MIT). This release adds FORTE IR v1 and an experimental scalar profile for Ethereum and Solana.

## Install and run

Requires Python 3.11+. Zero third-party **runtime** dependencies. The bundled `scripts/fortec.sh` and `scripts/fortec.bat` wrappers work directly from the extracted folder without installing dependencies:

```sh
# Windows: scripts\fortec.bat --version
./scripts/fortec.sh --version
./scripts/fortec.sh check examples/forte_auto_v150.forte
./scripts/fortec.sh build examples/forte_auto_v150.forte --target fortyx --out output/vault.json
./scripts/fortec.sh verify output/vault.json
./scripts/fortec.sh run examples/forte_auto_v150.forte --function lock --args '{"amount":7}'
./scripts/fortec.sh test examples/forte_auto_v150.forte --cases examples/quantum_vault.cases.json
./scripts/fortec.sh audit examples/forte_auto_v150.forte --depth 1
```

To install the CLI into your Python environment (requires local build tools to package):

```sh
python -m pip install .
fortec --version
fortec check examples/forte_auto_v150.forte
```

Or without installing:

```sh
PYTHONPATH=src python -m forte_lang check examples/forte_auto_v150.forte
```

## Commands

| Command | Effect |
| --- | --- |
| `fortec check FILE` | Compile, verify bytecode and show state/functions/policies |
| `fortec inspect FILE` | Print full verified program JSON |
| `fortec build FILE --target fortyx --out OUTPUT.json` | Save bytecode-compatible JSON for research FORTYX tooling |
| `fortec verify OUTPUT.json` | Validate compiled untrusted bytecode and hash |
| `fortec run FILE --function NAME --args JSON` | Single in-memory call, prints gas, state changes, events; **no transaction sent** |
| `fortec test FILE --cases CASES.json` | Run sequential offline fixture calls with assertions |
| `fortec audit FILE --depth N` | Conservative static inspection and bounded state exploration (not a security audit) |

`fortec test FILE` without `--cases` only verifies the program and initial invariants. It **does not claim to have executed behavioral tests**.

### Build for external chains

```sh
fortec build examples/portable_counter.forte --target ir --out build/counter.ir.json
fortec verify-ir build/counter.ir.json
fortec build build/counter.ir.json --ir-input --target ethereum --solc solc --out build/counter.evm.json
fortec build build/counter.ir.json --ir-input --target hyperevm --solc solc --out build/counter.hyperevm.json
fortec build build/counter.ir.json --ir-input --target arc --solc solc --out build/counter.arc.json
fortec build build/counter.ir.json --ir-input --target solana --sbf-toolchain /path/to/platform-tools --source-dir build/solana --out build/counter.solana.json
fortec studio
```

- **FORTYX** emits the original native program and hash.
- **Ethereum** emits Solidity by default. With `--solc` pointing to solc 0.8.28, it also emits the ABI and creation bytecode for the Paris EVM. Verified on a local Ganache EVM.
- **HyperEVM** uses the same Paris bytecode and ABI as Ethereum and adds HyperEVM network metadata. Studio exports the source artifact. Use the CLI with `--solc` for bytecode.
- **Arc** emits Paris EVM bytecode and an ABI with USDC network metadata for mainnet and testnet. Studio exports the source artifact.
- **Solana** emits Rust and its Cargo manifest. Use `--source-dir` for the crate with its lockfile. With `--sbf-toolchain` pointing to the extracted Anza platform-tools root, it also emits the sBPF ELF. Verified with transactions in LiteSVM.
- **Studio** runs at [127.0.0.1:8765](http://127.0.0.1:8765) and supports editing, checking, downloading source-build artifacts, and running the local VM with instruction traces. External toolchain builds use the CLI.

See `docs/IR_V1.md` for the IR contract and `docs/CHAIN_ABI.md` for byte layouts, ownership and target requirements.

The original lexical `borrow` checks and linear resource `take/put` verification are included. Experimental type expression support (`Option<T>`, `Result<T,E>`) is included in `forte_lang.type_lab` **but not integrated into the on-chain compiler**. FORTE signature-policy declarations and automatic parallelization are compile-time manifests; this offline tool does not generate PQC signatures or execute network parallelism. `FN-DSA-1024` remains an unimplemented preference, not an activated signature scheme.

## Sample contract

```forte
contract QuantumParallelVault {
    signatures auto;
    parallel auto;
    state free: resource = 100;
    state locked: resource = 0;
    invariant (balance(free) + balance(locked) == 100);
    pub view fn available() -> u64 { return balance(free); }
    pub fn lock(amount: u64) -> u64 {
        require(amount > 0);
        borrow free { require(balance(free) >= amount); }
        let ticket: resource = take free(amount);
        put ticket -> locked;
        return balance(locked);
    }
}
```

## Run tests

```sh
PYTHONPATH=src python -m unittest discover -s tests -v
```

See `docs/ARCHITECTURE.md`, `docs/STATUS_AND_LIMITATIONS.md`, `docs/MULTICHAIN_ROADMAP.md`, `docs/TEST_RESULTS.md`.

### Release scope

Research alpha with local verification. External backends support scalar contracts and enforce a capability profile at build time. See `docs/STATUS_AND_LIMITATIONS.md` for the current boundary.

## Origin and license

Adapted from the FORTE language code in the user's existing FORTYX L1 research project. Source code uses the same MIT license as the provided upstream bundle; see `LICENSE`. FORTYX protocol and network code are deliberately **not** included. The standalone SDK is separately packaged under `forte_lang` so it can be developed independently.

## NEAR and Bitcoin

Build a NEAR Rust project with `fortec build examples/secure_counter_v05.forte --target near --source-dir build/near --out build/near.json`. The generated directory includes the Wasm build script. Studio exports the NEAR source artifact. The contract account must initialize the contract and becomes its owner. The current source profile supports scalar state and parameters and rejects events, invariants, views, typed returns, and native policies.

Bitcoin uses a dedicated Taproot policy profile with signature checks and optional CLTV or CSV timelocks. Use `fortec bitcoin-forte` for restricted FORTE source, `fortec bitcoin-policy` for policy JSON, or `fortec bitcoin-address` with an x-only internal public key to derive a single-leaf address and control block offline. See the Japanese README for example commands. The SDK prepares policy artifacts. The included Bitcoin Core regtest harness signs and broadcasts locally with test keys.

## Arc USDC and HyperCore

Pass `--chain-actions` with `--target arc` or `--target hyperevm` to include their EVM ABI entry points. See [the chain actions guide](docs/CHAIN_ACTIONS.md) for access controls, amount units and validation scope.


## v0.4.0 developer tools preview
See [Developer Tools](docs/V040_DEVELOPER_TOOLS.md) for borrow diagnostics, workspace symbols, VM tracing, and offline fix suggestions.


## v0.5.6
Conservative editor-only expression type hints (see docs/V056_EXPRESSION_HINTS.md).
