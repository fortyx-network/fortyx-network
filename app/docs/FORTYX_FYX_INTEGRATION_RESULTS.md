# FORTYX NETWORK FYX rebrand — integration results (2026-11-17)

## Codebase provenance
- Primary source: user-provided `FORTRESS_L1_v2.3.0_RUST_NATIVE_20261117(1).zip`.
- UI source: previously built `FORTYX_NETWORK_UI_v1.1_BLACKLETTER.zip`.
- Rust sources and prior `rust/fortress-engine`, `rust/fortress-evm-revm` experiments **preserved byte-for-byte**; no Rust compiler toolchain or native cargo build was available in this runtime.
- New native FYX identity and 500m research genesis are implemented in Python core, network setup, history replay, and verified dashboard APIs; EVM chain ID and address format are unchanged.

## Tests executed in current runtime
- `python -m pytest -q --ignore=tests/test_v020.py --ignore=tests/test_pq_native_continuation.py --ignore=tests/test_v110_security.py --ignore=tests/test_parallel_network.py --ignore=tests/test_forte_v060_network.py --ignore=tests/test_forte_v100_network.py --ignore=tests/test_forte_contract_network_v050.py`: **386 passed, 4 subtests passed**.
- `python -m pytest -q tests/test_parallel_network.py tests/test_forte_v060_network.py tests/test_forte_v100_network.py tests/test_forte_contract_network_v050.py`: **4 passed**.
- `python -m pytest -q tests/test_v020.py tests/test_v110_security.py`: **23 passed**.
- `python -m pytest -q tests/test_pq_native_continuation.py`: **1 passed**.
- **Total: 414 pytest cases passed across split runs + 4 subtests passed**. A monolithic all-tests run did not finish within its timeout, and was not counted as a successful single pass.
- `node --check fortress/ui/fortyx.js` and `node --check fortress/ui/dashboard.js`: **passed**.
- Newly verified UI HTTP assets and genesis history parity are covered by `tests/test_fortyx_ui.py` and `tests/test_fortyx_native_asset.py`.
- Browser screenshot automation was blocked by the execution environment's administrator networking rule; no new live-browser screenshot is claimed. Earlier UI v1.1 previews are kept as design references only.

## Real network integration smoke
- Started **4 separate localhost validator processes** with mutual TLS using `fortress.launcher --fyx-profile` and a fresh temporary home.
- Verified `native_symbol=FYX`, `native_supply=500000000`, `online_nodes=4`, verified snapshot, and unchanged internal chain ID.
- Signed one native FYX transfer from the disposable faucet wallet; **all 4 nodes committed at block 1**, pending recovery false, and matching head 4/4.
- This was one test send with the Ed25519 demonstration algorithm; it is **not evidence of production consensus, 10,000 TPS, mainnet FYX issuance, or real-asset safety**.

## Release policy
- **MAINNET NO-GO.** Existing devnet files, chain ID and production keys are not migrated or rewritten.
- The 500m FYX supply is a developer test-genesis allocation entirely to a disposable faucet, **not a finalized tokenomics distribution**.
- Native balance amounts are integer units; externally interoperable decimals, chain/network migration and production chain IDs require separately reviewed specifications.
