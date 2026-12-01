# FORTE SDK v0.3.1 verification

| Target | Environment | Checks |
| --- | --- | --- |
| SDK and IR | Python 3.12.14 | 70 tests including the five native hash fixtures, deterministic IR/ABI ordering, tampered IR rejection, nested capability checks and scalar VM faults |
| Ethereum | solcjs 0.8.28, Ganache 7.9.2, ethers 6.17.0 | Deployment receipt, view and write calls, typed return, event decoding, owner check, short circuit, overflow, invariant failure, pause and rollback |
| HyperEVM target | solcjs 0.8.28, EthereumJS VM 10.1.3 (Cancun), Ganache 7.9.2 | ABI and bytecode parity with the Ethereum target, local deployment, state changes, owner-only authorization, short circuit, invariant checks and rollback |
| Arc target | solcjs 0.8.28, EthereumJS VM 10.1.3 (Cancun) | ABI and bytecode parity with the Ethereum target, local deployment, owner authorization, invariant failures and rollback |
| Solana | Anza platform-tools v1.52, LiteSVM 1.6.2 | sBPF ELF load, System Program allocation and signed initialization, duplicate init rejection, views, logs, typed return data, invalid boolean, owner check, overflow, invariant failure, pause and rollback |
| NEAR | Rust 1.88, near-sdk 5.17.2, Node WebAssembly with a mock NEAR host | Locked Wasm build, initialization permissions, duplicate init, public state writes, owner-only writes and failed guards |
| Bitcoin | Python 3.12, bitcoinjs-lib 7 with tiny-secp256k1 2 | Restricted profile tests, timelock validation, and independent Taproot address, output key and control-block comparison |
| Studio | Local HTTP and jsdom 26.1.0 | UI check, repeated calls, trace, failed-call state preservation, exact maximum `u64`, target selection, export and origin rejection |

The Studio integration test uses a DOM harness. Chromium could not start in this workspace, so viewport rendering and manual browser interaction remain unverified. Blockchain results use local execution environments. HyperEVM testnet RPC confirmed chain ID 998. Public RPC contract execution remains unverified. Arc-specific execution rules were outside the standard local EVM test. Public network deployment, performance and security audit are outside the executed tests.

## Reproduce

```sh
PYTHONPATH=src python -m unittest discover -s tests -v
npm install --prefix .test-env ethers@6.17.0 ganache@7.9.2 litesvm@1.6.2 @solana/kit@8.6.0 @solana-program/system@0.14.1 jsdom@26.1.0 @ethereumjs/vm@10.1.3 @ethereumjs/common@10.1.3 @ethereumjs/util@10.1.3
export NODE_PATH="$PWD/.test-env/node_modules"
node tests/check-evm.cjs examples/artifacts/portable_counter.evm.json
node tests/check-cancun.cjs examples/artifacts/portable_counter.hyperevm.json
node tests/check-cancun.cjs examples/artifacts/portable_counter.arc.json
node tests/check-sbf.cjs examples/artifacts/forte_program.so examples/artifacts/portable_counter.solana.json
```

The imported v0.1.7 archive had stale checksums for two source files and excluded cache entries. Its imported code was tested in this release and the unified ZIP has a newly verified manifest. The v0.3.1 chain checks below extend the earlier mock-host and offline results. Reproduce the sample Wasm checks with `node tests/check-near-wasm.cjs examples/artifacts/secure_counter.near.wasm`.

Run `fortec studio` on port 8765 in one terminal and `node tests/check-studio.cjs` in another with the same `NODE_PATH`. The supplied artifacts can be regenerated from `examples/portable_counter.forte` using the commands in the README.

## v0.3.1 chain checks

- Local Ganache: Arc native amount checks, ERC-20 transfer, allowance and balance reads. HyperCore limit/cancel bytes were compared against independent ABI encoding. Unauthorized calls, invalid order inputs, and the wrong chain were rejected.
- Bitcoin Core 32.1 regtest: CLTV and CSV Taproot script-path spends were funded, tested, broadcast locally and mined. Both premature and wrong-key spends were rejected. Example local transaction IDs: CLTV `49c839aa87fda50a1e96975e52c733b1f3c351d0d15f30978b38536f0ade5494`, CSV `4206e6ce22f5ee053a642c97a9e8f409ef9b52ffc6c1da2f511ecd72590c73c5`.

To reproduce Bitcoin tests, start Bitcoin Core with a fresh regtest data directory, explicit localhost RPC and `-fallbackfee=0.0002`. Set `PYTHONPATH=src` and run `node tests/check-bitcoin-regtest.cjs /path/to/bitcoin-cli /path/to/fresh-datadir RPC_PORT` with `bitcoinjs-lib@7` and `tiny-secp256k1@2` available to Node.

- NEAR public testnet: deployed the included `secure_counter.near.wasm` and initialized it atomically on `forte-smoke-6652bba7a4.testnet`. Verified owner read, increment, pause, and rejection of an increment after pausing.
  - Deploy + initialize: `9kJ9pFp6ApQLaGEg1uhAXLEnPNymFDt5eFuR1wPd6zH4`.
  - Increment: `GJcYcA2AD3rSAUyujz6S1VGhWefSjK2h28XSS2d5Htca`.
  - Pause: `BryXDG7FynpVvNLptSKBt3ZrDrU7TFnWQdv7JLV4y4e8`.
  - Rejected increment receipt: `ABemvyMKnAqNGRxzj6BTPr8ra5JrSS5My1Ezn6q3S4y2`.
