# Multichain roadmap

## v0.2.2

- Arc target adds USDC chain metadata and Studio export through the shared EVM backend.

## v0.2.1

- HyperEVM target reuses EVM lowering and adds chain metadata and Studio export.

## v0.2.0

- IR v1 gives the verified stack instruction set a versioned interchange envelope.
- Ethereum and Solana backends implement the scalar profile described in `CHAIN_ABI.md`.
- Studio provides local VM execution and downloads of source-level artifacts.

## Next research milestones

- Extend differential vectors across contracts and runtime versions. Add local-validator coverage, ABI client helpers and compute/gas benchmarks.
- Specify chain-aware address and caller types followed by explicit asset/resource and signature mappings.
- Evaluate separate WASM host ABIs for NEAR and other networks.
- Extend editor integration with diagnostics and source-level stepping.
