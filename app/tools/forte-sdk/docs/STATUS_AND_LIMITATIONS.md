# FORTE SDK v0.3.1 release status

| Component | Status |
| --- | --- |
| Independent compiler and VM | Existing native examples preserve their code hashes |
| Versioned common IR | Implemented, serialized and verified offline |
| Ethereum | Scalar profile, source plus optional EVM bytecode and ABI, exercised on Ganache |
| HyperEVM | Scalar EVM target, opt-in CoreWriter limit/cancel bindings tested with a local mock |
| Arc | Scalar EVM target, opt-in native and ERC-20 USDC bindings tested with local mocks | 
| Solana | Scalar profile, Rust plus optional sBPF ELF, exercised in LiteSVM |
| NEAR | Restricted Rust source generation and sample Wasm verified on public NEAR testnet |
| Bitcoin | Single-leaf Taproot compiler and address derivation with CLTV/CSV Bitcoin Core regtest spends |
| FORTE Studio | Local editing, checking, VM simulation, traces and source-artifact export |
| VS Code | Existing TextMate syntax package |

Arc and HyperCore public execution, formal verification and security audit remain unverified. Chain-specific costs, resource/address portability, native signatures, LSP diagnostics and WASM are future work. Studio binds to loopback and uses the Python VM. External assembly and chain execution use the CLI and their respective toolchains.
