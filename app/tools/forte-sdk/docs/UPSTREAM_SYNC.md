# Integrating FORTE changes back into FORTYX

The FORTYX chain and FORTE language SDK are now different products. Do not import FORTYX `fortress.core`, `fortress.network`, wallet libraries or consensus adapters into this SDK.

This release preserves the original FORTE compiled program shape and SHA3-256 code hash for five known samples. FORTYX should consume the generated `fortec build --target fortyx` JSON program only after applying its **own on-chain signature-policy, gas, chain-ID, feature activation and transaction validation**. A bytecode hash match does not prove on-chain safe execution.

For ongoing development:

1. Maintain the language parser/IR/VM verifier in a standalone language repository, with regression fixtures and a semantically versioned bytecode format.
2. Make FORTYX depend on pinned and reviewed FORTE SDK versions, with a migration/activation mechanism for consensus-affecting changes.
3. Run differential tests comparing the standalone compiled program and execution output with the FORTYX node's interpreter and Rust VM.
4. Never silently upgrade validator execution logic with incompatible bytecode.
5. Keep local EVM and Solana runtime results scoped to the scalar profile and tested runtime versions.

Legacy `fort1` addresses and domain-specific policies are intentionally retained for ABI compatibility in this alpha. Portable address and capability types belong in the future common IR, not in a silent global rename.
