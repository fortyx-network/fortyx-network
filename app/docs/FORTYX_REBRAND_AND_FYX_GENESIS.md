# FORTYX NETWORK · FYX native asset · Rust-native UI integration

## Name and identity
- Name: **FORTYX NETWORK**. Native unit: **FYX**. Independent language: **FORTE**.
- Official selected initial supply: **500,000,000 FYX** on an explicitly created **new research devnet** only.
- FYX is the L1 native balance, **not** an ERC-20 token. No real issuance, chain deployment, airdrop, external transfer or liquidity event was performed.
- This release imports the prior blackletter metallic-F UI onto the user's latest Rust-native core; Rust and VM sources are taken from the supplied 2026-11-17 ZIP, not overwritten by older UI code.

## New genesis vs existing network
- Run `START_FORTYX_NETWORK.bat` (Windows) / `bash START_FORTYX_NETWORK.sh` (Linux/macOS) from the project root.
- The launcher uses an **isolated**, fresh `.fortyx-fyx-devnet` directory with mutual TLS, 4 validators, BFT lab and `--fyx-profile`.
- `--fyx-profile` activates genesis allocation **500m native units** and commits `native_symbol: FYX` into the new genesis hash. Initially all 500m are controlled by a **disposable development faucet account** — **not** the final treasury/team/community allocation. No tokenomics distribution plan has been finalized.
- The internal chain identifier `fortress-local-devnet-10`, existing addresses beginning `fort1`, EVM consensus chain ID 913702, Python package/module names, hash domains and protocol are **not changed**. A distinct genesis hash separates FYX development history from legacy history.
- Legacy `.fortress-dashboard-v19` / `.fortress-network` data and keys are never modified by the new start scripts. Existing genesis snapshots are replayed without native-symbol metadata for backwards compatibility.
- UI transparently marks legacy balances as legacy instead of silently reinterpreting them as FYX.
- Current ledger balances are integer native units; decimal denominations and final monetary policy are not yet standardized. They must not be represented as 18-decimal Ethereum units.

## Scope and safety
- Dashboard UI exposes read-only verified data and cannot send tokens or reveal keys. EVM wallet connect obtains public address only.
- UI menu includes Explorer, native account inspection, FORTE editor, node status, agent grants, logical shards, crypto and EVM lab.
- Rust native VM, revm, ZK, physical distributed BFT and full 10,000 TPS claims are not altered or certified by this UI rebrand. Mainnet remains **NO-GO**.
- Historical FORTRESS docs are retained for implementation details; the public-facing name is FORTYX.
