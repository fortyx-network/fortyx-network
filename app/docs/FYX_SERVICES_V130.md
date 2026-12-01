> ※ 本書は FYX Services v1.3 時点の実装記録です。現行リリースは **FORTYX NETWORK v1.4**（2026-11-17、README.md 参照）。

# FORTYX NETWORK FYX Services v1.3 — implementation & limitations

**Research devnet only. MAINNET NO-GO. Do not use real assets.** The previous v1.2 four-node code, FYX branding and Rust source are retained; no claim of a freshly compiled Rust VM. v1.3 changes FYX genesis state and consensus transaction kinds; initialize a **new, empty** `.fortyx-fyx-v13-devnet`. It does **not** migrate the old FYX ledger. Core internal CHAIN_ID remains `fortress-local-devnet-10`, and production chain identity remains unresolved.

## Try the locally opt-in web services

Run `bash START_FORTYX_SERVICES_LOCAL.sh` or `START_FORTYX_SERVICES_LOCAL.bat`; browse to `http://127.0.0.1:8765`. This initializes disposable 500,000,000 FYX genesis, four localhost mTLS/BFT-lab validators, and an Explorer at loopback only. **Default** `START_FORTYX_NETWORK` remains read-only. The services wrapper explicitly enables the web relay and faucet. This is **NOT** an internet-facing deployment: no CAPTCHA/human verification, no reverse proxy trust model, no abuse-resistant identity, no WAF/edge authentication, no audited HSM, no secure user recovery, no mobile-remote access.

**Browser wallet:** `crypto.subtle.generateKey('Ed25519', false, ...)` generates non-extractable private keys saved in IndexedDB by origin + genesis hash. Public address derived server-side from the public key; private keys are never POSTed. The signed `transfer`/`delegate`/`undelegate`/`withdraw_delegated`/`claim_staking_rewards` message is submitted to `/api/transactions/submit` only after explicit confirmation. The payload's fixed `chain_id`, nonce, fee, policy and signature are verified by the underlying canonical Python ledger. Keys in IndexedDB have **no backup/recovery**; clearing browser data can destroy them. The browser wallet is **Ed25519 DEMO only, not PQC or production-hardened**, and an XSS/compromised device can still cause unauthorized signing. HTTP Origin/Host checks, JSON limits, nonce/signature validation, loopback binding and default-disabled writes reduce but do not remove risk.

**Faucet:** `/api/faucet/claim` grants a fixed 100 test FYX (only after explicit operator enablement) from the confirmed-origin faucet wallet. SQLite reservation survives process restart, rejects a repeat address, enforces three claims per IP per rolling 24h and 60-second cooldown, ignores forwarded-IP headers, and also checks certified source history. Any ambiguous transaction outcome remains `manual-review` instead of auto-refunding/reissuing. These limits **do not prevent Sybil/bot abuse**, and public internet exposure must remain disabled until additional infrastructure and review exist.

**Delegation:** New `delegate`, `undelegate`, `withdraw_delegated`, `distribute_staking_rewards`, `claim_staking_rewards`, `slash_equivocation` consensus transaction kinds. Only validators in the signed FYX genesis registry are valid delegation targets; there is a 12-block unbonding lock. Fee-funded distributions (never minted FYX) are explicitly triggered at least 10 blocks apart, allocating at most half of previously collected fees pro rata by active delegated principal with integer rounding. Rewards are separately escrowed until a signed owner claim. Slashing requires a verifiable signed conflicting BFT vote pair at the same height/round/phase on **this genesis**, and applies a 5% rounded-up penalty on active/queued stake that moves to the fee pool. The same evidence cannot be replayed. This does **not** change the fixed committee, voting weight, or production validator economics. APR/APY UI is only a calculator using hypothetical annual rewards; it is not a network quote or guarantee. All FYX v1.3 blocks use conservative serial state execution.

CLI (second terminal, with the devnet running):

```bash
python -m fortress.network --home .fortyx-fyx-v13-devnet wallet alice
python -m fortress.network --home .fortyx-fyx-v13-devnet delegate --from-wallet alice --validator-id <from /api/staking> --amount 100
python -m fortress.network --home .fortyx-fyx-v13-devnet undelegate --from-wallet alice --validator-id <id> --amount 30
python -m fortress.network --home .fortyx-fyx-v13-devnet withdraw-delegated --from-wallet alice
python -m fortress.network --home .fortyx-fyx-v13-devnet distribute-rewards --from-wallet faucet
python -m fortress.network --home .fortyx-fyx-v13-devnet claim-rewards --from-wallet alice
python -m fortress.network --home .fortyx-fyx-v13-devnet slash-evidence --from-wallet faucet --file <double-vote-evidence.json>
```

Note: `wallet` in this CLI reads a pre-created **local** wallet file; it does not import the browser's non-extractable key. The browser wallet can use its own pre-generated public address and independently claim test FYX.

**Bridge:** `python -m fortress.external_bridge_watch --rpc-a https://... --rpc-b https://... --chain-id 11155111 --contract 0x... --topic0 0x... --tx-hash 0x... --log-index N`. It connects READ-ONLY to two independently configured HTTPS RPC hosts, enforces the expected chain ID, matching finalized-head hash, source block hash, successful transaction receipt, exact allowlisted contract and event topic, and persists unique observed log IDs in SQLite. Finalized-tag consensus from RPC nodes is **NOT cryptographic Ethereum finality or a light-client proof**. No source event ABI decoding/security audit, token lock contract, destination mint, burn, redemption, external signing, release, or asset-movement automation is enabled. Never treat these observations as authorization to mint or unlock.

## Verification, as actually executed

- 436 Python tests + four unittest subtests passed in separate/unified runs as recorded in `docs/TEST_RESULTS_V130.md` (see actual log). Rust binaries were **not** compiled in this environment.
- A four-validator **same-host** mTLS/BFT run finalized faucet claim → signed FYX native transfer → validator delegation in three blocks, with 4/4 same head, state and FYX supply.
- Node WebCrypto Ed25519 signature verified by the Python native transaction core; demonstrates cross-language signing compatibility, not a production browser's full security.
- HTTPS external endpoints were exercised with mocked RPC responses; **no live external Ethereum provider was contacted** and no real asset bridging was attempted.

## Remaining blockers

Public testnet faucet hardening, human verification/anti-Sybil and abuse controls; audited browser wallet recovery/backup, secure origin deployment and PQ signature support; formal staking economics, validator voting-power update, real slashing governance and performance; audited external light client, escrow/mint/burn/return contracts and cross-chain relayer; independent multi-host fault testing, 10k TPS/60 seconds and external security audit. **Production readiness remains NO-GO.**
