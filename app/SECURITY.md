# FORTYX NETWORK — Security (current: v1.7.0, 2026-11-17)

**Status: research devnet. MAINNET NO-GO. No external security audit has been performed.** Do not use real assets, production keys, or passwords from other services. Where this section conflicts with the historical release notes further down this file, **this section governs**; the notes below are kept for provenance. FORTYX NETWORK runs on the **FORTRESS** L1 platform (naming architecture: `docs/PLATFORM_NAME_20261118.md`).

## Threat model (summary)

The adversary may control arbitrary non-validator network participants, submit arbitrary transactions and P2P messages, observe public-plane traffic (including timing), and compromise individual non-validator hosts. The model does **not** claim safety when ≥ the BFT fault threshold of validator voting power is compromised, when a validator host itself is fully compromised (validator keys are software keys), or against a global passive adversary correlating traffic across the whole network. Single-host devnet deployments concentrate all validators on one machine by design; that is a research convenience, not a production topology.

## Two-plane separation

- **Validator plane (consensus):** BFT voting runs over the pre-existing mTLS channel between configured validators only. Nothing about the public plane changes who may vote: joining the public plane confers **zero consensus rights**, and the public plane's message parser rejects vote/receipt topics outright.
- **Public plane (announcements):** libp2p GossipSub carries signed `tx`/`block` announcements only. A received tx announcement enters a node's pending pool only after passing the node's full admission + signature validation (apply-on-scratch); a block announcement is only a hint to run the existing sync catch-up — blocks are never accepted from gossip.
- Envelope discipline: domain-separated (`FORTRESS/P2P-GOSSIP/V1`), PeerId-signed with pubkey re-derivation, per-peer monotonic sequence + replay window, 64 KiB payload cap, full genesis hash binding. Bad messages accrue strikes; peers are banned after the configured limit.

## Privacy mode — guarantees and non-guarantees

Privacy mode is **Dandelion++ + Circuit Relay v2 only**. There is **no Tor/Arti transport in this tree** (removed by owner decision; research notes remain in `docs/PRIVACY_TOR_20261117.md`).

What it does:

- Peers you connect to see the **relay's** address, not yours; the node opens no direct listeners and never dials a peer directly. DCUtR hole-punching is disabled in this mode because it would create direct connections.
- Originated transaction announcements pass through a Dandelion++ stem phase first, which probabilistically obscures which node originated them.
- **Fail-closed:** if no relay reservation can be obtained or maintained, the public plane stays down. It never silently falls back to direct connections. The same discipline applies at startup (Privacy mode refuses plaintext-DNS peer addresses and direct listen addresses in config).

What it does **not** do — read this before relying on it:

- **Anonymity is not guaranteed.** The relay itself sees your real IP address and your connection metadata; trust is concentrated in the relay operator (VPN-like), unlike Tor's separated hops. A relay colluding with a peer, or an observer who can watch both sides of the relay, can correlate you with your traffic.
- Dandelion++ is designed against a *local* observer. Timing correlation is reduced, not eliminated; a global passive adversary is out of scope.
- The quantitative observer metric for Dandelion++ was measured on a heavily loaded shared sandbox and fluctuated; it has **not** been re-measured on a quiet host and must not be quoted as an anonymity proof.
- Transport encryption (Noise/TLS, and classical X25519 key exchange) is **not** post-quantum and is never labelled as such. Hybrid ML-KEM key exchange exists only as a research prototype (`rust/fortress-pq-proto`, not wired in); see `docs/PQ_P2P_20261117.md`, including its list of claims that must not be made.

## Key handling

- **Native signatures:** ML-DSA-65 is the default identity scheme (Ed25519 is an explicit opt-in labelled DEMO ONLY). PQ signing/verification runs in-memory (pqcrypto / dilithium-py) and fails closed — there is no fallback that writes secret keys to temporary files or shells out.
- **Validator keys:** nodes refuse to start with plaintext keys on non-loopback binds unless `FORTYX_ALLOW_PLAINTEXT_KEYS=1` is set explicitly. Vault-encrypted validator keys (scrypt N=2^15, AES-256-GCM, format `fortress-scrypt-aes256gcm-v1`) can be unlocked by both the Python implementation and the Rust node; passphrases are never taken from argv or files.
- **Browser wallet:** the FYX wallet Vault uses PBKDF2-SHA256 (600k iterations) → AES-256-GCM with AAD `FORTYX/VAULT/V1`; the password is memory-only, with idle/tab-hidden auto-lock. External wallets (EIP-6963 / WalletConnect) are EVM/ECDSA only and cannot sign native FYX transactions.

## Admission and network guards

All node-facing entry points sit behind admission control and per-IP token-bucket rate limiting (`fortress/admission.py`, `fortress/net_guard.py`), with structured security logging. The dashboard and explorer services are read-only, bind loopback by default, and the explorer publishes only public aggregates of the STARK pool (no note data).

## Bridge trust model

- **Internal EVM bridge** (EVM sub-ledger 913702) is the consensus-enforced escrow engine; its destination policy is `dest_evm`-only at consensus level.
- **Solana and NEAR bridges use a gateway model** because of that policy: the internal bridge escrows to a gateway address, and an off-chain coordinator binds lock ↔ external destination via owner-signed intents. Consequence, stated plainly: **the burn↔release binding is enforced at the attester/coordinator policy layer, not by consensus.** A consensus-level transaction kind for external destinations and an automatic refund path are known production-hardening gaps, still open.
- **NEAR deviation:** NEAR contracts cannot verify ML-DSA, so NEAR uses a two-layer attestation — the coordinator enforces the native ML-DSA-65 threshold, and the NEAR contract verifies registered Ed25519 bridge attestations on-chain. The on-chain layer alone is classical; the PQ guarantee lives in the coordinator layer.
- Neither external bridge has completed a live round trip (Solana: devnet funding rate limits in the verification environment; NEAR: testnet RPC unreachable from it). Treat both as prototypes verified against mocks with real cryptography, not as production bridges.

## Known limitations (current)

- External audit not performed; the Rust VM default switch is gated on it (`READY_PENDING_EXTERNAL_AUDIT`).
- Multi-host / WAN / NAT behaviour of BFT and P2P is unverified (loopback only).
- FORTE contract transactions are not yet carried inside BFT consensus blocks (revm backend is opt-in, envelope extension pending).
- STARK pool: same-owner 1-in/1-out notes only; proof size (~57 KB) caps proof transactions per block.
- Sharding Phase 0 keeps full replication on every validator; per-shard committees do not exist yet.
- WalletConnect has never completed a real session with a production mobile wallet.

## Reporting

This package does not specify a public security-contact address. If you find a security flaw, do not post a working exploit or sensitive information publicly; share a minimal reproduction privately **via the repository owner** through a channel they operate.

---
---

## FYX v1.3 security boundary (2026-11-17) — HISTORICAL (superseded by the section above)

**No production deployments or real tokens.** Public web requests are not enabled by default. The optional research signed relay and faucet bind to `127.0.0.1` only, require exact Origin/Host and JSON, do not accept browser private keys, and rate-limit local faucet claims via SQLite. This does **not** solve Sybil abuse, denial-of-service, endpoint compromise or wallet backup/recovery. The researcher signs with Ed25519 demo mode, which is not post-quantum. Existing `fortress-local-devnet-10` transaction domain remains shared with earlier code and is **not safe as a public chain identity**; do not reuse keys between different research networks.

The new FYX registry, delegation, fee-funded rewards, and signed equivocation slashing are an incompatible protocol change and require a fresh genesis. There is no on-chain validator-power change or audited economic-security mechanism. Staking APR/APY is hypothetical, not a quoted or promised yield. All legacy chain state is read-only; migrate no real assets. External Ethereum event observations are not authenticated consensus-finality proofs; **mint/burn/redeem/unlock remain disabled**. The bridge does not contact any remote network unless the operator explicitly runs the read-only observer with HTTPS endpoints. Full audit and adversarial/WAN testing are not complete. **MAINNET NO-GO**.

---

## FYX services preview — safety boundaries (2026-11-17)

- Experimental staking modifies consensus transaction rules but leaves the old genesis hash and internal chain ID unchanged. **Coordinated validator upgrade or disposable fresh devnet is mandatory.** An older validator will reject a block containing the new tx kinds. This is not a safe public-network upgrade strategy.
- The escrow total is hashed into the global state and logical shard commitments. Locked and unbonding FYX are included in total-supply conservation; early/double withdrawal and malformed signed transactions are rejected. Unlock delay is 12 block heights, not elapsed wall-clock time. No yield/rewards/delegation/slashing/validator power mechanism exists.
- Every block after new escrow state appears executes **serially** to avoid undeclared accesses in the sparse parallel worker. This intentionally sacrifices TPS for safety. Rust end-to-end consensus parity with these new transaction kinds has **not** been independently compiled or tested.
- The operator-only faucet has a confirmed-chain one-claim-per-address limit, not robust Sybil/DDoS/identity protection. Do not expose signer keys, localhost RPC or CLI over public HTTP. No rate-limit based on client IP; no automatic faucet server is available.
- Bridge receipts require complete verified LOCAL source-chain data and valid Merkle inclusion. The in-memory replay-check set is **not durable**, there is no destination-chain finality verification, relayer, on-chain wrapped asset, mint, burn, or redemption. Real bridge operations remain unavailable.
- Browser is strictly read-only: it constructs local operator CLI commands and performs GET requests; it never stores private keys or broadcasts token transactions. Never use public funds.
- Automated browser rendering was blocked by administrative network policy in this environment; HTML, JS syntax and HTTP endpoints were checked separately. External audit and public mainnet readiness are NOT achieved.

# v2.3.0 — New consensus research security boundary

**NO MAINNET / NO REAL ASSETS.** A BFT-backed EVM **simple-transfer subledger** is NOT Ethereum/EVM/revm; no EVM bytecode execution, withdrawal bridge, formal gas, contract creation, ETH issuance, or real MetaMask interoperability guarantee. secp256k1 public-key recovery and custom consensus integration have **not** been externally audited. Genesis/native Chain ID changed to `fortress-local-devnet-10`; isolated EVM chain ID 913702. Avoid replay across different devnets using the same EVM chain ID by using unique disposable keys and networks. Never mix legacy chain storage with this release.

The elected leader now signs BFT proposals with its own private key; coordinator holds faucet/authentication and TLS *client* credentials but no validator keys in split bundles. The coordinator is still a trusted, centralized availability dependency. The four-IP test uses loopback aliases **on one Linux machine**, NOT a physically multi-host or adversarial WAN deployment. The peer transport uses private IPv4 and mTLS but lacks public gossip/P2P discovery, rate-limited peer reputation, DDoS resistance, HSM, dynamic membership, proven liveness, and full formal BFT proof. The initial all-key `test-seed` directory contains secret material: protect or discard; never upload keys, seed or split bundles.

Rust source has **not** been compiled in the local build container; `cargo`/`rustc` missing and network unavailable. The CI job is a prospective gate, not evidence of a successful remote build. Never claim Rust full parity or INVOKE support. Existing 145 TPS/60 sec measurement in v2.2 is NOT a v2.3 benchmark. Read `docs/RELEASE_NOTES_V230.md`. External audit not conducted.

---

# FORTRESS v2.2.0 SECURITY — PUBLIC MAINNET NO-GO

The new wallet-facing standard RPC is **off-consensus and disposable only**; receipts and block hashes are lab-created, not actual Ethereum blocks. Never expose localhost RPC to the public or finance any wallet with real assets based on its balances. SVM/WASM/trace/P2P additions are off-network laboratories, not audited execution engines. The trace proof has no FRI, no ZK privacy and no STARK soundness. The durable destination acceptance observation prevents a refund only **after that coordinator sees the certificate**; unseen Byzantine or network-partition decisions are not protected. Native Rust cannot be claimed compiled; FN-DSA absent; 10,000 TPS not measured here. Third-party audit absent.

See `docs/RELEASE_NOTES_V220.md`.

---

# FORTRESS v2.0.0 Security Notice — MAINNET NO-GO

**最新の開発版も公開メインネットには使えません。** 新しい署名回復は独立EVM実験処理のみに使う。手製のsecp256k1公開鍵復元実装は、OpenSSLのECDSA検証を通しても独立監査済みではない。Rust `revm` / FORTE本体 / BFT合意への署名検証結果の接続は実施していない。

新しいクロスシャード証明は固定委員会の署名を検査するだけで、署名者の独立シャードファイナリティ、タイムアウトの安全なキャンセル、インターネット分断・Byzantine合意は証明できない。受取側と返金側の競合する確定証明は本物のBFT証明・光クライアントで防ぐ必要がある。

主な本番ブロッカー: 第三者セキュリティ監査、Rust VM全命令実行のビルド/差分テスト、EVM `revm` 状態/ガス/署名/RPC統合、本番BFT/P2P/ノード故障、独立分散シャーディング、鍵保護HSM/KMS、FN-DSA正式実装、STARK検証、10,000 TPS/60s PQC合意実証、運用/バックアップ/復旧。オプトイン研究APIはloopbackにしかバインドしてはいけない。

---

# v1.9.0 AI capability security boundary

**NO-GO for mainnet and real assets.** Owner-signed `grant_agent` restricts one AI signing key to limited native transfers and (new) explicitly allowlisted FORTE public methods. Delegated contract calls run with the **agent key as `caller`**, never the owner's key; private owner-only methods must fail. All nested `INVOKE` targets and methods must be separately allowlisted. Calls cannot exceed granted gas or call-count budgets and consume quota only on success. Guardian authorization, account nonce and expiry rules are enforced. The AI model does not execute on chain. Prompt-injection defenses are outside the scope of this L1 prototype; signing key theft remains a serious bounded-risk condition. `AgentCallScope` is a Python type; a native FORTE agent type is pending. More: `docs/AI_AGENT_V190.md`.

---

# FORTRESS v1.6 release-specific warning

**NO-GO for public mainnet and real assets.** v5 only adds a future compact-proof signature preference, not an FN-DSA cryptographic implementation. Never accept FN-DSA signatures until finalized interoperable specs, audited signer/verifier, coordinated protocol activation, and full adversarial tests. FN-DSA-512 is not the replacement for ML-DSA-65 when level 3 is required. Current ML-DSA-65 signatures remain mandatory for FORTE v5 deploy/call. Invariant checks were updated to cover v4 and v5; this change alone is not a complete formal security proof.

See docs/FORTE_V160_COMPACT_PROOFS.md.

---

# FORTRESS v1.4.0 security notes

**NO-GO FOR REAL ASSETS AND PUBLIC MAINNET.** The new EVM interpreter is a restricted lab with explicitly non-Ethereum gas semantics. It is not part of BFT consensus. The Keccak/RLP code is unreviewed and should not be used to validate or admit financial transactions. Signed EIP-1559 envelopes are parsed for research but their signatures ARE NOT VERIFIED. RPC refuses asset writes and serves localhost only. Rust/revm spike source not locally built or audited. No full Ethereum compatibility claim is made.

See [docs/RELEASE_GATES_V140.md](docs/RELEASE_GATES_V140.md) for remaining blockers and validation requirements.

---

## v1.3.0 security boundary

All new local execution modes operate against **one shared BFT ledger**. There is **no independent multi-host shard consensus**. Receipt lab has no cryptographic consensus verification and must never process real funds. FORTE Borrow checks only lexical compiler scopes, not lifetime-safe first-class references; untrusted bytecode remains subject to the existing verifier. Generic type lab is not consensus enabled. Rust binary not built in this environment; differential verification is not complete. No external audit. Mainnet **NO-GO**.

---

## v1.2 UI security boundary

The control center is READ ONLY, binds to `127.0.0.1`, and never serves wallet, validator or TLS key files. Strict CSP and no remote script/style assets. Cached chain snapshots are accepted only after `verify_chain`; invalid data fails closed. API node-health observations do not constitute a BFT proof. Never expose localhost validator APIs or the UI via public port forwarding. Development keys remain plaintext on disk unless manually encrypted; the one-click launcher intentionally handles only local demo keys. Not approved for mainnet or real funds.

# Security policy — FORTRESS research release

**Not production-ready.** This version is a local-only development prototype. Do not use real funds, passwords from other services, or production secrets. Do not bind validator APIs beyond 127.0.0.1.

## Reporting

If you find a security flaw, avoid posting a working exploit or sensitive information publicly. Share a minimal reproduction privately with the project maintainer through a trusted channel they operate. This package does not specify a public security-contact address.

## Trust boundary

- Only the localhost coordinator has a recognized block-proposal authorization. This is a centralized devnet capability, not a Byzantine proposer rotation system.
- Keys are generated as plaintext local files unless manually encrypted with the wallet vault; a single compromised host may compromise the full committee.
- PQ signing uses the OpenSSL CLI with temporary files and is not hardened key custody.
- No third-party security audit, production BFT, light-client bridge, or formal proof is included.

See `docs/RELEASE_GATES_V070.md` for the complete NO-GO release criteria.

## v0.8 security notes

- **Not mainnet-ready:** experimental BFT round changes may deadlock; there is no external security audit.
- `--secure-transport` is TLS 1.3 on localhost with a classical, ephemeral dev CA and a local client certificate. No production peer authorization/PKI rotation, and **not post-quantum TLS**.
- `--encrypt-keys` protects the **disk representation** only; Python still holds key bytes in process memory when signing. No HSM or cloud KMS.
- FORTE `resource` fields are internal balances, not on-chain currency or asset ownership. Static verifier/VM checks are not a formal proof across all programs.
- See `docs/RELEASE_GATES_V080.md` before any further deployment.

## v0.9 safeguards / nonclaims

- The Rust prototype is **not compiled or independently tested in this packaging environment** because Rust tools are absent. It has no live-consensus integration. Do not equate the existence of Rust source with production-grade validation or accelerated consensus.
- `fortress.zk_pok` implements classical Schnorr discrete-log proof of knowledge **for an educational local demo only**. It is **not post-quantum**, does not hide transaction amounts, and is not verified on-chain. Do not treat it as a replacement for audited STARKs.
- The single-coordinator shard backend is not network-distributed sharding or atomic commit between separate consensus committees. Shard messages, cross-shard receipts, shard finality, and recovery from coordinator failure are unimplemented.
- `StateDB` only demonstrates local ACID writes with SQLite WAL. A crash-safe atomic block+state persistence protocol, recovery invariants, and consensus state-root equivalence are not yet integrated.
- No external chain light-client proofs, trusted finality checks, contract execution, NEAR Intent settlement, BTC SPV headers, Solana proofs or EVM bridge are implemented. Sending to any external chain deliberately fails closed.
- `prove_equivocation` validates evidence only. It is not a slashing implementation and does not repair incomplete BFT round-change/liveness rules.
- No HSM/KMS, formal verification of all FORTE programs, real public WAN benchmarks, professional security audit or production incident response. Do not expose validator RPC ports to the Internet.


## v1.0 FORTE v3 security notes

- The `take`/`put` ownership checker tracks **linear local resource tickets within one FORTE function**. It rejects leaks, copies, double consumption, and branching where a handle is consumed on only one path. It is **not** a universal on-chain token/NFT ownership model, or an asset mint/burn system. Each contract keeps its own resource totals; transferring assets across contracts is not implemented.
- `invoke "fort1...".method(named=args)` allows bounded **state-changing** calls to another FORTE contract with a literal address. Entire nested call graphs stage updates and commit on success only. The active call stack cannot be reentered, call depth is capped at four, and gas is shared across nested calls.
- Nested callees see the **calling contract** as `caller`, never the transaction origin. Do not rely on unverified dynamic ABIs; ABI mismatches revert. `view` functions cannot invoke state-changing methods.
- Parallel execution walks the statically declared invocation graph and serializes transactions touching a shared callee. If a callee cannot be resolved, it conservatively disables concurrency for the block. Do not assume that automatic scheduling makes arbitrary contract changes safe; new methods/opcodes require renewed conflict analysis.
- The Rust native FORTE VM is a **straight-line subset only** and is **not connected to blockchain consensus**. It cannot run the full Python FORTE program and has not been compiled locally.
- `forte_audit` does finite-state exploration and heuristic static checks. It is not a mathematical proof for unbounded inputs, not a third-party review, and does not cover adversarial network consensus.
- Chain ID is now `fortress-local-devnet-6` so v1.0 must initialize a fresh local network. Do not reuse old on-disk network state.
- **NOT PRODUCTION READY**: BFT liveness, multi-host WAN P2P, PQ deployment and HSM/KMS, full native VM migration, STARK/ZK, cross-chain bridges, external audits and public stress tests remain release blockers.

## v1.1.0 — Additional restrictions

- The experimental OpenSSL 3.5 `ctypes` ML-DSA-65 bridge is opt-in and unreviewed; native cryptographic agreement was tested against the OpenSSL command-line API, but no side-channel or memory safety audit exists. The default remains subprocess-based OpenSSL signing.
- The Rust FORTE runner is not yet compiled in this release environment and does not implement contract-to-contract `INVOKE`. `rust-verify` must reject unsupported bytecode instead of silently falling back. Do not expose it over an untrusted network.
- The bounded valid-signature cache is positive-only and optional performance infrastructure, not a substitute for domain separation, key verification or canonical messages.
- Formal Z3 results in `proofs/` are restricted arithmetic/linearity safety lemmas, not proof of the entire VM, consensus protocol or distributed network.
- The local 4-node TLS/BFT lab is not a production P2P network, and the measured test keys were not backed by HSM or encrypted at rest. Do not use real funds.
- Mainnet launch is **blocked**, even if all unit tests succeed; see `docs/RELEASE_GATES_V110.md` and the external audit request scope.

## FORTE v4 security-policy notes (v1.5)

- The new compiler directives `signatures auto` and `parallel auto` produce a consensus-hashed v4 manifest. Only the ML-DSA-65 signer is activated and checked for v4 deploy/call. FN-DSA is explicitly unavailable; no permissive fallback or alias is accepted. The signature router does not perform key migration.
- `FORTRESS_EXEC_BACKEND=smart` selects only a local performance backend. The account/contract scheduler preserves canonical transaction order and conflicts; it is not distributed sharding and never relaxes signature verification.
- Chain ID changed to `fortress-local-devnet-7` because this alters contract validation rules. Older devnet data must not be reused or overwritten.
- NOT production ready. There is no independent audit or production BFT, FN-DSA verifier, HSM management, or 10,000 TPS/WAN finality evidence. Never load real assets.

## v1.7.0 verified-execution research additions

The new `smart-verified` and `dual-verified` local modes compare the full post-block state against a separate canonical serial replay; mismatches reject the block candidate. This provides a diagnostic safety net but **not a proof** that the serial reference is bug-free, nor an audited distributed consensus implementation. An unavailable contract snapshot now forces conservative execution planning. The ML-DSA purpose verifier enforces a specific signer, purpose, domain, and exact payload; it is **not FN-DSA** and does not secure a production ZK proof system. Rust VM build, official FN-DSA finalization, mainnet-grade BFT, and external review remain release blockers.

## v1.8.0: explicit release blockers

- **Rust:** FORTE v4/v5 native parity source is prepared, but no local `rustc` / `cargo` was available. The changed native code has not been built; `INVOKE` remains unsupported by the native differential VM. All Rust consensus claims remain **unverified**.
- **EVM:** Additional bounded opcode coverage and EIP-1559 shape checks do **not** confer Ethereum transaction validity. `eth_sendRawTransaction` remains disabled. There is no upstream `revm` execution wired to consensus, no signer recovery, and no authenticated external bridges.
- **Cross-shard:** The SQLite escrow lab is single-coordinator and **not** a Byzantine fault-tolerant distributed protocol. A receipt hash is not a validator-signed finality proof.
- **Performance:** 30 transfers on one host are not a 60-second production benchmark, and Ed25519 is not a proxy for PQ throughput. The release gate under `docs/RELEASE_GATE_V180.json` reports **NO-GO**.
- The new code remains research software. External security audits and realistic WAN, independent shard and fork/reorg tests have not been performed.
