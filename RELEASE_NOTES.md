# FORTYX NETWORK v1.9 — Release Notes

- Release: FORTYX NETWORK v1.9, packaged 2026-12-01
- Version: v1.9
- Status: research devnet. **MAINNET NO-GO.** No real assets anywhere in this
  package (Solana = devnet, Ethereum = Sepolia testnet).


## Changes since v1.8 (2026-11-30 → 2026-12-01)

- **zk-STARK state proofs live on the resident chain** — the chain source
  and binaries are now the current production lineage
  (`zk-stage4/rust-act`): STARKX activation height 100, TPS Phase 1
  signature-verification caches (decoded-key cache + O(1) LRU result
  cache) merged in. `bin/fortress-node` sha256 `36f57835…` is
  byte-identical to the production validator binary;
  `fortress-evm-rpc` (`631aeceb…`) and `fortress-core-cli` (`870bfa6d…`)
  likewise.
- **Dashboard backend rebuilt on the current core** (`205ecff4…`) — the
  v1.8 dashboard binary could not replay the chain past the STARKX
  activation height; this build can. Source updated in
  `services/rust-port/src/bin/fortress-dashboard.rs`.
- **EVM faucet amount raised to 100,000 units** per claim (one claim now
  covers an EVM transfer fee of 42,000 units with a usable remainder;
  the native drip amount is unchanged).
- **Public proxy updated** (`73305e48…`, visitor-statistics build);
  source updated in `services/rust-port/proxy/src/main.rs`.
- **Web UI refreshed to the production UI of 2026-12-01** — wallet UX
  redesign and the 2026-12-01 UI audit fixes (31 items) included
  (`app/fortress/ui/`).
- Unchanged from v1.8 (verified byte-identical to production):
  `fortress-explorer`, `bridge-attester`, `bridge-relay`,
  `fortyx-guardian`, `fortyx-ai-app`.

## What is included

- **Chain** — Rust validator/full node (`fortress-node`), EVM RPC
  (`fortress-evm-rpc`, Cancun, chain id 913702), core CLI, full source
  (`chain/rust/`), ML-DSA-65 default signatures, Dandelion++ propagation,
  single-round BFT over mTLS transport.
- **Web services** — Rust dashboard backend, Rust explorer backend, Rust
  public filter proxy (prebuilt binaries are byte-identical to the ones
  running in production as of 2026-12-01), plus the production web UI
  (`app/fortress/ui/`) including the live bridge panel.
- **FAP** — Phases 1–5 implementation (`fap-agentd`, `fapctl`), Rust SDK,
  mock-LLM E2E suite, Phase 6 design document.
- **FORTYX AI** — App track serve with M3-2 deterministic abstention
  integrated (the exact binary running as the production trial serve,
  sha256 prefix `5a652c1a`), merged Q4 GGUF serve model, RAG index; Core
  track (original ~10M-param LLM training runtime) as research source.
- **Bridges**
  - Solana (devnet): tools (`solana-bridge`, `bridge-watch`), attester and
    relay services, public-path configuration. Production status: public
    round trip completed 2026-11-30 (see
    `services/rust-port/BRIDGE_SOLANA_PUBLIC_REPORT.md`).
  - Ethereum Sepolia: **round trip completed** — gateway
    `0x22444f69e33336a0a08124a0cfcc0076005cf083`; lock 0.01 ETH → finalized
    observation → wETH minted on the isolated lab chain → burn → release in
    full; replaying the same release reverts on-chain (replay protection
    proven). Unit tests 3/3, mock E2E 5/5. See `bridge/sepolia/DESIGN.md`
    and `bridge/sepolia/SEPOLIA_BRIDGE_REPORT.md`. Position: verified
    against the isolated lab chain; connection to the resident chain and
    to the public UI is **not** done yet (open decision points in the
    report).
  - NEAR: contract + coordinator source only; no live round trip.
- **FORTYX Guardian** — Discord bot (Rust), locales (ja/en/zh/ko), server
  construction tooling. Requires your own bot token (not included).
- **FORTE** — Rust canonical compiler + corpus + conformance suites +
  differential harness.
- **Tools** — stability sampler (Rust binary + Python reference + method
  notes).

## Excluded from this package (by design)

Secrets — none of these are in the zip; create your own (see README
"Keys & secrets"):

- Validator private keys (production node homes) — regenerate by creating
  a fresh home with the Python tooling (README quickstart step 2)
- Solana bridge attester keys (production 3-of-4 set) and relay wallet
- Sepolia deployer key (`bridge-eth-sepolia/.keys/` was excluded)
- Faucet wallet private key of the production network
- Discord bot token
- Cloudflare Tunnel token / credentials, Workers deployment config
- Production chain state / node home data, bridge service state and audit
  logs

Large reproducible artifacts — excluded to keep the package manageable;
regenerate or re-derive as noted:

- AI base/merged weights other than the serve GGUF: base
  `models/model.safetensors` (Qwen3-0.6B, re-downloadable from the model
  publisher under its license), `merged/model.safetensors`,
  `merged/merged_bf16.gguf`, the `merged_mix/` variant, LoRA grid-search
  adapter weights (`adapters/*.safetensors`; the production adapter is
  already merged into the included GGUF)
- FORTYX AI Core training checkpoints (`ai/core/runs/`)
- All `target/` build caches and `node_modules`
- Production binaries' `.bak` predecessors on the VPS

## Known constraints

- The bridge attester set **is** the genesis validator set (ML-DSA-65,
  quorum 2n/3+1). There is no on-chain rotation path: rotating validator
  keys requires a re-genesis.
- ECDSA-account intents are rejected by the bridge attester (it verifies
  ML-DSA intents only); the UI explains this.
- Bridge public caps: 100 FYX per transaction, 500 FYX per day (UTC),
  enforced independently by the attester, the relay, and the UI.
- The node transport CA private key exists only in memory by design in the
  production deployment and cannot be backed up.
- EIP-7610 remains a known EVM non-conformance (no reachable path on the
  resident chain); see project doc `EVM_KNOWN_NONCONFORMANCE.md` (not
  shipped; recorded in the release report).
- EVM RPC publication (owner-approved 2026-11-30 09:52 JST, completed
  the same day) **is included** in this package: the proxy and dashboard
  binaries are the post-publication production builds (proxy sha256
  `6d483b3b…`, dashboard sha256 `f33ceb0d…`), the proxy source contains
  the `POST /api/evm/rpc` route (28-method allowlist, only
  `eth_sendRawTransaction` writable, existing proxy defenses unchanged),
  and the dashboard UI files include the CONNECT network-add enablement
  and the connected-wallet (EVM) faucet claim block. See the project
  report `EVM_RPC_PUBLICATION_REPORT.md` for the public-path proof. The
  public endpoint is
  `POST https://fortyx-dashboard.zerolayer-tools-01.workers.dev/api/evm/rpc`.
- Home creation is Python-tooling only (the Rust node binary cannot
  generate ML-DSA-65 wallets), and the dashboard requires the FYX /
  `bft-lab` / mTLS home profile from the README quickstart.
- On a slim-v2 / EVM genesis, `fortress-node send` fails with "invalid
  signature" — use the Python tooling or the dashboard submit path.
- The public proxy's compiled-in explorer upstream default is the
  production host's Tailscale address; set `FYX_PROXY_EXPL_TARGET` for
  other deployments. The stability sampler's endpoints are likewise
  compiled in for the production network.
- The bridge attester/relay pin the production genesis hash
  (`f3ff0538…`) in attestation messages; a different network needs a
  rebuild of `services/rust-port/bridge-relay`.

## Boot verification

Verification was performed by extracting this exact zip into a fresh
directory, running the bundled `scripts/verify_source_manifest.py`
(manifest: all files verified, 0 unlisted extras), and booting the
packaged binaries with freshly generated keys. Results per component:

- **Chain (v1 genesis)** — Python init (ML-DSA-65, 4 nodes) + 4 Rust
  nodes + Rust `send`: height advanced, quorum 4/4, identical hashes. OK.
- **Chain (production profile + EVM genesis)** — home created with the
  README procedure (FYX / bft-lab / mTLS / 500M, then the deterministic
  slim-v2 + evm-cancun-v1 genesis re-derivation): 4 nodes agreed, Python
  `send` committed (height 1). OK.
- **EVM RPC** — `eth_chainId` = `0xdf126` (913702), `eth_blockNumber`
  tracked the chain. OK.
- **Dashboard** — `/` 200 (full UI), `/api/status` reports the FYX /
  slim-v2 profile. OK. **Explorer** — `/` 200, `/api/blocks` returned the
  committed block. OK (note: `--ui-dir` must be `app/fortress/ui`).
- **Public proxy** — dashboard route 200 on :8781, explorer route 200 on
  :8782 (with `FYX_PROXY_EXPL_TARGET=127.0.0.1:8770`), non-allowlisted
  path rejected 403. On the final package the post-publication build was
  re-verified end to end: `POST /api/evm/rpc` with the Worker client-IP
  header returned `eth_chainId` `0xdf126`, without the header it failed
  closed (400), and a non-allowlisted method (`eth_sendTransaction`) was
  rejected 403. OK.
- **FORTYX AI serve** — boots with the production command line; `/api/tags`
  and `/api/version` respond; the QA pipeline is live (`rag_hits`,
  `gate_features`, generation). Answer quality is the documented M3-2
  level. OK.
- **FAP** — `fap-agentd` starts on a fresh data dir; `fapctl status`
  returns the Phase 5 service state (read-only mode, mock provider). OK.
- **Bridge attester** — starts against the fresh home; startup self-check
  passed ("4 genesis validators verified"), `/health` ok. **Bridge
  relay** — after `init-wallet` and fresh test keypairs (`keys/payer.json`,
  `keys/attester0..3.json`), starts, serves `/status`, and polls. OK.
- **Guardian** — without a Discord token it reports the missing
  configuration (`DISCORD_TOKEN is not set`) and exits, by design. OK.
- **Stability sampler** — runs and produces a valid sample line (against
  its compiled-in production endpoints). OK.
- **FORTE compiler** — `tokens` / `compile` / `verify` exercised on the
  bundled corpus (compile emits bytecode + code hash; verify returns
  `{"ok": true}`). OK.
- **FORTYX AI Core** — source builds from the package; `cargo test -p
  fai-tokenizer` 5/5 passed. (Research track; full training is
  operator-run.)
- **Solana bridge CLI** — binary executes; subcommands listed. (Live
  devnet operation is documented in the bridge reports; not re-run from
  the sandbox for this package.)
