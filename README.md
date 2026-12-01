# FORTYX NETWORK

**Quantum-resistant, AI-native Layer 1 blockchain** — research devnet.

FORTYX is an independent Layer 1 with post-quantum security at its core:
native asset **FYX**, **ML-DSA-65** (FIPS 204) as the default signature
scheme, a live **zk-STARK shielded pool** on the devnet chain, the **FORTE**
contract language, EVM-compatible execution (Cancun, chain ID **913702**),
an AI-agent economy platform (FAP), and the FORTYX AI local inference serve.

> **Status: research devnet. MAINNET IS NO-GO.**
> Do **not** use real assets with anything in this repository or on the
> public devnet. No external security audit has been performed.
> Bridges, where present, target Solana **devnet** and Ethereum
> **Sepolia testnet** only.

## Official site

- Dashboard: https://fortyx-dashboard.zerolayer-tools-01.workers.dev
- Explorer: https://fortyx-explorer.zerolayer-tools-01.workers.dev

## Community

- Discord (FORTYX official server): https://discord.gg/gVXJcrQcP

## Downloads

- Full release package (this tree as a single zip, v1.9, 863,567,670 bytes,
  SHA-256 `a2c45c41ace57aaf61dd4139c96c323fab421305b395921258780a86760f1fc5`):
  https://fortyx-dashboard.zerolayer-tools-01.workers.dev/downloads/FORTYX-NETWORK-v1.9-20261201.zip
- Full-node package (v0.1.1, 10,822,692 bytes,
  SHA-256 `fb95d673d3ca7606c0e3dc98c7bc0a47ffa74597c0a726208325e78c2a3e2c9d`):
  https://fortyx-dashboard.zerolayer-tools-01.workers.dev/downloads/fortyx-fullnode-v0.1.1-linux-x86_64.tar.gz
- Full-node install guide (Japanese):
  https://fortyx-dashboard.zerolayer-tools-01.workers.dev/downloads/FULLNODE_INSTALL_GUIDE_JA.md

The full-node package is **unsigned** — always verify the SHA-256 above
before use. There is currently no public sync relay; node operators supply
their own sync source (see the install guide).

## About this repository

This repository is a **curated subset** of the FORTYX NETWORK **v1.9
release package**: the production code (what actually runs on the devnet)
and its test suites, selected from the release zip above. Differences from
the zip:

- this README header and `README.ja.md` were added for GitHub readers;
- the two AI model files larger than GitHub's 100 MB per-file limit
  (`ai/app/models/qwen3-0.6b-q4_k_m.gguf` and
  `ai/app/merged/merged_q4_k_m.gguf`) are not tracked in git — obtain them
  from the release zip or the GitHub Release assets and place them at the
  same paths;
- a `.gitignore` records that exclusion;
- duplicate copies of the chain source, superseded lineage trees, dated
  snapshots, lab-only spikes and run artifacts that the zip carries were
  left out (the complete tree remains available in the release zip);
- cross-tree Cargo path dependencies were repointed to the single
  canonical chain source in `chain/rust/` (the production lineage), so
  every crate in this repository builds from this tree alone.

`SOURCE_MANIFEST_SHA256.json` and `scripts/verify_source_manifest.py`
describe and verify the **release zip**; run against this repository they
will (by design) report the curated-out files as missing.

## License

MIT License — see [`app/LICENSE`](app/LICENSE)
(Copyright (c) 2026 FORTRESS prototype contributors).

## 日本語

日本語の案内は [README.ja.md](README.ja.md) にあります。

---

*The original v1.9 package README follows below.*

# FORTYX NETWORK v1.9 — Full Release Package

Quantum-resistant, AI-native Layer 1 (research devnet). Native asset **FYX**,
default signature **ML-DSA-65**, contract language **FORTE**, EVM-compatible
execution (Cancun), an AI-agent economy platform (FAP), the FORTYX AI local
inference serve, and bridges to Solana (devnet) and Ethereum Sepolia (testnet).

**MAINNET IS NO-GO.** Everything in this package is research / devnet /
testnet only. No real assets are involved anywhere.

All services ship as prebuilt Linux x86_64 binaries in `bin/` — no build is
required to run. Full sources are included alongside (see "Layout") so every
binary can be rebuilt from the tree.

---

## Quickstart (local 4-node testnet + services)

Prerequisites: Linux x86_64, ~4 GB free RAM. Python 3 with the packages
`cryptography`, `dilithium-py` and `pqcrypto` is required **once**, to create
the network home (the Rust node binary cannot generate ML-DSA-65 wallets, so
genesis/home creation is done by the Python tooling in `app/`; an OpenSSL
≥ 3.5 system can substitute for the pip PQ packages). Optional: Node.js + pm2
for the service layout in `ecosystem.config.template.js`.

```bash
# 1. Verify the package integrity
python3 scripts/verify_source_manifest.py

# 2. Create a fresh 4-validator network home (generates NEW keys — see "Keys").
#    The dashboard requires the FYX / bft-lab / mTLS profile below.
cd app
python3 -m fortress.network --home ../home init \
  --algorithm ML-DSA-65 --nodes 4 --consensus bft-lab \
  --native-symbol FYX --genesis-supply 500000000 --secure-transport
cd ..

# 2b. Switch the genesis to the EVM profile (slim-v2 + evm-cancun-v1),
#     keeping the same faucet and validator set (needed for the EVM RPC).
#     make_genesis is deterministic: same inputs -> same genesis hash.
python3 - <<'EOF'
import json, glob, sys
sys.path.insert(0, "app")
from pathlib import Path
from fortress.core import make_genesis
g = json.loads(Path("home/node0/chain.json").read_text())
new = make_genesis(g["origin"]["initial_address"],
                    g["genesis"]["validator_set"], g["total_supply"],
                    native_symbol="FYX", tx_format="slim-v2",
                    evm_mode="evm-cancun-v1")
new["origin"] = g["origin"]
for d in glob.glob("home/node*/"):
    Path(d, "chain.json").write_text(json.dumps(new, indent=1))
# network.json pins the trusted genesis hash — repoint it at the new genesis
net = json.loads(Path("home/network.json").read_text())
net["genesis_hash"] = new["genesis"]["hash"]
net["tx_format"] = new["genesis"]["tx_format"]
Path("home/network.json").write_text(json.dumps(net, indent=1))
print("evm genesis:", new["genesis"]["hash"])
EOF

# 3. Start the four validators (ports 18711-18714)
for i in 0 1 2 3; do
  FORTYX_P2P_DANDELION=on bin/fortress-node serve --home ./home --node $i &
done

# 4. EVM RPC (loopback only by design; chain id 913702 / 0xdf126)
bin/fortress-evm-rpc serve --home ./home --port 18745 &

# 5. Dashboard + Explorer backends (serve the UI in app/fortress/ui)
bin/fortress-dashboard --home ./home --port 8765 \
  --enable-devnet-services --enable-faucet &
bin/fortress-explorer  --home ./home --port 8770 --ui-dir app/fortress/ui &

# 6. Public filter proxy (loopback upstreams 8765/8770 -> 8781/8782).
#    The proxy's default explorer target is the production host's Tailscale
#    address — override it for a local deployment:
FYX_PROXY_EXPL_TARGET=127.0.0.1:8770 bin/fortyx-public-proxy &

# 7. Send a test transaction (on a slim-v2/EVM genesis use the Python
#    tooling or the dashboard submit path — see "Known constraints"):
cd app && python3 -m fortress.network --home ../home send \
  --from-wallet faucet --to <recipient-address> --amount 100 && cd ..

# 8. FORTYX AI serve (local inference + RAG + deterministic abstention)
cd ai/app
../../bin/fortyx-ai-app serve --port 11434 \
  --model merged/merged_q4_k_m.gguf --mem-limit-mb 4096 \
  --rag-index eval/rag_chunks_unified.json --abstain-preset recommended
```

Open the dashboard at http://127.0.0.1:8765 and the explorer at
http://127.0.0.1:8770 (direct) or via the proxy at :8781 / :8782.

To run everything under pm2 instead, copy `ecosystem.config.template.js` to
`ecosystem.config.js`, adjust the absolute paths, and `pm2 start` it.

## Ports

| Port  | Service                              | Exposure  |
|-------|--------------------------------------|-----------|
| 18711-18714 | Validator nodes (BFT / P2P)    | loopback* |
| 18745 | EVM RPC                              | loopback  |
| 8765  | Dashboard backend                    | loopback  |
| 8770  | Explorer backend                     | loopback  |
| 8781  | Public proxy -> dashboard            | operator's choice |
| 8782  | Public proxy -> explorer             | operator's choice |
| 11434 | FORTYX AI serve                      | loopback  |
| 18777 | Bridge relay                         | loopback  |
| 18778 | Bridge attester                      | loopback  |
| 8910  | FAP agent daemon (example)           | loopback  |

*Node P2P binds depend on transport configuration; the production deployment
keeps node ports loopback-only and publishes only the proxy through a
Cloudflare Tunnel (see `app/PUBLICATION_OPERATIONS.md` in the project docs —
the tunnel itself is **not** configured by this package; see "Keys & secrets"
for what you must supply).

## Layout

| Path | Contents |
|------|----------|
| `bin/` | Prebuilt binaries (see table below) |
| `chain/rust/` | Chain source: fortress-core / -exec / -evm / -evm-revm / -node / -p2p / -pq-proto / -stark (+ vendored libp2p-quic) |
| `app/` | Production app tree: Python reference implementation (`fortress/`), the web UI (`fortress/ui`, incl. explorer), Solana & NEAR bridge programs, docs, start scripts |
| `services/rust-port/` | Rust service sources: UI backends (workspace root crate), `proxy/`, `sampler/`, `bridge-tools/`, `bridge-relay/` (path dependencies point at `chain/rust/`) |
| `fap/` | FAP (Fortress Agent Platform) Phases 1–5: `fap-agentd`, `fapctl`, Rust SDK (`sdk/`), E2E suite (`e2e/`), Phase 6 design |
| `ai/app/` | FORTYX AI App track: serve + training (Candle / Qwen3-0.6B + LoRA). Serve model (merged Q4 GGUF) included in `merged/` |
| `ai/core/` | FORTYX AI Core track: fully original ~10M-param LLM, own BPE + Transformer, pure-Rust training runtime (research) |
| `bridge/sepolia/` | Ethereum Sepolia bridge: gateway contract, coordinator, design + completion report |
| `guardian/` | FORTYX Guardian Discord bot (Rust / Serenity) |
| `forte/compiler/` | FORTE compiler — Rust canonical implementation (P3) + differential harness |
| `forte/corpus/`, `forte/conformance/` | FORTE corpus and conformance suites |
| `tools/stability/` | Chain stability sampler docs + Python reference sampler |
| `scripts/` | `verify_source_manifest.py` |
| `ecosystem.config.template.js` | pm2 layout template (placeholders — edit paths) |

### Binaries in `bin/`

| Binary | Role |
|--------|------|
| `fortress-node` | Validator / full node (`init`, `serve`, `send`, …) |
| `fortress-evm-rpc` | EVM JSON-RPC (127.0.0.1:18745) |
| `fortress-core-cli` | Chain state / wallet CLI |
| `fortress-dashboard` | Dashboard backend (:8765) |
| `fortress-explorer` | Explorer backend (:8770) |
| `fortyx-public-proxy` | Public filter proxy (:8781/:8782) |
| `fortyx-ai-app` | FORTYX AI (`serve`, train, eval subcommands) |
| `fap-agentd` / `fapctl` | FAP agent daemon / control CLI |
| `solana-bridge` | Solana bridge CLI (coordinator operations) |
| `bridge-watch` | External bridge observation watcher |
| `bridge-relay` | Solana bridge relay service (:18777) |
| `bridge-attester` | Validator attestation service (:18778, loopback) |
| `fortyx-stability-sampler` | Stability sampler |
| `forte-compiler` | FORTE Rust compiler |
| `fortyx-guardian` | Discord Guardian bot |

## Keys & secrets — NOT included, you must create them

This package deliberately contains **no private keys, tokens, or live
configuration**. Excluded items (see RELEASE_NOTES.md for the full list):

- Validator keys — generated when you create the home with the Python
  tooling (quickstart step 2). The bridge attester set is *defined* as the
  genesis validator set, so a fresh home is all the attester needs (it
  self-verifies against genesis at startup and refuses to run on mismatch).
  Note: the attester/relay binaries pin the production network's genesis
  hash (`f3ff0538…`) in their attestation messages — for a different
  network, rebuild `services/rust-port/bridge-relay` with your genesis.
- Bridge service keys (Solana attester set 3-of-4, relay wallet, Sepolia
  deployer key) — generate with the bridge CLIs; procedures are described in
  `services/rust-port/BRIDGE_SOLANA_PUBLIC_REPORT.md` and
  `bridge/sepolia/SEPOLIA_BRIDGE_REPORT.md`. Store them `0600`, never in git.
- Faucet wallet — created by the home init as `home/wallets/faucet.json`.
- Discord bot token — copy `guardian/.env.example` to `guardian/.env` and
  fill in your own bot token. Without it the bot reports the missing
  configuration and exits (by design).
- Cloudflare Tunnel token — publication via Cloudflare Workers + Tunnel is
  operated from your own Cloudflare account; no tunnel credentials or
  cloudflared configuration are included.
- TLS CA private key for node transport — exists only in memory by design in
  the production deployment and cannot be backed up; `init --secure-transport`
  generates a fresh transport PKI for a new network.

## Component notes

- **Solana bridge** — live on the production devnet path: persistent 3-of-4
  attester set, public round trip completed through the public proxy
  (lock → mint → burn → release, double-mint resubmission rejected on-chain).
  Per-transaction cap 100 FYX, daily cap 500 FYX; emergency stop =
  create a `STOP` file in the bridge service directory.
- **Sepolia bridge** — round trip **completed** on Sepolia testnet + the
  isolated lab chain: gateway `0x22444f69e33336a0a08124a0cfcc0076005cf083`,
  lock 0.01 ETH → finalized observation → wETH mint on the lab chain → burn →
  release in full; replaying the same release reverts on-chain. Unit tests
  3/3, mock E2E 5/5. Not yet wired to the resident chain or the public UI
  (open decision points are listed in the report).
- **NEAR bridge** — contract + coordinator exist (`app/near/`), live round
  trip not done; treat as design/code only.
- **FAP** — run the daemon with
  `bin/fap-agentd --data-dir ./fap-data --port 8910`, control it with
  `bin/fapctl`. LLM access modes: BYOK / operator-capped / local. The mock-LLM
  E2E in `fap/e2e/` runs with no API key and no cost.
- **FORTE** — the Rust compiler in `forte/compiler/` is the canonical
  implementation (P3 switch). The differential harness in
  `forte/compiler/harness/` re-checks the corpus against the reference.
- **Guardian** — needs a Discord bot token (above). Server construction
  tooling and locales are included under `guardian/`.

## Known constraints (verified in the release boot test — see RELEASE_NOTES.md)

- Home creation is Python-tooling only: the Rust `fortress-node init` cannot
  generate ML-DSA-65 wallets. The dashboard additionally requires the home
  profile created in quickstart step 2 (native symbol FYX, consensus
  `bft-lab`, mTLS transport, 500,000,000 supply).
- On a slim-v2 / EVM genesis, `fortress-node send` currently fails with
  "invalid signature"; use the Python tooling (`fortress.network send`) or
  the dashboard submit path. (On a v1 genesis the Rust send works.)
- The public proxy's default explorer upstream is the production host's
  Tailscale address (`100.125.204.125:8770`); set `FYX_PROXY_EXPL_TARGET`
  for any other deployment (quickstart step 6).
- The stability sampler's target endpoints are compiled in for the
  production network; rebuild `services/rust-port/sampler` to sample a
  different network.
- Bridge relay startup needs, under `BRIDGE_DIR`: `keys/relay-wallet.json`
  (create with `bridge-relay init-wallet`), `keys/payer.json` and
  `keys/attester0..3.json` (Solana keypair JSON; create fresh ones with
  `solana-bridge gen-keypair`). The production attester set and keys are
  secrets and are not in this package.
- FORTYX AI answer quality is the documented M3-2 level: grounded answers
  when retrieval is strong, deterministic abstention for low-evidence
  queries in the gated configurations; see `ai/app/` reports.

## Building from source

Rust 1.94+ (workspace `rust-version`). Each crate builds independently, e.g.:

```bash
cd chain/rust/fortress-node && cargo build --release   # fortress-node, fortress-evm-rpc
cd services/rust-port && cargo build --release         # dashboard, explorer
cd services/rust-port/proxy && cargo build --release   # public proxy
cd fap && cargo build --release                        # fap-agentd, fapctl
```

Vendored crates for the chain workspace are under `chain/rust/vendor/`.
Network access to crates.io is needed for the non-vendored dependencies.
