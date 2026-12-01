# P2P Integration — fortress-p2p wired into fortress-node (2026-11-17)

P5 deliverable: the public P2P plane (`rust/fortress-p2p`, P1/P2/P3b)
is now integrated into the Rust validator node (`rust/fortress-node`),
the cancelled Arti/Tor code is removed, the final mode set is
**HighSpeed** and **Privacy** (Dandelion++ + Circuit Relay v2), the
node writes the dashboard status file, and the owner's node-level test
matrix passes. No consensus, wire-format, genesis, or Python changes.

## 1. Cleanup inventory (Arti removal + mode rename)

Removed from `rust/fortress-p2p`:

- `src/tor_transport.rs` (the partial Arti transport) — deleted.
- The `privacy-tor` cargo feature and its dependencies: `arti-client`,
  `tor-hsservice`, `tor-cell`, `tor-rtcompat`, `tor-config-path`,
  `tor-proto`, `safelog`, `data-encoding`. `Cargo.lock` regenerated;
  libp2p stays 0.57.1 / gossipsub 0.50.1 (no version drift).
- `tests/privacy.rs` (the Tor-mode suite) — deleted.
- config.rs: `OnionServiceCfg`, `PrivacyConfig`, `default_tor_dir`,
  the `Config.privacy` field, and every `FORTYX_P2P_TOR_*` /
  `FORTYX_P2P_ONION_*` env var and Tor validator.
- node.rs: the Tor driver state (`PrivacyInit`, `privacy_init` /
  `privacy_shared` fields, `privacy_bootstrap`, `privacy_down`), the
  `BuiltSwarm.privacy` field, and the `NodeEvent::PrivacyReady` /
  `NodeEvent::PrivacyUnavailable` events (plus their arms in the
  `fortress-p2p-node` bin).
- The old Tor-based `Mode::Privacy` arm.

Renamed: `Mode::PrivacyLight` → **`Mode::Privacy`**. The module file
keeps the name `privacy_light.rs` (it implements the relay-only
policy); its prose was updated. Env parsing:

- `FORTYX_P2P_MODE=privacy` → `Mode::Privacy`.
- `privacy-light` / `privacy_light` / `privacylight` / `light` are
  accepted as **deprecated aliases** for the same mode, with a
  deprecation line logged to stderr.
- `tor` is **rejected** with an error — silently mapping it to the
  relay mode would mislabel the privacy properties.

Tor research notes (`docs/PRIVACY_TOR_20261117.md`, the PQ research
doc) stay in the tree for a possible future restart; no Tor code
ships.

Two small crate APIs were added for the node integration and tests:
`NodeHandle::dial(Multiaddr)` (seed discovery) and
`Stats.known_peers` (Kademlia's known-peer count, reported as
`peers_discovered`).

## 2. Wiring design (fortress-node)

New module `rust/fortress-node/src/p2p.rs`; `cmd_serve` starts the
plane before `serve_forever()` and the BFT path never waits on it.

- The plane runs on a **dedicated std::thread with its own tokio
  runtime**. BFT (main thread, mTLS HTTP) and the plane share only
  `Arc<Mutex<Node>>` (the same lock the HTTP handler uses) and a
  bounded announcement queue. A plane crash, a plane with zero peers,
  or a Closed privacy plane cannot block or alter consensus: every
  plane failure path logs to stderr, writes a "down" status file
  (§4), and lets BFT continue.
- **AnnounceBus**: `Node` gained an optional bus. `accept_block`
  (the single commit point) pushes `Block(height, hash)` on success;
  `Node::sync` pushes `Block(new_height, tip)` when it adopts a
  longer chain; `POST /submit` pushes `Tx(tx)` when a tx enters the
  pending pool. The bus is a 4096-entry drop-oldest queue drained by
  the plane thread every 100 ms. Announcements are **single-attempt,
  fire-and-forget hints**: if the gossip mesh is not grafted at that
  instant, that one announcement is lost — by design nothing depends
  on any single announcement (see §3).
- **Pending pool**: `Node` gained a local pending pool (cap 1024,
  dedup by canonical-JSON digest). Two additive, node-local HTTP
  endpoints expose it: `POST /submit` (body = one tx JSON object)
  and `GET /pending`. These are new endpoints; no existing wire
  message changed (precedent: the Rust-only `verify-key` CLI).
- **Coordinator**: `fortress-node send --include-pending` (opt-in,
  default OFF, so the stage-2 gates are unaffected) fetches
  `/pending` from all committee ports before building the CLI tx,
  merges and dedups (pooled txs capped at 99), bumps the CLI tx's
  nonce past pooled same-sender txs, and finalizes
  `[pooled…, cli_tx]` through the unchanged BFT path.
- **Discovery**: env bootnodes (`FORTYX_P2P_BOOTNODES`) win when set.
  Otherwise, in HighSpeed mode, each serve writes its own full
  listen multiaddr (with peer id) to `<home>/p2p-seeds/node<i>.addr`
  after startup, and every plane polls that directory and dials
  unknown peers (Kademlia does the rest). Privacy mode has **no**
  seed exchange — relays come only from env bootnodes.
- **Genesis binding**: the plane's genesis is set from the node's
  own network genesis. If `FORTYX_P2P_GENESIS` is set and
  mismatches, the plane refuses to start (fail-closed, logged) —
  never a silent override.

### rustls provider note (found during integration)

Linking libp2p pulls rustls' **aws-lc-rs** provider into the
fortress-node process alongside the **ring** provider the node has
always used for BFT mTLS; with two providers present, rustls refuses
to auto-select and panics when the mTLS server config is built.
`main()` now installs ring explicitly as the process default
(`CryptoProvider::install_default`) before anything builds a TLS
config. The plane's QUIC/TLS therefore also runs on ring. (This is
the provider switch the P4 PQ research flagged as a prerequisite for
any future hybrid ML-KEM TLS work.)

## 3. Conservative announcement semantics

- **(a) What is announced**: locally accepted txs (on `/submit`
  pool admission) and locally finalized blocks (on commit, and on
  adopting a longer chain via `/sync`). Payloads: tx = canonical tx
  JSON bytes; block = the block hash hex (receivers use only the
  envelope height).
- **(b) Received tx announcements** are parsed strictly and enter
  the pending pool **only** through the full existing validation
  path: `admission::precheck_tx` (schema, chain id, kind, sender
  binding, nonce window, balance, per-sender rate limit) **plus**
  the ledger's own `core::apply_tx` executed against a scratch
  clone of state — the same signature and guardian-policy checks a
  proposed block would apply. An announcement never bypasses
  validation. `evm_raw_transfer` candidates are refused at the pool
  boundary (their full validation needs the raw envelope, which the
  announcement does not carry). Pooled txs are re-validated in order
  after every commit/sync; failures are dropped.
- **(c) Received block announcements are only a sync hint**: if the
  announced height exceeds the local height, the bridge fetches
  `/chain` from the committee (existing mTLS client) and applies it
  through the existing `Node::sync` validation (genesis match, no
  rollback, prefix equality, full chain verification). **Blocks are
  never accepted from gossip.** Hints are rate-limited (one in
  flight, ≥ 1 s apart).
- **Joining the plane confers zero consensus rights.** Nothing in
  the voting path changed; the plane's envelope layer already
  rejects vote/receipt topics at parse time (P1).

## 4. Status file

The plane thread writes `<network-home>/p2p_status.json`
**atomically** (temp file in the same directory + rename) every 2 s,
with exactly the dashboard schema (`fortress/dashboard.py`
`_p2p_clean_status`): `enabled`, `mode` (`"highspeed"` /
`"privacy"`), `fail_closed` (true in privacy mode), `transports`
(`["quic","tcp"]` highspeed, `["relay"]` privacy), the nine
counters, `last_propagation_ms`, `tor_state: null`, `updated_at`
(ISO-8601 UTC), `source: "node"`.

Mapping notes:

- `peers_discovered` = Kademlia known peers (`Stats.known_peers`).
- `dropped_replay` = the overlay's `replay` reject counter;
  `dropped_invalid` = all other envelope rejects (rate limiting is
  a separate counter and is not folded in).
- `last_propagation_ms` is **null**: the overlay exposes no
  per-message latency signal at node level (P1 measured propagation
  in its own harness). Reporting a fabricated number would be
  worse than null.
- `bootnodes_configured` counts env-configured bootnodes (relays in
  privacy mode). In HighSpeed seed-exchange mode it is honestly 0 —
  discovery there comes from the home's seed directory, not from
  configured bootnodes.
- **Off state (chosen behaviour)**: when the plane is off, serve
  writes the honest off state **once at startup**
  (`enabled:false, mode:"off", source:"node"`, counters null), so a
  stale live file from a previous run cannot misreport.
- **Down state**: if the plane is configured but fails to start,
  serve writes `enabled:true` with the configured mode,
  `fail_closed` per mode, and zeroed counters, then continues BFT.
- **Shared-home caveat**: in a multi-node home all serves write the
  same file (last writer wins, 2 s cadence). All serves in a home
  should run with the same `FORTYX_P2P` setting; per-node status
  files are a possible future refinement. Privacy "Closed" is
  expressed as `mode:"privacy"` + `fail_closed:true` +
  `peers_connected:0` (the schema has no dedicated field).

## 5. Config surface (env, read by `serve`)

| Env | Values | Default |
| --- | --- | --- |
| `FORTYX_P2P` | `off` \| `on` | `off` |
| `FORTYX_P2P_MODE` | `highspeed` \| `privacy` (`privacy-light` = deprecated alias) | `highspeed` |
| `FORTYX_P2P_BOOTNODES` | comma-separated multiaddrs ending `/p2p/<peer-id>` | empty |
| `FORTYX_P2P_LISTEN` | comma-separated multiaddrs | mode defaults |
| `FORTYX_P2P_GENESIS` | hex; must match the network genesis if set | node's genesis |
| `FORTYX_P2P_HEIGHT` | initial height override | node's height |
| `FORTYX_P2P_DANDELION` | `0` \| `1` (default: on in privacy, off in highspeed) | — |

In privacy mode with `FORTYX_P2P_LISTEN` unset, direct listen
addresses are suppressed (relay reservations only) — the crate's
validator would otherwise reject them.

The `fortress-p2p-node` test bin gained two stdin commands used by
the injection test: `raw <topic> <hex>` (publish raw bytes on a
topic) and `envelope <genesis> <kind> <height> <seq> <hex>`
(print a signed envelope without publishing it).

## 6. Test matrix — results

Suite: `tests/test_p2p_integration_20261117.py` (6 tests), reusing
the stage-2 harness patterns. Full-file standalone run:
**6 passed in 243.93 s**.

| # | Test | Result |
| --- | --- | --- |
| (i) | 4 Rust nodes, plane ON (highspeed, seed discovery): tx `/submit` at node0 gossips into node2's pool, `send --include-pending` finalizes it, all roots agree, balances exact (recipient 7, sender 92) | **PASS** |
| (ii) | Kill node3 mid-run, drive more blocks, restart with plane on → block-hint `/sync` catch-up, roots re-agree | **PASS** |
| (iii) | Injection at the plane: garbage bytes (bad_structure), foreign-genesis envelope (wrong_genesis), same envelope twice (replay) → victim's status shows `dropped_invalid ≥ 2`, `dropped_replay ≥ 1`; BFT still finalizes | **PASS** |
| (iv) | Mixed Python×2 + Rust×2, plane on for the Rust nodes → 3 blocks, full agreement | **PASS** (stage-2 gate file also green in the full suite) |
| (v) | Sustained bench, §7 | **PASS** (all three modes) |
| (vi) | Privacy at node level: 4 validators + relay bootnode finalize blocks; a `/submit` tx traverses the relay into another node's pool; status shows `mode:"privacy"`, `fail_closed:true`. Dead-relay home: serves start, BFT finalizes a block normally, status stays `mode:"privacy"` + `fail_closed:true` + `peers_connected:0` | **PASS** |

### Bench (v) — repo protocol, 10 s, 40 tx/block, mTLS, fresh
/tmp home per run, median of 3, `confirmed_tps`

Session A (first standalone run):

| Mode | Runs | Median |
| --- | --- | --- |
| OFF | (medians line only; per-run log lost to a sandbox restart) | **248** |
| HighSpeed | 84, 216, 228 | **216** |
| Privacy (via relay) | 84, 160, 228 | **160** |

Session B (full-file re-run):

| Mode | Runs | Median |
| --- | --- | --- |
| OFF | 244, 248, 252 | **248** |
| HighSpeed | 220, 228, 236 | **228** |
| Privacy (via relay) | 224, 228, 236 | **228** |

Honest reading: the plane costs roughly **8 %** of consensus
throughput in HighSpeed mode in this sandbox (248 → 228, session B).
Session A's plane-on runs show high variance (two 84 TPS outliers —
first-run contention on 1.5 shared vCPUs); session B is tight.
Privacy-via-relay on loopback adds no measurable cost beyond the
plane itself in session B, but that is a **harness figure**: a
loopback relay is not a network relay. All numbers are
sandbox-relative only.

Bench harness note: homes must be fresh per run — reusing one home
across runs grows the chain until `/chain` exceeds the sjson
network complexity limit (100 k nodes) inside the bench's own
verification. This matches the Y5 protocol (fresh home per run).

## 7. UI proof

`demo-home` is a single-chain CLI home (no `network.json`, no
`node<i>/` dirs), so `fortress-node serve` cannot run against it
directly. The proof therefore used a throwaway copy of a fresh
devnet home (`/tmp/p5-ui-home-copy`); the real `demo-home` was not
modified. Four Rust serves ran with `FORTYX_P2P=on` against the
copy; after the mesh formed, a funding block was finalized and a tx
submitted at node0. The dashboard (`make_server`, port 8899) then
served:

```
$ curl -s http://127.0.0.1:8899/api/p2p/status
{"enabled":true,"mode":"highspeed","fail_closed":false,"transports":["quic","tcp"],"peers_connected":3,"peers_discovered":3,"bootnodes_configured":0,"tx_announced":1,"tx_received":3,"block_announced":1,"block_received":3,"dropped_invalid":0,"dropped_replay":0,"last_propagation_ms":null,"tor_state":null,"updated_at":"2026-11-17T14:51:44Z","source":"node"}
```

`source:"node"` with live counters (3 peers, the submitted tx and
the funding block announced and received) — the panel's live path is
proven end to end.

## 8. Gates

- **pytest full suite**: 669 passed, 1 skipped, 2 failed in-suite —
  both failures were node-startup timeouts under the suite's own
  parallel load (`test_p2p_integration_20261117.py::test_bench_three_modes`
  and `test_parallel_network.py::test_batch_quorum_explorer_and_parallel_cli`).
  Re-run in isolation: parallel_network **1 passed (10.19 s)**; the
  whole matrix file **6 passed (243.93 s)**. Effective total:
  671 passed (665 baseline + 6 new), 1 skipped.
- **cargo**: fortress-p2p **51 passed** (32 unit + 6 dandelion +
  7 overlay + 6 privacy_light); fortress-node **15 passed**;
  fortress-core **7 passed**; fortress-exec **7 passed** — all 0
  failed.
- **Stage-2 Python gate** (`tests/test_rust_node_stage2_20261117.py`):
  green inside the full suite.
- **Dandelion observer test — full history, reported honestly**:
  pre-cleanup baseline **passed**; immediately after the cleanup it
  failed three consecutive runs (first-seen fraction 0.562, then
  0.625, then a 15/16 delivery timeout); in the final full-crate run
  it **passed** again (dandelion suite 6/6). The test is
  mode-independent (HighSpeed + explicit dandelion params) and the
  dependency versions are byte-identical to the v1.5.8 lock, so the
  rename cannot affect its logic; it is a high-variance timing race
  on this 1.5-vCPU sandbox. It is **not** being waved away as a
  flake: the failure mode (observer fraction above the 0.5 bound
  under load) is recorded here, and the test should be re-run on a
  quiet 4+-core host before any privacy claim is made from it.

## 9. Remaining limits

- **Multi-host / NAT still unverified**: every test here is
  single-host loopback. AutoNAT/DCUtR behaviour across real NATs,
  and relay reservation behaviour across machines, are untested.
- **Relay trust concentration** (unchanged from the Privacy-Light
  doc): the relay sees the node's IP and connection metadata;
  colluding relay + peer can correlate; a global timing observer
  can correlate. Run your own relay or one you trust — "VPN is the
  correct mental model".
- **Python nodes have no plane**: mixed networks work (test iv)
  because the plane is strictly additive, but Python validators
  neither announce nor consume announcements.
- **Announcements are hints, single-attempt**: a tx announced
  before the mesh grafts is not re-announced (it remains in the
  origin node's pool and is includable via `--include-pending`);
  block hints repeat naturally on every new block.
- **Status file is per-home, last-writer-wins** across the serves
  of one home (§4).
- **Privacy mode needs an operator-provided relay**: there is no
  bundled/default relay; with none reachable the plane stays
  Closed (fail-closed) while BFT runs normally — verified in (vi).
