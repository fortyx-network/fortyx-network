# FORTYX VPS bench — block-size scaling (2026-11-18)

Question (owner-approved experiment): does FORTYX TPS scale with block size?
Hypothesis under test: at the current 40 tx/block, per-block fixed costs
(ML-DSA proposal/vote signing and verification, BFT rounds) dominate, so
bigger blocks should amortize them and raise TPS substantially.

**Verdict: the hypothesis is refuted in its strong form.** TPS is nearly
flat from 40 → 70 tx/block (113.3 → 122.5, +8% for +75% block size), and
sizes above ~80 tx/block are not reachable at all: two hard protocol caps
and one sync-path cap intervene first (below). Block latency grows ~5.1 ms
per added tx, so TPS asymptotes at ≈197 even if the caps were lifted. The
wall is per-tx ML-DSA work replicated across stages, not per-block fixed
cost. Fixed (size-independent) cost is only ≈56 ms of the 259 ms block
latency at 40 tx/block (~22%).

Method: same protocol as `docs/VPS_BENCH_20261118.md` — repo sustained
bench (`fortress-node bench`, coordinator "rust (fortress-node)"),
full-Rust 4-node network, ML-DSA-65, `FORTYX_NODE_EXEC=sequential`, mTLS,
fresh isolated home per run under `/home/solbot/fortyx-bench/`, 10 s × 3
runs per size, median reported (the binary internally requests
seconds+2..3; `duration_requested_sec` is 12–13 for the 10 s runs, 63 for
the 60 s run — confirmed_tps is internally consistent, as in the previous
bench). Resident network untouched (post-check below). Raw JSONs:
`~/workspace/fortyx/work/vps-bench/bs*.json`; runner kept on the host at
`~/fortyx-bench/run2.sh` (results/logs also kept there).

## The caps — what actually sets the block size

Three separate limits, in the order they bind for ML-DSA-65 transfers
(one ML-DSA-65 transfer tx = **12,349 canonical bytes** — it carries the
1,952-byte public key and 3,309-byte signature, hex-encoded):

1. **Block bytes cap (consensus, binds first): 1,000,000 bytes** of
   canonical-encoded txs per block — `fortress/core.py:617`
   (`block bytes cap exceeded`), mirrored in
   `rust/fortress-core/src/core.rs` `proposal()`. 80 tx = 988,072 B (OK);
   81 tx = 1,000,423 B (over). **Effective ML-DSA block-size ceiling: 80
   tx/block.** Demonstrated empirically: the size-100 run died at its
   first proposal with `error: block bytes cap exceeded`
   (100 tx = 1,235,093 B).
2. **Block count cap (consensus): 100 tx/block** — `fortress/core.py:
   613-614` and `rust/fortress-core/src/core.rs` `proposal()`
   (`block transaction cap exceeded`); also enforced in the schedule
   route (`rust/fortress-node/src/exec.rs`) and `node.rs proposal_from`.
   Would bind for small (Ed25519) txs; unreachable for ML-DSA because
   cap 1 binds at 81.
3. **Verified-sync page cap (bench/reader path): `MAX_CHAIN_SYNC =
   8,000,000` bytes** — `fortress/network.py:42`, mirrored in
   `rust/fortress-node/src/node.rs` (`historical page exceeds bounded
   response`). The bench's end-of-run head verification re-syncs history
   in pages of 8 blocks; at 80 tx/block one block is ~1.06 MB stored, so
   an 8-block page is ~8.5 MB > 8 MB and verification aborts — the run
   produces no TPS JSON even though the network itself finalized the
   blocks (evidence below).

There is **no env/config knob** for any of these (the only size-related
knob, `FORTYX_ADMISSION_MAX_TX_BYTES` = 262,144, is per-tx admission).
The bench harness itself also rejects `txs_per_block` outside 1..100
(`rust/fortress-node/src/bench.rs:72`, `fortress/sustained_bench_v200.py:
32`). Per the task rules, no consensus code or resident configuration was
modified. Requested sizes 200 / 400 / 1000 are therefore **impossible to
measure** on this build; 100 is rejected by cap 1; 80 is consensus-legal
but not bench-verifiable because of cap 3; **70 is the largest size with
a protocol-compliant TPS figure**.

## Results — size × TPS (10 s × 3, median; full-Rust ML-DSA-65, sequential)

| tx/block | TPS runs | median TPS | p50 (ms) | failed | heads equal+verified |
|---|---|---|---|---|---|
| 40 (baseline, VPS_BENCH_20261118) | 113.3 / 113.3 / 113.8 | **113.3** | ~254–259 | 0 | yes |
| 50 | 111.5 / 111.5 / 103.8 | **111.5** | 331.6 / 331.1 / 353.3 | 0 | yes |
| 70 | 122.5 / 122.5 / 116.7 | **122.5** | 413.3 / 410.6 / 413.8 | 0 | yes |
| 80 | — (see below) | not measurable | — | — | blocks finalized, bench verification aborted (cap 3) |
| 100 | rejected: `block bytes cap exceeded` | — | — | — | — |
| 200 / 400 / 1000 | impossible under caps 1–2 | — | — | — | — |

Size-80 evidence (from the preserved bench homes' chain stores, read
before cleanup): each of the three homes contains 19–21 finalized blocks
(1 funding block of 80 tx + 18–20 timed blocks), 1,520–1,680 tx total,
and **all four nodes hold identical height and tip hash** within each
home — i.e. 80-tx blocks reached quorum and committed normally. What
failed was only the bench harness's final verified re-sync (cap 3), so no
honest confirmed-TPS number exists for 80 with the shipped harness.

### 60-second sustained run at the best measurable size (70 tx/block)

| run | TPS | p50 | p95 | blocks | failed | heads |
|---|---|---|---|---|---|---|
| bs70-60s (63 s window) | **103.3** | 525.9 ms | 660.8 ms | 93 | 0 | equal+verified |

For comparison, 40 tx/block sustained 60 s was 89.0 TPS. So at 60 s the
ranking holds (70 > 40 by +16%), and the same decay pattern appears
(122.5 → 103.3, −16%; at 40 it was 113.3 → 89.0, −21%): block latency
inflates as chain/state grows (`verified_peer_sync` per block roughly
doubles over the 60 s run, see below).

## Stage breakdown (coordinator stage totals ÷ measured blocks, ms/block)

| stage | 40 (10 s) | 50 (10 s) | 70 (10 s) | 70 (60 s) | marginal ms/tx (40→70) |
|---|---|---|---|---|---|
| proposal_and_auth | 112 | 148 | 188 | 223 | **+2.54** |
| leader_and_votes | 78 | 94 | 118 | 142 | **+1.35** |
| peer_validation_and_commit | 35 | 45 | 56 | 57 | +0.70 |
| verified_peer_sync | 24 | 29 | 34 | 69 | +0.33 |
| local_block_validation | 7 | 8 | 9 | 22 | +0.08 |
| pending_journal_write | 4 | 6 | 5 | 5 | +0.04 |
| **sum ≈ block latency** | **259** | **330** | **411** | **517** | **≈ +5.05 /tx** |

Plus, on the submission path, the coordinator's own ML-DSA signature
creation is serial per tx: `signature_creation_s_within_window` was
3.2–3.4 s per 10 s run and 14.06 s of the 63 s window at size 70 —
**2.13–2.30 ms per signature**, every run, every size.

## Plateau analysis — where the wall is

Fitting block latency L(N) ≈ 56 ms + 5.07 ms·N to the 10 s points
(259 / 330 / 411 ms at N = 40 / 50 / 70) gives TPS(N) = N / L(N) with an
asymptote of **≈197 TPS as N → ∞**. Even abolishing both consensus caps
would buy at most ~1.6× over the current 122.5 — block size is a nearly
exhausted lever.

The per-tx marginal cost (~5.1 ms) is the wall, and it is mostly ML-DSA
work plus per-tx byte pushing, replicated at every stage:

- `proposal_and_auth` grows +2.54 ms/tx: leader-side proposal build and
  per-tx signature verification (raw ML-DSA verify is ~0.5 ms; the rest
  is canonical serialization/hashing of 12.3 KB txs and state work).
- `leader_and_votes` grows +1.35 ms/tx **despite a fixed number of
  votes** — the block bytes themselves (~0.99 MB at 80 tx) are
  re-hashed/re-serialized through the vote rounds.
- Coordinator signature creation adds a further serial 2.1–2.3 ms/tx
  before a batch can even be proposed.
- `verified_peer_sync` is the fastest-growing stage over time (24 →
  69 ms/block between the 10 s and 60 s runs at comparable sizes): the
  chain/state-growth tax already identified in the previous bench.

**Quantified next levers** (in expected-value order): (1) parallel /
batch ML-DSA verification in proposal and peer validation — attacks the
+2.54 and part of the +0.70 ms/tx; (2) parallelize coordinator batch
signing — removes up to ~2.2 ms/tx of serial submission latency;
(3) stop re-serializing full blocks per vote round (vote on the block
digest only) — attacks +1.35 ms/tx; (4) the verified-sync/state-growth
work from the previous bench — attacks the 60 s decay. Raising the block
caps without (1)–(3) would yield ≤ ~170 TPS at 100 tx/block on this host
(L(100) ≈ 563 ms) and is not recommended as a standalone change.

## Storage growth (measured on the bench homes before cleanup)

Each bench home's chain store was measured on disk (sqlite KV store,
`chain.kv.sqlite3` + WAL) together with its finalized block/tx counts.
All four nodes in every home held byte-identical stores (full
replication, tips equal).

Stored block data per node (sum of stored block blobs ÷ finalized txs):

| tx/block | stored bytes/tx (block blobs) | of which tx payload | per-block overhead |
|---|---|---|---|
| 50 | 13,821 B | 12,349 B | ≈73.6 KB/block |
| 70 | 13,401 B | 12,349 B | ≈73.6 KB/block |
| 80 | 13,269 B | 12,349 B | ≈73.6 KB/block |

The per-block overhead (~73.6 KB — block header + BFT certificate with
ML-DSA votes) is constant, so bytes/tx falls only slightly with block
size; the payload is dominated by the hex-encoded ML-DSA public key +
signature inside every tx. The whole chain-store file per node measured
**14.2–16.4 KB/tx** at end-of-run (adds state KV and WAL/checkpoint
state; the 60 s home: 94.4 MB per node for 6,650 tx). A full 4-node home
on one host costs ~57 KB/tx (bs70-60s home total: 378.8 MB / 6,650 tx).

Projected growth at the best sustained configuration (70 tx/block,
103.3 TPS = 8,925,120 tx/day), assuming continuous operation at bench
rate:

- **Per node: ≈120 GB/day** (block-blob basis; ≈127 GB/day on the
  store-file basis).
- **This VPS, all 4 nodes co-located: ≈478–507 GB/day.**
- VPS free disk at measurement time: **35 GB** (146 GB disk, 76% used).
  At the full bench rate the free space would last **≈1.7 hours**
  host-wide (≈6.6 hours for a single replica's share alone).

Caveats: this is a saturation-rate extrapolation, not observed organic
growth — the resident devnet advances only on submission (14 blocks
total at post-check) and consumes negligible disk. No pruning or
retention behaviour exists in scope and none was changed; the figures
above are the un-pruned storage cost of the current ML-DSA tx format,
and they — not TPS — are the binding long-run constraint on running this
format at triple-digit TPS on one host.

## Host-state caveats and resident post-check

- Host during runs: 4 cores, load 0.2–1.2, RAM ≤3.6 GB used of 7.9 GB;
  runs were sequential, one size at a time, nothing else competing.
- The host bench build records `duration_requested_sec` = seconds+2..3
  (10 s → 12–13, 60 s → 63); confirmed_tps is computed against the actual
  window in all JSONs, consistent with the previous bench's caveat.
- One SSH session dropped mid-launch of the 60 s run; the run itself was
  unaffected and completed on-host (rc=0, heads equal+verified).
- Sandbox-vs-host note: none — all figures here are from the VPS itself.
- Resident network: bench homes/processes fully removed afterwards
  (0 bench homes, 0 bench node processes); all `fortyx-*` pm2 apps
  online; resident chain **identical before and after** — genesis
  `e592e223…`, height 14, tip `4cd2885bec2f8a0c…` at both the pre-bench
  snapshot and the post-bench check (the resident net advances only on
  submission, so an unchanged tip is the expected untouched state).
