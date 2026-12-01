# FORTYX speed levers — parallel verify A/B, parallel signing, digest-vote audit (2026-11-18)

Owner approved both levers ("両方やる"). Three steps, executed in order:
(A) VPS A/B of the already-implemented parallel signature verification,
(B) locate + parallelize the serial ML-DSA signing, and audit the
vote-round recomputation, (C) combined bench. All figures are from the
owner's VPS (4 cores), full-Rust 4-node ML-DSA-65, `FORTYX_NODE_EXEC=
sequential`, mTLS, repo sustained-bench protocol (10 s × 3, median,
fresh isolated home per run), resident network untouched (pre/post
check: genesis `e592e223…`, height 14, tip `4cd2885b…`, identical;
all 7 `fortyx-*` pm2 apps online). Raw JSONs: `~/workspace/fortyx/
work/vps-bench/{ab,cb}*.json`; runner kept on the host at
`~/fortyx-bench/run3.sh` (+ `driverA.sh` / `driverC.sh`, results/logs
in `~/fortyx-bench/`). Bench homes and processes cleaned up.

Baselines (earlier sessions, same protocol; `docs/VPS_BENCH_20261118.md`,
`docs/VPS_BENCH_BLOCKSIZE_20261118.md`): 40 tx/block **113.3 TPS**,
70 tx/block **122.5 TPS**, 70 @ 60 s sustained **103.3 TPS**.

## Step A — parallel verification A/B (isolated effect)

Binary: fortress-node built from the working copy with the
parallel-verify pre-pass (`docs/PARALLEL_VERIFY_20261118.md`),
sha256 `5b68ff50cc1807ee7234c33445e04eba3cab1841b90bade37835192c62cddd0d`.
Arms differ ONLY in `FORTYX_VERIFY_THREADS` (`1` = sequential,
unset = parallel default), applied to node and bench processes alike.
All 12 runs: 0 failed tx, heads equal + verified.

| config | TPS (runs) | median | Δ vs seq arm |
|---|---|---|---|
| 40 tx, threads=1 | 103.3 / 103.3 / 104.6 | **103.3** | — |
| 40 tx, parallel | 110.8 / 106.7 / 110.0 | **110.0** | **+6.5 %** |
| 70 tx, threads=1 | 113.1 / 110.8 / 110.8 | **110.8** | — |
| 70 tx, parallel | 116.7 / 122.5 / 118.5 | **118.5** | **+6.9 %** |

Stage medians (ms/block):

| stage | 40 seq | 40 par | 70 seq | 70 par |
|---|---|---|---|---|
| proposal_and_auth | 127.3 | **109.7** | 210.2 | **170.1** |
| leader_and_votes | 85.8 | 85.1 | 131.2 | 127.2 |
| peer_validation_and_commit | 36.2 | 36.3 | 56.8 | 57.8 |
| verified_peer_sync | 25.7 | 26.1 | 34.1 | 33.7 |
| local_block_validation | 7.1 | 7.2 | 9.4 | 9.5 |
| pending_journal_write | 3.8 | 5.7 | 7.6 | 8.0 |

The effect is exactly where the design says it should be:
`proposal_and_auth` falls **−17.6 ms/block at 40 tx (−0.44 ms/tx)**
and **−40.1 ms/block at 70 tx (−0.57 ms/tx)** — the coordinator's
proposal build is the first (cold-cache) execution, so the pre-pass
parallelizes the full per-tx verify cost there (~0.48 ms/sig
sequential). Other stages are flat within noise: by commit time the
peers' verify caches are already warm from their prevote re-execution,
so there is little left to save in `peer_validation_and_commit`.

Session-variance note: this session's sequential arm (103.3 / 110.8)
ran ~9 % below the earlier baseline session (113.3 / 122.5) on the
same host and protocol. The within-session A/B deltas above are the
trustworthy figures; absolute cross-session comparisons (Step C)
carry that much session noise.

## Step B.1 — where the serial ~2.2 ms/tx signing actually lives

**Finding: it is load-generation-side, not node-side.** The serial
signing is the bench coordinator's own batch preparation in
`rust/fortress-node/src/bench.rs` (the timed loop of `run_bench`,
ported from `fortress/sustained_bench_v200.py`): for each batch it
called `core::create_signed_tx` in a plain serial loop and accumulated
the time as `signature_creation_s_within_window` — 2.13–2.30 ms per
ML-DSA-65 signature in every baseline run. The bench loop is strictly
sequential (sign batch → submit → wait for quorum → sign next), so
this signing sits **on the measured cycle**: cycle ≈ stage sum +
signing (at 70 tx: 410 + 154 ≈ 564 ms → 124 TPS predicted vs 122.5
measured; at 40 tx: 260 + 88 ≈ 348 ms → 115 vs 113.3).

Node-side signing, by contrast, is per-round and O(1) in block size —
confirmed in the code: the coordinator signs one leader-request auth
per attempt (`coordinator.rs finalize_bft_attempt`), the leader signs
one proposer auth per proposal (`node.rs bft_propose`), and each
validator signs one prevote and one precommit per round
(`bft::vote`, over the block hash only). Nothing node-side signs per
transaction.

Consequence, stated plainly: parallelizing the bench signing raises
the **offered-load ceiling** and removes a generator artifact from the
measurement; it does not make any validator faster. The Step C gains
are decomposed accordingly below — generator-side gains are labeled
as such and are not presented as node gains. (For a production
client/wallet path the same parallelization is what a real load
generator or relayer would need to even offer >~450 tx/s of ML-DSA
traffic from one process; the chain-side ceiling is what Step A
measures.)

## Step B.2 — parallel batch signing (bench.rs)

What changed (`rust/fortress-node/src/bench.rs` only):

- The timed loop now first builds a `Vec<SignJob>` sequentially —
  sender selection, nonce assignment and the contract-call rotation
  are stateful and keep their exact original order — then signs the
  batch via the new `sign_jobs()`: static contiguous chunks over
  `std::thread::scope` (available parallelism, cap 16; batches < 8
  stay inline), results collected back by job index, first error in
  job order returned — the same observable behaviour as the serial
  `?` loop. Untimed setup signing (faucet funding, contract deploys)
  was left serial; it is outside the measurement window.

Parity: **byte-identical outputs, not just equivalent outcomes.**
ML-DSA-65 signing on this path is the deterministic FIPS 204 variant
and Ed25519 is RFC 8032 deterministic (fortress-core `crypto::sign`),
so the same (wallet, job) always produces the same signature bytes;
chunking only changes *where* each job is signed, never its inputs,
and index-ordered collection restores the exact serial vector. A new
unit test (`bench::tests::batch_signing_matches_serial_and_is_
deterministic`) pins both properties: parallel output equals serial
output byte-for-byte over 32 ML-DSA jobs, and repeated signing is
bit-stable.

Measured: `signature_creation_s_within_window` per 10 s run fell from
3.2–3.4 s to 1.26–1.49 s; per signature **2.2 ms → ~0.8 ms**
(40 tx: 1.36 s / 1,600 tx ≈ 0.85 ms; 70 tx: 1.44 s / 1,820 tx ≈
0.79 ms; 60 s run: 5.61 s / 7,140 tx ≈ 0.79 ms) — a ~2.75× cut, not
4×, because the signing threads share the host with the 4 node
processes and per-tx payload canonicalization is part of the job.

## Step B.3 — vote rounds: what was recomputed, what changed, what did not

First, what is already digest-only: **votes sign only the block hash**
(`bft::vote` over genesis/height/round/phase/hash), and precommit
already has a digest-only "light" form
(`{genesis_hash, height, round, block_hash, prevotes}`) that the
coordinator tries first; the full form is only a fallback.

What a further "digest-only voting" step would require — sending
hash-only *prevote* requests — is a **protocol change**: non-leader
validators first see the proposal in the prevote request and must
re-execute it to validate before voting. Changing that envelope
changes wire bytes, so per the parity rule it was **not** done.

The actual recomputation found in the vote rounds was repeated
canonical serialization of the same block-sized values, and that is
what was fixed — compute-once, byte-identical by construction
(canonical form is a pure function of the value):

- `coordinator.rs`: `fan_out` canonicalized the (block-sized)
  request **once per target** inside each spawned post. It now
  canonicalizes once and shares the bytes via the new
  `PeerClient::post_bytes` (wire bytes identical to `post_json` of
  the same value). Coordinator canonicalizations per round:
  5 → 3 (leader-request payload 1, propose envelope 1, prevote
  fan-out 3→1). This also covers timeout-certificate gathering.
- `node.rs`: `bft_propose` canonicalized the same `signed_request`
  **twice** (leader-request verification and the proposer signature
  differ only in domain prefix). It now computes `signed_canonical`
  once and extends both payloads from it. Leader canonicalizations
  per proposal: 2 → 1.

Measured effect: **none visible above noise.** `leader_and_votes`
medians, Step A parallel arm vs Step C combined (same session
sequence): 85.1 → 86.6 ms/block at 40 tx; 127.2 → 129.7 at 70 tx.
The stage is dominated by node-side prevote processing (proposer-auth
verification, full proposal re-execution, vote signing) and quorum
wait — not by coordinator serialization. The duplicates removed are
real but small (a few ms/block); they are kept because they are
free and parity-exact, and reported as such, not as a TPS lever.

## Step C — combined bench (parallel verify + parallel signing + compute-once)

Binary sha256 `7d90bce0f71385ff7c3ba88f963d1022703ddb40408f23b209e8299876cdc08e`
(parallel verify default ON, no `FORTYX_VERIFY_THREADS`). All runs:
0 failed tx, heads equal + verified.

| config | baseline | combined | Δ |
|---|---|---|---|
| 40 tx, 10 s ×3 median | 113.3 | **126.2** (126.2/126.7/123.1) | **+11.4 %** |
| 70 tx, 10 s ×3 median | 122.5 | **140.0** (140.0/145.4/140.0) | **+14.3 %** |
| 70 tx, 60 s sustained | 103.3 | **113.3** | **+9.7 %** |

Stage medians (ms/block), combined vs earlier-session baseline:

| stage | 40 base | 40 comb | 70 base | 70 comb | 70@60s base | 70@60s comb |
|---|---|---|---|---|---|---|
| proposal_and_auth | 112 | 111.6 | 188 | 177.2 | 223 | 226.2 |
| leader_and_votes | 78 | 86.6 | 118 | 129.7 | 142 | 159.7 |
| peer_validation_and_commit | 35 | 37.4 | 56 | 56.4 | 57 | 57.6 |
| verified_peer_sync | 24 | 28.7 | 34 | 38.7 | 69 | 76.6 |
| local_block_validation | 7 | 8.8 | 9 | 11.4 | 22 | 25.2 |
| pending_journal_write | 4 | 4.1 | 5 | 5.5 | 5 | 5.2 |
| stage sum | 260 | 277 | 410 | 419 | 518 | 551 |
| generator signing / block | ~88 | **34** | ~154 | **55** | ~151 | **55** |
| cycle (sum + signing) | ~348 | ~311 | ~564 | ~474 | ~669 | ~606 |

**Decomposition (the honest part).** Node-side stage sums did *not*
fall across sessions — they are +17 ms (40 tx) / +9 ms (70 tx) above
the earlier baseline session, i.e. flat within session variance, with
the Step A verify gain inside `proposal_and_auth` (−11 ms at 70 tx
cross-session; −40 ms in the controlled within-session A/B) offset by
growth/variance in `leader_and_votes` and `verified_peer_sync`. The
headline TPS gains decompose as: **(i)** parallel verify, isolated
in Step A at **+6.5–6.9 % TPS** (node-side, real); **(ii)** parallel
signing removing ~100 ms/block (70 tx) of generator cycle time —
this is what moves the combined figure beyond (i), and it is a
**generator-side** effect: it raises the load the harness can offer,
it does not speed up any validator. The cycle accounting closes at
both sizes (predicted 115/124 TPS baseline, 129/148 combined vs
113.3/122.5 and 126.2/140.0 measured; residual = bench-loop pacing).

The 60 s run shows the compounding growth tax: the combined run
finalized **102 blocks vs the baseline run's 93** in the same window,
so its late-run chain is longer and its stage costs higher
(`verified_peer_sync` 76.6 vs 69 ms/block) — going faster makes the
chain grow faster, which makes each block cost more. Even so,
sustained TPS improved 103.3 → 113.3.

Updated latency fit (combined 10 s stage sums, two points,
indicative): L(N) ≈ 89 ms + **4.73 ms/tx** (was 56 + 5.07). The
node-side marginal cost fell modestly; the implied node-side
asymptote is ~210 TPS on this host before growth effects.

## Gates (all after the Step B changes)

- Rust-core differential: **537 checks, 0 failures**
- Rust-exec differential: **461 checks, 0 failures**
- `cargo test --release`: fortress-core 7 + 4, fortress-exec 7,
  fortress-node **16 passed + 1 ignored** (incl. the new batch-signing
  parity test) — all green
- Mixed-devnet gate `tests/test_rust_port_gate_20261118.py`: **passed**
- Full pytest: **740 passed, 1 skipped**, 5 failed — all five are the
  known multi-process contention flakes (three-validator FORTE
  network tests, `test_parallel_network`); **all 5 pass in
  isolation**. (A first full run under heavier sandbox contention
  showed 10 failed + 5 OSError errors; the clean re-run above is the
  definitive one.) No new failures vs the 740-passed v1.7.3 baseline.

## Files changed (Step B; Step A was docs/PARALLEL_VERIFY_20261118.md)

- `rust/fortress-node/src/bench.rs` — `SignJob`, `sign_jobs()`,
  sequential job construction in the timed loop, parity test.
- `rust/fortress-node/src/coordinator.rs` — `PeerClient::post_bytes`,
  `fan_out` canonicalizes once.
- `rust/fortress-node/src/node.rs` — `bft_propose` computes the
  signed-request canonical form once.

No Python files, no consensus rules, no wire formats changed. No
release zip, no resident redeploy, no git commit.

## Remaining walls (honest)

1. **Chain/state growth + sync.** `verified_peer_sync` grows
   24 → 77 ms/block across a 60 s run and the 8 MB verified-sync page
   cap still makes >70 tx/block unmeasurable with the shipped harness
   (the chain itself finalizes 80-tx blocks). Observed extra
   recomputation on this path (not changed here): the node handlers
   `public_blocks` / `public_chain` / `public_summary` canonicalize
   the full page/chain once for a length check and the HTTP layer
   canonicalizes again for the body — a compute-once opportunity of
   the same safe kind, on the sync path rather than the vote path.
2. **Replicated re-execution.** Every validator re-executes every
   block at prevote (`proposal_from`) and again at commit; with warm
   verify caches this is now mostly state application + serialization
   of 12.3 KB/tx values. This is inherent to the current validation
   design, not a bug.
3. **proposal_and_auth is still ~177 ms at 70 tx** — remaining mass:
   canonical serialization of the ~0.87 MB proposal on coordinator
   and leader, the two per-round ML-DSA auth signatures, and state
   application. Further cuts need either smaller txs (the 12,349 B
   ML-DSA tx format) or a different proposal-distribution design —
   both protocol-level decisions.
4. **Storage is unchanged and still binding long-run**: 13.3–13.8 KB
   stored per tx, ≈120 GB/day per node at ~103 TPS sustained
   (block-size bench measurement). No pruning exists.
5. **Block caps untouched** (1 MB block bytes → 80 tx ML-DSA ceiling;
   100 tx count). Raising them without (1)–(3) buys little: the
   fitted asymptote is ~210 TPS node-side on this host.
