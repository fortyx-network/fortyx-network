# FORTYX AI Core — Milestone 2 Report

Date: 2026-11-28. Scope: pure-Rust training engine speedup with a
no-numerical-regression proof, multilingual tokenizer v2, FORTE AI
composition syntax, and a scale-up design. All work and measurements
in the sandbox only; no VPS / production chain / FAP work areas
touched; no external APIs; no cost; no LLM-generated text in any
corpus. No long training job was run — every training run is the
Milestone-1 smoke configuration (20 steps, batch 4×128, same seeds).
Threads ≤2 throughout (guard reports `thread_overruns=0` in all runs).

Tests: **29 pass** (fai-core 21, fai-guard 3, fai-tokenizer 5),
up from 19 at M1.

---

## 1. Profiling first: where the time went (M1 engine)

`crates/fai-core/examples/op_profile.rs` times forward+backward of
single-op graphs at the exact M1 shapes, scaled to per-step counts
(raw: `runs/m2_profile_before.txt`):

| op | µs/step | share |
|---|---|---|
| matmul d→d (q/k/v/o projections) | 6,486,700 | 30.6% |
| matmul d→ff (mlp w1) | 6,387,200 | 30.2% |
| matmul ff→d (mlp w2) | 5,222,400 | 24.7% |
| matmul_transb (LM head) | 544,100 | 2.6% |
| attention scores + attn@v | 1,009,000 | 4.8% |
| **matmul family total** | **≈19.65 s** | **≈92.8%** |
| layernorm / softmax / gelu / embedding / CE | ≈1.5 s | ≈7% |
| **op-sum per step** | **≈21.18 s** | |

Full-model fwd+bwd measured 6.95 s/window (≈27.8 s/step extrapolated
under load); the M1-config baseline run below measured 22.53 s/step.
Conclusion confirmed: **matmul is the bottleneck**; everything else
is noise by comparison. The gap between op-sum and the window time
(adds, graph management, per-forward parameter cloning, optimizer)
motivated the pooling work in addition to the kernels.

## 2. What was optimized

Zero external crates added; everything is std + stable intrinsics.

* **New matmul kernels** (`crates/fai-core/src/kernels.rs`):
  `mm` / `mm_tn` / `mm_nt` writing into caller-provided buffers. The
  inner loop is an axpy formulation (`dst += alpha · src`) with an
  **AVX2+FMA path using stable `core::arch::x86_64` intrinsics,
  selected by runtime feature detection** (`is_x86_feature_detected!`,
  cached in a `OnceLock`), and a **scalar fallback** that is the M1
  algorithm. The accumulation order over k is identical to M1; the
  only numerical difference is FMA rounding. `mm_nt` (used for
  attention score gradients) now packs Bᵀ into a scratch buffer and
  reuses the streaming mm path, replacing M1's cache-hostile
  per-element dot-product loop. Zero-operand skipping from M1 is
  preserved.
* **Buffer pooling** (`graph.rs`): the graph owns a pool of f32
  buffers; every forward op writes into a pooled buffer
  (`alloc` takes the smallest sufficient one), backward moves
  non-leaf gradients with `mem::take` instead of cloning them, and
  the training loop recycles the whole pool across windows
  (`Graph::with_pool` / `into_pool`). Model forward injects
  parameters by reference (`leaf_ref`) instead of cloning every
  parameter tensor on every forward, as M1 did.
* **Trainer** (`fai-train`): the gradient accumulator is allocated
  once outside the step loop instead of once per step.

**AVX-512 note (honest):** the sandbox CPU exposes AVX-512F, but
AVX-512 intrinsics are not stable in Rust's stdarch, so they were
not used; AVX2+FMA is the widest stable path. Using AVX-512 would
require nightly Rust or an external crate — neither justified here.

## 3. Speed results (identical M1 smoke config, identical seeds)

The pre-change baseline was re-run first and **reproduced M1
exactly** (eval loss 7.0026→6.1925, PPL 1099.53→489.07, checkpoint
probe 6.607986, all summary fields identical), confirming the
pipeline is deterministic across processes and the comparison is
apples-to-apples.

| metric | before (M1 engine) | after (M2 engine) | change |
|---|---|---|---|
| avg step time | 22.53 s | **7.26 s** | **3.10× faster** |
| throughput | 22.7 tok/s | 70.6 tok/s | 3.10× |
| full-model fwd+bwd / window | 6.95 s | 2.00 s | 3.47× |
| op-sum / step (profile) | 21.18 s | 8.94 s | 2.37× |
| peak RSS | 420.9 MB | 564.8 MB | +34% (see below) |

Per-op profile (µs/call, fwd+bwd): d→d 50,677→15,984 (3.2×);
d→ff 199,600→63,440 (3.1×); ff→d 163,200→65,405 (2.5×);
LM head 136,000→66,184 (2.1×); attention scores 2,920→715 (4.1×).
Non-matmul ops are unchanged within bench noise, as expected —
pooling does not apply to the fresh graphs the micro-benchmark
builds, and one small bench (attn@v, ≈3% of step time) measured
slightly worse under different sandbox load; the end-to-end window
time (3.47×) is the number that governs.

Peak RSS rose because the pool deliberately retains buffers for
reuse instead of returning them to the allocator. 564.8 MB is 14%
of the 4 GiB guard envelope — an accepted trade for 3.1× speed;
capping pool retention is listed as future work in
SCALE_UP_DESIGN.md §5 if memory ever becomes the binding constraint.

## 4. No-numerical-regression proof

* **Gradient checking (after optimization)** — max relative error
  vs numerical differentiation: matmul+GELU+CE **6.67e-5**,
  layernorm **3.31e-4**, embedding **2.03e-4**, attention block
  **1.47e-3**. M1's values were 6.7e-5 / 3.3e-4 / 2.0e-4 / 1.5e-3 —
  unchanged within f32 noise; all checks pass.
* **Kernel equivalence**: unit tests compare all three kernels
  against the naive M1 reference implementations on assorted shapes
  (including non-multiples of 8 and the 128×40×128 attention shape),
  tolerance 1e-4 — pass.
* **Same-seed loss trajectory**: all 20 per-step training losses of
  the optimized run are **identical to the baseline at print
  precision (max |Δ| = 0.0000 at 4 decimal places)**; every summary
  metric matches exactly (train first3/last3, probe losses, eval
  loss/PPL before/after, memorization span 15 B / overlap 0.028,
  split shared hashes 0). The only detectable divergence anywhere is
  the checkpoint probe loss: 6.607985 vs 6.607986 (Δ = 1e-6, FMA
  rounding in the LM-head path). Checkpoint restore within the
  optimized build remains exact (probe diff 0.0, param checksum
  diff 0.0, Adam t restored).

## 5. Tokenizer v2 (multilingual)

Method (`crates/fai-tokbench`, output `runs/tokv2/comparison.txt`):
v1 is retrained exactly as in M1 (first 100,000 bytes of the
TinyShakespeare train split, vocab 1024) and v2 on the same English
subset **plus the owner's own data** — FORTE example programs, Rust
source excerpts (fortress-core), and Japanese design documents —
157,341 bytes total. Provenance and SHA-256 for every file are
recorded in `data/DATASET.md`; the additions are the owner's own
works used with the owner's instruction for this milestone. No
LLM-generated text is in either corpus.

v1 retraining **reproduces M1's published efficiencies exactly**
(EN 2.817, JA 0.394, FORTE 1.490, Rust 1.899 chars/token), which
validates the comparison methodology.

| fixture | v1 | v2 | change |
|---|---|---|---|
| Japanese (M1 fixture) | 0.394 | **0.673** | **+70.9%** |
| FORTE (M1 fixture) | 1.490 | **2.159** | **+44.9%** |
| Rust (project source) | 1.899 | 2.007 | +5.7% |
| English (eval sample) | 2.817 | 2.609 | −7.4% |

Corpus-level (whole files): Japanese docs 1.026→1.811 (+76.4%),
FORTE examples 1.500→2.341 (+56.1%), Rust excerpt 1.390→2.759
(+98.6%), English eval full text −5.3%.

**Round-trip: byte-exact for every fixture under both tokenizers,
and for the full corpus files under v2** (asserted in the bench;
any mismatch fails the run).

Honest trade-off: at a fixed 1,024-token vocabulary shared across
four languages, English gives back ~7%. Japanese — the M1 number
flagged for improvement — gains 71% on the fixture and 76% on real
documents. Raising the vocabulary (planned at the 30M scale, see
SCALE_UP_DESIGN.md) is the structural fix for the trade-off.
Note: v2 is delivered as a trained, measured artifact; `fai-train`
still trains its tokenizer on the run's training text as in M1, so
the M2 smoke runs stayed byte-identical to M1 for the regression
comparison. Adopting v2 as the training default is a corpus change
for the next approved training job.

## 6. FORTE AI language-ization (composition)

Implemented in `crates/fai-core/src/lang.rs` (hand-written lexer +
recursive-descent parser) and integrated in `spec.rs`;
grammar documented in FORTE_AI_LANGUAGE_DESIGN.md §3.1 (updated).

* `layer name(params) { pipeline }` — named, reusable layers;
  pipelines join steps with `->`, parallel branches with `+`;
  layers may instantiate layers (depth cap 16).
* `structure { step: rhs }` — pipelines, `+` branches, and
  `repeat(expr) { pipeline }`; `expr` supports literals,
  identifiers, `+`, `*`, parentheses.
* Lowering validates the expanded structure against the runtime's
  architecture and extracts the facts it pins down;
  `Spec::checked_model_config()` merges them with the scalar keys —
  disagreement is a hard error, a structure-only fact derives the
  missing scalar.

**Backward compatibility (hard requirement, test-enforced):**
the M1 spec `specs/fortyx_core_10m.fai` parses unchanged and builds
**exactly 10,232,960 parameters**; the composition-form spec
`specs/fortyx_core_10m_v2.fai` yields an identical `ModelConfig`
and **bit-identical parameters** under the same seed; derivation
(structure literals replacing scalars) and mismatch detection
(`repeat(6)` vs `n_layer: 8` → error naming `n_layer`) are covered
by tests.

## 7. Scale-up design (summary)

`SCALE_UP_DESIGN.md` covers 10M → 30M-class (vocab 2048, d 512,
12 layers, ≈30.9M params, 495 MB train state) → 100M-class
(vocab 4096, d 768, 16 layers, seq 512, ≈102M params, 1.63 GB).
Each step is a new spec file, not new code. Time extrapolations are
anchored to the measured M2 throughput (70.6 tok/s at 10M):
30M ≈12–14 h per 1M tokens, 100M ≈40–55 h per 1M tokens on the
sandbox — research-scale only without new hardware. What breaks
first, in order: (1) single-thread matmul throughput (next lever: a
bounded worker pool under the guard), (2) activation memory from
materialized T×T attention at seq 512 (~0.8 GB/window of scores
alone at the 100M config; mitigations: tiling, per-block gradient
checkpointing), (3) checkpoint size/IO (1.23 GB/save at 100M),
(4) data scale under the provenance rules, (5) eval cost (bounded
by fixed probes). Checkpoint policy: same-architecture resume is
exact; scale changes start a new generation from random init (no
cross-architecture loading); one gap is flagged — the `FAICKPT1`
header stores neither a tokenizer hash nor a spec hash, and adding
both is recommended before multi-generation registry use.

## 8. Not done / shortfalls, with reasons

* **AVX-512 kernels** — intrinsics are unstable in stdarch; stable
  Rust only, per the task's ground rules. AVX2+FMA used instead.
* **Multi-threaded matmul** — the task's thread budget is 2 (one is
  the guard monitor). Designed as the next lever in
  SCALE_UP_DESIGN.md, not implemented.
* **attn@v micro-benchmark** shows no isolated gain (small op,
  load noise dominates); end-to-end it is inside the 3.47× window
  improvement. Not pursued further.
* **Peak RSS +34%** from pool retention — accepted, documented in
  §3; pool capping deferred until memory is actually binding.
* **FORTE AI**: keyword arguments, user-defined primitives, general
  shape inference, procedural `train` blocks and `serve` blocks
  (design §3.2/§3.3) remain future work; lowering currently
  validates the one implemented architecture and rejects other
  shapes with specific errors.
* **Tokenizer v2** is not wired as `fai-train`'s default (see §5)
  and English efficiency dips 7.4% at fixed vocab 1024.
* **No long training** was performed (not approved); all evidence
  is at M1 smoke scale, as required.

## Deliverables

* Code: `crates/fai-core/src/kernels.rs` (new), `graph.rs`
  (pooling + kernel delegation), `model.rs` (`leaf_ref`),
  `lang.rs` (new), `spec.rs` (structure merge), `lib.rs`,
  `examples/op_profile.rs` (new), `crates/fai-train/src/main.rs`
  (pool/accumulator reuse), `crates/fai-tokbench/` (new),
  workspace `Cargo.toml`.
* Specs/data: `specs/fortyx_core_10m_v2.fai`,
  `data/corpus_v2/` (3 files), `data/DATASET.md` (provenance).
* Docs: this report, `SCALE_UP_DESIGN.md`,
  `FORTE_AI_LANGUAGE_DESIGN.md` §3.1 (implemented grammar).
* Runs: `runs/m2_profile_before.txt`, `runs/m2_profile_after.txt`,
  `runs/m2_baseline/` + log (pre-change, reproduces M1),
  `runs/m2_fast/` + log (post-change), `runs/tokv2/comparison.txt`.
