# FORTYX AI Core — Scale-Up Design (10M → 30M → 100M)

Status: Milestone 2 design note (2026-11-28). Design only — no
implementation, no long training runs. All projections are anchored to
measured numbers from Milestone 1 (sandbox, batch 4×128, single
compute thread) and the Milestone 2 speed pass; where a number is an
extrapolation it is labelled as such.

## 1. What "scaling up" means here

The architecture is fully spec-driven: `ModelConfig::param_count()`
is a closed form of the `.fai` file's numbers, and the M2 composition
syntax (`repeat`, named layers, pipelines) means a bigger model is a
new spec file, not new code. The runtime's obligations at each scale
are: memory (parameters + gradients + AdamW state + activations +
checkpoints), time (matmul throughput), and operability (checkpoint
compatibility between generations).

Parameter memory is exact, not estimated: the runtime keeps, per
parameter, 4 B of weights + 4 B of gradient + 8 B of AdamW (m, v) in
f32 — **16 B/param** steady state during training, plus a 12 B/param
checkpoint on disk (weights + m + v, `FAICKPT1`).

## 2. Reference configurations

| | 10M (current) | 30M class | 100M class |
|---|---|---|---|
| vocab | 1,024 | 2,048 | 4,096 |
| d_model | 320 | 512 | 768 |
| n_head | 8 | 8 | 12 |
| n_layer | 8 | 12 | 16 |
| d_ff | 1,280 | 2,048 | 3,072 |
| max_seq_len | 128 | 256 | 512 |
| **params (closed form)** | **10,232,960** | **≈30.9M** | **≈102M** |
| weights (f32) | 41 MB | 124 MB | 409 MB |
| train state (16 B/p) | 164 MB | 495 MB | 1.63 GB |
| checkpoint (12 B/p) | 123 MB | 371 MB | 1.23 GB |

(30M: emb 2048×512 + 256×512; per layer 4·512² + 2·512·2048 + small;
100M: emb 4096×768 + 512×768; per layer 4·768² + 2·768·3072 + small.
Exact figures come from `param_count()` when the spec files are
written; the table is the design target.)

## 3. Spec-file changes per step

* **10M → 30M**: edit the six scalars (or the structure literals) in a
  new spec file, e.g. `specs/fortyx_core_30m.fai`. The tokenizer must
  be retrained at vocab 2,048 (tokenizer v2's mixed corpus is the
  base; budget more merges for Japanese/code). No code changes.
* **30M → 100M**: same, plus `max_seq_len` 512 makes attention's
  T×T score matrices 4× larger per head — see §5. A spec change
  still, but the *runtime* needs the §6 work first.
* Generation hygiene: each scale gets its own spec file and its own
  output directory; the registry discipline in
  `CONTINUAL_LEARNING_DESIGN.md` (evaluate → human approve → explicit
  switch) applies unchanged.

## 4. Time extrapolation (from measured step times)

Training FLOPs per token scale ~linearly with parameter count
(≈6·N FLOPs/token for full training, forward+backward). Anchors:

* M1 measured: 21.5 s/step at batch 4×128 (23.8 tok/s) — naive kernels.
  (M2 baseline re-run of the identical config: 22.53 s/step.)
* M2 measured: **7.26 s/step** at the identical configuration and seed
  (70.6 tok/s, 3.10× faster; loss trajectory identical to the
  baseline at print precision). Full detail in
  CORE_MILESTONE2_REPORT.md.

Extrapolated (same batch shape, throughput ∝ 1/params at fixed
kernel efficiency; 100M row additionally derated for seq 512):

| Scale | Step time (est.) | 1M tokens (est.) | 1 epoch over ~0.4M tokens |
|---|---|---|---|
| 10M | 7.26 s (measured) | ≈3.9 h | ≈1.6 h (794 steps) |
| 30M | ≈22 s | ≈12–14 h | ≈4.8 h |
| 100M | ≈73–100 s | ≈40–55 h | ≈16–22 h |

These are *sandbox* numbers on a shared 1.5-core envelope; they are
for feasibility judgement, not promises. Any real run at 30M+ is a
long job and remains owner-approval-gated.

## 5. What breaks first, in order

1. **Matmul throughput (already the binding constraint at 10M).**
   Profile at M1 shapes: ~93% of op time is the matmul family. The
   M2 pass (AVX2+FMA axpy kernels, packed-transpose mm_nt, buffer
   pooling) attacks exactly this, but it is single-threaded: the
   guard's thread budget (2, one being the monitor) leaves one
   compute thread. The next lever is a bounded worker pool under the
   guard (raise the declared thread envelope in the spec's `guard`
   block and split matmul by rows), then — much later — a GPU
   backend, which is out of scope under current constraints
   (no paid GPU, production VPS has none).
2. **Activation memory at longer sequences.** Attention scores are
   T² per head per layer: at T=512, d=768, 12 heads, 16 layers the
   score tensors alone (values + gradients) reach ~0.8 GB per window
   in the current graph-per-node allocation style. The M2 buffer pool
   bounds allocator churn but not live bytes. Mitigations, in order:
   flash-attention-style tiling (never materialize T×T), gradient
   checkpointing per block, micro-batching. Needed at 100M/T=512,
   not at 30M/T=256 (~0.1 GB).
3. **Checkpoint size and I/O.** 1.23 GB per save at 100M, uncompressed
   f32. A generation registry keeping N generations multiplies disk.
   Mitigations: save optimizer state only every k-th checkpoint
   (resume-from-weights with a short Adam warm-up), f16 weight
   snapshots for archival copies, compression (the tensors are
   noisy; expect ≤10–20% from generic codecs — do not budget more).
4. **Tokenizer/data scale.** A 100M model trained on ~0.4M tokens is
   severely undertrained; quality, not machinery, becomes the real
   wall. Data acquisition under the provenance rules (owner data +
   explicitly permitted corpora only) is the long pole, and it is a
   policy process, not an engineering one.
5. **Eval cost.** Held-out evaluation is forward-only but at 100M
   with T=512 it is ~10× the 10M eval; the fixed-probe discipline
   (small fixed probe sets) keeps this bounded by design.

## 6. Runtime work required per scale

| Step | Required before attempting |
|---|---|
| 10M (now) | — (M1+M2 state) |
| 30M | tokenizer v3 at vocab 2,048 (more owner-corpus merges); checkpoint cadence/disk budget decision; nothing structural |
| 100M | bounded thread pool under the guard; attention tiling or per-block gradient checkpointing; optimizer-state checkpoint policy; longer-context data pipeline |

## 7. Checkpoint compatibility between generations

* **Same architecture, later step** (the normal resume): exact —
  `FAICKPT1` stores shapes per tensor and load verifies them
  (proven bit-exact in M1).
* **Width/depth changes (10M → 30M)**: checkpoints are NOT loadable
  across architectures, and should not pretend to be: shapes differ
  in nearly every tensor. Policy: a scale change starts a new
  generation trained from random init (or from a documented
  weight-surgery experiment, which would be its own milestone).
  The registry keeps generations side by side; rollback is a pointer
  flip to the previous generation (see CONTINUAL_LEARNING_DESIGN.md).
* **Vocab changes**: the embedding and the tied LM head change shape
  together; tokenizer files are versioned alongside checkpoints
  (`tokenizer.txt` is already saved per run) and a checkpoint must
  record the tokenizer hash it was trained with. *Gap noted:* the
  current `FAICKPT1` header does not yet store a tokenizer hash or a
  spec hash — adding both is a small, compatible header extension
  and is recommended before the first multi-generation registry use.
* **Spec provenance**: every checkpoint should be traceable to the
  exact `.fai` file that defined the model. Same fix as above: store
  the spec text hash in the header.

## 8. Non-goals

* No distributed training, no GPU, no mixed precision in this design
  (f32 only, matching the runtime's current numerical contract).
* No automatic scale-up: each step is a new spec + an owner-approved
  training job, per the standing approval gate.
