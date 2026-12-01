# FORTYX AI Core — Milestone 1 Report

Date: 2026-11-28. Scope: foundation + small-scale tests only (no long
training jobs). Everything was built and run **in the sandbox only**;
the VPS was never accessed. Zero external APIs, zero cost.

Workspace: `~/workspace/fortyx-ai/core/` (Rust, std-only — no external
crates at all, so nothing to license-audit and nothing to download).

---

## 1. What was implemented

| Component | Crate | Contents |
|---|---|---|
| Resource guard | `fai-guard` | Monitor thread sampling RSS / CPU% / thread count every 250 ms (logged to file); hard RSS ceiling (default 4 GiB, configurable) that trips an automatic safe stop; thread-count overrun tracking |
| Tokenizer | `fai-tokenizer` | Byte-level BPE implemented from scratch: training (deterministic tie-breaking), encode, decode, save/load (`FAIBPE1` text format), `<\|endoftext\|>` special token |
| Autodiff | `fai-core::graph` | Reverse-mode AD over dense f32 matrices: matmul (+transposed variants), broadcast add, mul, scale, row softmax, layer norm, embedding, GELU, column slice/concat, fused cross-entropy |
| Model | `fai-core::model` | Transformer LM (multi-head causal self-attention, pre-LN blocks, GELU MLP, learned positional embeddings, weight-tied LM head). Parameters live outside the graph; architecture is **driven by the FORTE AI spec file**, not hardcoded |
| Optimizer | `fai-core::optim` | AdamW + global-norm gradient clipping |
| Checkpoint | `fai-core::checkpoint` | Binary format (`FAICKPT1`): parameters + AdamW m/v state + step counters, with shape verification on load |
| Spec parser | `fai-core::spec` | Declarative FORTE AI subset (see §7) |
| Training driver | `fai-train` | The full verification pipeline of §3–§6, end to end |

Test suite: **19 tests, all passing** (fai-core 11, fai-guard 3,
fai-tokenizer 5), including gradient checking (§4) and a checkpoint
save/load unit test.

## 2. Model configuration (from `specs/fortyx_core_10m.fai`)

vocab 1024 · d_model 320 · n_head 8 · n_layer 8 · d_ff 1280 ·
max_seq_len 128 → **10,232,960 parameters**. The closed-form count in
the spec module and the actual built parameter count agree exactly.
Changing the numbers in the `.fai` file (and nothing else) rescales
the model — verified by a spec test (a 512-d/16-layer variant counts
>3× parameters).

## 3. Data and train/eval separation

- Corpus: TinyShakespeare (public domain), 1,115,394 bytes,
  SHA-256 `86c4e6aa…` — provenance in `data/DATASET.md`. **No
  LLM-generated text is used as training data anywhere.**
- Split: the corpus is cut into 2,661 line-blocks; each block is
  assigned to eval iff `hash(block) % 8 == 0` (identical blocks always
  land on the same side). Mechanical verification: 2,661 unique block
  hashes, **0 hashes shared between train and eval**.
  Train 979,328 bytes / eval 136,066 bytes.
- Tokenizer trained on the train side only (100,000-byte subset, 3.3 s,
  767 merges → vocab 1024). Encoded: 166,058 train tokens (first
  400 KB of train text), 57,945 eval tokens. All evaluation below is
  on the held-out eval side.

## 4. Autodiff verification — gradient checking

Analytic gradients vs central finite differences (eps = 1e-2),
maximum relative error per composite graph:

| Graph under test | Max relative error |
|---|---|
| matmul → bias add → GELU → matmul → cross-entropy | 6.7e-5 |
| layer norm → cross-entropy | 3.3e-4 |
| embedding → cross-entropy (incl. duplicate & unused rows) | 2.0e-4 |
| attention block (matmul-transposed, scale, slice/concat, softmax, mul) | 1.5e-3 |

All well inside f32 finite-difference noise. The autodiff engine is
numerically trustworthy at this precision.

## 5. Pretraining smoke run (`runs/smoke1/`)

Random init, AdamW lr 3e-3, batch 4 × 129-token windows, 20 steps,
guard active (4 GiB ceiling). Total wall time 524 s, of which the
20 training steps took 431 s.

### 5.1 Before / after (held-out eval)

| Metric | Before training | After 20 steps |
|---|---|---|
| Train loss (fixed probe windows) | 6.9841 | 6.2053 |
| **Eval loss** | **7.0026** | **6.1925** |
| **Eval perplexity** | **1099.5** | **489.1** |
| Training-batch loss (first 3 / last 3 steps) | 6.794 | 6.290 |

Eval perplexity more than halved. Train and eval losses track each
other closely (final gap ≈ 0.01, eval marginally lower on its probe
windows): **no overfitting divergence at this scale**.

### 5.2 Generation samples (prompt `First Citizen:\n`, temperature 0.8, seed 42)

Before training — byte noise with occasional English fragments:

```
First Citizen:
Third �, oul#inc�preoulpeak�on faly s, �l a _y the ALERIA:
Hfowas KyouGILIA: �ake ing the in the asd to Let be second us …
```

After 20 steps — still weak (this is a smoke test, ~10k tokens seen),
but speaker tags, line structure, and word-like fragments emerge:

```
First Citizen:
nowLksAow b your sirUhaes the er UHyouHas ishEthe earEkare ce .

VOLUMNIA:
it ce with ed ou  be Chbe HI Li;
his sGIesthouySLs-d, as to ,
And ;
```

### 5.3 Memorization / verbatim-overlap check

13-byte-window overlap between the after-training generation and the
training text: **longest verbatim span 15 bytes** — exactly the given
prompt (`First Citizen:\n`, 15 bytes, present by construction);
overlapping windows 2.8% of the generation. No sign of the model
regurgitating training passages beyond the prompt itself.

### 5.4 Checkpoint restore continuity (requirement: no loss jump)

At step 10: probe loss **6.607986** → checkpoint saved (122,797,136
bytes: params + AdamW state) → restored into a *fresh* model and
optimizer → probe loss **6.607986** (difference 0.0), parameter
checksum difference 0.0, Adam step counter restored (t=10). Steps
11–20 then ran **on the restored state**, and the loss continued to
decrease (probe train loss 6.608 at save → 6.205 at end). Restore is
bit-exact and learning continues seamlessly.

### 5.5 Resource profile (guard log, `runs/smoke1/guard.log`)

- **Peak RSS 419.3 MB** (steps ran at 164 MB; 264 MB after the
  restore phase) — 10% of the 4 GiB envelope.
- Threads: exactly 2 (main + guard monitor) for the whole run;
  overruns 0. CPU ≈ 40–47% of one core (single-threaded compute by
  design, sandbox shares 1.5 cores with other work).
- Step time: **21.5 s/step average** (4×128 predicted tokens ≈
  23.8 training tokens/s, sandbox CPU).
- Guard trip proof: a separate run with the ceiling set to 64 MiB
  tripped at step 1 (`RSS 206 MB exceeded limit 64 MiB`) and stopped
  safely; the unit test with a 1 KiB ceiling also trips as designed.

## 6. Tokenizer: multilingual / code verification

Encode→decode round-trips are **exact** for English, Japanese
(incl. emoji 🎉), FORTE-style source, and Rust source (unit tests,
incl. Japanese comments inside the code fixtures). Token efficiency
(chars/token, tokenizer trained on English text only):

| Sample | Chars | Tokens | Chars/token |
|---|---|---|---|
| English (held-out Shakespeare) | 600 | 213 | 2.817 |
| Rust (this project's `fai-guard` source) | 600 | 316 | 1.899 |
| FORTE-style source (fixture) | 149 | 100 | 1.490 |
| Japanese (fixture) | 74 | 188 | 0.394 |

Honest caveat: Japanese efficiency is poor (0.39 chars/token — most
characters fall back to raw UTF-8 bytes) because the tokenizer corpus
is English-only. The owner has permitted adding samples of his own
FORTE/Rust code and Japanese documents to the *tokenizer* corpus;
doing so is the obvious fix and is queued as a tokenizer-v2 item.
(Test fixtures above are measurement samples only, never training
data.)

## 7. FORTE AI spec language

Milestone 1 implements the declarative subset (`model { … }`,
`train { … }`). `FORTE_AI_LANGUAGE_DESIGN.md` records the design so
the spec is a language foundation, not a config file: composition
(named layers, `repeat`, `->` pipelines), then procedural statements
(training loops, `guard { … }` blocks as language constructs), then
lifecycle blocks (`serve …`) as the contract toward FAP.

## 8. Continual learning design

`~/workspace/fortyx-ai/CONTINUAL_LEARNING_DESIGN.md` (design only,
shared by both tracks): verified-data accumulation pipeline with
mandatory provenance and the no-LLM-generated-data rule;
training-candidate lifecycle with the owner-approval gate for real
runs; a generation registry with evaluate → human approve → explicit
switch promotion; rollback as a registry pointer flip to the retained
previous generation. No automatic production rollout, ever.

## 9. Not implemented / known limits

- CPU-only, f32 only, no SIMD/BLAS: the naive matmul is the speed
  bottleneck (23.8 tok/s training throughput in the sandbox).
- No LoRA in Core (by design — LoRA is the App track; Core trains in
  full).
- Tokenizer has no pre-tokenization splitting and an English-only
  merge table (see §6 caveat).
- Generation: temperature sampling only (no top-k/top-p), context
  limited to `max_seq_len` with a naive sliding window.
- Checkpoints are uncompressed (123 MB each at 10M scale).
- Autodiff rebuilds the graph every step (no caching/compilation).
- FORTE AI parser: declarative subset only (§7).

## 10. What a real training job would need (owner approval gate)

Measured basis (this run, sandbox): 21.5 s/step at batch 4×128,
peak RSS 0.42 GiB, checkpoint 123 MB per save.

Extrapolations:

| Run | Tokens | Steps | Est. wall time (sandbox) |
|---|---|---|---|
| 1 epoch over the encoded subset used here | 166k | ~324 | ~1.9 h |
| 1 epoch over the full train split (~406k tokens) | 406k | ~794 | ~4.8 h |
| 10 epochs, full train split | 4.1M | ~7,940 | ~48 h |

Before approving anything of that size, the sensible prerequisites
are: (1) a speed pass on the runtime (matmul blocking/SIMD or a
bounded thread pool under the guard) — throughput is the binding
constraint, not memory; (2) a tokenizer-v2 with the owner's
code/Japanese samples in its corpus; (3) a decision on where long
jobs may run (sandbox only, per current constraints) and a
checkpoint cadence/disk budget (≈123 MB × kept generations).
Quality expectations should stay calibrated: even 10 epochs on
~0.4M tokens yields a small Shakespeare-flavoured model, not a
general assistant — Core is a research platform for the runtime,
the language, and the training discipline.
