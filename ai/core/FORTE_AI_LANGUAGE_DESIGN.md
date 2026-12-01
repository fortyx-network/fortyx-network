# FORTE AI — Language Design Memo

Status: Milestone 1 design note (2026-11-28). Implementation today covers
only the declarative subset (§2). This memo records the intended growth
path so the subset is a foundation, not a dead end.

## 1. Positioning

FORTE AI is the AI dialect of FORTE. The on-chain FORTE VM executes
deterministic contract code; FORTE AI is **permanently off-chain** —
floating-point training is not reproducible bit-for-bit across machines,
so FORTE AI programs must never decide on-chain state. The two dialects
share surface syntax and tooling heritage, not the execution engine.

Goals, in order:

1. A model architecture is a *program*, not a config blob: named,
   versionable, diffable, reviewable.
2. The same language should eventually describe the full lifecycle —
   architecture, training loop, evaluation, inference serving — so a
   model's provenance is one artifact.
3. Resource limits (see fai-guard) are first-class: a FORTE AI program
   declares its envelope, and the runtime refuses to exceed it.

## 2. Milestone-1 subset (implemented)

Declarative blocks only:

```forte-ai
model fortyx_core {
    vocab_size: 1024
    d_model: 320
    n_head: 8
    n_layer: 8
    d_ff: 1280
    max_seq_len: 128
    init_std: 0.02
}

train {
    lr: 0.003
    batch: 4
    grad_clip: 1.0
}
```

Grammar sketch (EBNF):

```ebnf
program     := { block }
block       := IDENT [ IDENT ] "{" { decl } "}"
decl        := IDENT (":" | "=") value [";"]
value       := NUMBER | STRING | IDENT
```

The runtime (`fai-core::spec`) maps `model` block keys onto
`ModelConfig`; parameter counts are *derived from the spec*, so scaling
a model from 10M to 30M+ is an edit to this file plus an envelope check,
never a code change.

## 3. Growth path

### 3.1 Composition — IMPLEMENTED in Milestone 2 (2026-11-28)

Layers are now named, composable values. The implemented grammar
(`crates/fai-core/src/lang.rs`: hand-written lexer + recursive-descent
parser, no external crates) is a deliberately small subset of the
original sketch:

```forte-ai
layer transformer_block(d, ff, heads) {
    x -> ln -> attention(d, heads) -> residual
      + x -> ln -> mlp(d, ff, gelu) -> residual
}

structure {
    embed: embedding(vocab, d_model) -> positional(max_seq_len, d_model)
    blocks: repeat(n_layer) { transformer_block(d_model, d_ff, n_head) }
    head: tied(embed)
}
```

Implemented constructs:

* `layer name(p1, p2, …) { pipeline }` — a named layer is a pipeline
  of steps joined by `->`; parallel branches (the two residual paths
  of a block) are joined by `+`. Arguments are positional; inside the
  body they substitute by name. Layers may instantiate other layers
  (recursion depth capped at 16).
* `structure { step: rhs … }` — `rhs` is a pipeline, branches joined
  by `+`, or `repeat(expr) { pipeline }`. `expr` supports integer
  literals, identifiers, `+`, `*`, and parentheses, so counts can be
  written as arithmetic over spec scalars.
* Primitives: `embedding`, `positional`, `ln`, `attention`, `mlp`,
  `residual`, `tied`, and the input marker `x`.

Lowering (`Structure::lower`) validates the expanded structure
against the runtime's fixed Transformer architecture and extracts the
facts it pins down (vocab, d_model, n_head, n_layer, d_ff,
max_seq_len). `Spec::checked_model_config()` then merges structure
facts with the scalar keys: a scalar and a structure fact that
disagree are a hard error; a fact present only in the structure
*derives* the missing scalar. This is what makes the file a language
rather than a key list — the same architecture can be written either
way, and the two writings are checked against each other.

Backward compatibility (hard requirement, test-enforced): a spec
with no `layer`/`structure` constructs — including the Milestone-1
`specs/fortyx_core_10m.fai` — parses exactly as before and builds
exactly 10,232,960 parameters; the composition-form spec
(`specs/fortyx_core_10m_v2.fai`) produces an identical `ModelConfig`
and bit-identical parameters under the same seed.

Not yet implemented from the original sketch: keyword arguments
(`vocab: 4096` style), user-defined primitives beyond the fixed set,
and general shape inference — lowering currently validates against
the one architecture the runtime implements, and rejects anything
else with a specific error rather than silently misbuilding.

### 3.2 Procedural statements

Training and inference become describable in-language:

```forte-ai
train run_lora(job) {
    data: dataset("forte-corpus", split: hash, eval: 1/8)
    optim: adamw(lr: 3e-4, wd: 0.01)
    guard { max_rss: 4GB, max_threads: 2, on_breach: stop_and_checkpoint }
    for step in 1..job.steps {
        batch <- data.sample(job.batch, job.seq_len)
        loss = model.forward(batch).cross_entropy()
        loss.backward()
        optim.step(clip: 1.0)
        every 500 steps { checkpoint(job.dir); eval(job.eval_set) }
    }
}
```

Requires: statements, loops, function calls, and a small expression
language. The runtime maps statements onto the existing Rust driver
(the driver in `fai-train` is the reference semantics).

### 3.3 Lifecycle blocks

```forte-ai
serve fortyx_ai {
    model: registry("fortyx-core", generation: approved)
    provider: fap.llm(name: "fortyx-local")
    limits { max_context: 4096, temperature: 0.8 }
}
```

`serve` blocks are the contract between the Core/App runtimes and FAP:
FAP's LLM abstraction consumes a `serve` endpoint; it never sees
weights, training state, or the training dialect.

## 4. Non-goals and invariants

- **No on-chain execution.** FORTE AI artifacts may be *registered*
  on-chain (hash + metadata) in the future, but never executed by the
  chain's VM.
- **Determinism boundary.** Spec parsing and shape inference are
  deterministic; training math is explicitly not.
- **Guard declarations are mandatory** in any future `train` block —
  a program without an envelope does not run.
- **Data provenance is declarative**: `dataset(...)` references carry
  the dataset's rights record (see DATASET.md); the runtime refuses
  datasets without one.

## 5. Open questions

- Syntax convergence with on-chain FORTE (shared lexer/parser crate?)
  versus a deliberately separate dialect surface.
- Whether `repeat`/composition should be resolved by macro expansion
  to the flat op graph (simple, debuggable) — current leaning: yes.
- A type system for tensor shapes (`Tensor[batch, seq, d]`) checked at
  parse time; valuable once composition lands.
