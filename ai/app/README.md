# FORTYX AI (applied track) — milestone 1 harness

Qwen3-0.6B local inference (GGUF Q4_K_M) + LoRA specialization smoke test,
built on Rust + Candle. Sandbox-only development. All runs are wrapped in a
resource guard (max 2 threads, 4 GB RSS ceiling, wall-clock ceiling, clean
auto-abort). See `APP_MILESTONE1_REPORT.md` for measured results.

## Usage

```sh
cargo build --release

# GGUF inference (greedy), prints tok/s and peak RSS
./target/release/fortyx-ai-app infer --prompt "FORTYX NETWORK is" --max-new 64

# Tokenizer round-trip / efficiency check
./target/release/fortyx-ai-app tokenizer-check \
  --samples "ja:data/train.txt:500;en:models/LICENSE-qwen.txt:800"

# LoRA smoke test: before/after eval + generation, adapter save/restore,
# resume check, memorization overlap check (writes adapters/lora-smoke.*)
MALLOC_ARENA_MAX=2 MALLOC_MMAP_THRESHOLD_=65536 \
  ./target/release/fortyx-ai-app train-lora \
  --steps 12 --resume-steps 4 --eval-windows 8 --gen-tokens 20

# Rebuild the (disjointness-verified) train/eval datasets
python3 scripts/make_datasets.py
```

## Layout

- `src/guard.rs` — resource guard (threads / RSS / wall clock / malloc_trim)
- `src/lora_model.rs` — Qwen3 implementation with LoRA adapters (F32 masters)
- `src/main.rs` — CLI, gradient-checkpointed training step, manual AdamW
- `models/` — Qwen3-0.6B GGUF Q4_K_M + BF16 safetensors + tokenizer (hash-verified)
- `data/` — owner-authored train/eval excerpts + `PROVENANCE.md`
- `adapters/` — trained LoRA adapter + metadata

Weight formats: inference = GGUF Q4_K_M (inference-only); training = BF16
safetensors upcast once to F32 master weights at load (base frozen);
adapters = F32 safetensors. Quantized weights are never trained directly.
