#!/bin/bash
# Post-PPL pipeline: merge mix adapter -> BF16 GGUF -> Q4 -> 6 eval runs -> score.
set -x
cd ~/workspace/fortyx-ai/app
APP=./target/release/fortyx-ai-app

# 1. merge (peak ~4.8 GB; must run alone)
$APP merge --adapter adapters/mix_qa.best.safetensors --out-dir merged_mix --rank 8 --alpha 16
ls -la merged_mix/

# 2. BF16 GGUF (torch-free writer)
work-gguf/gguf-venv/bin/python scripts/write_merged_gguf.py --merged merged_mix/model.safetensors --out merged_mix/merged_bf16.gguf

# 3. Q4_K_M quantize
work-gguf/llama.cpp/build/bin/llama-quantize merged_mix/merged_bf16.gguf merged_mix/merged_q4_k_m.gguf Q4_K_M
ls -la merged_mix/

# 4. evals (GGUF backend)
$APP eval --backend gguf --model models/qwen3-0.6b-q4_k_m.gguf --items eval_items_en.json --out eval/results/base_en.json
$APP eval --backend gguf --model models/qwen3-0.6b-q4_k_m.gguf --items eval_items_en.json --rag-index eval/rag_chunks_en.json --out eval/results/base_en_rag.json
$APP eval --backend gguf --model merged_mix/merged_q4_k_m.gguf --items eval_items_en.json --out eval/results/mixq4_en.json
$APP eval --backend gguf --model merged_mix/merged_q4_k_m.gguf --items eval_items_en.json --rag-index eval/rag_chunks_en.json --out eval/results/mixq4_en_rag.json
$APP eval --backend gguf --model merged_mix/merged_q4_k_m.gguf --items eval_items.json --out eval/results/mixq4_ja.json
$APP eval --backend gguf --model merged_mix/merged_q4_k_m.gguf --items eval_items.json --rag-index eval/rag_chunks.json --out eval/results/mixq4_ja_rag.json

# 5. score everything
PY=.forte-venv/bin/python
$PY scripts/score_eval.py --items eval_items_en.json --results eval/results/base_en.json
$PY scripts/score_eval.py --items eval_items_en.json --results eval/results/base_en_rag.json
$PY scripts/score_eval.py --items eval_items_en.json --results eval/results/mixq4_en.json
$PY scripts/score_eval.py --items eval_items_en.json --results eval/results/mixq4_en_rag.json
$PY scripts/score_eval.py --items eval_items.json --results eval/results/mixq4_ja.json
$PY scripts/score_eval.py --items eval_items.json --results eval/results/mixq4_ja_rag.json
echo PIPELINE_DONE
