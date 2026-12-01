#!/bin/bash
# Milestone 2 evaluation matrix, run sequentially.
# 1) LoRA (final adapter) full suite, no RAG
# 2) merge -> BF16 GGUF -> Q4_K_M GGUF
# 3) merged BF16 GGUF full suite
# 4) merged Q4 GGUF full suite, no RAG and +RAG
# 5) LoRA + RAG on fact/refusal/json/fap categories
cd ~/workspace/fortyx-ai/app || exit 1
BIN=./target/release/fortyx-ai-app
PY=.forte-venv/bin/python
GGUFPY=work-gguf/gguf-venv/bin/python
QUANT=work-gguf/llama.cpp/build/bin/llama-quantize

echo "=== 1) LoRA final, no RAG $(date +%H:%M:%S) ==="
$BIN eval --backend lora --adapter adapters/final_qa.safetensors --rank 8 --alpha 16 \
  --items eval_items.json --out eval/results/lora_final.json --wall-secs 7200 > eval_lora_final.log 2>&1
echo "exit=$?"; tail -1 eval_lora_final.log
$PY scripts/score_eval.py --items eval_items.json --results eval/results/lora_final.json --label "LoRA final (F32 path, no RAG)"

echo "=== 2) merge + GGUF $(date +%H:%M:%S) ==="
$BIN merge --adapter adapters/final_qa.safetensors --rank 8 --alpha 16 --out-dir merged > merge.log 2>&1
echo "merge exit=$?"; tail -1 merge.log
$GGUFPY scripts/write_merged_gguf.py --merged merged/model.safetensors --out merged/merged_bf16.gguf > write_gguf.log 2>&1
echo "write_gguf exit=$?"; tail -1 write_gguf.log
$QUANT merged/merged_bf16.gguf merged/merged_q4_k_m.gguf Q4_K_M > quantize.log 2>&1
echo "quantize exit=$?"; ls -la merged/

echo "=== 3) merged BF16 GGUF, no RAG $(date +%H:%M:%S) ==="
$BIN eval --backend gguf --model merged/merged_bf16.gguf \
  --items eval_items.json --out eval/results/merged_bf16.json --wall-secs 7200 > eval_merged_bf16.log 2>&1
echo "exit=$?"; tail -1 eval_merged_bf16.log
$PY scripts/score_eval.py --items eval_items.json --results eval/results/merged_bf16.json --label "merged BF16 GGUF (no RAG)"

echo "=== 4a) merged Q4 GGUF, no RAG $(date +%H:%M:%S) ==="
$BIN eval --backend gguf --model merged/merged_q4_k_m.gguf \
  --items eval_items.json --out eval/results/merged_q4.json --wall-secs 7200 > eval_merged_q4.log 2>&1
echo "exit=$?"; tail -1 eval_merged_q4.log
$PY scripts/score_eval.py --items eval_items.json --results eval/results/merged_q4.json --label "merged Q4_K_M GGUF (no RAG)"

echo "=== 4b) merged Q4 GGUF + RAG $(date +%H:%M:%S) ==="
$BIN eval --backend gguf --model merged/merged_q4_k_m.gguf \
  --items eval_items.json --rag-index eval/rag_chunks.json --rag-top 2 \
  --out eval/results/merged_q4_rag.json --wall-secs 7200 > eval_merged_q4_rag.log 2>&1
echo "exit=$?"; tail -1 eval_merged_q4_rag.log
$PY scripts/score_eval.py --items eval_items.json --results eval/results/merged_q4_rag.json --label "merged Q4_K_M GGUF + RAG"

echo "=== 5) LoRA final + RAG (fact categories) $(date +%H:%M:%S) ==="
$BIN eval --backend lora --adapter adapters/final_qa.safetensors --rank 8 --alpha 16 \
  --items eval_items.json --categories network,fyx,fap,refusal,json \
  --rag-index eval/rag_chunks.json --rag-top 2 \
  --out eval/results/lora_final_rag.json --wall-secs 7200 > eval_lora_final_rag.log 2>&1
echo "exit=$?"; tail -1 eval_lora_final_rag.log
$PY scripts/score_eval.py --items eval_items.json --results eval/results/lora_final_rag.json --label "LoRA final + RAG (fact categories)"

echo EVAL_MATRIX_DONE
