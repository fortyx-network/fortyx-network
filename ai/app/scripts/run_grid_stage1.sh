#!/bin/bash
# Milestone 2 hyperparameter grid, stage 1: learning rate.
# Fixed: rank 8, alpha 16 (scale 2), seq 64, seed 42, QA data,
# 8 steps, eval-windows 16, skip-restore. Metric: EVAL[after] eval_ppl
# on data/qa_eval.txt (held-out documents).
cd ~/workspace/fortyx-ai/app || exit 1
mkdir -p adapters grid_logs
for lr in 0.0005 0.001 0.002; do
  name="s1_lr${lr}"
  echo "=== $name $(date +%H:%M:%S) ==="
  ./target/release/fortyx-ai-app train-lora \
    --train data/qa_train.txt --eval data/qa_eval.txt \
    --steps 8 --resume-steps 0 --gen-tokens 8 --eval-windows 16 \
    --lr "$lr" --rank 8 --alpha 16 --seq-len 64 --seed 42 \
    --skip-restore --wall-secs 3600 \
    --out "adapters/grid_${name}.safetensors" \
    > "grid_logs/${name}.log" 2>&1
  echo "exit=$? $name"
  grep -E "EVAL\[after\]|SUMMARY" "grid_logs/${name}.log" | tail -2
done
echo GRID_STAGE1_DONE
