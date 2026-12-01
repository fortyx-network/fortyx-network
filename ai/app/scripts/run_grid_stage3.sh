#!/bin/bash
# Milestone 2 grid stage 3: sequence length 128 at best (lr, rank).
# 6 steps (seq 128 steps cost ~2x seq 64). alpha = 2*rank.
# Usage: run_grid_stage3.sh <best_lr> <best_rank>
cd ~/workspace/fortyx-ai/app || exit 1
LR=${1:?best lr required}
RANK=${2:?best rank required}
ALPHA=$((2 * RANK))
mkdir -p adapters grid_logs
name="s3_seq128_r${RANK}_lr${LR}"
echo "=== $name $(date +%H:%M:%S) ==="
./target/release/fortyx-ai-app train-lora \
  --train data/qa_train.txt --eval data/qa_eval.txt \
  --steps 6 --resume-steps 0 --gen-tokens 8 --eval-windows 16 \
  --lr "$LR" --rank "$RANK" --alpha "$ALPHA" --seq-len 128 --seed 42 \
  --skip-restore --wall-secs 3600 \
  --out "adapters/grid_${name}.safetensors" \
  > "grid_logs/${name}.log" 2>&1
echo "exit=$? $name"
grep -E "EVAL\[after\]|SUMMARY" "grid_logs/${name}.log" | tail -2
echo GRID_STAGE3_DONE
