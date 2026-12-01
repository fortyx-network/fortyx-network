#!/bin/bash
# Milestone 2 grid stage 2: rank at the stage-1 best LR.
# alpha = 2*rank (scale held at 2 to isolate capacity), seq 64, 8 steps.
# Usage: run_grid_stage2.sh <best_lr>
cd ~/workspace/fortyx-ai/app || exit 1
LR=${1:?best lr required}
mkdir -p adapters grid_logs
for rank in 4 16; do
  alpha=$((2 * rank))
  name="s2_r${rank}_lr${LR}"
  echo "=== $name $(date +%H:%M:%S) ==="
  ./target/release/fortyx-ai-app train-lora \
    --train data/qa_train.txt --eval data/qa_eval.txt \
    --steps 8 --resume-steps 0 --gen-tokens 8 --eval-windows 16 \
    --lr "$LR" --rank "$rank" --alpha "$alpha" --seq-len 64 --seed 42 \
    --skip-restore --wall-secs 3600 \
    --out "adapters/grid_${name}.safetensors" \
    > "grid_logs/${name}.log" 2>&1
  echo "exit=$? $name"
  grep -E "EVAL\[after\]|SUMMARY" "grid_logs/${name}.log" | tail -2
done
echo GRID_STAGE2_DONE
