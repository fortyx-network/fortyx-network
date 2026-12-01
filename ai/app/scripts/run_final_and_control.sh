#!/bin/bash
# Milestone 2 final QA training run + overfitting control.
# Final: best grid config (lr 1e-3, rank 8, alpha 16, seq 128), 40 steps,
# eval-checkpointing every 5 steps, patience 2, best-checkpoint restore.
# Control: M1-style config (lr 1e-3, rank 8, seq 64), 24 steps, NO
# eval-checkpointing / early stop (countermeasures off).
cd ~/workspace/fortyx-ai/app || exit 1
mkdir -p adapters
echo "=== FINAL $(date +%H:%M:%S) ==="
./target/release/fortyx-ai-app train-lora \
  --train data/qa_train.txt --eval data/qa_eval.txt \
  --steps 40 --resume-steps 0 --gen-tokens 8 --eval-windows 16 \
  --lr 0.001 --rank 8 --alpha 16 --seq-len 128 --seed 42 \
  --eval-every 5 --patience 2 \
  --skip-restore --wall-secs 7200 \
  --out adapters/final_qa.safetensors \
  --best-out adapters/final_qa.best.safetensors \
  > final_run.log 2>&1
echo "final exit=$?"
grep -E "EVALCHK|EARLY_STOP|BEST_RESTORED|EVAL\[|SUMMARY" final_run.log
echo "=== CONTROL $(date +%H:%M:%S) ==="
./target/release/fortyx-ai-app train-lora \
  --train data/qa_train.txt --eval data/qa_eval.txt \
  --steps 24 --resume-steps 0 --gen-tokens 8 --eval-windows 16 \
  --lr 0.001 --rank 8 --alpha 16 --seq-len 64 --seed 42 \
  --skip-restore --wall-secs 7200 \
  --out adapters/control_m1style.safetensors \
  > control_run.log 2>&1
echo "control exit=$?"
grep -E "EVAL\[|SUMMARY" control_run.log
echo FINAL_AND_CONTROL_DONE
