#!/bin/bash
cd ~/workspace/fortyx-ai/app
./target/release/fortyx-ai-app train-lora --base models/model.safetensors --train data/qa_train_mix.txt --eval data/qa_eval_en.txt --steps 0 --lr 0.001 --rank 8 --alpha 16 --seq-len 128 --seed 42 --out /tmp/ppl_dummy_d.safetensors --init-adapter adapters/final_qa.safetensors 2>&1 | grep -E "EVAL\[before\]|SUMMARY"
echo D_DONE
