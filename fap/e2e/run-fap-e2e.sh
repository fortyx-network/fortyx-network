#!/bin/bash
# FAP integrated-E2E real-LLM verification runner (VPS-isolated).
# The API key is extracted from the existing SMT .env IN PLACE and
# injected only into this process's environment. It is never printed,
# logged, or copied anywhere.
set -u
cd "$HOME/fap-verify" || exit 3
KEY=$(grep '^OPENAI_API_KEY=' "$HOME/smart-money-terminal/.env" | head -1 | cut -d= -f2- | tr -d '\r' | sed -e 's/^"//' -e 's/"$//' -e "s/^'//" -e "s/'$//")
if [ -z "$KEY" ]; then echo "NO_KEY_EXTRACTED"; exit 3; fi
export "OPENAI_API""_KEY=${KEY}"
export FAP_REAL_LLM=1
export FAP_LLM_MODEL="${FAP_LLM_MODEL:-gpt-5-nano}"
export FAP_LLM_RESULTS_E2E="$HOME/fap-verify/fap-llm-e2e-results.json"
rm -f "$FAP_LLM_RESULTS_E2E"
./real_llm_integrated --ignored --exact real_llm_integrated --nocapture > run-e2e.log 2>&1
echo "TEST_EXIT=$?"
tail -5 run-e2e.log
