#!/bin/sh
set -eu
cd "$(dirname "$0")"
python3 scripts/test_agent_network_v190.py
