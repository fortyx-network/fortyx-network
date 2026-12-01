#!/bin/bash
# Restore the pre-Stage-4 FORTYX chain (v1.8.1, genesis 38e3a669...). Keys were never moved.
set -euo pipefail
TS=${TS:?}; F=/home/solbot/fortyx; H=$F/home; OLD=$F/old-chain-pre-stage4-$TS
BK=/home/solbot/fortyx-backups/pre-stage4-regenesis-$TS
log(){ echo "[$(date '+%H:%M:%S JST')] $*"; }
pm2 stop fortyx-node0 fortyx-node1 fortyx-node2 fortyx-node3 fortyx-dashboard fortyx-explorer fortyx-evm-rpc >/dev/null 2>&1 || true
S4OUT=$F/stage4-chain-failed-$(date +%Y%m%d-%H%M%S); mkdir -p $S4OUT
for i in 0 1 2 3; do mkdir -p $S4OUT/node$i
  for f in chain.kv.sqlite3 chain.kv.sqlite3-wal chain.kv.sqlite3-shm chain.json locks.json bft.json security-events.jsonl; do
    [ -e $H/node$i/$f ] && mv $H/node$i/$f $S4OUT/node$i/; done
  for f in $OLD/node$i/*; do [ -e "$f" ] && cp -p "$f" $H/node$i/; done; done
for f in explorer-index.sqlite3 faucet_claims_v13.sqlite3 p2p_status.json dashboard-light-checkpoint.json; do [ -e $H/$f ] && mv $H/$f $S4OUT/; [ -e $OLD/$f ] && cp -p $OLD/$f $H/; done
cp -p $H/network.json $S4OUT/; cp -p $OLD/network.json $H/network.json
for b in fortress-node fortress-evm-rpc fortress-core-cli; do
  [ -e $F/bin/$b.v181.bak ] && cp -p $F/bin/$b.v181.bak $F/bin/$b; done
for f in core.py exec_engine.py forte_contract.py forte_runtime.py parallel_exec.py sharding.py; do
  [ -e $BK/py6-orig/$f ] && cp -p $BK/py6-orig/$f $F/app/fortress/$f
  rm -f $F/app/fortress/__pycache__/${f%.py}.cpython-*.pyc; done
pm2 start $F/ecosystem.config.js --only fortyx-node0,fortyx-node1,fortyx-node2,fortyx-node3 >/dev/null; sleep 4
pm2 start $F/ecosystem.config.js --only fortyx-dashboard,fortyx-explorer,fortyx-evm-rpc >/dev/null
pm2 save >/dev/null
log "rolled back to genesis 38e3a669 (v1.8.1); failed Stage 4 data kept in $S4OUT"
