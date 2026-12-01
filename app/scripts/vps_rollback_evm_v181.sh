#!/bin/bash
# Restore the pre-EVM FORTYX chain (v1.7.8, genesis d8e89a98...). Keys were never moved.
set -euo pipefail
TS=${TS:?}; F=/home/solbot/fortyx; H=$F/home; OLD=$F/old-chain-pre-evm-$TS
log(){ echo "[$(date '+%H:%M:%S JST')] $*"; }
pm2 stop fortyx-node0 fortyx-node1 fortyx-node2 fortyx-node3 fortyx-dashboard fortyx-explorer >/dev/null 2>&1 || true
pm2 delete fortyx-evm-rpc >/dev/null 2>&1 || true
EVMOUT=$F/evm-chain-failed-$(date +%Y%m%d-%H%M%S); mkdir -p $EVMOUT
for i in 0 1 2 3; do mkdir -p $EVMOUT/node$i
  for f in chain.kv.sqlite3 chain.kv.sqlite3-wal chain.kv.sqlite3-shm chain.json locks.json bft.json security-events.jsonl; do
    [ -e $H/node$i/$f ] && mv $H/node$i/$f $EVMOUT/node$i/; done
  for f in $OLD/node$i/*; do [ -e "$f" ] && cp -p "$f" $H/node$i/; done; done
for f in explorer-index.sqlite3 faucet_claims_v13.sqlite3 p2p_status.json; do [ -e $H/$f ] && mv $H/$f $EVMOUT/; [ -e $OLD/$f ] && cp -p $OLD/$f $H/; done
cp -p $H/network.json $EVMOUT/; cp -p $OLD/network.json $H/network.json
[ -e $F/bin/fortress-node.v1.7.8.bak ] && cp -p $F/bin/fortress-node.v1.7.8.bak $F/bin/fortress-node
if [ -d $F/app-v1.7.8-old ]; then mv $F/app $EVMOUT/app-v1.8.1; mv $F/app-v1.7.8-old $F/app; fi
cp -p $F/ecosystem.config.js.bak-pre-evm-$TS $F/ecosystem.config.js
pm2 start $F/ecosystem.config.js --only fortyx-node0,fortyx-node1,fortyx-node2,fortyx-node3 >/dev/null; sleep 4
pm2 start $F/ecosystem.config.js --only fortyx-dashboard,fortyx-explorer >/dev/null
pm2 save >/dev/null
log "rolled back; failed EVM data kept in $EVMOUT"
