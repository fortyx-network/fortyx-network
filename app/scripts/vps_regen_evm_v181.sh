#!/bin/bash
# FORTYX v1.8.1 EVM regenesis on the resident devnet (owner-approved 2026-11-18).
# Never prints key material. Touches only ~/fortyx and fortyx-* pm2 apps.
set -euo pipefail
TS=${TS:?}
F=/home/solbot/fortyx; H=$F/home; ST=$F/staging-v181
BK=/home/solbot/fortyx-backups/pre-evm-regenesis-$TS
OLD=$F/old-chain-pre-evm-$TS
log(){ echo "[$(date '+%H:%M:%S JST')] $*"; }
STAGE=pre
onerr(){ log "ERROR at stage=$STAGE line=$1"; if [ "$STAGE" = pre ]; then pm2 start fortyx-node0 fortyx-node1 fortyx-node2 fortyx-node3 fortyx-dashboard fortyx-explorer >/dev/null; log "old chain restarted (nothing changed)"; else log "RUN rollback_evm.sh TS=$TS"; fi; }
trap 'onerr $LINENO' ERR
cd $F
log "stop fortyx nodes/dashboard/explorer"
pm2 stop fortyx-node0 fortyx-node1 fortyx-node2 fortyx-node3 fortyx-dashboard fortyx-explorer >/dev/null
sleep 2
log "full backup -> $BK"
mkdir -p $BK; chmod 700 $BK
tar -C $F -cf $BK/fortyx-full.tar home bin app ecosystem.config.js ops tsproxy.py
cp -p /home/solbot/.pm2/dump.pm2 $BK/dump.pm2
( cd $F && find home bin app ecosystem.config.js ops tsproxy.py -type f -print0 | sort -z | xargs -0 sha256sum ) > $BK/files.sha256
sha256sum /home/solbot/.pm2/dump.pm2 | sed 's#/home/solbot/.pm2/##' >> $BK/files.sha256
# secret-free subset for off-host copy (no validator keys, wallets, TLS)
tar -C $F -cf $BK/fortyx-nosecrets.tar --exclude='home/tls' --exclude='home/wallets' --exclude='validator.json' \
   --exclude='home-*' home bin ecosystem.config.js ops tsproxy.py
cp -p /home/solbot/.pm2/dump.pm2 $BK/dump.pm2.copy
( cd $BK && sha256sum fortyx-full.tar fortyx-nosecrets.tar dump.pm2 > archives.sha256 )
# verify: extract listing count matches file count
n1=$(tar -tf $BK/fortyx-full.tar | grep -vc '/$'); n2=$(grep -vc 'dump.pm2' $BK/files.sha256)
log "backup files: tar=$n1 manifest=$n2"; [ "$n1" = "$n2" ]
log "generate EVM genesis with fortress-core-cli (v1.8.1)"
python3 $ST/gen_inputs.py $H/node0/chain.json $ST/gen_in_off.json $ST/gen_in_on.json
$ST/fortress-core-cli genesis --input $ST/gen_in_off.json > $ST/gen_off.json
$ST/fortress-core-cli genesis --input $ST/gen_in_on.json > $ST/gen_on.json
python3 $ST/gen_check.py $H/node0/chain.json $ST/gen_off.json $ST/gen_on.json $ST/new_chain.json
STAGE=post
log "move old chain data aside -> $OLD"
mkdir -p $OLD
for i in 0 1 2 3; do mkdir -p $OLD/node$i
  for f in chain.kv.sqlite3 chain.kv.sqlite3-wal chain.kv.sqlite3-shm chain.json locks.json bft.json security-events.jsonl; do
    [ -e $H/node$i/$f ] && mv $H/node$i/$f $OLD/node$i/; done; done
for f in explorer-index.sqlite3 faucet_claims_v13.sqlite3 p2p_status.json; do [ -e $H/$f ] && mv $H/$f $OLD/; done
cp -p $H/network.json $OLD/network.json
log "write new genesis into node homes (keys untouched)"
python3 $ST/write_homes.py $H $ST/new_chain.json
log "install v1.8.1 binaries + app"
cp -p bin/fortress-node bin/fortress-node.v1.7.8.bak
install -m 755 $ST/fortress-node bin/fortress-node.new && mv bin/fortress-node.new bin/fortress-node
install -m 755 $ST/fortress-evm-rpc bin/fortress-evm-rpc
install -m 755 $ST/fortress-core-cli bin/fortress-core-cli
mv app app-v1.7.8-old
mkdir app && (cd $ST && python3 -m zipfile -e FORTYX_NETWORK_SERVICES_v1.8.1_20261118.zip unz) && cp -a $ST/unz/FORTYX_NETWORK_SERVICES_v1.8.1_20261118/. app/
mkdir -p app/rust/fortress-stark/target/release app/rust/fortress-evm-revm/target/release
cp -p app-v1.7.8-old/rust/fortress-stark/target/release/stark_runner app/rust/fortress-stark/target/release/
install -m 755 $ST/revm_exec app/rust/fortress-evm-revm/target/release/revm_exec
cp -p ecosystem.config.js ecosystem.config.js.bak-pre-evm-$TS
cp $ST/ecosystem.config.js ecosystem.config.js
log "start"
pm2 start ecosystem.config.js --only fortyx-node0,fortyx-node1,fortyx-node2,fortyx-node3 >/dev/null
sleep 4
pm2 start ecosystem.config.js --only fortyx-dashboard,fortyx-explorer,fortyx-evm-rpc >/dev/null
sleep 3
pm2 jlist | python3 -c "import json,sys;[print(p['name'],p['pm2_env']['status'],p['pm2_env']['restart_time']) for p in json.load(sys.stdin) if p['name'].startswith('fortyx-')]"
log "done TS=$TS"
