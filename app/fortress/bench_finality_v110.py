"""Local end-to-end signing+consensus benchmark; excludes prefunding and keygen.

This measures FINALIZED tx, not mere Python execution speed. It keeps the
existing consensus block bound at 100 and fails if validator heads diverge.
"""
from __future__ import annotations
import argparse
import json
import math
from pathlib import Path
import statistics
import time

from .crypto import new_wallet
from .core import create_signed_tx, verify_chain
from .network import request, finalize_bft, finalize, configure_transport, _ports
from .storage import load
from .vault import load_signer


def bench(home: Path, *, blocks: int = 3, per_block: int = 20, base_port: int | None = None):
    if not (1 <= blocks <= 25 and 1 <= per_block <= 100):
        raise ValueError('blocks 1..25; per_block 1..100')
    cfg=load(home/'network.json')
    configure_transport(home if cfg.get('transport')=='mtls' else None)
    ports=_ports(base_port or cfg['base_port'], cfg['validator_count'])
    chain=request(ports[0],'/chain')
    if chain['genesis']['hash'] != cfg['genesis_hash'] or not verify_chain(chain):
        raise ValueError('invalid initial chain')
    alice=load_signer(home/'wallets'/'faucet.json')
    recipients=[new_wallet(cfg['algorithm'])['address'] for _ in range(per_block)]
    funds=chain['state']['balances'][alice['address']]
    cost=blocks*per_block*2
    if funds<cost:
        raise ValueError('insufficient faucet for benchmark')
    nonce=chain['state']['nonces'].get(alice['address'],0)
    consensus=finalize_bft if cfg['consensus']=='bft-lab' else finalize
    durations=[]; signing_durations=[]; receipts=[]; failed=0
    for _ in range(blocks):
        started=time.perf_counter()
        txs=[]
        for recipient in recipients:
            nonce+=1
            txs.append(create_signed_tx(alice,recipient,1,nonce))
        signing_durations.append(time.perf_counter()-started)
        try:
            result=consensus(home,txs,ports)
            if not result['quorum_committed']:
                raise RuntimeError('quorum did not commit; recovery required')
            receipts.append(result)
        except Exception:
            failed+=per_block
            raise
        durations.append(time.perf_counter()-started)
    heads=[]
    for port in ports:
        try:
            result=request(port,'/chain')
            if not verify_chain(result):raise ValueError('invalid peer chain')
            heads.append((result['blocks'][-1]['hash'],result['blocks'][-1]['state_root']))
        except Exception as exc:
            raise ValueError('peer state read failed; benchmark invalid') from exc
    if len(set(heads)) != 1:raise ValueError('validator head divergence')
    total=sum(durations)
    values=sorted(durations)
    def pct(f):return values[max(0,math.ceil(f*len(values))-1)]
    return {
        'measurement':'localhost finality throughput incl signed-tx generation, BFT and persistence',
        'algorithm':cfg['algorithm'],'consensus':cfg['consensus'],'transport':cfg['transport'],
        'validators':len(ports),'blocks':blocks,'tx_per_block':per_block,
        'confirmed_transactions':blocks*per_block,'failed_transactions':failed,
        'confirmed_tps':round(blocks*per_block/total,2),
        'block_finality_p50_ms':round(pct(.5)*1000,2),'block_finality_p95_ms':round(pct(.95)*1000,2),
        'signing_time_ms_total':round(sum(signing_durations)*1000,2),
        'max_batch_queue':per_block,'node_state_match':True,
        'not_measured':'multi-host WAN, sustained 60s, load-generator latency, validator HSM, adversarial conditions'}


def main(argv=None):
    p=argparse.ArgumentParser(description='FORTRESS v1.1 actual consensus benchmark')
    p.add_argument('--home',type=Path,required=True)
    p.add_argument('--blocks',type=int,default=3)
    p.add_argument('--transactions',type=int,default=20)
    p.add_argument('--base-port',type=int)
    p.add_argument('--output',type=Path)
    a=p.parse_args(argv)
    result=bench(a.home,blocks=a.blocks,per_block=a.transactions,base_port=a.base_port)
    blob=json.dumps(result,indent=2)
    if a.output:a.output.write_text(blob+'\n')
    print(blob)

if __name__=='__main__':main()
