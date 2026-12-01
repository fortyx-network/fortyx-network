"""Honest execution-only microbench: no signing/BFT/disk/network in timed phase."""
from __future__ import annotations
import argparse
import json
import statistics
from time import perf_counter

from .core import make_genesis, create_signed_tx
from .crypto import new_wallet
from .dual_parallel import DualShardEngine
from .parallel import execute_transactions


def bench(count=40, repeats=3, workers=8):
    if type(count) is not int or not 1 <= count <= 100:
        raise ValueError('count must be 1..100')
    if type(repeats) is not int or not 1 <= repeats <= 10:
        raise ValueError('repeats must be 1..10')
    faucet = new_wallet()
    validators = [new_wallet() for _ in range(4)]
    senders = [new_wallet() for _ in range(count)]
    receivers = [new_wallet() for _ in range(count)]
    chain = make_genesis(faucet['address'], [{'algorithm':v['algorithm'], 'public_key':v['public_key']} for v in validators])
    state = chain['state']
    for sender in senders:
        state['balances'][sender['address']] = 1000
    state['balances'][faucet['address']] -= 1000 * count
    txs = [create_signed_tx(s,r['address'],10,1) for s,r in zip(senders,receivers)]
    expected, _ = execute_transactions(state, txs, block_height=1, workers=1, backend='serial')
    results={}
    for mode in ('serial','dual-thread','dual-process'):
        times=[]
        if mode=='serial':
            def execute(): return execute_transactions(state,txs,block_height=1,workers=1,backend='serial')[0]
            execute()  # warm up
            for _ in range(repeats):
                tick=perf_counter(); result=execute(); times.append(perf_counter()-tick)
                assert result==expected
        else:
            with DualShardEngine(shards=4,workers=workers,backend=mode.split('-')[1]) as engine:
                assert engine.execute(state,txs,block_height=1)[0]==expected  # warm up
                for _ in range(repeats):
                    tick=perf_counter(); result,_=engine.execute(state,txs,block_height=1)
                    times.append(perf_counter()-tick)
                    assert result==expected
        median=statistics.median(times)
        results[mode]={'median_seconds':round(median,6), 'execution_only_tps':round(count/median,2)}
    return {'transactions_per_batch':count,'repeats':repeats,'workers':workers,
            'scope':'signature verification/state execution only; no signing, BFT, network or disk commit',
            'full_chain_confirmed_tps':None,'modes':results,'states_match':True}


def main():
    ap=argparse.ArgumentParser()
    ap.add_argument('--count',type=int,default=40)
    ap.add_argument('--repeats',type=int,default=3)
    ap.add_argument('--workers',type=int,default=8)
    args=ap.parse_args()
    print(json.dumps(bench(args.count,args.repeats,args.workers),indent=2))


if __name__=='__main__': main()
