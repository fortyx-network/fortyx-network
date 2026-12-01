"""Repeatable execution-only throughput comparison, NOT end-to-end chain TPS."""
from __future__ import annotations
import argparse
import json
import statistics
import time
from .crypto import new_wallet, digest
from .core import make_genesis, create_signed_tx, local_finalize
from .parallel import execute_transactions


def measure(count: int=60, repeats: int=2) -> dict:
    if not 1 <= count <= 100 or not 1 <= repeats <= 10:
        raise ValueError('count 1..100 and repeats 1..10')
    faucet = new_wallet()
    validators=[new_wallet() for _ in range(4)]
    genesis = make_genesis(faucet['address'], [{'algorithm':w['algorithm'],'public_key':w['public_key']} for w in validators])
    senders=[new_wallet() for _ in range(count)]
    receivers=[new_wallet() for _ in range(count)]
    funding=[create_signed_tx(faucet,s['address'],100,i+1) for i,s in enumerate(senders)]
    local_finalize(genesis, funding, validators)
    txs=[create_signed_tx(s,r['address'],1,1) for s,r in zip(senders,receivers)]
    results=[]
    reference, _ = execute_transactions(genesis['state'],txs,block_height=2,backend='serial',workers=1)
    expected = digest(reference)
    for mode in ('serial','thread','process','shard-thread','shard-process'):
        elapsed=[]
        for _ in range(repeats):
            begin=time.perf_counter()
            actual,_=execute_transactions(genesis['state'],txs,block_height=2,backend=mode,workers=4)
            elapsed.append(time.perf_counter()-begin)
            if digest(actual)!=expected:
                raise AssertionError('state diverged between modes')
        median=statistics.median(elapsed)
        results.append({'backend':mode,'median_seconds':round(median,5),
                        'execution_only_tps':round(count/median,2), 'state_matches_serial':True})
    return {'environment':'single host; local Ed25519; in-memory executor',
            'count':count,'repeats':repeats,'benchmarks':results,
            'warning':'NOT full-chain TPS: signature creation, network BFT, DB persistence and WAN latency excluded; processes startup included'}


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--count',type=int,default=60)
    parser.add_argument('--repeats',type=int,default=2)
    args=parser.parse_args()
    print(json.dumps(measure(args.count,args.repeats),ensure_ascii=False,indent=2))

if __name__ == '__main__': main()
