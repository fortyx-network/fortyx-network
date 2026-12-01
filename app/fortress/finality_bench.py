"""Full local commit benchmark: signatures, all validators, consensus and disk IO.

Runs against an already-started 4/7-node devnet. Never a public-network TPS claim.
Includes state verification; excludes key generation / initial funding setup.
"""
from __future__ import annotations
import argparse
import json
import math
import time
from pathlib import Path
from .core import create_signed_tx, verify_chain
from .crypto import new_wallet
from .storage import load
from .network import (configure_transport, finalize, finalize_bft,
                      request, _ports)


def measure(home: Path, blocks: int = 4, tx_count: int = 30, base_port: int | None = None) -> dict:
    if not 1 <= blocks <= 20 or not 1 <= tx_count <= 100:
        raise ValueError('blocks 1..20 and transactions/block 1..100')
    config = load(home/'network.json')
    configure_transport(home if config.get('transport') == 'mtls' else None)
    ports = _ports(base_port or config['base_port'], config['validator_count'])
    anchor = request(ports[0],'/chain')
    if anchor['genesis']['hash'] != config['genesis_hash'] or not verify_chain(anchor):
        raise ValueError('untrusted chain before benchmark')
    coordinator = load(home/'wallets'/'faucet.json')
    senders = [new_wallet(config['algorithm']) for _ in range(tx_count)]
    recipients = [new_wallet(config['algorithm'])['address'] for _ in range(tx_count)]
    # Setup: one funded account per transaction makes execution independent.
    nonce = anchor['state']['nonces'].get(coordinator['address'],0)
    allocation = blocks*3 + 10
    funding = []
    for wallet in senders:
        nonce += 1
        funding.append(create_signed_tx(coordinator,wallet['address'],allocation,nonce))
    consensus = finalize_bft if config.get('consensus') == 'bft-lab' else finalize
    preparation = consensus(home,funding,ports)
    if not preparation['quorum_committed']:
        raise RuntimeError('funding failed to commit; resume before retry')
    durations = []
    heights = []
    for height_index in range(blocks):
        txs = [create_signed_tx(w, rec, 1, height_index+1) for w,rec in zip(senders,recipients)]
        began = time.perf_counter()
        receipt = consensus(home,txs,ports)
        elapsed = time.perf_counter() - began
        if not receipt['quorum_committed']:
            raise RuntimeError('benchmark block did not reach quorum')
        durations.append(elapsed)
        heights.append(receipt['height'])
    # Compare hashes/state across all running validator peers.
    states = [request(port,'/chain') for port in ports]
    for s in states:
        if not verify_chain(s): raise RuntimeError('invalid chain after measurement')
    latest_hashes = [s['blocks'][-1]['hash'] for s in states]
    roots = [s['blocks'][-1]['state_root'] for s in states]
    if len(set(latest_hashes)) != 1 or len(set(roots)) != 1:
        raise RuntimeError('validator root divergence')
    times_sorted = sorted(durations)
    def percentile(frac):
        return times_sorted[max(0,math.ceil(frac * len(times_sorted))-1)]
    elapsed = sum(durations)
    return {'type':'locally finalized, not Internet or mainnet TPS',
            'mode': config.get('consensus','single-round'), 'transport':config.get('transport'),
            'nodes':len(ports),'transactions_per_block':tx_count,'measured_blocks':blocks,
            'confirmed_transactions':blocks*tx_count,'total_finality_seconds':round(elapsed,5),
            'confirmed_tps':round((blocks*tx_count)/elapsed,2),
            'finality_p50_ms':round(percentile(.5)*1000,2),
            'finality_p95_ms':round(percentile(.95)*1000,2),
            'min_latency_ms':round(times_sorted[0]*1000,2),
            'max_latency_ms':round(times_sorted[-1]*1000,2),
            'divergence_count':0,'failure_count':0,'heights':heights,
            'excludes':'key generation, transaction signing, initial sender funding; includes quorum/commit/persistence'}


def main(argv=None):
    p=argparse.ArgumentParser(description='Local multi-validator finalized TPS benchmark')
    p.add_argument('--home',default='.fortress-network')
    p.add_argument('--blocks',type=int,default=4)
    p.add_argument('--transactions',type=int,default=30)
    p.add_argument('--base-port',type=int)
    a=p.parse_args(argv)
    print(json.dumps(measure(Path(a.home),a.blocks,a.transactions,a.base_port),indent=2))

if __name__=='__main__': main()
