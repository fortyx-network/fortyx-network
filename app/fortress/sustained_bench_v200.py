"""Reproducible saturation target: 60-second BFT finalized TPS benchmark.

Unlike execution-only microbenchmarks, this uses signed transactions, the
existing devnet consensus, persistent writes, and head verification. The
pending queue is VIRTUAL (scheduled but not yet signed); it is not a mempool.
Run only on disposable localhost devnets. This is not a WAN or mainnet proof.
"""
from __future__ import annotations
import argparse
import json
import math
import os
from pathlib import Path
import platform
import time

from .core import create_signed_tx, verify_chain
from .crypto import new_wallet
from .network import configure_transport, finalize, finalize_bft, request, _ports
from .storage import load
from .vault import load_signer
from .verified_history import VerifiedHistoryCache


def benchmark(home: Path, *, seconds: int = 60, target_tps: int = 1000,
              txs_per_block: int = 100, base_port: int | None = None,
              concentrated: bool = False) -> dict:
    if type(seconds) is not int or not 3 <= seconds <= 300:
        raise ValueError('duration must be 3..300 seconds; official certification uses 60')
    if target_tps not in (1000, 3000, 5000, 10000):
        raise ValueError('target TPS must be 1k, 3k, 5k or 10k')
    if type(txs_per_block) is not int or not 1 <= txs_per_block <= 100:
        raise ValueError('block size must be 1..100')
    config=load(home/'network.json')
    configure_transport(home if config.get('transport')=='mtls' else None)
    ports=_ports(base_port or config['base_port'],config['validator_count'])
    anchor=request(ports[0],'/chain')
    if anchor['genesis']['hash']!=config['genesis_hash'] or not verify_chain(anchor):
        raise RuntimeError('invalid start chain')
    consensus=finalize_bft if config['consensus']=='bft-lab' else finalize
    faucet=load_signer(home/'wallets'/'faucet.json')
    senders=[new_wallet(config['algorithm']) for _ in range(1 if concentrated else txs_per_block)]
    receivers=[new_wallet(config['algorithm'])['address'] for _ in senders]
    initial_nonce=anchor['state']['nonces'].get(faucet['address'],0)
    funding_each=2*(target_tps*seconds//len(senders)+20)
    if funding_each*len(senders) * 2 > anchor['state']['balances'][faucet['address']]:
        raise RuntimeError('insufficient testnet faucet to pre-fund benchmark')
    funding=[create_signed_tx(faucet,w['address'],funding_each,initial_nonce+i+1)
             for i,w in enumerate(senders)]
    if not consensus(home,funding,ports)['quorum_committed']:
        raise RuntimeError('sender pre-funding did not finalize')
    # Trust each validator's own fully verified, paged baseline independently.
    # Later we validate only newly committed blocks and the final announced
    # state. This avoids unbounded /chain JSON responses during long tests.
    peer_caches=[]
    initial_heads=[]
    for port in ports:
        cache=VerifiedHistoryCache()
        verified=cache.synchronize(port,request)
        peer_caches.append(cache)
        initial_heads.append((len(verified['blocks']), verified['blocks'][-1]['hash'], verified['blocks'][-1]['state_root']))
    if len(set(initial_heads))!=1:
        raise RuntimeError('prefunding caused divergent initial validator heads')
    # The timed window includes every user transaction signature, proposal,
    # agreement, and disk write. Funded-wallet creation lies outside it.
    submitted = confirmed = failures = 0
    timed_batches = []
    measurements = []
    signing_seconds = 0.0
    phase_totals = {}
    queue_samples = []
    next_sample = 0
    sender_nonces=[0] * len(senders)
    pending_max=0; stop_reason='duration_elapsed'; started=time.perf_counter()
    deadline = started + seconds
    while time.perf_counter() < deadline:
        now=time.perf_counter()
        virtual_produced=min(int((now-started)*target_tps),target_tps*seconds)
        backlog=max(0,virtual_produced-submitted)
        if now - started >= next_sample:
            queue_samples.append({"seconds": round(now - started, 3), "virtual_unsent": backlog})
            next_sample = int(now - started) + 1
        pending_max=max(pending_max,backlog)
        if backlog < txs_per_block and (now-started) < seconds-0.05:
            time.sleep(min(0.005, max(0.0001, seconds-(now-started))))
            continue
        if backlog <= 0: continue
        count=min(txs_per_block,backlog)
        signed_begin=time.perf_counter()
        txs=[]
        for index in range(count):
            sender_index = 0 if concentrated else index
            wallet = senders[sender_index]
            sender_nonces[sender_index] += 1
            txs.append(create_signed_tx(wallet, receivers[sender_index], 1, sender_nonces[sender_index]))
        signing_seconds += time.perf_counter()-signed_begin
        began = time.perf_counter()
        if began >= deadline:
            break
        submitted += count
        timings = {}
        try:
            if config['consensus'] == 'bft-lab':
                receipt = consensus(home, txs, ports, timings=timings)
            else:
                receipt = consensus(home, txs, ports)
            if not receipt['quorum_committed']:
                raise RuntimeError('quorum not committed')
        except Exception as exc:
            failures += count
            stop_reason='consensus_error:'+type(exc).__name__
            break
        acknowledged = time.perf_counter()
        if acknowledged <= deadline:
            timed_batches.append((receipt["height"], receipt["hash"], txs))
            measurements.extend([acknowledged - began] * count)
            confirmed += count
            for stage, duration in timings.items():
                phase_totals[stage] = phase_totals.get(stage, 0.0) + duration
    elapsed=time.perf_counter()-started
    measured_window = min(seconds, elapsed)
    # Exact verified heads: never count unverified or divergent confirmations.
    heads=[]
    for port,cache in zip(ports,peer_caches):
        chain=cache.synchronize(port,request)
        heads.append((len(chain['blocks']),chain['blocks'][-1]['hash'],chain['blocks'][-1]['state_root']))
    equal=len(set(heads))==1
    if not equal: raise RuntimeError('validator states diverged')
    for height, block_hash, txs in timed_batches:
        observed = chain['blocks'][height - 1]
        if observed['hash'] != block_hash or observed['transactions'] != txs:
            raise RuntimeError('confirmed batch differs from verified block')
    sorted_lats=sorted(measurements)
    def percentile(f):
        return round(sorted_lats[max(0,math.ceil(f*len(sorted_lats))-1)]*1000,3) if sorted_lats else None
    actual_tps=confirmed/measured_window
    return {'benchmark':'FORTRESS single-host devnet finalized signed transaction saturation',
            'duration_requested_sec':seconds,'duration_actual_sec':round(elapsed,3),
            'target_generated_tps':target_tps,'target_tps_met':seconds==60 and actual_tps>=target_tps and failures==0,
            'confirmed_tps':round(actual_tps,3),'confirmed_transactions':confirmed,
            'measurement_window_sec': round(measured_window, 3),
            'submitted_transactions': submitted, 'failed_transactions': failures,
            'submission_failure_rate': failures / submitted if submitted else None,
            'confirmed_after_deadline': submitted - confirmed - failures,
            'measured_blocks': len(timed_batches),
            'tx_submit_to_quorum_p50_ms': percentile(.5),
            'tx_submit_to_quorum_p95_ms': percentile(.95),
            'coordinator_stage_total_seconds': {stage: round(value, 4)
                                                for stage, value in phase_totals.items()},
            'queue_samples': queue_samples,
            'workload': 'single-sender' if concentrated else 'independent-senders',
            'max_virtual_unsent_backlog':pending_max,
            'final_virtual_unsent_backlog':max(0,int(measured_window*target_tps)-submitted),
            'signature_creation_s_within_window':round(signing_seconds,3),
            'node_heads_equal_and_verified':equal,'validator_count':len(ports),
            'algorithm':config['algorithm'],'consensus':config['consensus'],'transport':config['transport'],
            'host':platform.platform(),'cpu_count':os.cpu_count(),
            'stop_reason':stop_reason,
            'not_measured':'WAN multi-server latency, HSM, byzantine attack, full EVM throughput, independent shard consensus',
            'release_certification':False}


def main(argv=None):
    p=argparse.ArgumentParser(description='FORTRESS sustained DEVNET finalized TPS experiment')
    p.add_argument('--home',required=True,type=Path)
    p.add_argument('--seconds',type=int,default=60)
    p.add_argument('--target-tps',type=int,choices=[1000,3000,5000,10000],default=1000)
    p.add_argument('--txs-per-block',type=int,default=100)
    p.add_argument('--base-port',type=int)
    p.add_argument('--concentrated', action='store_true')
    p.add_argument('--output',type=Path)
    a=p.parse_args(argv)
    result=benchmark(a.home,seconds=a.seconds,target_tps=a.target_tps,
                     txs_per_block=a.txs_per_block,base_port=a.base_port, concentrated=a.concentrated)
    blob=json.dumps(result,ensure_ascii=False,indent=2)
    print(blob)
    if a.output:a.output.write_text(blob+'\n')
    return 0

if __name__=='__main__':raise SystemExit(main())
