"""Sharded-state execution lab: shard ownership, conflict waves, atomic staging.

This uses distinct worker *processes* when requested, but all shards still share
one coordinator and a common consensus ledger. It is not distributed sharding,
and there is no cross-shard consensus, asynchronous finality, or production 2PC.
"""
from __future__ import annotations
import copy
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor
from multiprocessing import get_context
from .parallel import _resources, _project, _execute_isolated, _combine, execution_plan
from .sharding import partition


def sharded_execute(state: dict, txs: list[dict], *, block_height: int,
                    shard_count: int = 4, workers: int = 4,
                    backend: str = 'process') -> tuple[dict, dict]:
    """Deterministically stage isolated writes and merge after all workers pass.

    Each tx is scheduled on sender's owning lane, but cross-shard updates are
    staged atomically by the coordinator. A failed tx rejects the full batch.
    This function never mutates its input state.
    """
    if type(workers) is not int or not 1 <= workers <= 16:
        raise ValueError('workers must be 1..16')
    if backend not in ('process', 'thread', 'serial'):
        raise ValueError('backend must be process, thread, or serial')
    plan = execution_plan(txs, shard_count=shard_count, state=state)
    plan['mode'] = 'single-coordinator sharded-process lab (not distributed consensus)'
    plan['selected_runtime_backend'] = backend
    plan['shard_ownership'] = [partition(tx['sender'], shard_count) for tx in txs]
    plan['cross_shard_atomic_staged'] = plan['cross_shard_transfers']
    from .core import apply_tx
    candidate = copy.deepcopy(state)
    if backend == 'serial' or workers == 1 or plan['peak_parallel'] < 2:
        for tx in txs:
            apply_tx(candidate, tx, block_height=block_height)
        return candidate, plan
    pool_type = ProcessPoolExecutor if backend == 'process' else ThreadPoolExecutor
    kwargs = {'max_workers': min(workers, shard_count)}
    if backend == 'process':
        kwargs['mp_context'] = get_context('spawn')
    with pool_type(**kwargs) as pool:
        for wave in plan['waves']:
            # No worker receives a mutable pointer to the candidate state.
            # Fix each wave's dependency declarations before any write is merged.
            # This is vital for contracts whose static call graph touches other
            # contracts' state, and also eliminates redundant graph traversals.
            accesses = {i: _resources(txs[i], candidate) for i in wave}
            tasks = [(i, _project(candidate, accesses[i]), txs[i], block_height,
                      accesses[i]) for i in wave]
            futures = [pool.submit(_execute_isolated, task) for task in tasks]
            results = [f.result() for f in futures]
            for i, result in sorted(results, key=lambda entry: entry[0]):
                _combine(candidate, result, accesses[i])
    return candidate, plan
