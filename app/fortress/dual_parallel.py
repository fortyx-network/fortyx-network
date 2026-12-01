"""Experimental dual-level scheduler: address shards AND parallel transactions.

All workers run on ONE machine under ONE canonical BFT ledger. This is NOT
multi-host distributed sharding. Cross-shard writes are validated and merged
atomically by the coordinator; there is no independent shard finality.

The process backend runs CPU work across multiple processes; thread backend
is useful for native crypto that releases the GIL. Pools remain alive across
blocks when used via DualShardEngine, avoiding spawn overhead per block.
"""
from __future__ import annotations

import copy
import os
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor
from multiprocessing import get_context

from .parallel import _resources, _project, _execute_isolated, _combine, execution_plan
from .sharding import partition


class DualShardEngine:
    def __init__(self, *, shards: int = 4, workers: int = 8, backend: str = 'thread'):
        if type(shards) is not int or not 1 <= shards <= 16:
            raise ValueError('shards must be 1..16')
        if type(workers) is not int or not 1 <= workers <= 16:
            raise ValueError('workers must be 1..16')
        if backend not in ('thread', 'process'):
            raise ValueError('backend must be thread or process')
        self.shards = shards
        self.workers = workers
        self.backend = backend
        self._pools = []
        self._closed = False

    def __enter__(self):
        if self._closed or self._pools:
            raise RuntimeError('engine cannot be reopened or entered twice')
        kind = ProcessPoolExecutor if self.backend == 'process' else ThreadPoolExecutor
        active_shards = min(self.shards, self.workers)
        for i in range(active_shards):
            count = self.workers // active_shards + (i < (self.workers % active_shards))
            kwargs = {'max_workers': count}
            if self.backend == 'process':
                kwargs['mp_context'] = get_context('spawn')
            self._pools.append(kind(**kwargs))
        return self

    def __exit__(self, exc_type, exc, tb):
        for pool in self._pools:
            pool.shutdown(wait=True, cancel_futures=True)
        self._pools.clear()
        self._closed = True

    def execute(self, state: dict, txs: list[dict], *, block_height: int) -> tuple[dict, dict]:
        if self._closed or not self._pools:
            raise RuntimeError('engine must be used in a with block')
        from .core import apply_tx
        plan = execution_plan(txs, shard_count=self.shards, state=state)
        plan['selected_runtime_backend'] = 'dual-' + self.backend
        plan['mode'] = 'local dual-level shard/tx concurrency; single BFT ledger'
        plan['per_shard_parallel_workers'] = [p._max_workers for p in self._pools]
        plan['cross_shard_atomic_staged'] = plan['cross_shard_transfers']
        candidate = copy.deepcopy(state)
        parity = os.environ.get('FORTRESS_DUAL_PARITY', '0') == '1'
        if parity and len(txs) > 4096:
            raise RuntimeError('parity guard transaction budget exceeded')
        if plan['peak_parallel'] <= 1:
            for tx in txs:
                apply_tx(candidate, tx, block_height=block_height)
            return candidate, plan
        for wave in plan['waves']:
            # Every worker sees an isolated slice from the same pre-wave snapshot.
            # No writes are merged if ANY worker in this wave fails.
            before = candidate
            assigned = []
            for index in wave:
                access = _resources(txs[index], before)
                sparse = _project(before, access)
                lane = partition(txs[index]['sender'], self.shards) % len(self._pools)
                task = (index, sparse, txs[index], block_height, access)
                assigned.append((index, access, self._pools[lane].submit(_execute_isolated, task)))
            # Future exceptions reject the entire block; input state remains untouched.
            computed = [(index, access, future.result()) for index, access, future in assigned]
            for index, access, (_, result) in computed:
                _combine(candidate, result, access)
        if parity:
            # Consensus safety diagnostic: verify the complete sequential
            # transition before accepting a concurrently derived candidate.
            # This intentionally adds work and is NOT a speed optimization.
            from .crypto import canonical
            reference = copy.deepcopy(state)
            for tx in txs:
                apply_tx(reference, tx, block_height=block_height)
            if canonical(reference) != canonical(candidate):
                raise RuntimeError('FATAL: dual execution differs from canonical serial transition')
            plan['parity_checked'] = True
        return candidate, plan


def dual_execute(state: dict, txs: list[dict], *, block_height: int,
                 shards: int = 4, workers: int = 8, backend: str = 'thread'):
    with DualShardEngine(shards=shards, workers=workers, backend=backend) as engine:
        return engine.execute(state, txs, block_height=block_height)
