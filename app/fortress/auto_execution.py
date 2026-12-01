"""FORTE v4 automatic execution *planning*; actual execution uses parallel.py.

Plan is deterministic and conservative: call graph and account conflicts are
resolved by the existing verified scheduler. No optimistic writes to the same
contract, no undeclared storage access, no unverified speculative commits.
This module may be used by development tools to inspect the selected plan.
"""
from __future__ import annotations

from .parallel import execution_plan


def preview_auto(txs: list[dict], state: dict, *, workers: int = 4) -> dict:
    if type(workers) is not int or not 1 <= workers <= 16:
        raise ValueError('workers must be between 1 and 16')
    plan = execution_plan(txs, state=state)
    pq_count = sum(isinstance(tx.get('auth'), dict) and
                   tx['auth'].get('algorithm') in ('ML-DSA-65', 'SLH-DSA-SHA2-128s')
                   for tx in txs)
    if plan['unknown_cross_contract_dependencies']:
        decision = 'serial'
        reason = 'unresolved contract dependencies must not execute concurrently'
    elif len(txs) < 4 or plan['peak_parallel'] < 2 or workers == 1:
        decision = 'serial'
        reason = 'small or conflicting batch: parallel overhead outweighs opportunity'
    elif pq_count and plan['peak_parallel'] >= 2:
        decision = 'thread'
        reason = 'independent PQ verification can overlap native crypto work'
    else:
        decision = 'serial'
        reason = 'fast lightweight transactions use serial engine by default'
    return {'backend': decision, 'reason': reason, 'workers': workers,
            'peak_parallel': plan['peak_parallel'], 'wave_count': plan['wave_count'],
            'waves': plan['waves'],
            'scope': 'same-host runtime choice only; never determines block validity'}
