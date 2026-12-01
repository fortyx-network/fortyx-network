"""Deterministic, conflict-aware *intra-block* parallel transaction execution.

This executor is deliberately conservative: all accesses to either participating
account conflict. Global fee_pool is an associative integer reduction and is
merged only after every transaction has been independently validated.

NOT distributed execution sharding; NOT a substitute for consensus validation.
All parallel results MUST equal canonical transaction-order serial execution.
"""
from __future__ import annotations

import copy
import os
import re
from concurrent.futures import ThreadPoolExecutor, ProcessPoolExecutor
from dataclasses import dataclass
from multiprocessing import get_context
from typing import Any

from .sharding import partition

_ACCOUNT_FIELDS = (
    "balances", "nonces", "policies", "agents", "agent_spent", "last_transfer_height", "contracts", "evm_balances", "evm_nonces"
)
_STATE_KEYS = frozenset((*_ACCOUNT_FIELDS, "fee_pool"))
_ADDR = re.compile(r"fort1[0-9a-f]{40}\Z")


def _resources(tx: dict, state: dict | None = None) -> tuple[str, ...]:
    from .core import Reject
    if not isinstance(tx, dict):
        raise Reject("parallel scheduler: malformed transaction")
    sender = tx.get("sender")
    recipient = tx.get("recipient")
    if not isinstance(sender, str) or not _ADDR.fullmatch(sender):
        raise Reject("parallel scheduler: malformed sender")
    if not isinstance(recipient, str) or not _ADDR.fullmatch(recipient):
        raise Reject("parallel scheduler: malformed recipient")
    resources = {sender, recipient}
    if tx.get("kind") == "deploy_contract":
        from .forte_contract import derived_address
        resources.add(derived_address(sender, tx.get("nonce")))
    if tx.get('kind') in ('call_contract', 'agent_call_contract') and state is not None:
        # Resolve all possible static cross-contract calls. Literal addresses
        # and method names are the only FORTE v3 call mechanism. If something
        # cannot be resolved against the snapshot, execution_plan must fall
        # back to canonical serial execution instead of racing unknown state.
        from .forte_contract import _flatten_code
        visited = set()
        def walk(addr, method, depth=0):
            if type(addr) is not str or type(method) is not str:
                resources.add('@unknown_dependency')
                return
            if (addr, method) in visited or depth > 8:
                return
            visited.add((addr, method))
            resources.add(addr)
            instance = state['contracts'].get(addr)
            if instance is None or method not in instance['program']['functions']:
                resources.add('@unknown_dependency')
                return
            for instruction in _flatten_code(instance['program']['functions'][method]['code']):
                if instruction[0] == 'INVOKE':
                    walk(instruction[1], instruction[2], depth+1)
        policy = tx.get('policy')
        walk(recipient, policy.get('function') if isinstance(policy, dict) else None)
    return tuple(sorted(resources))


def execution_plan(txs: list[dict], *, shard_count: int = 4, state: dict | None = None,
                   strict_missing_state: bool = False) -> dict:
    """Account-conflict DAG levels. Earlier overlapping transactions always precede later ones.

    The plan is deterministic and describes *potential concurrency*, not TPS or actual
    runtime speedup. Shard lanes are scheduling hints, not isolated consensus shards.
    """
    from .core import Reject
    if not isinstance(txs, list) or len(txs) > 100:
        raise Reject("parallel scheduler: invalid transaction count")
    if type(shard_count) is not int or not 1 <= shard_count <= 1024:
        raise Reject("parallel scheduler: invalid shard count")
    if type(strict_missing_state) is not bool:
        raise Reject("parallel scheduler: invalid strict mode")
    # A snapshot-free call graph is only a scheduling *preview*. It cannot
    # authorize actual parallel execution of arbitrary cross-contract calls.
    # Keep legacy peak_parallel hints for explorer/backwards compatibility.
    missing_snapshot = state is None and any(
        isinstance(tx, dict) and tx.get('kind') in ('call_contract', 'agent_call_contract') for tx in txs)
    if any(isinstance(tx, dict) and str(tx.get('kind', '')).startswith('evm_raw') for tx in txs):
        # v1.8.1: EVM-flag blocks (evm_raw_* envelopes, 0x senders) always
        # execute sequentially in consensus; report the canonical serial plan
        # instead of rejecting the block preview.
        return {
            "unknown_cross_contract_dependencies": True,
            "requires_contract_state_snapshot": False,
            "parallel_execution_authorized": False,
            "transactions": len(txs),
            "waves": [[i] for i in range(len(txs))],
            "wave_count": len(txs),
            "peak_parallel": 1 if txs else 0,
            "logical_shard_lanes": [[0] * shard_count for _ in txs],
            "cross_shard_transfers": 0,
            "shard_count": shard_count,
            "mode": "sequential (EVM-flag block), same-host only",
        }
    last_level: dict[str, int] = {}
    by_level: list[list[int]] = []
    lanes: list[list[int]] = []
    cross_shard = 0
    unknown_deps = False
    for index, tx in enumerate(txs):
        resources = _resources(tx, state)
        unknown_deps = unknown_deps or '@unknown_dependency' in resources
        level = 1 + max((last_level[a] for a in resources if a in last_level), default=-1)
        for a in resources:
            last_level[a] = level
        if len(by_level) <= level:
            by_level.append([])
            lanes.append([0] * shard_count)
        by_level[level].append(index)
        lane = partition(tx["sender"], shard_count)
        lanes[level][lane] += 1
        if partition(tx["recipient"], shard_count) != lane:
            cross_shard += 1
    if unknown_deps or (strict_missing_state and missing_snapshot):
        # Strict mode rejects unverified dependency assumptions; the ordinary
        # state-free preview still reports hypothetical concurrency ONLY.
        by_level = [[i] for i in range(len(txs))]
        lanes = [[0] * shard_count for _ in txs]
        for i,tx in enumerate(txs): lanes[i][partition(tx['sender'],shard_count)] = 1
    return {
        "unknown_cross_contract_dependencies": unknown_deps,
        "requires_contract_state_snapshot": missing_snapshot,
        "parallel_execution_authorized": not unknown_deps and not missing_snapshot,
        "transactions": len(txs),
        "waves": by_level,
        "wave_count": len(by_level),
        "peak_parallel": max(map(len, by_level), default=0),
        "logical_shard_lanes": lanes,
        "cross_shard_transfers": cross_shard,
        "shard_count": shard_count,
        "mode": "deterministic account/contract-conflict waves, same-host only",
    }


def _project(state: dict, accounts: tuple[str, ...]) -> dict:
    """Supply an *isolated sparse* state to each worker; no mutable state is shared."""
    if set(state) != _STATE_KEYS:
        raise ValueError("executor state schema changed: update access declarations before use")
    return {
        name: {a: copy.deepcopy(state[name][a]) for a in accounts if a in state[name]}
        for name in _ACCOUNT_FIELDS
    } | {"fee_pool": 0}


def _execute_isolated(task: tuple[int, dict, dict, int, tuple[str, ...]]) -> tuple[int, dict]:
    """Module-level picklable worker function for spawn-based ProcessPoolExecutor."""
    from .core import apply_tx
    index, sparse_state, tx, height, accounts = task
    apply_tx(sparse_state, tx, block_height=height)
    if sparse_state["fee_pool"] != 1:
        raise RuntimeError("unexpected fee delta in isolated transaction")
    # Recheck state access declaration before allowing a worker to merge writes.
    for field in _ACCOUNT_FIELDS:
        if set(sparse_state[field]).difference(accounts):
            raise RuntimeError("undeclared transaction state write blocked")
    return index, sparse_state


def _combine(state: dict, result: dict, accounts: tuple[str, ...]) -> None:
    for field in _ACCOUNT_FIELDS:
        mapping = state[field]
        changed = result[field]
        for a in accounts:
            if a in changed:
                mapping[a] = changed[a]
            else:
                mapping.pop(a, None)
    state["fee_pool"] += result["fee_pool"]


def execute_transactions(state: dict, txs: list[dict], *, block_height: int,
                         workers: int = 4, backend: str = "thread",
                         genesis_hash: str | None = None) -> tuple[dict, dict]:
    """Execute a block transaction list transactionally and deterministically.

    Workers run against sparse account snapshots. Conflicting transactions cannot
    execute in the same wave; all worker deltas are merged by original tx index.
    If any tx fails, the original state remains untouched and the block is rejected.

    backend='process' uses spawned worker processes for true multi-core CPU work.
    backend='thread' is cheaper for OpenSSL/subprocess I/O but may hit the GIL.
    backend='serial' is the reference implementation with no parallel tasks.
    backend='smart-verified' compares auto execution to canonical serial replay.
    backend='dual-verified' compares local two-level parallel execution to serial.
    backend='auto' conservatively selects serial for lightweight Ed25519
    and thread for OpenSSL-backed PQ signatures (heuristic, not a speed guarantee).
    """
    from .core import Reject, apply_tx
    child_context = {'genesis_hash': genesis_hash} if genesis_hash is not None else {}
    if type(workers) is not int or not 1 <= workers <= 16:
        raise ValueError("parallel workers must be 1..16")
    if backend not in ("auto", "serial", "thread", "process", "shard-thread", "shard-process", "dual-thread", "dual-process", "smart", "smart-verified", "dual-verified"):
        raise ValueError("parallel backend must be auto, serial, thread, process, shard-thread, shard-process, dual-thread or dual-process")
    if state.get('registry') is not None or state.get('stakes') is not None or state.get('unbonding') is not None or \
            any(isinstance(t,dict) and t.get('kind') in ('stake','unstake','withdraw_stake') for t in txs):
        # New escrow fields do not exist in sparse worker projections.
        # Fail safely to deterministic serial execution for ALL subsequent blocks.
        candidate = copy.deepcopy(state)
        for tx in txs:
            apply_tx(candidate, tx, block_height=block_height, genesis_hash=genesis_hash)
        return candidate, {'transactions':len(txs), 'waves':[[i] for i in range(len(txs))],
                           'wave_count':len(txs), 'peak_parallel':1 if txs else 0,
                           'selected_runtime_backend':'serial',
                           'parallel_execution_authorized':False,
                           'mode':'FYX escrow conservative serial safety gate'}
    if any(isinstance(t,dict) and t.get('kind') in ('evm_raw_transfer','evm_fund') for t in txs):
        # EVM subledger is shared with native balances and global fees.
        # ALWAYS serialize mixed blocks to avoid an unsound sparse-resource merge.
        candidate = copy.deepcopy(state)
        for tx in txs:
            apply_tx(candidate, tx, block_height=block_height, genesis_hash=genesis_hash)
        return candidate, {'transactions':len(txs), 'waves':[[i] for i in range(len(txs))],
                           'wave_count':len(txs), 'peak_parallel':1 if txs else 0,
                           'selected_runtime_backend':'serial',
                           'parallel_execution_authorized':False,
                           'mode':'consensus EVM/native serial safety gate'}
    if backend == 'dual-verified':
        # Run two-level local sharded concurrency, then canonical serial replay.
        # All consensus decisions remain governed by the canonical state root.
        from .crypto import canonical, digest
        candidate, plan = execute_transactions(state, txs, block_height=block_height,
                                               workers=workers, backend='dual-thread', **child_context)
        reference, _ = execute_transactions(state, txs, block_height=block_height,
                                             workers=1, backend='serial', **child_context)
        if canonical(candidate) != canonical(reference):
            raise Reject('FATAL: dual parallel state differs from canonical serial replay')
        plan['verification_mode'] = 'canonical-serial-parity'
        plan['parity_checked'] = True
        plan['verified_state_root'] = digest(reference)
        return candidate, plan
    if backend == 'smart-verified':
        # Explicit verification/debug mode: run the chosen optimized executor
        # AND an independent canonical serial replay. Reject any divergence;
        # NEVER silently accept/fallback to the divergent optimized state.
        # This doubles work: it is intentionally NOT a TPS optimization.
        from .crypto import canonical, digest
        chosen, details = execute_transactions(state, txs, block_height=block_height,
                                              workers=workers, backend='smart', **child_context)
        reference, _ = execute_transactions(state, txs, block_height=block_height,
                                             workers=1, backend='serial', **child_context)
        if canonical(chosen) != canonical(reference):
            raise Reject('FATAL: auto parallel state differs from canonical serial replay')
        details['verification_mode'] = 'canonical-serial-parity'
        details['parity_checked'] = True
        details['verified_state_root'] = digest(reference)
        return chosen, details
    if backend == 'smart':
        # Worker scheduling is a LOCAL performance choice, not an input to
        # block/state hashes. Contract signatures/consensus stay unchanged.
        from .auto_execution import preview_auto
        decision = preview_auto(txs, state, workers=workers)
        changed, details = execute_transactions(state, txs, block_height=block_height,
                                                workers=workers, backend=decision['backend'], **child_context)
        details['smart_reason'] = decision['reason']
        details['selected_runtime_backend'] = decision['backend']
        return changed, details
    if backend in ("dual-thread", "dual-process"):
        from .dual_parallel import dual_execute
        return dual_execute(state, txs, block_height=block_height,
                            workers=workers, backend=backend.split("-")[1])
    if backend in ("shard-thread", "shard-process"):
        from .shard_lab import sharded_execute
        return sharded_execute(state, txs, block_height=block_height,
                               workers=workers, backend=backend.split("-")[1])
    plan = execution_plan(txs, state=state)
    if backend == "auto":
        # OpenSSL PQ verification launches external crypto processes and benefits
        # more often from concurrent I/O; Ed25519 light transactions generally
        # do not offset Python worker overhead for <=100 transactions.
        from .crypto import PQC, SLH
        pq = any(isinstance(tx.get("auth"), dict) and tx["auth"].get("algorithm") in (PQC, SLH)
                 for tx in txs)
        backend = "thread" if pq and plan["peak_parallel"] >= 2 else "serial"
    plan["selected_runtime_backend"] = backend
    # A single copy is used for the whole block; workers get only their resources.
    candidate = fast_state_copy(state)
    if backend == "serial" or workers == 1 or plan["peak_parallel"] <= 1:
        for tx in txs:
            apply_tx(candidate, tx, block_height=block_height, genesis_hash=genesis_hash)
        return candidate, plan

    pool_type = ProcessPoolExecutor if backend == "process" else ThreadPoolExecutor
    pool_args: dict[str, Any] = {"max_workers": workers}
    if backend == "process":
        # Explicit spawn avoids unsafe fork of a multithreaded network process.
        pool_args["mp_context"] = get_context("spawn")
    with pool_type(**pool_args) as pool:
        for wave in plan["waves"]:
            before = candidate  # immutable for duration of this wave
            # Resolve dependencies ONCE from the immutable pre-wave state.
            # Recomputing access sets after merges could miss prior conflicts
            # and doubles expensive FORTE cross-contract call-graph walks.
            accesses = [(i, _resources(txs[i], before)) for i in wave]
            tasks = [(i, _project(before, access), txs[i], block_height, access)
                     for i, access in accesses]
            futures = [pool.submit(_execute_isolated, task) for task in tasks]
            # Consume in original input order; even simultaneous failures yield a
            # consistent first error and atomic rejection of the complete block.
            results = [future.result() for future in futures]
            for (i, result), (expected_i, access) in zip(results, accesses):
                if i != expected_i:
                    raise Reject('parallel worker result order mismatched execution plan')
                _combine(candidate, result, access)
    return candidate, plan


_IMMUTABLE_SCALARS = (int, str, bool, float, type(None))


def fast_state_copy(state: dict) -> dict:
    """Semantically identical to copy.deepcopy(state), but much cheaper.

    For collections whose values are all immutable scalars (balances, nonces,
    evm_balances, ...), dict.copy() is an exact deep copy. Any collection that
    holds nested containers is deep-copied as before (perf 2026-11-17).
    """
    if type(state) is not dict:
        return copy.deepcopy(state)
    out = {}
    for key, value in state.items():
        if type(value) is dict and all(type(v) in _IMMUTABLE_SCALARS for v in value.values()):
            out[key] = value.copy()
        elif type(value) in _IMMUTABLE_SCALARS:
            out[key] = value
        else:
            out[key] = copy.deepcopy(value)
    return out


def configured_executor() -> tuple[int, str]:
    """Local performance knob; never part of a block's cryptographic commitments."""
    workers = int(os.environ.get("FORTRESS_EXEC_WORKERS", "4"))
    backend = os.environ.get("FORTRESS_EXEC_BACKEND", "smart")
    if not 1 <= workers <= 16 or backend not in ("auto", "serial", "thread", "process", "shard-thread", "shard-process", "dual-thread", "dual-process", "smart", "smart-verified", "dual-verified"):
        raise ValueError("invalid FORTRESS_EXEC_WORKERS/BACKEND")
    return workers, backend
