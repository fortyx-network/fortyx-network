"""Real automatic parallel transaction execution for FORTYX blocks (v1.4, 2026-11-17).

This module makes the FORTE ``parallel: auto`` manifest mean something at the
ledger level: transactions in one block whose *state-key* access sets do not
conflict execute concurrently, while the resulting state is EXACTLY the state
produced by canonical sequential execution with :func:`fortress.core.apply_tx`.

Design (see docs/PARALLEL_EXEC_20261117.md for the full argument):

1. ACCESS-SET ANALYSIS (:func:`analyze_tx`) computes a conservative
   read/write set over state keys for every transaction, audited line by line
   against ``core.apply_tx``.  Keys are tuples: ``("balances", addr)``,
   ``("nonces", addr)``, ``("contracts", addr, "@meta")``,
   ``("contracts", addr, "storage", field)``, ...  The global ``fee_pool``
   is a commutative integer reduction (every accepted native transaction adds
   exactly ``MIN_FEE``) and is merged by summation, never treated as a
   conflict.  Any transaction whose access set cannot be determined
   statically (EVM envelopes, staking/escrow kinds, unresolved cross-contract
   call graphs, malformed envelopes, the opt-in transfer-verify hook) is a
   SERIAL BARRIER: it conflicts with every other transaction.
   One write is exempted from conflicts on purpose: the ``last_call`` stamp
   core writes onto a contract record after each successful call.  Nothing
   in execution reads it, so stamps are collected during the waves and
   merged once at the end in ascending block order -- the sequential
   last-writer outcome -- which is what makes same-contract calls to
   disjoint storage fields genuinely parallelizable.

2. DETERMINISTIC SCHEDULE (:func:`build_schedule`): a pure function of the
   transaction list and the pre-block state (contract programs are part of
   the state).  Dependencies follow read/write and write/write overlaps;
   per-account nonce order is preserved automatically because every
   transaction writes ``("nonces", sender)``.  Waves are longest-path levels
   of the dependency DAG -- every node holding the same pre-state computes
   the same schedule.

3. ISOLATED EXECUTION + VERIFIED MERGE: each non-barrier transaction runs
   ``core.apply_tx`` against a sparse projection holding ONLY its declared
   keys (it cannot observe anything else).  After execution the actual write
   set is recovered by diffing the projection and MUST be a subset of the
   declared write set, and the fee delta MUST be exactly ``MIN_FEE``;
   otherwise :class:`ParallelSafetyError` is raised and the whole block is
   re-executed serially (fail-safe fallback, reported in the result info).
   Diffs are merged into the candidate state in original block order.

Backend: ``process`` (spawn pool, true multi-core; the default), ``thread``
(cheaper for small waves; Python's GIL limits CPU-bound gains) or ``serial``
(same machinery, inline -- used by tests to validate projection/merge).
This is same-host intra-block parallelism only: NOT sharding, NOT
distributed execution, and never an input to block validity beyond the
resulting state itself.

Integration: :func:`execute_block_parallel` is the entry point.  The live
block path (``core.proposal``) is wired by the integrator, gated on the
``FORTYX_PARALLEL_EXEC=1`` environment flag (see :func:`parallel_exec_enabled`).
"""
from __future__ import annotations

import copy
import os
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor
from dataclasses import dataclass
from multiprocessing import get_context
from typing import Any

from .core import MIN_FEE, Reject, apply_tx

FEE_KEY = ("fee_pool",)
_DELETE = object()

_ACCOUNT_FIELDS = (
    "balances", "nonces", "policies", "agents", "agent_spent",
    "last_transfer_height", "evm_balances", "evm_nonces",
)
_MODELED_FIELDS = (*_ACCOUNT_FIELDS, "contracts")

# Kinds whose state footprint lives outside the modeled key space
# (escrow/registry/delegation maps) or couples two ledgers.  Serial barriers.
_BARRIER_KINDS = frozenset({
    "evm_raw_transfer", "evm_raw_contract", "evm_fund",
    "stake", "unstake", "withdraw_stake",
    "delegate", "undelegate", "withdraw_delegated",
    "distribute_staking_rewards", "claim_staking_rewards", "slash_equivocation",
    # Bridge kinds (added to core.apply_tx by the bridge work, 2026-11-17):
    # they couple native balances, the EVM sub-ledger and bridge escrow
    # records, so they stay serial barriers in this version.  (Any other
    # unrecognized kind is a barrier too, via the unknown-kind path.)
    "bridge_lock", "bridge_mint", "bridge_burn", "bridge_release",
    "stark_deposit", "stark_spend", "stark_withdraw",
    "stark_v2_deposit", "stark_v2_transfer", "stark_v2_withdraw",
    # AMM kinds (fortress/amm.py): they couple native balances, the EVM
    # sub-ledger and pool share records, so they stay serial barriers.
    "amm_create_pool", "amm_add_liquidity", "amm_remove_liquidity",
    "amm_swap",
})


def _is_ordered_key(key: tuple) -> bool:
    """Keys whose concurrent writes merge deterministically in block order
    and are therefore not conflicts: the fee_pool integer reduction, and a
    contract record's ``last_call`` stamp (written by core after every
    successful call, never read by execution)."""
    return key == FEE_KEY or (
        len(key) == 3 and key[0] == "contracts" and key[2] == "@last_call")


class ParallelSafetyError(RuntimeError):
    """Declared access sets were violated; caller must fall back to serial."""


@dataclass(frozen=True)
class AccessSet:
    """Conservative static read/write sets over state keys for one tx."""

    reads: frozenset
    writes: frozenset
    barrier: bool = False
    reason: str = ""

    def conflict_keys(self) -> tuple[frozenset, frozenset]:
        """(reads, writes) minus ordered-merge keys (fee reduction and the
        write-only ``last_call`` stamp, which merges last-writer-wins in
        block order -- exactly the sequential outcome)."""
        return ({k for k in self.reads if not _is_ordered_key(k)},
                {k for k in self.writes if not _is_ordered_key(k)})


def _barrier(reason: str) -> AccessSet:
    return AccessSet(frozenset(), frozenset(), True, reason)


def _contract_function_effects(program: dict, function: str) -> tuple[set, set] | None:
    """Static storage read/write fields of one function, or None if unknown.

    Adds the fields every call reads regardless of the function body: all
    resource-typed fields (the runtime sums them for the linear-resource
    conservation check) and every field referenced by the contract's
    invariants (checked at the end of each call into that contract).
    """
    from .forte_contract import analyze_effects

    fn = program.get("functions", {}).get(function)
    if fn is None:
        return None
    effects = analyze_effects(fn["code"])
    reads = set(effects["reads"])
    writes = set(effects["writes"])
    for name, desc in program.get("state", {}).items():
        if isinstance(desc, dict) and desc.get("type") == "resource":
            reads.add(name)
    for rule in program.get("invariants", []) or []:
        reads |= set(analyze_effects(rule)["reads"])
    return reads, writes


def _call_closure(state: dict, root: str, function: str) -> dict | None:
    """Transitive static INVOKE closure of a contract call, from pre-state.

    Returns {contract_address: (read_fields, write_fields)} or None when any
    hop cannot be resolved statically (missing contract/method, malformed
    INVOKE operand) or any program in the closure contains a SEND_RESOURCE
    -- the caller must then treat the tx as a barrier.
    Mirrors the runtime: INVOKE operands are literal (address, method);
    traversal depth is bounded by the runtime's MAX_CALL_DEPTH, and cycles
    (denied at runtime as reentrancy) are still included conservatively.
    """
    from .forte_contract import _flatten_code, contains_resource_send
    from .native_bridge import MAX_CALL_DEPTH

    contracts = state.get("contracts", {})
    result: dict[str, tuple[set, set]] = {}
    agenda: list[tuple[str, str, int]] = [(root, function, 1)]
    seen: set[tuple[str, str]] = set()
    while agenda:
        addr, method, depth = agenda.pop()
        if (addr, method) in seen:
            continue
        seen.add((addr, method))
        instance = contracts.get(addr)
        if not isinstance(instance, dict) or not isinstance(instance.get("program"), dict):
            return None
        program = instance["program"]
        effects = _contract_function_effects(program, method)
        if effects is None:
            return None
        reads, writes = effects
        if addr in result:
            old_r, old_w = result[addr]
            reads |= old_r
            writes |= old_w
        result[addr] = (reads, writes)
        fn = program["functions"][method]
        # Settlement also reads the receiver's invariant dependencies,
        # which lie outside the INVOKE closure (the SEND_RESOURCE
        # destination is never declared).  A serial barrier keeps the
        # existing parallel access map honest -- mirror of the Rust rule
        # in fortress-exec analyze.rs.
        if contains_resource_send(fn["code"]):
            return None
        if depth >= MAX_CALL_DEPTH:
            continue  # deeper invokes fault at runtime before touching state
        for inst in _flatten_code(fn["code"]):
            if inst[0] == "INVOKE":
                if len(inst) != 4 or not isinstance(inst[1], str) or not isinstance(inst[2], str):
                    return None
                agenda.append((inst[1], inst[2], depth + 1))
    return result


def analyze_tx(tx: Any, state: dict) -> AccessSet:
    """Conservative key-level access set for one transaction.

    Audited against ``core.apply_tx`` (2026-11-17 revision).  When in doubt
    the answer is a serial barrier -- under-approximation is a correctness
    bug, over-approximation only costs concurrency.
    """
    from .transfer_verify import is_enabled as _transfer_verify_enabled

    if _transfer_verify_enabled():
        return _barrier("opt-in transfer-verify hook reads the full balance map")
    if not isinstance(tx, dict):
        return _barrier("malformed transaction envelope")
    kind = tx.get("kind")
    if kind in _BARRIER_KINDS:
        return _barrier(f"kind {kind!r} is outside the modeled key space")
    if kind not in ("transfer", "agent_transfer", "set_policy", "grant_agent",
                    "revoke_agent", "deploy_contract", "call_contract",
                    "agent_call_contract"):
        return _barrier(f"unknown kind {kind!r}")
    sender, recipient = tx.get("sender"), tx.get("recipient")
    if not isinstance(sender, str) or not isinstance(recipient, str):
        return _barrier("sender/recipient not statically known")

    # Common to every native kind in apply_tx: signature/policy gate reads the
    # sender policy; nonce and fee are always written.
    reads = {("nonces", sender), ("balances", sender), ("policies", sender)}
    writes = {("nonces", sender), ("balances", sender), FEE_KEY}

    if state.get("tx_format") == "slim-v2":
        # TX-SLIM v2 (design §2.5): the sender key is resolved from the
        # registry on every native tx, and a carriage tx writes the
        # registration on success.  Both are per-sender keys, so a
        # register->spend sequence from one sender is ordered exactly
        # like its nonce dependency.
        reads.add(("keys", sender))
        auth = tx.get("auth")
        if isinstance(auth, dict) and "public_key" in auth:
            writes.add(("keys", sender))

    if kind in ("transfer", "agent_transfer"):
        reads |= {("balances", recipient), ("contracts", recipient, "@meta"),
                  ("last_transfer_height", sender)}
        writes |= {("balances", recipient), ("last_transfer_height", sender)}
        if kind == "agent_transfer":
            reads |= {("agents", sender), ("agent_spent", sender)}
            writes |= {("agent_spent", sender)}
    elif kind == "set_policy":
        writes |= {("policies", sender)}
    elif kind in ("grant_agent", "revoke_agent"):
        writes |= {("agents", sender), ("agent_spent", sender)}
    elif kind == "deploy_contract":
        nonce = tx.get("nonce")
        if type(nonce) is not int:
            return _barrier("deploy nonce not statically known")
        from .forte_contract import derived_address

        derived = derived_address(sender, nonce)
        # Collision checks read both maps; creation writes the whole record.
        reads |= {("contracts", derived, "@meta"), ("balances", derived)}
        writes |= {("contracts", derived, "@all")}
    else:  # call_contract / agent_call_contract
        policy = tx.get("policy")
        if not isinstance(policy, dict) or not isinstance(policy.get("function"), str):
            return _barrier("call target function not statically known")
        if kind == "agent_call_contract":
            reads |= {("agents", sender)}
            writes |= {("agents", sender)}  # calls_used counter
        contracts = state.get("contracts", {})
        if recipient not in contracts:
            # The call rejects deterministically ('unknown FORTE contract');
            # a whole-record key still orders it against an in-block deploy
            # of the same address.
            reads |= {("contracts", recipient, "@all")}
            writes |= {("contracts", recipient, "@meta")}
            return AccessSet(frozenset(reads), frozenset(writes), False,
                             "call to unknown contract (rejects deterministically)")
        closure = _call_closure(state, recipient, policy["function"])
        if closure is None:
            return _barrier("cross-contract call graph not statically resolvable")
        for addr, (rfields, wfields) in closure.items():
            reads.add(("contracts", addr, "@meta"))
            reads |= {("contracts", addr, "storage", f) for f in rfields}
            writes |= {("contracts", addr, "storage", f) for f in wfields}
        # core stamps last_call on the root contract record after success;
        # that stamp is an ordered-merge write (see _is_ordered_key).
        writes.add(("contracts", recipient, "@last_call"))
    return AccessSet(frozenset(reads), frozenset(writes), False, "")


def _keys_overlap(x: tuple, y: tuple) -> bool:
    """Key overlap: exact match, or a whole-record ("@all") contract key
    overlaps every key of the same contract record."""
    if x == y:
        return True
    if x[0] == "contracts" and y[0] == "contracts" and x[1] == y[1]:
        return x[2] == "@all" or y[2] == "@all"
    return False


def _sets_overlap(xs: frozenset, ys: frozenset) -> bool:
    return any(_keys_overlap(x, y) for x in xs for y in ys)


def _has_all_key(keys: frozenset) -> bool:
    return any(len(k) == 3 and k[0] == "contracts" and k[2] == "@all" for k in keys)


def _conflicts(a: AccessSet, b: AccessSet) -> bool:
    """True if b (later) must wait for a (earlier): RAW, WAR or WAW overlap."""
    if a.barrier or b.barrier:
        return True
    ar, aw = a.conflict_keys()
    br, bw = b.conflict_keys()
    if not (_has_all_key(aw | ar) or _has_all_key(bw | br)):
        return bool(aw & (br | bw) or ar & bw)
    return _sets_overlap(aw, br | bw) or _sets_overlap(ar, bw)


def build_schedule(access: list[AccessSet]) -> list[list[int]]:
    """Deterministic wave decomposition (longest-path leveling of the DAG).

    Pure function of the access sets, hence of (txs, pre-state): every node
    derives the identical schedule.  Indices within a wave are ascending.
    Candidate predecessors come from a key->toucher inverted index, so the
    common case is near-linear instead of O(n^2) pairwise checks; the
    leveling itself is the exact longest-path semantics of _conflicts.
    """
    prepared = []
    for acc in access:
        cr, cw = acc.conflict_keys()
        prepared.append((cr, cw, _has_all_key(cr | cw)))
    by_write: dict = {}
    by_read: dict = {}
    contract_touch: dict = {}
    contract_all: dict = {}
    contract_all_write: dict = {}
    levels: list[int] = []
    last_barrier: int | None = None
    max_level = -1
    for i, acc in enumerate(access):
        cr, cw, has_all = prepared[i]
        if acc.barrier:
            level = max_level + 1 if max_level >= 0 else 0
            levels.append(level)
            max_level = max(max_level, level)
            last_barrier = i
            continue
        candidates: set = set()
        for k in cw:
            candidates.update(by_write.get(k, ()))
            candidates.update(by_read.get(k, ()))
        for k in cr:
            candidates.update(by_write.get(k, ()))
        touched_addrs = {k[1] for k in cr | cw if k[0] == "contracts"}
        for addr in touched_addrs:
            if any(k[1] == addr and len(k) == 3 and k[2] == "@all" for k in cr | cw):
                candidates.update(contract_touch.get(addr, ()))
            if any(k[1] == addr for k in cw):
                candidates.update(contract_all.get(addr, ()))
            if any(k[1] == addr for k in cr):
                candidates.update(contract_all_write.get(addr, ()))
        if last_barrier is not None:
            candidates.add(last_barrier)
        level = 0
        for j in candidates:
            jr, jw, j_all = prepared[j]
            if access[j].barrier:
                level = max(level, levels[j] + 1)
                continue
            if not (j_all or has_all):
                hit = bool(jw & (cr | cw) or jr & cw)
            else:
                hit = _sets_overlap(jw, cr | cw) or _sets_overlap(jr, cw)
            if hit:
                level = max(level, levels[j] + 1)
        levels.append(level)
        max_level = max(max_level, level)
        for k in cw:
            by_write.setdefault(k, []).append(i)
        for k in cr:
            by_read.setdefault(k, []).append(i)
        for addr in touched_addrs:
            contract_touch.setdefault(addr, []).append(i)
            if any(k[1] == addr and len(k) == 3 and k[2] == "@all" for k in cr | cw):
                contract_all.setdefault(addr, []).append(i)
            if any(k[1] == addr and len(k) == 3 and k[2] == "@all" for k in cw):
                contract_all_write.setdefault(addr, []).append(i)
    waves: list[list[int]] = []
    for i, level in enumerate(levels):
        while len(waves) <= level:
            waves.append([])
        waves[level].append(i)
    return waves


def _project(state: dict, acc: AccessSet) -> dict:
    """Sparse state holding ONLY the declared keys (deep copies)."""
    proj: dict[str, Any] = {field: {} for field in _MODELED_FIELDS}
    proj["fee_pool"] = 0
    if "tx_format" in state:
        # TX-SLIM v2: apply_tx dispatches on the state predicate and
        # resolves sender keys from the registry, so the projection must
        # carry the predicate and the declared registry entries (the
        # generic loop below materialises ("keys", addr) access keys).
        proj["tx_format"] = state["tx_format"]
        proj["keys"] = {}
    if "forte_resources" in state:
        # Stage 4: apply_tx dispatches on the state predicate (resource
        # sends enabled) exactly like tx_format, so the projection must
        # carry it; without it a wave-executed deploy would evaluate as
        # flag-off and reject asset policies.
        proj["forte_resources"] = state["forte_resources"]
    if "ecdsa_mode" in state:
        # Native ECDSA: same predicate carry — apply_tx gates ECDSA
        # identities on the state predicate, so the projection must
        # carry it; without it a wave-executed ECDSA tx would evaluate
        # as flag-off and reject.
        proj["ecdsa_mode"] = state["ecdsa_mode"]
    for key in acc.reads | acc.writes:
        if key == FEE_KEY:
            continue
        if key[0] == "contracts":
            addr = key[1]
            if addr in state.get("contracts", {}) and addr not in proj["contracts"]:
                proj["contracts"][addr] = copy.deepcopy(state["contracts"][addr])
        else:
            field, addr = key[0], key[1]
            source = state.get(field, {})
            if addr in source:
                proj[field][addr] = copy.deepcopy(source[addr])
    return proj


def _diff_writes(before: dict, after: dict, acc: AccessSet) -> list:
    """Actual writes of an isolated run, as mergeable (key, value) changes.

    Raises ParallelSafetyError if the run wrote anything not declared, or
    its fee delta is not exactly MIN_FEE (the reduction invariant).
    """
    if after["fee_pool"] - before["fee_pool"] != MIN_FEE:
        raise ParallelSafetyError("isolated transaction fee delta is not MIN_FEE")
    changes: list = []
    # "keys" is diffed only when the projections carry it (TX-SLIM v2
    # states); v1 projections are untouched by the registry.
    diff_fields = _ACCOUNT_FIELDS + (("keys",) if "keys" in before or "keys" in after else ())
    for field in diff_fields:
        bmap, amap = before[field], after[field]
        for addr in set(bmap) | set(amap):
            if bmap.get(addr, _DELETE) != amap.get(addr, _DELETE):
                key = (field, addr)
                if key not in acc.writes:
                    raise ParallelSafetyError(f"undeclared write to {key}")
                changes.append((key, amap.get(addr, _DELETE)))
    for addr in set(before["contracts"]) | set(after["contracts"]):
        b = before["contracts"].get(addr)
        a = after["contracts"].get(addr)
        if b == a:
            continue
        if ("contracts", addr, "@all") in acc.writes:
            changes.append((("contracts", addr, "@all"), a if a is not None else _DELETE))
            continue
        if b is None or a is None:
            raise ParallelSafetyError(f"undeclared contract record change at {addr}")
        bmeta = {k: v for k, v in b.items() if k != "storage"}
        ameta = {k: v for k, v in a.items() if k != "storage"}
        if bmeta != ameta:
            changed_meta = {k for k in set(bmeta) | set(ameta)
                            if bmeta.get(k, _DELETE) != ameta.get(k, _DELETE)}
            if changed_meta == {"last_call"} and (
                    ("contracts", addr, "@last_call") in acc.writes
                    or ("contracts", addr, "@meta") in acc.writes):
                changes.append((("contracts", addr, "@last_call"),
                                ameta.get("last_call", _DELETE)))
            elif ("contracts", addr, "@meta") in acc.writes:
                changes.append((("contracts", addr, "@meta"), ameta))
            else:
                raise ParallelSafetyError(f"undeclared contract meta write at {addr}")
        bstore, astore = b.get("storage", {}), a.get("storage", {})
        for field_name in set(bstore) | set(astore):
            if bstore.get(field_name, _DELETE) != astore.get(field_name, _DELETE):
                key = ("contracts", addr, "storage", field_name)
                if key not in acc.writes:
                    raise ParallelSafetyError(f"undeclared storage write to {key}")
                changes.append((key, astore.get(field_name, _DELETE)))
    return changes


def _apply_changes(candidate: dict, changes: list) -> None:
    """Merge one transaction's verified diff into the candidate, in order."""
    for key, value in changes:
        if key[0] == "contracts":
            addr = key[1]
            if key[2] == "@all":
                if value is _DELETE:
                    candidate["contracts"].pop(addr, None)
                else:
                    candidate["contracts"][addr] = copy.deepcopy(value)
            elif key[2] == "@meta":
                record = candidate["contracts"].get(addr)
                if record is None:
                    raise ParallelSafetyError("meta merge into missing contract")
                storage = record.get("storage")
                record.clear()
                record.update(copy.deepcopy(value))
                if storage is not None:
                    record["storage"] = storage
            elif key[2] == "@last_call":
                # Deferred: applied after all waves in block order (see
                # _execute_waves).  Nothing to do during the per-wave merge.
                continue
            else:
                record = candidate["contracts"].get(addr)
                if record is None:
                    raise ParallelSafetyError("storage merge into missing contract")
                if value is _DELETE:
                    record["storage"].pop(key[3], None)
                else:
                    record["storage"][key[3]] = copy.deepcopy(value)
        else:
            field, addr = key[0], key[1]
            if value is _DELETE:
                candidate[field].pop(addr, None)
            else:
                candidate[field][addr] = copy.deepcopy(value)
    candidate["fee_pool"] = candidate.get("fee_pool", 0) + MIN_FEE


def _run_isolated(task: tuple) -> tuple[int, list]:
    """Worker entry (module-level, picklable for the spawn process pool)."""
    index, proj, tx, block_height, genesis_hash, acc = task
    before = copy.deepcopy(proj)
    apply_tx(proj, tx, block_height=block_height, genesis_hash=genesis_hash)
    return index, _diff_writes(before, proj, acc)


def execute_block_serial(state: dict, txs: list[dict], *, block_height: int = 1,
                         genesis_hash: str | None = None) -> dict:
    """Canonical sequential reference: deep copy + apply_tx in block order."""
    candidate = copy.deepcopy(state)
    for tx in txs:
        apply_tx(candidate, tx, block_height=block_height, genesis_hash=genesis_hash)
    return candidate


def execute_block_parallel(state: dict, txs: list[dict], *, block_height: int = 1,
                           genesis_hash: str | None = None, workers: int = 4,
                           backend: str = "process",
                           verify: bool = False) -> tuple[dict, dict]:
    """Execute a block's transactions in parallel; result == serial result.

    Returns (new_state, info).  Raises core.Reject exactly when sequential
    execution rejects the block (the candidate is discarded; the input state
    is never mutated).  If the declared access sets are ever violated at
    runtime, the block is transparently re-executed serially and
    ``info["fallback"]`` is True -- a safety valve, never a silent divergence.
    With ``verify=True`` the serial result is also computed and compared
    (fail-closed ParallelSafetyError on mismatch); intended for tests/CI.
    """
    if backend not in ("process", "thread", "serial"):
        raise ValueError("backend must be 'process', 'thread' or 'serial'")
    if type(workers) is not int or not 1 <= workers <= 16:
        raise ValueError("workers must be 1..16")
    if not isinstance(txs, list) or len(txs) > 100:
        raise Reject("block transaction cap exceeded")

    access = [analyze_tx(tx, state) for tx in txs]
    waves = build_schedule(access)
    info = {
        "mode": "fortyx-parallel-exec-v1",
        "backend": backend,
        "workers": workers,
        "transactions": len(txs),
        "waves": waves,
        "wave_count": len(waves),
        "peak_parallel": max((len(w) for w in waves), default=0),
        "barrier_transactions": [i for i, a in enumerate(access) if a.barrier],
        "fallback": False,
        "verified": False,
    }
    try:
        candidate = _execute_waves(state, txs, access, waves, block_height,
                                   genesis_hash, workers, backend)
    except ParallelSafetyError:
        info["fallback"] = True
        candidate = execute_block_serial(state, txs, block_height=block_height,
                                         genesis_hash=genesis_hash)
    if verify:
        reference = execute_block_serial(state, txs, block_height=block_height,
                                         genesis_hash=genesis_hash)
        from .crypto import canonical

        if canonical(candidate) != canonical(reference):
            raise ParallelSafetyError("parallel result differs from serial replay")
        info["verified"] = True
    return candidate, info


_PROCESS_POOLS: dict = {}


def _process_pool(workers: int) -> ProcessPoolExecutor:
    """Lazily created, process-wide spawn pool (workers are stateless:
    every task carries its own projection, tx and access set).

    A fresh pool per block costs ~0.5s of interpreter spawn per worker,
    which swamps any execution gain at the 100-tx block cap; a long-lived
    pool is the normal shape for a node process.  Call
    shutdown_process_pools() before fork() or at process exit if needed.
    """
    pool = _PROCESS_POOLS.get(workers)
    if pool is None:
        pool = ProcessPoolExecutor(max_workers=workers,
                                   mp_context=get_context("spawn"))
        _PROCESS_POOLS[workers] = pool
    return pool


def shutdown_process_pools() -> None:
    for pool in _PROCESS_POOLS.values():
        pool.shutdown(wait=True)
    _PROCESS_POOLS.clear()


def _execute_waves(state: dict, txs: list[dict], access: list[AccessSet],
                   waves: list[list[int]], block_height: int,
                   genesis_hash: str | None, workers: int, backend: str) -> dict:
    candidate = copy.deepcopy(state)
    for field in _MODELED_FIELDS:
        candidate.setdefault(field, {})
    candidate.setdefault("fee_pool", 0)
    # last_call stamps are write-only metadata (never read by apply_tx), so
    # they are NOT merged per wave: a later block index can sit in an earlier
    # wave.  They are collected and applied once, in ascending block order,
    # after all waves -- precisely the sequential last-writer outcome.
    stamps: list = []

    pool = None
    own_pool = False
    if backend != "serial" and workers > 1:
        if backend == "process":
            pool = _process_pool(workers)
        else:
            pool = ThreadPoolExecutor(max_workers=workers)
            own_pool = True
    try:
        for wave in waves:
            # Analysis is a function of state, and an in-block deploy can
            # change it (a call whose target did not exist in the pre-state
            # gains a real call graph once deployed).  If any member's set
            # moved, the precomputed schedule is no longer proven sound:
            # fail safe to the serial fallback instead of racing ahead.
            for i in wave:
                if access[i].barrier:
                    continue
                fresh = analyze_tx(txs[i], candidate)
                if fresh.barrier or fresh.reads != access[i].reads \
                        or fresh.writes != access[i].writes:
                    raise ParallelSafetyError(
                        "access set changed mid-block (in-block deploy?)")
            runnable = []
            for i in wave:
                if access[i].barrier:
                    # Barriers are alone in their wave by construction and run
                    # directly on the full candidate, in block order.
                    apply_tx(candidate, txs[i], block_height=block_height,
                             genesis_hash=genesis_hash)
                else:
                    runnable.append(i)
            if not runnable:
                continue
            tasks = [(i, _project(candidate, access[i]), txs[i], block_height,
                      genesis_hash, access[i]) for i in runnable]
            if pool is None or len(tasks) == 1:
                results = [_run_isolated(task) for task in tasks]
            else:
                from concurrent.futures.process import BrokenProcessPool

                futures = [pool.submit(_run_isolated, task) for task in tasks]
                # Consume in block order: deterministic first failure and merge.
                try:
                    results = [f.result() for f in futures]
                except BrokenProcessPool as exc:
                    _PROCESS_POOLS.pop(workers, None)
                    raise ParallelSafetyError("process pool broken") from exc
            for (index, changes), expected in zip(results, runnable):
                if index != expected:
                    raise ParallelSafetyError("worker result order mismatch")
                _apply_changes(candidate, changes)
                stamps.extend((index, key, value) for key, value in changes
                              if _is_ordered_key(key) and key != FEE_KEY)
    finally:
        if pool is not None and own_pool:
            pool.shutdown(wait=True)
    for _index, key, value in sorted(stamps, key=lambda item: item[0]):
        addr = key[1]
        record = candidate["contracts"].get(addr)
        if record is None:
            raise ParallelSafetyError("last_call merge into missing contract")
        if value is _DELETE:
            record.pop("last_call", None)
        else:
            record["last_call"] = copy.deepcopy(value)
    return candidate


def parallel_exec_enabled() -> bool:
    """Integration flag: the live block path uses parallel exec iff =1."""
    return os.environ.get("FORTYX_PARALLEL_EXEC", "0") == "1"


def execute_block(state: dict, txs: list[dict], *, block_height: int = 1,
                  genesis_hash: str | None = None, workers: int = 4,
                  backend: str = "process") -> tuple[dict, dict]:
    """Flag-gated dispatcher for the integrator (core.proposal wiring).

    With FORTYX_PARALLEL_EXEC=1 this is execute_block_parallel; otherwise it
    is the canonical serial reference with an info dict of the same shape.
    """
    if parallel_exec_enabled():
        return execute_block_parallel(state, txs, block_height=block_height,
                                      genesis_hash=genesis_hash,
                                      workers=workers, backend=backend)
    candidate = execute_block_serial(state, txs, block_height=block_height,
                                     genesis_hash=genesis_hash)
    return candidate, {"mode": "serial (FORTYX_PARALLEL_EXEC!=1)",
                        "transactions": len(txs), "fallback": False}
