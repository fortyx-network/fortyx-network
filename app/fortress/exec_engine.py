"""Unified block execution engine for FORTYX (v1.4, 2026-11-17).

One entry point -- :func:`execute_block` -- that runs BOTH real execution
strategies in the live block path:

* **Sharding** (:mod:`fortress.sharding`): transactions are routed by the
  address partition ``sha3_256(address)[:8] mod N``.  Cross-shard native
  transfers execute through the receipt protocol (debit leg on the source
  shard partition -> receipt -> credit leg on the destination shard).
  The legs run as minimal sender-keyed projections of the candidate state
  (see :func:`_debit_leg`), not as full-shard copies, and independent legs
  are dependency-levelled into waves whose debit legs may run
  concurrently; settlement (overflow check + credit) is applied strictly
  in block order, so the observable result is unchanged.
* **Parallel execution** (:mod:`fortress.parallel_exec`): every other
  non-barrier transaction executes through the key-level wave scheduler,
  whose write-set verification already guarantees its output equals
  sequential execution.

Serial barriers (EVM envelopes, the staking family, the bridge family, the
STARK kinds, statically unresolvable call graphs -- exactly the barrier set
of :func:`fortress.parallel_exec.analyze_tx`) run as plain
:func:`fortress.core.apply_tx` at their block position.

CONSENSUS SAFETY CONTRACT: the returned state is ALWAYS the state that
canonical sequential execution (``core.apply_tx`` in block order) produces,
and ``core.Reject`` is raised exactly when sequential execution rejects the
block.  Three mechanisms enforce this:

1. By construction.  Barriers are literally ``apply_tx``.  Wave runs are
   delegated to ``parallel_exec``, which verifies every isolated write set
   and falls back internally on any violation.  A cross-shard transfer with
   *synchronous settlement* (the credit leg runs immediately, before the
   next transaction) has the same net effect as ``apply_tx``: the debit leg
   performs every sender-side check on the source partition (all state a
   transfer's sender-side validation reads is keyed by the sender, hence on
   the sender's shard), the one recipient-side check (balance overflow) is
   performed against the untouched destination partition before the credit
   leg runs, and a contract recipient is rejected up front exactly as
   sequential execution rejects it.  The debit leg executes ``apply_tx``
   on a projection holding exactly the sender-keyed entries the transfer
   path reads (the audited access set of
   :func:`fortress.parallel_exec.analyze_tx`): on the source-shard view
   the recipient is absent, so the projection reproduces that view
   entry-for-entry, and the isolated credit is converted into the receipt
   exactly as :meth:`fortress.sharding.ShardedLedger._debit_cross_shard`
   converts it.  Legs whose sender/recipient account sets are disjoint
   commute (the fee pool is an additive ordered merge, as in
   ``parallel_exec``), so dependency waves of legs may compute their debit
   projections concurrently; the merge -- sender write-back, overflow
   check, credit -- always happens in block order.  The receipt
   bookkeeping keys (``xshard_outbox`` / ``xshard_consumed``) are
   intra-block execution scratch: they never appear in the canonical
   state, because every receipt is settled inside the block that created
   it.  (The asynchronous mode of
   :class:`fortress.sharding.ShardedLedger` -- receipts pending across
   blocks -- remains available as a ledger API, but the consensus path
   defined here deliberately settles synchronously: a block's state root
   must be a pure function of the block.)

2. By validation.  With ``validate=True`` (the default, and what the core
   wiring uses) the sequential reference is computed for every block and
   the canonical bytes are compared.  ANY divergence -- different root,
   fast path rejects a block sequential execution accepts, fast path
   accepts a block sequential execution rejects, fast path crashes --
   falls back to the sequential result and is recorded in
   ``info["divergence"]`` and in :data:`DIVERGENCE_LOG`.  A divergence is a
   bug to report, never a state that ships.

3. By determinism.  Segment boundaries, wave schedules, cross-leg
   dependency levels, receipt order and the fallback decision are pure
   functions of (pre-state, txs); process pool results are consumed in
   block order and cross-leg debit projections -- however they were
   scheduled across threads -- are merged in block order.  Every
   validator therefore derives the same output -- including the same
   fallback decision -- so enabling this engine by default cannot fork
   the chain.

Known representation guard: if the input state already carries
``xshard_*`` bookkeeping keys (i.e. it came out of a raw ``ShardedLedger``
rather than the canonical ledger), the sharded fast path is not applicable
and the whole block executes sequentially.

Integration: ``core._proposal_uncached`` switches to this engine when
:func:`exec_engine_enabled` (``FORTYX_EXEC_ENGINE`` unset or != "0"); the
exact patch is specified in docs/EXEC_ENGINE_20261117.md.  This module is a
drop-in for the call core currently makes to ``parallel_exec.execute_block``
(same ``(state, txs, block_height=, genesis_hash=, workers=, backend=)``
shape, returning ``(candidate, info)``).
"""
from __future__ import annotations

import copy
import logging
import os
from concurrent.futures import ThreadPoolExecutor
from typing import Any

from .core import MAX_AMOUNT, Reject, apply_tx, state_root
from .crypto import canonical, digest
from .parallel_exec import (analyze_tx, execute_block_parallel,
                            execute_block_serial)
from .sharding import RECEIPT_DOMAIN, partition

log = logging.getLogger(__name__)

# Structured records of every divergence the validation layer has caught in
# this process (bounded; a non-empty log after a block means a bug was found
# and the sequential result was used instead).  Tests assert this stays
# empty across the equivalence corpus.
DIVERGENCE_LOG: list[dict] = []
_DIVERGENCE_LOG_MAX = 128

_WAVE, _BARRIER, _CROSS = "wave", "barrier", "cross"


class _Divergence(RuntimeError):
    """The fast path detected an internal inconsistency (e.g. a receipt leg
    faulted unexpectedly).  Never reaches callers: it is converted into a
    sequential fallback (validate or not), because the fallback decision is
    itself deterministic."""


def exec_engine_enabled() -> bool:
    """Integration flag for the core wiring: unified engine unless =0."""
    return os.environ.get("FORTYX_EXEC_ENGINE", "1") != "0"


def clear_divergence_log() -> None:
    DIVERGENCE_LOG.clear()


def _record_divergence(record: dict) -> None:
    DIVERGENCE_LOG.append(record)
    del DIVERGENCE_LOG[:-_DIVERGENCE_LOG_MAX]
    log.warning("exec_engine divergence (sequential result used): %s", record)


def _is_cross_shard_transfer(tx: Any, shard_count: int) -> bool:
    """True for a native transfer/agent_transfer whose parties sit on
    different shards.  Pure function of the envelope's addresses."""
    if not isinstance(tx, dict) or tx.get("kind") not in ("transfer", "agent_transfer"):
        return False
    sender, recipient = tx.get("sender"), tx.get("recipient")
    from .sharding import _is_native

    if not _is_native(sender) or not _is_native(recipient) or sender == recipient:
        return False
    return partition(sender, shard_count) != partition(recipient, shard_count)


def _classify(tx: Any, state: dict, shard_count: int) -> str:
    if _is_cross_shard_transfer(tx, shard_count):
        return _CROSS
    if analyze_tx(tx, state).barrier:
        return _BARRIER
    return _WAVE


# Collections a cross-shard transfer's debit leg reads (resp. writes),
# keyed by the sender -- exactly the sender-keyed part of the audited
# access set in parallel_exec.analyze_tx for transfer/agent_transfer.
# The recipient's entries are never read by the debit leg: they live on
# the destination shard, so the source-shard view the leg historically
# ran against did not contain them either.
_DEBIT_READ_COLLECTIONS = ("balances", "nonces", "policies", "agents",
                           "agent_spent", "last_transfer_height")
_DEBIT_WRITE_COLLECTIONS = ("balances", "nonces", "agent_spent",
                            "last_transfer_height")


def _debit_leg(candidate: dict, tx: dict, shard_count: int,
               block_height: int, genesis_hash: str | None
               ) -> tuple[str, dict, int]:
    """Debit leg of one cross-shard transfer, as a pure function of the
    candidate state: returns ``(receipt_id, sender_writes, fee_delta)``
    and never mutates ``candidate``.

    Semantically this is ``ShardedLedger._debit_cross_shard`` without the
    full-shard working copy.  That copy existed so ``apply_tx`` could run
    against the source shard's partition; but for transfer/agent_transfer
    every entry ``apply_tx`` reads or writes is keyed by the sender (the
    recipient is absent from the source partition by construction), the
    policy VM is side-effect free, and the fee pool is only incremented.
    A projection holding exactly the sender's entries therefore produces
    entry-for-entry the same post-state on every key the leg may touch,
    and the isolated recipient credit is converted into the same receipt
    body (hence the same receipt id) as the sharded ledger's.
    """
    sender, recipient = tx["sender"], tx["recipient"]
    # The sharded debit leg performs this check against the destination
    # shard's contracts before running apply_tx; a contract record keyed
    # by the recipient can only live on the recipient's own partition, so
    # the full-dict check is the same check.
    if recipient in candidate.get("contracts", {}):
        raise Reject("native transfer to contract without withdraw entrypoint is disabled")
    proj: dict[str, Any] = {"balances": {}, "nonces": {}, "policies": {},
                            "agents": {}, "agent_spent": {},
                            "last_transfer_height": {}, "contracts": {},
                            "fee_pool": candidate["fee_pool"]}
    for coll in _DEBIT_READ_COLLECTIONS:
        entries = candidate.get(coll)
        if entries is not None and sender in entries:
            proj[coll][sender] = entries[sender]
    # TX-SLIM v2: the projection must dispatch as v2 and resolve the
    # sender's registry entry, exactly as the source partition would.
    # The sender's entry is the only registry entry a debit leg can read
    # (resolution is sender-keyed) or write (a registration rides its
    # own tx).  v1 candidates carry neither key and are untouched.
    v2 = "keys" in candidate
    if "tx_format" in candidate:
        proj["tx_format"] = candidate["tx_format"]
    if "forte_resources" in candidate:
        # Stage 4: the projection must dispatch on the resource-send
        # predicate exactly as the source partition would (the same
        # predicate carry as tx_format above).
        proj["forte_resources"] = candidate["forte_resources"]
    if "ecdsa_mode" in candidate:
        # Native ECDSA: the projection must dispatch on the ECDSA
        # predicate exactly as the source partition would (the same
        # predicate carry as tx_format above).
        proj["ecdsa_mode"] = candidate["ecdsa_mode"]
    if v2:
        proj["keys"] = {}
        entries = candidate.get("keys")
        if entries is not None and sender in entries:
            proj["keys"][sender] = entries[sender]
    apply_tx(proj, tx, block_height=block_height, genesis_hash=genesis_hash)
    if proj["balances"].get(recipient, 0) != tx["amount"]:
        # The recipient started absent (balance 0) in the projection, so a
        # successful transfer must have credited exactly the amount; the
        # credit is isolated into the receipt, never written back.
        raise _Divergence("cross-shard debit leg did not isolate the transfer amount")
    receipt = {"domain": RECEIPT_DOMAIN, "tx_digest": digest(tx),
               "sender": sender, "recipient": recipient,
               "amount": tx["amount"], "nonce": tx["nonce"],
               "src_shard": partition(sender, shard_count),
               "dst_shard": partition(recipient, shard_count),
               "block_height": block_height}
    writes = {coll: proj[coll][sender] for coll in _DEBIT_WRITE_COLLECTIONS
              if sender in proj[coll]}
    if v2 and sender in proj["keys"]:
        # Either the copied registry entry (unchanged) or the staged
        # registration this tx just landed; both belong to the sender's
        # shard and are written back with the other sender writes.
        writes["keys"] = proj["keys"][sender]
    return digest(receipt), writes, proj["fee_pool"] - candidate["fee_pool"]


def _leg_waves(run: list[dict]) -> list[list[int]]:
    """Dependency levels for a cross run: leg j depends on leg i < j iff
    their {sender, recipient} account sets intersect (any RAW/WAR/WAW
    conflict at account granularity; the shared fee pool is an additive
    ordered merge and never orders legs).  Longest-path levelling, a pure
    function of the run's address sequence; indices within a wave are
    ascending.  Legs inside one wave are pairwise account-disjoint, so
    their debit projections commute and may be computed concurrently
    against the same pre-wave candidate."""
    waves: list[list[int]] = []
    last_touch: dict[str, int] = {}
    for idx, tx in enumerate(run):
        level = 0
        for acct in (tx["sender"], tx["recipient"]):
            prev = last_touch.get(acct)
            if prev is not None and prev + 1 > level:
                level = prev + 1
        for acct in (tx["sender"], tx["recipient"]):
            last_touch[acct] = level
        while len(waves) <= level:
            waves.append([])
        waves[level].append(idx)
    return waves


def _execute_cross_run(candidate: dict, run: list[dict], shard_count: int,
                       block_height: int, genesis_hash: str | None,
                       info: dict, *, workers: int = 1,
                       backend: str = "serial") -> dict:
    """Execute consecutive cross-shard transfers through the receipt
    protocol with synchronous settlement, directly on the candidate.
    Returns the candidate (canonical: receipt bookkeeping is block-local
    scratch and never enters it).

    Debit legs are computed per dependency wave -- concurrently when the
    caller's backend allows threads -- and settled strictly in block
    order: sender write-back, then the deferred recipient-overflow check
    against the recipient's live balance (the one sequential check the
    debit leg cannot perform, because the destination partition is
    untouched by it), then the credit leg.  An overflow therefore rejects
    the block with the sender's nonce/fee consumed into a candidate that
    is discarded, exactly as sequential execution rejects it."""
    waves = _leg_waves(run)
    settled: set[str] = set()
    threaded = (backend in ("thread", "process") and workers > 1
                and any(len(wave) > 1 for wave in waves))
    pool = ThreadPoolExecutor(max_workers=min(workers, len(run))) if threaded else None
    try:
        for wave in waves:
            if pool is not None and len(wave) > 1:
                legs = list(pool.map(
                    lambda i: _debit_leg(candidate, run[i], shard_count,
                                         block_height, genesis_hash), wave))
            else:
                legs = [_debit_leg(candidate, run[i], shard_count,
                                   block_height, genesis_hash) for i in wave]
            for i, (rid, writes, fee_delta) in zip(wave, legs):
                tx = run[i]
                if rid in settled:
                    raise _Divergence("duplicate cross-shard receipt")
                for coll, value in writes.items():
                    candidate.setdefault(coll, {})[tx["sender"]] = value
                candidate["fee_pool"] += fee_delta
                recipient = tx["recipient"]
                balance = candidate["balances"].get(recipient, 0)
                if balance > MAX_AMOUNT - tx["amount"]:
                    raise Reject("recipient balance overflow")
                candidate["balances"][recipient] = balance + tx["amount"]
                settled.add(rid)
                info["receipts_settled"] += 1
    finally:
        if pool is not None:
            pool.shutdown(wait=True)
    return candidate


def _execute_unified(state: dict, txs: list[dict], *, shard_count: int,
                     workers: int, backend: str, block_height: int,
                     genesis_hash: str | None, info: dict) -> dict:
    """The sharded + parallel fast path.  Raises Reject exactly when
    sequential execution rejects (by the construction argument), or
    _Divergence when it detects an internal inconsistency."""
    if "xshard_outbox" in state or "xshard_consumed" in state:
        # Input carries raw ShardedLedger bookkeeping; the partition/merge
        # round-trip would not preserve it.  Sequential is the only path
        # that is definitionally correct for such a state.
        info["segments"].append({"type": "serial-guard", "transactions": len(txs)})
        return execute_block_serial(state, txs, block_height=block_height,
                                    genesis_hash=genesis_hash)
    from .transfer_verify import is_enabled as _transfer_verify_enabled

    if _transfer_verify_enabled():
        # The opt-in transfer-verify hook reads the full balance map inside
        # apply_tx; no partitioned/isolated execution may sit under it.
        info["segments"].append({"type": "serial-guard", "transactions": len(txs)})
        return execute_block_serial(state, txs, block_height=block_height,
                                    genesis_hash=genesis_hash)

    classes = [_classify(tx, state, shard_count) for tx in txs]
    candidate = copy.deepcopy(state)
    i = 0
    while i < len(txs):
        kind = classes[i]
        j = i
        while j < len(txs) and classes[j] == kind:
            j += 1
        run = txs[i:j]
        if kind == _WAVE:
            candidate, sub = execute_block_parallel(
                candidate, run, block_height=block_height,
                genesis_hash=genesis_hash, workers=workers, backend=backend)
            info["wave_transactions"] += len(run)
            info["wave_count"] += sub["wave_count"]
            if sub["fallback"]:
                info["wave_fallbacks"] += 1
            info["segments"].append({"type": "wave", "transactions": len(run),
                                     "waves": sub["wave_count"],
                                     "fallback": sub["fallback"]})
        elif kind == _BARRIER:
            for tx in run:
                apply_tx(candidate, tx, block_height=block_height,
                         genesis_hash=genesis_hash)
            info["barrier_transactions"] += len(run)
            info["segments"].append({"type": "barrier", "transactions": len(run)})
        else:  # _CROSS
            candidate = _execute_cross_run(candidate, run, shard_count,
                                           block_height, genesis_hash, info,
                                           workers=workers, backend=backend)
            info["cross_shard_transactions"] += len(run)
            info["segments"].append({"type": "cross", "transactions": len(run)})
        i = j
    return candidate


def execute_block(state: dict, txs: list[dict], height: int | None = None, *,
                  block_height: int | None = None, shards: int = 4,
                  workers: int = 4, backend: str = "process",
                  validate: bool = True,
                  genesis_hash: str | None = None) -> tuple[dict, dict]:
    """Execute one block: sharded routing + parallel waves + serial barriers.

    Drop-in replacement for the ``parallel_exec.execute_block`` call in
    ``core._proposal_uncached`` (plus the ``height``/``shards``/``validate``
    parameters of this engine).  Returns ``(new_state, info)``; the input
    state is never mutated.  Raises :class:`fortress.core.Reject` exactly
    when canonical sequential execution rejects the block.

    With ``validate=True`` the sequential reference is computed and compared
    for every block; any divergence falls back to the sequential result and
    is recorded (see module docstring).  With ``validate=False`` only
    *detected* fast-path failures fall back (a fast-path ``Reject`` is also
    always cross-checked against the sequential reference, so a spurious
    rejection cannot slip through either); silent equivalence of accepted
    blocks then rests on the construction argument and the differential
    test corpus.
    """
    if backend not in ("process", "thread", "serial"):
        raise ValueError("backend must be 'process', 'thread' or 'serial'")
    if type(workers) is not int or not 1 <= workers <= 16:
        raise ValueError("workers must be 1..16")
    if type(shards) is not int or not 1 <= shards <= 1024:
        raise ValueError("shards must be 1..1024")
    if not isinstance(txs, list) or len(txs) > 100:
        raise Reject("block transaction cap exceeded")
    resolved_height = block_height if block_height is not None else (
        height if height is not None else 1)

    info: dict[str, Any] = {
        "mode": "fortyx-exec-engine-v1",
        "shards": shards, "workers": workers, "backend": backend,
        "transactions": len(txs), "segments": [],
        "wave_transactions": 0, "barrier_transactions": 0,
        "cross_shard_transactions": 0, "receipts_settled": 0,
        "wave_count": 0, "wave_fallbacks": 0,
        "fallback": False, "verified": False, "divergence": None,
    }

    fast_state: dict | None = None
    fast_reject: Reject | None = None
    fast_error: BaseException | None = None
    try:
        fast_state = _execute_unified(
            state, txs, shard_count=shards, workers=workers, backend=backend,
            block_height=resolved_height, genesis_hash=genesis_hash, info=info)
    except Reject as exc:
        fast_reject = exc
    except _Divergence as exc:
        fast_error = exc
    except Exception as exc:  # unexpected: only validation may absorb it
        if not validate:
            raise
        fast_error = exc

    if fast_error is None and fast_reject is None and not validate:
        return fast_state, info

    if isinstance(fast_error, _Divergence) and not validate:
        # Detected internal failure: deterministic sequential fallback.
        info["fallback"] = True
        info["divergence"] = {"kind": "fast_detected_failure",
                              "detail": str(fast_error)}
        _record_divergence(info["divergence"])
        reference = execute_block_serial(state, txs, block_height=resolved_height,
                                         genesis_hash=genesis_hash)
        return reference, info

    # Validation path (validate=True, or a Reject whose outcome must be
    # cross-checked): compute the sequential reference and let it decide.
    seq_state: dict | None = None
    seq_reject: Reject | None = None
    try:
        seq_state = execute_block_serial(state, txs, block_height=resolved_height,
                                         genesis_hash=genesis_hash)
    except Reject as exc:
        seq_reject = exc

    if seq_reject is not None:
        if fast_reject is not None and fast_error is None:
            raise fast_reject  # both reject: outcome agreement, no divergence
        record = {"kind": "fast_accepted_seq_rejected" if fast_error is None
                  else "fast_error_seq_rejected",
                  "detail": str(fast_error) if fast_error is not None else "",
                  "height": resolved_height, "transactions": len(txs)}
        _record_divergence(record)
        seq_reject.divergence = record  # type: ignore[attr-defined]
        raise seq_reject
    if fast_reject is not None:
        record = {"kind": "fast_rejected_seq_accepted",
                  "detail": str(fast_reject), "height": resolved_height,
                  "transactions": len(txs),
                  "seq_root": state_root(seq_state)}
        _record_divergence(record)
        info["fallback"] = True
        info["divergence"] = record
        return seq_state, info
    if fast_error is not None:
        record = {"kind": "fast_error", "detail": repr(fast_error),
                  "height": resolved_height, "transactions": len(txs),
                  "seq_root": state_root(seq_state)}
        _record_divergence(record)
        info["fallback"] = True
        info["divergence"] = record
        return seq_state, info
    # Both produced a state: compare canonical bytes (stronger than roots).
    if canonical(fast_state) != canonical(seq_state):
        record = {"kind": "state_mismatch", "height": resolved_height,
                  "transactions": len(txs),
                  "fast_root": state_root(fast_state),
                  "seq_root": state_root(seq_state)}
        _record_divergence(record)
        info["fallback"] = True
        info["divergence"] = record
        return seq_state, info
    info["verified"] = True
    return fast_state, info
