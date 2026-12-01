"""Partitioned block execution (Validator Sharding Phase 0, 2026-11-18).

Phase 0 separates EXECUTION and STORAGE by shard while consensus and the
trust model stay exactly as they are: every validator still runs the same
QBFT over the full state, and every validator still stores every shard.
What changes is the shape of execution inside one node:

* The block state is held as per-shard partitions (the
  :class:`fortress.sharding.ShardedLedger` split), never as one flat dict.
* Each transaction is decomposed into per-shard SEGMENTS.  A segment runs
  on a :class:`PartialExecutor` bound to one shard, and a PartialExecutor
  can only ever touch its own shard's partition -- plus the receipt boxes,
  which are the one sanctioned cross-shard channel (a receipt is handed
  from the source shard's outbox to the destination shard's inbox as
  DATA; state partitions are never crossed).
* Cross-shard transfers run the receipt protocol with synchronous
  settlement (debit leg on the source partition -> receipt -> credit leg
  on the destination partition), exactly as
  :mod:`fortress.exec_engine` defines it, and every receipt produced is
  committed under the block's receipts root
  (:mod:`fortress.receipt_proofs`).
* Transactions whose effects span shards in ways the segment model does
  not decompose (serial barriers in the parallel-exec analysis: the
  staking/bridge/STARK families, EVM envelopes, unresolvable call graphs)
  run through a coordinator step over the merged view of exactly the
  touched partitions -- all shards for a barrier.  Untouched partitions
  are never read or written by any step.

The composed result is BIT-IDENTICAL to canonical execution
(:func:`fortress.exec_engine.execute_block`, hence to sequential
``core.apply_tx`` in block order): same final state, same state root,
same receipts.  :func:`execute_block_partitioned` enforces this with the
same validation discipline as the unified engine -- with ``validate=True``
every block is compared against the sequential reference and any
divergence falls back to it deterministically and is recorded in
``fortress.exec_engine.DIVERGENCE_LOG``; a partitioned-path ``Reject`` is
always cross-checked against the sequential outcome, with or without
validation.  Divergence is a bug to report, never a state that ships.

This module is additive: ``exec_engine``'s API, defaults and env flags
are unchanged, and nothing here is wired into the consensus path.  Phase
0 is the execution/storage substrate that later phases (validator-count
growth, then per-shard committees) build on; see
docs/SHARDING_PHASE0_20261117.md.
"""
from __future__ import annotations

import logging
from typing import Any, Callable

from . import exec_engine
from .core import MAX_AMOUNT, Reject, state_root
from .crypto import canonical, digest
from .parallel_exec import FEE_KEY, analyze_tx, execute_block_serial
from .receipt_proofs import block_commitment
from .sharding import (RECEIPT_DOMAIN, ShardedLedger, _is_native, partition)

log = logging.getLogger(__name__)


class _Divergence(RuntimeError):
    """The partitioned path detected an internal inconsistency.  Never
    reaches callers: it becomes a deterministic sequential fallback."""


class PartialExecutor:
    """Executes ONE shard's segments of a block.

    A PartialExecutor holds no state of its own; it checks out exactly one
    partition -- its own -- from the owning :class:`PartitionedExecutor`.
    The only cross-shard data it ever receives is a receipt body handed to
    :meth:`credit_leg` as data (the receipt protocol's sanctioned
    channel); it never reads or writes another shard's partition.
    """

    def __init__(self, executor: "PartitionedExecutor", shard: int):
        self._ex = executor
        self.shard = shard

    @property
    def _actor(self) -> str:
        return f"partial:{self.shard}"

    def _partition(self) -> dict:
        return self._ex._checkout(self.shard, self._actor)

    def debit_leg(self, tx: dict, *, block_height: int,
                  genesis_hash: str | None) -> dict:
        """Debit leg of a cross-shard transfer against ONLY this (source)
        shard's partition.  Returns the receipt body; the receipt is
        recorded in this shard's outbox for the destination's credit leg.

        Reuses :func:`fortress.exec_engine._debit_leg`, whose projection
        argument applies verbatim: every entry a transfer's sender side
        reads or writes is keyed by the sender, hence lives in this
        partition.  The one destination-side pre-check (contract
        recipient) is the coordinator's, performed on the destination
        partition before dispatch -- the observable Reject is identical.
        """
        ex = self._ex
        part = self._partition()
        rid, writes, fee_delta = exec_engine._debit_leg(
            part, tx, ex.shard_count, block_height, genesis_hash)
        for coll, value in writes.items():
            part.setdefault(coll, {})[tx["sender"]] = value
        part["fee_pool"] += fee_delta
        receipt = {"domain": RECEIPT_DOMAIN, "tx_digest": digest(tx),
                   "sender": tx["sender"], "recipient": tx["recipient"],
                   "amount": tx["amount"], "nonce": tx["nonce"],
                   "src_shard": self.shard,
                   "dst_shard": partition(tx["recipient"], ex.shard_count),
                   "block_height": block_height}
        if digest(receipt) != rid:
            raise _Divergence("partitioned debit leg receipt id mismatch")
        if rid in ex.outbox[self.shard] or rid in ex.consumed:
            raise _Divergence("duplicate cross-shard receipt")
        ex.outbox[self.shard][rid] = receipt
        ex.receipts.append(receipt)
        ex.shard_segments[self.shard]["receipts_produced"] += 1
        ex.shard_segments[self.shard]["transactions"] += 1
        return receipt

    def credit_leg(self, receipt: dict) -> None:
        """Credit leg: settle `receipt` against ONLY this (destination)
        shard's partition.  The receipt must be present, unconsumed, in
        the source shard's outbox -- the partitioned execution of the same
        presence check :meth:`fortress.sharding.ShardedLedger.claim_receipt`
        performs under the full-replication trust model.  (Phase 1+ will
        authenticate this handoff with the Merkle proof of
        :mod:`fortress.receipt_proofs` instead of outbox presence.)
        """
        ex = self._ex
        if receipt.get("dst_shard") != self.shard:
            raise _Divergence("receipt routed to the wrong shard segment")
        rid = digest(receipt)
        src = receipt["src_shard"]
        if ex.outbox[src].get(rid) != receipt:
            raise _Divergence("receipt not present in the source outbox")
        part = self._partition()
        recipient, amount = receipt["recipient"], receipt["amount"]
        balance = part["balances"].get(recipient, 0)
        if balance > MAX_AMOUNT - amount:
            # Sequential semantics: the block rejects (the owning
            # executor's working partitions are discarded by the caller).
            raise Reject("recipient balance overflow")
        part["balances"][recipient] = balance + amount
        del ex.outbox[src][rid]
        ex.inbox[self.shard][rid] = receipt
        ex.consumed[rid] = receipt
        ex.shard_segments[self.shard]["receipts_consumed"] += 1

    def apply_local(self, tx: dict, *, block_height: int,
                    genesis_hash: str | None) -> None:
        """Apply a transaction whose touched set is exactly this shard,
        against ONLY this shard's partition (via the sharded ledger's
        coordinated execution restricted to the singleton touched set).
        """
        ex = self._ex
        self._partition()  # the segment's one recorded partition access
        ex.ledger._execute(tx, {self.shard}, self.shard,
                           block_height=block_height,
                           genesis_hash=genesis_hash)
        ex.shard_segments[self.shard]["transactions"] += 1


class PartitionedExecutor:
    """A block executor over per-shard partitions of one state.

    Owns the partitions (a :class:`fortress.sharding.ShardedLedger` split
    of the input state; the input is never mutated), the per-shard
    receipt outboxes/inboxes (execution-local: like the unified engine,
    every receipt is settled inside its block, so no bookkeeping ever
    enters the composed state), and the coordinator that dispatches
    per-shard segments in block order.

    `access_hook`, when given, is called as ``hook(shard_index, actor)``
    on every partition checkout, where actor is ``"coordinator"`` or
    ``"partial:<shard>"`` -- the instrumentation the isolation tests (and
    future per-shard accounting) are built on.
    """

    def __init__(self, state: dict, *, shard_count: int = 4,
                 access_hook: Callable[[int, str], None] | None = None):
        if state.get("xshard_outbox") or state.get("xshard_consumed"):
            raise _Divergence(
                "state carries raw ShardedLedger bookkeeping; "
                "the partitioned path is not applicable")
        self.shard_count = shard_count
        self.ledger = ShardedLedger(state, shard_count=shard_count)
        self._hook = access_hook
        self.outbox: list[dict] = [dict() for _ in range(shard_count)]
        self.inbox: list[dict] = [dict() for _ in range(shard_count)]
        self.consumed: dict = {}
        self.receipts: list[dict] = []
        self.shard_segments: dict[int, dict] = {
            i: {"transactions": 0, "receipts_produced": 0,
                "receipts_consumed": 0} for i in range(shard_count)}

    # -- partition access -------------------------------------------------
    def _checkout(self, idx: int, actor: str) -> dict:
        if self._hook is not None:
            self._hook(idx, actor)
        return self.ledger.shards[idx]

    def partial(self, shard: int) -> PartialExecutor:
        return PartialExecutor(self, shard)

    # -- routing ------------------------------------------------------------
    def _touched_from_access(self, tx: dict, pre_state: dict) -> set[int]:
        """Touched shards for a non-barrier transaction: the shards of
        every entry in the audited parallel-exec access set, unioned with
        the sharded ledger's own routing (its all-shards fallback never
        applies to access-modeled kinds).  The fee-pool key is skipped:
        fees are an additive delta accounted to the fee-owner shard by
        the absorb step, not a partition read."""
        acc = analyze_tx(tx, pre_state)
        touched: set[int] = set()
        for key in acc.reads | acc.writes:
            if key == FEE_KEY or len(key) < 2:
                continue
            coll, entry = key[0], key[1]
            if isinstance(entry, str):
                touched.add(self.ledger._entry_shard(coll, entry))
        ledger_touched, _owner = self.ledger._touched_shards(tx)
        if len(ledger_touched) < self.shard_count:
            touched |= ledger_touched
        sender = tx.get("sender") if isinstance(tx, dict) else None
        if _is_native(sender):
            touched.add(partition(sender, self.shard_count))
        return touched or {0}

    # -- block execution ------------------------------------------------------
    def execute(self, txs: list[dict], *, block_height: int,
                genesis_hash: str | None, info: dict) -> dict:
        """Execute the block over the partitions; return the composed
        (merged) state.  Raises Reject exactly when canonical execution
        rejects, _Divergence on an internal inconsistency."""
        ledger = self.ledger
        # Classification mirrors exec_engine: pure functions of the
        # pre-state and the envelopes, computed once, up front.
        pre_state = ledger.merged_state()
        classes = [exec_engine._classify(tx, pre_state, self.shard_count)
                   for tx in txs]
        for tx, cls in zip(txs, classes):
            if cls == exec_engine._CROSS:
                src = partition(tx["sender"], self.shard_count)
                dst = partition(tx["recipient"], self.shard_count)
                # The debit leg's one destination-side pre-check, on the
                # destination partition, before any leg runs.
                dst_part = self._checkout(dst, "coordinator")
                if tx["recipient"] in dst_part.get("contracts", {}):
                    raise Reject("native transfer to contract without "
                                 "withdraw entrypoint is disabled")
                receipt = self.partial(src).debit_leg(
                    tx, block_height=block_height, genesis_hash=genesis_hash)
                self.partial(dst).credit_leg(receipt)
                info["cross_shard_transactions"] += 1
                info["receipts_settled"] += 1
                info["segments"].append({"type": "cross", "transactions": 1,
                                         "shards": [src, dst]})
            elif cls == exec_engine._BARRIER:
                _touched, owner = ledger._touched_shards(tx)
                all_shards = set(range(self.shard_count))
                for idx in sorted(all_shards):
                    self._checkout(idx, "coordinator")
                ledger._execute(tx, all_shards, owner,
                                block_height=block_height,
                                genesis_hash=genesis_hash)
                info["barrier_transactions"] += 1
                info["segments"].append({"type": "barrier", "transactions": 1,
                                         "shards": sorted(all_shards)})
            else:  # wave
                touched = self._touched_from_access(tx, pre_state)
                if len(touched) == 1:
                    (only,) = tuple(touched)
                    self.partial(only).apply_local(
                        tx, block_height=block_height,
                        genesis_hash=genesis_hash)
                    info["segments"].append({"type": "local", "transactions": 1,
                                             "shards": [only]})
                else:
                    _lt, owner = ledger._touched_shards(tx)
                    for idx in sorted(touched):
                        self._checkout(idx, "coordinator")
                    ledger._execute(tx, touched, owner,
                                    block_height=block_height,
                                    genesis_hash=genesis_hash)
                    info["segments"].append({"type": "coordinated",
                                             "transactions": 1,
                                             "shards": sorted(touched)})
                info["wave_transactions"] += 1
        if any(self.outbox):
            raise _Divergence("receipts left unsettled at end of block")
        return ledger.merged_state()


def execute_block_partitioned(state: dict, txs: list[dict],
                              height: int | None = None, *,
                              block_height: int | None = None,
                              shards: int = 4, validate: bool = True,
                              genesis_hash: str | None = None,
                              access_hook: Callable[[int, str], None] | None = None
                              ) -> tuple[dict, dict]:
    """Execute one block through the partitioned path.

    Returns ``(new_state, info)`` with the same contract as
    :func:`fortress.exec_engine.execute_block`: the input state is never
    mutated, and ``core.Reject`` is raised exactly when canonical
    sequential execution rejects the block.  On success via the
    partitioned path, ``info`` additionally carries the block's receipt
    commitment (``receipts_root`` / ``receipt_count`` / ``receipt_ids`` /
    ``receipt_proofs`` from :mod:`fortress.receipt_proofs`) and the
    per-shard segment summary (``shard_segments``).  On a fallback the
    receipt fields are None: the commitment is a product of the
    partitioned execution, and claiming one for a sequentially produced
    state would overstate what ran.

    States the partitioned path cannot represent (raw ShardedLedger
    bookkeeping keys) and the opt-in transfer-verify hook delegate to
    :func:`fortress.exec_engine.execute_block`, which applies its own
    serial guard -- the same treatment the unified engine gives them.
    """
    if type(shards) is not int or not 1 <= shards <= 1024:
        raise ValueError("shards must be 1..1024")
    if not isinstance(txs, list) or len(txs) > 100:
        raise Reject("block transaction cap exceeded")
    resolved_height = block_height if block_height is not None else (
        height if height is not None else 1)

    info: dict[str, Any] = {
        "mode": "fortyx-partitioned-exec-v1",
        "shards": shards, "transactions": len(txs), "segments": [],
        "wave_transactions": 0, "barrier_transactions": 0,
        "cross_shard_transactions": 0, "receipts_settled": 0,
        "fallback": False, "verified": False, "divergence": None,
        "delegated": None, "shard_segments": None,
        "receipts_root": None, "receipt_count": None,
        "receipt_ids": None, "receipt_proofs": None,
    }

    from .transfer_verify import is_enabled as _transfer_verify_enabled

    if state.get("xshard_outbox") or state.get("xshard_consumed") \
            or _transfer_verify_enabled():
        out, einfo = exec_engine.execute_block(
            state, txs, block_height=resolved_height, shards=shards,
            workers=1, backend="serial", validate=validate,
            genesis_hash=genesis_hash)
        info.update({k: einfo[k] for k in
                     ("segments", "wave_transactions", "barrier_transactions",
                      "cross_shard_transactions", "receipts_settled",
                      "fallback", "verified", "divergence")})
        info["delegated"] = "serial-guard"
        return out, info

    executor: PartitionedExecutor | None = None
    fast_state: dict | None = None
    fast_reject: Reject | None = None
    fast_error: BaseException | None = None
    try:
        executor = PartitionedExecutor(state, shard_count=shards,
                                       access_hook=access_hook)
        fast_state = executor.execute(txs, block_height=resolved_height,
                                      genesis_hash=genesis_hash, info=info)
    except Reject as exc:
        fast_reject = exc
    except _Divergence as exc:
        fast_error = exc
    except Exception as exc:  # unexpected: only validation may absorb it
        if not validate:
            raise
        fast_error = exc

    if fast_error is None and fast_reject is None and not validate:
        _fill_receipt_info(info, executor)
        info["shard_segments"] = executor.shard_segments
        return fast_state, info

    if isinstance(fast_error, _Divergence) and not validate:
        info["fallback"] = True
        info["divergence"] = {"kind": "fast_detected_failure",
                              "detail": str(fast_error)}
        exec_engine._record_divergence(info["divergence"])
        reference = execute_block_serial(state, txs,
                                         block_height=resolved_height,
                                         genesis_hash=genesis_hash)
        return reference, info

    seq_state: dict | None = None
    seq_reject: Reject | None = None
    try:
        seq_state = execute_block_serial(state, txs,
                                         block_height=resolved_height,
                                         genesis_hash=genesis_hash)
    except Reject as exc:
        seq_reject = exc

    if seq_reject is not None:
        if fast_reject is not None and fast_error is None:
            raise fast_reject  # both reject: outcome agreement
        record = {"kind": "fast_accepted_seq_rejected" if fast_error is None
                  else "fast_error_seq_rejected",
                  "detail": str(fast_error) if fast_error is not None else "",
                  "height": resolved_height, "transactions": len(txs)}
        exec_engine._record_divergence(record)
        seq_reject.divergence = record  # type: ignore[attr-defined]
        raise seq_reject
    if fast_reject is not None:
        record = {"kind": "fast_rejected_seq_accepted",
                  "detail": str(fast_reject), "height": resolved_height,
                  "transactions": len(txs), "seq_root": state_root(seq_state)}
        exec_engine._record_divergence(record)
        info["fallback"] = True
        info["divergence"] = record
        return seq_state, info
    if fast_error is not None:
        record = {"kind": "fast_error", "detail": repr(fast_error),
                  "height": resolved_height, "transactions": len(txs),
                  "seq_root": state_root(seq_state)}
        exec_engine._record_divergence(record)
        info["fallback"] = True
        info["divergence"] = record
        return seq_state, info
    if canonical(fast_state) != canonical(seq_state):
        record = {"kind": "state_mismatch", "height": resolved_height,
                  "transactions": len(txs),
                  "fast_root": state_root(fast_state),
                  "seq_root": state_root(seq_state)}
        exec_engine._record_divergence(record)
        info["fallback"] = True
        info["divergence"] = record
        return seq_state, info
    info["verified"] = True
    _fill_receipt_info(info, executor)
    info["shard_segments"] = executor.shard_segments
    return fast_state, info


def _fill_receipt_info(info: dict, executor: PartitionedExecutor) -> None:
    commitment = block_commitment(executor.receipts)
    info["receipts_root"] = commitment["receipts_root"]
    info["receipt_count"] = commitment["receipt_count"]
    info["receipt_ids"] = commitment["receipt_ids"]
    info["receipt_proofs"] = commitment["proofs"]
