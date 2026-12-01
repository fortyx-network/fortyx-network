"""Bounded-memory verified chain cache for the dashboard (2026-11-18 diet).

Replaces the per-node full verified chain copies of ``ChainCache`` for
KV-backed network homes:

* head selection reads only each node's tip (height, hash) -- most
  replicated head first, then highest, exactly like ``ChainCache``;
* ONE :class:`~fortress.light_chain.LightVerifier` replays the winning
  node's blocks through ``core.commit`` (certificates, execution, state
  roots, supply) and keeps only the verified state + a 257-block tail;
* every verified block is recorded in a local index
  (``dashboard-index.sqlite3``: block brief, tx briefs, blob SHA3-256) so
  list/detail endpoints use bounded queries, and full blocks are re-read
  from a node's KV store on demand and accepted only if their bytes hash
  to the verified record (small byte-capped LRU);
* the verified state is checkpointed (``dashboard-light-checkpoint.json``)
  so a restart resumes instead of replaying from genesis; a checkpoint is
  accepted only if its state root equals the committed state root of the
  source block at that height and the block hash matches the index.

The dashboard never writes to node homes.
"""
from __future__ import annotations

import collections
import json
import sqlite3
import threading
import time
from collections import Counter
from pathlib import Path

from .core import Reject
from .light_chain import (KVReader, LightVerifier, blob_sha, load_checkpoint_file,
                          save_checkpoint_file)

_SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS vblocks (
    height INTEGER PRIMARY KEY, hash TEXT NOT NULL, blob_sha3 TEXT NOT NULL,
    tx_count INTEGER NOT NULL, brief TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS vblocks_hash ON vblocks(hash);
CREATE TABLE IF NOT EXISTS vtxs (
    height INTEGER NOT NULL, idx INTEGER NOT NULL, hash TEXT NOT NULL,
    sender TEXT, recipient TEXT, brief TEXT NOT NULL, PRIMARY KEY(height, idx));
CREATE INDEX IF NOT EXISTS vtxs_hash ON vtxs(hash);
CREATE INDEX IF NOT EXISTS vtxs_sender ON vtxs(sender, height);
CREATE INDEX IF NOT EXISTS vtxs_recipient ON vtxs(recipient, height);
"""

BLOCK_LRU_BYTES = 12_000_000
BLOCK_LRU_ITEMS = 48


class VerifiedIndex:
    """Index of verified blocks; rows are only written after commit() passed."""

    def __init__(self, path: Path):
        self.path = Path(path)
        self.db = sqlite3.connect(str(self.path), timeout=10.0, isolation_level=None,
                                  check_same_thread=False)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=NORMAL")
        self.db.executescript(_SCHEMA)
        self.lock = threading.RLock()
        self._tx_total: dict[int, int] = {}
        self._pending = False

    def meta(self, key):
        with self.lock:
            row = self.db.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
        return row[0] if row else None

    def set_meta(self, key, value):
        with self.lock:
            self.db.execute("INSERT INTO meta(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                            (key, str(value)))

    def clear(self, genesis_hash: str):
        with self.lock:
            self.flush()
            self.db.execute("BEGIN IMMEDIATE")
            self.db.execute("DELETE FROM vblocks")
            self.db.execute("DELETE FROM vtxs")
            self.db.execute("DELETE FROM meta")
            self.db.execute("INSERT INTO meta(key,value) VALUES('genesis_hash',?)", (genesis_hash,))
            self.db.execute("COMMIT")
            self._tx_total.clear()

    def truncate_above(self, height: int):
        with self.lock:
            self.flush()
            self.db.execute("BEGIN IMMEDIATE")
            self.db.execute("DELETE FROM vblocks WHERE height>?", (height,))
            self.db.execute("DELETE FROM vtxs WHERE height>?", (height,))
            self.db.execute("COMMIT")
            self._tx_total.clear()

    def max_height(self) -> int:
        with self.lock:
            return self.db.execute("SELECT COALESCE(MAX(height),0) FROM vblocks").fetchone()[0]

    def add(self, block: dict, sha: str, brief_block, brief_tx):
        with self.lock:
            if not self._pending:
                self.db.execute("BEGIN IMMEDIATE")
                self._pending = True
            h = block["height"]
            self.db.execute("INSERT OR REPLACE INTO vblocks VALUES (?,?,?,?,?)",
                            (h, block["hash"], sha, len(block["transactions"]),
                             json.dumps(brief_block(block), separators=(",", ":"))))
            rows = []
            for i, tx in enumerate(block["transactions"]):
                b = brief_tx(tx, h, i)
                s, r = tx.get("sender"), tx.get("recipient")
                rows.append((h, i, b["hash"], s if type(s) is str else None, r if type(r) is str else None,
                             json.dumps(b, separators=(",", ":"))))
            self.db.executemany("INSERT OR REPLACE INTO vtxs VALUES (?,?,?,?,?,?)", rows)

    def flush(self):
        with self.lock:
            if self._pending:
                self.db.execute("COMMIT")
                self._pending = False

    # -- bounded reads (always limited to a snapshot height) --------------
    def row(self, height: int):
        with self.lock:
            return self.db.execute("SELECT hash, blob_sha3 FROM vblocks WHERE height=?", (height,)).fetchone()

    def tx_total(self, n: int) -> int:
        with self.lock:
            if n not in self._tx_total:
                if len(self._tx_total) > 64:
                    self._tx_total.clear()
                self._tx_total[n] = self.db.execute(
                    "SELECT COALESCE(SUM(tx_count),0) FROM vblocks WHERE height<=?", (n,)).fetchone()[0]
            return self._tx_total[n]

    def activity(self, n: int, k: int) -> list:
        with self.lock:
            rows = self.db.execute("SELECT height, tx_count FROM vblocks WHERE height<=? AND height>? ORDER BY height",
                                   (n, n - k)).fetchall()
        return [{"height": h, "count": c} for h, c in rows]

    def briefs_desc(self, lo: int, hi: int) -> list:
        """Block briefs for heights lo+1..hi, newest first."""
        with self.lock:
            rows = self.db.execute("SELECT brief FROM vblocks WHERE height>? AND height<=? ORDER BY height DESC",
                                   (lo, hi)).fetchall()
        return [json.loads(r[0]) for r in rows]

    def height_of_hash(self, block_hash: str, n: int, newest: bool):
        order = "DESC" if newest else "ASC"
        with self.lock:
            row = self.db.execute(f"SELECT height FROM vblocks WHERE hash=? AND height<=? ORDER BY height {order} LIMIT 1",
                                  (block_hash, n)).fetchone()
        return row[0] if row else None

    def tx_position(self, tx_hash: str, n: int):
        # Same order as scanning blocks newest-first, transactions in order.
        with self.lock:
            return self.db.execute("SELECT height, idx FROM vtxs WHERE hash=? AND height<=? ORDER BY height DESC, idx ASC LIMIT 1",
                                   (tx_hash, n)).fetchone()

    def txs_desc(self, n: int, skip: int, limit: int) -> list:
        with self.lock:
            rows = self.db.execute("SELECT brief FROM vtxs WHERE height<=? ORDER BY height DESC, idx DESC LIMIT ? OFFSET ?",
                                   (n, limit, skip)).fetchall()
        return [json.loads(r[0]) for r in rows]

    def history(self, addr: str, n: int, limit: int) -> list:
        with self.lock:
            rows = self.db.execute(
                "SELECT height, idx, brief FROM vtxs WHERE sender=? AND height<=? "
                "UNION SELECT height, idx, brief FROM vtxs WHERE recipient=? AND height<=? "
                "ORDER BY height DESC, idx DESC LIMIT ?", (addr, n, addr, n, limit)).fetchall()
        return [json.loads(r[2]) for r in rows]


class _BlockLRU:
    def __init__(self):
        self.lock = threading.Lock()
        self.items: collections.OrderedDict = collections.OrderedDict()
        self.bytes = 0

    def get(self, key):
        with self.lock:
            hit = self.items.get(key)
            if hit is not None:
                self.items.move_to_end(key)
                return hit[0]
        return None

    def put(self, key, block, size):
        if size > BLOCK_LRU_BYTES // 2:
            return
        with self.lock:
            if key in self.items:
                return
            self.items[key] = (block, size)
            self.bytes += size
            while self.items and (self.bytes > BLOCK_LRU_BYTES or len(self.items) > BLOCK_LRU_ITEMS):
                _, (_, s) = self.items.popitem(last=False)
                self.bytes -= s


class DiskBlocks:
    """Read-only sequence of the verified blocks 1..n (bounded memory).

    Indexing returns full block dicts re-read from a node KV store, accepted
    only when the stored bytes hash to the verified index record.  Callers
    must not mutate returned blocks (they may be shared via the LRU).
    """

    def __init__(self, cache: "LightChainCache", n: int, preferred: int):
        self._cache = cache
        self._n = n
        self._preferred = preferred
        self.index = cache.index

    def __len__(self):
        return self._n

    def __bool__(self):
        return self._n > 0

    def _block(self, height: int) -> dict:
        row = self.index.row(height)
        if row is None:
            raise ValueError("verified block index row missing")
        block_hash, sha = row
        key = (height, sha)
        hit = self._cache.lru.get(key)
        if hit is not None:
            return hit
        for reader in self._cache.readers_in_order(self._preferred):
            try:
                blob = reader.block_blob(height)
            except sqlite3.Error:
                continue
            if blob is not None and blob_sha(blob) == sha:
                block = json.loads(blob.decode("utf-8"))
                if block.get("hash") != block_hash:
                    continue
                self._cache.lru.put(key, block, len(blob))
                return block
        raise ValueError("verified block bytes unavailable from local stores")

    def __getitem__(self, index):
        if isinstance(index, slice):
            start, stop, step = index.indices(self._n)
            return [self._block(i + 1) for i in range(start, stop, step)]
        if index < 0:
            index += self._n
        if not 0 <= index < self._n:
            raise IndexError("block index out of range")
        return self._block(index + 1)

    def __iter__(self):
        for i in range(self._n):
            yield self._block(i + 1)

    def __reversed__(self):
        for i in range(self._n, 0, -1):
            yield self._block(i)

    # -- bounded index queries used by the dashboard hot paths -------------
    def total_transactions(self) -> int:
        return self.index.tx_total(self._n)

    def activity(self, k: int) -> list:
        return self.index.activity(self._n, k)

    def briefs_desc(self, start: int, end: int) -> list:
        """Equivalent of [_brief_block(b) for b in reversed(blocks[start:end])]."""
        return self.index.briefs_desc(start, min(end, self._n))

    def height_of_hash(self, block_hash: str, newest: bool = False):
        return self.index.height_of_hash(block_hash, self._n, newest)

    def tx_position(self, tx_hash: str):
        return self.index.tx_position(tx_hash, self._n)

    def txs_desc(self, skip: int, limit: int) -> list:
        return self.index.txs_desc(self._n, skip, limit)

    def history(self, addr: str, limit: int) -> list:
        return self.index.history(addr, self._n, limit)


class LightChainCache:
    """Drop-in for dashboard.ChainCache.read() with bounded memory."""

    INDEX_NAME = "dashboard-index.sqlite3"
    CHECKPOINT_NAME = "dashboard-light-checkpoint.json"
    CHECKPOINT_EVERY_BLOCKS = 25
    CHECKPOINT_EVERY_SECONDS = 60.0
    STATE_CROSSCHECK_SECONDS = 30.0
    WAIT_WARM = 2.0       # max wait for the verifier to reach a new head
    WAIT_COLD = 45.0      # max wait when nothing is verified yet

    def __init__(self, home: Path, count: int, expected_genesis: str | None, *,
                 index_path: Path | None = None, checkpoint_path: Path | None = None,
                 start_worker: bool = True):
        from .dashboard import _brief_block, _brief_tx
        self._brief_block, self._brief_tx = _brief_block, _brief_tx
        self.home = Path(home)
        self.count = count
        self.expected_genesis = expected_genesis
        self.guard = threading.RLock()
        self.verifications = 0
        self.readers = [KVReader(self.home / f"node{i}") for i in range(count)]
        self._tips: dict[int, tuple] = {}
        self.index = VerifiedIndex(index_path or self.home / self.INDEX_NAME)
        self.checkpoint_path = Path(checkpoint_path or self.home / self.CHECKPOINT_NAME)
        self.lru = _BlockLRU()
        self._verifier: LightVerifier | None = None
        self._snapshot: dict | None = None      # {'chain','head','source'}
        self._failed: dict[tuple, str] = {}     # head -> "Type: msg"
        self._target: tuple | None = None       # (head, node index)
        self._cond = threading.Condition()
        self._last_cp = (0, 0.0)
        self._last_crosscheck = 0.0
        self._worker = None
        self.last_error: str | None = None
        if start_worker:
            self._worker = threading.Thread(target=self._run, name="dashboard-light-verifier", daemon=True)
            self._worker.start()

    @staticmethod
    def applicable(home: Path, count: int) -> bool:
        if not count:
            return False
        for i in range(count):
            reader = KVReader(Path(home) / f"node{i}")
            try:
                if not reader.exists() or reader.surgery_pending():
                    return False
            except Exception:
                return False
            finally:
                reader.close()
        return True

    def readers_in_order(self, preferred: int):
        yield self.readers[preferred]
        for i, r in enumerate(self.readers):
            if i != preferred:
                yield r

    # -- head discovery ---------------------------------------------------
    def _marker(self, i: int) -> tuple:
        from .dashboard import ChainCache
        return ChainCache._marker(self.readers[i].node_dir)

    def _tip(self, i: int) -> tuple:
        marker = self._marker(i)
        cached = self._tips.get(i)
        if cached and cached[0] == marker:
            return cached[1]
        reader = self.readers[i]
        if not reader.exists():
            raise FileNotFoundError(f"[Errno 2] No such file or directory: '{reader.path}'")
        try:
            if reader.surgery_pending():
                raise ValueError("chain.json modified externally; KV store not authoritative")
            genesis = reader.meta("genesis")
            if genesis is None:
                raise ValueError("chain store is empty")
            if self.expected_genesis and genesis["hash"] != self.expected_genesis:
                raise ValueError("genesis hash mismatch")
            head = reader.tip()
        except sqlite3.Error as exc:
            raise ValueError(f"chain store unreadable: {exc}") from exc
        self._tips[i] = (marker, head)
        return head

    # -- request path -----------------------------------------------------
    def read(self) -> tuple[dict, int, list[str]]:
        from .dashboard import DashboardError
        for _attempt in range(3):
            with self.guard:
                errors: list[str] = []
                tips: list[tuple[tuple, int]] = []
                for i in range(self.count):
                    try:
                        tips.append((self._tip(i), i))
                    except (OSError, ValueError, TypeError, KeyError, RecursionError) as exc:
                        errors.append(f"node{i}: {type(exc).__name__}: {str(exc)[:80]}")
                failed = dict(self._failed)
                usable = [(h, i) for h, i in tips if h not in failed]
                for h, i in tips:
                    if h in failed:
                        errors.append(f"node{i}: {failed[h]}")
                if not usable:
                    if tips and all("rollback" in failed[h] for h, _ in tips):
                        self._request_reset()
                    raise DashboardError("検証できる台帳がありません。ノードを起動するか台帳を確認してください。", 503)
                counts = Counter(h for h, _ in usable)
                winner = max(counts, key=lambda head: (counts[head], head[0]))
                source = next(i for h, i in usable if h == winner)
                if len(counts) > 1:
                    errors.append("Local validator snapshots disagree on block height/hash; showing most replicated verified head")
                self._set_target(winner, source)
            snap = self._wait_for(winner)
            if winner in self._failed:
                continue  # re-select among the remaining verified heads
            if snap is None:
                break
            return snap["chain"], (source if snap["head"] == winner else snap["source"]), errors
        raise DashboardError("検証できる台帳がありません。ノードを起動するか台帳を確認してください。", 503)

    def _set_target(self, head, source):
        with self._cond:
            if self._target != (head, source):
                self._target = (head, source)
                self._cond.notify_all()

    def _request_reset(self):
        with self._cond:
            self._failed.clear()
            self._reset_pending = True
            self._cond.notify_all()

    def _wait_for(self, head):
        deadline = time.monotonic() + (self.WAIT_WARM if self._snapshot is not None else self.WAIT_COLD)
        with self._cond:
            while True:
                snap = self._snapshot
                if snap is not None and snap["head"] == head:
                    return snap
                if head in self._failed:
                    return snap
                left = deadline - time.monotonic()
                if left <= 0:
                    return snap
                self._cond.wait(min(left, 0.5))

    def verified_seed(self) -> LightVerifier | None:
        """A clone of the current verified state (for the faucet gateway)."""
        with self._cond:
            v = self._verifier
            return v.clone() if v is not None else None

    def warm(self, timeout: float = 600.0) -> dict | None:
        """Synchronously bring the verifier to the current head (startup/tools)."""
        with self.guard:
            pass
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            try:
                chain, _src, _err = self.read()
            except Exception:
                time.sleep(0.5)
                continue
            snap = self._snapshot
            target = self._target
            if snap is not None and target is not None and snap["head"] == target[0]:
                return snap
        return self._snapshot

    # -- background verifier ---------------------------------------------
    _reset_pending = False

    def _publish(self, source: int):
        v = self._verifier
        chain = v.snapshot()
        chain["blocks"] = DiskBlocks(self, v.height, source)
        snap = {"chain": chain, "head": (v.height, v.tip_hash), "source": source}
        with self._cond:
            self._snapshot = snap
            self._cond.notify_all()

    def _fail(self, head, exc):
        msg = f"{type(exc).__name__}: {str(exc)[:80]}"
        with self._cond:
            self._failed[head] = msg
            if len(self._failed) > 64:
                self._failed.pop(next(iter(self._failed)))
            self.last_error = msg
            self._cond.notify_all()

    def _load_start(self, reader: KVReader, genesis: dict, origin: dict, total_supply: int) -> LightVerifier:
        stored = self.index.meta("genesis_hash")
        data = load_checkpoint_file(self.checkpoint_path)
        if stored == genesis["hash"] and data is not None:
            try:
                height = data.get("height")
                row = self.index.row(height) if type(height) is int else None
                v = LightVerifier.from_checkpoint(data, genesis, origin, total_supply, reader.block)
                if row is None or row[0] != v.tip_hash:
                    raise Reject("checkpoint not in verified index")
                self.index.truncate_above(v.height)
                self._last_cp = (v.height, time.monotonic())
                return v
            except (Reject, ValueError, TypeError, KeyError, sqlite3.Error):
                pass
        self.index.clear(genesis["hash"])
        self.verifications += 1
        return LightVerifier.from_genesis(genesis, origin, total_supply)

    _cp_lock = threading.Lock()

    def _maybe_checkpoint(self, force=False):
        with self._cp_lock:
            self._maybe_checkpoint_locked(force)

    def _maybe_checkpoint_locked(self, force=False):
        v = self._verifier
        h, t = self._last_cp
        if v is None or v.height == h:
            return
        if force or v.height - h >= self.CHECKPOINT_EVERY_BLOCKS or time.monotonic() - t >= self.CHECKPOINT_EVERY_SECONDS:
            self.index.flush()
            save_checkpoint_file(self.checkpoint_path, v)
            self._last_cp = (v.height, time.monotonic())

    def _step(self) -> bool:
        """Advance toward the current target. Returns True if work remains."""
        with self._cond:
            target = self._target
            reset = self._reset_pending
            self._reset_pending = False
        if reset:
            self._verifier = None
            with self._cond:
                self._snapshot = None
            try:
                self.checkpoint_path.unlink()
            except OSError:
                pass
        if target is None:
            return False
        head, source = target
        reader = self.readers[source]
        try:
            if self._verifier is None:
                genesis = reader.meta("genesis")
                v = self._load_start(reader, genesis, reader.meta("origin"), reader.meta("total_supply"))
                with self._cond:
                    self._verifier = v
                if v.height:
                    self._publish(source)
            v = self._verifier
            if head[0] < v.height:
                raise Reject("rollback or historical block mutation/fork")
            if v.height == head[0]:
                if v.tip_hash != head[1]:
                    raise Reject("rollback or historical block mutation/fork")
                self._crosscheck(reader, head)
                snap = self._snapshot
                if snap is None or snap["head"] != head or snap["source"] != source:
                    self._publish(source)
                self._maybe_checkpoint()
                return False
            if v.height:
                blob = reader.block_blob(v.height)
                if blob is None or json.loads(blob.decode("utf-8"))["hash"] != v.tip_hash:
                    raise Reject("rollback or historical block mutation/fork")
            # Apply a bounded batch, then publish so readers see progress.
            work = v.clone()
            applied = 0
            try:
                while work.height < head[0] and applied < 16:
                    height = work.height + 1
                    blob = reader.block_blob(height)
                    if blob is None:
                        raise Reject("block missing from source store")
                    block = json.loads(blob.decode("utf-8"))
                    work.apply(block)
                    self.index.add(block, blob_sha(blob), self._brief_block, self._brief_tx)
                    applied += 1
            except BaseException:
                # Keep the blocks that did verify (commit() is all-or-nothing per block).
                self.index.flush()
                if applied:
                    with self._cond:
                        self._verifier = work
                    self._publish(source)
                raise
            if work.height == head[0] and work.tip_hash != head[1]:
                self.index.flush()
                raise Reject("head/claimed state inconsistent with verified history")
            self.index.flush()
            with self._cond:
                self._verifier = work
            if work.height == head[0]:
                self._crosscheck(reader, head, force=True)
            self._publish(source)
            self._maybe_checkpoint(force=work.height == head[0] and self._last_cp[0] == 0)
            return work.height < head[0]
        except sqlite3.Error as exc:
            self._fail(head, ValueError(f"chain store unreadable: {exc}"))
        except (Reject, OSError, ValueError, TypeError, KeyError, RecursionError) as exc:
            self._fail(head, exc)
        return False

    _crosschecked = None

    def _crosscheck(self, reader: KVReader, head, force=False):
        """Like VerifiedHistoryCache: the node's stored final state must equal
        the verified transition (throttled; the served state is ours)."""
        now = time.monotonic()
        if (head, reader.path) == self._crosschecked:
            return
        if not force and now - self._last_crosscheck < self.STATE_CROSSCHECK_SECONDS:
            return
        if force and now - self._last_crosscheck < 5.0:
            return
        state, height = reader.tip_state()
        if height == head[0] and state != self._verifier.state:
            raise Reject("reported final state differs from verified transition")
        self._last_crosscheck = now
        if height == head[0]:
            self._crosschecked = (head, reader.path)

    def _run(self):
        while True:
            try:
                more = self._step()
            except Exception as exc:  # never let the worker die
                self.last_error = f"{type(exc).__name__}: {str(exc)[:80]}"
                more = False
            if more:
                continue
            with self._cond:
                self._cond.wait(1.0)
            self._maybe_checkpoint_idle()

    def _maybe_checkpoint_idle(self):
        try:
            self._maybe_checkpoint()
        except OSError:
            pass
