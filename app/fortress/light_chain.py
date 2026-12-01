"""Bounded-memory chain access for the dashboard, faucet gateway and explorer.

2026-11-18 "diet": the dashboard used to keep four full verified chain copies
(one per node) plus the faucet's own copy, and the explorer reloaded every
node's whole chain on each change, so RSS grew with chain length (2.5-3.3 GB
and 1.25 GB at height ~976).  This module keeps only what verification needs:

* :class:`TailBlocks` -- stands in for ``chain["blocks"]`` during replay.  It
  reports the full height and keeps (height, hash) of the last 257 blocks,
  which is everything ``core.proposal``/``core.commit``/``evm_block_ctx``
  read from the block list (parent hash, height, BLOCKHASH window).
* :class:`LightVerifier` -- the same genesis re-derivation and per-block
  ``core.commit`` replay as ``VerifiedHistoryCache``/``verify_chain`` (state
  transitions, certificates/quorum, supply conservation, state roots), but
  holding only the current verified state + the tail window.  Its state can
  be checkpointed to disk and reloaded; a reloaded checkpoint is accepted
  only if its state root equals the stored block's committed state root at
  the checkpoint height and the block hash matches.
* :class:`KVReader` -- read-only, bounded reads of a node's
  ``chain.kv.sqlite3`` (tip, one block, the tip state) without loading the
  whole chain.

Nothing here writes to a node home.
"""
from __future__ import annotations

import collections
import copy
import hashlib
import json
import sqlite3
import threading
from pathlib import Path

from .core import Reject, commit, make_genesis, state_root

TAIL_WINDOW = 257          # BLOCKHASH needs the previous 256 + parent
CHECKPOINT_FORMAT = "fortyx-light-checkpoint-v1"


class TailBlocks:
    """Length-preserving, tail-only stand-in for a verified block list."""

    __slots__ = ("_n", "_tail")

    def __init__(self, height: int = 0, tail=()):
        self._n = int(height)
        self._tail = collections.deque(((int(h), str(x)) for h, x in tail), maxlen=TAIL_WINDOW)
        if self._tail and self._tail[-1][0] != self._n:
            raise Reject("tail window does not end at the verified height")

    def __len__(self) -> int:
        return self._n

    def __bool__(self) -> bool:
        return self._n > 0

    def __getitem__(self, index):
        if isinstance(index, slice):
            raise TypeError("TailBlocks supports single-index access only")
        if index < 0:
            index += self._n
        height = index + 1
        if not self._tail or not self._tail[0][0] <= height <= self._n:
            raise IndexError("block outside the verified tail window")
        h, block_hash = self._tail[height - self._tail[0][0]]
        return {"height": h, "hash": block_hash}

    def __iter__(self):
        raise TypeError("TailBlocks does not hold full history")

    def append(self, block: dict) -> None:
        if block.get("height") != self._n + 1:
            raise Reject("non-sequential block append")
        self._n += 1
        self._tail.append((self._n, block["hash"]))

    def __eq__(self, other):
        # Hash-chained: equal height + equal tip hash means equal history.
        if isinstance(other, TailBlocks):
            if self._n != other._n:
                return False
            return self._n == 0 or self._tail[-1] == other._tail[-1]
        return NotImplemented

    __hash__ = None

    def copy(self) -> "TailBlocks":
        return TailBlocks(self._n, list(self._tail))

    def tail(self) -> list:
        return [list(x) for x in self._tail]


class LightVerifier:
    """Replay verifier that keeps only the verified state and a tail window."""

    def __init__(self, chain: dict):
        self.chain = chain

    # -- construction -----------------------------------------------------
    @classmethod
    def from_genesis(cls, genesis: dict, origin: dict, total_supply: int) -> "LightVerifier":
        if type(origin) is not dict or set(origin) != {"initial_address", "supply"} or origin["supply"] != total_supply:
            raise Reject("invalid genesis origin")
        work = make_genesis(origin["initial_address"], genesis["validator_set"], total_supply,
                            native_symbol=genesis.get("native_symbol"),
                            tx_format=genesis.get("tx_format"),
                            evm_mode=genesis.get("evm_mode"),
                            forte_resources=genesis.get("forte_resources"),
                            ecdsa_mode=genesis.get("ecdsa_mode"))
        if work["genesis"] != genesis:
            raise Reject("untrusted genesis commitment")
        return cls({"genesis": work["genesis"], "origin": copy.deepcopy(origin),
                    "total_supply": total_supply, "state": work["state"], "blocks": TailBlocks()})

    @classmethod
    def from_checkpoint(cls, data: dict, genesis: dict, origin: dict, total_supply: int,
                        block_at_height) -> "LightVerifier":
        """Reload a checkpoint written by :meth:`checkpoint`.

        ``block_at_height(h)`` must return the source's committed block at
        height ``h`` (or None).  The checkpoint is accepted only if it is
        for this genesis, its tail ends at that block's hash and its state
        hashes to that block's committed state root.
        """
        if type(data) is not dict or data.get("format") != CHECKPOINT_FORMAT:
            raise Reject("unknown checkpoint format")
        if data.get("genesis_hash") != genesis["hash"]:
            raise Reject("checkpoint genesis mismatch")
        height = data["height"]
        if type(height) is not int or height < 1:
            raise Reject("invalid checkpoint height")
        blocks = TailBlocks(height, data["tail"])
        block = block_at_height(height)
        if block is None or block.get("hash") != blocks[-1]["hash"]:
            raise Reject("checkpoint tip is not on the source chain")
        state = data["state"]
        if state_root(state) != block["state_root"]:
            raise Reject("checkpoint state does not match the committed state root")
        verifier = cls.from_genesis(genesis, origin, total_supply)  # re-derives + checks genesis
        verifier.chain["state"] = state
        verifier.chain["blocks"] = blocks
        return verifier

    # -- properties -------------------------------------------------------
    @property
    def height(self) -> int:
        return len(self.chain["blocks"])

    @property
    def tip_hash(self) -> str:
        blocks = self.chain["blocks"]
        return blocks[-1]["hash"] if blocks else self.chain["genesis"]["hash"]

    @property
    def state(self) -> dict:
        return self.chain["state"]

    # -- operations -------------------------------------------------------
    def apply(self, block: dict) -> None:
        """core.commit: proposal re-execution, certificate/quorum, supply."""
        commit(self.chain, block)

    def clone(self) -> "LightVerifier":
        # commit() never mutates the state object in place (proposal works on
        # a deep copy and commit replaces chain["state"]), so it is shared.
        c = self.chain
        return LightVerifier({"genesis": c["genesis"], "origin": c["origin"],
                              "total_supply": c["total_supply"], "state": c["state"],
                              "blocks": c["blocks"].copy()})

    def snapshot(self) -> dict:
        """Read-only chain-shaped view (blocks = TailBlocks). Do not mutate."""
        c = self.chain
        return {"genesis": c["genesis"], "origin": c["origin"], "total_supply": c["total_supply"],
                "state": c["state"], "blocks": c["blocks"].copy()}

    def checkpoint(self) -> dict:
        return {"format": CHECKPOINT_FORMAT, "genesis_hash": self.chain["genesis"]["hash"],
                "height": self.height, "tail": self.chain["blocks"].tail(),
                "state": self.chain["state"]}


def save_checkpoint_file(path: Path, verifier: LightVerifier) -> None:
    import os
    path = Path(path)
    tmp = path.with_name(f"{path.name}.{os.getpid()}.{threading.get_ident()}.tmp")
    tmp.write_text(json.dumps(verifier.checkpoint(), separators=(",", ":"), sort_keys=True))
    tmp.replace(path)


def load_checkpoint_file(path: Path):
    try:
        return json.loads(Path(path).read_text())
    except (OSError, ValueError):
        return None


class KVReader:
    """Bounded read-only access to one node's chain.kv.sqlite3."""

    def __init__(self, node_dir: Path):
        self.node_dir = Path(node_dir)
        self.path = self.node_dir / "chain.kv.sqlite3"
        self._db = None
        self._lock = threading.RLock()

    def exists(self) -> bool:
        return self.path.exists()

    def _conn(self) -> sqlite3.Connection:
        if self._db is None:
            self._db = sqlite3.connect(f"file:{self.path}?mode=ro", uri=True, timeout=5.0,
                                       isolation_level=None, check_same_thread=False)
        return self._db

    def close(self) -> None:
        with self._lock:
            if self._db is not None:
                self._db.close()
                self._db = None

    def meta(self, key: str):
        with self._lock:
            row = self._conn().execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
        return json.loads(bytes(row[0]).decode("utf-8")) if row is not None else None

    def surgery_pending(self) -> bool:
        """chain.json edited after the store recorded it (load_chain_dir would use chain.json)."""
        from .chain_store import chain_json_fingerprint
        recorded = self.meta("chain_json_sha3")
        current = chain_json_fingerprint(self.node_dir)
        return current is not None and recorded is not None and current != recorded

    def tip(self) -> tuple[int, str]:
        """(height, tip hash) from the blocks table (authoritative rows)."""
        with self._lock:
            db = self._conn()
            row = db.execute("SELECT MAX(height), COUNT(*) FROM blocks").fetchone()
            height = row[0] or 0
            if height != row[1]:
                raise Reject("non-sequential block heights in store")
            if height == 0:
                genesis = self.meta("genesis")
                if genesis is None:
                    raise Reject("chain store is empty")
                return 0, genesis["hash"]
            blob = db.execute("SELECT block FROM blocks WHERE height=?", (height,)).fetchone()[0]
        return height, _block_hash_from_blob(blob)

    def block_blob(self, height: int) -> bytes | None:
        with self._lock:
            row = self._conn().execute("SELECT block FROM blocks WHERE height=?", (height,)).fetchone()
        return bytes(row[0]) if row is not None else None

    def block(self, height: int) -> dict | None:
        blob = self.block_blob(height)
        return json.loads(blob.decode("utf-8")) if blob is not None else None

    def state_root_at(self, height: int) -> str | None:
        with self._lock:
            row = self._conn().execute("SELECT state_root FROM heights WHERE height=?", (height,)).fetchone()
        return row[0] if row else None

    def tip_state(self) -> dict:
        """Reconstruct the tip state exactly like ChainStore._load_chain (state part)."""
        from .chain_store import ChainStoreError
        with self._lock:
            db = self._conn()
            db.execute("BEGIN")
            try:
                kinds = dict(db.execute("SELECT field, kind FROM state_fields"))
                state: dict = {}
                for field, blob in db.execute("SELECT field, value FROM state_scalar"):
                    if kinds.get(field) != "scalar":
                        raise ChainStoreError("scalar state row without scalar field kind")
                    state[field] = json.loads(bytes(blob).decode("utf-8"))
                kv_fields: dict = {}
                for field, key, blob in db.execute("SELECT field, key, value FROM state_kv"):
                    kv_fields.setdefault(field, {})[key] = json.loads(bytes(blob).decode("utf-8"))
                height = db.execute("SELECT MAX(height) FROM blocks").fetchone()[0] or 0
                tip_blob = db.execute("SELECT block FROM blocks WHERE height=?", (height,)).fetchone() if height else None
                root_row = db.execute("SELECT state_root FROM heights WHERE height=?", (height,)).fetchone() if height else None
            finally:
                db.execute("COMMIT")
        for field, entries in kv_fields.items():
            if kinds.get(field) != "map":
                raise ChainStoreError("map state rows without map field kind")
            state[field] = entries
        for field, kind in kinds.items():
            if kind == "map" and field not in state:
                state[field] = {}
            if kind == "scalar" and field not in state:
                raise ChainStoreError("scalar field kind without a stored value")
        if height:
            tip = json.loads(bytes(tip_blob[0]).decode("utf-8"))
            if root_row is None or root_row[0] != tip["state_root"]:
                raise ChainStoreError("stored tip state root mismatch (block table)")
            if state_root(state) != tip["state_root"]:
                raise ChainStoreError("reconstructed state does not match tip state root")
        return state, height


def _block_hash_from_blob(blob) -> str:
    # Blocks are stored as canonical JSON (sorted keys); decode the one value.
    return json.loads(bytes(blob).decode("utf-8"))["hash"]


def blob_sha(blob: bytes) -> str:
    return hashlib.sha3_256(blob).hexdigest()


class LightHistoryCache:
    """Bounded-memory drop-in for ``VerifiedHistoryCache.synchronize``.

    Same checks as the original (summary shape/height, genesis
    re-derivation, every appended page certified through ``core.commit``,
    head hash and the node's full announced state equal to the verified
    transition, rollback/identity mismatch fails closed) but it keeps a
    :class:`TailBlocks` window instead of every block.

    ``seed`` (optional) returns an already verified :class:`LightVerifier`
    (e.g. the dashboard's checkpointed verifier) used as the starting
    point instead of a genesis replay; a seed that does not lead to the
    announced head is discarded and the call retries from genesis.
    """

    def __init__(self, seed=None):
        self._trusted: LightVerifier | None = None
        self._lock = threading.RLock()
        self._seed = seed
        self.full_replays = 0
        self.incremental_blocks = 0
        self.seeded = 0

    def _summary(self, port, fetch) -> dict:
        summary = fetch(port, '/chain/summary')
        if type(summary) is not dict or set(summary) != {'genesis', 'origin', 'total_supply', 'height', 'latest_hash', 'state'}:
            raise Reject('invalid summary shape')
        height = summary['height']
        if type(height) is not int or not 0 <= height <= 10000000:
            raise Reject('invalid announced chain height')
        return summary

    def _advance(self, work: LightVerifier, port, fetch, summary: dict) -> None:
        height = summary['height']
        while work.height < height:
            start = work.height
            response = fetch(port, f'/chain/blocks/{start}/{min(8, height - start)}')
            if (type(response) is not dict or set(response) != {'from', 'blocks'} or
                    response['from'] != start or type(response['blocks']) is not list or
                    not 1 <= len(response['blocks']) <= min(8, height - start)):
                raise Reject('missing/malformed historical page')
            for block in response['blocks']:
                work.apply(block)
        if work.tip_hash != summary['latest_hash'] or work.state != summary['state']:
            raise Reject('head/claimed state inconsistent with verified history')

    def synchronize(self, port: int, fetch) -> dict:
        with self._lock:
            summary = self._summary(port, fetch)
            height = summary['height']
            cached = self._trusted
            if cached is not None and cached.chain['genesis']['hash'] == summary['genesis']['hash']:
                if (summary['genesis'] != cached.chain['genesis'] or
                        summary['origin'] != cached.chain['origin'] or
                        summary['total_supply'] != cached.chain['total_supply'] or height < cached.height):
                    raise Reject('cached chain identity/height mismatch')
                work = cached.clone()
                starting = work.height
                self._advance(work, port, fetch, summary)
                self._trusted = work
                self.incremental_blocks += height - starting
                return work.snapshot()
            work = None
            if self._seed is not None:
                try:
                    seed = self._seed()
                except Exception:
                    seed = None
                if (seed is not None and seed.chain['genesis'] == summary['genesis'] and
                        seed.chain['origin'] == summary['origin'] and
                        seed.chain['total_supply'] == summary['total_supply'] and seed.height <= height):
                    try:
                        work = seed.clone()
                        starting = work.height
                        self._advance(work, port, fetch, summary)
                        self.seeded += 1
                    except Reject:
                        work = None
            if work is None:
                work = LightVerifier.from_genesis(summary['genesis'], summary['origin'], summary['total_supply'])
                starting = 0
                self._advance(work, port, fetch, summary)
                self.full_replays += 1
            self._trusted = work
            self.incremental_blocks += height - starting
            return work.snapshot()

    def reset(self):
        with self._lock:
            self._trusted = None
