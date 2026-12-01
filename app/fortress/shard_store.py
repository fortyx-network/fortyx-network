"""Shard-partitioned chain storage (Validator Sharding Phase 0, 2026-11-18).

A sibling of :mod:`fortress.chain_store` (whose ``chain-store-v1`` format
is unchanged) that persists a node's tip state under SHARD-NAMESPACED
keys.  The logical key of a state entry is::

    s<shard:04d>/<field>/<entry-key>          (map fields)
    s<shard:04d>/<field>                      (scalar fields)

physically stored as the composite primary key ``(shard, field, key)``
of the ``shard_state_kv`` / ``shard_state_scalar`` tables -- the shard is
the first, namespacing component of every state key.  The layout is
versioned: the store's meta table carries
``format = "chain-store-sharded-v1"`` and the shard count.

Partition assignment is exactly the execution partition of
:mod:`fortress.sharding`: account-keyed collections (and contracts) by
``partition(address, N)``, the EVM sub-ledger by ``partition_evm``, the
cross-shard receipt boxes by the receipt's ``src_shard``, and everything
else -- global fields and all scalars, including ``fee_pool`` -- on
shard 0.  Blocks and per-height state roots are stored unpartitioned
(they are the chain's shared skeleton; a block's receipts root, when an
execution path provides one, goes to the auxiliary ``receipt_roots``
table -- auxiliary data only, never read by any consensus rule).

Phase 0 honesty note: this is a LOGICAL partition inside one SQLite file
on one node.  Every validator still stores every shard; the layout is
what later phases split across machines.  Existing stores are untouched:
:func:`load_any_chain_dir` reads a sharded store when one is present and
otherwise delegates to the existing read path, so old homes keep loading
with no migration.  :func:`convert_chain_store` builds a sharded store
from any existing home (chain.json and/or chain-store-v1) without
modifying the source.
"""
from __future__ import annotations

import sqlite3
import threading
from pathlib import Path

from . import chain_store
from .chain_store import ChainStoreError
from .crypto import canonical
from .sharding import (_ACCOUNT_COLLECTIONS, _EVM_COLLECTIONS, _XSHARD_KEYS,
                       partition, partition_evm)

SHARDED_KV_FILENAME = "chain.sharded.sqlite3"
FORMAT = "chain-store-sharded-v1"

_SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS blocks (height INTEGER PRIMARY KEY, block BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS heights (height INTEGER PRIMARY KEY, state_root TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS shard_state_kv (shard INTEGER NOT NULL, field TEXT NOT NULL,
                                           key TEXT NOT NULL, value BLOB NOT NULL,
                                           PRIMARY KEY(shard, field, key));
CREATE TABLE IF NOT EXISTS shard_state_scalar (shard INTEGER NOT NULL,
                                               field TEXT PRIMARY KEY,
                                               value BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS shard_fields (shard INTEGER NOT NULL, field TEXT NOT NULL,
                                         kind TEXT NOT NULL,
                                         PRIMARY KEY(shard, field));
CREATE TABLE IF NOT EXISTS receipt_roots (height INTEGER PRIMARY KEY,
                                          receipts_root TEXT NOT NULL,
                                          receipt_count INTEGER NOT NULL);
"""


def shard_key(shard: int, field: str, key: str | None = None) -> str:
    """The logical namespaced key of a state entry (see module docstring)."""
    base = f"s{shard:04d}/{field}"
    return base if key is None else f"{base}/{key}"


def _entry_shard(field: str, key: str, value, shard_count: int) -> int:
    if field in _ACCOUNT_COLLECTIONS or field == "contracts":
        return partition(key, shard_count)
    if field in _EVM_COLLECTIONS:
        return partition_evm(key, shard_count)
    if field == "xshard_outbox":
        return value["src_shard"]
    if field == "xshard_consumed":
        return value["receipt"]["src_shard"]
    return 0  # global (non-address-keyed) data lives on shard 0


def split_state(state: dict, shard_count: int) -> list[dict]:
    """Split a state dict into per-shard partition dicts for storage.

    Mirrors :meth:`fortress.sharding.ShardedLedger`'s split, except the
    cross-shard receipt boxes are preserved (partitioned by source
    shard) instead of being treated as execution scratch: a store must
    round-trip any state the ledger can hold.  :func:`merge_partitions`
    is the exact inverse.
    """
    if type(shard_count) is not int or not 1 <= shard_count <= 1024:
        raise ValueError("invalid shard_count")
    partitions: list[dict] = [dict() for _ in range(shard_count)]
    for field, value in state.items():
        if type(value) is dict:
            for key, item in value.items():
                idx = _entry_shard(field, key, item, shard_count)
                partitions[idx].setdefault(field, {})[key] = item
            for idx in range(shard_count):
                partitions[idx].setdefault(field, {})
        else:
            partitions[0][field] = value
    return partitions


def merge_partitions(partitions: list[dict]) -> dict:
    """Inverse of :func:`split_state`: union the partitions back into
    the exact original state dict."""
    out: dict = {}
    for part in partitions:
        for field, value in part.items():
            if type(value) is dict:
                out.setdefault(field, {}).update(value)
            else:
                out[field] = value
    return out


class ShardedChainStore:
    """SQLite-backed chain persistence with a shard-partitioned state."""

    def __init__(self, path: Path, *, shard_count: int | None = None,
                 read_only: bool = False):
        self.path = Path(path)
        self._lock = threading.RLock()
        if read_only:
            uri = f"file:{self.path}?mode=ro"
            self.db = sqlite3.connect(uri, uri=True, timeout=5.0,
                                      isolation_level=None,
                                      check_same_thread=False)
        else:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self.db = sqlite3.connect(str(self.path), timeout=5.0,
                                      isolation_level=None,
                                      check_same_thread=False)
            self.db.execute("PRAGMA journal_mode=WAL")
            self.db.execute("PRAGMA synchronous=FULL")
            self.db.execute("PRAGMA busy_timeout=5000")
            self.db.executescript(_SCHEMA)
        stored = self._meta_get("shard_count")
        if stored is not None:
            if shard_count is not None and shard_count != stored:
                raise ChainStoreError("shard_count does not match the store")
            self.shard_count = stored
        elif shard_count is not None:
            self.shard_count = shard_count
        else:
            self.shard_count = 4

    def close(self) -> None:
        self.db.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    # -- meta -------------------------------------------------------------
    def _meta_get(self, key: str):
        row = self.db.execute("SELECT value FROM meta WHERE key=?",
                              (key,)).fetchone()
        return chain_store._decode(row[0]) if row is not None else None

    def _meta_set(self, key: str, value) -> None:
        self.db.execute("INSERT INTO meta(key, value) VALUES (?,?) "
                        "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                        (key, canonical(value)))

    def tip(self) -> tuple[int, str | None]:
        height = self._meta_get("tip_height")
        return (height or 0), self._meta_get("tip_hash")

    def state_root_at(self, height: int) -> str | None:
        row = self.db.execute("SELECT state_root FROM heights WHERE height=?",
                              (height,)).fetchone()
        return row[0] if row else None

    # -- import -------------------------------------------------------------
    def import_chain(self, chain: dict) -> None:
        """(Re)build the sharded store from a full chain dict, atomically."""
        with self._lock:
            try:
                self.db.execute("BEGIN IMMEDIATE")
                for table in ("blocks", "heights", "shard_state_kv",
                              "shard_state_scalar", "shard_fields",
                              "receipt_roots"):
                    self.db.execute(f"DELETE FROM {table}")
                self._meta_set("format", FORMAT)
                self._meta_set("shard_count", self.shard_count)
                self._meta_set("genesis", chain["genesis"])
                self._meta_set("origin", chain.get("origin"))
                self._meta_set("total_supply", chain["total_supply"])
                for block in chain["blocks"]:
                    self.db.execute(
                        "INSERT INTO blocks(height, block) VALUES (?,?)",
                        (block["height"], canonical(block)))
                    self.db.execute(
                        "INSERT INTO heights(height, state_root) VALUES (?,?)",
                        (block["height"], block["state_root"]))
                self._write_state(chain["state"])
                tip_height = len(chain["blocks"])
                tip_hash = (chain["blocks"][-1]["hash"] if chain["blocks"]
                            else chain["genesis"]["hash"])
                self._meta_set("tip_height", tip_height)
                self._meta_set("tip_hash", tip_hash)
                self.db.execute("COMMIT")
            except BaseException:
                self.db.execute("ROLLBACK")
                raise

    def _write_state(self, state: dict) -> None:
        self.db.execute("DELETE FROM shard_state_kv")
        self.db.execute("DELETE FROM shard_state_scalar")
        self.db.execute("DELETE FROM shard_fields")
        for idx, part in enumerate(split_state(state, self.shard_count)):
            for field, value in part.items():
                if type(value) is dict:
                    self.db.execute(
                        "INSERT INTO shard_fields(shard, field, kind) "
                        "VALUES (?,?,?)", (idx, field, "map"))
                    for key, item in value.items():
                        self.db.execute(
                            "INSERT INTO shard_state_kv(shard, field, key, "
                            "value) VALUES (?,?,?,?)",
                            (idx, field, key, canonical(item)))
                else:
                    self.db.execute(
                        "INSERT INTO shard_fields(shard, field, kind) "
                        "VALUES (?,?,?)", (idx, field, "scalar"))
                    self.db.execute(
                        "INSERT INTO shard_state_scalar(shard, field, value) "
                        "VALUES (?,?,?)", (idx, field, canonical(value)))

    # -- auxiliary receipts roots (NOT consensus data) ----------------------
    def set_receipts_root(self, height: int, receipts_root: str,
                          receipt_count: int) -> None:
        """Store a block's auxiliary receipts root alongside the chain."""
        with self._lock:
            self.db.execute(
                "INSERT INTO receipt_roots(height, receipts_root, "
                "receipt_count) VALUES (?,?,?) ON CONFLICT(height) DO "
                "UPDATE SET receipts_root=excluded.receipts_root, "
                "receipt_count=excluded.receipt_count",
                (height, receipts_root, receipt_count))

    def receipts_root_at(self, height: int) -> tuple[str, int] | None:
        row = self.db.execute(
            "SELECT receipts_root, receipt_count FROM receipt_roots "
            "WHERE height=?", (height,)).fetchone()
        return (row[0], row[1]) if row else None

    # -- load -----------------------------------------------------------------
    def load_chain(self) -> dict:
        """Reconstruct the exact chain dict; verify linkage and tip root."""
        with self._lock:
            genesis = self._meta_get("genesis")
            if genesis is None:
                raise ChainStoreError("sharded chain store is empty")
            if self._meta_get("format") != FORMAT:
                raise ChainStoreError("not a chain-store-sharded-v1 store")
            blocks = [chain_store._decode(blob) for (blob,) in
                      self.db.execute("SELECT block FROM blocks ORDER BY height")]
            for i, block in enumerate(blocks):
                if block["height"] != i + 1:
                    raise ChainStoreError("non-sequential block heights in store")
                expected = genesis["hash"] if i == 0 else blocks[i - 1]["hash"]
                if block["parent_hash"] != expected:
                    raise ChainStoreError("block parent linkage broken in store")
            partitions: list[dict] = [dict() for _ in range(self.shard_count)]
            kinds: dict[tuple[int, str], str] = {}
            for shard, field, kind in self.db.execute(
                    "SELECT shard, field, kind FROM shard_fields"):
                kinds[(shard, field)] = kind
            for shard, field, blob in self.db.execute(
                    "SELECT shard, field, value FROM shard_state_scalar"):
                if kinds.get((shard, field)) != "scalar":
                    raise ChainStoreError("scalar row without scalar field kind")
                partitions[shard][field] = chain_store._decode(blob)
            for shard, field, key, blob in self.db.execute(
                    "SELECT shard, field, key, value FROM shard_state_kv"):
                if kinds.get((shard, field)) != "map":
                    raise ChainStoreError("map rows without map field kind")
                partitions[shard].setdefault(field, {})[key] = \
                    chain_store._decode(blob)
            for (shard, field), kind in kinds.items():
                if kind == "map":
                    partitions[shard].setdefault(field, {})
                elif field not in partitions[shard]:
                    raise ChainStoreError("scalar field kind without a value")
            state = merge_partitions(partitions)
            if blocks:
                row = self.db.execute(
                    "SELECT state_root FROM heights WHERE height=?",
                    (blocks[-1]["height"],)).fetchone()
                from .core import state_root
                if row is None or row[0] != blocks[-1]["state_root"]:
                    raise ChainStoreError(
                        "stored tip state root mismatch (block table)")
                if state_root(state) != blocks[-1]["state_root"]:
                    raise ChainStoreError(
                        "reconstructed state does not match tip state root")
            chain = {"genesis": genesis, "blocks": blocks, "state": state,
                     "total_supply": self._meta_get("total_supply")}
            origin = self._meta_get("origin")
            if origin is not None:
                chain["origin"] = origin
            return chain


def convert_chain_store(src_dir: Path, dst_dir: Path | None = None, *,
                        shard_count: int = 4) -> dict:
    """Build a sharded store from an existing node home, read-only on the
    source.  The source may be any current format (chain.json and/or
    chain-store-v1); it is loaded through the existing read path and never
    modified.  The sharded store is written into `dst_dir` (default: the
    source directory itself).  Returns a summary dict."""
    src_dir = Path(src_dir)
    dst_dir = Path(dst_dir) if dst_dir is not None else src_dir
    chain = chain_store.load_chain_dir(src_dir)
    store = ShardedChainStore(dst_dir / SHARDED_KV_FILENAME,
                              shard_count=shard_count)
    try:
        store.import_chain(chain)
    finally:
        store.close()
    from .core import state_root
    return {"path": str(dst_dir / SHARDED_KV_FILENAME),
            "format": FORMAT, "shard_count": shard_count,
            "height": len(chain["blocks"]),
            "state_root": state_root(chain["state"])}


def load_any_chain_dir(node_dir: Path) -> dict:
    """Migration-free read path: a sharded store, when present, wins;
    otherwise the existing chain_store read path serves the home exactly
    as before (chain-store-v1 or chain.json)."""
    node_dir = Path(node_dir)
    sharded = node_dir / SHARDED_KV_FILENAME
    if sharded.exists():
        store = ShardedChainStore(sharded, read_only=True)
        try:
            return store.load_chain()
        finally:
            store.close()
    return chain_store.load_chain_dir(node_dir)
