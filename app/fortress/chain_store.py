"""Incremental SQLite (WAL) persistence for a node's chain (v1.4 item 3).

Replaces the per-block full rewrite of ``chain.json``: previously every
committed block re-serialised and re-wrote the ENTIRE chain file (all blocks
plus the full state).  A ChainStore instead persists, per block, exactly one
transaction containing:

* the new block record (canonical JSON bytes, keyed by height),
* the state diff at (field, key) granularity against the previous state,
* the new tip (height, hash, state root).

Crash safety: SQLite WAL mode with ``synchronous=FULL``; each block append is
a single ``BEGIN IMMEDIATE`` transaction, so a crash leaves either the old
tip or the new tip, never a torn state.  ``chain.json`` remains as an export
format: it is (re)written when a node starts, when a sync replaces the
chain, and on explicit export -- just no longer on every block.

Migration: :func:`open_node_chain` imports an existing chain.json home into
a new store without changing any block or state root (the import stores the
exact objects; load reconstructs them and the caller re-verifies).  If the
chain.json file is modified externally after the store was created (its
SHA3-256 fingerprint no longer matches the fingerprint recorded at the last
import/export), the store is re-imported from chain.json, so operator
surgery and legacy sync tools keep working.

This is a local single-node store, not a distributed database.
"""
from __future__ import annotations
import hashlib
import json
import sqlite3
import threading
from pathlib import Path
from .crypto import canonical
from .storage import load as _load_json_file, save as _save_json_file

KV_FILENAME = "chain.kv.sqlite3"
FORMAT = "chain-store-v1"

_SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS blocks (height INTEGER PRIMARY KEY, block BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS state_kv (field TEXT NOT NULL, key TEXT NOT NULL,
                                     value BLOB NOT NULL, PRIMARY KEY(field, key));
CREATE TABLE IF NOT EXISTS state_scalar (field TEXT PRIMARY KEY, value BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS state_fields (field TEXT PRIMARY KEY, kind TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS heights (height INTEGER PRIMARY KEY, state_root TEXT NOT NULL);
"""


class ChainStoreError(ValueError):
    pass


def _decode(blob: bytes):
    return json.loads(blob.decode("utf-8"))


class ChainStore:
    """SQLite-backed chain persistence for ONE node directory."""

    def __init__(self, path: Path, *, read_only: bool = False):
        self.path = Path(path)
        # Node request handlers run on server threads while the store is
        # opened on the main thread; all store access is serialised by
        # self._lock (and, inside Node, by the node's own guard), so the
        # connection is safe to share across threads.
        self._lock = threading.RLock()
        if read_only:
            uri = f"file:{self.path}?mode=ro"
            self.db = sqlite3.connect(uri, uri=True, timeout=5.0, isolation_level=None,
                                      check_same_thread=False)
        else:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self.db = sqlite3.connect(str(self.path), timeout=5.0, isolation_level=None,
                                      check_same_thread=False)
            self.db.execute("PRAGMA journal_mode=WAL")
            self.db.execute("PRAGMA synchronous=FULL")
            self.db.execute("PRAGMA busy_timeout=5000")
            self.db.executescript(_SCHEMA)

    def close(self) -> None:
        self.db.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    # -- meta -------------------------------------------------------------
    def _meta_get(self, key: str):
        row = self.db.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
        return _decode(row[0]) if row is not None else None

    def _meta_set(self, key: str, value) -> None:
        self.db.execute("INSERT INTO meta(key, value) VALUES (?,?) "
                        "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                        (key, canonical(value)))

    def tip(self) -> tuple[int, str | None]:
        height = self._meta_get("tip_height")
        return (height or 0), self._meta_get("tip_hash")

    # -- import / replace ---------------------------------------------------
    def import_chain(self, chain: dict) -> None:
        """(Re)build the store from a full chain dict, in one transaction."""
        with self._lock:
            self._import_chain(chain)

    def _import_chain(self, chain: dict) -> None:
        try:
            self.db.execute("BEGIN IMMEDIATE")
            for table in ("blocks", "state_kv", "state_scalar", "heights"):
                self.db.execute(f"DELETE FROM {table}")
            self._meta_set("format", FORMAT)
            self._meta_set("genesis", chain["genesis"])
            self._meta_set("origin", chain.get("origin"))
            self._meta_set("total_supply", chain["total_supply"])
            for block in chain["blocks"]:
                self.db.execute("INSERT INTO blocks(height, block) VALUES (?,?)",
                                (block["height"], canonical(block)))
                self.db.execute("INSERT INTO heights(height, state_root) VALUES (?,?)",
                                (block["height"], block["state_root"]))
            self._write_state_full(chain["state"])
            tip_height = len(chain["blocks"])
            tip_hash = chain["blocks"][-1]["hash"] if chain["blocks"] else chain["genesis"]["hash"]
            self._meta_set("tip_height", tip_height)
            self._meta_set("tip_hash", tip_hash)
            self.db.execute("COMMIT")
        except BaseException:
            self.db.execute("ROLLBACK")
            raise

    def _set_field_kind(self, field: str, kind: str | None) -> None:
        if kind is None:
            self.db.execute("DELETE FROM state_fields WHERE field=?", (field,))
        else:
            self.db.execute("INSERT INTO state_fields(field, kind) VALUES (?,?) "
                            "ON CONFLICT(field) DO UPDATE SET kind=excluded.kind",
                            (field, kind))

    def _write_state_full(self, state: dict) -> None:
        self.db.execute("DELETE FROM state_kv")
        self.db.execute("DELETE FROM state_scalar")
        self.db.execute("DELETE FROM state_fields")
        for field, value in state.items():
            if type(value) is dict:
                self._set_field_kind(field, "map")
                for key, item in value.items():
                    self.db.execute("INSERT INTO state_kv(field, key, value) VALUES (?,?,?)",
                                    (field, key, canonical(item)))
            else:
                self._set_field_kind(field, "scalar")
                self.db.execute("INSERT INTO state_scalar(field, value) VALUES (?,?)",
                                (field, canonical(value)))

    # -- incremental append -------------------------------------------------
    def append_block(self, block: dict, prev_state: dict, next_state: dict) -> None:
        """Persist one committed block + its state diff atomically."""
        with self._lock:
            self._append_block(block, prev_state, next_state)

    def _append_block(self, block: dict, prev_state: dict, next_state: dict) -> None:
        tip_height, tip_hash = self.tip()
        if block["height"] != tip_height + 1:
            raise ChainStoreError("append height does not extend the stored tip")
        expected_parent = tip_hash if tip_height else self._meta_get("genesis")["hash"]
        if block["parent_hash"] != expected_parent:
            raise ChainStoreError("append parent does not match the stored tip")
        try:
            self.db.execute("BEGIN IMMEDIATE")
            self.db.execute("INSERT INTO blocks(height, block) VALUES (?,?)",
                            (block["height"], canonical(block)))
            self.db.execute("INSERT INTO heights(height, state_root) VALUES (?,?)",
                            (block["height"], block["state_root"]))
            self._write_state_diff(prev_state, next_state)
            self._meta_set("tip_height", block["height"])
            self._meta_set("tip_hash", block["hash"])
            self.db.execute("COMMIT")
        except BaseException:
            self.db.execute("ROLLBACK")
            raise

    def _write_state_diff(self, prev_state: dict, next_state: dict) -> None:
        for field in set(prev_state) | set(next_state):
            before = prev_state.get(field)
            after = next_state.get(field)
            if type(before) is dict and type(after) is dict:
                self._set_field_kind(field, "map")
                for key in set(before) | set(after):
                    if key not in after:
                        self.db.execute("DELETE FROM state_kv WHERE field=? AND key=?",
                                        (field, key))
                    elif key not in before or canonical(before[key]) != canonical(after[key]):
                        self.db.execute(
                            "INSERT INTO state_kv(field, key, value) VALUES (?,?,?) "
                            "ON CONFLICT(field, key) DO UPDATE SET value=excluded.value",
                            (field, key, canonical(after[key])))
            elif type(after) is dict:  # field appeared or changed type to dict
                self.db.execute("DELETE FROM state_scalar WHERE field=?", (field,))
                self.db.execute("DELETE FROM state_kv WHERE field=?", (field,))
                self._set_field_kind(field, "map")
                for key, item in after.items():
                    self.db.execute("INSERT INTO state_kv(field, key, value) VALUES (?,?,?)",
                                    (field, key, canonical(item)))
            elif field not in next_state:  # field removed entirely
                self.db.execute("DELETE FROM state_kv WHERE field=?", (field,))
                self.db.execute("DELETE FROM state_scalar WHERE field=?", (field,))
                self._set_field_kind(field, None)
            elif canonical(before) != canonical(after):
                self.db.execute("DELETE FROM state_kv WHERE field=?", (field,))
                self._set_field_kind(field, "scalar")
                self.db.execute(
                    "INSERT INTO state_scalar(field, value) VALUES (?,?) "
                    "ON CONFLICT(field) DO UPDATE SET value=excluded.value",
                    (field, canonical(after)))

    # -- load -----------------------------------------------------------------
    def load_chain(self) -> dict:
        """Reconstruct the exact chain dict; verify linkage and tip state root."""
        with self._lock:
            return self._load_chain()

    def _load_chain(self) -> dict:
        genesis = self._meta_get("genesis")
        if genesis is None:
            raise ChainStoreError("chain store is empty")
        blocks = [_decode(blob) for (blob,) in
                  self.db.execute("SELECT block FROM blocks ORDER BY height")]
        for i, block in enumerate(blocks):
            if block["height"] != i + 1:
                raise ChainStoreError("non-sequential block heights in store")
            expected = genesis["hash"] if i == 0 else blocks[i - 1]["hash"]
            if block["parent_hash"] != expected:
                raise ChainStoreError("block parent linkage broken in store")
        state: dict = {}
        kinds = dict(self.db.execute("SELECT field, kind FROM state_fields"))
        for field, blob in self.db.execute("SELECT field, value FROM state_scalar"):
            if kinds.get(field) != "scalar":
                raise ChainStoreError("scalar state row without scalar field kind")
            state[field] = _decode(blob)
        kv_fields: dict = {}
        for field, key, blob in self.db.execute("SELECT field, key, value FROM state_kv"):
            kv_fields.setdefault(field, {})[key] = _decode(blob)
        for field, entries in kv_fields.items():
            if kinds.get(field) != "map":
                raise ChainStoreError("map state rows without map field kind")
            state[field] = entries
        for field, kind in kinds.items():
            if kind == "map" and field not in state:
                state[field] = {}  # legitimately empty map field
            if kind == "scalar" and field not in state:
                raise ChainStoreError("scalar field kind without a stored value")
        if blocks:
            row = self.db.execute("SELECT state_root FROM heights WHERE height=?",
                                  (blocks[-1]["height"],)).fetchone()
            from .core import state_root
            if row is None or row[0] != blocks[-1]["state_root"]:
                raise ChainStoreError("stored tip state root mismatch (block table)")
            if state_root(state) != blocks[-1]["state_root"]:
                raise ChainStoreError("reconstructed state does not match tip state root")
        chain = {"genesis": genesis, "blocks": blocks, "state": state,
                 "total_supply": self._meta_get("total_supply")}
        origin = self._meta_get("origin")
        if origin is not None:
            chain["origin"] = origin
        return chain

    def state_root_at(self, height: int) -> str | None:
        row = self.db.execute("SELECT state_root FROM heights WHERE height=?",
                              (height,)).fetchone()
        return row[0] if row else None


def chain_json_fingerprint(node_dir: Path) -> str | None:
    path = Path(node_dir) / "chain.json"
    if not path.is_file():
        return None
    # Stream the exported JSON instead of allocating its full size in memory.
    # This exact-byte fingerprint is used for operator-edit detection: do NOT
    # cache based only on stat metadata or silently skip the hash check.
    hasher = hashlib.sha3_256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


def export_chain_json(node_dir: Path, chain: dict) -> str:
    """Write the chain.json export and return its fingerprint."""
    node_dir = Path(node_dir)
    _save_json_file(node_dir / "chain.json", chain)
    return chain_json_fingerprint(node_dir)


def open_node_chain(node_dir: Path, *, export: bool = True) -> tuple[dict, ChainStore]:
    """Load a node's chain, migrating chain.json -> KV on first use.

    Resolution rules:
    * No store yet: load chain.json (strict parser) and import it.
    * Store exists and chain.json is byte-identical to the last import/export
      fingerprint: the store is authoritative (it may be ahead by appended
      blocks).
    * Store exists but chain.json changed externally: re-import from
      chain.json (operator surgery / legacy tooling wins) after checking the
      genesis is the same chain.
    With export=True the chain.json export is refreshed from the loaded chain
    (once per node start, not per block) and the fingerprint updated.
    """
    node_dir = Path(node_dir)
    kv_path = node_dir / KV_FILENAME
    json_path = node_dir / "chain.json"
    if kv_path.exists():
        store = ChainStore(kv_path)
        recorded = store._meta_get("chain_json_sha3")
        current = chain_json_fingerprint(node_dir)
        if current is not None and recorded is not None and current != recorded:
            external = _load_json_file(json_path)
            if external.get("genesis", {}).get("hash") != store._meta_get("genesis")["hash"]:
                store.close()
                raise ChainStoreError("chain.json belongs to a different genesis; "
                                      "refusing to re-import over the KV store")
            store.import_chain(external)
            store._meta_set("chain_json_sha3", current)
            chain = external
        else:
            chain = store.load_chain()
    else:
        chain = _load_json_file(json_path)
        store = ChainStore(kv_path)
        store.import_chain(chain)
        store._meta_set("chain_json_sha3", chain_json_fingerprint(node_dir))
        # fall through to the export refresh below
    if export:
        fingerprint = export_chain_json(node_dir, chain)
        store._meta_set("chain_json_sha3", fingerprint)
    return chain, store


def load_chain_dir(node_dir: Path) -> dict:
    """Read-only chain load for inspection tools (no migration, no export)."""
    node_dir = Path(node_dir)
    kv_path = node_dir / KV_FILENAME
    if kv_path.exists():
        store = ChainStore(kv_path, read_only=True)
        try:
            recorded = store._meta_get("chain_json_sha3")
            current = chain_json_fingerprint(node_dir)
            if current is not None and recorded is not None and current != recorded:
                return _load_json_file(node_dir / "chain.json")
            return store.load_chain()
        finally:
            store.close()
    return _load_json_file(node_dir / "chain.json")
