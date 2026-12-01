"""FORTYX dedicated block explorer service (standalone, read-only).

A self-contained explorer for the FORTYX research devnet, independent of
the dashboard: it opens a chain home (single-node home or a network home
with node0..nodeN subdirectories -- the same layouts the dashboard reads),
indexes blocks and transactions into its own SQLite index, and serves a
JSON API plus the explorer front end under ``fortress/ui/explorer/``.

Design notes:

* Reading conventions mirror :mod:`fortress.dashboard` (same home layouts,
  same "most replicated head wins" preference across node snapshots), but
  the source is loaded through :func:`fortress.chain_store.load_chain_dir`
  so KV-backed homes (``chain.kv.sqlite3``) work as well as ``chain.json``
  homes.  The explorer does NOT replay-verify the chain -- verification is
  the dashboard/node's job; the explorer cross-checks block linkage via the
  KV loader and reports what the operator's local snapshots contain.
* Indexing is incremental: after the first build, a refresh only processes
  blocks appended beyond the indexed tip.  A genesis change, a height
  regression, or a tip-hash mismatch forces a full rebuild (devnet scale:
  correctness over cleverness).
* The STARK pool section exposes PUBLIC aggregates only (totals, leaf
  count, current root, spent-nullifier COUNT).  Note contents, leaf
  commitments and nullifier values are never served.
* Blocks in this chain format carry no timestamp and no proposer field;
  the API returns ``null`` for both instead of inventing data.

Read-only: the service never writes to the chain home (its index lives in
its own SQLite file) and exposes no transaction submission.
"""
from __future__ import annotations

import argparse
import json
import re
import sqlite3
import threading
import time
from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, unquote, urlsplit

from . import __version__
from .core import EVM_CONSENSUS_CHAIN_ID, Reject, consensus_weights, min_quorum, voting_mode
from .crypto import digest
from .stark_pool import POOL_ADDRESS
from .stark_pool_v2 import POOL_V2_ADDRESS

ADDR = re.compile(r"fort1[0-9a-f]{40}\Z")
EVM_ADDR = re.compile(r"0x[0-9a-fA-F]{40}\Z")
HASH = re.compile(r"[0-9a-f]{64}\Z")
KIND = re.compile(r"[a-z0-9_]{1,40}\Z")
MAX_RESPONSE = 4_000_000

CSP = ("default-src 'none'; connect-src 'self'; script-src 'self'; "
       "style-src 'self'; img-src 'self'; base-uri 'none'; form-action 'none'; "
       "frame-ancestors 'none'")

_UI_DIR = Path(__file__).parent / "ui"
RESOURCES = {
    "/": ("explorer/index.html", "text/html; charset=utf-8"),
    "/index.html": ("explorer/index.html", "text/html; charset=utf-8"),
    "/assets/explorer.css": ("explorer/explorer.css", "text/css; charset=utf-8"),
    "/assets/explorer.js": ("explorer/explorer.js", "text/javascript; charset=utf-8"),
    "/assets/i18n.js": ("i18n.js", "text/javascript; charset=utf-8"),
    "/assets/fortyx.css": ("fortyx.css", "text/css; charset=utf-8"),
    "/assets/fortyx-coin.webp": ("fortyx-coin.webp", "image/webp"),
    "/assets/fortyx-wordmark.svg": ("fortyx-wordmark.svg", "image/svg+xml"),
    "/favicon.svg": ("favicon.svg", "image/svg+xml"),
}


class ExplorerError(Exception):
    """API error carrying an HTTP status (mirrors dashboard.DashboardError)."""

    def __init__(self, message: str, status: int = 400):
        super().__init__(message)
        self.status = status


def tx_id(tx: dict) -> str:
    return digest(tx)


def _bounded(query: dict, key: str, default: int, cap: int, *, minimum: int = 1) -> int:
    value = query.get(key, [str(default)])
    if len(value) != 1 or not value[0].isdigit():
        raise ExplorerError(f"invalid {key}")
    number = int(value[0])
    if not minimum <= number <= cap:
        raise ExplorerError(f"{key} must be {minimum}..{cap}")
    return number


def _single(query: dict, key: str) -> str | None:
    value = query.get(key)
    if value is None:
        return None
    if len(value) != 1:
        raise ExplorerError(f"invalid {key}")
    return value[0]


# ---------------------------------------------------------------------------
# Chain source: resolves the home layout and returns the winning chain dict.
# ---------------------------------------------------------------------------

class ChainSource:
    """Read the chain from a single home or a network home (node0..nodeN).

    Winner selection mirrors dashboard.ChainCache: prefer the most widely
    replicated head, then the highest height among ties.  File-stat markers
    cache the last read so a poll with no on-disk change is cheap.
    """

    def __init__(self, home: Path):
        self.home = Path(home)
        self.mode = "single"
        self.node_dirs: list[Path] = []
        if self.home.is_dir():
            nodes = sorted((p for p in self.home.glob("node*")
                            if p.is_dir() and (p / "chain.json").exists()
                            or p.is_dir() and (p / "chain.kv.sqlite3").exists()),
                           key=lambda p: p.name)
            if nodes:
                self.mode = "network"
                self.node_dirs = nodes
        self._markers: tuple | None = None
        self._cached: dict | None = None
        self._readers: dict = {}
        self.source_node: int | None = None

    def _candidate_files(self) -> list[Path]:
        dirs = self.node_dirs if self.mode == "network" else [self.home]
        files: list[Path] = []
        for d in dirs:
            for name in ("chain.json", "chain.kv.sqlite3", "chain.kv.sqlite3-wal"):
                files.append(d / name)
        return files

    def _stat_markers(self) -> tuple:
        markers = []
        for path in self._candidate_files():
            try:
                st = path.stat()
                markers.append((str(path), st.st_ino, st.st_size, st.st_mtime_ns))
            except OSError:
                markers.append((str(path), 0, 0, 0))
        return tuple(markers)

    def read(self) -> dict:
        markers = self._stat_markers()
        if self._cached is not None and markers == self._markers:
            return self._cached
        dirs = [self.home] if self.mode == "single" else list(self.node_dirs)
        # 2026-11-18 diet: KV-backed homes are read through bounded queries
        # (tips first, then only the winner's tip state + blocks on demand)
        # instead of materialising every node's whole chain on each change.
        # Legacy chain.json homes and pending chain.json surgery keep the
        # original full load_chain_dir path.
        light = all(_kv_authoritative(d) for d in dirs)
        if light:
            for attempt in range(3):
                try:
                    chain = self._read_light(dirs)
                    break
                except _SourceAdvanced:
                    if attempt == 2:
                        raise ValueError("chain store kept advancing during read; retry")
        else:
            chain = self._read_full(dirs)
        self._markers = markers
        self._cached = chain
        return chain

    def _read_full(self, dirs: list[Path]) -> dict:
        from .chain_store import load_chain_dir
        if self.mode == "single":
            chain = load_chain_dir(self.home)
            self.source_node = 0
            return chain
        candidates: list[tuple[dict, int]] = []
        errors: list[str] = []
        for index, node_dir in enumerate(dirs):
            try:
                candidates.append((load_chain_dir(node_dir), index))
            except (OSError, ValueError, TypeError, KeyError, RecursionError) as exc:
                errors.append(f"{node_dir.name}: {type(exc).__name__}")
        if not candidates:
            raise ExplorerError(
                "no readable node snapshot in network home (" + ", ".join(errors) + ")", 503)
        counts = Counter((len(c["blocks"]),
                          c["blocks"][-1]["hash"] if c["blocks"] else c["genesis"]["hash"])
                         for c, _ in candidates)
        winner = max(counts, key=lambda head: (counts[head], head[0]))
        chain, self.source_node = next(
            (c, i) for c, i in candidates
            if (len(c["blocks"]),
                c["blocks"][-1]["hash"] if c["blocks"] else c["genesis"]["hash"]) == winner)
        return chain

    def _read_light(self, dirs: list[Path]) -> dict:
        from .light_chain import KVReader
        import sqlite3 as _sqlite3
        candidates: list[tuple[tuple[int, str], int]] = []
        errors: list[str] = []
        for index, node_dir in enumerate(dirs):
            try:
                reader = self._readers.get(str(node_dir))
                if reader is None:
                    reader = self._readers[str(node_dir)] = KVReader(node_dir)
                candidates.append((reader.tip(), index))
            except (OSError, ValueError, TypeError, KeyError, _sqlite3.Error) as exc:
                errors.append(f"{node_dir.name}: {type(exc).__name__}")
        if not candidates:
            if self.mode == "single":
                raise ValueError("chain store unreadable: " + ", ".join(errors))
            raise ExplorerError(
                "no readable node snapshot in network home (" + ", ".join(errors) + ")", 503)
        counts = Counter(head for head, _ in candidates)
        winner = max(counts, key=lambda head: (counts[head], head[0]))
        index = next(i for head, i in candidates if head == winner)
        reader = self._readers[str(dirs[index])]
        try:
            state, height = reader.tip_state()
        except _sqlite3.Error as exc:
            raise ValueError(f"chain store unreadable: {exc}") from exc
        if height != winner[0]:
            raise _SourceAdvanced()
        genesis = reader.meta("genesis")
        total_supply = reader.meta("total_supply")
        self.source_node = index
        return {"genesis": genesis, "total_supply": total_supply, "state": state,
                "blocks": _KVBlocks(reader, height, winner[1], genesis["hash"])}


class _SourceAdvanced(Exception):
    pass


def _kv_authoritative(node_dir: Path) -> bool:
    """True when load_chain_dir would read this directory from its KV store."""
    from .light_chain import KVReader
    reader = KVReader(node_dir)
    if not reader.exists():
        return False
    try:
        return not reader.surgery_pending()
    except Exception:
        return False
    finally:
        reader.close()


class _KVBlocks:
    """Lazy, bounded view of a KV store's blocks 1..height (read-only).

    Single-index access returns one decoded block; slicing returns a lazy
    iterable that streams blocks in order and enforces the same linkage
    checks the full loader applies (sequential heights, parent hashes).
    """

    def __init__(self, reader, height: int, tip_hash: str, genesis_hash: str):
        self._reader = reader
        self._n = height
        self._tip = tip_hash
        self._genesis_hash = genesis_hash

    def __len__(self) -> int:
        return self._n

    def __bool__(self) -> bool:
        return self._n > 0

    def _get(self, height: int) -> dict:
        try:
            block = self._reader.block(height)
        except sqlite3.Error as exc:
            raise ValueError(f"chain store unreadable: {exc}") from exc
        if block is None or block.get("height") != height:
            raise ValueError("block missing or out of order in chain store")
        if height == self._n and block.get("hash") != self._tip:
            raise ValueError("chain store tip changed during read")
        return block

    def __getitem__(self, index):
        if isinstance(index, slice):
            start, stop, step = index.indices(self._n)
            if step != 1:
                raise TypeError("only contiguous block slices are supported")
            return self._stream(start, stop)
        if index < 0:
            index += self._n
        if not 0 <= index < self._n:
            raise IndexError("block index out of range")
        return self._get(index + 1)

    def _stream(self, start: int, stop: int):
        parent = self._genesis_hash if start == 0 else self._get(start)["hash"]
        for height in range(start + 1, stop + 1):
            block = self._get(height)
            if block.get("parent_hash") != parent:
                raise ValueError("block linkage broken in chain store")
            parent = block["hash"]
            yield block

    def __iter__(self):
        return self._stream(0, self._n)


# ---------------------------------------------------------------------------
# Index: SQLite-backed block/tx index + in-memory tip-state snapshot.
# ---------------------------------------------------------------------------

_SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS blocks (
    height INTEGER PRIMARY KEY, hash TEXT NOT NULL, parent_hash TEXT NOT NULL,
    tx_root TEXT NOT NULL, state_root TEXT NOT NULL, tx_count INTEGER NOT NULL,
    cert_signatures INTEGER NOT NULL, cert_mode TEXT NOT NULL, shard_roots TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS txs (
    hash TEXT PRIMARY KEY, height INTEGER NOT NULL, idx INTEGER NOT NULL,
    kind TEXT, sender TEXT, recipient TEXT, amount INTEGER, fee INTEGER,
    nonce INTEGER, raw TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS idx_txs_height ON txs(height DESC, idx ASC);
CREATE INDEX IF NOT EXISTS idx_txs_kind ON txs(kind, height DESC);
CREATE TABLE IF NOT EXISTS addr_tx (
    address TEXT NOT NULL, hash TEXT NOT NULL, height INTEGER NOT NULL,
    idx INTEGER NOT NULL, PRIMARY KEY(address, hash));
CREATE INDEX IF NOT EXISTS idx_addr_tx ON addr_tx(address, height DESC, idx DESC);
"""


def _cert_info(block: dict) -> tuple[int, str]:
    cert = block.get("certificate", [])
    if isinstance(cert, dict):
        return len(cert.get("precommits", [])), str(cert.get("mode", "unknown"))
    if isinstance(cert, list):
        return len(cert), "signed-quorum"
    return 0, "unknown"


def _brief_block(row: sqlite3.Row) -> dict:
    return {"height": row["height"], "hash": row["hash"],
            "parent_hash": row["parent_hash"], "tx_root": row["tx_root"],
            "state_root": row["state_root"], "transactions": row["tx_count"],
            "signatures": row["cert_signatures"], "certificate_mode": row["cert_mode"],
            "timestamp": None, "proposer": None}


def _brief_tx(row: sqlite3.Row) -> dict:
    return {"hash": row["hash"], "height": row["height"], "index": row["idx"],
            "kind": row["kind"], "sender": row["sender"], "recipient": row["recipient"],
            "amount": row["amount"], "fee": row["fee"], "nonce": row["nonce"],
            "status": "confirmed"}


class ExplorerService:
    """Indexer + query API over one chain home. Thread-safe."""

    def __init__(self, home: Path, *, index_path: str | Path | None = None):
        self.home = Path(home)
        self.source = ChainSource(self.home)
        if index_path is None:
            index_path = self.home / "explorer-index.sqlite3"
        self.index_path = str(index_path)
        self.db = sqlite3.connect(self.index_path, timeout=10.0,
                                  isolation_level=None, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.db.executescript(_SCHEMA)
        self._lock = threading.RLock()
        self._genesis: dict | None = None
        self._state: dict | None = None
        self._total_supply: int | None = None
        self.height = 0
        self.last_error: str | None = None
        self.last_refresh_at: float | None = None
        row = self.db.execute("SELECT value FROM meta WHERE key='height'").fetchone()
        if row:
            self.height = int(row[0])

    def close(self) -> None:
        with self._lock:
            self.db.close()

    # -- indexing -----------------------------------------------------------

    def _meta_set(self, key: str, value: str) -> None:
        self.db.execute("INSERT INTO meta(key, value) VALUES (?,?) "
                        "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                        (key, value))

    def _clear_index(self) -> None:
        for table in ("blocks", "txs", "addr_tx"):
            self.db.execute(f"DELETE FROM {table}")
        self.height = 0

    def _index_block(self, block: dict) -> None:
        sigs, mode = _cert_info(block)
        self.db.execute(
            "INSERT OR REPLACE INTO blocks(height, hash, parent_hash, tx_root, "
            "state_root, tx_count, cert_signatures, cert_mode, shard_roots) "
            "VALUES (?,?,?,?,?,?,?,?,?)",
            (block["height"], block["hash"], block["parent_hash"], block["tx_root"],
             block["state_root"], len(block["transactions"]), sigs, mode,
             json.dumps(block.get("shard_roots", []))))
        for idx, tx in enumerate(block["transactions"]):
            h = tx_id(tx)
            amount = tx.get("amount") if type(tx.get("amount")) is int else None
            fee = tx.get("fee") if type(tx.get("fee")) is int else None
            nonce = tx.get("nonce") if type(tx.get("nonce")) is int else None
            self.db.execute(
                "INSERT OR REPLACE INTO txs(hash, height, idx, kind, sender, "
                "recipient, amount, fee, nonce, raw) VALUES (?,?,?,?,?,?,?,?,?,?)",
                (h, block["height"], idx, tx.get("kind"), tx.get("sender"),
                 tx.get("recipient"), amount, fee, nonce,
                 json.dumps(tx, ensure_ascii=False, separators=(",", ":"))))
            for party in {tx.get("sender"), tx.get("recipient")}:
                if type(party) is str and party:
                    self.db.execute(
                        "INSERT OR IGNORE INTO addr_tx(address, hash, height, idx) "
                        "VALUES (?,?,?,?)", (party, h, block["height"], idx))

    def refresh(self) -> dict:
        """Index any new blocks from the source. Returns a refresh report."""
        with self._lock:
            try:
                chain = self.source.read()
            except ExplorerError:
                raise
            except (OSError, ValueError, TypeError, KeyError, RecursionError) as exc:
                self.last_error = f"{type(exc).__name__}: {str(exc)[:120]}"
                raise ExplorerError(f"chain source unavailable: {self.last_error}", 503)
            blocks = chain["blocks"]
            genesis_hash = chain["genesis"]["hash"]
            stored_genesis = self.db.execute(
                "SELECT value FROM meta WHERE key='genesis_hash'").fetchone()
            stored_tip = self.db.execute(
                "SELECT value FROM meta WHERE key='tip_hash'").fetchone()
            rebuild = stored_genesis is None or stored_genesis[0] != genesis_hash
            if not rebuild and self.height > 0:
                if len(blocks) < self.height:
                    rebuild = True
                elif stored_tip is not None and blocks[self.height - 1]["hash"] != stored_tip[0]:
                    rebuild = True
            start = 0
            self.db.execute("BEGIN IMMEDIATE")
            try:
                if rebuild:
                    self._clear_index()
                    self._meta_set("genesis_hash", genesis_hash)
                else:
                    start = self.height
                for block in blocks[start:]:
                    self._index_block(block)
                self.height = len(blocks)
                tip_hash = blocks[-1]["hash"] if blocks else genesis_hash
                self._meta_set("height", str(self.height))
                self._meta_set("tip_hash", tip_hash)
                self.db.execute("COMMIT")
            except BaseException:
                self.db.execute("ROLLBACK")
                raise
            self._genesis = chain["genesis"]
            self._state = chain["state"]
            self._total_supply = chain["total_supply"]
            self.last_error = None
            self.last_refresh_at = time.time()
            return {"height": self.height, "new_blocks": len(blocks) - start,
                    "rebuilt": rebuild, "source_node": self.source.source_node,
                    "mode": self.source.mode}

    # -- snapshot guards ------------------------------------------------------

    def _snapshot(self) -> tuple[dict, dict]:
        with self._lock:
            if self._genesis is None or self._state is None:
                raise ExplorerError("chain snapshot not loaded yet", 503)
            return self._genesis, self._state

    # -- queries --------------------------------------------------------------

    def stats(self) -> dict:
        genesis, state = self._snapshot()
        with self._lock:
            total_txs = self.db.execute("SELECT COUNT(*) FROM txs").fetchone()[0]
            tip = self.db.execute(
                "SELECT * FROM blocks ORDER BY height DESC LIMIT 1").fetchone()
        latest = dict(_brief_block(tip)) if tip else None
        return {
            "project": "FORTYX NETWORK", "version": __version__,
            "network": "FORTYX LOCAL RESEARCH DEVNET", "mainnet_ready": False,
            "chain_id": genesis["chain_id"],
            "native_symbol": genesis.get("native_symbol"),
            "genesis_hash": genesis["hash"],
            "height": self.height,
            "latest_block": latest,
            "state_root": tip["state_root"] if tip else genesis["state_root"],
            "total_transactions": total_txs,
            "total_supply": self._total_supply,
            "accounts": len(state["balances"]),
            "contracts": len(state["contracts"]),
            "fee_pool": state["fee_pool"],
            "validators": len(genesis["validator_set"]),
            "signature_algorithm": genesis["validator_set"][0]["algorithm"],
            "voting_mode": voting_mode(genesis),
            "evm_chain_id": EVM_CONSENSUS_CHAIN_ID,
            "source_mode": self.source.mode,
            "source_node": self.source.source_node,
            "indexed_height": self.height,
            "note": "Dedicated explorer over local snapshots; research devnet, MAINNET NO-GO.",
        }

    def blocks_page(self, query: dict) -> dict:
        limit = _bounded(query, "limit", 20, 100)
        page = _bounded(query, "page", 1, 1_000_000)
        offset = (page - 1) * limit
        with self._lock:
            total = self.db.execute("SELECT COUNT(*) FROM blocks").fetchone()[0]
            rows = self.db.execute(
                "SELECT * FROM blocks ORDER BY height DESC LIMIT ? OFFSET ?",
                (limit, offset)).fetchall()
        return {"total": total, "page": page, "limit": limit,
                "items": [_brief_block(r) for r in rows]}

    def block_detail(self, needle: str) -> dict:
        with self._lock:
            if needle.isdigit():
                row = self.db.execute("SELECT * FROM blocks WHERE height=?",
                                      (int(needle),)).fetchone()
            elif HASH.fullmatch(needle):
                row = self.db.execute("SELECT * FROM blocks WHERE hash=?",
                                      (needle,)).fetchone()
            else:
                raise ExplorerError("invalid block identifier")
            if row is None:
                raise ExplorerError("block not found", 404)
            txs = self.db.execute(
                "SELECT * FROM txs WHERE height=? ORDER BY idx ASC",
                (row["height"],)).fetchall()
        return {**_brief_block(row), "shard_roots": json.loads(row["shard_roots"]),
                "txs": [_brief_tx(t) for t in txs]}

    def txs_page(self, query: dict) -> dict:
        limit = _bounded(query, "limit", 25, 100)
        page = _bounded(query, "page", 1, 1_000_000)
        kind = _single(query, "kind")
        address = _single(query, "address")
        clauses, params = [], []
        if kind is not None:
            if not KIND.fullmatch(kind):
                raise ExplorerError("invalid kind filter")
            clauses.append("t.kind = ?")
            params.append(kind)
        if address is not None:
            if not (ADDR.fullmatch(address) or EVM_ADDR.fullmatch(address)):
                raise ExplorerError("invalid address filter")
            clauses.append("t.hash IN (SELECT hash FROM addr_tx WHERE address = ?)")
            params.append(address)
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        offset = (page - 1) * limit
        with self._lock:
            total = self.db.execute(
                f"SELECT COUNT(*) FROM txs t{where}", params).fetchone()[0]
            rows = self.db.execute(
                f"SELECT t.* FROM txs t{where} ORDER BY t.height DESC, t.idx DESC "
                "LIMIT ? OFFSET ?", (*params, limit, offset)).fetchall()
        return {"total": total, "page": page, "limit": limit,
                "items": [_brief_tx(r) for r in rows]}

    def tx_detail(self, needle: str) -> dict:
        if not HASH.fullmatch(needle):
            raise ExplorerError("invalid transaction hash")
        with self._lock:
            row = self.db.execute("SELECT * FROM txs WHERE hash=?", (needle,)).fetchone()
            if row is None:
                raise ExplorerError("transaction not found", 404)
            block = self.db.execute("SELECT hash FROM blocks WHERE height=?",
                                    (row["height"],)).fetchone()
        return {**_brief_tx(row), "block_hash": block["hash"] if block else None,
                "raw": json.loads(row["raw"])}

    def address_detail(self, addr: str, query: dict) -> dict:
        if EVM_ADDR.fullmatch(addr):
            _, state = self._snapshot()
            return {"address": addr, "type": "evm_account",
                    "evm_chain_id": EVM_CONSENSUS_CHAIN_ID,
                    "balance": state.get("evm_balances", {}).get(addr.lower(), 0),
                    "nonce": state.get("evm_nonces", {}).get(addr.lower(), 0),
                    "note": "EVM sub-ledger account (chain 913702), not a native FYX account."}
        if not ADDR.fullmatch(addr):
            raise ExplorerError("invalid address")
        genesis, state = self._snapshot()
        limit = _bounded(query, "limit", 25, 100)
        page = _bounded(query, "page", 1, 1_000_000)
        offset = (page - 1) * limit
        with self._lock:
            total = self.db.execute(
                "SELECT COUNT(*) FROM addr_tx WHERE address=?", (addr,)).fetchone()[0]
            rows = self.db.execute(
                "SELECT t.* FROM txs t JOIN addr_tx a ON a.hash = t.hash "
                "WHERE a.address = ? ORDER BY t.height DESC, t.idx DESC "
                "LIMIT ? OFFSET ?", (addr, limit, offset)).fetchall()
        from .delegated_staking import validator_address, validator_id
        validator_rec = next((v for v in genesis["validator_set"]
                              if validator_address(v) == addr), None)
        contract = state["contracts"].get(addr)
        return {
            "address": addr, "type": "contract" if contract else "account",
            "balance": state["balances"].get(addr, 0),
            "nonce": state["nonces"].get(addr, 0),
            "policy": state["policies"].get(addr),
            "agent": state["agents"].get(addr),
            "agent_spent": state.get("agent_spent", {}).get(addr, 0),
            "locked_stake": state.get("stakes", {}).get(addr, 0),
            "unbonding": state.get("unbonding", {}).get(addr, []),
            "delegations": state.get("delegations", {}).get(addr, {}),
            "delegation_unbonding": state.get("delegation_unbonding", {}).get(addr, []),
            "claimable_rewards": state.get("staking_rewards", {}).get(addr, 0),
            "is_validator": validator_rec is not None,
            "validator_id": validator_id(validator_rec) if validator_rec else None,
            "contract": ({"name": contract["program"]["name"], "owner": contract["owner"],
                          "code_hash": contract["program"]["code_hash"],
                          "functions": len(contract["program"]["functions"])}
                         if contract else None),
            "transactions": {"total": total, "page": page, "limit": limit,
                             "items": [_brief_tx(r) for r in rows]},
        }

    def validators(self) -> dict:
        genesis, state = self._snapshot()
        from .delegated_staking import (delegated_total, delegation_unbonding_total,
                                        validator_address, validator_id, weighted_quorum)
        weights = consensus_weights({"genesis": genesis, "state": state})
        delegations = state.get("delegations", {})
        records = genesis["validator_set"]
        total_weight = sum(weights.values()) if weights else None
        items = []
        for i, record in enumerate(records):
            vid = validator_id(record)
            addr = validator_address(record)
            self_stake = delegations.get(addr, {}).get(vid, 0)
            others = sum(pos.get(vid, 0) for owner, pos in delegations.items()
                         if owner != addr)
            weight = weights.get((record["algorithm"], record["public_key"])) if weights else None
            items.append({
                "index": i, "validator_id": vid, "address": addr,
                "algorithm": record["algorithm"],
                "self_stake": self_stake, "delegated_by_others": others,
                "total_delegation_received": self_stake + others,
                "weight": weight,
                "weight_share": (weight / total_weight) if (weight is not None and total_weight) else None,
                "claimable_rewards": state.get("staking_rewards", {}).get(addr, 0),
                "registered": vid in state.get("registry", {}),
            })
        return {
            "voting_mode": voting_mode(genesis),
            "weighting_active": weights is not None,
            "validator_count": len(records),
            "total_weight": total_weight,
            "quorum_weight": weighted_quorum(total_weight) if total_weight else None,
            "quorum_count": min_quorum(len(records)),
            "total_staked_escrow": sum(state.get("stakes", {}).values()),
            "total_delegated": delegated_total(state),
            "delegation_unbonding": delegation_unbonding_total(state),
            "claimable_rewards_total": sum(state.get("staking_rewards", {}).values()),
            "recent_distributions": state.get("staking_distributions", [])[-12:],
            "validators": items,
            "height": self.height,
        }

    def bridge(self, query: dict) -> dict:
        _, state = self._snapshot()
        limit = _bounded(query, "limit", 20, 100)
        locks = sorted(state.get("bridge_locks", {}).values(),
                       key=lambda lock: lock.get("height", 0), reverse=True)
        by_status = Counter(lock.get("status", "unknown") for lock in locks)
        escrow = state.get("bridge_escrow", 0)
        wrapped = state.get("bridge_wrapped", 0)
        return {
            "scope": "research devnet internal bridge (native FYX <-> EVM sub-ledger 913702); no real assets, no external chain",
            "escrow": escrow, "wrapped": wrapped, "net_backing": escrow - wrapped,
            "locks_total": len(locks), "by_status": dict(by_status),
            "recent_locks": [{"id": lock["id"], "owner": lock["owner"],
                              "dest_evm": lock["dest_evm"], "amount": lock["amount"],
                              "status": lock["status"], "height": lock.get("height")}
                             for lock in locks[:limit]],
            "height": self.height,
        }

    def stark_pool(self) -> dict:
        _, state = self._snapshot()
        pool = state.get("stark_pool")
        pool_v2 = state.get("stark_pool_v2")
        v2_section = None
        if isinstance(pool_v2, dict):
            v2_section = {
                "present": True,
                "pool_address": POOL_V2_ADDRESS,
                "depth": pool_v2.get("depth"),
                "leaf_count": pool_v2.get("leaf_count"),
                "current_root": pool_v2.get("root"),
                "known_roots": len(pool_v2.get("roots", [])),
                "total_in": pool_v2.get("total_in"),
                "total_out": pool_v2.get("total_out"),
                "pool_balance": state["balances"].get(POOL_V2_ADDRESS, 0),
                "spent_nullifiers": len(pool_v2.get("nullifiers", [])),
            }
        if not isinstance(pool, dict):
            return {"present": False, "height": self.height,
                    "v2": v2_section,
                    "note": "STARK pool is not initialized on this chain."}
        return {
            "present": True,
            "pool_address": POOL_ADDRESS,
            "depth": pool.get("depth"),
            "leaf_count": pool.get("leaf_count"),
            "current_root": pool.get("root"),
            "known_roots": len(pool.get("roots", [])),
            "total_in": pool.get("total_in"),
            "total_out": pool.get("total_out"),
            "fees": pool.get("fees"),
            "pool_balance": state["balances"].get(POOL_ADDRESS, 0),
            "spent_nullifiers": len(pool.get("nullifiers", [])),
            "v2": v2_section,
            "height": self.height,
            "note": "Public aggregates only; note contents and nullifier values are never exposed.",
        }

    def evm(self) -> dict:
        _, state = self._snapshot()
        balances = state.get("evm_balances", {})
        return {
            "chain_id": EVM_CONSENSUS_CHAIN_ID,
            "accounts": len(balances),
            "total_balance": sum(v for v in balances.values() if type(v) is int),
            "nonces_tracked": len(state.get("evm_nonces", {})),
            "bridge_wrapped": state.get("bridge_wrapped", 0),
            "height": self.height,
            "note": "EVM sub-ledger summary from the native chain state (EIP-1559 value-transfer model).",
        }

    def search(self, query: dict) -> dict:
        term = _single(query, "q")
        if term is None or not 1 <= len(term.strip()) <= 128:
            raise ExplorerError("query must contain one search term")
        term = term.strip()
        _, state = self._snapshot()
        if term.isdigit():
            height = int(term)
            if 1 <= height <= self.height:
                return {"type": "block", "value": height}
            raise ExplorerError("not found", 404)
        if ADDR.fullmatch(term):
            return {"type": "contract" if term in state["contracts"] else "account",
                    "value": term}
        if EVM_ADDR.fullmatch(term):
            return {"type": "evm_account", "value": term.lower()}
        if HASH.fullmatch(term):
            with self._lock:
                block = self.db.execute("SELECT height FROM blocks WHERE hash=?",
                                        (term,)).fetchone()
                if block:
                    return {"type": "block", "value": block["height"]}
                tx = self.db.execute("SELECT hash FROM txs WHERE hash=?",
                                     (term,)).fetchone()
                if tx:
                    return {"type": "transaction", "value": term}
            raise ExplorerError("not found", 404)
        raise ExplorerError("invalid search term")

    def api(self, path: str, query: dict) -> Any:
        if path == "/api/stats":
            return self.stats()
        if path == "/api/blocks":
            return self.blocks_page(query)
        if path.startswith("/api/block/"):
            return self.block_detail(unquote(path[len("/api/block/"):]))
        if path == "/api/txs":
            return self.txs_page(query)
        if path.startswith("/api/tx/"):
            return self.tx_detail(unquote(path[len("/api/tx/"):]))
        if path.startswith("/api/address/"):
            return self.address_detail(unquote(path[len("/api/address/"):]), query)
        if path == "/api/validators":
            return self.validators()
        if path == "/api/bridge":
            return self.bridge(query)
        if path in ("/api/stark-pool", "/api/pool"):
            return self.stark_pool()
        if path == "/api/evm":
            return self.evm()
        if path == "/api/search":
            return self.search(query)
        raise ExplorerError("API endpoint not found", 404)


# ---------------------------------------------------------------------------
# HTTP layer
# ---------------------------------------------------------------------------

class _Refresher(threading.Thread):
    """Poll the chain source and index new blocks incrementally."""

    def __init__(self, service: ExplorerService, interval: float):
        super().__init__(daemon=True, name="fortyx-explorer-refresh")
        self.service = service
        self.interval = max(0.2, interval)
        self._stop_event = threading.Event()

    def run(self) -> None:
        while not self._stop_event.wait(self.interval):
            try:
                self.service.refresh()
            except ExplorerError:
                pass  # last_error already recorded; keep serving the old tip

    def stop(self) -> None:
        self._stop_event.set()


def make_server(home: Path, port: int = 8770, *, host: str = "127.0.0.1",
                index_path: str | Path | None = None,
                refresh_interval: float = 2.0, guard=None) -> ThreadingHTTPServer:
    """Build the explorer HTTP server (initial index build is synchronous)."""
    from . import net_guard as _net_guard
    service = ExplorerService(home, index_path=index_path)
    try:
        service.refresh()
    except ExplorerError:
        pass  # serve anyway; data endpoints report 503 until a snapshot loads
    if guard is None:
        guard = _net_guard.from_env()
    refresher = _Refresher(service, refresh_interval)
    refresher.start()

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.0"

        def log_message(self, fmt: str, *args):
            print(f"[FORTYX EXPLORER] {self.address_string()} {self.command} "
                  f"{self.path.split('?')[0]} {args[1] if len(args) > 1 else ''}")

        def respond(self, code: int, content: bytes, media: str):
            if len(content) > MAX_RESPONSE:
                code, content, media = 500, b'{"error":"response too large"}', "application/json"
            self.send_response(code)
            self.send_header("Content-Type", media)
            self.send_header("Content-Length", str(len(content)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Security-Policy", CSP)
            self.end_headers()
            self.wfile.write(content)

        def respond_json(self, code: int, payload: Any):
            self.respond(code, json.dumps(payload, ensure_ascii=False,
                                          separators=(",", ":")).encode(),
                         "application/json; charset=utf-8")

        def do_GET(self):
            try:
                guard.check_request(self.client_address[0], self.path)
            except Reject as exc:
                self.respond_json(429, {"error": str(exc)})
                return
            try:
                parts = urlsplit(self.path)
                path = unquote(parts.path)
                if path in RESOURCES:
                    name, media = RESOURCES[path]
                    target = _UI_DIR / name
                    if not target.is_file():
                        raise ExplorerError("resource not found", 404)
                    self.respond(200, target.read_bytes(), media)
                    return
                if path == "/api/health":
                    self.respond_json(200, {
                        "explorer": "up", "version": __version__,
                        "indexed_height": service.height,
                        "snapshot_loaded": service._genesis is not None,
                        "last_error": service.last_error,
                        "source_mode": service.source.mode})
                    return
                if not path.startswith("/api/"):
                    raise ExplorerError("not found", 404)
                query = parse_qs(parts.query, keep_blank_values=True, max_num_fields=8)
                self.respond_json(200, service.api(path, query))
            except ExplorerError as exc:
                self.respond_json(exc.status, {"error": str(exc)})
            except (OSError, ValueError, KeyError, TypeError, IndexError, RecursionError) as exc:
                self.respond_json(503, {"error": "explorer snapshot unavailable",
                                        "type": type(exc).__name__})

        def do_POST(self):
            self.respond_json(405, {"error": "explorer is read-only"})

        do_PUT = do_POST
        do_DELETE = do_POST
        do_PATCH = do_POST

    server = ThreadingHTTPServer((host, port), Handler)
    server.daemon_threads = True
    server.explorer_service = service  # type: ignore[attr-defined]
    server.explorer_refresher = refresher  # type: ignore[attr-defined]
    return server


def serve(home: Path, port: int = 8770, **kwargs) -> None:
    server = make_server(home, port, **kwargs)
    print(f"\nFORTYX NETWORK Dedicated Explorer: "
          f"http://{server.server_address[0]}:{server.server_port}", flush=True)
    print("Read-only / research devnet, MAINNET NO-GO", flush=True)
    try:
        server.serve_forever(poll_interval=0.3)
    finally:
        server.explorer_refresher.stop()  # type: ignore[attr-defined]
        server.server_close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="fortress.explorer_service",
        description="FORTYX dedicated read-only block explorer (research devnet).")
    parser.add_argument("--home", default=".fortress-devnet",
                        help="chain home (single-node home or network home with nodeN dirs)")
    parser.add_argument("--port", type=int, default=8770, help="listen port (default 8770)")
    parser.add_argument("--host", default="127.0.0.1",
                        help="bind host (default 127.0.0.1; loopback only unless set)")
    parser.add_argument("--index", default=None,
                        help="index SQLite path (default: <home>/explorer-index.sqlite3)")
    parser.add_argument("--refresh-interval", type=float, default=2.0,
                        help="seconds between chain polls (default 2.0)")
    args = parser.parse_args(argv)
    if not 0 <= args.port <= 65535:
        parser.error("invalid port")
    serve(Path(args.home), args.port, host=args.host, index_path=args.index,
          refresh_interval=args.refresh_interval)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
