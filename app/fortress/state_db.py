"""Prototype SQLite WAL account-key-value store. Not connected to consensus.

A single SQLite database makes an update touching several logical shards atomic
under one transaction; it is *not* a multi-node/distributed DB and is not a
benchmark-proven faster replacement for the chain's JSON replay state.
"""
from __future__ import annotations
import json
import sqlite3
from pathlib import Path
from .crypto import canonical
from .sharding import partition

_FIELDS = frozenset(('balances','nonces','policies','agents','agent_spent','last_transfer_height','contracts'))

class StoreFault(ValueError):
    pass


class StateDB:
    def __init__(self, path: str | Path, *, shard_count: int = 4):
        if type(shard_count) is not int or not 1 <= shard_count <= 1024:
            raise StoreFault('invalid logical shard count')
        self.shards = shard_count
        self.db = sqlite3.connect(str(path), timeout=5.0, isolation_level=None)
        self.db.execute('PRAGMA journal_mode=WAL')
        self.db.execute('PRAGMA busy_timeout=5000')
        self.db.execute('CREATE TABLE IF NOT EXISTS kv (field TEXT NOT NULL, address TEXT NOT NULL, '
                        'shard INTEGER NOT NULL, value BLOB NOT NULL, '
                        'PRIMARY KEY(field,address)) WITHOUT ROWID')
        self.db.execute('CREATE INDEX IF NOT EXISTS kv_shard ON kv(shard)')

    def close(self):
        self.db.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def put_batch(self, changes: list[tuple[str,str,object | None]]):
        """Set/remove a sequence of keys atomically across logical shard IDs."""
        if type(changes) is not list or len(changes) > 100_000:
            raise StoreFault('invalid batch size')
        encoded = []
        for item in changes:
            if type(item) is not tuple or len(item) != 3:
                raise StoreFault('invalid record')
            field, addr, value = item
            if field not in _FIELDS:
                raise StoreFault('unknown state field')
            shard = partition(addr, self.shards)
            if value is not None:
                blob = canonical(value)
                if len(blob) > 1024 * 1024:
                    raise StoreFault('state record too large')
            else:
                blob = None
            encoded.append((field, addr, shard, blob))
        try:
            self.db.execute('BEGIN IMMEDIATE')
            for field, addr, shard, blob in encoded:
                if blob is None:
                    self.db.execute('DELETE FROM kv WHERE field=? AND address=?', (field, addr))
                else:
                    self.db.execute('INSERT INTO kv(field,address,shard,value) VALUES (?,?,?,?) '
                                    'ON CONFLICT(field,address) DO UPDATE SET shard=excluded.shard,value=excluded.value',
                                    (field, addr, shard, blob))
            self.db.execute('COMMIT')
        except BaseException:
            self.db.execute('ROLLBACK')
            raise

    def get(self, field: str, address: str):
        if field not in _FIELDS:
            raise StoreFault('invalid state field')
        partition(address, self.shards)
        row = self.db.execute('SELECT value FROM kv WHERE field=? AND address=?', (field, address)).fetchone()
        return json.loads(row[0]) if row is not None else None

    def snapshot(self) -> dict:
        result = {name: {} for name in _FIELDS}
        for field, address, blob in self.db.execute('SELECT field,address,value FROM kv ORDER BY field,address'):
            result[field][address] = json.loads(blob)
        return result

    def count_shard(self, shard_id: int) -> int:
        if type(shard_id) is not int or not 0 <= shard_id < self.shards:
            raise StoreFault('invalid shard index')
        return self.db.execute('SELECT COUNT(*) FROM kv WHERE shard=?', (shard_id,)).fetchone()[0]
