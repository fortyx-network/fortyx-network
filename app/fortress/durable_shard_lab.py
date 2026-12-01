"""Crash-safe cross-shard *single-coordinator research lab* using SQLite WAL.

Designed to test durable escrow lifecycle and idempotency, NOT a distributed
consensus protocol. All transfers are committed by one SQLite coordinator;
receipts have a content hash but are NOT finality proofs or validator signatures.
Never place mainnet assets behind this lab.
"""
from __future__ import annotations
import sqlite3
from pathlib import Path
from threading import RLock
from .crypto import digest
from .sharding import partition

MAX_U64 = (1 << 64) - 1
_DOMAIN = 'FORTRESS/CROSS-SHARD-SQLITE-LAB/V1'


class DurableShardFault(ValueError):
    pass


def _amount(value: int, *, positive=False) -> int:
    if type(value) is not int or not ((1 if positive else 0) <= value <= MAX_U64):
        raise DurableShardFault('amount is not a bounded u64')
    return value


class DurableEscrowLab:
    def __init__(self, db: str | Path, *, initial_balances: dict[str,int] | None = None,
                 shards: int = 4):
        if type(shards) is not int or not 2 <= shards <= 16:
            raise DurableShardFault('shard count out of bounds')
        self._lock = RLock()
        self.db = sqlite3.connect(str(db), timeout=10, check_same_thread=False,
                                  isolation_level=None)
        self.db.execute('PRAGMA journal_mode=WAL')
        self.db.execute('PRAGMA synchronous=FULL')
        self.db.execute('PRAGMA busy_timeout=10000')
        self.shards = shards
        try:
            self.db.executescript('''
              CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, val TEXT NOT NULL);
              CREATE TABLE IF NOT EXISTS balances(address TEXT PRIMARY KEY, amount TEXT NOT NULL);
              CREATE TABLE IF NOT EXISTS receipts(
                id TEXT PRIMARY KEY, sender TEXT NOT NULL, recipient TEXT NOT NULL,
                amount TEXT NOT NULL, nonce TEXT NOT NULL, src INTEGER NOT NULL, dst INTEGER NOT NULL,
                status TEXT NOT NULL CHECK(status IN ('pending','settled','cancelled')),
                UNIQUE(sender, nonce));
            ''')
            with self._tx():
                cur=self.db.execute("SELECT val FROM meta WHERE key='shards'").fetchone()
                if cur is None:
                    if not isinstance(initial_balances, dict):
                        raise DurableShardFault('first initialization requires balances')
                    for address, balance in initial_balances.items():
                        partition(address, shards)
                        _amount(balance)
                    self.db.executemany('INSERT INTO balances(address,amount) VALUES(?,?)',
                                        [(addr,str(value)) for addr,value in initial_balances.items()])
                    self.db.execute("INSERT INTO meta(key,val) VALUES('shards',?)",(str(shards),))
                    self.db.execute("INSERT INTO meta(key,val) VALUES('supply',?)",
                                    (str(sum(initial_balances.values())),))
                elif cur[0]!=str(shards) or initial_balances is not None:
                    raise DurableShardFault('existing ledger configuration cannot be reinitialized')
                self._invariant()
        except Exception:
            self.db.close()
            raise

    def _tx(self):
        class Transaction:
            def __init__(self, conn):self.conn=conn
            def __enter__(self):self.conn.execute('BEGIN IMMEDIATE');return self.conn
            def __exit__(self,exc_type,exc,tb):
                self.conn.execute('ROLLBACK' if exc_type is not None else 'COMMIT')
        return Transaction(self.db)

    def _balance(self,address):
        row=self.db.execute('SELECT amount FROM balances WHERE address=?',(address,)).fetchone()
        return int(row[0]) if row else 0

    def _credit(self,address,new_value):
        _amount(new_value)
        self.db.execute('INSERT INTO balances(address,amount) VALUES(?,?) '
                        'ON CONFLICT(address) DO UPDATE SET amount=excluded.amount',
                        (address,str(new_value)))

    def _receipt(self,row):
        sender,recipient,amount,nonce,src,dst=row
        return dict(domain=_DOMAIN,sender=sender,recipient=recipient,amount=int(amount),
                    nonce=int(nonce),src_shard=src,dst_shard=dst)

    def _invariant(self):
        current=sum(int(row[0]) for row in self.db.execute('SELECT amount FROM balances'))
        locked=sum(int(row[0]) for row in self.db.execute("SELECT amount FROM receipts WHERE status='pending'"))
        supply=int(self.db.execute("SELECT val FROM meta WHERE key='supply'").fetchone()[0])
        if supply != current+locked:
            raise DurableShardFault('FATAL: escrow asset conservation violated')

    def prepare(self,sender,recipient,amount,nonce,*,test_abort=False):
        src=partition(sender,self.shards);dst=partition(recipient,self.shards)
        if src==dst:raise DurableShardFault('not a cross-shard transaction')
        _amount(amount,positive=True)
        _amount(nonce,positive=True)
        receipt=dict(domain=_DOMAIN,sender=sender,recipient=recipient,amount=amount,
                     nonce=nonce,src_shard=src,dst_shard=dst)
        rid=digest(receipt)
        with self._lock,self._tx():
            balance=self._balance(sender)
            if balance<amount:raise DurableShardFault('insufficient balance')
            if self.db.execute('SELECT 1 FROM receipts WHERE sender=? AND nonce=?',
                               (sender,str(nonce))).fetchone():
                raise DurableShardFault('nonce reuse forbidden')
            self._credit(sender,balance-amount)
            if test_abort:raise DurableShardFault('injected crash before commit')
            self.db.execute('INSERT INTO receipts VALUES(?,?,?,?,?,?,?,?)',
                            (rid,sender,recipient,str(amount),str(nonce),src,dst,'pending'))
            self._invariant()
        return rid

    def _terminal(self, rid, status):
        with self._lock, self._tx():
            self._apply_terminal(rid, status)

    def _apply_terminal(self, rid, status):
        """Apply a terminal transition inside the caller's write transaction."""
        if status not in ('settled','cancelled') or type(rid) is not str or len(rid)>128:
            raise DurableShardFault('invalid finalization operation')
        row=self.db.execute('SELECT sender,recipient,amount,nonce,src,dst,status '
                            'FROM receipts WHERE id=?',(rid,)).fetchone()
        if row is None or row[-1]!='pending':
            raise DurableShardFault('receipt unknown or already finalized')
        receipt=self._receipt(row[:6])
        if digest(receipt)!=rid:
            raise DurableShardFault('receipt contents do not match commitment')
        account=receipt['recipient'] if status=='settled' else receipt['sender']
        self._credit(account,self._balance(account)+receipt['amount'])
        self.db.execute('UPDATE receipts SET status=? WHERE id=? AND status=\'pending\'',
                        (status,rid))
        self._invariant()


    def settle(self,rid):self._terminal(rid,'settled')
    def cancel(self,rid):self._terminal(rid,'cancelled')

    def snapshot(self):
        with self._lock,self._tx():
            self._invariant()
            balances=dict(sorted((addr,int(amount)) for addr,amount in
                                 self.db.execute('SELECT address,amount FROM balances')))
            counts=dict(self.db.execute('SELECT status,COUNT(*) FROM receipts GROUP BY status'))
            return dict(shards=self.shards,balances=balances,
                        pending=counts.get('pending',0),settled=counts.get('settled',0),
                        cancelled=counts.get('cancelled',0),
                        conserved_total=int(self.db.execute("SELECT val FROM meta WHERE key='supply'").fetchone()[0]),
                        consensus_integrated=False, external_finality_proofs=False)

    def close(self):self.db.close()

    def __enter__(self):return self
    def __exit__(self,*_):self.close()
