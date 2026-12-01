"""OFF-CHAIN research model for asynchronous cross-shard receipt settlement.

No network transport, signatures, Merkle proof verification or autonomous shard
consensus. Shows how an escrow+receipt+nonce state machine avoids double-credit.
This must NOT be substituted for a cross-chain bridge or production shard protocol.
"""
from __future__ import annotations

import threading
from .crypto import digest
from .sharding import partition

U64 = 2**64 - 1


class ReceiptFault(ValueError):
    pass


class EscrowLab:
    def __init__(self, initial_balances: dict[str, int], *, shard_count: int = 4):
        if type(shard_count) is not int or not 2 <= shard_count <= 16:
            raise ValueError('shard_count must be 2..16')
        if type(initial_balances) is not dict or any(type(b) is not int or not 0 <= b <= U64
                                                    for b in initial_balances.values()):
            raise ValueError('invalid initial balances')
        for addr in initial_balances:
            partition(addr, shard_count)
        self.shard_count = shard_count
        self.balances = dict(initial_balances)
        self.escrow: dict[str, dict] = {}
        self.terminal: dict[str, str] = {}
        self.nonces: set[tuple[str, int]] = set()
        self.initial_total = sum(self.balances.values())
        self._lock = threading.RLock()

    def prepare(self, sender: str, recipient: str, amount: int, nonce: int) -> str:
        with self._lock:
            src, dst = partition(sender, self.shard_count), partition(recipient, self.shard_count)
            if src == dst:
                raise ReceiptFault('only cross-shard transfers belong in escrow lab')
            if type(amount) is not int or not 1 <= amount <= U64:
                raise ReceiptFault('invalid amount')
            if type(nonce) is not int or not 1 <= nonce <= U64 or (sender, nonce) in self.nonces:
                raise ReceiptFault('replay or invalid nonce')
            if self.balances.get(sender, 0) < amount:
                raise ReceiptFault('insufficient balance')
            receipt={'domain':'FORTRESS/ESCROW-LAB/V1','sender':sender,'recipient':recipient,
                     'amount':amount,'nonce':nonce,'src_shard':src,'dst_shard':dst}
            rid=digest(receipt)
            if rid in self.escrow or rid in self.terminal:
                raise ReceiptFault('duplicate transfer')
            self.balances[sender] -= amount
            self.escrow[rid] = receipt
            self.nonces.add((sender,nonce))
            self._invariant()
            return rid

    def settle(self, rid: str):
        with self._lock:
            if rid not in self.escrow:
                raise ReceiptFault('receipt unknown or already terminal')
            r=self.escrow[rid]
            if digest(r)!=rid or r['domain']!='FORTRESS/ESCROW-LAB/V1':
                raise ReceiptFault('tampered receipt')
            address=r['recipient']; amount=r['amount']
            if self.balances.get(address,0) > U64-amount:
                raise ReceiptFault('destination overflow')
            self.balances[address]=self.balances.get(address,0)+amount
            self.terminal[rid]='settled'
            del self.escrow[rid]
            self._invariant()

    def cancel(self, rid: str):
        with self._lock:
            if rid not in self.escrow:
                raise ReceiptFault('receipt unknown or already terminal')
            r=self.escrow[rid]
            if digest(r)!=rid:
                raise ReceiptFault('tampered receipt')
            sender=r['sender']; amount=r['amount']
            if self.balances.get(sender,0)>U64-amount:
                raise ReceiptFault('sender overflow')
            self.balances[sender]=self.balances.get(sender,0)+amount
            self.terminal[rid]='cancelled'
            del self.escrow[rid]
            self._invariant()

    def _invariant(self):
        if sum(self.balances.values()) + sum(r['amount'] for r in self.escrow.values()) != self.initial_total:
            raise AssertionError('asset conservation violated')

    def snapshot(self):
        with self._lock:
            self._invariant()
            return {'shards': self.shard_count,
                    'balances': dict(sorted(self.balances.items())),
                    'pending': len(self.escrow),
                    'settled': sum(s == 'settled' for s in self.terminal.values()),
                    'cancelled': sum(s == 'cancelled' for s in self.terminal.values()),
                    'conserved_total': self.initial_total}
