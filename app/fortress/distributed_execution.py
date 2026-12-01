"""Research distributed execution sharding.

Models independent shard executors, cross-shard receipts (prepare/settle/cancel/timeout),
and per-shard state-root publication (data-availability style commitments).

This is a local research execution model. It is not production multi-host BFT,
not audited, and not a substitute for real shard committees on independent servers.
"""
from __future__ import annotations

import hashlib
import json
import time
from dataclasses import dataclass, field
from typing import Any

from .sharding import partition


@dataclass
class ShardState:
    shard_id: int
    balances: dict[str, int] = field(default_factory=dict)
    nonces: dict[str, int] = field(default_factory=dict)
    height: int = 0
    root: str = ""

    def commit_root(self) -> str:
        payload = json.dumps(
            {"shard": self.shard_id, "height": self.height, "balances": self.balances, "nonces": self.nonces},
            sort_keys=True,
        )
        self.root = hashlib.sha3_256(payload.encode()).hexdigest()
        return self.root


class DistributedShardExecutor:
    """Local multi-shard execution with cross-shard receipts.

    Each shard has its own state. Cross-shard value moves use escrow receipts.
    """

    def __init__(self, shard_count: int = 4):
        if not 2 <= shard_count <= 16:
            raise ValueError("shard_count must be 2..16")
        self.shard_count = shard_count
        self.shards: dict[int, ShardState] = {i: ShardState(i) for i in range(shard_count)}
        self.receipts: dict[str, dict[str, Any]] = {}  # rid -> receipt
        self.terminal: dict[str, str] = {}
        self.da_roots: list[dict[str, Any]] = []  # published roots

    def _shard_of(self, address: str) -> int:
        return partition(address, self.shard_count)

    def credit(self, address: str, amount: int) -> None:
        s = self.shards[self._shard_of(address)]
        s.balances[address] = s.balances.get(address, 0) + amount

    def prepare_cross(self, sender: str, recipient: str, amount: int, nonce: int, timeout_height: int) -> str:
        src = self._shard_of(sender)
        dst = self._shard_of(recipient)
        if src == dst:
            raise ValueError("intra-shard transfer does not need a receipt")
        if amount <= 0:
            raise ValueError("invalid amount")
        src_state = self.shards[src]
        if src_state.nonces.get(sender, 0) != nonce:
            raise ValueError("nonce mismatch")
        if src_state.balances.get(sender, 0) < amount:
            raise ValueError("insufficient balance on source shard")
        receipt = {
            "sender": sender,
            "recipient": recipient,
            "amount": amount,
            "nonce": nonce,
            "src_shard": src,
            "dst_shard": dst,
            "timeout_height": timeout_height,
            "status": "prepared",
        }
        rid = hashlib.sha3_256(json.dumps(receipt, sort_keys=True).encode()).hexdigest()
        if rid in self.receipts or rid in self.terminal:
            raise ValueError("duplicate receipt")
        src_state.balances[sender] -= amount
        src_state.nonces[sender] = nonce + 1
        src_state.height += 1
        src_state.commit_root()
        self.receipts[rid] = receipt
        self._publish_roots()
        return rid

    def settle(self, rid: str, current_height: int) -> None:
        r = self.receipts.get(rid)
        if not r or r["status"] != "prepared":
            raise ValueError("receipt not prepared")
        if current_height > r["timeout_height"]:
            raise ValueError("receipt timed out")
        dst = self.shards[r["dst_shard"]]
        dst.balances[r["recipient"]] = dst.balances.get(r["recipient"], 0) + r["amount"]
        dst.height += 1
        dst.commit_root()
        r["status"] = "settled"
        self.terminal[rid] = "settled"
        del self.receipts[rid]
        self._publish_roots()

    def cancel_or_timeout(self, rid: str, current_height: int) -> str:
        r = self.receipts.get(rid)
        if not r:
            raise ValueError("receipt unknown")
        if current_height <= r["timeout_height"] and r["status"] == "prepared":
            # explicit cancel before timeout
            reason = "cancelled"
        else:
            reason = "timed_out"
        src = self.shards[r["src_shard"]]
        src.balances[r["sender"]] = src.balances.get(r["sender"], 0) + r["amount"]
        src.height += 1
        src.commit_root()
        r["status"] = reason
        self.terminal[rid] = reason
        del self.receipts[rid]
        self._publish_roots()
        return reason

    def _publish_roots(self) -> None:
        roots = {sid: s.root for sid, s in self.shards.items()}
        self.da_roots.append({"ts": time.time(), "roots": roots, "height_hint": max(s.height for s in self.shards.values())})

    def snapshot(self) -> dict[str, Any]:
        return {
            "shard_count": self.shard_count,
            "shards": {
                str(sid): {"height": s.height, "root": s.root, "balances": dict(s.balances), "nonces": dict(s.nonces)}
                for sid, s in self.shards.items()
            },
            "pending_receipts": len(self.receipts),
            "terminal": dict(self.terminal),
            "da_publications": len(self.da_roots),
            "mode": "research_distributed_execution",
            "warning": "Local model only. No independent host BFT, no network DA sampling, not audited.",
        }


def demo() -> dict[str, Any]:
    """Run a small cross-shard prepare/settle demo."""
    ex = DistributedShardExecutor(4)
    a = "fort1" + "a" * 40
    b = "fort1" + "b" * 40
    # ensure different shards
    while partition(a, 4) == partition(b, 4):
        b = "fort1" + ("c" if b[-1] == "b" else "b") * 40
    ex.credit(a, 1000)
    rid = ex.prepare_cross(a, b, 100, 0, timeout_height=10)
    ex.settle(rid, current_height=1)
    return {"receipt": rid, "snapshot": ex.snapshot()}


if __name__ == "__main__":
    import json
    print(json.dumps(demo(), indent=2, default=str))
