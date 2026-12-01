"""Logical address shards and independently parallelizable Merkle commitments.

The partition()/partition_roots() helpers above are commitment utilities.
ShardedLedger (below, 2026-11-17) is the real state/execution sharding layer:
per-shard state partitions, intra-shard execution reusing core.apply_tx, and
an atomic receipt protocol for cross-shard transfers. Validators still run
ALL shards in this stage; per-shard validator assignment is future work.
"""
import hashlib
import re
from concurrent.futures import ThreadPoolExecutor
from functools import lru_cache

_ADDR_RE = re.compile(r"fort1[0-9a-f]{40}")
_EVM_RE = re.compile(r'0x[0-9a-f]{40}')


@lru_cache(maxsize=1 << 18)
def _partition_cached(address: str, shard_count: int) -> int:
    # Pure function of (address, shard_count); cache is performance-only (2026-11-17).
    return int.from_bytes(hashlib.sha3_256(address.encode()).digest()[:8], "big") % shard_count


@lru_cache(maxsize=1 << 18)
def _evm_partition_cached(eth_addr: str, shard_count: int) -> int:
    return int.from_bytes(hashlib.sha3_256(('evm:'+eth_addr).encode()).digest()[:8], 'big') % shard_count


def partition(address: str, shard_count: int = 4) -> int:
    if not isinstance(address, str) or _ADDR_RE.fullmatch(address) is None:
        raise ValueError("invalid address")
    if type(shard_count) is not int or not 1 <= shard_count <= 1024:
        raise ValueError("invalid shard_count")
    return _partition_cached(address, shard_count)


def partition_roots(state: dict, shard_count: int = 4, *, workers: int = 4) -> list[str]:
    """Per-shard state Merkle roots, parallel hashed for sufficiently large states.

    Same commitments regardless of worker count; this is local preparation, not
    real distributed sharded consensus. Small states use the faster serial path.
    """
    if type(workers) is not int or not 1 <= workers <= 16:
        raise ValueError("shard commitment workers must be 1..16")
    from .commitments import merkle_root, merkle_root_from_leaves, cached_leaf
    buckets = [[] for _ in range(shard_count)]
    all_accounts = set()
    for collection in ("balances", "nonces", "policies", "agents", "agent_spent", "last_transfer_height", "contracts"):
        all_accounts.update(state.get(collection, {}))
    for collection in ("stakes", "unbonding", "delegations", "delegation_unbonding", "staking_rewards"):
        all_accounts.update(state.get(collection, {}))
    if "keys" in state:
        # TX-SLIM v2 (design §2.2): the key registry joins the account
        # universe so registrations are committed by the shard roots.
        all_accounts.update(state.get("keys", {}))
    escrow_active = "stakes" in state or "unbonding" in state
    fast = not escrow_active and 'registry' not in state and 'keys' not in state
    fast_keys = {}
    for address in sorted(all_accounts):
        shard = partition(address, shard_count)
        record = {"account": address,
                  "balance": state["balances"].get(address, 0),
                  "nonce": state["nonces"].get(address, 0),
                  "policy": state["policies"].get(address),
                  "agent": state["agents"].get(address),
                  "agent_spent": state.get("agent_spent", {}).get(address, 0),
                  "last_transfer_height": state.get("last_transfer_height", {}).get(address),
                  "contract": state.get("contracts", {}).get(address)}
        if escrow_active:
            record["stake"] = state.get("stakes", {}).get(address, 0)
            record["unbonding"] = state.get("unbonding", {}).get(address, [])
        if 'registry' in state:
            record['delegations'] = state.get('delegations', {}).get(address, {})
            record['delegation_unbonding'] = state.get('delegation_unbonding', {}).get(address, [])
            record['claimable_rewards'] = state.get('staking_rewards', {}).get(address, 0)
        if 'keys' in state:
            record["key"] = state["keys"].get(address)
        buckets[shard].append(record)
        if fast:
            pol, agt, con = record["policy"], record["agent"], record["contract"]
            bal, non, spent, lth = record["balance"], record["nonce"], record["agent_spent"], record["last_transfer_height"]
            if (pol is None and agt is None and con is None and type(bal) is int and type(non) is int
                    and type(spent) is int and (lth is None or type(lth) is int)):
                fast_keys[id(record)] = ('acct', address, bal, non, spent, lth)
    evm_addresses = set(state.get('evm_balances', {})) | set(state.get('evm_nonces', {}))
    evm_flag = state.get('evm_mode') is not None
    for eth_addr in sorted(evm_addresses):
        if not isinstance(eth_addr, str) or _EVM_RE.fullmatch(eth_addr) is None:
            raise ValueError('malformed EVM subledger address')
        dest = _evm_partition_cached(eth_addr, shard_count)
        rec = {'evm_account': eth_addr,
               'balance': state.get('evm_balances', {}).get(eth_addr, 0),
               'nonce': state.get('evm_nonces', {}).get(eth_addr, 0)}
        if evm_flag:
            # v1.8.0 EVM flag (design D-2): code hash + storage root join the
            # record only on flag-on states; flag-off roots are unchanged.
            rec['code_hash'] = state.get('evm_code_hash', {}).get(eth_addr)
            slots = state.get('evm_storage', {}).get(eth_addr, {})
            rec['storage_root'] = merkle_root([[k, slots[k]] for k in sorted(slots)])
        buckets[dest].append(rec)
        if not evm_flag and type(rec['balance']) is int and type(rec['nonce']) is int:
            fast_keys[id(rec)] = ('evm', eth_addr, rec['balance'], rec['nonce'])
    # Leaf hashes of flat (scalar-only) records are memoised; the Merkle
    # construction and resulting roots are byte-identical to merkle_root().
    for bucket in buckets:
        if len(bucket) > 100_000:
            raise ValueError("invalid Merkle inputs")
    return [merkle_root_from_leaves([cached_leaf(r, fast_keys.get(id(r))) for r in bucket])
            for bucket in buckets]


# ---------------------------------------------------------------------------
# ShardedLedger: real state/execution sharding over core.apply_tx semantics
# (2026-11-17, research devnet). See docs/SHARDING_20261117.md.
#
# Partition rule: shard_of(address) = partition(address, N) for native fort1
# addresses (sha3_256(address)[:8] big-endian mod N); EVM subledger addresses
# use partition_evm(). Contracts live on the shard of their contract address.
#
# Execution model:
#   * Intra-shard txs run core.apply_tx against ONLY that shard's partition.
#   * Cross-shard native transfers use the receipt protocol below (debit on
#     the source shard -> receipt recorded in the source shard's committed
#     outbox -> credit on the destination shard against that receipt).
#   * Other multi-shard txs (contract deploy/call across shards, EVM raw
#     transfers, staking registry ops) run core.apply_tx against the merged
#     view of exactly the touched shards and are repartitioned atomically;
#     a Reject discards the working copy, so no shard is left half-updated.
#     FORTE INVOKE graphs that reach a contract outside the touched shards
#     are rejected as "unknown contract" (documented restriction).
#
# Trust model for receipts: every validator holds every shard's state, so a
# receipt is authenticated by its presence in the source shard's outbox,
# which is committed under that shard's state root. A receipt id is the
# digest of the receipt body; a body whose digest does not match, or that is
# absent from the named source shard's outbox, is a forgery and is rejected.
# ---------------------------------------------------------------------------
import copy
import os

RECEIPT_DOMAIN = "FORTYX/CROSS-SHARD-RECEIPT/V1"
GLOBAL_ROOT_DOMAIN = "FORTYX/SHARDED-GLOBAL-ROOT/V1"
MAX_AMOUNT = 2**63 - 1

_ACCOUNT_COLLECTIONS = ("balances", "nonces", "policies", "agents", "agent_spent",
                        "last_transfer_height", "stakes", "unbonding", "delegations",
                        "delegation_unbonding", "staking_rewards")
_EVM_COLLECTIONS = ("evm_balances", "evm_nonces")
_XSHARD_KEYS = ("xshard_outbox", "xshard_consumed")
_GLOBAL_TX_KINDS = ("delegate", "undelegate", "withdraw_delegated",
                    "distribute_staking_rewards", "claim_staking_rewards",
                    "slash_equivocation")


class ShardFault(ValueError):
    """A sharded-ledger operation was rejected (protocol-level fault)."""


def partition_evm(eth_addr: str, shard_count: int = 4) -> int:
    if not isinstance(eth_addr, str) or _EVM_RE.fullmatch(eth_addr) is None:
        raise ValueError("invalid EVM address")
    if type(shard_count) is not int or not 1 <= shard_count <= 1024:
        raise ValueError("invalid shard_count")
    return _evm_partition_cached(eth_addr, shard_count)


def sharding_enabled() -> bool:
    """Integration hook: live block path wires ShardedLedger in only when
    FORTYX_SHARDING=1 (wiring itself lives in core/bft, not here)."""
    return os.environ.get("FORTYX_SHARDING") == "1"


def _is_native(addr) -> bool:
    return isinstance(addr, str) and _ADDR_RE.fullmatch(addr) is not None


class ShardedLedger:
    """A ledger whose state is partitioned across `shard_count` shards.

    Wraps core.apply_tx semantics: given the same genesis state and tx
    sequence, merged_state() equals the unsharded ledger's state (modulo the
    xshard bookkeeping keys, present only after a cross-shard transfer).
    """

    def __init__(self, state: dict, *, shard_count: int = 4, total_supply: int | None = None):
        if type(shard_count) is not int or not 1 <= shard_count <= 1024:
            raise ValueError("invalid shard_count")
        if not isinstance(state, dict) or "balances" not in state or "fee_pool" not in state:
            raise ValueError("state must be a core ledger state dict")
        self.shard_count = shard_count
        self.total_supply = total_supply
        self._collections = [k for k in state if k not in _XSHARD_KEYS]
        self.shards: list[dict] = []
        for idx in range(shard_count):
            shard = {}
            for key in self._collections:
                shard[key] = self._split_value(key, state[key], idx)
            shard["xshard_outbox"] = {}
            shard["xshard_consumed"] = {}
            self.shards.append(shard)
        if total_supply is not None and self.total_assets() != total_supply:
            raise ValueError("initial state does not conserve total_supply")

    @classmethod
    def from_chain(cls, chain: dict, *, shard_count: int = 4) -> "ShardedLedger":
        return cls(chain["state"], shard_count=shard_count,
                   total_supply=chain.get("total_supply"))

    # -- partitioning helpers -------------------------------------------------
    def shard_of(self, address: str) -> int:
        return partition(address, self.shard_count)

    def _split_value(self, key, value, idx):
        if key in _ACCOUNT_COLLECTIONS or key == "keys":
            # TX-SLIM v2: the pubkey registry is address-keyed exactly
            # like the account collections (an entry lives on its
            # owner's shard).  It is deliberately NOT added to
            # _ACCOUNT_COLLECTIONS itself: shard_store imports that
            # tuple for its own on-disk partitioning decision.
            return {a: copy.deepcopy(v) for a, v in value.items()
                    if partition(a, self.shard_count) == idx}
        if key == "tx_format" or key == "forte_resources" or key == "ecdsa_mode":
            # TX-SLIM v2 / Stage 4 / Native ECDSA: the format marker
            # and the genesis-flag predicates are read by apply_tx on
            # EVERY partition, so every shard carries the real value
            # (unlike global data, which lives on shard 0 only).
            return value
        if key == "contracts":
            return {a: copy.deepcopy(v) for a, v in value.items()
                    if partition(a, self.shard_count) == idx}
        if key in _EVM_COLLECTIONS:
            return {a: copy.deepcopy(v) for a, v in value.items()
                    if _evm_partition_cached(a, self.shard_count) == idx}
        if key == "fee_pool":
            return value if idx == 0 else 0
        # Global (non-address-keyed) data lives on shard 0.
        return copy.deepcopy(value) if idx == 0 else self._empty_like(value)

    @staticmethod
    def _empty_like(value):
        if isinstance(value, dict):
            return {}
        if isinstance(value, list):
            return []
        if isinstance(value, (int, float)):
            return 0
        return None

    def _entry_shard(self, key, entry_key) -> int:
        if key in _EVM_COLLECTIONS:
            return _evm_partition_cached(entry_key, self.shard_count)
        return partition(entry_key, self.shard_count)

    # -- state reconstruction / roots -----------------------------------------
    def merged_state(self) -> dict:
        """Reconstruct the equivalent unsharded state dict."""
        out = {}
        for key in self._collections:
            if key == "fee_pool":
                out[key] = sum(s["fee_pool"] for s in self.shards)
            elif key in _ACCOUNT_COLLECTIONS or key == "contracts" or key in _EVM_COLLECTIONS \
                    or key == "keys":
                merged = {}
                for s in self.shards:
                    merged.update(s[key])
                out[key] = merged
            else:
                out[key] = copy.deepcopy(self.shards[0][key])
        outbox, consumed = {}, {}
        for s in self.shards:
            outbox.update(s["xshard_outbox"])
            consumed.update(s["xshard_consumed"])
        if outbox:
            out["xshard_outbox"] = outbox
        if consumed:
            out["xshard_consumed"] = consumed
        return out

    def shard_root(self, idx: int) -> str:
        from .core import state_root
        return state_root(self.shards[idx])

    def shard_roots(self) -> list[str]:
        return [self.shard_root(i) for i in range(self.shard_count)]

    def global_root(self) -> str:
        from .crypto import digest
        return digest({"domain": GLOBAL_ROOT_DOMAIN, "shard_count": self.shard_count,
                       "shard_roots": self.shard_roots()})

    def balance_of(self, address: str) -> int:
        return self.shards[self.shard_of(address)]["balances"].get(address, 0)

    def nonce_of(self, address: str) -> int:
        return self.shards[self.shard_of(address)]["nonces"].get(address, 0)

    def total_assets(self) -> int:
        total = 0
        for s in self.shards:
            total += sum(s.get("balances", {}).values())
            total += sum(s.get("evm_balances", {}).values())
            total += s.get("fee_pool", 0)
            total += sum(s.get("stakes", {}).values())
            total += sum(x["amount"] for e in s.get("unbonding", {}).values() for x in e)
            total += sum(sum(r.values()) for r in s.get("delegations", {}).values())
            total += sum(x["amount"] for e in s.get("delegation_unbonding", {}).values() for x in e)
            total += sum(s.get("staking_rewards", {}).values())
            total += sum(r["amount"] for r in s["xshard_outbox"].values())
        return total

    def assert_conserved(self) -> None:
        if self.total_supply is not None and self.total_assets() != self.total_supply:
            raise AssertionError("cross-shard supply conservation violated")

    # -- generic coordinated execution ----------------------------------------
    def _merge(self, touched: set[int]) -> dict:
        merged = {}
        for key in self._collections:
            if key == "fee_pool":
                merged[key] = sum(self.shards[i]["fee_pool"] for i in touched)
            elif key in _ACCOUNT_COLLECTIONS or key == "contracts" or key in _EVM_COLLECTIONS \
                    or key == "keys":
                part = {}
                for i in sorted(touched):
                    part.update(self.shards[i][key])
                merged[key] = part
            elif key == "tx_format" or key == "forte_resources" or key == "ecdsa_mode":
                # Every shard carries the marker/predicate; the merged
                # view must never lose it (a missing tx_format would
                # dispatch as v1, a missing forte_resources / ecdsa_mode
                # as flag-off).
                merged[key] = copy.deepcopy(self.shards[0][key])
            elif 0 in touched:
                merged[key] = copy.deepcopy(self.shards[0][key])
        return merged

    def _absorb(self, working: dict, touched: set[int], fee_owner: int) -> None:
        old_fees = {i: self.shards[i]["fee_pool"] for i in touched}
        fee_delta = working["fee_pool"] - sum(old_fees.values())
        for key, value in working.items():
            if key == "fee_pool" or key in _XSHARD_KEYS:
                continue
            if key not in self._collections:
                # A collection created by execution (e.g. stakes): adopt it on
                # every shard so later merges stay complete.
                self._collections.append(key)
                for s in self.shards:
                    s.setdefault(key, self._empty_like(value))
            if key in _ACCOUNT_COLLECTIONS or key == "contracts" or key in _EVM_COLLECTIONS \
                    or key == "keys":
                for i in touched:
                    self.shards[i][key] = {k: v for k, v in value.items()
                                           if self._entry_shard(key, k) == i}
            elif 0 in touched:
                self.shards[0][key] = value
        for i in touched:
            self.shards[i]["fee_pool"] = old_fees[i]
        self.shards[fee_owner]["fee_pool"] += fee_delta

    def _execute(self, tx: dict, touched: set[int], fee_owner: int,
                 *, block_height: int, genesis_hash: str | None) -> None:
        from .core import apply_tx as core_apply_tx
        working = copy.deepcopy(self._merge(touched))
        core_apply_tx(working, tx, block_height=block_height, genesis_hash=genesis_hash)
        self._absorb(working, touched, fee_owner)

    def _touched_shards(self, tx) -> tuple[set[int], int]:
        """(touched shards, fee-owner shard) for the coordinated path."""
        all_shards = set(range(self.shard_count))
        if not isinstance(tx, dict):
            return all_shards, 0
        kind = tx.get("kind")
        sender = tx.get("sender")
        if kind in _GLOBAL_TX_KINDS or not _is_native(sender):
            return all_shards, self.shard_of(sender) if _is_native(sender) else 0
        src = self.shard_of(sender)
        if kind in ("transfer", "agent_transfer", "set_policy", "grant_agent",
                    "revoke_agent", "stake", "unstake", "withdraw_stake"):
            touched = {src}
            if _is_native(tx.get("recipient")):
                touched.add(self.shard_of(tx["recipient"]))
            return touched, src
        if kind == "deploy_contract":
            touched = {src}
            try:
                from .forte_contract import derived_address
                touched.add(self.shard_of(derived_address(sender, tx["nonce"])))
            except Exception:
                return all_shards, src
            return touched, src
        if kind in ("call_contract", "agent_call_contract"):
            touched = {src}
            if _is_native(tx.get("recipient")):
                touched.add(self.shard_of(tx["recipient"]))
            return touched, src
        if kind == "evm_fund":
            touched = {src}
            policy = tx.get("policy")
            evm_addr = policy.get("evm_address") if isinstance(policy, dict) else None
            if isinstance(evm_addr, str) and _EVM_RE.fullmatch(evm_addr.lower()):
                touched.add(_evm_partition_cached(evm_addr.lower(), self.shard_count))
            else:
                return all_shards, src
            return touched, src
        return all_shards, src

    # -- cross-shard receipt protocol ------------------------------------------
    def _debit_cross_shard(self, tx: dict, *, block_height: int,
                           genesis_hash: str | None) -> str:
        """Debit leg: run the signed transfer against the SOURCE shard only.

        core.apply_tx credits the recipient inside the working copy; that
        credit is converted into a committed outbox receipt instead of a
        balance on the wrong shard. The sender's nonce and fee are consumed
        exactly as in unsharded execution.
        """
        from .core import apply_tx as core_apply_tx, Reject
        sender, recipient = tx["sender"], tx["recipient"]
        src, dst = self.shard_of(sender), self.shard_of(recipient)
        if recipient in self.shards[dst].get("contracts", {}):
            raise Reject("native transfer to contract without withdraw entrypoint is disabled")
        working = copy.deepcopy(self.shards[src])
        before = working["balances"].get(recipient, 0)
        core_apply_tx(working, tx, block_height=block_height, genesis_hash=genesis_hash)
        credited = working["balances"].get(recipient, 0) - before
        if credited != tx["amount"]:
            raise ShardFault("debit leg did not isolate the transfer amount")
        if before:
            working["balances"][recipient] = before
        else:
            working["balances"].pop(recipient, None)
        from .crypto import digest
        receipt = {"domain": RECEIPT_DOMAIN, "tx_digest": digest(tx),
                   "sender": sender, "recipient": recipient, "amount": tx["amount"],
                   "nonce": tx["nonce"], "src_shard": src, "dst_shard": dst,
                   "block_height": block_height}
        rid = digest(receipt)
        if rid in working["xshard_outbox"] or rid in working["xshard_consumed"]:
            raise ShardFault("duplicate cross-shard receipt")
        working["xshard_outbox"][rid] = receipt
        self.shards[src] = working
        self.assert_conserved()
        return rid

    def _locate_receipt(self, rid: str):
        for idx, shard in enumerate(self.shards):
            if rid in shard["xshard_consumed"]:
                return idx, shard["xshard_consumed"][rid], True
            if rid in shard["xshard_outbox"]:
                return idx, shard["xshard_outbox"][rid], False
        return None, None, False

    def _verify_receipt(self, rid, receipt) -> tuple[int, int]:
        from .crypto import digest
        if not isinstance(receipt, dict) or receipt.get("domain") != RECEIPT_DOMAIN:
            raise ShardFault("malformed cross-shard receipt")
        if digest(receipt) != rid:
            raise ShardFault("receipt body does not match its id (forgery)")
        src, dst = receipt.get("src_shard"), receipt.get("dst_shard")
        if not _is_native(receipt.get("sender")) or not _is_native(receipt.get("recipient")):
            raise ShardFault("receipt parties malformed")
        if src != self.shard_of(receipt["sender"]) or dst != self.shard_of(receipt["recipient"]):
            raise ShardFault("receipt shard binding mismatch")
        if type(receipt.get("amount")) is not int or not 1 <= receipt["amount"] <= MAX_AMOUNT:
            raise ShardFault("receipt amount malformed")
        return src, dst

    def pending_receipts(self) -> dict:
        out = {}
        for s in self.shards:
            out.update(s["xshard_outbox"])
        return out

    def claim_receipt(self, rid: str, receipt: dict | None = None) -> dict:
        """Credit leg: credit the destination shard against a receipt that is
        recorded, unconsumed, in the source shard's committed outbox.
        Exactly-once: a consumed receipt can never credit again."""
        home, stored, consumed = self._locate_receipt(rid)
        if stored is None:
            raise ShardFault("receipt not found in any shard outbox (forgery or unknown)")
        if consumed:
            raise ShardFault("receipt already consumed (replay rejected)")
        body = stored if receipt is None else receipt
        if body != stored:
            raise ShardFault("presented receipt differs from committed receipt (forgery)")
        src, dst = self._verify_receipt(rid, stored)
        if home != src:
            raise ShardFault("receipt filed under the wrong source shard")
        amount, recipient = stored["amount"], stored["recipient"]
        working_dst = copy.deepcopy(self.shards[dst])
        if working_dst["balances"].get(recipient, 0) > MAX_AMOUNT - amount:
            raise ShardFault("destination balance overflow; receipt left pending for refund")
        working_dst["balances"][recipient] = working_dst["balances"].get(recipient, 0) + amount
        working_src = copy.deepcopy(self.shards[src])
        del working_src["xshard_outbox"][rid]
        working_src["xshard_consumed"][rid] = {"receipt": stored, "outcome": "settled"}
        self.shards[dst] = working_dst
        self.shards[src] = working_src
        self.assert_conserved()
        return stored

    def refund_receipt(self, rid: str) -> dict:
        """Abort path: return an unconsumed receipt's amount to the sender on
        the source shard. The transfer fee and nonce stay consumed (the debit
        leg executed), mirroring a reverted destination leg."""
        home, stored, consumed = self._locate_receipt(rid)
        if stored is None:
            raise ShardFault("receipt not found in any shard outbox (forgery or unknown)")
        if consumed:
            raise ShardFault("receipt already consumed; refund impossible")
        src, _dst = self._verify_receipt(rid, stored)
        if home != src:
            raise ShardFault("receipt filed under the wrong source shard")
        amount, sender = stored["amount"], stored["sender"]
        working = copy.deepcopy(self.shards[src])
        if working["balances"].get(sender, 0) > MAX_AMOUNT - amount:
            raise ShardFault("sender balance overflow on refund")
        working["balances"][sender] = working["balances"].get(sender, 0) + amount
        del working["xshard_outbox"][rid]
        working["xshard_consumed"][rid] = {"receipt": stored, "outcome": "refunded"}
        self.shards[src] = working
        self.assert_conserved()
        return stored

    def settle_pending(self) -> dict:
        """Settle every pending receipt in deterministic (rid-sorted) order.
        Receipts whose credit leg fails stay pending for a later refund."""
        settled, failed = [], []
        for rid in sorted(self.pending_receipts()):
            try:
                self.claim_receipt(rid)
                settled.append(rid)
            except ShardFault:
                failed.append(rid)
        return {"settled": settled, "still_pending": failed}

    # -- public apply API --------------------------------------------------------
    def apply_tx(self, tx: dict, *, block_height: int = 1,
                 genesis_hash: str | None = None) -> str | None:
        """Apply one signed tx. Returns the receipt id for a cross-shard
        transfer's debit leg, else None."""
        if isinstance(tx, dict) and tx.get("kind") in ("transfer", "agent_transfer") \
                and _is_native(tx.get("sender")) and _is_native(tx.get("recipient")) \
                and self.shard_of(tx["sender"]) != self.shard_of(tx["recipient"]):
            return self._debit_cross_shard(tx, block_height=block_height,
                                           genesis_hash=genesis_hash)
        if isinstance(tx, dict) and tx.get("kind") == "evm_raw_transfer":
            touched, owner = self._evm_touched(tx)
            self._execute(tx, touched, owner, block_height=block_height,
                          genesis_hash=genesis_hash)
            return None
        touched, owner = self._touched_shards(tx)
        self._execute(tx, touched, owner, block_height=block_height,
                      genesis_hash=genesis_hash)
        return None

    def _evm_touched(self, tx) -> tuple[set[int], int]:
        try:
            from .evm_signed_lab import recover_eip1559
            from .evm_primitives import parse_data
            from .core import EVM_CONSENSUS_CHAIN_ID
            raw = parse_data(tx["raw"], maximum=131072)
            verified = recover_eip1559(raw, expected_chain_id=EVM_CONSENSUS_CHAIN_ID)
            src = _evm_partition_cached(verified["from"].lower(), self.shard_count)
            touched = {src}
            if verified["to"]:
                touched.add(_evm_partition_cached(verified["to"].lower(), self.shard_count))
            return touched, src
        except Exception:
            return set(range(self.shard_count)), 0

    def apply_block(self, txs: list[dict], *, block_height: int = 1,
                    genesis_hash: str | None = None, settle: bool = True) -> dict:
        """Apply a block's txs in order, then settle cross-shard receipts
        created so far (deterministic order). Mirrors block execution."""
        receipts = []
        for tx in txs:
            rid = self.apply_tx(tx, block_height=block_height, genesis_hash=genesis_hash)
            if rid is not None:
                receipts.append(rid)
        result = {"receipts": receipts, "settled": [], "still_pending": []}
        if settle:
            outcome = self.settle_pending()
            result["settled"] = outcome["settled"]
            result["still_pending"] = outcome["still_pending"]
        # Phase 0 (additive): the block's receipts root -- an auxiliary
        # Merkle commitment over exactly the receipts this block created,
        # with per-receipt inclusion proofs available from
        # fortress.receipt_proofs.  Not consensus-visible; see
        # docs/SHARDING_PHASE0_20261117.md.
        bodies = []
        for rid in receipts:
            _home, stored, consumed = self._locate_receipt(rid)
            bodies.append(stored["receipt"] if consumed else stored)
        from .receipt_proofs import block_commitment
        commitment = block_commitment(bodies)
        result["receipts_root"] = commitment["receipts_root"]
        result["receipt_count"] = commitment["receipt_count"]
        self.assert_conserved()
        return result
