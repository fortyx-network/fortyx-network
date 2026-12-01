"""Functional bridge WITHIN the FORTYX research devnet (v1.4 item 5).

RESEARCH DEVNET ONLY -- NO REAL ASSETS.  This module moves value between
the two ledgers that already exist inside one FORTYX devnet state: the
native FYX ledger and the EVM sub-ledger (chain 913702 model).  It is NOT
connected to any external chain, NOT a light client, and NOT production
bridge infrastructure.  The pre-existing external observer
(``external_bridge_watch``) remains observe-only and is unchanged.

Flow (all steps are ordinary signed transactions replayed by consensus, so
the bridge state is part of the chain state and its state root):

  bridge_lock    owner escrows native FYX into the bridge escrow and records
                 a lock {owner, dest_evm, amount, status: locked}.
  bridge_mint    a relayer submits the lock plus a threshold attestation
                 (signatures of >= quorum of the validator registry over the
                 lock record); the destination EVM address is credited the
                 wrapped amount; status: minted.
  bridge_burn    the lock owner burns the wrapped amount from the SAME EVM
                 address; status: burned.
  bridge_release a relayer submits a threshold attestation over the burn;
                 escrow is released back to the owner's native balance;
                 status: released.

Status transitions are one-way, so replaying a mint/release attestation is
rejected by the status check.  Attestations bind (genesis, action, lock id,
amount, owner, destination), so an attestation for one lock/action cannot
be replayed for another.  Below-threshold attestation sets are rejected.

Supply accounting: escrowed native coins stay in supply via
``bridge_escrow``; minted wrapped coins are backed by that escrow and are
tracked in ``bridge_wrapped`` so core.commit's conservation check counts
escrow MINUS wrapped (the wrapped balance in evm_balances is the claim,
the escrow is the backing; counting both would double-count).
"""
from __future__ import annotations
import copy
from .crypto import canonical, digest, sign, verify
from .core import Reject, MAX_AMOUNT, MIN_FEE, min_quorum

DOMAIN_BRIDGE = b"FORTRESS/BRIDGE-ATTEST/V1\0"
ACTIONS = ("mint", "release")


def lock_id_for(genesis_hash: str | None, sender: str, nonce: int) -> str:
    """Deterministic lock id bound to the lock transaction's sender+nonce."""
    return digest({"bridge": "lock-v1", "genesis": genesis_hash,
                   "sender": sender, "nonce": nonce})


def attestation_message(genesis_hash: str | None, action: str, lock: dict) -> bytes:
    if action not in ACTIONS:
        raise Reject("unknown bridge attestation action")
    return DOMAIN_BRIDGE + canonical({
        "genesis": genesis_hash, "action": action, "lock_id": lock["id"],
        "amount": lock["amount"], "owner": lock["owner"], "dest_evm": lock["dest_evm"]})


def attest(wallet: dict, genesis_hash: str | None, action: str, lock: dict) -> dict:
    """Validator-side helper: sign a bridge attestation for a lock record."""
    return {"algorithm": wallet["algorithm"], "public_key": wallet["public_key"],
            "signature": sign(wallet["algorithm"], wallet["private_key"],
                              attestation_message(genesis_hash, action, lock))}


def _check_attestations(state: dict, genesis_hash: str | None, action: str,
                        lock: dict, attestations) -> None:
    members = {(v["algorithm"], v["public_key"]) for v in state["registry"].values()}
    if type(attestations) is not list or not attestations or len(attestations) > len(members):
        raise Reject("bad bridge attestation list")
    message = attestation_message(genesis_hash, action, lock)
    seen = set()
    for record in attestations:
        if type(record) is not dict or set(record) != {"algorithm", "public_key", "signature"}:
            raise Reject("malformed bridge attestation")
        member = (record["algorithm"], record["public_key"])
        if member not in members or member in seen:
            raise Reject("duplicate or unauthorized bridge attestation")
        if not verify(member[0], member[1], message, record["signature"]):
            raise Reject("invalid bridge attestation signature")
        seen.add(member)
    if len(seen) < min_quorum(len(members)):
        raise Reject("bridge attestation threshold not reached")


def apply_bridge(state: dict, tx: dict, *, block_height: int, genesis_hash: str | None) -> None:
    """Apply a bridge transaction atomically after core auth/nonce checks.

    Follows the delegated_staking pattern: mutate a draft, then swap, so a
    rejection leaves the input state untouched.  Requires an FYX genesis
    (the validator registry is the attestation authority).
    """
    if "registry" not in state or not state["registry"]:
        raise Reject("bridge requires a fresh FYX genesis (validator registry)")
    if tx["recipient"] != tx["sender"] or type(tx["policy"]) is not dict:
        raise Reject("bridge transactions require signed self-recipient and policy object")
    sender = tx["sender"]
    kind = tx["kind"]
    amount = tx["amount"]
    if type(amount) is not int or not 0 <= amount <= MAX_AMOUNT:
        raise Reject("invalid bridge amount")
    balance = state["balances"].get(sender, 0)
    if balance < MIN_FEE or state["fee_pool"] >= MAX_AMOUNT:
        raise Reject("insufficient bridge fee balance")
    draft = copy.deepcopy(state)
    locks = draft.setdefault("bridge_locks", {})
    p = tx["policy"]

    def get_lock() -> dict:
        if set(p) not in ({"lock_id"}, {"lock_id", "attestations"}):
            raise Reject("invalid bridge policy")
        lock = locks.get(p.get("lock_id"))
        if lock is None:
            raise Reject("unknown bridge lock")
        return lock

    if kind == "bridge_lock":
        if set(p) != {"dest_evm"}:
            raise Reject("bridge_lock requires exactly a dest_evm policy")
        from .evm_primitives import validate_address
        dest = p["dest_evm"]
        if not validate_address(dest) or dest.lower() == "0x" + "00" * 20:
            raise Reject("invalid bridge destination EVM address")
        dest = dest.lower()
        if amount <= 0 or balance < amount + MIN_FEE:
            raise Reject("invalid lock amount or insufficient balance")
        lock_id = lock_id_for(genesis_hash, sender, tx["nonce"])
        if lock_id in locks:
            raise Reject("bridge lock id collision")
        locks[lock_id] = {"id": lock_id, "owner": sender, "dest_evm": dest,
                          "amount": amount, "status": "locked", "height": block_height}
        draft["balances"][sender] = balance - amount - MIN_FEE
        draft["bridge_escrow"] = draft.get("bridge_escrow", 0) + amount
    elif kind == "bridge_mint":
        lock = get_lock()
        if set(p) != {"lock_id", "attestations"}:
            raise Reject("bridge_mint requires lock_id and attestations")
        if lock["status"] != "locked":
            raise Reject("bridge lock is not in locked status (replay or wrong order)")
        if amount != lock["amount"]:
            raise Reject("bridge mint amount must equal the locked amount")
        _check_attestations(draft, genesis_hash, "mint", lock, p["attestations"])
        dest = lock["dest_evm"]
        if draft["evm_balances"].get(dest, 0) > MAX_AMOUNT - amount:
            raise Reject("wrapped balance overflow")
        draft["evm_balances"][dest] = draft["evm_balances"].get(dest, 0) + amount
        draft["bridge_wrapped"] = draft.get("bridge_wrapped", 0) + amount
        lock["status"] = "minted"
        draft["balances"][sender] = balance - MIN_FEE
    elif kind == "bridge_burn":
        lock = get_lock()
        if set(p) != {"lock_id"}:
            raise Reject("bridge_burn requires exactly a lock_id policy")
        if sender != lock["owner"]:
            raise Reject("only the lock owner may burn its wrapped balance")
        if lock["status"] != "minted":
            raise Reject("bridge lock is not in minted status (replay or wrong order)")
        if amount != lock["amount"]:
            raise Reject("bridge burn amount must equal the locked amount")
        dest = lock["dest_evm"]
        if draft["evm_balances"].get(dest, 0) < amount:
            raise Reject("insufficient wrapped balance to burn")
        draft["evm_balances"][dest] -= amount
        draft["bridge_wrapped"] = draft.get("bridge_wrapped", 0) - amount
        lock["status"] = "burned"
        draft["balances"][sender] = balance - MIN_FEE
    elif kind == "bridge_release":
        lock = get_lock()
        if set(p) != {"lock_id", "attestations"}:
            raise Reject("bridge_release requires lock_id and attestations")
        if lock["status"] != "burned":
            raise Reject("bridge lock is not in burned status (replay or wrong order)")
        if amount != lock["amount"]:
            raise Reject("bridge release amount must equal the locked amount")
        _check_attestations(draft, genesis_hash, "release", lock, p["attestations"])
        owner = lock["owner"]
        if draft["balances"].get(owner, 0) > MAX_AMOUNT - amount:
            raise Reject("release balance overflow")
        if draft.get("bridge_escrow", 0) < amount:
            raise Reject("bridge escrow underflow")
        draft["bridge_escrow"] = draft.get("bridge_escrow", 0) - amount
        draft["balances"][owner] = draft["balances"].get(owner, 0) + amount
        lock["status"] = "released"
        draft["balances"][sender] = balance - MIN_FEE
    else:
        raise Reject("unknown bridge operation")
    draft["fee_pool"] += MIN_FEE
    if draft["fee_pool"] > MAX_AMOUNT:
        raise Reject("bridge fee pool overflow")
    draft["nonces"][sender] = tx["nonce"]
    state.clear()
    state.update(draft)
