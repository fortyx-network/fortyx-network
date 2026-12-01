"""Merkle inclusion proofs for cross-shard receipts (Sharding Phase 0).

Phase 0 context (see docs/SHARDING_PHASE0_20261117.md): every validator
still holds every shard, so today a cross-shard receipt is authenticated
by its presence in the source shard's committed outbox (see
:mod:`fortress.sharding`).  That trust model cannot survive shard
lightening.  This module adds the replacement authentication primitive:
a per-block **receipts root** -- a Merkle commitment over exactly the
cross-shard receipts a block produced -- plus inclusion proofs that a
verifier holding ONLY ``(receipts_root, receipt, proof)`` can check,
light-client style.  No full state, no other receipts, no shard data.

Construction (byte-exact; the Rust-port spec in
docs/SHARDING_PHASE0_20261117.md section 5 restates it normatively):

* A receipt is the canonical dict of :data:`fortress.sharding.RECEIPT_DOMAIN`
  (``{"domain", "tx_digest", "sender", "recipient", "amount", "nonce",
  "src_shard", "dst_shard", "block_height"}``).  Its id is
  ``receipt_id(r) = crypto.digest(r)`` (SHA3-256 of the canonical JSON).
* A block's receipt list is the block's receipts sorted by receipt id
  ascending (hex string order).  The order is a pure function of the set,
  so any two implementations that agree on the set agree on the tree.
* The tree is :func:`fortress.commitments.merkle_root` over the receipt
  bodies in that order (leaf = SHA3-256 of
  ``b"FORTRESS-MERKLE/LEAF/V1\\0" + canonical(receipt)``; the receipt's own
  ``domain`` field separates these leaves from every other Merkle use in
  the codebase).
* ``receipts_root = digest({"domain": RECEIPTS_ROOT_DOMAIN,
  "count": n, "tree_root": <merkle root hex>})`` -- the wrapper binds the
  leaf count and the protocol domain into the committed value.

CONSENSUS BOUNDARY: the receipts root is an AUXILIARY commitment.  It is
carried in execution-result metadata (``info["receipts_root"]``) and may
be stored alongside a chain (e.g. the sharded store's auxiliary table);
it is NOT part of any block header, block hash or state root, and no
consensus rule reads it.  Wiring it into the block header is a future
consensus change that needs explicit owner approval (see the doc).
"""
from __future__ import annotations

from .commitments import inclusion_proof, merkle_root, verify_inclusion
from .crypto import digest
from .sharding import RECEIPT_DOMAIN

RECEIPTS_ROOT_DOMAIN = "FORTYX/BLOCK-RECEIPTS-ROOT/V1"

_RECEIPT_FIELDS = {"domain", "tx_digest", "sender", "recipient", "amount",
                   "nonce", "src_shard", "dst_shard", "block_height"}
_HEX64 = 64


def receipt_id(receipt: dict) -> str:
    """The receipt's id: SHA3-256 digest of its canonical encoding."""
    return digest(receipt)


def _check_receipt(receipt) -> None:
    if not isinstance(receipt, dict) or set(receipt) != _RECEIPT_FIELDS:
        raise ValueError("malformed cross-shard receipt (field set)")
    if receipt["domain"] != RECEIPT_DOMAIN:
        raise ValueError("malformed cross-shard receipt (domain)")


def order_receipts(receipts: list[dict]) -> list[dict]:
    """Validate and canonically order a block's receipts (by receipt id).

    Raises ValueError on a malformed receipt or a duplicate receipt id
    (the same receipt twice in one block is a protocol fault, never a
    valid commitment input).
    """
    if not isinstance(receipts, list):
        raise ValueError("receipts must be a list")
    seen: set[str] = set()
    keyed: list[tuple[str, dict]] = []
    for receipt in receipts:
        _check_receipt(receipt)
        rid = receipt_id(receipt)
        if rid in seen:
            raise ValueError("duplicate receipt in block commitment")
        seen.add(rid)
        keyed.append((rid, receipt))
    keyed.sort(key=lambda pair: pair[0])
    return [receipt for _rid, receipt in keyed]


def _root_from_tree(tree_root: str, count: int) -> str:
    return digest({"domain": RECEIPTS_ROOT_DOMAIN, "count": count,
                   "tree_root": tree_root})


def receipts_root(receipts: list[dict]) -> str:
    """The per-block receipts root over the given receipts (any order)."""
    ordered = order_receipts(receipts)
    return _root_from_tree(merkle_root(ordered), len(ordered))


def prove_receipt(receipts: list[dict], receipt: dict) -> dict:
    """Inclusion proof for `receipt` in the block's receipt list.

    The proof carries everything a light verifier needs besides the root
    and the receipt itself: ``receipt_id``, the leaf ``index``/``size``,
    the Merkle ``siblings`` path, and the inner ``tree_root`` (the outer
    receipts root is the domain wrapper over it and ``size``).
    """
    ordered = order_receipts(receipts)
    rid = receipt_id(receipt)
    index = next((i for i, r in enumerate(ordered) if receipt_id(r) == rid),
                 None)
    if index is None:
        raise ValueError("receipt is not in the block's receipt list")
    proof = inclusion_proof(ordered, index)
    return {"receipt_id": rid, "tree_root": merkle_root(ordered), **proof}


def verify_receipt(root: str, receipt: dict, proof: dict) -> bool:
    """Light-client verification: ONLY (root, receipt, proof) are used.

    Returns False (never raises) on any malformed input, a receipt whose
    digest does not match the proof's bound id, a proof whose inner tree
    root does not fold into the given receipts root, or a Merkle path
    that does not verify.
    """
    try:
        if not isinstance(root, str) or len(root) != _HEX64:
            return False
        if not isinstance(proof, dict) or set(proof) != {
                "receipt_id", "tree_root", "index", "size", "siblings"}:
            return False
        _check_receipt(receipt)
        if receipt_id(receipt) != proof["receipt_id"]:
            return False
        tree_root = proof["tree_root"]
        if not isinstance(tree_root, str) or len(tree_root) != _HEX64:
            return False
        size = proof["size"]
        if type(size) is not int or size < 1:
            return False
        # The outer root binds (domain, count, tree root); the count is
        # the proof's leaf count, so a proof cannot be transplanted into
        # a block with a different number of receipts.
        if _root_from_tree(tree_root, size) != root:
            return False
        inner = {"index": proof["index"], "size": size,
                 "siblings": proof["siblings"]}
        return verify_inclusion(receipt, inner, tree_root)
    except (ValueError, TypeError, KeyError):
        return False


def block_commitment(receipts: list[dict]) -> dict:
    """Full per-block commitment bundle: root, count, ids and all proofs.

    This is the object an execution path attaches to its result metadata
    and a future light client / shard committee consumes.
    """
    ordered = order_receipts(receipts)
    tree_root = merkle_root(ordered)
    proofs = {}
    for i, receipt in enumerate(ordered):
        rid = receipt_id(receipt)
        proofs[rid] = {"receipt_id": rid, "tree_root": tree_root,
                       **inclusion_proof(ordered, i)}
    return {"receipts_root": _root_from_tree(tree_root, len(ordered)),
            "receipt_count": len(ordered),
            "receipt_ids": [receipt_id(r) for r in ordered],
            "proofs": proofs}
