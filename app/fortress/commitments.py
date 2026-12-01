"""Deterministic SHA3-256 Merkle commitments; NOT zero-knowledge proofs."""
from __future__ import annotations
import hashlib
from .crypto import canonical


def _hash(data: bytes) -> bytes:
    return hashlib.sha3_256(data).digest()


def _leaf(value: object) -> bytes:
    return _hash(b"FORTRESS-MERKLE/LEAF/V1\0" + canonical(value))


def _parent(left: bytes, right: bytes) -> bytes:
    return _hash(b"FORTRESS-MERKLE/NODE/V1\0" + left + right)


_LEAF_CACHE: dict = {}
_LEAF_CACHE_MAX = 1 << 18
_SCALARS = (int, str, bool, type(None))


def cached_leaf(record: dict, key: tuple | None = None) -> bytes:
    """_leaf(record) memoised for flat dicts of scalars (pure, performance-only).

    `key` must be an injective description of `record` (caller-built fast key).
    """
    if key is not None:
        hit = _LEAF_CACHE.get(key)
        if hit is None:
            hit = _leaf(record)
            if len(_LEAF_CACHE) >= _LEAF_CACHE_MAX:
                _LEAF_CACHE.clear()
            _LEAF_CACHE[key] = hit
        return hit
    try:
        if all(type(v) in _SCALARS for v in record.values()):
            key = tuple(sorted((k, type(v).__name__, v) for k, v in record.items()))
            hit = _LEAF_CACHE.get(key)
            if hit is None:
                hit = _leaf(record)
                if len(_LEAF_CACHE) >= _LEAF_CACHE_MAX:
                    _LEAF_CACHE.clear()
                _LEAF_CACHE[key] = hit
            return hit
    except TypeError:
        pass
    return _leaf(record)


def merkle_root_from_leaves(level: list) -> str:
    if not level:
        return _hash(b"FORTRESS-MERKLE/EMPTY/V1\0").hex()
    level = list(level)
    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])
        level = [_parent(level[i], level[i + 1]) for i in range(0, len(level), 2)]
    return level[0].hex()


def merkle_root(items: list) -> str:
    if not isinstance(items, list) or len(items) > 100_000:
        raise ValueError("invalid Merkle inputs")
    if not items:
        return _hash(b"FORTRESS-MERKLE/EMPTY/V1\0").hex()
    level = [_leaf(item) for item in items]
    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])
        level = [_parent(level[i], level[i + 1]) for i in range(0, len(level), 2)]
    return level[0].hex()


def inclusion_proof(items: list, index: int) -> dict:
    if not isinstance(index, int) or not 0 <= index < len(items):
        raise ValueError("Merkle index invalid")
    if len(items) > 100_000:
        raise ValueError("Merkle list too long")
    level = [_leaf(item) for item in items]
    path = []
    current = index
    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])
        path.append(level[current ^ 1].hex())
        level = [_parent(level[i], level[i + 1]) for i in range(0, len(level), 2)]
        current //= 2
    return {"index": index, "size": len(items), "siblings": path}


def verify_inclusion(item: object, proof: dict, expected_root: str) -> bool:
    try:
        if set(proof) != {"index", "size", "siblings"}:
            return False
        index, size, siblings = proof["index"], proof["size"], proof["siblings"]
        if type(index) is not int or type(size) is not int or not 0 <= index < size <= 100_000:
            return False
        if not isinstance(siblings, list) or len(siblings) > 20 or len(expected_root) != 64:
            return False
        h, cursor, width = _leaf(item), index, size
        for sibling_hex in siblings:
            if width <= 1 or not isinstance(sibling_hex, str) or len(sibling_hex) != 64:
                return False
            sibling = bytes.fromhex(sibling_hex)
            # Duplicated last item must be its own hash, not an attacker-supplied sibling.
            if cursor % 2 == 0 and cursor + 1 >= width and sibling != h:
                return False
            h = _parent(h, sibling) if cursor % 2 == 0 else _parent(sibling, h)
            cursor //= 2
            width = (width + 1) // 2
        return width == 1 and h.hex() == expected_root
    except (ValueError, TypeError, KeyError):
        return False
