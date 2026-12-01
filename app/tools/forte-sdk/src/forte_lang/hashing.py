"""FORTE canonical hashing (byte-for-byte compatible with FORTYX crypto.canonical/digest).

This standalone language SDK intentionally does not require network/wallet cryptography.
"""
import hashlib
import json


def canonical(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True, allow_nan=False).encode("utf-8")


def digest(value: object) -> str:
    return hashlib.sha3_256(canonical(value)).hexdigest()
