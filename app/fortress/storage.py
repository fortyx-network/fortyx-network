"""Atomic local JSON persistence with fsync. Not a production database or secure keystore."""
from __future__ import annotations
import json
import os
import tempfile
from pathlib import Path
from .crypto import canonical


def save(path: Path, obj: object, *, secret: bool = False) -> None:
    save_bytes(path, canonical(obj), secret=secret)


class ChainEncoder:
    """Byte-identical incremental canonical(chain) for append-only block lists.

    canonical() sorts keys, so a chain dict serialises as
    {"blocks":[b0,...,bn],<other keys sorted>}. Encoded blocks are cached and
    reused while the block prefix is the same objects (append-only commits).
    Any other change (sync replacement, different keys) falls back to a full
    re-encode. Output is always exactly canonical(chain) (perf 2026-11-17).
    """
    def __init__(self):
        self._refs: list = []
        self._enc: list = []

    def encode(self, chain: dict) -> bytes:
        blocks = chain.get('blocks')
        if type(chain) is not dict or type(blocks) is not list or any(type(k) is not str for k in chain):
            return canonical(chain)
        n = len(self._refs)
        if n > len(blocks) or any(self._refs[i] is not blocks[i] for i in range(max(0, n - 2), n)) \
                or (n and self._refs[0] is not blocks[0]):
            self._refs, self._enc = [], []
            n = 0
        for b in blocks[n:]:
            self._refs.append(b); self._enc.append(canonical(b))
        rest = {k: v for k, v in chain.items() if k != 'blocks'}
        tail = canonical(rest)  # '{...}' sorted, without blocks
        head = b'{"blocks":[' + b','.join(self._enc) + b']'
        if tail == b'{}':
            out = head + b'}'
        elif min(rest) < 'blocks':
            return canonical(chain)  # a key sorts before "blocks": keep simple path
        else:
            out = head + b',' + tail[1:]
        return out


def save_bytes(path: Path, data: bytes, *, secret: bool = False) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    # Fresh O_EXCL temporary file avoids predictable .tmp symlink attacks.
    fd, name = tempfile.mkstemp(prefix=".fortress-write-", dir=str(path.parent))
    try:
        if hasattr(os, "fchmod"):
            os.fchmod(fd, 0o600 if secret else 0o644)
        else:  # Windows provides limited chmod semantics; ACLs still need review.
            os.chmod(name, 0o600 if secret else 0o644)
        with os.fdopen(fd, "wb") as out:
            out.write(data)
            out.flush()
            os.fsync(out.fileno())
        os.replace(name, path)
        # Directory fsync reduces loss of rename metadata after sudden power loss.
        if hasattr(os, "O_DIRECTORY"):
            dfd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(dfd)
            finally:
                os.close(dfd)
    finally:
        if os.path.exists(name):
            os.unlink(name)


def load(path: Path) -> dict:
    """No ambiguous duplicate keys or nonfinite/fractional consensus numbers."""
    def distinct(pairs):
        obj = {}
        for key, value in pairs:
            if key in obj:
                raise ValueError("duplicate JSON key in persisted data")
            obj[key] = value
        return obj

    def reject_number(value):
        raise ValueError("non-integer JSON number in persisted data")

    with Path(path).open("r", encoding="utf-8") as fp:
        try:
            return json.load(fp, object_pairs_hook=distinct,
                             parse_float=reject_number, parse_constant=reject_number)
        except RecursionError as exc:
            # Pathologically nested persisted JSON must surface as a clean
            # ValueError, not an interpreter-level RecursionError
            # (parser hardening 2026-11-17, Task F #3).
            raise ValueError("JSON nesting too deep in persisted data") from exc
