"""Opt-in differential verification for simple native transfers.

Default is off. When FORTRESS_TRANSFER_VERIFY=rust is set, a registered
backend must confirm the post-state or the transaction is rejected.

Currently the only safe backend is a pure-Python re-execution check
(research). A real Rust transfer VM is not yet consensus-wired.
"""
from __future__ import annotations

import os
from typing import Any, Callable

_backend: Callable[[dict, dict], bool] | None = None


def register_backend(fn: Callable[[dict, dict], bool]) -> None:
    global _backend
    _backend = fn


def is_enabled() -> bool:
    return os.environ.get("FORTRESS_TRANSFER_VERIFY", "").lower() == "rust"


def verify_or_reject(state_before: dict, tx: dict) -> None:
    """If the opt-in flag is set, require a backend to return True.

    Raises Reject on mismatch or missing backend (fail closed).
    """
    if not is_enabled():
        return
    from .core import Reject
    if _backend is None:
        raise Reject("transfer verify enabled but no Rust backend registered")
    if not _backend(state_before, tx):
        raise Reject("transfer verify mismatch (Rust vs Python)")
