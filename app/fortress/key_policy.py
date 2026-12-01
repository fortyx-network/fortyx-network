"""Validator key policy enforced at node startup.

Security hardening 2026-11-17 (Task F, item 5).

Rules enforced by :func:`enforce_validator_key_policy` before a node is
allowed to serve (called from ``fortress.network.serve``):

1. **Permissions** — on POSIX, the validator key file must not be readable
   or writable by group/other (mode & 0o077 must be 0; files written by
   ``fortress.storage.save(..., secret=True)`` are already 0600). Violation
   is always fatal: it is fixable by the operator and never legitimate.
   On Windows the check is skipped (ACL semantics differ; documented).
2. **Encryption at rest** — the key file must be a vault-encrypted wallet
   (``fortress.vault.lock`` format, i.e. it contains a ``vault`` object and
   no plaintext ``private_key``). Enforcement is tiered by exposure,
   mirroring the tiering ``serve()`` already applies to binds (non-loopback
   binds already require mTLS + BFT-lab):

   - **Network-exposed serving** (bind host is not 127.0.0.1 — the node is
     part of a multi-host deployment): plaintext keys are REFUSED. The
     only escape hatch is the explicit dev-only override
     ``FORTYX_ALLOW_PLAINTEXT_KEYS=1``.
   - **Loopback lab serving** (127.0.0.1 only): plaintext keys start with a
     loud stderr warning and a ``key_policy_override`` security event —
     never silently. Local file disclosure risk in this tier is carried by
     rule 1 (0600 permissions, enforced unconditionally).

   Rationale for the tiering: an unconditional refusal broke every
   multi-process lab harness in the repository (they all initialise
   plaintext lab keys and serve on loopback), while the genuinely
   dangerous configuration — a signing key on a network-facing node — is
   exactly the non-loopback tier. Operators should still prefer
   ``init --encrypt-keys`` everywhere.

In-process ``Node`` construction is not gated; only the serving startup
path is, so library use of ``Node`` is unaffected.
"""
from __future__ import annotations

import os
import stat
import sys
from pathlib import Path

from . import security_log
from .storage import load

OVERRIDE_ENV = "FORTYX_ALLOW_PLAINTEXT_KEYS"


class KeyPolicyError(RuntimeError):
    """Raised when a validator key file violates the startup key policy."""


def key_file_status(path: Path) -> dict:
    """Inspect a validator key file without loading any secret material."""
    path = Path(path)
    result: dict = {"path": str(path), "exists": path.is_file(),
                    "encrypted": False, "mode": None, "mode_ok": True}
    if not path.is_file():
        return result
    if os.name == "posix":
        mode = stat.S_IMODE(path.stat().st_mode)
        result["mode"] = oct(mode)
        result["mode_ok"] = (mode & 0o077) == 0
    data = load(path)
    result["encrypted"] = "vault" in data and "private_key" not in data
    return result


def _warn_plaintext(path: Path, why: str) -> None:
    print("=" * 72, file=sys.stderr)
    print(f"WARNING: starting with a PLAINTEXT validator key ({why}).",
          file=sys.stderr)
    print("For any shared, long-lived or network-exposed deployment, "
          "re-initialise with encrypted keys (init --encrypt-keys).",
          file=sys.stderr)
    print("=" * 72, file=sys.stderr)
    security_log.record("key_policy_override", reason=why, path=str(path))


def enforce_validator_key_policy(node_dir: Path, *,
                                 key_name: str = "validator.json",
                                 exposed: bool = False) -> dict:
    """Enforce the policy for ``<node_dir>/<key_name>``; raise on violation.

    ``exposed`` must be True when the node will bind beyond loopback.
    """
    path = Path(node_dir) / key_name
    status = key_file_status(path)
    if not status["exists"]:
        raise KeyPolicyError(f"validator key file missing: {path}")
    if not status["mode_ok"]:
        security_log.record("key_policy_refused", reason="permissions",
                            path=str(path))
        raise KeyPolicyError(
            f"validator key file {path} has mode {status['mode']}; "
            "group/other access must be removed (chmod 600)")
    if not status["encrypted"]:
        if os.environ.get(OVERRIDE_ENV) == "1":
            _warn_plaintext(path, f"{OVERRIDE_ENV}=1 dev override")
            status["override"] = True
            return status
        if not exposed:
            _warn_plaintext(path, "loopback lab serving")
            status["override"] = True
            return status
        security_log.record("key_policy_refused", reason="plaintext",
                            path=str(path))
        raise KeyPolicyError(
            f"validator key {path} is not encrypted at rest and the node "
            f"is network-exposed; refusing to start. Re-initialise with "
            f"encrypted keys (init --encrypt-keys) or set "
            f"{OVERRIDE_ENV}=1 for local development only.")
    status["override"] = False
    return status
