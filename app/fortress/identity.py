"""Signature-algorithm selection policy for NEW identities and devnets.

Changed 2026-11-17 (v1.4 core upgrades, item 1): the default for new
node/wallet/devnet initialization is ML-DSA-65 (post-quantum) whenever a PQ
engine is available at runtime.  Ed25519 (``ed25519-demo``) remains available
ONLY as an explicit dev opt-in -- an explicit function/CLI argument, or the
environment selection below -- and is always labelled DEMO in status output.

If no PQ engine is available and no explicit algorithm was chosen, callers
must fail clearly (PQUnavailableError).  Silently downgrading new identities
to a classical signature would misrepresent the network's security
properties, so there is deliberately no silent fallback.

Existing identities of any supported algorithm keep working unchanged: this
module governs only the DEFAULT for new initialization.  Wire formats,
address derivation and verification are untouched.
"""
from __future__ import annotations
import os
from .crypto import DEMO, PQC, SLH, SUPPORTED, new_wallet

ALGORITHM_ENV = "FORTRESS_SIGNATURE_ALGORITHM"
DEMO_OPT_IN_ENV = "FORTRESS_ALLOW_ED25519_DEMO"


class PQUnavailableError(RuntimeError):
    """No in-memory PQ engine is available; refusing a silent downgrade."""


_PQ_PROBE: bool | None = None


def pq_available() -> bool:
    """Ground-truth probe: can this runtime create an ML-DSA-65 wallet?

    A trial key generation through the public crypto API is the only check
    that covers every engine (OpenSSL EVP bridge, library engines) without
    depending on any engine's internal availability helpers.  The result is
    cached per process; key generation is not part of any hot path.
    """
    global _PQ_PROBE
    if _PQ_PROBE is None:
        try:
            new_wallet(PQC)
            _PQ_PROBE = True
        except Exception:
            _PQ_PROBE = False
    return _PQ_PROBE


def reset_probe_cache() -> None:
    """Test/operator helper: forget the cached PQ availability probe."""
    global _PQ_PROBE
    _PQ_PROBE = None


def algorithm_label(algorithm: str) -> str:
    """Human-facing label; DEMO is always visibly marked as not post-quantum."""
    if algorithm == PQC:
        return "ML-DSA-65 (post-quantum; default for new networks)"
    if algorithm == SLH:
        return "SLH-DSA-SHA2-128s (post-quantum; experimental backup)"
    if algorithm == DEMO:
        return "ed25519-demo (DEMO ONLY -- NOT post-quantum; explicit dev opt-in)"
    return str(algorithm)


def resolve_algorithm(explicit: str | None = None) -> str:
    """Resolve the signature algorithm for a NEW identity/devnet.

    Precedence: explicit argument (an explicit ``ed25519-demo`` argument IS
    the documented dev opt-in) > ``FORTRESS_SIGNATURE_ALGORITHM`` env (the
    demo algorithm additionally requires ``FORTRESS_ALLOW_ED25519_DEMO=1``)
    > ML-DSA-65 if a PQ engine is available > PQUnavailableError.
    """
    if explicit is not None:
        if explicit not in SUPPORTED:
            raise ValueError(f"unsupported signature algorithm: {explicit!r}")
        return explicit
    env = os.environ.get(ALGORITHM_ENV)
    if env:
        if env not in SUPPORTED:
            raise ValueError(f"unsupported {ALGORITHM_ENV}: {env!r}")
        if env == DEMO and os.environ.get(DEMO_OPT_IN_ENV) != "1":
            raise PQUnavailableError(
                f"{ALGORITHM_ENV}=ed25519-demo is a classical DEMO signature; "
                f"set {DEMO_OPT_IN_ENV}=1 to opt in explicitly, or pass the "
                "algorithm explicitly to the init call")
        return env
    if pq_available():
        return PQC
    raise PQUnavailableError(
        "no post-quantum signature engine is available in this runtime "
        "(ML-DSA-65 key generation failed); refusing to silently downgrade "
        "new identities to ed25519-demo. Install an ML-DSA-65 engine "
        "(OpenSSL >= 3.5 libcrypto or the pqcrypto library engine), or "
        "explicitly opt in to the demo algorithm")
