"""Public faucet and real-asset policy (research boundary).

This module does not enable a public mainnet faucet or real-asset handling.
It records the requirements and fail-closed checks that must be satisfied
before any wider exposure. Real assets remain forbidden until independent audit.
"""
from __future__ import annotations

from typing import Any


class RealAssetForbidden(Exception):
    """Raised if code attempts to treat research balances as real assets."""


def assert_devnet_only(config: dict | None = None) -> None:
    """Fail closed if a caller tries to enable real-asset or mainnet mode."""
    cfg = config or {}
    if cfg.get("mainnet") or cfg.get("real_assets") or cfg.get("production"):
        raise RealAssetForbidden(
            "real assets and mainnet are forbidden until independent audit and production_check GO"
        )
    if cfg.get("public_faucet") and not cfg.get("devnet_only", True):
        raise RealAssetForbidden("public faucet requires explicit devnet_only and audit")


def public_faucet_requirements() -> dict[str, Any]:
    """Checklist for a future public faucet. None of these are satisfied for mainnet."""
    return {
        "current_status": "devnet_research_only",
        "existing_guards": [
            "SQLite one-address claim",
            "per-IP daily limit and cooldown",
            "fail-closed on uncertain commit",
            "loopback / opt-in local services only",
        ],
        "required_before_public": [
            "independent security audit",
            "CAPTCHA or equivalent anti-Sybil",
            "proper rate-limiting infrastructure (not single SQLite)",
            "key recovery story for non-extractable browser wallets",
            "monitoring and abuse response runbook",
            "legal / compliance review for any real-value distribution",
        ],
        "real_assets": "FORBIDDEN until audit + production_check GO",
        "production_check": "NO-GO",
    }


def research_claim_policy(address: str, ip: str, *, devnet_only: bool = True) -> dict[str, Any]:
    """Return the policy decision for a research claim. Always devnet-scoped."""
    assert_devnet_only({"devnet_only": devnet_only, "public_faucet": True})
    return {
        "allowed": True,
        "scope": "devnet_research",
        "address": address,
        "ip": ip,
        "real_assets": False,
        "note": "Use existing fyx_gateway.FaucetQuota for the actual reservation. This policy does not move real value.",
    }


if __name__ == "__main__":
    import json
    print(json.dumps(public_faucet_requirements(), indent=2))
