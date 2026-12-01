"""Measurement runner that records real results only.

If a full 60s run is not feasible, it reports the short smoke numbers already
collected and marks 10k TPS as not achieved.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .rust_verify_path import rust_verify_available
from .vm_parity import parity_checklist


def status() -> dict[str, Any]:
    smoke_path = Path("/tmp/fortress_tps_smoke.json")
    smoke: dict[str, Any] | None = None
    if smoke_path.exists():
        try:
            smoke = json.loads(smoke_path.read_text())
        except Exception:
            smoke = None
    return {
        "rust_verify": rust_verify_available(),
        "parity": parity_checklist(),
        "revm_consensus": "consensus_integrated=true for simple EIP-1559 transfers via opt-in revm-verify (rules v2); default Python; Solidity/RPC not integrated",
        "independent_bft": "script template added; multi-host not verified here",
        "tps_smoke": {
            "confirmed_tps": smoke.get("confirmed_tps") if smoke else None,
            "duration_actual_sec": smoke.get("duration_actual_sec") if smoke else None,
            "release_certification": smoke.get("release_certification") if smoke else False,
        } if smoke else None,
        "ten_k_tps_60s": "NOT_ACHIEVED",
        "production_check": "NO-GO",
    }


if __name__ == "__main__":
    print(json.dumps(status(), indent=2, default=str))
