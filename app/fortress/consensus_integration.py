"""Research-level consensus integration switches for Rust VM / revm.

These flags do not make the network production-ready.
- FORTE: uses existing native_bridge (FORTRESS_VM_BACKEND).
- Native transfers: uses transfer_verify (FORTRESS_TRANSFER_VERIFY).
- EVM simple transfers: optional observation/comparison via revm_adapter.

Default remains Python canonical. Enabling any flag without a matching
backend causes fail-closed rejection.
"""
from __future__ import annotations

import os
from typing import Any

from .revm_adapter import call_revm_lab, record_simple_transfer_observation
from .transfer_verify import is_enabled as transfer_verify_enabled
from .native_bridge import vm_backend


def integration_mode() -> dict[str, Any]:
    return {
        "forte_backend": vm_backend(),
        "transfer_verify": transfer_verify_enabled(),
        "evm_revm_observe": os.environ.get("FORTRESS_EVM_REVM_OBSERVE", "").lower() in ("1", "true", "yes"),
        "consensus_default": "python",
        "production_ready": False,
        "notes": [
            "Set FORTRESS_VM_BACKEND=rust-verify for FORTE differential (requires forte_runner).",
            "Set FORTRESS_TRANSFER_VERIFY=rust and register a backend for native transfer checks.",
            "Set FORTRESS_EVM_REVM_OBSERVE=1 to record revm lab results alongside Python EVM transfers.",
            "None of these flip revm consensus_integrated or authorize real assets.",
        ],
    }


def observe_evm_transfer(python_outcome: dict[str, Any]) -> dict[str, Any] | None:
    """If observation is enabled, record Python outcome next to revm lab (no consensus change)."""
    if os.environ.get("FORTRESS_EVM_REVM_OBSERVE", "").lower() not in ("1", "true", "yes"):
        return None
    return record_simple_transfer_observation(python_outcome)


if __name__ == "__main__":
    import json
    print(json.dumps(integration_mode(), indent=2))
    """Register a pure-Python re-check backend for transfer_verify (research).

    This is not a Rust VM. It only confirms the same Python rules would accept.
    Use as a placeholder until a real Rust transfer backend is registered.
    """
    from .transfer_verify import register_backend

    def _python_ok(state_before: dict, tx: dict) -> bool:
        # Minimal sanity: amount positive and sender has funds in the snapshot.
        bal = state_before.get("balances", {})
        sender = state_before.get("sender")
        amount = state_before.get("amount", 0)
        return isinstance(amount, int) and amount > 0 and bal.get(sender, 0) >= amount

    register_backend(_python_ok)
