"""Thin opt-in adapter for the revm lab.

Calls the isolated Rust revm ERC-20 lab and records results.
The ERC-20 lab invoked here is NOT a consensus path (its consensus_integrated stays
false). Simple-transfer consensus verification lives in fortress/revm_ledger.py.
"""
from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parent.parent
REVM_CRATE = PROJECT_ROOT / "rust" / "fortress-evm-revm"


def call_revm_lab(timeout: int = 180) -> dict[str, Any]:
    """Best-effort invocation of the in-memory revm lab. Returns recorded result."""
    cmd = ["cargo", "run", "--release", "--manifest-path", str(REVM_CRATE / "Cargo.toml")]
    try:
        result = subprocess.run(
            cmd, cwd=REVM_CRATE, capture_output=True, text=True, timeout=timeout, check=False
        )
        stdout = result.stdout.strip()
        parsed: Any = None
        if stdout:
            try:
                parsed = json.loads(stdout)
            except json.JSONDecodeError:
                parsed = stdout
        return {
            "ok": result.returncode == 0,
            "returncode": result.returncode,
            "result": parsed,
            "stderr": (result.stderr or "")[-1500:],
            "consensus_integrated": False,
            "note": "Isolated lab only. Not wired into apply_tx or the ledger.",
        }
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": "timeout", "consensus_integrated": False}
    except FileNotFoundError:
        return {"ok": False, "error": "cargo not found", "consensus_integrated": False}


def record_simple_transfer_observation(python_result: dict[str, Any]) -> dict[str, Any]:
    """Record a Python simple-transfer outcome next to an optional revm lab call.

    Does not alter consensus. Useful for later differential work.
    """
    revm = call_revm_lab()
    return {
        "python_simple_transfer": python_result,
        "revm_lab": revm,
        "match": False,  # no common schema yet
        "consensus_integrated": False,
    }
