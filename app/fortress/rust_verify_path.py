"""Safe opt-in path for Rust VM verification.

Python remains the reference. When FORTRESS_VM_BACKEND=rust-verify is set,
this helper checks that a built forte_runner is present before any differential
call. If the binary is missing, it fails closed with a clear reason.
"""
from __future__ import annotations

import os
import shutil
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parent.parent
FORTE_RUNNER_HINT = PROJECT_ROOT / "rust" / "fortress-engine" / "target" / "release" / "forte_runner"


def rust_verify_available() -> dict[str, Any]:
    mode = os.environ.get("FORTRESS_VM_BACKEND", "python")
    env_runner = os.environ.get("FORTRESS_FORTE_RUNNER")
    binary = (env_runner if env_runner and Path(env_runner).is_file() else None) \
        or shutil.which("forte_runner") \
        or (str(FORTE_RUNNER_HINT) if FORTE_RUNNER_HINT.exists() else None)
    return {
        "mode": mode,
        "binary_present": bool(binary),
        "binary_path": binary,
        "ready_for_differential": mode == "rust-verify" and bool(binary),
        "reference": "python",
        "note": "Default stays Python. Binary missing or mode not rust-verify means no Rust execution.",
    }


def require_rust_verify_or_explain() -> None:
    """Fail closed if rust-verify is requested but the binary is not available."""
    info = rust_verify_available()
    if info["mode"] == "rust-verify" and not info["binary_present"]:
        raise RuntimeError(
            "FORTRESS_VM_BACKEND=rust-verify but forte_runner binary is not built or not on PATH. "
            "Build rust/fortress-engine first, or unset the variable to stay on Python."
        )
