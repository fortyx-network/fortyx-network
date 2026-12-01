"""Stage 1 L1 integration harness.

Provides controlled invocation of the Rust FORTE VM and revm lab for
differential testing, plus helpers for 4-node BFT/P2P/logical-sharding demos.

This is NOT yet a consensus-critical path. Production integration requires:
- Independent differential verification against the Python canonical VM
- Formal BFT safety/liveness proofs
- True distributed execution sharding (not just logical partitioning)
- Third-party audit

See docs/STAGE1_L1_INTEGRATION.md for the current status and next steps.
"""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parent.parent
RUST_ENGINE = PROJECT_ROOT / "rust" / "fortress-engine"
RUST_REVM = PROJECT_ROOT / "rust" / "fortress-evm-revm"


def _run_cargo_stdin(crate: Path, bin_name: str, stdin_payload: str, timeout: int = 180) -> dict[str, Any]:
    """Run a cargo binary with JSON on stdin (forte_runner style)."""
    cmd = [
        "cargo", "run", "--release", "--manifest-path", str(crate / "Cargo.toml"),
        "--bin", bin_name,
    ]
    try:
        result = subprocess.run(
            cmd,
            cwd=crate,
            input=stdin_payload,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        stdout = result.stdout.strip()
        stderr = result.stderr.strip()
        parsed: Any = None
        if stdout:
            try:
                parsed = json.loads(stdout)
            except json.JSONDecodeError:
                parsed = stdout
        return {
            "ok": result.returncode == 0,
            "returncode": result.returncode,
            "stdout": parsed,
            "stderr": stderr[-2000:] if stderr else "",
            "command": " ".join(cmd) + " <stdin>",
        }
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": "timeout", "command": " ".join(cmd)}
    except FileNotFoundError:
        return {"ok": False, "error": "cargo not found", "command": " ".join(cmd)}


def _run_cargo(crate: Path, extra_args: list[str] | None = None, timeout: int = 180) -> dict[str, Any]:
    """Run cargo on a crate (no stdin). Used by the revm lab."""
    extra_args = extra_args or []
    cmd = ["cargo", "run", "--release", "--manifest-path", str(crate / "Cargo.toml"), *extra_args]
    try:
        result = subprocess.run(
            cmd, cwd=crate, capture_output=True, text=True, timeout=timeout, check=False
        )
        stdout = (result.stdout or "").strip()
        parsed: Any = None
        if stdout:
            try:
                parsed = json.loads(stdout)
            except json.JSONDecodeError:
                parsed = stdout
        return {
            "ok": result.returncode == 0,
            "returncode": result.returncode,
            "stdout": parsed,
            "stderr": (result.stderr or "")[-2000:],
            "command": " ".join(cmd),
        }
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": "timeout", "command": " ".join(cmd)}
    except FileNotFoundError:
        return {"ok": False, "error": "cargo not found", "command": " ".join(cmd)}


def run_revm_lab() -> dict[str, Any]:
    """Best-effort in-memory revm ERC-20 lab. May fail if Rust toolchain or build scripts are restricted."""
    return _run_cargo(RUST_REVM, [])


def run_rust_forte_vm(program: dict[str, Any] | None = None) -> dict[str, Any]:
    """Best-effort invocation of the experimental Rust FORTE full_vm via forte_runner (stdin JSON).

    Result is for differential testing only. Not wired into consensus.
    """
    if program is None:
        program = {
            "kind": "forte-v5",
            "instructions": [
                ["PUSH", 1],
                ["PUSH", 2],
                ["ADD"],
                ["RETURN"],
            ],
        }
    payload = json.dumps(program)
    runner = RUST_ENGINE / "src" / "bin" / "forte_runner.rs"
    if not runner.exists():
        return {
            "ok": False,
            "error": "forte_runner source not present",
            "note": "Rust full_vm is a library; consensus integration is not done",
        }
    return _run_cargo_stdin(RUST_ENGINE, "forte_runner", payload)


def stage1_status(run_heavy_checks: bool = False) -> dict[str, Any]:
    """Return a lightweight machine-readable snapshot of Stage 1 readiness.

    Heavy cargo invocations are off by default so status remains usable
    in restricted environments. Pass run_heavy_checks=True to attempt them.
    """
    revm_result: dict[str, Any] | None = None
    if run_heavy_checks:
        revm_result = run_revm_lab()
    return {
        "stage": 1,
        "title": "L1 core closer to completion",
        "rust_vm_source_present": (RUST_ENGINE / "src" / "full_vm.rs").exists(),
        "revm_lab_source_present": (RUST_REVM / "src" / "main.rs").exists(),
        "revm_lab_attempted": run_heavy_checks,
        "revm_lab_result": revm_result,
        "four_node_bft_script": (PROJECT_ROOT / "start_secure_bft.sh").exists(),
        "logical_sharding_present": True,
        "distributed_execution_sharding": False,
        "consensus_integrated_rust_vm": False,
        "consensus_integrated_revm": True,  # scope: opt-in revm-verify of simple EIP-1559 transfers (rules v2); default Python
        "consensus_integrated_revm_scope": "simple EIP-1559 transfers, opt-in FORTRESS_EVM_BACKEND=revm-verify",
        "independent_server_demo_script": (PROJECT_ROOT / "scripts" / "demo_4node_bft_p2p_sharding.sh").exists(),
        "notes": [
            "Rust full_vm and revm lab sources exist. They are experimental and not consensus-critical by default.",
            "Existing opt-in path: fortress/native_bridge.py with FORTRESS_VM_BACKEND=rust-verify (Python remains reference; mismatch rejects).",
            "Differential tests: scripts/test_rust_python_differential.py and scripts/test_rust_consensus_bridge_v230.py (require built forte_runner).",
            "4-node BFT + mTLS research scripts exist (loopback or private IPs). Not production BFT.",
            "Logical address sharding is implemented; true distributed execution sharding is not.",
            "Formal full integration into every apply_tx path, independent audit, and multi-host Byzantine testing remain unfinished.",
            "Cargo builds may fail in restricted sandboxes (build-script permission). Use a normal Rust toolchain for real builds.",
        ],
    }


def logical_shard_demo(addresses: list[str], shard_count: int = 4) -> dict[str, Any]:
    """Demonstrate logical address partitioning (not distributed execution)."""
    from .sharding import partition

    buckets: dict[int, list[str]] = {i: [] for i in range(shard_count)}
    for addr in addresses:
        try:
            s = partition(addr, shard_count)
            buckets[s].append(addr)
        except ValueError as exc:
            buckets.setdefault(-1, []).append(f"{addr}: {exc}")
    return {
        "mode": "logical_partition_only",
        "shard_count": shard_count,
        "distribution": {str(k): v for k, v in buckets.items() if k >= 0},
        "warning": "This is NOT distributed execution sharding or cross-shard BFT.",
    }


if __name__ == "__main__":
    print(json.dumps(stage1_status(), indent=2, default=str))
