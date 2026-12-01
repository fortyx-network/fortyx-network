"""Honest measurement helper.

Runs only what is feasible in the current environment and records real results.
Does not estimate or invent TPS figures.
"""
from __future__ import annotations

import json
import platform
import shutil
import time
from pathlib import Path

from .stage1_integration import stage1_status
from .consensus_integration import integration_mode
from .public_faucet_policy import public_faucet_requirements
from .forte_advancement import advancement_report


def collect_environment() -> dict:
    return {
        "platform": platform.platform(),
        "python": platform.python_version(),
        "cpu_count": __import__("os").cpu_count(),
        "cargo": shutil.which("cargo"),
        "note": "Single-host research environment. Not a multi-host certified bench.",
    }


def run_report() -> dict:
    start = time.time()
    report = {
        "environment": collect_environment(),
        "stage1": stage1_status(run_heavy_checks=False),
        "integration_mode": integration_mode(),
        "faucet_policy": public_faucet_requirements(),
        "forte_advancement": advancement_report(),
        "tps_measured": None,
        "tps_note": "No certified 60s multi-node TPS run was executed in this step. Do not treat absence as 10k TPS.",
        "elapsed_sec": round(time.time() - start, 3),
        "production_check": "NO-GO",
        "mainnet": False,
    }
    return report


if __name__ == "__main__":
    print(json.dumps(run_report(), indent=2, default=str))
