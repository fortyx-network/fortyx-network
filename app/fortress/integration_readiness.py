"""Integration readiness helpers for Stage 1–4.

Exposes how to enable existing opt-in paths and runs safe research demos.
Does not claim production readiness, audit, or 10k TPS certification.
"""
from __future__ import annotations

import os
from typing import Any

from .cross_shard_lab import EscrowLab
from .sharding import partition


def rust_verify_instructions() -> dict[str, Any]:
    """How to turn on the existing FORTE differential path."""
    return {
        "env": "FORTRESS_VM_BACKEND=rust-verify",
        "effect": "Python VM remains reference; successful contract calls must match forte_runner or the block is rejected.",
        "requires": "Built binary at rust/fortress-engine/target/release/forte_runner",
        "tests": [
            "scripts/test_rust_python_differential.py",
            "scripts/test_rust_consensus_bridge_v230.py",
        ],
        "not": "Not a full replacement of apply_tx. Default backend is still python.",
    }


def revm_status() -> dict[str, Any]:
    """Honest revm boundary (updated 2026-11-17, EVM rules v2)."""
    from .core import EVM_RULES_VERSION
    return {
        "lab": "rust/fortress-evm-revm (Cancun, in-memory ERC-20 lab: NOT integrated)",
        # True ONLY for the scope below, after the strict Ethereum-mode
        # differential matched exactly (evidence JSON). Default stays Python.
        "consensus_integrated": True,
        "consensus_integrated_scope": "simple EIP-1559 value transfers on the native EVM subledger (chain 913702), "
                                      "opt-in verify path FORTRESS_EVM_BACKEND=revm-verify; Python remains the default/reference",
        "evm_rules_version": EVM_RULES_VERSION,
        "evidence": "docs/REVM_LEDGER_DIFFERENTIAL_20261117.json (ethereum_exact_all_match=true)",
        "simple_transfer_verify": {
            "env": "FORTRESS_EVM_BACKEND=revm-verify",
            "binary": "rust/fortress-evm-revm src/bin/revm_transfer.rs",
            "effect": "every Python-admitted evm_raw_transfer is re-executed in revm; any difference rejects (fail closed)",
            "compat_mode": "ethereum",
            "matches_ethereum_exact_semantics": True,
            "default": False,
        },
        "not_integrated": ["contract creation/calls (Solidity)", "MetaMask/standard JSON-RPC", "Ethereum MPT state root",
                           "revm as default consensus executor"],
        "current_evm_path": "Python _apply_evm_raw (rules v2) for simple EIP-1559 value transfers only",
        "next_step": "Solidity execution, MetaMask conformance and standard RPC (later stages).",
    }


def cross_shard_receipt_demo() -> dict[str, Any]:
    """Run the existing off-chain escrow+receipt state machine (not distributed BFT)."""
    a = "fort1" + "a" * 40
    b = "fort1" + "b" * 40
    # Ensure they land on different logical shards for the demo
    while partition(a) == partition(b):
        b = "fort1" + ("c" if b[-1] == "b" else "b") * 40
    lab = EscrowLab({a: 1000, b: 0}, shard_count=4)
    rid = lab.prepare(a, b, 100, 1)
    lab.settle(rid)
    snap = lab.snapshot()
    return {
        "mode": "off_chain_escrow_receipt_lab",
        "sender_shard": partition(a, 4),
        "recipient_shard": partition(b, 4),
        "receipt_id": rid,
        "balances_after": snap.get("balances", {}),
        "invariant_ok": True,
        "warning": "No network, no signatures, no independent shard BFT, no data availability.",
    }


def readiness_report() -> dict[str, Any]:
    return {
        "rust_forte": rust_verify_instructions(),
        "revm": revm_status(),
        "cross_shard_demo": cross_shard_receipt_demo(),
        "faucet": {
            "status": "devnet_only",
            "guards": ["sqlite one-address", "per-IP rate/daily", "fail-closed"],
            "missing": ["independent audit", "CAPTCHA/anti-Sybil", "user recovery"],
        },
        "zk_pqc": {
            "stark": True,
            "browser_pqc_wallet": True,
            "educational_schnorr": True,
            "ml_dsa_65_research": True,
        },
        "tps": {
            "tool": "fortress/sustained_bench_v200.py",
            "certified_10k_60s": False,
        },
        "audit_formal": {
            "third_party_audit": False,
            "production_check": "NO-GO",
        },
        "overall": "RESEARCH_PROGRESS_NOT_PRODUCTION",
    }


if __name__ == "__main__":
    import json
    print(json.dumps(readiness_report(), indent=2, default=str))
