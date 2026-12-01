"""Research scaffolding for remaining FORTE language items.

Each area has a concrete research entry point. None of these constitute
formal proof, independent audit, production multi-asset issuance,
true cross-shard atomicity, or consensus replacement of the Python VM.
"""
from __future__ import annotations

from typing import Any

from .distributed_execution import DistributedShardExecutor
from .sharding import partition


def formal_spec_status() -> dict[str, Any]:
    """Status of formal specification / proof work."""
    return {
        "item": "formal_spec_and_proof",
        "status": "research_scaffold",
        "present": [
            "typed bytecode VM with separate verifier",
            "limited Z3-style model notes in forte_modelcheck (if used)",
            "static checks for ownership/borrow in compiler",
        ],
        "missing": [
            "machine-checked safety/liveness proofs",
            "full language formal semantics document with proof",
            "independent audit",
        ],
        "production": False,
    }


def contract_message_demo() -> dict[str, Any]:
    """Document and simulate a cross-contract message envelope (research)."""
    msg = {
        "kind": "forte_message",
        "from_contract": "fort1" + "a" * 40,
        "to_contract": "fort1" + "b" * 40,
        "function": "on_receive",
        "args": {"amount": 10},
        "gas_limit": 2048,
    }
    return {
        "item": "contract_to_contract_messages",
        "status": "research_envelope",
        "message": msg,
        "note": "Compiler already rejects invoke while borrowed. Full async message queue and receipts are not consensus-wired.",
        "production": False,
    }


def native_asset_api_status() -> dict[str, Any]:
    """Research native asset / multi-asset issuance boundary."""
    return {
        "item": "native_asset_transfer_and_multi_asset",
        "status": "research_boundary",
        "current": "Native FYX transfer exists in apply_tx. FORTE has resource type for internal accounting.",
        "missing": [
            "first-class multi-asset issuance API in FORTE",
            "safe native transfer from contract without reentrancy",
            "supply accounting audited across assets",
        ],
        "production": False,
    }


def abi_and_sourcemap_stub(program_name: str = "Vault") -> dict[str, Any]:
    """Minimal ABI + source-map style metadata (research)."""
    abi = {
        "name": program_name,
        "version": 5,
        "functions": [
            {"name": "lock", "args": [{"name": "qty", "type": "u64"}], "returns": "u64", "visibility": "public"},
        ],
        "state": [{"name": "free", "type": "resource"}, {"name": "locked", "type": "resource"}],
    }
    source_map = {
        "lock": {"start_line": 3, "end_line": 7, "bytecode_offset": 0},
    }
    return {
        "item": "abi_toolchain_and_sourcemap",
        "status": "research_stub",
        "abi": abi,
        "source_map": source_map,
        "note": "Not a full ABI encoder/decoder or debugger. Metadata only.",
        "production": False,
    }


def cross_shard_atomicity_demo() -> dict[str, Any]:
    """Research cross-shard prepare/settle using distributed_execution."""
    ex = DistributedShardExecutor(4)
    a = "fort1" + "a" * 40
    b = "fort1" + "c" * 40
    while partition(a, 4) == partition(b, 4):
        b = "fort1" + ("d" if b[-1] == "c" else "c") * 40
    ex.credit(a, 500)
    rid = ex.prepare_cross(a, b, 50, 0, timeout_height=5)
    ex.settle(rid, current_height=1)
    return {
        "item": "cross_shard_atomicity",
        "status": "research_receipt_model",
        "receipt": rid,
        "snapshot_pending": ex.snapshot()["pending_receipts"],
        "note": "Local research model with timeout/cancel. Not multi-host BFT atomic commit.",
        "production": False,
    }


def zk_integration_status() -> dict[str, Any]:
    return {
        "item": "zk_integration",
        "status": "not_implemented",
        "present": "educational Schnorr PoK only (zk_pok.py)",
        "missing": "ZK-STARK circuit, prover, verifier, shielded asset transitions",
        "production": False,
    }


def borrow_check_status() -> dict[str, Any]:
    return {
        "item": "complete_borrow_checking_and_audit",
        "status": "restricted_research",
        "present": [
            "shared borrow freezes field",
            "exclusive borrow_mut",
            "invoke forbidden while borrowed",
            "view cannot take exclusive borrow",
        ],
        "missing": [
            "full lifetime / region analysis",
            "independent audit of borrow rules",
            "formal proof of soundness",
        ],
        "production": False,
    }


def rust_vm_consensus_status() -> dict[str, Any]:
    return {
        "item": "rust_vm_consensus_replacement",
        "status": "opt_in_differential_only",
        "how": "FORTRESS_VM_BACKEND=rust-verify uses native_bridge; Python remains reference",
        "missing": "default consensus path still Python; full parity + audit required before replacement",
        "production": False,
    }


def all_remaining_status() -> dict[str, Any]:
    return {
        "formal": formal_spec_status(),
        "messages": contract_message_demo(),
        "assets": native_asset_api_status(),
        "abi": abi_and_sourcemap_stub(),
        "cross_shard": cross_shard_atomicity_demo(),
        "zk": zk_integration_status(),
        "borrow": borrow_check_status(),
        "rust_vm": rust_vm_consensus_status(),
        "overall": "RESEARCH_SCAFFOLDS_NOT_PRODUCTION",
        "audit": False,
        "production_check": "NO-GO",
    }


if __name__ == "__main__":
    import json
    print(json.dumps(all_remaining_status(), indent=2, default=str))
