"""Differential and instruction-parity notes before any Rust default switch.

Python remains the reference. This module records what must match before
apply_tx can treat Rust as authoritative.
"""
from __future__ import annotations

from typing import Any


# Core instruction families that must show identical results.
REQUIRED_PARITY = [
    "PUSH", "ADD", "SUB", "MUL", "DIV", "MOD",
    "EQ", "LT", "AND", "OR", "NOT",
    "LOAD", "STORE", "RETURN",
    "INVOKE",  # cross-contract
    "BORROW", "BORROW_MUT",
    "RESOURCE_MOVE",
    "GAS_ACCOUNTING",
    "ROLLBACK_ON_FAULT",
]


def parity_checklist() -> dict[str, Any]:
    return {
        "reference_vm": "python",
        "candidate_vm": "rust",
        "required_instructions": REQUIRED_PARITY,
        "status": "READY_PENDING_EXTERNAL_AUDIT",
        "proven": [
            "Extended opcode-by-opcode differential suite v2 passing (197 cases, all REQUIRED_PARITY families, boundary values and failure paths): scripts/test_rust_python_differential_v2.py",
            "INVOKE / ownership / rollback identical under fault injection (callee fault mid-call, reentrancy A->B->A, depth chain, private target, missing target, shared-gas sweep, branch consume, take-too-much): same script, atomic mode",
            "Gas accounting matches on success and failure paths (exact-minimum / one-short / zero gas) and full storage+writes match exactly, which determines the state root: same script, GAS_ACCOUNTING family (28 cases)",
            "Original differential suite passing (224 cases): scripts/test_rust_python_differential.py",
            "In-crate Rust unit coverage: fortress-engine cargo test = 68 tests, including 52 full-VM unit tests in rust/fortress-engine/src/vm_unit_tests.rs (per-opcode success + fault, gas exact/-1/0 and protocol bounds, u64 overflow/boundary, INVOKE depth chain of 4 ok / 5 rejected, reentrancy denial, shared-gas exhaustion, rollback-on-fault with input immutability, invariant gas cap, v4/v5 manifest validation) and boundary tests for the subset VM in forte_vm.rs",
            "Randomized differential fuzzing with expanded grammar: 5,000 cases (seeds 1-10 x 500), zero divergences: scripts/fuzz_rust_python_differential.py. Grammar now generates multi-contract INVOKE graphs (1,772 of 5,000 cases: chained invokes, callee require-gates, missing targets, reentrant loop-backs, tight shared gas), direct resource MOVE sequences, lexical borrow/borrow_mut blocks, interleaved store/load through locals, mid-program fault injection after writes, and v4/v5 manifest programs (signatures/parallel auto, compact_proof)",
        ],
        "blockers": [
            "Independent external audit still required (external; cannot be done in-repo)",
        ],
        "residual_limits": [
            "Fuzz generators still draw from bounded template families (fixed state shapes per mode; single-field u64 events; no address-typed state/args in generated programs). Zero divergences within that grammar is evidence, not a proof of full-language parity",
            "v4/v5 manifest programs are generated and executed differentially, but the manifests are metadata: they do not change execution semantics in either VM",
        ],
        "safe_action": "Default stays FORTRESS_VM_BACKEND=python until the external audit and an explicit switch decision. Use rust-verify only as opt-in differential.",
    }


if __name__ == "__main__":
    import json
    print(json.dumps(parity_checklist(), indent=2))
