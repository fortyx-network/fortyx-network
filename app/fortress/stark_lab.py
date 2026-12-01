"""Python bridge to the FORTYX ZK-STARK pool prover/verifier.

This module shells out to the `stark_runner` binary of the
`rust/fortress-stark` crate (same JSON-over-stdio pattern as
`fortress.native_bridge` / `forte_runner`). It is the verifier
placement chosen for this devnet stage (design doc recommendation
(1): Rust bridge; embedding the crate as a library is the production
direction).

Statement proven by the Rust side (see `docs/ZK_STARK_DESIGN_20261117.md`
and `docs/ZK_STARK_IMPL_20261117.md`): knowledge of a note opening
whose Rescue-Prime commitment is a leaf of the Merkle tree with the
public root (depth is a public input, pool default 20), correct
nullifier derivation for that leaf position, and a 1-in/1-out
operation with `v_in = v_out + payout + fee`, all amounts < 2^32.
`payout = 0` is a fully shielded spend; `payout > 0` is a withdraw
whose payout is bound to the public-input `recipient` identifier.

FAIL-CLOSED CONTRACT: `verify_proof` returns False for an invalid
proof, and raises `StarkLabError` when the runner itself is missing
or crashes. Callers in consensus-adjacent paths (fortress/stark_pool)
must treat BOTH as rejection — a proof that cannot be verified is
never accepted.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess

_RUNNER_NAME = 'stark_runner.exe' if os.name == 'nt' else 'stark_runner'
_ROOT = Path(__file__).resolve().parent.parent

MAX_RESPONSE_BYTES = 8_000_000


def find_runner() -> Path:
    """Locate the built stark_runner binary.

    Order: $FORTYX_STARK_RUNNER, the crate's own release target, then
    the shared rust/target-build directory used by build scripts.
    """
    candidates = []
    if os.environ.get('FORTYX_STARK_RUNNER'):
        candidates.append(Path(os.environ['FORTYX_STARK_RUNNER']))
    candidates += [
        _ROOT / 'rust' / 'fortress-stark' / 'target' / 'release' / _RUNNER_NAME,
        _ROOT / 'rust' / 'target-build' / 'release' / _RUNNER_NAME,
    ]
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    return candidates[0]


class StarkLabError(RuntimeError):
    """Raised when the runner is missing or reports a failure."""


def _call(request: dict) -> dict:
    runner = find_runner()
    if not runner.is_file():
        raise StarkLabError(
            f'stark_runner binary not built (looked at {runner}); '
            'build it with: cargo build --release '
            '--manifest-path rust/fortress-stark/Cargo.toml'
        )
    proc = subprocess.run(
        [str(runner)],
        input=json.dumps(request).encode(),
        capture_output=True,
        timeout=300,
    )
    if len(proc.stdout) > MAX_RESPONSE_BYTES:
        raise StarkLabError('stark_runner response too large')
    if proc.returncode != 0:
        detail = proc.stderr.decode(errors='replace').strip()
        raise StarkLabError(f'stark_runner failed ({proc.returncode}): {detail}')
    return json.loads(proc.stdout)


def demo_witness(depth: int = 8, payout: int = 0) -> dict:
    """Return the runner's deterministic demo witness (JSON form)."""
    return _call({'op': 'demo_witness', 'depth': depth, 'payout': payout})['witness']


def prove(witness: dict) -> dict:
    """Prove a pool witness (shielded spend or withdraw).

    `witness` keys: `sk`, `r_in`, `r_out`, `recipient` (decimal
    strings), `v_in`, `v_out`, `fee`, `payout`, `leaf_index` (ints),
    `path` (one 4-element decimal-string array per tree level; its
    length is the depth). Returns a dict with `proof_hex`,
    `proof_bytes`, `prove_ms` and the derived `public_inputs`.
    """
    return _call({'op': 'prove', 'witness': witness})


def verify_proof(proof_hex: str, public_inputs: dict) -> bool:
    """Verify a proof against claimed public inputs.

    Returns True/False; a corrupt or mismatched proof is False, never
    an exception. Raises StarkLabError only when the runner itself is
    unavailable (callers must treat that as rejection, fail-closed).
    """
    result = _call({'op': 'verify', 'proof_hex': proof_hex,
                    'public_inputs': public_inputs})
    return bool(result.get('valid'))


# Backwards-compatible names from the prototype phase.
prove_spend = prove
verify_spend = verify_proof


def hash_elements(elements) -> tuple:
    """Rp64_256 hash of field elements, computed by the Rust side.

    Returns the digest as a tuple of 4 ints. Used by the test-suite
    to cross-verify the pure-Python implementation in
    `fortress/rescue.py`.
    """
    result = _call({'op': 'hash_elements',
                    'elements': [str(int(e)) for e in elements]})
    return tuple(int(x) for x in result['digest'])


def root_from_path(leaf, leaf_index: int, path) -> tuple:
    """Merkle root recomputed by the Rust side from a leaf + path."""
    def dg(d):
        return [str(int(x)) for x in d]
    result = _call({'op': 'root_from_path', 'leaf': dg(leaf),
                    'leaf_index': int(leaf_index),
                    'path': [dg(d) for d in path]})
    return tuple(int(x) for x in result['root'])


def bench(iters: int = 5, depth: int = 8, payout: int = 0) -> dict:
    """Median prove/verify timings + proof size for the demo witness."""
    return _call({'op': 'bench', 'iters': iters, 'depth': depth, 'payout': payout})


# POOL V2 (1-in / 2-out, hidden-amount transfers)
# ===============================================================================================

def demo_witness_v2(depth: int = 8, mode: int = 1) -> dict:
    """Return the runner's deterministic v2 demo witness (JSON form)."""
    return _call({'op': 'demo_witness_v2', 'depth': depth, 'mode': mode})['witness']


def prove_v2(witness: dict) -> dict:
    """Prove a v2 witness (transfer mode 1 or withdraw mode 2).

    `witness` keys: `mode` (int), `sk`, `r_in`, `sk_payee`,
    `r_payee`, `sk_change`, `r_change`, `recipient` (decimal
    strings), `v_in`, `amt_payee`, `amt_change`, `leaf_index`
    (ints), `path` (one 4-element decimal-string array per tree
    level; its length is the depth). Returns a dict with
    `proof_hex`, `proof_bytes`, `prove_ms` and the derived
    `public_inputs` (mode, root, nullifier, out_amount, aux1, aux2,
    recipient, depth).
    """
    return _call({'op': 'prove_v2', 'witness': witness})


def verify_proof_v2(proof_hex: str, public_inputs: dict) -> bool:
    """Verify a v2 proof against claimed public inputs.

    Same fail-closed contract as `verify_proof`: False for an
    invalid proof, StarkLabError when the runner is unavailable.
    """
    result = _call({'op': 'verify_v2', 'proof_hex': proof_hex,
                    'public_inputs': public_inputs})
    return bool(result.get('valid'))


def bench_v2(iters: int = 5, depth: int = 20, mode: int = 1) -> dict:
    """Median v2 prove/verify timings + proof size + trace dims."""
    return _call({'op': 'bench_v2', 'iters': iters, 'depth': depth, 'mode': mode})
