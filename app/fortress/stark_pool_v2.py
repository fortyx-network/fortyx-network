"""ZK-STARK shielded pool **v2** for the FORTYX research devnet.

RESEARCH DEVNET ONLY — UNAUDITED, NO REAL ASSETS. This module is a
sibling of `fortress/stark_pool.py` (the v1 pool); v1 is untouched
and both pools can live in the same ledger state, each with its own
tree, nullifier set, pool account and accounting. Design:
`docs/STARK_POOL_V2_20261118.md` (a port of the ZERONYTH pool-v2
amount-hiding design to this codebase's Rescue/Winterfell stack).

What v2 adds over v1:

* **1-in / 2-out spends.** A spend consumes one note and creates two
  (payee + change), and the payee note may belong to a *different*
  owner's key — v1 could only return change to the spender.
* **Hidden transfer amounts.** In transfer mode (mode 1) the proof's
  public outputs are exactly `(mode, root, nullifier, out_amount=0,
  aux1=C_payee, aux2=C_change, recipient=0, depth)`: no amount is
  public anywhere, yet pool accounting stays exact because a
  transfer moves no value across the pool boundary.
* **Withdraw mode (mode 2)** pays the note's full value out
  publicly: `out_amount` is public, `aux1` binds the recipient
  identifier, and `aux2` is pinned to the zero digest so a withdraw
  can never smuggle out a second note.
* **Integer conservation in the proof.** The v2 AIR proves
  `v_in = amt_payee + amt_change` over the integers with a
  ripple-carry adder over 64-bit decompositions (the reference
  design's Cairo range-check argument does not transfer to this
  crate's Goldilocks field — see the design doc). There is **no
  in-proof fee** in v2: conservation is the exact identity above.
  The ledger-level `MIN_FEE` is still charged to the transaction
  sender's public balance at dispatch, exactly as in v1.

Deposits and withdrawals stay public-amount (the shielding
boundary); only shielded→shielded transfers hide amounts. The pool
accounting invariant, asserted after every operation, is

    balances[pool_v2_address] == total_in - total_out

with `total_in` the sum of deposits and `total_out` the sum of
withdraw payouts. Transfers touch neither total — which is exactly
why the identity stays checkable without learning transfer amounts.

Verification goes through the same fail-closed Rust bridge as v1
(`fortress/stark_lab.py` → `stark_runner`, ops `prove_v2` /
`verify_v2`): a missing or crashing verifier rejects the operation.
"""
from __future__ import annotations

import copy

from . import rescue, stark_lab
from .core import Reject, MAX_AMOUNT, MIN_FEE
from .crypto import digest
from .stark_pool import (
    _ADDRESS_RE,
    _digest_tuple,
    _insert,
    _parse_decimal,
    _parse_pi_digest,
    _subtree_root,
    _zeros,
    digest_from_hex,
    digest_hex,
    recipient_id,
)

POOL_DEPTH = 20
ROOT_WINDOW = 100
# Note values are field elements: the largest representable amount.
# (FYX total supply is 500M, far below this bound.)
MAX_NOTE_VALUE_V2 = rescue.MODULUS - 1

MODE_TRANSFER = 1
MODE_WITHDRAW = 2

_POOL_V2_KINDS = ("stark_v2_deposit", "stark_v2_transfer", "stark_v2_withdraw")
_ZERO_DIGEST = (0, 0, 0, 0)


def pool_v2_address() -> str:
    """Ledger account holding the v2 pool's FYX (ordinary balance)."""
    return "fort1" + digest({"fortyx": "stark-pool/v2"})[:40]


POOL_V2_ADDRESS = pool_v2_address()


# POOL STATE
# ===============================================================================================

def _pool_v2(state: dict) -> dict:
    pool = state.get("stark_pool_v2")
    if not isinstance(pool, dict):
        raise Reject("stark pool v2 not initialized")
    return pool


def init_pool_v2(state: dict, *, depth: int = POOL_DEPTH,
                 root_window: int = ROOT_WINDOW) -> dict:
    """Initialize the v2 pool inside a ledger state (bootstrap step).

    Mirrors v1's `init_pool`: creates `state["stark_pool_v2"]` and
    the pool's (zero) balance entry. Never called from genesis
    construction; run once at devnet setup, like v1.
    """
    if "stark_pool_v2" in state:
        raise Reject("stark pool v2 already initialized")
    if type(depth) is not int or not 1 <= depth <= 20:
        raise Reject("invalid stark pool v2 depth")
    if type(root_window) is not int or root_window < 1:
        raise Reject("invalid stark pool v2 root window")
    zeros = rescue.zero_roots(depth)
    empty_root = digest_hex(zeros[depth])
    pool = {
        "depth": depth,
        "root_window": root_window,
        "leaf_count": 0,
        "leaves": [],
        "frontier": [digest_hex(zeros[level]) for level in range(depth)],
        "root": empty_root,
        "roots": [empty_root],
        "nullifiers": [],
        "total_in": 0,
        "total_out": 0,
    }
    state["stark_pool_v2"] = pool
    state["balances"].setdefault(POOL_V2_ADDRESS, 0)
    return pool


def pool_v2_state_root(state: dict) -> str:
    """Deterministic root of the v2 pool state alone (replay checks)."""
    return digest({"stark_pool_v2": _pool_v2(state)})


def auth_path_v2(state: dict, leaf_index: int) -> list:
    """Authentication path (list of digests) for an inserted v2 leaf."""
    pool = _pool_v2(state)
    if type(leaf_index) is not int or not 0 <= leaf_index < pool["leaf_count"]:
        raise Reject("stark v2 leaf index out of range")
    zeros = _zeros(pool)
    return [
        _subtree_root(pool, level, ((leaf_index >> level) ^ 1) << level, zeros)
        for level in range(pool["depth"])
    ]


def build_witness_v2(state: dict, *, mode: int, sk: int, r_in: int, v_in: int,
                     leaf_index: int, sk_payee: int, r_payee: int, amt_payee: int,
                     sk_change: int, r_change: int, amt_change: int,
                     recipient: int = 0) -> dict:
    """Assemble a CLI v2 witness dict for a note held in this pool.

    User/prover-side helper, mirroring v1's `build_witness`. For a
    withdraw (mode 2) the reference prover convention applies:
    `amt_payee = v_in`, `amt_change = 0` (the in-proof output
    commitments are discarded by the mode mux).
    """
    pool = _pool_v2(state)
    path = auth_path_v2(state, leaf_index)
    return {
        "mode": mode,
        "sk": str(sk), "r_in": str(r_in), "v_in": v_in,
        "sk_payee": str(sk_payee), "r_payee": str(r_payee), "amt_payee": amt_payee,
        "sk_change": str(sk_change), "r_change": str(r_change), "amt_change": amt_change,
        "recipient": str(recipient),
        "leaf_index": leaf_index, "depth": pool["depth"],
        "path": [[str(x) for x in d] for d in path],
    }


# PUBLIC INPUTS
# ===============================================================================================

def parse_public_inputs_v2(public_inputs) -> dict:
    """Strictly parse the CLI-format v2 public-input dict.

    Exact key set `{mode, root, nullifier, out_amount, aux1, aux2,
    recipient, depth}`; mode/depth as ints, digests as 4 decimal
    strings, scalars as decimal strings — anything else is
    malformed and rejected before verification is attempted.
    """
    if not isinstance(public_inputs, dict) or set(public_inputs) != {
            "mode", "root", "nullifier", "out_amount", "aux1", "aux2",
            "recipient", "depth"}:
        raise Reject("malformed stark v2 public inputs")
    mode = public_inputs["mode"]
    if type(mode) is not int or mode not in (MODE_TRANSFER, MODE_WITHDRAW):
        raise Reject("malformed stark v2 public inputs (mode)")
    depth = public_inputs["depth"]
    if type(depth) is not int or not 1 <= depth <= 20:
        raise Reject("malformed stark v2 public inputs (depth)")
    out_amount = _parse_decimal(public_inputs["out_amount"], "out_amount")
    recipient = _parse_decimal(public_inputs["recipient"], "recipient")
    if out_amount > MAX_NOTE_VALUE_V2 or recipient >= rescue.MODULUS:
        raise Reject("malformed stark v2 public inputs (scalar range)")
    return {
        "mode": mode,
        "root": _parse_pi_digest(public_inputs["root"], "root"),
        "nullifier": _parse_pi_digest(public_inputs["nullifier"], "nullifier"),
        "out_amount": out_amount,
        "aux1": _parse_pi_digest(public_inputs["aux1"], "aux1"),
        "aux2": _parse_pi_digest(public_inputs["aux2"], "aux2"),
        "recipient": recipient,
        "depth": depth,
    }


# VERIFICATION (fail-closed Rust bridge)
# ===============================================================================================

def _verify_or_reject_v2(proof_hex, public_inputs) -> None:
    if (not isinstance(proof_hex, str) or not proof_hex or len(proof_hex) % 2
            or len(proof_hex) > 1_000_000
            or any(c not in "0123456789abcdef" for c in proof_hex)):
        raise Reject("malformed stark v2 proof")
    try:
        valid = stark_lab.verify_proof_v2(proof_hex, public_inputs)
    except stark_lab.StarkLabError as exc:
        # The verifier bridge itself is unavailable: FAIL CLOSED.
        raise Reject(f"stark v2 verifier unavailable, rejecting (fail-closed): {exc}") from exc
    if not valid:
        raise Reject("invalid stark v2 proof")


def _check_root_and_nullifier_v2(pool: dict, pi: dict) -> None:
    if digest_hex(pi["root"]) not in pool["roots"]:
        raise Reject("unknown or stale stark v2 root")
    if digest_hex(pi["nullifier"]) in pool["nullifiers"]:
        raise Reject("stark v2 nullifier already spent")


def _assert_invariant_v2(state: dict, pool: dict) -> None:
    expected = pool["total_in"] - pool["total_out"]
    if state["balances"].get(POOL_V2_ADDRESS, 0) != expected:
        raise Reject("stark pool v2 accounting invariant violated")


# OPERATIONS (internal: full checks first, then infallible mutation)
# ===============================================================================================

def _apply_deposit_v2(state: dict, from_account: str, amount: int, commitment) -> int:
    pool = _pool_v2(state)
    if type(amount) is not int or not 1 <= amount <= MAX_NOTE_VALUE_V2:
        raise Reject("stark v2 deposit amount out of note range")
    leaf = _digest_tuple(commitment, "commitment")
    if pool["leaf_count"] >= (1 << pool["depth"]):
        raise Reject("stark pool v2 tree is full")
    if state["balances"].get(from_account, 0) < amount:
        raise Reject("insufficient balance for stark v2 deposit")
    state["balances"][from_account] -= amount
    state["balances"][POOL_V2_ADDRESS] = state["balances"].get(POOL_V2_ADDRESS, 0) + amount
    pool["total_in"] += amount
    index = _insert(pool, leaf)
    _assert_invariant_v2(state, pool)
    return index


def _apply_transfer_v2(state: dict, proof_hex, public_inputs) -> None:
    pool = _pool_v2(state)
    pi = parse_public_inputs_v2(public_inputs)
    if pi["depth"] != pool["depth"]:
        raise Reject("stark v2 depth mismatch")
    if pi["mode"] != MODE_TRANSFER:
        raise Reject("stark v2 transfer requires a transfer-mode proof")
    if pi["out_amount"] != 0 or pi["recipient"] != 0:
        raise Reject("stark v2 transfer must not carry an out amount or recipient")
    _check_root_and_nullifier_v2(pool, pi)
    if pool["leaf_count"] + 2 > (1 << pool["depth"]):
        raise Reject("stark pool v2 tree is full")
    _verify_or_reject_v2(proof_hex, public_inputs)
    pool["nullifiers"].append(digest_hex(pi["nullifier"]))
    _insert(pool, pi["aux1"])
    _insert(pool, pi["aux2"])
    _assert_invariant_v2(state, pool)


def _apply_withdraw_v2(state: dict, proof_hex, public_inputs, recipient_account: str) -> None:
    pool = _pool_v2(state)
    if not isinstance(recipient_account, str) or _ADDRESS_RE.fullmatch(recipient_account) is None:
        raise Reject("invalid stark v2 recipient address")
    pi = parse_public_inputs_v2(public_inputs)
    if pi["depth"] != pool["depth"]:
        raise Reject("stark v2 depth mismatch")
    if pi["mode"] != MODE_WITHDRAW:
        raise Reject("stark v2 withdraw requires a withdraw-mode proof")
    if pi["out_amount"] < 1:
        raise Reject("stark v2 withdraw requires a public out amount")
    expected_id = recipient_id(recipient_account)
    if pi["recipient"] != expected_id:
        raise Reject("stark v2 recipient binding mismatch")
    if pi["aux1"] != (expected_id, 0, 0, 0):
        raise Reject("stark v2 withdraw aux1 must bind the recipient")
    if pi["aux2"] != _ZERO_DIGEST:
        raise Reject("stark v2 withdraw aux2 must be the zero digest")
    _check_root_and_nullifier_v2(pool, pi)
    if state["balances"].get(POOL_V2_ADDRESS, 0) < pi["out_amount"]:
        raise Reject("stark v2 pool balance underflow")
    if state["balances"].get(recipient_account, 0) > MAX_AMOUNT - pi["out_amount"]:
        raise Reject("stark v2 payout balance overflow")
    _verify_or_reject_v2(proof_hex, public_inputs)
    pool["nullifiers"].append(digest_hex(pi["nullifier"]))
    state["balances"][POOL_V2_ADDRESS] -= pi["out_amount"]
    state["balances"][recipient_account] = \
        state["balances"].get(recipient_account, 0) + pi["out_amount"]
    pool["total_out"] += pi["out_amount"]
    _assert_invariant_v2(state, pool)


# OPERATIONS (public: draft-swap, following the v1 / bridge precedent)
# ===============================================================================================

def deposit_v2(state: dict, from_account: str, amount: int, commitment) -> int:
    """Deposit `amount` of FYX from `from_account` into the v2 pool
    and insert the note `commitment`. Returns the leaf index."""
    draft = copy.deepcopy(state)
    index = _apply_deposit_v2(draft, from_account, amount, commitment)
    state.clear()
    state.update(draft)
    return index


def transfer_v2(state: dict, proof_hex, public_inputs) -> None:
    """Apply a hidden-amount transfer proof: record the nullifier
    and insert the payee and change commitments. No balance moves.
    Rejects with NO state change on any failure."""
    draft = copy.deepcopy(state)
    _apply_transfer_v2(draft, proof_hex, public_inputs)
    state.clear()
    state.update(draft)


def withdraw_v2(state: dict, proof_hex, public_inputs, recipient_account: str) -> None:
    """Apply a withdraw proof: pay the public `out_amount` to
    `recipient_account` (bound by the proof). Rejects atomically."""
    draft = copy.deepcopy(state)
    _apply_withdraw_v2(draft, proof_hex, public_inputs, recipient_account)
    state.clear()
    state.update(draft)


# TX DISPATCH (called from core.apply_tx; mirrors apply_stark)
# ===============================================================================================

def apply_stark_v2(state: dict, tx: dict, *, block_height: int, genesis_hash: str | None) -> None:
    """Apply a stark-pool-v2 transaction atomically after core
    auth/nonce checks. Requires an FYX genesis (validator registry),
    following the v1 / bridge precedent."""
    if "registry" not in state or not state["registry"]:
        raise Reject("stark pool v2 requires a fresh FYX genesis (validator registry)")
    if "stark_pool_v2" not in state:
        raise Reject("stark pool v2 not initialized")
    if tx["recipient"] != tx["sender"] or type(tx["policy"]) is not dict:
        raise Reject("stark v2 transactions require signed self-recipient and policy object")
    sender = tx["sender"]
    kind = tx["kind"]
    amount = tx["amount"]
    if type(amount) is not int or not 0 <= amount <= MAX_AMOUNT:
        raise Reject("invalid stark v2 amount")
    balance = state["balances"].get(sender, 0)
    if balance < MIN_FEE or state["fee_pool"] >= MAX_AMOUNT:
        raise Reject("insufficient stark v2 fee balance")
    draft = copy.deepcopy(state)
    p = tx["policy"]

    if kind == "stark_v2_deposit":
        if set(p) != {"commitment"}:
            raise Reject("stark_v2_deposit requires exactly a commitment policy")
        commitment = digest_from_hex(p["commitment"])
        if amount <= 0 or balance < amount + MIN_FEE:
            raise Reject("invalid stark v2 deposit amount or insufficient balance")
        _apply_deposit_v2(draft, sender, amount, commitment)
    elif kind == "stark_v2_transfer":
        if set(p) != {"proof", "public_inputs"}:
            raise Reject("stark_v2_transfer requires proof and public_inputs policy")
        if amount != 0:
            raise Reject("stark_v2_transfer amount must be zero")
        _apply_transfer_v2(draft, p["proof"], p["public_inputs"])
    elif kind == "stark_v2_withdraw":
        if set(p) != {"proof", "public_inputs", "recipient"}:
            raise Reject("stark_v2_withdraw requires proof, public_inputs and recipient policy")
        if amount != 0:
            raise Reject("stark_v2_withdraw amount must be zero")
        _apply_withdraw_v2(draft, p["proof"], p["public_inputs"], p["recipient"])
    else:
        raise Reject("unknown stark v2 operation")
    draft["balances"][sender] = draft["balances"].get(sender, 0) - MIN_FEE
    draft["fee_pool"] += MIN_FEE
    if draft["fee_pool"] > MAX_AMOUNT:
        raise Reject("stark v2 fee pool overflow")
    draft["nonces"][sender] = tx["nonce"]
    state.clear()
    state.update(draft)
