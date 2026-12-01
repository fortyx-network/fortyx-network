"""ZK-STARK shielded pool for the FORTYX research devnet.

RESEARCH DEVNET ONLY — UNAUDITED, NO REAL ASSETS. This module is the
pool layer of the ZK-STARK implementation (phases 3+4 of
`docs/ZK_STARK_DESIGN_20261117.md`; implementation record in
`docs/ZK_STARK_IMPL_20261117.md`). It follows the `fortress/bridge.py`
precedent: a self-contained native module operating on the ledger
state dict, with a tx dispatch function (`apply_stark`) written to be
called from `core.apply_tx` exactly like `apply_bridge`.

Design summary:

* Notes are Rescue-Prime commitments `H(DOM_C, sk, r, v)` in an
  incremental Merkle tree of depth 20 (2^20 leaves). The tree is
  maintained with the pure-Python Rescue implementation in
  `fortress/rescue.py`, which is byte-identical to the Rust
  Rp64_256 the STARK proves with (cross-verified in tests against
  the `stark_runner` binary — the pool root maintained here equals
  the root the prover proves against).
* `deposit` moves FYX from an account into the pool account
  (`pool_address()`, an ordinary entry of `state["balances"]`, so the
  core supply-conservation check keeps holding) and inserts the
  depositor's note commitment.
* `spend` / `withdraw` verify a Winterfell STARK proof through the
  Rust bridge (`fortress/stark_lab.py` → `stark_runner`), check the
  nullifier is unused and the proven root is inside the known-roots
  window, then apply: nullifier recorded, output (change) commitment
  inserted, and — for withdraw — the public payout credited to the
  recipient account the proof's public inputs are bound to.
* Verifier placement is the design doc's devnet choice: Rust bridge
  subprocess. If the bridge is missing or crashes, verification
  FAILS CLOSED — the operation is rejected, never accepted.
* Public accounting invariant, asserted after every operation:
      balances[pool_address] == total_in - total_out - fees
  where `total_in` sums deposits, `total_out` sums withdraw payouts,
  and `fees` sums the proof fees (each spend/withdraw's public `fee`)
  that left the pool into `state["fee_pool"]`. Note values themselves
  are hidden, so this public identity — not a sum over notes — is
  the conservation statement the ledger can check.

The output note of a spend/withdraw always belongs to the input
note's owner (the AIR binds it to the same `sk`): this 1-in/1-out
statement does not express a shielded transfer to a *different*
owner's key. See the implementation doc's remaining-gaps section.
"""
from __future__ import annotations

import copy
import re

from . import rescue, stark_lab
from .core import Reject, MAX_AMOUNT, MIN_FEE
from .crypto import digest

POOL_DEPTH = 20
ROOT_WINDOW = 100
MAX_NOTE_VALUE = 2**32 - 1  # note values are range-proven below 2^32
_ADDRESS_RE = re.compile(r"fort1[0-9a-f]{40}\Z")
_HEX64_RE = re.compile(r"[0-9a-f]{64}\Z")
_DECIMAL_RE = re.compile(r"[0-9]+\Z")

_POOL_KINDS = ("stark_deposit", "stark_spend", "stark_withdraw")


def pool_address() -> str:
    """Ledger account holding the pool's FYX (an ordinary balance)."""
    return "fort1" + digest({"fortyx": "stark-pool/v1"})[:40]


POOL_ADDRESS = pool_address()


def recipient_id(address: str) -> int:
    """Field-element identifier binding a payout to a ledger account.

    The address bytes are packed into field elements (7-byte
    little-endian chunks) and hashed with Rescue `hash_elements`;
    element 0 of the digest is the identifier proofs must carry in
    their public inputs for a payout to `address`.
    """
    if not isinstance(address, str) or _ADDRESS_RE.fullmatch(address) is None:
        raise Reject("invalid stark recipient address")
    data = address.encode("ascii")
    elems = [int.from_bytes(data[i:i + 7], "little") for i in range(0, len(data), 7)]
    return rescue.hash_elements(elems)[0]


def note_commitment(sk: int, r: int, v: int) -> tuple:
    """Commitment digest for a note opening (same as the Rust side)."""
    return rescue.commitment(sk, r, v)


def note_nullifier(sk: int, leaf_index: int) -> tuple:
    """Nullifier digest for a note at `leaf_index` (same as Rust)."""
    return rescue.nullifier(sk, leaf_index)


# DIGEST ENCODING (state is JSON-canonical: digests are hex strings)
# ===============================================================================================

def digest_hex(digest_tuple) -> str:
    """Encode a 4-element digest as 64 lowercase hex chars."""
    return "".join(f"{int(x):016x}" for x in digest_tuple)


def digest_from_hex(text) -> tuple:
    """Decode a 64-hex-char digest; Reject on any malformed input."""
    if not isinstance(text, str) or _HEX64_RE.fullmatch(text) is None:
        raise Reject("malformed stark digest")
    out = tuple(int(text[i:i + 16], 16) for i in range(0, 64, 16))
    if any(x >= rescue.MODULUS for x in out):
        raise Reject("stark digest element out of field range")
    return out


def _digest_tuple(value, name: str) -> tuple:
    if (not isinstance(value, (list, tuple)) or len(value) != 4
            or any(type(x) is not int or not 0 <= x < rescue.MODULUS for x in value)):
        raise Reject(f"malformed stark {name}")
    return tuple(value)


# POOL STATE
# ===============================================================================================

def _pool(state: dict) -> dict:
    pool = state.get("stark_pool")
    if not isinstance(pool, dict):
        raise Reject("stark pool not initialized")
    return pool


def init_pool(state: dict, *, depth: int = POOL_DEPTH, root_window: int = ROOT_WINDOW) -> dict:
    """Initialize the pool inside a ledger state (bootstrap step).

    Creates `state["stark_pool"]` and the pool's (zero) balance entry.
    The empty-tree root is the first known root.
    """
    if "stark_pool" in state:
        raise Reject("stark pool already initialized")
    if type(depth) is not int or not 1 <= depth <= 20:
        raise Reject("invalid stark pool depth")
    if type(root_window) is not int or root_window < 1:
        raise Reject("invalid stark root window")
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
        "fees": 0,
    }
    state["stark_pool"] = pool
    state["balances"].setdefault(POOL_ADDRESS, 0)
    return pool


def pool_state_root(state: dict) -> str:
    """Deterministic root of the pool state alone (for replay checks)."""
    return digest({"stark_pool": _pool(state)})


def _zeros(pool: dict) -> list:
    return rescue.zero_roots(pool["depth"])


def _insert(pool: dict, leaf: tuple) -> int:
    """Append a commitment to the tree; returns its leaf index."""
    depth = pool["depth"]
    if pool["leaf_count"] >= (1 << depth):
        raise Reject("stark pool tree is full")
    zeros = _zeros(pool)
    frontier = [digest_from_hex(x) for x in pool["frontier"]]
    index = pool["leaf_count"]
    node = leaf
    for level in range(depth):
        if (index >> level) & 1 == 0:
            frontier[level] = node
            node = rescue.merge(node, zeros[level])
        else:
            node = rescue.merge(frontier[level], node)
    pool["frontier"] = [digest_hex(x) for x in frontier]
    pool["leaves"].append(digest_hex(leaf))
    pool["leaf_count"] = index + 1
    pool["root"] = digest_hex(node)
    roots = pool["roots"]
    roots.append(pool["root"])
    del roots[:max(0, len(roots) - pool["root_window"])]
    return index


def _subtree_root(pool: dict, level: int, start: int, zeros: list) -> tuple:
    leaves = pool["leaves"]
    count = pool["leaf_count"]
    if start >= count:
        return zeros[level]
    if level == 0:
        return digest_from_hex(leaves[start])
    mid = start + (1 << (level - 1))
    return rescue.merge(
        _subtree_root(pool, level - 1, start, zeros),
        _subtree_root(pool, level - 1, mid, zeros),
    )


def auth_path(state: dict, leaf_index: int) -> list:
    """Authentication path (list of digests) for an inserted leaf."""
    pool = _pool(state)
    if type(leaf_index) is not int or not 0 <= leaf_index < pool["leaf_count"]:
        raise Reject("stark leaf index out of range")
    zeros = _zeros(pool)
    return [
        _subtree_root(pool, level, ((leaf_index >> level) ^ 1) << level, zeros)
        for level in range(pool["depth"])
    ]


def tree_root_from_leaves(state: dict) -> tuple:
    """Full root recomputation from the leaf list (cross-checks the
    incremental frontier root maintained by `_insert`)."""
    pool = _pool(state)
    return _subtree_root(pool, pool["depth"], 0, _zeros(pool))


def build_witness(state: dict, *, sk: int, r_in: int, v_in: int, leaf_index: int,
                  r_out: int, v_out: int, fee: int, payout: int = 0,
                  recipient: int = 0) -> dict:
    """Assemble a CLI witness dict for a note held in this pool.

    This is the user/prover-side helper: it takes the authentication
    path from the pool state and leaves public-input derivation to
    the Rust prover.
    """
    pool = _pool(state)
    path = auth_path(state, leaf_index)
    return {
        "sk": str(sk), "r_in": str(r_in), "v_in": v_in,
        "r_out": str(r_out), "v_out": v_out, "fee": fee,
        "payout": payout, "recipient": str(recipient),
        "leaf_index": leaf_index, "depth": pool["depth"],
        "path": [[str(x) for x in d] for d in path],
    }


# PUBLIC INPUTS
# ===============================================================================================

def _parse_decimal(value, name: str) -> int:
    if not isinstance(value, str) or _DECIMAL_RE.fullmatch(value) is None:
        raise Reject(f"malformed stark public inputs ({name})")
    return int(value)


def _parse_pi_digest(value, name: str) -> tuple:
    if not isinstance(value, list) or len(value) != 4:
        raise Reject(f"malformed stark public inputs ({name})")
    out = tuple(_parse_decimal(x, name) for x in value)
    if any(x >= rescue.MODULUS for x in out):
        raise Reject(f"malformed stark public inputs ({name} out of field)")
    return out


def parse_public_inputs(public_inputs) -> dict:
    """Strictly parse the CLI-format public-input dict.

    Exact key set, digests as 4 decimal strings, scalars as decimal
    strings, depth as an int — anything else is malformed and the
    operation is rejected before any verification is attempted.
    """
    if not isinstance(public_inputs, dict) or set(public_inputs) != {
            "root", "nullifier", "out_commitment", "fee", "payout", "recipient", "depth"}:
        raise Reject("malformed stark public inputs")
    depth = public_inputs["depth"]
    if type(depth) is not int or not 1 <= depth <= 20:
        raise Reject("malformed stark public inputs (depth)")
    fee = _parse_decimal(public_inputs["fee"], "fee")
    payout = _parse_decimal(public_inputs["payout"], "payout")
    recipient = _parse_decimal(public_inputs["recipient"], "recipient")
    if fee > MAX_NOTE_VALUE or payout > MAX_NOTE_VALUE or recipient >= rescue.MODULUS:
        raise Reject("malformed stark public inputs (scalar range)")
    return {
        "root": _parse_pi_digest(public_inputs["root"], "root"),
        "nullifier": _parse_pi_digest(public_inputs["nullifier"], "nullifier"),
        "out_commitment": _parse_pi_digest(public_inputs["out_commitment"], "out_commitment"),
        "fee": fee, "payout": payout, "recipient": recipient, "depth": depth,
    }


# VERIFICATION (fail-closed Rust bridge)
# ===============================================================================================

def _verify_or_reject(proof_hex, public_inputs) -> None:
    if (not isinstance(proof_hex, str) or not proof_hex or len(proof_hex) % 2
            or len(proof_hex) > 1_000_000
            or any(c not in "0123456789abcdef" for c in proof_hex)):
        raise Reject("malformed stark proof")
    try:
        valid = stark_lab.verify_proof(proof_hex, public_inputs)
    except stark_lab.StarkLabError as exc:
        # The verifier bridge itself is unavailable: FAIL CLOSED.
        raise Reject(f"stark verifier unavailable, rejecting (fail-closed): {exc}") from exc
    if not valid:
        raise Reject("invalid stark proof")


def _check_root_and_nullifier(pool: dict, pi: dict) -> None:
    if digest_hex(pi["root"]) not in pool["roots"]:
        raise Reject("unknown or stale stark root")
    if digest_hex(pi["nullifier"]) in pool["nullifiers"]:
        raise Reject("stark nullifier already spent")


def _assert_invariant(state: dict, pool: dict) -> None:
    expected = pool["total_in"] - pool["total_out"] - pool["fees"]
    if state["balances"].get(POOL_ADDRESS, 0) != expected:
        raise Reject("stark pool accounting invariant violated")


# OPERATIONS (internal: full checks first, then infallible mutation)
# ===============================================================================================

def _apply_deposit(state: dict, from_account: str, amount: int, commitment) -> int:
    pool = _pool(state)
    if type(amount) is not int or not 1 <= amount <= MAX_NOTE_VALUE:
        raise Reject("stark deposit amount out of note range")
    leaf = _digest_tuple(commitment, "commitment")
    if pool["leaf_count"] >= (1 << pool["depth"]):
        raise Reject("stark pool tree is full")
    if state["balances"].get(from_account, 0) < amount:
        raise Reject("insufficient balance for stark deposit")
    state["balances"][from_account] -= amount
    state["balances"][POOL_ADDRESS] = state["balances"].get(POOL_ADDRESS, 0) + amount
    pool["total_in"] += amount
    index = _insert(pool, leaf)
    _assert_invariant(state, pool)
    return index


def _apply_spend(state: dict, proof_hex, public_inputs) -> None:
    pool = _pool(state)
    pi = parse_public_inputs(public_inputs)
    if pi["depth"] != pool["depth"]:
        raise Reject("stark depth mismatch")
    if pi["payout"] != 0 or pi["recipient"] != 0:
        raise Reject("stark spend must not carry a payout or recipient")
    _check_root_and_nullifier(pool, pi)
    if pool["leaf_count"] >= (1 << pool["depth"]):
        raise Reject("stark pool tree is full")
    if state["balances"].get(POOL_ADDRESS, 0) < pi["fee"]:
        raise Reject("stark pool balance underflow")
    _verify_or_reject(proof_hex, public_inputs)
    pool["nullifiers"].append(digest_hex(pi["nullifier"]))
    _insert(pool, pi["out_commitment"])
    state["balances"][POOL_ADDRESS] -= pi["fee"]
    state["fee_pool"] += pi["fee"]
    pool["fees"] += pi["fee"]
    _assert_invariant(state, pool)


def _apply_withdraw(state: dict, proof_hex, public_inputs, recipient_account: str) -> None:
    pool = _pool(state)
    if not isinstance(recipient_account, str) or _ADDRESS_RE.fullmatch(recipient_account) is None:
        raise Reject("invalid stark recipient address")
    pi = parse_public_inputs(public_inputs)
    if pi["depth"] != pool["depth"]:
        raise Reject("stark depth mismatch")
    if pi["payout"] < 1:
        raise Reject("stark withdraw requires a public payout")
    if pi["recipient"] != recipient_id(recipient_account):
        raise Reject("stark recipient binding mismatch")
    _check_root_and_nullifier(pool, pi)
    if pool["leaf_count"] >= (1 << pool["depth"]):
        raise Reject("stark pool tree is full")
    if state["balances"].get(POOL_ADDRESS, 0) < pi["payout"] + pi["fee"]:
        raise Reject("stark pool balance underflow")
    if state["balances"].get(recipient_account, 0) > MAX_AMOUNT - pi["payout"]:
        raise Reject("stark payout balance overflow")
    _verify_or_reject(proof_hex, public_inputs)
    pool["nullifiers"].append(digest_hex(pi["nullifier"]))
    _insert(pool, pi["out_commitment"])
    state["balances"][POOL_ADDRESS] -= pi["payout"] + pi["fee"]
    state["balances"][recipient_account] = \
        state["balances"].get(recipient_account, 0) + pi["payout"]
    state["fee_pool"] += pi["fee"]
    pool["total_out"] += pi["payout"]
    pool["fees"] += pi["fee"]
    _assert_invariant(state, pool)


# OPERATIONS (public: draft-swap, following the bridge precedent)
# ===============================================================================================

def deposit(state: dict, from_account: str, amount: int, commitment) -> int:
    """Deposit `amount` of FYX from `from_account` into the pool and
    insert the note `commitment` (a 4-int digest, e.g. from
    `note_commitment(sk, r, amount)`). Returns the leaf index."""
    draft = copy.deepcopy(state)
    index = _apply_deposit(draft, from_account, amount, commitment)
    state.clear()
    state.update(draft)
    return index


def spend(state: dict, proof_hex, public_inputs) -> None:
    """Apply a shielded spend proof (payout must be 0). Rejects with
    NO state change on any failure."""
    draft = copy.deepcopy(state)
    _apply_spend(draft, proof_hex, public_inputs)
    state.clear()
    state.update(draft)


def withdraw(state: dict, proof_hex, public_inputs, recipient_account: str) -> None:
    """Apply a withdraw proof: pay the public payout to
    `recipient_account` (bound by the proof's recipient identifier)
    and insert the change commitment. Rejects atomically."""
    draft = copy.deepcopy(state)
    _apply_withdraw(draft, proof_hex, public_inputs, recipient_account)
    state.clear()
    state.update(draft)


# TX DISPATCH (called from core.apply_tx once the parent applies the
# patch in docs/ZK_STARK_IMPL_20261117.md; mirrors apply_bridge)
# ===============================================================================================

def apply_stark(state: dict, tx: dict, *, block_height: int, genesis_hash: str | None) -> None:
    """Apply a stark-pool transaction atomically after core auth/nonce
    checks. Requires an FYX genesis (validator registry), following
    the bridge precedent — this also keeps the ledger on the serial
    execution path of fortress/parallel.py, whose sparse projections
    do not model pool state."""
    if "registry" not in state or not state["registry"]:
        raise Reject("stark pool requires a fresh FYX genesis (validator registry)")
    if "stark_pool" not in state:
        raise Reject("stark pool not initialized")
    if tx["recipient"] != tx["sender"] or type(tx["policy"]) is not dict:
        raise Reject("stark transactions require signed self-recipient and policy object")
    sender = tx["sender"]
    kind = tx["kind"]
    amount = tx["amount"]
    if type(amount) is not int or not 0 <= amount <= MAX_AMOUNT:
        raise Reject("invalid stark amount")
    balance = state["balances"].get(sender, 0)
    if balance < MIN_FEE or state["fee_pool"] >= MAX_AMOUNT:
        raise Reject("insufficient stark fee balance")
    draft = copy.deepcopy(state)
    p = tx["policy"]

    if kind == "stark_deposit":
        if set(p) != {"commitment"}:
            raise Reject("stark_deposit requires exactly a commitment policy")
        commitment = digest_from_hex(p["commitment"])
        if amount <= 0 or balance < amount + MIN_FEE:
            raise Reject("invalid stark deposit amount or insufficient balance")
        _apply_deposit(draft, sender, amount, commitment)
    elif kind == "stark_spend":
        if set(p) != {"proof", "public_inputs"}:
            raise Reject("stark_spend requires proof and public_inputs policy")
        if amount != 0:
            raise Reject("stark_spend amount must be zero")
        _apply_spend(draft, p["proof"], p["public_inputs"])
    elif kind == "stark_withdraw":
        if set(p) != {"proof", "public_inputs", "recipient"}:
            raise Reject("stark_withdraw requires proof, public_inputs and recipient policy")
        if amount != 0:
            raise Reject("stark_withdraw amount must be zero")
        _apply_withdraw(draft, p["proof"], p["public_inputs"], p["recipient"])
    else:
        raise Reject("unknown stark operation")
    draft["balances"][sender] = draft["balances"].get(sender, 0) - MIN_FEE
    draft["fee_pool"] += MIN_FEE
    if draft["fee_pool"] > MAX_AMOUNT:
        raise Reject("stark fee pool overflow")
    draft["nonces"][sender] = tx["nonce"]
    state.clear()
    state.update(draft)
