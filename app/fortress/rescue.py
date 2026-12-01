"""Pure-Python Rescue Prime (Rp64_256) over the Goldilocks field.

This is a byte-exact re-implementation of `winterfell::crypto::Rp64_256`
(the hash used inside the FORTYX STARK pool proofs): same field
(2^64 - 2^32 + 1), same MDS matrix and round constants (see
`fortress/rescue_constants.py`, generated from the Rust side), same
sponge convention — the first capacity element holds the number of
elements hashed, rate elements are absorbed into state[4..12], one
permutation per filled rate block, digest = state[4..8].

It exists so the Python pool (`fortress/stark_pool.py`) can maintain
the commitment Merkle tree with the SAME function the AIR re-derives
in-proof. Equality with the Rust implementation is not assumed: the
tests in `tests/test_stark_pool_20261117.py` cross-verify
`hash_elements` and Merkle roots against the `stark_runner` binary on
random inputs.

Performance note: a permutation costs on the order of a millisecond
in pure Python. That is fine for devnet pool bookkeeping and tests;
it is not a production prover/verifier path.
"""
from __future__ import annotations

from .rescue_constants import ARK1, ARK2, MDS

MODULUS = 2**64 - 2**32 + 1
INV_ALPHA = 10540996611094048183  # inverse S-box exponent (x -> x^7 inverse)

# Domain separators, identical to rust/fortress-stark/src/note.rs.
DOM_C = 0xC0DE_0001  # note commitments: H(DOM_C, sk, r, v)
DOM_N = 0xC0DE_0002  # nullifiers:       H(DOM_N, sk, leaf_index)

Digest = tuple  # tuple[int, int, int, int]


def _sbox(x: int) -> int:
    return pow(x, 7, MODULUS)


def _inv_sbox(x: int) -> int:
    return pow(x, INV_ALPHA, MODULUS)


def _mds(state: list) -> list:
    return [sum(MDS[i][j] * state[j] for j in range(12)) % MODULUS for i in range(12)]


def apply_permutation(state) -> list:
    """One Rescue-XLIX permutation (7 rounds) on a 12-element state."""
    s = [x % MODULUS for x in state]
    if len(s) != 12:
        raise ValueError('rescue state must have 12 elements')
    for rnd in range(7):
        s = _mds([_sbox(x) for x in s])
        s = [(x + ARK1[rnd][i]) % MODULUS for i, x in enumerate(s)]
        s = _mds([_inv_sbox(x) for x in s])
        s = [(x + ARK2[rnd][i]) % MODULUS for i, x in enumerate(s)]
    return s


def hash_elements(elements) -> Digest:
    """Rp64_256::hash_elements: sponge hash of field elements.

    Mirrors winter-crypto exactly: state[0] = element count, elements
    are ADDED into the rate starting at state[4], a permutation runs
    whenever the rate fills (8 elements) and once more at the end if
    a partial block remains.
    """
    elems = []
    for e in elements:
        if type(e) is not int or not 0 <= e < MODULUS:
            raise ValueError('hash input is not a field element')
        elems.append(e)
    state = [0] * 12
    state[0] = len(elems)
    i = 0
    for e in elems:
        state[4 + i] = (state[4 + i] + e) % MODULUS
        i += 1
        if i % 8 == 0:
            state = apply_permutation(state)
            i = 0
    if i > 0:
        state = apply_permutation(state)
    return (state[4], state[5], state[6], state[7])


def merge(left: Digest, right: Digest) -> Digest:
    """Merkle node hash; equals hash_elements(left ++ right)."""
    return hash_elements(tuple(left) + tuple(right))


def commitment(sk: int, r: int, v: int) -> Digest:
    """Note commitment H(DOM_C, sk, r, v) — same as the Rust side."""
    return hash_elements([DOM_C, sk, r, v])


def nullifier(sk: int, leaf_index: int) -> Digest:
    """Nullifier H(DOM_N, sk, leaf_index) — same as the Rust side."""
    return hash_elements([DOM_N, sk, leaf_index])


def empty_leaf() -> Digest:
    """Digest occupying an empty pool-tree leaf slot: H(0)."""
    return hash_elements([0])


def zero_root(height: int) -> Digest:
    """Root of a completely empty subtree of the given height."""
    node = empty_leaf()
    for _ in range(height):
        node = merge(node, node)
    return node


def zero_roots(depth: int) -> list:
    """[zero_root(0), ..., zero_root(depth)] computed incrementally."""
    out = [empty_leaf()]
    for _ in range(depth):
        out.append(merge(out[-1], out[-1]))
    return out


def root_from_path(leaf: Digest, leaf_index: int, path) -> Digest:
    """Recompute a Merkle root from a leaf and its authentication path."""
    current = tuple(leaf)
    for level, sibling in enumerate(path):
        bit = (leaf_index >> level) & 1
        current = merge(current, sibling) if bit == 0 else merge(sibling, current)
    return current
