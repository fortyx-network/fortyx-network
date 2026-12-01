"""Native constant-product AMM for the FORTYX research devnet.

RESEARCH DEVNET ONLY -- UNAUDITED, NO REAL ASSETS.  This module adds a
Uniswap-v2-style automated market maker as native ledger transactions,
following the `fortress/bridge.py` / `fortress/stark_pool.py` precedent:
a self-contained module operating on the ledger state dict, dispatched
from `core.apply_tx` via :func:`apply_amm`.

ASSET INVESTIGATION (what actually exists at ledger level)
-----------------------------------------------------------
* ``FYX``  -- the native coin, held in ``state["balances"]`` (fort1
  accounts).  The only asset of the native ledger.
* ``WFYX`` -- the EVM sub-ledger's balance unit (chain 913702), held in
  ``state["evm_balances"]`` (0x accounts).  It enters the sub-ledger 1:1
  from native FYX via the ``evm_fund`` tx kind or via ``bridge_mint``
  (escrow-backed wrapped FYX), and moves inside the sub-ledger with
  EIP-1559 envelopes.  It is a distinct ledger asset from native FYX.
* FORTE contracts can keep token-like numbers in contract storage, but
  those are NOT ledger balances (native transfers to contracts are
  disabled in core) and cannot collateralise a native AMM.
* There is no multi-asset issuance / token registry (see
  ``fortress/forte_remaining.py``: first-class multi-asset issuance is
  an open research item).

So exactly two fungible ledger assets exist, and exactly one pair can
be created today: FYX/WFYX.  Pool creation is nevertheless generic
over the :data:`ASSETS` registry: registering a future native asset
(one entry plus its ledger) makes it pairable with no change to the
pool mechanics.

DESIGN
------
* Reserves are REAL ledger balances: each pool owns one account per
  asset ledger (a fort1 account in ``balances`` for native assets, a
  0x account in ``evm_balances`` for EVM-sub-ledger assets), derived
  deterministically from the pool id.  Reserves are always read from
  those accounts, never shadow-tracked, so "reserve == balance" holds
  by construction (stray transfers into a pool account are donations
  to its LPs, as in Uniswap v2).  LP shares are claims on the
  reserves, tracked in ``state["amm_pools"]``; they are not base
  units, so core's supply-conservation check is unaffected.
* Curve: ``x * y = k`` with a 0.3% swap fee kept in the pool
  (``amount_out = in*997*reserve_out // (reserve_in*1000 + in*997)``),
  so k strictly grows on every swap and the growth accrues to LPs.
* Shares: first deposit mints ``isqrt(a*b) - MIN_LIQUIDITY`` with
  ``MIN_LIQUIDITY`` (1000) shares locked forever under the pool's own
  native account (the standard inflation-attack guard); later deposits
  mint ``min(a*total//ra, b*total//rb)``; withdrawals pay the pro-rata
  floor of both reserves.  All arithmetic is integer-exact (Python
  ints, ``math.isqrt``); no floats anywhere in a state transition.
* Slippage protection is enforced in-state: swaps carry ``min_out``,
  liquidity ops carry ``min_shares`` / ``min_a`` / ``min_b``; a swap
  may also carry ``max_height`` (reject after that block height).
  Violations reject the whole transaction with no state change
  (draft-swap, exactly like the bridge).
* EVM-ledger legs use the sender's LINKED EVM address
  (``state["amm_evm_links"]``): the first AMM transaction that touches
  an EVM asset records the ``evm_address`` from its policy; later
  transactions must match it.  This mirrors the bridge precedent,
  where a lock record binds owner <-> dest_evm and `bridge_burn`
  debits that address on the native owner's signature alone.  The
  residual first-link race is a documented devnet limitation (see
  docs/AMM_SWAP_20261118.md); an ECDSA co-signature would be the
  stronger binding and is future work.
* AMM transactions are self-addressed (recipient == sender), carry the
  standard fixed MIN_FEE, and are signed with the chain's usual
  schemes (ML-DSA-65 on FYX geneses).  In the parallel/exec engines
  the amm_* kinds are serial barriers (registered in
  `fortress/parallel_exec.py`), like the bridge and STARK families.
"""
from __future__ import annotations

import copy
import math

from .core import Reject, MAX_AMOUNT, MIN_FEE
from .crypto import digest

# ---------------------------------------------------------------------------
# Constants and the asset registry
# ---------------------------------------------------------------------------

FEE_NUMERATOR = 997            # 0.3% swap fee, kept in the pool
FEE_DENOMINATOR = 1000
FEE_BPS = 30                   # the same fee expressed in basis points
MIN_LIQUIDITY = 1000           # shares locked forever on first deposit

AMM_KINDS = ("amm_create_pool", "amm_add_liquidity",
             "amm_remove_liquidity", "amm_swap")

# The fungible assets that exist at ledger level today.  "ledger" names
# the state dict that holds the asset's balances; pool mechanics below
# are written against this registry only, so a future native asset is
# one registry entry away from being pairable.
ASSETS = {
    "FYX": {"ledger": "native",
            "label": "FORTYX native coin (state['balances'], fort1 accounts)"},
    "WFYX": {"ledger": "evm",
             "label": "EVM sub-ledger (chain 913702) wrapped FYX "
                      "(state['evm_balances'], 0x accounts)"},
}

_LEDGER_FIELD = {"native": "balances", "evm": "evm_balances"}


def _ledger_field(asset: str) -> str:
    return _LEDGER_FIELD[ASSETS[asset]["ledger"]]


def _balance(state: dict, asset: str, account: str) -> int:
    return state[_ledger_field(asset)].get(account, 0)


def _credit(state: dict, asset: str, account: str, amount: int) -> None:
    field = _ledger_field(asset)
    if state[field].get(account, 0) > MAX_AMOUNT - amount:
        raise Reject("amm balance overflow")
    state[field][account] = state[field].get(account, 0) + amount


def _debit(state: dict, asset: str, account: str, amount: int) -> None:
    field = _ledger_field(asset)
    if state[field].get(account, 0) < amount:
        raise Reject("insufficient amm funds")
    state[field][account] = state[field].get(account, 0) - amount


# ---------------------------------------------------------------------------
# Deterministic identifiers / pool accounts
# ---------------------------------------------------------------------------

def pool_id_for(asset_a: str, asset_b: str) -> str:
    """Canonical pool id for an unordered pair of registered assets."""
    if asset_a not in ASSETS or asset_b not in ASSETS:
        raise Reject("unknown amm asset")
    if asset_a == asset_b:
        raise Reject("amm pool needs two distinct assets")
    a, b = sorted((asset_a, asset_b))
    return digest({"fortyx": "amm-pair/v1", "asset_a": a, "asset_b": b})


def pool_native_account(pool_id: str) -> str:
    """The pool's account on the native ledger (fort1 format)."""
    return "fort1" + digest({"fortyx": "amm-pool/v1", "pool": pool_id})[:40]


def pool_evm_account(pool_id: str) -> str:
    """The pool's account on the EVM sub-ledger (0x format)."""
    return "0x" + digest({"fortyx": "amm-pool-evm/v1", "pool": pool_id})[:40]


def pool_account(asset: str, pool_id: str) -> str:
    if ASSETS[asset]["ledger"] == "native":
        return pool_native_account(pool_id)
    return pool_evm_account(pool_id)


def reserve(state: dict, pool: dict, asset: str) -> int:
    """A pool's reserve of `asset`: the pool account's actual balance."""
    return _balance(state, asset, pool_account(asset, pool["id"]))


# ---------------------------------------------------------------------------
# Quotes (pure functions; the router surface of this module)
# ---------------------------------------------------------------------------

def get_amount_out(amount_in: int, reserve_in: int, reserve_out: int) -> int:
    """Output for an exact input, 0.3% fee taken inside the pool."""
    if type(amount_in) is not int or amount_in <= 0:
        raise Reject("amm quote needs a positive integer input")
    if reserve_in <= 0 or reserve_out <= 0:
        raise Reject("amm pool has no liquidity")
    return (amount_in * FEE_NUMERATOR * reserve_out) // (
        reserve_in * FEE_DENOMINATOR + amount_in * FEE_NUMERATOR)


def get_amount_in(amount_out: int, reserve_in: int, reserve_out: int) -> int:
    """Input required for an exact output (rounds up, Uniswap-style)."""
    if type(amount_out) is not int or amount_out <= 0:
        raise Reject("amm quote needs a positive integer output")
    if reserve_in <= 0 or reserve_out <= 0:
        raise Reject("amm pool has no liquidity")
    if amount_out >= reserve_out:
        raise Reject("amm output meets or exceeds the reserve")
    return (reserve_in * amount_out * FEE_DENOMINATOR) // (
        (reserve_out - amount_out) * FEE_NUMERATOR) + 1


def quote_add_liquidity(pool: dict, reserve_a: int, reserve_b: int,
                        amount_a: int, amount_b: int) -> int:
    """Shares a deposit of (amount_a, amount_b) would mint right now."""
    total = pool["total_shares"]
    if total == 0:
        root = math.isqrt(amount_a * amount_b)
        if root <= MIN_LIQUIDITY:
            raise Reject("initial liquidity below the minimum-liquidity lock")
        return root - MIN_LIQUIDITY
    if reserve_a <= 0 or reserve_b <= 0:
        raise Reject("amm pool has no liquidity")
    return min(amount_a * total // reserve_a, amount_b * total // reserve_b)


def quote_remove_liquidity(pool: dict, reserve_a: int, reserve_b: int,
                           shares: int) -> tuple[int, int]:
    """(amount_a, amount_b) a burn of `shares` would pay out right now."""
    total = pool["total_shares"]
    if total <= 0 or shares <= 0:
        raise Reject("amm quote needs a live pool and positive shares")
    return (shares * reserve_a // total, shares * reserve_b // total)


def spot_price(pool: dict, reserve_a: int, reserve_b: int,
               asset_in: str) -> tuple[int, int]:
    """Marginal price of asset_in in units of the other asset, as an
    exact (numerator, denominator) pair — no floats."""
    if asset_in == pool["asset_a"]:
        return (reserve_b, reserve_a)
    if asset_in == pool["asset_b"]:
        return (reserve_a, reserve_b)
    raise Reject("asset is not in this pool")


def price_impact_bps(amount_in: int, reserve_in: int, reserve_out: int) -> int:
    """Execution-vs-spot shortfall of a swap, in basis points (display
    helper for APIs; integer arithmetic, floor)."""
    out = get_amount_out(amount_in, reserve_in, reserve_out)
    if amount_in <= 0 or reserve_in <= 0:
        raise Reject("amm quote needs liquidity and a positive input")
    return 10000 - (out * reserve_in * 10000) // (amount_in * reserve_out)


def find_pool(state: dict, asset_a: str, asset_b: str) -> dict | None:
    pid = pool_id_for(asset_a, asset_b)
    return state.get("amm_pools", {}).get(pid)


def quote_path(state: dict, assets_path: list[str], amount_in: int) -> int:
    """Chain get_amount_out across a path of assets [A, B, C, ...].

    Direct pairs only where pools exist; with today's registry the
    only possible path has a single hop (FYX <-> WFYX).  Raises Reject
    if any hop has no pool.
    """
    if type(assets_path) is not list or len(assets_path) < 2:
        raise Reject("amm path needs at least two assets")
    amount = amount_in
    for asset_in, asset_out in zip(assets_path, assets_path[1:]):
        pool = find_pool(state, asset_in, asset_out)
        if pool is None:
            raise Reject("no amm pool for path hop")
        amount = get_amount_out(
            amount,
            reserve(state, pool, asset_in),
            reserve(state, pool, asset_out))
    return amount


# ---------------------------------------------------------------------------
# State transition (called from core.apply_tx after auth/nonce checks)
# ---------------------------------------------------------------------------

def _pint(policy: dict, key: str) -> int:
    value = policy.get(key)
    if type(value) is not int or value < 0 or value > MAX_AMOUNT:
        raise Reject(f"invalid amm {key}")
    return value


def _pool_or_reject(pools: dict, policy: dict) -> dict:
    pid = policy.get("pool_id")
    if type(pid) is not str:
        raise Reject("amm policy needs a pool_id")
    pool = pools.get(pid)
    if pool is None:
        raise Reject("unknown amm pool")
    return pool


def _resolve_evm_account(state: dict, sender: str, policy: dict) -> str:
    """The sender's EVM-sub-ledger account for EVM-ledger legs.

    First use records the policy's evm_address as the sender's link;
    later uses must match the recorded link exactly.
    """
    from .evm_primitives import validate_address
    links = state.setdefault("amm_evm_links", {})
    provided = policy.get("evm_address")
    linked = links.get(sender)
    if provided is not None:
        if not validate_address(provided) or provided.lower() == "0x" + "00" * 20:
            raise Reject("invalid amm EVM address")
        provided = provided.lower()
        if linked is not None and provided != linked:
            raise Reject("EVM address does not match the linked address")
        if linked is None:
            links[sender] = provided
        return provided
    if linked is None:
        raise Reject("an EVM address must be linked for this amm operation")
    return linked


def _user_account(state: dict, sender: str, policy: dict, asset: str) -> str:
    if ASSETS[asset]["ledger"] == "native":
        return sender
    return _resolve_evm_account(state, sender, policy)


def apply_amm(state: dict, tx: dict, *, block_height: int,
              genesis_hash: str | None) -> None:
    """Apply an AMM transaction atomically after core auth/nonce checks.

    Follows the bridge pattern: mutate a draft, then swap, so a
    rejection leaves the input state untouched.
    """
    if tx["recipient"] != tx["sender"] or type(tx["policy"]) is not dict:
        raise Reject("amm transactions require signed self-recipient and policy object")
    sender = tx["sender"]
    kind = tx["kind"]
    amount = tx["amount"]
    if type(amount) is not int or not 0 <= amount <= MAX_AMOUNT:
        raise Reject("invalid amm amount")
    if state["balances"].get(sender, 0) < MIN_FEE or state["fee_pool"] >= MAX_AMOUNT:
        raise Reject("insufficient amm fee balance")
    draft = copy.deepcopy(state)
    pools = draft.setdefault("amm_pools", {})
    p = tx["policy"]
    # The fixed transaction fee is charged first, inside the draft, so
    # every leg's own insufficient-funds check sees the post-fee balance.
    draft["balances"][sender] = draft["balances"].get(sender, 0) - MIN_FEE

    if kind == "amm_create_pool":
        if set(p) != {"asset_a", "asset_b"}:
            raise Reject("amm_create_pool requires exactly asset_a and asset_b")
        if amount != 0:
            raise Reject("amm_create_pool requires amount 0")
        pid = pool_id_for(p["asset_a"], p["asset_b"])
        if pid in pools:
            raise Reject("amm pool already exists")
        asset_a, asset_b = sorted((p["asset_a"], p["asset_b"]))
        pool = {"id": pid, "asset_a": asset_a, "asset_b": asset_b,
                "total_shares": 0, "shares": {}}
        pools[pid] = pool
        for asset in (asset_a, asset_b):
            draft[_ledger_field(asset)].setdefault(pool_account(asset, pid), 0)

    elif kind == "amm_add_liquidity":
        if set(p) not in ({"pool_id", "amount_b", "min_shares"},
                          {"pool_id", "amount_b", "min_shares", "evm_address"}):
            raise Reject("invalid amm_add_liquidity policy")
        pool = _pool_or_reject(pools, p)
        amount_a = amount                       # tx amount is the asset_a leg
        amount_b = _pint(p, "amount_b")
        min_shares = _pint(p, "min_shares")
        if amount_a <= 0 or amount_b <= 0:
            raise Reject("liquidity amounts must be positive")
        reserve_a = reserve(draft, pool, pool["asset_a"])
        reserve_b = reserve(draft, pool, pool["asset_b"])
        total = pool["total_shares"]
        if total == 0:
            shares = quote_add_liquidity(pool, reserve_a, reserve_b,
                                         amount_a, amount_b)
            locked = MIN_LIQUIDITY
        else:
            if reserve_a <= 0 or reserve_b <= 0:
                raise Reject("amm pool has a one-sided reserve")
            # Exact-ratio rule: a deposit must extend the current ratio.
            # A min()-style mint would silently donate the excess leg to
            # the other LPs, so off-ratio deposits are rejected instead.
            if amount_b * reserve_a != amount_a * reserve_b:
                raise Reject("amm deposit must match the pool ratio exactly")
            shares = quote_add_liquidity(pool, reserve_a, reserve_b,
                                         amount_a, amount_b)
            locked = 0
        if shares <= 0 or shares < min_shares:
            raise Reject("liquidity mint below min_shares (slippage)")
        acct_a = _user_account(draft, sender, p, pool["asset_a"])
        acct_b = _user_account(draft, sender, p, pool["asset_b"])
        _debit(draft, pool["asset_a"], acct_a, amount_a)
        _debit(draft, pool["asset_b"], acct_b, amount_b)
        _credit(draft, pool["asset_a"], pool_account(pool["asset_a"], pool["id"]), amount_a)
        _credit(draft, pool["asset_b"], pool_account(pool["asset_b"], pool["id"]), amount_b)
        if locked:
            lock_acct = pool_native_account(pool["id"])
            pool["shares"][lock_acct] = pool["shares"].get(lock_acct, 0) + locked
            pool["total_shares"] += locked
        pool["shares"][sender] = pool["shares"].get(sender, 0) + shares
        pool["total_shares"] += shares

    elif kind == "amm_remove_liquidity":
        if set(p) not in ({"pool_id", "min_a", "min_b"},
                          {"pool_id", "min_a", "min_b", "evm_address"}):
            raise Reject("invalid amm_remove_liquidity policy")
        pool = _pool_or_reject(pools, p)
        shares = amount                         # tx amount is the share count
        min_a = _pint(p, "min_a")
        min_b = _pint(p, "min_b")
        if shares <= 0:
            raise Reject("shares to burn must be positive")
        if pool["shares"].get(sender, 0) < shares:
            raise Reject("insufficient LP shares")
        reserve_a = reserve(draft, pool, pool["asset_a"])
        reserve_b = reserve(draft, pool, pool["asset_b"])
        out_a, out_b = quote_remove_liquidity(pool, reserve_a, reserve_b, shares)
        if out_a < min_a or out_b < min_b:
            raise Reject("liquidity payout below min (slippage)")
        if out_a <= 0 and out_b <= 0:
            raise Reject("liquidity payout is dust")
        acct_a = _user_account(draft, sender, p, pool["asset_a"])
        acct_b = _user_account(draft, sender, p, pool["asset_b"])
        _debit(draft, pool["asset_a"], pool_account(pool["asset_a"], pool["id"]), out_a)
        _debit(draft, pool["asset_b"], pool_account(pool["asset_b"], pool["id"]), out_b)
        _credit(draft, pool["asset_a"], acct_a, out_a)
        _credit(draft, pool["asset_b"], acct_b, out_b)
        remaining = pool["shares"][sender] - shares
        if remaining:
            pool["shares"][sender] = remaining
        else:
            del pool["shares"][sender]
        pool["total_shares"] -= shares

    elif kind == "amm_swap":
        if set(p) not in ({"pool_id", "asset_in", "min_out"},
                          {"pool_id", "asset_in", "min_out", "evm_address"},
                          {"pool_id", "asset_in", "min_out", "max_height"},
                          {"pool_id", "asset_in", "min_out", "evm_address", "max_height"}):
            raise Reject("invalid amm_swap policy")
        pool = _pool_or_reject(pools, p)
        if "max_height" in p:
            if _pint(p, "max_height") < block_height:
                raise Reject("amm swap expired (max_height passed)")
        asset_in = p["asset_in"]
        if asset_in not in (pool["asset_a"], pool["asset_b"]):
            raise Reject("asset_in is not one of the pool assets")
        asset_out = pool["asset_b"] if asset_in == pool["asset_a"] else pool["asset_a"]
        min_out = _pint(p, "min_out")
        amount_in = amount                      # tx amount is the input leg
        if amount_in <= 0:
            raise Reject("swap input must be positive")
        reserve_in = reserve(draft, pool, asset_in)
        reserve_out = reserve(draft, pool, asset_out)
        amount_out = get_amount_out(amount_in, reserve_in, reserve_out)
        if amount_out <= 0 or amount_out >= reserve_out:
            raise Reject("swap output out of range")
        if amount_out < min_out:
            raise Reject("swap output below min_out (slippage)")
        # Invariant, checked explicitly: with the 0.3% fee retained,
        # k = reserve_in * reserve_out can only grow.
        if (reserve_in + amount_in) * (reserve_out - amount_out) < reserve_in * reserve_out:
            raise Reject("amm invariant violated: k decreased")
        acct_in = _user_account(draft, sender, p, asset_in)
        acct_out = _user_account(draft, sender, p, asset_out)
        _debit(draft, asset_in, acct_in, amount_in)
        _credit(draft, asset_in, pool_account(asset_in, pool["id"]), amount_in)
        _debit(draft, asset_out, pool_account(asset_out, pool["id"]), amount_out)
        _credit(draft, asset_out, acct_out, amount_out)

    else:
        raise Reject("unknown amm operation")

    draft["fee_pool"] += MIN_FEE
    if draft["fee_pool"] > MAX_AMOUNT:
        raise Reject("amm fee pool overflow")
    draft["nonces"][sender] = tx["nonce"]
    state.clear()
    state.update(draft)
