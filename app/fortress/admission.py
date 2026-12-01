"""Cheap-first transaction admission (anti signature-verification DoS).

Security hardening 2026-11-17 (Task F, item 1).

Problem: ``fortress.core.apply_tx`` verifies the sender's ML-DSA-65 /
Ed25519 signature *before* it checks the nonce window and the balance.
ML-DSA-65 verification is by far the most expensive step in admission, so an
attacker who can reach an admission surface could burn validator CPU with
transactions that a one-line nonce or balance check would have rejected.

This module is the admission *pre*-check that runs before ``apply_tx`` (and
therefore before any signature verification) on the ingress paths:

- validator proposal handling (``fortress.network`` Node vote / BFT paths,
  via :func:`guard_proposal`);
- the public FYX relay (``fortress.fyx_gateway.DevnetGateway.submit``).

Ordering contract — every check below is O(1)-ish bookkeeping or hashing,
none of them verifies a signature:

1. serialised size cap;
2. exact field schema;
3. chain id and transaction kind allow-list;
4. auth structure shape (types only, no cryptography);
5. sender derivation (address = hash of the public key — cheap) and
   sender/signer binding, mirroring ``apply_tx``;
6. recipient address format;
7. integer range checks (nonce / fee / amount), fee equality;
8. nonce window: the transaction nonce must be exactly the next expected
   nonce for the sender (with in-batch progression for multi-tx proposals);
9. balance precheck for the kinds whose balance rule is a pure function of
   the pre-state (transfer / agent_transfer / evm_fund / stake, and the
   fee-only rule for contract/admin kinds);
10. per-sender rate limit (token bucket; see :class:`SenderRateLimiter`).

Only if all cheap checks pass does the caller proceed to ``apply_tx``,
which performs signature verification and the full state transition. The
precheck NEVER accepts anything ``apply_tx`` would reject on the checked
dimensions; it only rejects earlier and cheaper. Kinds whose balance rule
depends on execution (delegated-staking family) skip step 9 beyond the
generic checks — documented, not silently assumed.

Every rejection is recorded in :mod:`fortress.security_log` with a stable
reason code. Env tuning: ``FORTYX_ADMISSION_MAX_TX_BYTES`` (262144),
``FORTYX_ADMISSION_RATE_PER_MIN`` (6000 — generous lab default; public
relays should pass a stricter limiter explicitly).
"""
from __future__ import annotations

import os
import re
import threading
import time

from .core import CHAIN_ID, MAX_AMOUNT, MIN_FEE, Reject, apply_tx
from .crypto import address, canonical
from . import security_log

_TX_FIELDS = {"chain_id", "kind", "sender", "recipient", "amount", "nonce",
              "fee", "policy", "auth"}
_KINDS = ("transfer", "set_policy", "grant_agent", "revoke_agent",
          "agent_transfer", "agent_call_contract", "deploy_contract",
          "call_contract", "evm_fund", "stake", "unstake", "withdraw_stake",
          "delegate", "undelegate", "withdraw_delegated",
          "distribute_staking_rewards", "claim_staking_rewards",
          "slash_equivocation", "bridge_lock", "bridge_mint", "bridge_burn",
          "bridge_release", "stark_deposit", "stark_spend", "stark_withdraw",
          "stark_v2_deposit", "stark_v2_transfer", "stark_v2_withdraw",
          "amm_create_pool", "amm_add_liquidity", "amm_remove_liquidity", "amm_swap")
_AGENT_KINDS = ("agent_transfer", "agent_call_contract")
_RECIPIENT = re.compile(r"fort1[0-9a-f]{40}")


class _Cheap(Reject):
    """Reject carrying a stable reason code for the security log."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


def _fail(code: str, message: str) -> None:
    raise _Cheap(code, message)


def _int(value: object, name: str, *, zero: bool = True) -> int:
    if type(value) is not int or value < (0 if zero else 1) or value > MAX_AMOUNT:
        _fail("bad_int", f"invalid {name}")
    return value


class SenderRateLimiter:
    """Per-sender token bucket (capacity = burst, refill = per-minute rate)."""

    def __init__(self, *, per_minute: float = 6000.0, burst: float | None = None):
        self.rate = max(0.0, per_minute) / 60.0
        self.burst = max(1.0, burst if burst is not None else per_minute)
        self._lock = threading.Lock()
        self._buckets: dict[str, tuple[float, float]] = {}

    def allow(self, sender: str) -> bool:
        now = time.monotonic()
        with self._lock:
            tokens, last = self._buckets.get(sender, (self.burst, now))
            tokens = min(self.burst, tokens + (now - last) * self.rate)
            if tokens < 1.0:
                self._buckets[sender] = (tokens, now)
                return False
            self._buckets[sender] = (tokens - 1.0, now)
            return True


def _env_float(name: str, default: float) -> float:
    try:
        return float(os.environ.get(name, "") or default)
    except ValueError:
        return default


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, "") or default)
    except ValueError:
        return default


_DEFAULT_LIMITER = SenderRateLimiter(
    per_minute=_env_float("FORTYX_ADMISSION_RATE_PER_MIN", 6000.0))


def max_tx_bytes() -> int:
    return _env_int("FORTYX_ADMISSION_MAX_TX_BYTES", 262_144)


def precheck_tx(state: dict, tx: dict, *, limiter: SenderRateLimiter | None = None,
                expected_nonce: int | None = None,
                check_balance: bool = True,
                key_overlay: dict | None = None) -> None:
    """Run every cheap check for one tx. Raises Reject before any verify.

    ``expected_nonce`` overrides the state nonce (in-batch progression);
    ``check_balance=False`` skips step 9 (used for later same-sender txs in
    a batch, whose balance depends on earlier in-batch effects).
    ``key_overlay`` is the TX-SLIM v2 batch-local registration overlay
    (sender -> (algorithm, public_key)) maintained by
    :func:`precheck_transactions`; it is consulted before the state
    registry by the v2 step 5.
    """
    try:
        _precheck(state, tx, limiter=limiter, expected_nonce=expected_nonce,
                  check_balance=check_balance, key_overlay=key_overlay)
    except _Cheap as exc:
        security_log.record("admission_reject", reason=exc.code,
                            kind=tx.get("kind") if isinstance(tx, dict) else None)
        raise Reject(str(exc)) from exc


_V2_AUTH_SETS = (
    {"algorithm", "signature"},
    {"algorithm", "public_key", "signature"},
    {"algorithm", "signature", "guardian_votes"},
    {"algorithm", "public_key", "signature", "guardian_votes"},
)


def _precheck_v2_auth(state: dict, tx: dict, key_overlay) -> str:
    """TX-SLIM v2 steps 4–5 (design §2.6): auth shape, then key resolution
    WITHOUT cryptography.  Returns the sender.  Resolution order for the
    registry is batch overlay first, then state ``keys``."""
    # 4. auth shape (types only)
    auth = tx["auth"]
    if not isinstance(auth, dict) or set(auth) not in _V2_AUTH_SETS:
        _fail("auth_shape", "invalid auth structure")
    if tx["kind"] in _AGENT_KINDS and "public_key" in auth:
        _fail("auth_shape", "invalid auth structure")
    if not isinstance(auth["algorithm"], str) or not isinstance(auth["signature"], str):
        _fail("auth_shape", "invalid auth field types")
    if "public_key" in auth and not isinstance(auth["public_key"], str):
        _fail("auth_shape", "invalid auth field types")
    sender = tx["sender"]
    if not isinstance(sender, str):
        _fail("sender_binding", "invalid sender")
    # 5. resolution without crypto
    def _entry(addr):
        if key_overlay is not None and addr in key_overlay:
            return key_overlay[addr]
        record = state.get("keys", {}).get(addr)
        if record is None:
            return None
        return (record["algorithm"], record["public_key"])

    ecdsa_on = state.get("ecdsa_mode") == "ecdsa-secp256k1-v1"
    if tx["kind"] in _AGENT_KINDS:
        grant = state.get("agents", {}).get(sender)
        if grant is None:
            _fail("unregistered", "AI agent key not authorized")
        if grant["algorithm"] == "ECDSA-secp256k1" and not ecdsa_on:
            _fail("bad_key", "invalid sender/public key")
    elif "public_key" in auth:
        if auth["algorithm"] == "ECDSA-secp256k1" and not ecdsa_on:
            _fail("bad_key", "invalid sender/public key")
        try:
            signer_addr = address(auth["algorithm"], auth["public_key"])
        except (KeyError, TypeError, ValueError):
            _fail("bad_key", "invalid sender/public key")
        if sender != signer_addr:
            _fail("sender_binding", "public key does not own sender address")
        entry = _entry(sender)
        if entry is not None and entry != (auth["algorithm"], auth["public_key"]):
            _fail("key_mismatch", "public key does not match registered key")
    else:
        entry = _entry(sender)
        if entry is None:
            _fail("unregistered", "sender key not registered")
        if auth["algorithm"] != entry[0]:
            _fail("algorithm_mismatch", "algorithm does not match registered key")
    return sender


def _precheck(state: dict, tx: dict, *, limiter, expected_nonce, check_balance,
              key_overlay=None) -> None:
    # 1. size (serialisation failure is itself a cheap rejection)
    if not isinstance(tx, dict):
        _fail("not_a_dict", "transaction must be an object")
    try:
        size = len(canonical(tx))
    except (TypeError, ValueError):
        _fail("unserialisable", "transaction is not canonical-serialisable")
    if size > max_tx_bytes():
        _fail("oversize", "transaction exceeds admission size cap")
    # evm_raw_transfer has its own envelope; only envelope-level cheap checks
    # are possible without parsing the signed payload (EVM agent's domain).
    if tx.get("kind") == "evm_raw_transfer":
        if set(tx) != {"chain_id", "kind", "raw"} or tx["chain_id"] != CHAIN_ID:
            _fail("evm_envelope", "invalid evm_raw_transfer envelope")
        raw = tx["raw"]
        if not isinstance(raw, str) or not raw.startswith("0x") or len(raw) > 524_288:
            _fail("evm_envelope", "invalid evm raw payload")
        return
    # 2. schema
    if set(tx) != _TX_FIELDS:
        _fail("schema", "unknown or missing tx fields")
    # 3. chain / kind
    if tx["chain_id"] != CHAIN_ID or tx["kind"] not in _KINDS:
        _fail("chain_or_kind", "invalid chain or tx kind")
    # 3.5 TX-SLIM format gate (design §2.1/§2.6): an unknown present
    # tx_format fails closed, exactly as in core.apply_tx.
    if "tx_format" in state and state["tx_format"] != "slim-v2":
        _fail("tx_format", "unknown tx format")
    # 3.6 Native ECDSA gate: an unknown present ecdsa_mode fails
    # closed, exactly as in core.apply_tx; while the flag is absent,
    # ECDSA identities fail at the same resolution points (and with
    # the same errors) as in core (see _precheck_v2_auth and step 5).
    if "ecdsa_mode" in state and state["ecdsa_mode"] != "ecdsa-secp256k1-v1":
        _fail("ecdsa_mode", "unknown ecdsa mode")
    ecdsa_on = state.get("ecdsa_mode") == "ecdsa-secp256k1-v1"
    if state.get("tx_format") == "slim-v2":
        sender = _precheck_v2_auth(state, tx, key_overlay)
    else:
        # 4. auth shape (no cryptography yet)
        auth = tx["auth"]
        if not isinstance(auth, dict) or set(auth) not in (
                {"algorithm", "public_key", "signature"},
                {"algorithm", "public_key", "signature", "guardian_votes"}):
            _fail("auth_shape", "invalid auth structure")
        if not isinstance(auth["algorithm"], str) or not isinstance(auth["public_key"], str) \
                or not isinstance(auth["signature"], str):
            _fail("auth_shape", "invalid auth field types")
        # 5. sender derivation + binding (hash only)
        if auth["algorithm"] == "ECDSA-secp256k1" and not ecdsa_on:
            _fail("bad_key", "invalid sender/public key")
        try:
            signer_addr = address(auth["algorithm"], auth["public_key"])
        except (KeyError, TypeError, ValueError):
            _fail("bad_key", "invalid sender/public key")
        if tx["kind"] not in _AGENT_KINDS and tx["sender"] != signer_addr:
            _fail("sender_binding", "public key does not own sender address")
        sender = tx["sender"]
        if not isinstance(sender, str):
            _fail("sender_binding", "invalid sender")
    # 6. recipient format
    recipient = tx["recipient"]
    if not isinstance(recipient, str) or _RECIPIENT.fullmatch(recipient) is None:
        _fail("recipient", "invalid recipient")
    # 7. integer ranges + fee equality
    _int(tx["nonce"], "nonce", zero=False)
    _int(tx["fee"], "fee")
    if tx["fee"] != MIN_FEE:
        _fail("fee", "fee must equal 1 for this prototype")
    _int(tx["amount"], "amount")
    if not isinstance(tx["policy"], dict):
        _fail("policy", "invalid policy")
    # 8. nonce window (exact next nonce; proposals are for immediate inclusion)
    want = expected_nonce if expected_nonce is not None \
        else state["nonces"].get(sender, 0) + 1
    if tx["nonce"] != want:
        _fail("nonce", "nonce mismatch / replay")
    # 9. balance precheck (pure pre-state rules only)
    if check_balance:
        balance = state["balances"].get(sender, 0)
        kind = tx["kind"]
        if kind in ("transfer", "agent_transfer", "evm_fund"):
            if tx["amount"] <= 0:
                _fail("amount", "invalid transfer amount")
            if balance < tx["amount"] + MIN_FEE:
                _fail("balance", "insufficient funds")
        elif kind == "stake":
            if tx["amount"] <= 0 or balance < tx["amount"] + MIN_FEE:
                _fail("balance", "invalid stake amount or insufficient balance")
        elif kind in ("unstake", "withdraw_stake"):
            if balance < MIN_FEE:
                _fail("balance", "insufficient fee balance")
        elif kind in ("delegate", "undelegate", "withdraw_delegated",
                      "distribute_staking_rewards", "claim_staking_rewards",
                      "slash_equivocation"):
            pass  # balance rule lives in delegated_staking execution; skip
        else:  # contract / admin kinds are amount=0 and fee-only in apply_tx
            if balance < MIN_FEE:
                _fail("balance", "insufficient admin fee")
    # 10. per-sender rate (last cheap gate before signature verification)
    limiter = _DEFAULT_LIMITER if limiter is None else limiter
    if limiter is not None and not limiter.allow(sender):
        _fail("rate", "per-sender admission rate exceeded")


def precheck_transactions(state: dict, txs, *, limiter: SenderRateLimiter | None = None) -> None:
    """Precheck a proposal's tx list with in-batch nonce progression.

    Balance precheck applies to the first tx of each sender in the batch;
    later same-sender txs are nonce-checked only, because their balance
    legitimately depends on earlier in-batch effects (e.g. a stake
    withdrawal funding a transfer). This keeps the precheck free of false
    rejections for batches ``apply_tx`` would accept.
    """
    if not isinstance(txs, list) or not txs:
        raise Reject("batch must contain 1..100 signed transactions")
    if len(txs) > 100:
        raise Reject("batch must contain 1..100 signed transactions")
    nonces: dict[str, int] = {}
    seen: set[str] = set()
    # TX-SLIM v2 batch overlay (design §2.6/D15): registrations carried by
    # earlier txs of this batch are visible to later same-batch step-5
    # resolution, the exact analogue of the nonce progression below.
    key_overlay: dict[str, tuple] = {}
    registered = state.get("keys", {})
    for tx in txs:
        sender = tx.get("sender") if isinstance(tx, dict) else None
        expected = None
        if isinstance(sender, str) and sender in nonces:
            expected = nonces[sender]
        precheck_tx(state, tx, limiter=limiter, expected_nonce=expected,
                    check_balance=sender not in seen, key_overlay=key_overlay)
        if isinstance(sender, str) and isinstance(tx.get("nonce"), int):
            nonces[sender] = tx["nonce"] + 1
            seen.add(sender)
        if isinstance(sender, str) and isinstance(tx, dict) \
                and isinstance(tx.get("auth"), dict) and "public_key" in tx["auth"] \
                and sender not in registered and sender not in key_overlay:
            key_overlay[sender] = (tx["auth"]["algorithm"], tx["auth"]["public_key"])


def guard_proposal(chain: dict, data: dict) -> None:
    """Thin integration hook for network.Node proposal handlers.

    Extracts the transaction list from a vote / BFT proposal envelope and
    runs the cheap admission checks against the node's current state.
    Envelopes without a proposal payload are ignored (their own structural
    checks run in the handlers).
    """
    if not isinstance(data, dict):
        return
    proposal_obj = data.get("proposal")
    if not isinstance(proposal_obj, dict):
        return
    txs = proposal_obj.get("transactions")
    if txs is None:
        return
    precheck_transactions(chain["state"], txs)


def admit_tx(state: dict, tx: dict, *, block_height: int = 1,
             genesis_hash: str | None = None,
             limiter: SenderRateLimiter | None = None) -> None:
    """Precheck (cheap, no signature verification) then ``apply_tx``."""
    precheck_tx(state, tx, limiter=limiter)
    apply_tx(state, tx, block_height=block_height, genesis_hash=genesis_hash)
