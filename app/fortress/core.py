"""Deterministic educational ledger; cryptographically verified quorum certificates.
Network coordinator is in devnet.py; not a production Byzantine fault-tolerant protocol.
"""
from __future__ import annotations
import copy
import re
from .crypto import canonical, digest, address, sign, verify
from .commitments import merkle_root
from .sharding import partition_roots
from .vm import execute_policy, VMFault
from .forte_runtime import execute_atomic_call
from .forte_contract import (verify_program, execute_contract_result, check_invariants, contains_resource_send, derived_address, identifier, typed, CompileError, ContractFault, MAX_GAS)

DOMAIN_TX = b"FORTRESS/DEVNET/TX/V1\0"
DOMAIN_TX_V2 = b"FORTRESS/DEVNET/TX/V2\0"
DOMAIN_VOTE = b"FORTRESS/DEVNET/BLOCK-VOTE/V1\0"
DOMAIN_GUARDIAN = b"FORTRESS/DEVNET/GUARDIAN/V1\0"
DOMAIN_GUARDIAN_V2 = b"FORTRESS/DEVNET/GUARDIAN/V2\0"
DOMAIN_PROPOSAL = b"FORTRESS/DEVNET/PROPOSAL/V1\0"
CHAIN_ID = "fortress-local-devnet-10"  # EVM native-ledger subaccount fork; NEW devnet required
MIN_FEE = 1
UNBONDING_BLOCKS = 12  # Research-only fixed lock time, NOT validator delegation or rewards.
MAX_AMOUNT = 2**63 - 1

class Reject(ValueError):
    """A signed transaction, proposal or certificate was rejected."""


def payload_tx(sender: str, recipient: str, amount: int, nonce: int, *, kind: str = "transfer", policy: dict | None = None) -> dict:
    return {"chain_id": CHAIN_ID, "kind": kind, "sender": sender, "recipient": recipient,
            "amount": amount, "nonce": nonce, "fee": MIN_FEE, "policy": policy or {}}


def create_signed_tx(wallet: dict, recipient: str, amount: int, nonce: int, *, kind: str = "transfer", policy: dict | None = None, owner_address: str | None = None, guardian_wallets: list[dict] | None = None) -> dict:
    tx = payload_tx(owner_address or wallet["address"], recipient, amount, nonce, kind=kind, policy=policy)
    alg = wallet["algorithm"]
    signed_payload = canonical(tx)
    tx["auth"] = {"algorithm": alg, "public_key": wallet["public_key"],
                  "signature": sign(alg, wallet["private_key"], DOMAIN_TX + signed_payload)}
    if guardian_wallets is not None:
        tx["auth"]["guardian_votes"] = [
            {"algorithm": w["algorithm"], "public_key": w["public_key"],
             "signature": sign(w["algorithm"], w["private_key"], DOMAIN_GUARDIAN + signed_payload)}
            for w in guardian_wallets
        ]
    return tx


def create_signed_tx_v2(wallet: dict, recipient: str, amount: int, nonce: int, *, kind: str = "transfer", policy: dict | None = None, owner_address: str | None = None, guardian_wallets: list[dict] | None = None, include_public_key: bool) -> dict:
    """TX-SLIM v2 constructor (docs/TX_SLIM_DESIGN_20261118.md §2.3/§2.4).

    Signs DOMAIN_TX_V2; ``public_key`` is carried only when
    ``include_public_key`` (registration carriage — the account's first
    successful tx, or an idempotent re-carriage).  Guardian votes
    reference guardians by address and sign DOMAIN_GUARDIAN_V2.
    """
    tx = payload_tx(owner_address or wallet["address"], recipient, amount, nonce, kind=kind, policy=policy)
    alg = wallet["algorithm"]
    signed_payload = canonical(tx)
    auth = {"algorithm": alg,
            "signature": sign(alg, wallet["private_key"], DOMAIN_TX_V2 + signed_payload)}
    if include_public_key:
        auth["public_key"] = wallet["public_key"]
    tx["auth"] = auth
    if guardian_wallets is not None:
        tx["auth"]["guardian_votes"] = [
            {"address": address(w["algorithm"], w["public_key"]),
             "signature": sign(w["algorithm"], w["private_key"], DOMAIN_GUARDIAN_V2 + signed_payload)}
            for w in guardian_wallets
        ]
    return tx


def create_auto_signed_tx(keyring: dict[str, dict], recipient: str, amount: int, nonce: int, *,
                          expected_sender: str, kind: str = 'transfer',
                          policy: dict | None = None) -> dict:
    """FORTE v4 client helper: route to an already-owned PQ key and sign.

    Auto-selection NEVER changes the sender/account identity or signs with an
    unregistered alternative. Do not use a stale keyring after account rotation.
    """
    from .crypto_router import select_signature, SignaturePolicyError
    purposes = {'transfer':'transfer', 'deploy_contract':'contract_deploy',
                'call_contract':'contract_call'}
    if kind not in purposes or type(keyring) is not dict or len(keyring) > 8:
        raise Reject('unsupported auto-sign intent/keyring')
    try:
        decision = select_signature(purposes[kind], keyring.keys())
        wallet = keyring[decision.algorithm]
        if not isinstance(wallet, dict) or wallet.get('algorithm') != decision.algorithm:
            raise Reject('selected key algorithm mismatch')
        if wallet.get('address') != expected_sender or address(wallet['algorithm'], wallet['public_key']) != expected_sender:
            raise Reject('auto-sign refused account identity change')
    except (SignaturePolicyError, ValueError, TypeError, KeyError) as exc:
        raise Reject('auto-sign unavailable: ' + str(exc)) from exc
    return create_signed_tx(wallet, recipient, amount, nonce, kind=kind, policy=policy)


def _int(value: object, name: str, *, zero: bool = True) -> int:
    if type(value) is not int or value < (0 if zero else 1) or value > MAX_AMOUNT:
        raise Reject(f"invalid {name}")
    return value


EVM_CONSENSUS_CHAIN_ID = 913702  # NOT the standalone off-chain EVM lab chain ID

# Consensus rule versions (2026-11-17). Chain ID, genesis format and signature
# schemes are unchanged; the rule change requires a FRESH devnet because blocks
# accepted under v1 may be rejected on replay under v2.
#   v1: EIP-1559 subledger accepted if balance >= value + 21000*effective_price
#   v2: Ethereum/revm up-front check: balance >= value + gas_limit*max_fee_per_gas
#       (charged fee is still gas_used(21000)*effective_price, base fee kept in fee_pool)
EVM_RULES_VERSION = 2
PROTOCOL_RULES = {'evm_rules_version': EVM_RULES_VERSION,
                  'evm_upfront_balance_check': 'value + gas_limit * max_fee_per_gas (EIP-1559/revm)',
                  'evm_charged_fee': '21000 * min(max_fee_per_gas, base_fee(1) + max_priority_fee_per_gas)'}


def wrap_evm_transaction(raw: bytes) -> dict:
    """A self-authenticating, EIP-1559 transfer envelope for the native devnet.

    This is NOT full EVM, contract execution, or Ethereum account equivalence.
    EVM balances are a separate deterministic subledger funded by native coins.
    """
    from .evm_signed_lab import recover_eip1559
    from .evm_primitives import parse_data
    if type(raw) is not bytes or not 0 < len(raw) <= 131072:
        raise Reject('invalid EVM envelope size')
    recover_eip1559(raw, expected_chain_id=EVM_CONSENSUS_CHAIN_ID)
    return {'chain_id': CHAIN_ID, 'kind': 'evm_raw_transfer', 'raw': '0x' + raw.hex()}


def _apply_evm_raw(state: dict, tx: dict) -> None:
    from .evm_signed_lab import recover_eip1559, SignedLabFault
    from .evm_primitives import parse_data
    if type(tx) is not dict or set(tx) != {'chain_id','kind','raw'} or \
            tx['chain_id'] != CHAIN_ID or tx['kind'] != 'evm_raw_transfer':
        raise Reject('malformed EVM consensus envelope')
    try:
        raw = parse_data(tx['raw'], maximum=131072)
        if not raw or tx['raw'] != '0x' + raw.hex():
            raise Reject('EVM envelope must be canonical lowercase hex')
        verified = recover_eip1559(raw, expected_chain_id=EVM_CONSENSUS_CHAIN_ID)
    except (SignedLabFault, ValueError) as exc:
        raise Reject('EVM signature/encoding rejected') from exc
    if verified['to'] is None or verified['calldata'] != '0x' or verified['access_list_accounts']:
        raise Reject('only simple EIP-1559 transfers accepted in native devnet')
    sender, recipient = verified['from'].lower(), verified['to'].lower()
    if sender == '0x'+'00'*20 or recipient == '0x'+'00'*20:
        raise Reject('zero address transfer forbidden in research subledger')
    if verified['gas_limit'] < 21000 or verified['max_fee_per_gas'] < 1:
        raise Reject('EVM intrinsic gas/fee cap invalid')
    price = min(verified['max_fee_per_gas'], 1 + verified['max_priority_fee_per_gas'])
    gas_fee = 21000 * price
    amount = verified['value']
    if amount > MAX_AMOUNT or gas_fee > MAX_AMOUNT or amount + gas_fee > MAX_AMOUNT:
        raise Reject('EVM amount/fee exceeds protocol bounds')
    balances = state['evm_balances']; nonces = state['evm_nonces']
    if verified['nonce'] != nonces.get(sender, 0):
        raise Reject('EVM nonce mismatch/replay')
    before = balances.get(sender, 0)
    if before < amount + gas_fee:
        raise Reject('insufficient EVM subledger funds')
    # Rule v2 (Ethereum/revm semantics): the sender must cover the MAXIMUM
    # up-front cost value + gas_limit * max_fee_per_gas before execution.
    if before < amount + verified['gas_limit'] * verified['max_fee_per_gas']:
        raise Reject('insufficient EVM subledger funds for up-front gas_limit*max_fee (rule v2)')
    if sender != recipient and balances.get(recipient, 0) > MAX_AMOUNT - amount:
        raise Reject('EVM balance overflow')
    if state['fee_pool'] > MAX_AMOUNT - gas_fee:
        raise Reject('fee pool overflow')
    from .revm_ledger import backend as _revm_backend
    if _revm_backend() == 'revm-verify':
        # Opt-in: independent revm re-execution must agree exactly (fail closed).
        from .revm_ledger import verify_transfer, RevmLedgerError
        rbefore = balances.get(recipient, 0)
        pre = {'fee_pool': state['fee_pool'], 'accounts': {
            sender: {'balance': before, 'nonce': nonces.get(sender, 0)}}}
        if recipient != sender:
            pre['accounts'][recipient] = {'balance': rbefore, 'nonce': nonces.get(recipient, 0)}
        expected = {'from': sender, 'to': recipient, 'nonce': verified['nonce'], 'value': amount,
                    'gas_used': 21000, 'effective_gas_price': price, 'fee': gas_fee,
                    'fee_pool': state['fee_pool'] + gas_fee,
                    'sender_balance': before - gas_fee if sender == recipient else before - amount - gas_fee,
                    'sender_nonce': verified['nonce'] + 1,
                    'recipient_balance': before - gas_fee if sender == recipient else rbefore + amount}
        try:
            verify_transfer(pre, tx['raw'], expected)
        except (RevmLedgerError, OSError, ValueError, KeyError) as exc:
            raise Reject('revm-verify: ' + str(exc)[:300]) from exc
    # Transactional, deterministic mutation AFTER all validation. Rejection
    # has no effects, including no nonce or fee changes.
    balances[sender] = before - gas_fee if sender == recipient else before - amount - gas_fee
    if sender != recipient:
        balances[recipient] = balances.get(recipient, 0) + amount
    nonces[sender] = verified['nonce'] + 1
    state['fee_pool'] += gas_fee


_AGENT_KINDS = ("agent_transfer", "agent_call_contract")
_V2_AUTH_SETS = (
    {"algorithm", "signature"},
    {"algorithm", "public_key", "signature"},
    {"algorithm", "signature", "guardian_votes"},
    {"algorithm", "public_key", "signature", "guardian_votes"},
)


def _apply_v2_head(state: dict, tx: dict):
    """TX-SLIM v2 auth head (design §2.5 steps 1–4).

    Returns (signer_addr, (alg, pk), pending_registration).  Raises Reject
    with the pinned strings on any failure.
    """
    auth = tx["auth"]
    if not isinstance(auth, dict) or set(auth) not in _V2_AUTH_SETS:
        raise Reject("invalid auth structure")
    if tx["kind"] in _AGENT_KINDS and "public_key" in auth:
        # Agent kinds never carry a key (§2.3): the grant in state is the
        # only resolution source.
        raise Reject("invalid auth structure")
    sender = tx["sender"]
    ecdsa_on = ecdsa_enabled(state)
    pending_registration = None
    if tx["kind"] in _AGENT_KINDS:
        grant = state["agents"].get(sender)
        if grant is None:
            raise Reject("AI agent key not authorized")
        alg, pk = grant["algorithm"], grant["public_key"]
        if auth["algorithm"] != alg:
            raise Reject("invalid sender/public key")
        if alg == ECDSA_ALG and not ecdsa_on:
            raise Reject("invalid sender/public key")
        try:
            signer_addr = address(alg, pk)
        except (KeyError, TypeError, ValueError) as exc:
            raise Reject("invalid sender/public key") from exc
    elif "public_key" in auth:
        if auth["algorithm"] == ECDSA_ALG and not ecdsa_on:
            raise Reject("invalid sender/public key")
        try:
            signer_addr = address(auth["algorithm"], auth["public_key"])
        except (KeyError, TypeError, ValueError) as exc:
            raise Reject("invalid sender/public key") from exc
        if sender != signer_addr:
            raise Reject("public key does not own sender address")
        alg, pk = auth["algorithm"], auth["public_key"]
        entry = state.get("keys", {}).get(sender)
        if entry is None:
            pending_registration = (sender, alg, pk)
        elif entry != {"algorithm": alg, "public_key": pk}:
            raise Reject("public key does not match registered key")
    else:
        entry = state.get("keys", {}).get(sender)
        if entry is None:
            raise Reject("sender key not registered")
        if auth["algorithm"] != entry["algorithm"]:
            raise Reject("algorithm does not match registered key")
        if entry["algorithm"] == ECDSA_ALG and not ecdsa_on:
            raise Reject("invalid signature")
        alg, pk = entry["algorithm"], entry["public_key"]
        signer_addr = sender
    to_sign = {k: v for k, v in tx.items() if k != "auth"}
    signed_payload = canonical(to_sign)
    if not verify(alg, pk, DOMAIN_TX_V2 + signed_payload, auth["signature"]):
        raise Reject("invalid signature")
    current_policy = state["policies"].get(sender, {})
    guardian_threshold = current_policy.get("guardian_threshold", 0)
    votes = auth.get("guardian_votes", [])
    if guardian_threshold:
        guardian_keys = {}
        for g in current_policy["guardians"]:
            if g["algorithm"] == ECDSA_ALG and not ecdsa_on:
                # Mirrors the Rust by-address resolution, which skips
                # identities it cannot resolve: while ECDSA is disabled
                # an ECDSA guardian is unresolvable, so its votes land
                # on "unauthorized or duplicate guardian".
                continue
            guardian_keys[address(g["algorithm"], g["public_key"])] = (g["algorithm"], g["public_key"])
        if not isinstance(votes, list) or len(votes) > len(current_policy["guardians"]):
            raise Reject("bad guardian approval list")
        seen = set()
        for vote in votes:
            if not isinstance(vote, dict) or set(vote) != {"address", "signature"}:
                raise Reject("malformed guardian approval")
            identity = guardian_keys.get(vote["address"])
            if identity is None or vote["address"] in seen:
                raise Reject("unauthorized or duplicate guardian")
            if not verify(identity[0], identity[1], DOMAIN_GUARDIAN_V2 + signed_payload, vote["signature"]):
                raise Reject("invalid guardian signature")
            seen.add(vote["address"])
        if len(seen) < guardian_threshold:
            raise Reject("guardian approval threshold not reached")
    elif votes:
        raise Reject("unexpected guardian approvals")
    return signer_addr, (alg, pk), pending_registration


EVM_MODE_V1 = "evm-cancun-v1"  # v1.8.0 genesis flag (docs/EVM_INTEGRATION_DESIGN_20261118.md)
EVM_CONTRACT_KIND = "evm_raw_contract"
_EVM_KINDS = ("evm_raw_transfer", EVM_CONTRACT_KIND)


def evm_enabled(state: dict) -> bool:
    """True on a v1.8.0 flag-on state; an unknown mode fails closed."""
    mode = state.get("evm_mode") if isinstance(state, dict) else None
    if mode is None:
        return False
    if mode != EVM_MODE_V1:
        raise Reject("unknown evm mode")
    return True


FORTE_RESOURCES_V1 = "send-resource-v1"  # Stage 4 genesis flag


def forte_resources_enabled(state: dict) -> bool:
    """True on a Stage 4 flag-on state; an unknown mode fails closed."""
    mode = state.get("forte_resources") if isinstance(state, dict) else None
    if mode is None:
        return False
    if mode != FORTE_RESOURCES_V1:
        raise Reject("unknown forte resources mode")
    return True


ECDSA_MODE_V1 = "ecdsa-secp256k1-v1"  # Native ECDSA genesis flag
ECDSA_ALG = "ECDSA-secp256k1"


def ecdsa_enabled(state: dict) -> bool:
    """True on a native-ECDSA flag-on state; an unknown mode fails closed.

    While disabled, every ECDSA identity resolution in the apply heads
    fails at exactly the point (and with exactly the error) it failed
    at before the scheme existed, so flag-off behaviour is unchanged
    (docs/NATIVE_ECDSA_DESIGN_20261128.md).
    """
    mode = state.get("ecdsa_mode") if isinstance(state, dict) else None
    if mode is None:
        return False
    if mode != ECDSA_MODE_V1:
        raise Reject("unknown ecdsa mode")
    return True


def _validate_asset_policy(policy: object, program: dict, contract_address: str) -> None:
    """Python mirror of Rust contract::validate_asset_policy (Stage 4)."""
    invalid = "invalid deployed asset policy"
    if not isinstance(policy, dict) or set(policy) != {"asset", "accept_from"}:
        raise Reject(invalid)
    if not identifier(policy["asset"]):
        raise Reject(invalid)
    sources = policy["accept_from"]
    if not isinstance(sources, list) or len(sources) > 32:
        raise Reject(invalid)
    fields = program.get("state") if isinstance(program, dict) else None
    if not isinstance(fields, dict) or not any(
            isinstance(desc, dict) and desc.get("type") == "resource"
            for desc in fields.values()):
        raise Reject(invalid)
    seen = set()
    for source in sources:
        if not typed(source, "address") or source == contract_address or source in seen:
            raise Reject(invalid)
        seen.add(source)


def apply_tx(state: dict, tx: dict, *, block_height: int = 1, genesis_hash: str | None = None,
             evm_ctx: "dict | None" = None) -> None:
    if type(tx) is dict and tx.get("kind") in _EVM_KINDS and evm_enabled(state):
        # v1.8.0 flag-on chains: the EVM kinds run through the Rust
        # consensus code (revm_exec fortyx-apply); there is no Python EVM.
        from .revm_exec import fortyx_apply
        fortyx_apply(state, tx, evm_ctx)
        return
    pending_registration = _apply_tx_body(state, tx, block_height=block_height,
                                          genesis_hash=genesis_hash)
    if pending_registration is not None:
        # TX-SLIM v2 (design §2.5 step 6): the registration is written ONLY
        # after the body returned without raising, into the final state
        # (sub-appliers draft-swap, so this lands post-swap).  A rejected
        # tx leaves state["keys"] untouched.
        reg_sender, reg_algorithm, reg_public_key = pending_registration
        state.setdefault("keys", {})[reg_sender] = {"algorithm": reg_algorithm,
                                                     "public_key": reg_public_key}


def _apply_tx_body(state: dict, tx: dict, *, block_height: int = 1, genesis_hash: str | None = None):
    """apply_tx implementation; returns a staged v2 registration or None."""
    if type(tx) is dict and tx.get('kind') == 'evm_raw_transfer':
        _apply_evm_raw(state, tx)
        return None
    if "tx_format" in state and state["tx_format"] != "slim-v2":
        raise Reject("unknown tx format")
    is_v2 = state.get("tx_format") == "slim-v2"
    resources_enabled = forte_resources_enabled(state)
    ecdsa_on = ecdsa_enabled(state)
    if not isinstance(tx, dict) or set(tx) != {"chain_id", "kind", "sender", "recipient", "amount", "nonce", "fee", "policy", "auth"}:
        raise Reject("unknown or missing tx fields")
    if tx["chain_id"] != CHAIN_ID or tx["kind"] not in ("transfer", "set_policy", "grant_agent", "revoke_agent", "agent_transfer", "agent_call_contract", "deploy_contract", "call_contract", "evm_fund", "stake", "unstake", "withdraw_stake", "delegate", "undelegate", "withdraw_delegated", "distribute_staking_rewards", "claim_staking_rewards", "slash_equivocation", "bridge_lock", "bridge_mint", "bridge_burn", "bridge_release", "stark_deposit", "stark_spend", "stark_withdraw", "stark_v2_deposit", "stark_v2_transfer", "stark_v2_withdraw", "amm_create_pool", "amm_add_liquidity", "amm_remove_liquidity", "amm_swap"):
        raise Reject("invalid chain or tx kind")
    pending_registration = None
    if is_v2:
        signer_addr, signer_key, pending_registration = _apply_v2_head(state, tx)
        auth = tx["auth"]
    else:
        if not isinstance(tx["auth"], dict) or set(tx["auth"]) not in (
            {"algorithm", "public_key", "signature"},
            {"algorithm", "public_key", "signature", "guardian_votes"}
        ):
            raise Reject("invalid auth structure")
        auth = tx["auth"]
        if auth["algorithm"] == ECDSA_ALG and not ecdsa_on:
            raise Reject("invalid sender/public key")
        try:
            signer_addr = address(auth["algorithm"], auth["public_key"])
        except (KeyError, TypeError, ValueError) as exc:
            raise Reject("invalid sender/public key") from exc
        if tx["kind"] not in ("agent_transfer", "agent_call_contract") and tx["sender"] != signer_addr:
            raise Reject("public key does not own sender address")
        to_sign = {k: v for k, v in tx.items() if k != "auth"}
        signed_payload = canonical(to_sign)
        if not verify(auth["algorithm"], auth["public_key"], DOMAIN_TX + signed_payload, auth["signature"]):
            raise Reject("invalid signature")
        # Resolved identity: in v1 the carried key IS the resolved key
        # (the binding check above), so the shared tail can use signer_key
        # for both formats with zero v1 behaviour change.
        signer_key = (auth["algorithm"], auth["public_key"])
        current_policy = state["policies"].get(tx["sender"], {})
        guardian_threshold = current_policy.get("guardian_threshold", 0)
        votes = auth.get("guardian_votes", [])
        if guardian_threshold:
            guardians = {(g["algorithm"], g["public_key"]) for g in current_policy["guardians"]}
            if not isinstance(votes, list) or len(votes) > len(guardians):
                raise Reject("bad guardian approval list")
            seen = set()
            for vote in votes:
                if not isinstance(vote, dict) or set(vote) != {"algorithm", "public_key", "signature"}:
                    raise Reject("malformed guardian approval")
                identity = (vote["algorithm"], vote["public_key"])
                if identity not in guardians or identity in seen:
                    raise Reject("unauthorized or duplicate guardian")
                if (identity[0] == ECDSA_ALG and not ecdsa_on) or \
                        not verify(identity[0], identity[1], DOMAIN_GUARDIAN + signed_payload, vote["signature"]):
                    raise Reject("invalid guardian signature")
                seen.add(identity)
            if len(seen) < guardian_threshold:
                raise Reject("guardian approval threshold not reached")
        elif votes:
            raise Reject("unexpected guardian approvals")
    sender, recipient = tx["sender"], tx["recipient"]
    if not isinstance(recipient, str) or re.fullmatch(r"fort1[0-9a-f]{40}", recipient) is None:
        raise Reject("invalid recipient")
    _int(tx["nonce"], "nonce", zero=False)
    _int(tx["fee"], "fee")
    if tx["fee"] != MIN_FEE:
        raise Reject("fee must equal 1 for this prototype")
    _int(tx["amount"], "amount")
    sender_balance = state["balances"].get(sender, 0)
    if tx["nonce"] != state["nonces"].get(sender, 0) + 1:
        raise Reject("nonce mismatch / replay")
    if not isinstance(tx["policy"], dict):
        raise Reject("invalid policy")
    if tx["kind"] in ("delegate", "undelegate", "withdraw_delegated", "distribute_staking_rewards", "claim_staking_rewards", "slash_equivocation"):
        from .delegated_staking import apply_staking
        apply_staking(state, tx, block_height=block_height, genesis_hash=genesis_hash)
        return pending_registration
    if tx["kind"] in ("bridge_lock", "bridge_mint", "bridge_burn", "bridge_release"):
        # Research-devnet bridge between the native ledger and the EVM
        # sub-ledger in the SAME state (fortress/bridge.py).  No real assets.
        from .bridge import apply_bridge
        apply_bridge(state, tx, block_height=block_height, genesis_hash=genesis_hash)
        return pending_registration
    if tx["kind"] in ("stark_deposit", "stark_spend", "stark_withdraw"):
        # ZK-STARK shielded pool (fortress/stark_pool.py). Research
        # devnet only, unaudited. Proof verification runs through the
        # Rust bridge and fails closed. See docs/ZK_STARK_IMPL_20261117.md.
        from .stark_pool import apply_stark
        apply_stark(state, tx, block_height=block_height, genesis_hash=genesis_hash)
        return pending_registration
    if tx["kind"] in ("stark_v2_deposit", "stark_v2_transfer", "stark_v2_withdraw"):
        # ZK-STARK shielded pool v2 (fortress/stark_pool_v2.py):
        # 1-in/2-out spends with hidden transfer amounts, alongside
        # the v1 pool. Research devnet only, unaudited. Proof
        # verification runs through the Rust bridge and fails closed.
        # See docs/STARK_POOL_V2_20261118.md.
        from .stark_pool_v2 import apply_stark_v2
        apply_stark_v2(state, tx, block_height=block_height, genesis_hash=genesis_hash)
        return pending_registration
    if tx["kind"] in ("amm_create_pool", "amm_add_liquidity", "amm_remove_liquidity", "amm_swap"):
        # Native constant-product AMM (fortress/amm.py).  Research
        # devnet only, unaudited.  Reserves are real pool-account
        # balances on the native and EVM sub-ledgers.
        from .amm import apply_amm
        apply_amm(state, tx, block_height=block_height, genesis_hash=genesis_hash)
        return pending_registration
    if tx["kind"] in ("stake", "unstake", "withdraw_stake"):
        # Experimental FYX staking escrow, NOT an active validator stake or APY.
        # No initial-state change: original genesis hashes remain byte-identical.
        # Any transaction interacting with this escrow is executed serially.
        if recipient != sender or tx["policy"]:
            raise Reject("staking must be self-addressed with no policy")
        if state["fee_pool"] >= MAX_AMOUNT:
            raise Reject("fee pool overflow")
        locked = state.get("stakes", {}).get(sender, 0)
        queue = state.get("unbonding", {}).get(sender, [])
        if tx["kind"] == "stake":
            if tx["amount"] <= 0 or sender_balance < tx["amount"] + MIN_FEE:
                raise Reject("invalid stake amount or insufficient balance")
            if locked > MAX_AMOUNT - tx["amount"]:
                raise Reject("stake overflow")
            state.setdefault("stakes", {})[sender] = locked + tx["amount"]
            state["balances"][sender] = sender_balance - tx["amount"] - MIN_FEE
        elif tx["kind"] == "unstake":
            if tx["amount"] <= 0 or tx["amount"] > locked or sender_balance < MIN_FEE:
                raise Reject("invalid unstake amount or insufficient fee balance")
            if len(queue) >= 32:
                raise Reject("too many queued unbonding positions")
            state.setdefault("stakes", {})[sender] = locked - tx["amount"]
            state.setdefault("unbonding", {}).setdefault(sender, []).append(
                {"amount": tx["amount"], "unlock_height": block_height + UNBONDING_BLOCKS})
            state["balances"][sender] = sender_balance - MIN_FEE
        else:
            if tx["amount"] != 0 or sender_balance < MIN_FEE:
                raise Reject("withdraw_stake needs amount=0 and a fee balance")
            ready = [x for x in queue if x["unlock_height"] <= block_height]
            if not ready:
                raise Reject("no mature unbonding funds")
            credit = sum(x["amount"] for x in ready)
            if sender_balance > MAX_AMOUNT - credit:
                raise Reject("staking withdrawal overflow")
            state.setdefault("unbonding", {})[sender] = [
                x for x in queue if x["unlock_height"] > block_height]
            state["balances"][sender] = sender_balance + credit - MIN_FEE
        state["fee_pool"] += MIN_FEE
        state["nonces"][sender] = tx["nonce"]
        return pending_registration
    if tx['kind'] == 'evm_fund':
        from .evm_primitives import validate_address
        evm_addr = tx['policy'].get('evm_address') if type(tx['policy']) is dict else None
        if tx['recipient'] != sender or type(tx['policy']) is not dict or \
                set(tx['policy']) != {'evm_address'} or not validate_address(evm_addr) or \
                evm_addr.lower() == '0x'+'00'*20 or tx['amount'] <= 0:
            raise Reject('evm_fund requires owner-signed self-address and valid EVM destination')
        policy = state['policies'].get(sender)
        if policy is not None:
            try:
                execute_policy(policy, amount=tx['amount'], recipient=evm_addr.lower(),
                               block_height=block_height,
                               last_transfer_height=state.setdefault('last_transfer_height', {}).get(sender),
                               sender_balance=sender_balance, fee=MIN_FEE)
            except VMFault as exc:
                raise Reject(str(exc)) from exc
        if sender_balance < tx['amount'] + MIN_FEE:
            raise Reject('insufficient native funds for EVM deposit')
        target = evm_addr.lower()
        if state['evm_balances'].get(target, 0) > MAX_AMOUNT - tx['amount']:
            raise Reject('EVM deposit overflow')
        state['balances'][sender] = sender_balance - tx['amount'] - MIN_FEE
        state['evm_balances'][target] = state['evm_balances'].get(target, 0) + tx['amount']
        state.setdefault('last_transfer_height', {})[sender] = block_height
    elif tx["kind"] in ("transfer", "agent_transfer"):
        if tx["policy"] or tx["amount"] == 0:
            raise Reject("invalid transfer payload")
        if tx["kind"] == "agent_transfer":
            agent = state["agents"].get(sender)
            if not agent or signer_key != (agent["algorithm"], agent["public_key"]):
                raise Reject("AI agent key not authorized")
            if block_height > agent["expires_height"]:
                raise Reject("AI agent delegation expired")
            if tx["amount"] > agent["max_transfer"]:
                raise Reject("AI agent transfer limit exceeded")
            if agent["allow_recipients"] and recipient not in agent["allow_recipients"]:
                raise Reject("AI agent recipient not allowed")
        policy = state["policies"].get(sender)
        if policy is not None:
            try:
                execute_policy(policy, amount=tx["amount"], recipient=recipient,
                               block_height=block_height,
                               last_transfer_height=state.setdefault("last_transfer_height", {}).get(sender),
                               sender_balance=sender_balance, fee=MIN_FEE)
            except VMFault as exc:
                raise Reject(str(exc)) from exc
        if sender_balance < tx["amount"] + MIN_FEE:
            raise Reject("insufficient funds")
        if recipient in state["contracts"]:
            raise Reject("native transfer to contract without withdraw entrypoint is disabled")
        # Validate agent cumulative spending BEFORE any balance/nonce mutation.
        # A rejected delegated transaction must leave the input state untouched.
        if tx["kind"] == "agent_transfer":
            spent = state.get("agent_spent", {}).get(sender, 0)
            cap = agent.get("max_total", MAX_AMOUNT)
            if spent > cap - tx["amount"]:
                raise Reject("AI agent cumulative limit exceeded")
        if recipient == sender:
            # Treat a self-transfer as a fee-only move. Never credit the pre-debit value.
            state["balances"][sender] = sender_balance - MIN_FEE
        else:
            receiver_balance = state["balances"].get(recipient, 0)
            if receiver_balance > MAX_AMOUNT - tx["amount"]:
                raise Reject("recipient balance overflow")
            # Opt-in differential check (default off). Fail closed if enabled and backend rejects.
            from .transfer_verify import verify_or_reject
            verify_or_reject(
                {"balances": dict(state.get("balances", {})), "sender": sender,
                 "recipient": recipient, "amount": tx["amount"]},
                tx,
            )
            state["balances"][sender] = sender_balance - tx["amount"] - MIN_FEE
            state["balances"][recipient] = receiver_balance + tx["amount"]
        state.setdefault("last_transfer_height", {})[sender] = block_height
        if tx["kind"] == "agent_transfer":
            state.setdefault("agent_spent", {})[sender] = spent + tx["amount"]
    else:
        if tx["amount"] != 0 or (tx["kind"] not in ("call_contract", "agent_call_contract") and recipient != sender):
            raise Reject("contract/admin transactions require amount=0 and correct recipient")
        if sender_balance < MIN_FEE:
            raise Reject("insufficient admin fee")
        if tx["kind"] == "deploy_contract":
            if resources_enabled:
                if set(tx["policy"]) not in ({"program"}, {"program", "asset_policy"}):
                    raise Reject("invalid FORTE deployment payload")
            elif set(tx["policy"]) != {"program"}:
                raise Reject("invalid FORTE deployment payload")
            program = tx["policy"]["program"]
            try:
                verify_program(program)
                if program.get('version') in (4, 5):
                    from .crypto_router import required_algorithm_for_contract
                    if signer_key[0] != required_algorithm_for_contract(program, 'contract_deploy'):
                        raise Reject('FORTE v4 contract deployment requires activated PQ signature')
                contract_address = derived_address(sender, tx["nonce"])
            except (CompileError, ContractFault) as exc:
                raise Reject("invalid FORTE contract: " + str(exc)) from exc
            if contract_address in state["contracts"] or contract_address in state["balances"]:
                raise Reject("contract address collision")
            asset_policy = tx["policy"].get("asset_policy") if resources_enabled else None
            if asset_policy is None and resources_enabled and any(
                    contains_resource_send(entry.get("code", []))
                    for entry in program["functions"].values()):
                raise Reject("resource send contract requires a signed asset policy")
            if asset_policy is not None:
                _validate_asset_policy(asset_policy, program, contract_address)
            initial_storage = {key: copy.deepcopy(f["initial"]) for key, f in program["state"].items()}
            try:
                check_invariants(program, initial_storage, already_verified=True)
            except ContractFault as exc:
                raise Reject("FORTE initial invariant failed: " + str(exc)) from exc
            record = {"owner": sender, "program": copy.deepcopy(program),
                      "storage": initial_storage}
            if asset_policy is not None:
                record["asset_policy"] = copy.deepcopy(asset_policy)
            state["contracts"][contract_address] = record
        elif tx["kind"] in ("call_contract", "agent_call_contract"):
            if set(tx["policy"]) != {"function", "args", "gas_limit"}:
                raise Reject("invalid FORTE call payload")
            instance = state["contracts"].get(recipient)
            if instance is None:
                raise Reject("unknown FORTE contract")
            delegated = tx["kind"] == "agent_call_contract"
            if delegated:
                from .agent_capability import AgentCallScope, CapabilityError
                grant = state['agents'].get(sender)
                if not grant or signer_key != (grant['algorithm'], grant['public_key']):
                    raise Reject('AI agent key not authorized')
                if block_height > grant['expires_height']:
                    raise Reject('AI agent delegation expired')
                try:
                    scope = AgentCallScope.from_grant(grant)
                    if scope is None:
                        raise CapabilityError('AI contract calls not enabled')
                    scope.authorize(contract=recipient, method=tx['policy']['function'],
                                    gas_limit=tx['policy']['gas_limit'],
                                    calls_used=grant.get('calls_used', 0))
                    scope.authorize_call_graph(state['contracts'], recipient, tx['policy']['function'])
                except CapabilityError as exc:
                    raise Reject(str(exc)) from exc
            if instance['program'].get('version') in (4, 5):
                from .crypto_router import required_algorithm_for_contract
                if signer_key[0] != required_algorithm_for_contract(instance['program'], 'contract_call'):
                    raise Reject('FORTE v4 contract call requires activated PQ signature')
            try:
                resource_policies = None
                if resources_enabled:
                    # Stage 4: settlement policies are resolved from the
                    # contract registry in chain state at call time; the
                    # call payload can never supply or override them.
                    resource_policies = {
                        addr: record["asset_policy"]
                        for addr, record in state["contracts"].items()
                        if isinstance(record, dict) and "asset_policy" in record}
                changed_contracts, _used, _result, _events = execute_atomic_call(
                    state["contracts"], recipient, tx["policy"]["function"],
                    tx["policy"]["args"], caller=signer_addr if delegated else sender,
                    block_height=block_height, gas_limit=tx["policy"]["gas_limit"],
                    resource_policies=resource_policies)
            except (CompileError, ContractFault) as exc:
                raise Reject("FORTE call reverted: " + str(exc)) from exc
            # Both state updates and quota consumption occur only on success.
            state["contracts"] = changed_contracts
            if delegated:
                state['agents'][sender]['calls_used'] = state['agents'][sender].get('calls_used', 0) + 1
            instance = state["contracts"][recipient]
            if instance["program"]["version"] in (2, 3, 4, 5):
                instance["last_call"] = {"function": tx["policy"]["function"],
                                         "caller": signer_addr if delegated else sender,
                                         "delegated_owner": sender if delegated else None,
                                         "block_height": block_height,
                                         "gas_used": _used, "return_value": _result,
                                         "events": _events}
        elif tx["kind"] == "set_policy":
            validate_policy(tx["policy"])
            guardian_ids = {(g["algorithm"], g["public_key"]) for g in tx["policy"].get("guardians", [])}
            if signer_key in guardian_ids:
                raise Reject("owner cannot also be its own guardian")
            state["policies"][sender] = copy.deepcopy(tx["policy"])
        elif tx["kind"] == "grant_agent":
            validate_agent(tx["policy"], block_height)
            state["agents"][sender] = copy.deepcopy(tx["policy"])
            if "allowed_calls" in tx["policy"]:
                state["agents"][sender]["calls_used"] = 0
            state.setdefault("agent_spent", {})[sender] = 0
        elif tx["kind"] == "revoke_agent":
            if tx["policy"]:
                raise Reject("revoke_agent accepts empty payload only")
            state["agents"].pop(sender, None)
            state.setdefault("agent_spent", {}).pop(sender, None)
        state["balances"][sender] -= MIN_FEE
    state["fee_pool"] += MIN_FEE
    state["nonces"][sender] = tx["nonce"]
    return pending_registration


def validate_policy(policy: dict) -> None:
    required = {"max_transfer", "allow_recipients"}
    if not isinstance(policy, dict) or not required.issubset(policy) or set(policy) - required - {"cooldown_blocks", "guardians", "guardian_threshold", "require_version", "require_code"}:
        raise Reject("unrecognized FORTE policy fields")
    if ("require_version" in policy) != ("require_code" in policy):
        raise Reject("FORTE custom requirements need matching version and code")
    if "require_code" in policy:
        from .forte_expr import verify_require_code, ForteTypeError
        if type(policy["require_version"]) is not int or policy["require_version"] != 1:
            raise Reject("FORTE script version unsupported")
        try:
            verify_require_code(policy["require_code"])
        except ForteTypeError as exc:
            raise Reject("invalid FORTE bytecode: " + str(exc)) from exc
    if ("guardian_threshold" in policy) != ("guardians" in policy):
        raise Reject("guardian_threshold and guardians must be configured together")
    if "guardians" in policy:
        guardians = policy["guardians"]
        if not isinstance(guardians, list) or not 1 <= len(guardians) <= 5:
            raise Reject("invalid guardian count")
        _int(policy["guardian_threshold"], "guardian threshold", zero=False)
        if policy["guardian_threshold"] > len(guardians):
            raise Reject("guardian threshold exceeds count")
        ids = set()
        for g in guardians:
            if not isinstance(g, dict) or set(g) != {"algorithm", "public_key"}:
                raise Reject("invalid guardian identity")
            try:
                address(g["algorithm"], g["public_key"])
            except (ValueError, TypeError) as exc:
                raise Reject("invalid guardian key") from exc
            identity = (g["algorithm"], g["public_key"])
            if identity in ids:
                raise Reject("duplicate guardians")
            ids.add(identity)
    if "cooldown_blocks" in policy:
        _int(policy["cooldown_blocks"], "cooldown_blocks")
        if policy["cooldown_blocks"] > 1_000_000:
            raise Reject("cooldown too large")
    _int(policy["max_transfer"], "max_transfer")
    allowed = policy["allow_recipients"]
    if not isinstance(allowed, list) or len(allowed) > 32 or len(set(map(str, allowed))) != len(allowed):
        raise Reject("bad recipient allowlist")
    if any(not isinstance(a, str) or re.fullmatch(r"fort1[0-9a-f]{40}", a) is None for a in allowed):
        raise Reject("bad recipient address")


def validate_agent(agent: dict, block_height: int) -> None:
    required = {"algorithm", "public_key", "max_transfer", "expires_height", "allow_recipients"}
    if type(agent) is not dict or not required.issubset(agent) or set(agent) - required - {"max_total", "allowed_calls", "max_calls", "max_call_gas"}:
        raise Reject("invalid AI agent delegation schema")
    if "max_total" in agent:
        _int(agent["max_total"], "agent max_total", zero=False)
    try:
        address(agent["algorithm"], agent["public_key"])
    except (ValueError, TypeError, KeyError) as exc:
        raise Reject("invalid AI agent public key") from exc
    _int(agent["max_transfer"], "agent max_transfer", zero=False)
    _int(agent["expires_height"], "agent expires_height", zero=False)
    if agent["expires_height"] < block_height:
        raise Reject("AI agent authorization already expired")
    validate_policy({"max_transfer": agent["max_transfer"], "allow_recipients": agent["allow_recipients"]})
    from .agent_capability import AgentCallScope, CapabilityError
    try:
        AgentCallScope.from_grant(agent)
    except CapabilityError as exc:
        raise Reject(str(exc)) from exc


def state_root(state: dict) -> str:
    return digest(state)


def make_genesis(initial_address: str, validators: list[dict], supply: int = 1_000_000, *, native_symbol: str | None = None, tx_format: str | None = None, evm_mode: str | None = None, forte_resources: str | None = None, ecdsa_mode: str | None = None) -> dict:
    if evm_mode is not None:
        if evm_mode != EVM_MODE_V1:
            raise ValueError("unknown evm mode")
        if tx_format != "slim-v2":
            raise ValueError("evm mode requires tx format slim-v2")
    if forte_resources is not None and forte_resources != FORTE_RESOURCES_V1:
        raise Reject("unknown forte resources mode")
    if ecdsa_mode is not None and ecdsa_mode != ECDSA_MODE_V1:
        raise Reject("unknown ecdsa mode")
    if type(validators) is not list or len(validators) not in (4, 7) or any(type(v) is not dict or set(v) != {"algorithm", "public_key"} for v in validators):
        raise ValueError("hardened devnet needs 4 or 7 valid validator identities")
    if len(set((v["algorithm"], v["public_key"]) for v in validators)) != len(validators):
        raise ValueError("validators must be unique")
    for validator in validators:
        if set(validator) != {"algorithm", "public_key"}:
            raise ValueError("invalid validator")
        address(validator["algorithm"], validator["public_key"])
    _int(supply, "genesis supply", zero=False)
    # FYX only exists on an explicitly opted-in NEW genesis. Legacy chain hashes remain stable.
    if native_symbol is not None and (native_symbol != "FYX" or supply != 500_000_000):
        raise ValueError("FYX research genesis requires exactly 500,000,000 native units")
    if tx_format is not None and tx_format != "slim-v2":
        raise ValueError("unknown tx format")
    if type(initial_address) is not str or re.fullmatch(r"fort1[0-9a-f]{40}", initial_address) is None:
        raise ValueError("invalid genesis allocation address")
    state = {"balances": {initial_address: supply}, "nonces": {}, "policies": {}, "agents": {}, "agent_spent": {}, "last_transfer_height": {}, "contracts": {}, "evm_balances": {}, "evm_nonces": {}, "fee_pool": 0}
    if native_symbol == "FYX":
        from .delegated_staking import init_registry
        state.update(init_registry(validators))
        # The STARK pools (v1 + v2) are part of FYX genesis state, not a
        # later setup step: every state-reconstruction path
        # (verify_chain, verified-history sync, the Rust verifier)
        # replays from make_genesis, so the pools must be born here or
        # those paths would diverge at the first pool transaction.
        # Local imports: both pool modules import from this module.
        from .stark_pool import init_pool
        from .stark_pool_v2 import init_pool_v2

        init_pool(state)
        init_pool_v2(state)
    if tx_format == "slim-v2":
        # TX-SLIM v2 (design §2.2): the key registry is born with one entry
        # per genesis validator; the allocation address is NOT
        # pre-registered (its key is not a make_genesis input) and
        # registers via its first transaction.
        state["tx_format"] = "slim-v2"
        state["keys"] = {address(v["algorithm"], v["public_key"]):
                         {"algorithm": v["algorithm"], "public_key": v["public_key"]}
                         for v in validators}
    if evm_mode is not None:
        state["evm_mode"] = evm_mode
        for field in ("evm_codes", "evm_code_hash", "evm_storage"):
            state[field] = {}
    if forte_resources is not None:
        state["forte_resources"] = forte_resources
    if ecdsa_mode is not None:
        state["ecdsa_mode"] = ecdsa_mode
    genesis = {"chain_id": CHAIN_ID, "height": 0, "parent_hash": "0" * 64,
               "transactions": [], "tx_root": merkle_root([]), "state_root": state_root(state),
               "shard_roots": partition_roots(state), "validator_set": validators}
    if native_symbol is not None:
        genesis["native_symbol"] = native_symbol
    if tx_format is not None:
        genesis["tx_format"] = tx_format
    if evm_mode is not None:
        genesis["evm_mode"] = evm_mode
    if forte_resources is not None:
        genesis["forte_resources"] = forte_resources
    if ecdsa_mode is not None:
        genesis["ecdsa_mode"] = ecdsa_mode
    if native_symbol == "FYX":
        # v1.4 item 2: NEW FYX networks vote with stake-derived weights
        # (delegated_staking.voting_weights).  Legacy geneses carry no
        # voting_mode key and keep equal-weight quorum ("equal-weight-legacy").
        genesis["voting_mode"] = "stake-weighted-v1"
    genesis["hash"] = digest(genesis)
    return {"genesis": genesis, "blocks": [], "state": state, "total_supply": supply}


# Per-process memo of recent proposal() results (performance only, 2026-11-17).
# Within one validator the same candidate is executed for prevote and again for
# commit, and the coordinator executes it for proposal and local validation.
# The key binds the EXACT parent-state object (held by strong reference, so its
# id cannot be reused), genesis, height, parent hash and the canonical bytes of
# the transactions. A hit returns an independent deep copy of the header and the
# same candidate state result. FORTRESS_PROPOSAL_MEMO=0 disables it.
_PROPOSAL_MEMO: list = []
_PROPOSAL_MEMO_MAX = 4


def _memo_enabled() -> bool:
    import os
    return os.environ.get('FORTRESS_PROPOSAL_MEMO', '1') != '0'


def proposal(chain: dict, txs: list[dict]) -> tuple[dict, dict]:
    if not isinstance(txs, list) or len(txs) > 100:
        raise Reject("block transaction cap exceeded")
    encoded_txs = canonical(txs)
    if len(encoded_txs) > 1_000_000:
        raise Reject("block bytes cap exceeded")
    memo_key = None
    if _memo_enabled() and isinstance(chain.get("blocks"), list):
        parent = chain["blocks"][-1]["hash"] if chain["blocks"] else chain["genesis"]["hash"]
        memo_key = (chain["genesis"]["hash"], len(chain["blocks"]), parent, encoded_txs)
        for state_ref, key, header, candidate in _PROPOSAL_MEMO:
            if state_ref is chain["state"] and key == memo_key:
                return copy.deepcopy(header), candidate
    p, candidate = _proposal_uncached(chain, txs)
    if memo_key is not None:
        _PROPOSAL_MEMO.append((chain["state"], memo_key, copy.deepcopy(p), candidate))
        del _PROPOSAL_MEMO[:-_PROPOSAL_MEMO_MAX]
    return p, candidate


def evm_block_ctx(chain: dict) -> dict:
    """Height-derived EVM block context of the NEXT block (no clock)."""
    blocks = chain["blocks"]
    height = len(blocks) + 1
    hash_at = lambda n: chain["genesis"]["hash"] if n == 0 else blocks[n - 1]["hash"]
    return {"height": height, "parent_hash": hash_at(height - 1),
            "hashes": {str(n): hash_at(n) for n in range(max(0, height - 256), height)},
            "gas_used": 0, "receipts": []}


def proposal_with_receipts(chain: dict, txs: list[dict]) -> tuple[dict, dict, list]:
    """Flag-aware proposal that also returns the EVM receipts (no memo)."""
    if not evm_enabled(chain["state"]):
        p, candidate = _proposal_uncached(chain, txs)
        return p, candidate, []
    return _proposal_evm(chain, txs)


def _proposal_evm(chain: dict, txs: list[dict]) -> tuple[dict, dict, list]:
    # Flag-on chains execute sequentially (EVM txs are serial barriers).
    candidate = copy.deepcopy(chain["state"])
    ctx = evm_block_ctx(chain)
    height = len(chain["blocks"]) + 1
    for tx in txs:
        apply_tx(candidate, tx, block_height=height, genesis_hash=chain["genesis"]["hash"], evm_ctx=ctx)
    parent = chain["blocks"][-1]["hash"] if chain["blocks"] else chain["genesis"]["hash"]
    p = {"chain_id": CHAIN_ID, "height": height,
         "parent_hash": parent, "transactions": copy.deepcopy(txs),
         "tx_root": merkle_root(txs), "shard_roots": partition_roots(candidate),
         "state_root": state_root(candidate), "evm_receipts_root": merkle_root(ctx["receipts"])}
    p["hash"] = digest(p)
    return p, candidate, ctx["receipts"]


def _proposal_uncached(chain: dict, txs: list[dict]) -> tuple[dict, dict]:
    from .exec_engine import exec_engine_enabled
    from .parallel_exec import parallel_exec_enabled
    if evm_enabled(chain["state"]):
        p, candidate, _ = _proposal_evm(chain, txs)
        return p, candidate
    if exec_engine_enabled():
        # Default (FORTYX_EXEC_ENGINE unset or != "0"): unified execution --
        # sharded routing (receipt protocol, synchronous settlement) for
        # cross-shard transfers + the key-level parallel wave scheduler +
        # serial barriers, with per-block sequential-root validation and a
        # deterministic sequential fallback (fortress/exec_engine.py,
        # docs/EXEC_ENGINE_20261117.md).  The resulting state is identical
        # to sequential execution, so enabling it is a node-local
        # performance choice, not a consensus rule.  FORTYX_EXEC_ENGINE=0
        # is the sequential escape hatch.  FORTYX_PARALLEL_EXEC is
        # subsumed: the wave scheduler is one segment type of the engine.
        from .exec_engine import execute_block
        candidate, _ = execute_block(chain["state"], txs,
                                     block_height=len(chain["blocks"]) + 1,
                                     genesis_hash=chain["genesis"]["hash"],
                                     shards=4, workers=4, backend="process",
                                     validate=True)
    elif parallel_exec_enabled():
        # Opt-in (FORTYX_PARALLEL_EXEC=1): key-level parallel execution with
        # post-execution write-set verification and serial fallback
        # (docs/PARALLEL_EXEC_20261117.md). The resulting state is identical
        # to the sequential path, so enabling it is a node-local choice, not
        # a consensus rule. Its process pool uses the spawn context (never
        # fork), and no code path in this codebase forks after server start,
        # so there is no shutdown_process_pools() call site to attach here.
        from .parallel_exec import execute_block
        candidate, _ = execute_block(chain["state"], txs,
                                     block_height=len(chain["blocks"]) + 1,
                                     genesis_hash=chain["genesis"]["hash"],
                                     workers=4, backend="process")
    else:
        from .parallel import configured_executor, execute_transactions
        workers, backend = configured_executor()
        candidate, _ = execute_transactions(chain["state"], txs,
                                            block_height=len(chain["blocks"]) + 1,
                                            workers=workers, backend=backend,
                                            genesis_hash=chain["genesis"]["hash"])
    parent = chain["blocks"][-1]["hash"] if chain["blocks"] else chain["genesis"]["hash"]
    p = {"chain_id": CHAIN_ID, "height": len(chain["blocks"]) + 1,
         "parent_hash": parent, "transactions": copy.deepcopy(txs),
         "tx_root": merkle_root(txs), "shard_roots": partition_roots(candidate),
         "state_root": state_root(candidate)}
    p["hash"] = digest(p)
    return p, candidate


def sign_vote(wallet: dict, block_hash: str) -> dict:
    return {"public_key": wallet["public_key"], "algorithm": wallet["algorithm"],
            "signature": sign(wallet["algorithm"], wallet["private_key"], DOMAIN_VOTE + block_hash.encode("ascii"))}


def min_quorum(n: int) -> int:
    return (2 * n) // 3 + 1


def voting_mode(genesis: dict) -> str:
    """Consensus voting rule of a chain: 'stake-weighted-v1' or legacy equal weight."""
    return genesis.get("voting_mode", "equal-weight-legacy")


def consensus_weights(chain: dict) -> dict | None:
    """Stake voting weights for the NEXT block, from the chain's current state.

    Returns None for legacy equal-weight chains and for the stake bootstrap
    phase (no self-bonded stake yet); see delegated_staking.voting_weights.
    Weights are always derived from the PRE-block state -- the state every
    validator independently holds when voting on the next block.
    """
    if voting_mode(chain["genesis"]) != "stake-weighted-v1":
        return None
    from .delegated_staking import voting_weights
    return voting_weights(chain["state"], chain["genesis"]["validator_set"])


def commit(chain: dict, block: dict) -> None:
    """Recompute every state transition + verify cryptographic certificate before commit."""
    keys = {"chain_id", "height", "parent_hash", "transactions", "tx_root", "shard_roots", "state_root", "hash", "certificate"}
    if evm_enabled(chain["state"]):
        keys.add("evm_receipts_root")  # v1.8.0: header field only on flag-on chains
    if not isinstance(block, dict) or set(block) != keys:
        raise Reject("malformed block")
    p, next_state = proposal(chain, block["transactions"])
    if any(block[k] != p[k] for k in p):
        raise Reject("invalid proposal / parent / state root")
    validators = {(v["algorithm"], v["public_key"]) for v in chain["genesis"]["validator_set"]}
    cert = block["certificate"]
    # Weights come from the PRE-block state (chain["state"] before commit).
    weights = consensus_weights(chain)
    if isinstance(cert, dict):
        from .bft import verify_bft_certificate
        verify_bft_certificate(cert, chain['genesis']['validator_set'],
                               chain['genesis']['hash'], block['height'], block['hash'],
                               weights=weights)
    elif not isinstance(cert, list) or len(cert) > len(validators):
        raise Reject("invalid certificate")
    seen = set()
    for vote in cert if isinstance(cert, list) else []:
        if not isinstance(vote, dict) or set(vote) != {"algorithm", "public_key", "signature"}:
            raise Reject("malformed vote")
        key = (vote["algorithm"], vote["public_key"])
        if key not in validators or key in seen:
            raise Reject("unauthorized or duplicated vote")
        if not verify(vote["algorithm"], vote["public_key"], DOMAIN_VOTE + block["hash"].encode("ascii"), vote["signature"]):
            raise Reject("bad validator signature")
        seen.add(key)
    if isinstance(cert, list):
        if weights is not None:
            from .delegated_staking import weighted_quorum
            total = sum(weights.get(member, 0) for member in validators)
            if sum(weights.get(member, 0) for member in seen) < weighted_quorum(total):
                raise Reject("weighted quorum not reached")
        elif len(seen) < min_quorum(len(validators)):
            raise Reject("quorum not reached")
    if (sum(next_state["balances"].values()) + sum(next_state['evm_balances'].values()) +
            next_state["fee_pool"] + sum(next_state.get("stakes", {}).values()) +
            sum(x["amount"] for entries in next_state.get("unbonding", {}).values() for x in entries) +
            sum(sum(rows.values()) for rows in next_state.get("delegations", {}).values()) +
            sum(x["amount"] for entries in next_state.get("delegation_unbonding", {}).values() for x in entries) +
            sum(next_state.get("staking_rewards", {}).values()) +
            # Bridge: escrow is backing, wrapped is the claim on it (counting
            # both would double-count); see fortress/bridge.py.
            next_state.get("bridge_escrow", 0) - next_state.get("bridge_wrapped", 0)
            != chain["total_supply"]):
        raise Reject("supply conservation violated")
    chain["blocks"].append(copy.deepcopy(block))
    chain["state"] = next_state


def local_finalize(chain: dict, txs: list[dict], demo_validators: list[dict]) -> dict:
    """SIMULATED votes: all validator private keys local; NOT a distributed BFT protocol."""
    block, _ = proposal(chain, txs)
    block["certificate"] = [sign_vote(v, block["hash"]) for v in demo_validators]
    commit(chain, block)
    return block


def verify_chain(chain: dict) -> bool:
    """Replay every block from a reconstructed genesis state."""
    g = chain["genesis"]
    supply = chain["total_supply"]
    # Genesis must itself match a known initial-state commitment from the stored origin.
    origin = chain.get("origin")
    if not isinstance(origin, dict) or set(origin) != {"initial_address", "supply"} or origin["supply"] != supply:
        raise Reject("missing trusted genesis origin")
    replay = make_genesis(origin["initial_address"], g["validator_set"], supply,
                          native_symbol=g.get("native_symbol"),
                          tx_format=g.get("tx_format"),
                          evm_mode=g.get("evm_mode"),
                          forte_resources=g.get("forte_resources"),
                          ecdsa_mode=g.get("ecdsa_mode"))
    if replay["genesis"] != g:
        raise Reject("genesis tampered")
    for b in chain["blocks"]:
        commit(replay, b)
    if replay["state"] != chain["state"]:
        raise Reject("final state mismatch")
    return True
