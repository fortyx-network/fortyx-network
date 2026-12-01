"""External bridge leg: FORTYX <-> NEAR testnet (RESEARCH PROTOTYPE).

TESTNET ONLY -- NO REAL ASSETS.  This module is the off-chain
coordinator layer for moving FYX between a FORTYX research devnet and
NEAR testnet as a wrapped NEP-141 token (wFYX).  It mirrors the Solana
leg (``fortress/solana_bridge.py``) and deliberately does NOT add
consensus transaction kinds: the FORTYX side reuses the internal bridge
(``fortress/bridge.py``) as its escrow engine, with the NEAR gateway as
the internal destination:

  outbound   owner bridge_lock(dest_evm=GATEWAY_EVM_ADDRESS)
             -> relayer bridge_mint (internal wrapped claim is credited
                to the gateway address, i.e. held by the bridge)
             -> validators attest the binary NEAR mint message under the
                domain FORTRESS/BRIDGE-ATTEST-NEAR/V1 with their native
                chain keys (ML-DSA-65 on a PQ chain -- the coordinator
                verifies that threshold before anything is relayed) AND
                with their registered Ed25519 bridge keys; the NEAR
                contract verifies >= threshold Ed25519 signatures
                on-chain (NEAR has no ML-DSA verifier) and mints wFYX
                to the owner's NEAR account.
  inbound    owner burns wFYX in the NEAR contract (one-shot burn
             record) -> coordinator verifies the burn proof package
             (NEAR transaction + burn record view + native attester
             threshold signatures over the binary release message
             binding the NEAR burn transaction hash)
             -> owner bridge_burn (internal claim at the gateway)
             -> relayer bridge_release with the internal validator
                attestations; escrow returns to the owner.

Trust model and limits: docs/NEAR_BRIDGE_20261117.md.  As on the Solana
leg, the binding between the NEAR burn and the FORTYX release is
enforced by the attester/coordinator policy layer; consensus itself
only sees the internal bridge kinds.

NEAR specifics implemented here with the standard library plus the
``cryptography`` package: account-id validation, Borsh serialisation
of NEAR transactions (V0 layout, cross-checked field-by-field against
near-primitives 0.31.1: Transaction/SignedTransaction/Action/
AccessKey in src/transaction.rs and src/action/mod.rs), Ed25519
signing over sha256(borsh(unsigned transaction)) -- which is also the
transaction hash the RPC reports -- a JSON-RPC client, and a mock RPC
that consumes the same serialised transactions, verifies the signature
cryptographically, and applies a Python model of the wFYX bridge
contract (near/wfyx-bridge/contract) for offline end-to-end tests.
"""
from __future__ import annotations

import hashlib
import json
import re
import struct
from urllib.parse import urlsplit
from urllib.request import Request, build_opener, HTTPRedirectHandler

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey, Ed25519PublicKey)

from .bridge import attest as _internal_attest, lock_id_for
from .core import MAX_AMOUNT, Reject, min_quorum
from .crypto import DEMO, canonical, digest, sign, verify
from .solana_bridge import b58decode, b58encode

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

DEST_CHAIN = "near-testnet"
NEAR_CLUSTER = "testnet"

# Internal bridge destination used for every NEAR-bound lock (distinct
# from the Solana gateway so the two external legs can never share a
# lock's internal claim).
GATEWAY_EVM_ADDRESS = "0x" + digest({"bridge": "fortyx-near-gateway-v1"})[:40]

DOMAIN_INTENT = b"FORTYX/NEAR-BRIDGE/INTENT/V1\0"

# Attestation domain for the NEAR leg.  The mint/release messages are
# binary: ATTEST_DOMAIN || action(1) || genesis(32) || lock_id(32) ||
# amount(u64 LE) || chain-specific binding (see the builders below).
ATTEST_DOMAIN = b"FORTRESS/BRIDGE-ATTEST-NEAR/V1"      # 30 bytes
ACTION_MINT = 0x01
ACTION_RELEASE = 0x02

WFYX_DECIMALS = 0  # 1 native FYX unit == 1 wFYX unit, integer-exact
MAX_ATTESTERS = 16

# NEAR storage economics (mainnet/testnet parameters): one byte of
# state costs 10**19 yoctoNEAR; a fungible-token account record is
# charged 125 bytes (the near-contract-standards figure).  Both the
# contract and the mock use exactly these numbers.
STORAGE_BYTE_COST = 10 ** 19
ACCOUNT_STORAGE_BYTES = 125
MIN_STORAGE_DEPOSIT = ACCOUNT_STORAGE_BYTES * STORAGE_BYTE_COST

YOCTO_PER_NEAR = 10 ** 24
DEFAULT_GAS = 30_000_000_000_000        # 30 TGas
MINT_GAS = 100_000_000_000_000          # 100 TGas (several ed25519 verifies)

# The official NEAR account-id grammar (nearcore AccountId validation):
# dot-separated labels of lowercase alphanumerics joined by single
# '-'/'_' separators; a 64-char lowercase hex string (implicit account)
# also matches this grammar.
_ACCOUNT_ID_RE = re.compile(
    r"^(([a-z\d]+[-_])*[a-z\d]+\.)*([a-z\d]+[-_])*[a-z\d]+$")


class NearBridgeError(Reject):
    """A NEAR bridge package, message or RPC view was rejected."""


# ---------------------------------------------------------------------------
# Account ids and hashes
# ---------------------------------------------------------------------------

def validate_account_id(value: str) -> str:
    if type(value) is not str or not (2 <= len(value) <= 64) \
            or not _ACCOUNT_ID_RE.match(value):
        raise NearBridgeError(f"invalid NEAR account id: {value!r}")
    return value


def account_hash(account_id: str) -> bytes:
    """sha256 of the account id string -- how messages bind NEAR accounts."""
    validate_account_id(account_id)
    return hashlib.sha256(account_id.encode("utf-8")).digest()


def _hex32(value: str, name: str) -> bytes:
    if type(value) is not str:
        raise NearBridgeError(f"invalid {name}")
    try:
        raw = bytes.fromhex(value)
    except ValueError:
        raise NearBridgeError(f"invalid {name}") from None
    if len(raw) != 32:
        raise NearBridgeError(f"invalid {name} length")
    return raw


def _b58_pubkey(value: str) -> bytes:
    try:
        raw = b58decode(value)
    except Exception:
        raise NearBridgeError("invalid base58 public key") from None
    if len(raw) != 32:
        raise NearBridgeError("NEAR public key must decode to 32 bytes")
    return raw


def _b58_hash32(value: str, name: str) -> bytes:
    try:
        raw = b58decode(value)
    except Exception:
        raise NearBridgeError(f"invalid {name}") from None
    if len(raw) != 32:
        raise NearBridgeError(f"invalid {name} length")
    return raw


# ---------------------------------------------------------------------------
# Cross-chain binary messages (must match near/wfyx-bridge contract exactly)
# ---------------------------------------------------------------------------

def mint_message(genesis_hash: str, lock_id: str, amount: int,
                 dest_account: str, contract_account: str) -> bytes:
    """The exact byte string attesters sign and the NEAR contract rebuilds.

    Layout: ATTEST_DOMAIN || 0x01 || genesis(32) || lock_id(32) ||
    amount(u64 LE) || sha256(dest_account) || sha256(contract_account).
    NEAR account ids are variable-length strings, so -- as prescribed
    by the Solana design doc section 8 -- they are bound by hash.
    """
    if type(amount) is not int or not 0 < amount <= MAX_AMOUNT:
        raise NearBridgeError("invalid mint amount")
    return (ATTEST_DOMAIN + bytes([ACTION_MINT])
            + _hex32(genesis_hash, "genesis hash")
            + _hex32(lock_id, "lock id") + struct.pack("<Q", amount)
            + account_hash(dest_account) + account_hash(contract_account))


def parse_mint_message(message: bytes) -> dict:
    size = len(ATTEST_DOMAIN) + 1 + 32 + 32 + 8 + 32 + 32
    if type(message) is not bytes or len(message) != size:
        raise NearBridgeError("malformed mint message")
    if not message.startswith(ATTEST_DOMAIN) \
            or message[len(ATTEST_DOMAIN)] != ACTION_MINT:
        raise NearBridgeError("mint message domain/action mismatch")
    off = len(ATTEST_DOMAIN) + 1
    return {"genesis": message[off:off + 32].hex(),
            "lock_id": message[off + 32:off + 64].hex(),
            "amount": struct.unpack("<Q", message[off + 64:off + 72])[0],
            "dest_hash": message[off + 72:off + 104],
            "contract_hash": message[off + 104:off + 136]}


def release_message(genesis_hash: str, lock_id: str, amount: int,
                    burn_tx_hash: bytes, fortyx_owner: str) -> bytes:
    """Binds a FORTYX release to one specific NEAR burn transaction.

    Layout: ATTEST_DOMAIN || 0x02 || genesis(32) || lock_id(32) ||
    amount(u64 LE) || burn_tx_hash(32) || owner_len(u8) || owner.
    The NEAR transaction hash is the sha256 of the borsh-serialised
    unsigned burn transaction (near-primitives semantics).
    """
    if type(amount) is not int or not 0 < amount <= MAX_AMOUNT:
        raise NearBridgeError("invalid release amount")
    if len(burn_tx_hash) != 32:
        raise NearBridgeError("invalid NEAR burn transaction hash")
    owner = fortyx_owner.encode("ascii")
    if not (0 < len(owner) <= 64):
        raise NearBridgeError("invalid FORTYX owner address")
    return (ATTEST_DOMAIN + bytes([ACTION_RELEASE])
            + _hex32(genesis_hash, "genesis hash")
            + _hex32(lock_id, "lock id") + struct.pack("<Q", amount)
            + burn_tx_hash + bytes([len(owner)]) + owner)


def parse_release_message(message: bytes) -> dict:
    head = len(ATTEST_DOMAIN) + 1 + 32 + 32 + 8 + 32
    if type(message) is not bytes or len(message) < head + 1:
        raise NearBridgeError("malformed release message")
    if not message.startswith(ATTEST_DOMAIN) \
            or message[len(ATTEST_DOMAIN)] != ACTION_RELEASE:
        raise NearBridgeError("release message domain/action mismatch")
    off = len(ATTEST_DOMAIN) + 1
    owner_len = message[head]
    if len(message) != head + 1 + owner_len:
        raise NearBridgeError("malformed release message length")
    return {"genesis": message[off:off + 32].hex(),
            "lock_id": message[off + 32:off + 64].hex(),
            "amount": struct.unpack("<Q", message[off + 64:off + 72])[0],
            "burn_tx_hash": message[off + 72:off + 104],
            "owner": message[head + 1:].decode("ascii")}


# ---------------------------------------------------------------------------
# Owner intent (signed on the FORTYX side with the lock owner's wallet)
# ---------------------------------------------------------------------------

def intent_payload(genesis_hash: str, lock_id: str, amount: int, owner: str,
                   dest_account: str, dest_contract: str) -> dict:
    return {"dest_chain": DEST_CHAIN, "cluster": NEAR_CLUSTER,
            "genesis": genesis_hash, "lock_id": lock_id, "amount": amount,
            "owner": owner, "dest_account": dest_account,
            "dest_contract": dest_contract}


def sign_intent(wallet: dict, genesis_hash: str, lock_id: str, amount: int,
                dest_account: str, dest_contract: str) -> dict:
    payload = intent_payload(genesis_hash, lock_id, amount, wallet["address"],
                             dest_account, dest_contract)
    return {**payload,
            "auth": {"algorithm": wallet["algorithm"], "public_key": wallet["public_key"],
                     "signature": sign(wallet["algorithm"], wallet["private_key"],
                                       DOMAIN_INTENT + canonical(payload))}}


def verify_intent(intent: dict) -> dict:
    if type(intent) is not dict:
        raise NearBridgeError("malformed bridge intent")
    payload = {k: intent.get(k) for k in
               ("dest_chain", "cluster", "genesis", "lock_id", "amount",
                "owner", "dest_account", "dest_contract")}
    if payload["dest_chain"] != DEST_CHAIN or payload["cluster"] != NEAR_CLUSTER:
        raise NearBridgeError("intent is not for NEAR testnet")
    if type(payload["amount"]) is not int or not 0 < payload["amount"] <= MAX_AMOUNT:
        raise NearBridgeError("invalid intent amount")
    _hex32(payload["genesis"], "genesis hash")
    _hex32(payload["lock_id"], "lock id")
    validate_account_id(payload["dest_account"])
    validate_account_id(payload["dest_contract"])
    auth = intent.get("auth")
    if type(auth) is not dict or set(auth) != {"algorithm", "public_key", "signature"}:
        raise NearBridgeError("malformed intent auth")
    from .crypto import address as _address
    if _address(auth["algorithm"], auth["public_key"]) != payload["owner"]:
        raise NearBridgeError("intent signer is not the stated owner")
    if not verify(auth["algorithm"], auth["public_key"],
                  DOMAIN_INTENT + canonical(payload), auth["signature"]):
        raise NearBridgeError("invalid intent signature")
    return payload


# ---------------------------------------------------------------------------
# Attester set: native chain keys (threshold the coordinator enforces)
# plus the Ed25519 bridge keys the NEAR contract verifies on-chain
# ---------------------------------------------------------------------------

class NearAttesterSet:
    """M-of-N attesters for the NEAR leg, in two presentations.

    Each member has a NATIVE key -- the validator's chain key
    (ML-DSA-65 on the default FORTYX chain, Ed25519 on a demo chain) --
    and an Ed25519 BRIDGE key, the only key form a NEAR contract can
    verify.  On an Ed25519 chain the bridge key IS the native key; on a
    PQ chain the bridge keys are registered separately (in this
    prototype: coordinator configuration + contract initialisation; in
    production this binding belongs in a FORTYX governance record).
    """

    def __init__(self, members: list[dict]):
        native: list[tuple[str, str]] = []
        bridge: list[bytes] = []
        for member in members:
            if type(member) is not dict \
                    or set(member) != {"algorithm", "public_key", "bridge_public_key"}:
                raise NearBridgeError("malformed attester member")
            key = (member["algorithm"], member["public_key"])
            try:
                bridge_key = bytes.fromhex(member["bridge_public_key"])
            except (TypeError, ValueError):
                raise NearBridgeError("invalid bridge public key") from None
            if len(bridge_key) != 32:
                raise NearBridgeError("bridge keys must be Ed25519 (32 bytes)")
            if key in native:
                raise NearBridgeError("duplicate attester")
            if bridge_key in bridge:
                raise NearBridgeError("duplicate bridge key")
            native.append(key)
            bridge.append(bridge_key)
        if not (1 <= len(native) <= MAX_ATTESTERS):
            raise NearBridgeError("attester set size out of range")
        self.native = native
        self.bridge = bridge
        self.threshold = min_quorum(len(native))

    @classmethod
    def from_chain_state(cls, state: dict,
                         bridge_keys: dict[str, str] | None = None) -> "NearAttesterSet":
        """Build the set from the validator registry.

        ``bridge_keys`` maps a validator's native public key (hex) to
        its registered Ed25519 bridge public key (hex).  Ed25519
        validators default to their native key; PQ validators MUST be
        present in the map.
        """
        registry = state.get("registry") or {}
        if not registry:
            raise NearBridgeError("chain state has no validator registry")
        bridge_keys = bridge_keys or {}
        members = []
        for member in registry.values():
            algorithm, public_key = member["algorithm"], member["public_key"]
            if algorithm == DEMO:
                raw = bytes.fromhex(public_key)
                if len(raw) != 32:
                    raise NearBridgeError("Ed25519 validator key is not 32 bytes")
                bridge_hex = bridge_keys.get(public_key, public_key)
            else:
                if public_key not in bridge_keys:
                    raise NearBridgeError(
                        "registry contains a PQ validator with no registered "
                        "NEAR bridge key; supply bridge_keys explicitly")
                bridge_hex = bridge_keys[public_key]
            members.append({"algorithm": algorithm, "public_key": public_key,
                            "bridge_public_key": bridge_hex})
        return cls(members)

    def bridge_pubkeys_hex(self) -> list[str]:
        return [key.hex() for key in self.bridge]


def attest_native(wallet: dict, message: bytes) -> dict:
    """Validator-side helper: sign a NEAR bridge message with the
    validator's native chain key (ML-DSA-65 on a PQ chain)."""
    return {"algorithm": wallet["algorithm"], "public_key": wallet["public_key"],
            "signature": sign(wallet["algorithm"], wallet["private_key"], message)}


def check_native_attestations(attesters: NearAttesterSet, message: bytes,
                              records) -> int:
    """Verify a threshold of distinct native attester signatures."""
    if type(records) is not list or not records or len(records) > len(attesters.native):
        raise NearBridgeError("bad native attestation list")
    members = set(attesters.native)
    seen: set[tuple[str, str]] = set()
    for record in records:
        if type(record) is not dict \
                or set(record) != {"algorithm", "public_key", "signature"}:
            raise NearBridgeError("malformed native attestation")
        member = (record["algorithm"], record["public_key"])
        if member not in members or member in seen:
            raise NearBridgeError("duplicate or unauthorized native attester")
        if not verify(member[0], member[1], message, record["signature"]):
            raise NearBridgeError("invalid native attestation signature")
        seen.add(member)
    if len(seen) < attesters.threshold:
        raise NearBridgeError("native attestation threshold not reached")
    return len(seen)


def attest_bridge(bridge_seed: bytes, message: bytes) -> dict:
    """Validator-side helper: sign with the Ed25519 bridge key (the form
    the NEAR contract verifies)."""
    if len(bridge_seed) != 32:
        raise NearBridgeError("bridge seed must be 32 bytes")
    key = Ed25519PrivateKey.from_private_bytes(bridge_seed)
    public = key.public_key().public_bytes_raw()
    return {"public_key": public.hex(), "signature": key.sign(message).hex()}


def check_bridge_attestations(attesters: NearAttesterSet, message: bytes,
                              records) -> int:
    """Verify a threshold of distinct Ed25519 bridge signatures."""
    if type(records) is not list or not records or len(records) > len(attesters.bridge):
        raise NearBridgeError("bad bridge attestation list")
    seen: set[bytes] = set()
    for record in records:
        if type(record) is not dict or set(record) != {"public_key", "signature"}:
            raise NearBridgeError("malformed bridge attestation")
        try:
            pub = bytes.fromhex(record["public_key"])
            sig = bytes.fromhex(record["signature"])
        except (TypeError, ValueError):
            raise NearBridgeError("malformed bridge attestation encoding") from None
        if pub not in attesters.bridge or pub in seen:
            raise NearBridgeError("duplicate or unauthorized bridge attester")
        try:
            Ed25519PublicKey.from_public_bytes(pub).verify(sig, message)
        except (InvalidSignature, ValueError):
            raise NearBridgeError("invalid bridge attestation signature") from None
        seen.add(pub)
    if len(seen) < attesters.threshold:
        raise NearBridgeError("bridge attestation threshold not reached")
    return len(seen)


# ---------------------------------------------------------------------------
# Borsh serialisation of NEAR transactions (V0 layout)
#
# Field order and enum ordinals follow near-primitives 0.31.1:
#   Transaction (src/transaction.rs): the Borsh impl writes a V0
#   transaction's fields directly (no variant byte); V1 prepends 0x01.
#   This builder emits V0 -- the form every common NEAR client produces.
#   SignedTransaction = Transaction || Signature; the transaction hash
#   (and the value that gets signed) is sha256(borsh(Transaction)).
#   Action (src/action/mod.rs): 0 CreateAccount, 1 DeployContract,
#   2 FunctionCall{method_name, args, gas, deposit}, 3 Transfer{deposit},
#   4 Stake, 5 AddKey{public_key, access_key}, 6 DeleteKey{public_key},
#   7 DeleteAccount{beneficiary_id}.
#   PublicKey/Signature: KeyType u8 (0 = ED25519) || key/signature bytes.
#   AccessKey{nonce, permission}; AccessKeyPermission: 0 FunctionCall
#   {allowance: Option<u128>, receiver_id, method_names}, 1 FullAccess.
# ---------------------------------------------------------------------------

def _b_u32(n: int) -> bytes:
    return struct.pack("<I", n)


def _b_u64(n: int) -> bytes:
    return struct.pack("<Q", n)


def _b_u128(n: int) -> bytes:
    return n.to_bytes(16, "little")


def _b_str(value: str) -> bytes:
    raw = value.encode("utf-8")
    return _b_u32(len(raw)) + raw


def _b_bytes(raw: bytes) -> bytes:
    return _b_u32(len(raw)) + raw


def _b_public_key(pubkey: bytes) -> bytes:
    if len(pubkey) != 32:
        raise NearBridgeError("Ed25519 public key must be 32 bytes")
    return b"\x00" + pubkey


def full_access_key_borsh(nonce: int) -> bytes:
    return _b_u64(nonce) + b"\x01"


def function_call_key_borsh(nonce: int, allowance: int | None,
                            receiver_id: str, method_names: list[str]) -> bytes:
    out = bytearray(_b_u64(nonce))
    out += b"\x00"                                        # FunctionCall permission
    if allowance is None:
        out += b"\x00"                                    # None
    else:
        out += b"\x01" + _b_u128(allowance)               # Some(allowance)
    out += _b_str(receiver_id)
    out += _b_u32(len(method_names))
    for name in method_names:
        out += _b_str(name)
    return bytes(out)


def action_borsh(action: tuple) -> bytes:
    kind = action[0]
    if kind == "create_account":
        return b"\x00"
    if kind == "deploy_contract":
        return b"\x01" + _b_bytes(action[1])
    if kind == "function_call":
        _tag, method, args, gas, deposit = action
        if type(args) is not bytes:
            raise NearBridgeError("function call args must be bytes")
        return b"\x02" + _b_str(method) + _b_bytes(args) + _b_u64(gas) + _b_u128(deposit)
    if kind == "transfer":
        return b"\x03" + _b_u128(action[1])
    if kind == "add_key":
        return b"\x05" + _b_public_key(action[1]) + action[2]
    if kind == "delete_key":
        return b"\x06" + _b_public_key(action[1])
    if kind == "delete_account":
        return b"\x07" + _b_str(action[1])
    raise NearBridgeError(f"unsupported action kind {kind!r}")


def function_call_action(method: str, args: dict, gas: int, deposit: int) -> tuple:
    return ("function_call", method,
            json.dumps(args, separators=(",", ":"), sort_keys=True).encode("utf-8"),
            gas, deposit)


def build_unsigned_transaction(signer_id: str, signer_pubkey: bytes, nonce: int,
                               receiver_id: str, block_hash: bytes,
                               actions: list[tuple]) -> bytes:
    validate_account_id(signer_id)
    validate_account_id(receiver_id)
    if len(block_hash) != 32:
        raise NearBridgeError("block hash must be 32 bytes")
    out = bytearray()
    out += _b_str(signer_id)
    out += _b_public_key(signer_pubkey)
    out += _b_u64(nonce)
    out += _b_str(receiver_id)
    out += block_hash
    out += _b_u32(len(actions))
    for action in actions:
        out += action_borsh(action)
    return bytes(out)


def sign_transaction(seed: bytes, signer_id: str, nonce: int, receiver_id: str,
                     block_hash: bytes, actions: list[tuple]) -> tuple[bytes, str]:
    """Sign a transaction; returns (signed borsh, base58 tx hash).

    The signature is Ed25519 over sha256(borsh(unsigned transaction)),
    and that sha256 is also the transaction hash (near-primitives
    ``Transaction::get_hash_and_size`` / ``SignedTransaction::init``).
    """
    if len(seed) != 32:
        raise NearBridgeError("signer seed must be 32 bytes")
    key = Ed25519PrivateKey.from_private_bytes(seed)
    pubkey = key.public_key().public_bytes_raw()
    unsigned = build_unsigned_transaction(signer_id, pubkey, nonce,
                                          receiver_id, block_hash, actions)
    tx_hash = hashlib.sha256(unsigned).digest()
    signature = key.sign(tx_hash)
    return unsigned + b"\x00" + signature, b58encode(tx_hash)


class _Reader:
    def __init__(self, data: bytes):
        self.data = data
        self.off = 0

    def take(self, n: int) -> bytes:
        if self.off + n > len(self.data):
            raise NearBridgeError("truncated borsh data")
        out = self.data[self.off:self.off + n]
        self.off += n
        return out

    def u8(self) -> int:
        return self.take(1)[0]

    def u32(self) -> int:
        return struct.unpack("<I", self.take(4))[0]

    def u64(self) -> int:
        return struct.unpack("<Q", self.take(8))[0]

    def u128(self) -> int:
        return int.from_bytes(self.take(16), "little")

    def string(self) -> str:
        raw = self.take(self.u32())
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError:
            raise NearBridgeError("invalid UTF-8 in borsh string") from None

    def byte_vec(self) -> bytes:
        return self.take(self.u32())

    def public_key(self) -> bytes:
        if self.u8() != 0:
            raise NearBridgeError("only ED25519 keys are supported")
        return self.take(32)

    def done(self) -> bool:
        return self.off == len(self.data)


def _parse_action(reader: _Reader) -> dict:
    tag = reader.u8()
    if tag == 0:
        return {"type": "create_account"}
    if tag == 1:
        code = reader.byte_vec()
        return {"type": "deploy_contract", "code_len": len(code),
                "code_hash": hashlib.sha256(code).hexdigest(), "code": code}
    if tag == 2:
        method = reader.string()
        args = reader.byte_vec()
        gas = reader.u64()
        deposit = reader.u128()
        return {"type": "function_call", "method_name": method, "args": args,
                "gas": gas, "deposit": deposit}
    if tag == 3:
        return {"type": "transfer", "deposit": reader.u128()}
    if tag == 4:
        stake = reader.u128()
        return {"type": "stake", "stake": stake, "public_key": reader.public_key()}
    if tag == 5:
        pubkey = reader.public_key()
        nonce = reader.u64()
        permission = reader.u8()
        if permission == 1:
            parsed_permission: dict = {"type": "full_access"}
        elif permission == 0:
            flag = reader.u8()
            allowance = reader.u128() if flag == 1 else None
            receiver = reader.string()
            names = [reader.string() for _ in range(reader.u32())]
            parsed_permission = {"type": "function_call", "allowance": allowance,
                                 "receiver_id": receiver, "method_names": names}
        else:
            raise NearBridgeError("invalid access key permission tag")
        return {"type": "add_key", "public_key": pubkey,
                "access_key": {"nonce": nonce, "permission": parsed_permission}}
    if tag == 6:
        return {"type": "delete_key", "public_key": reader.public_key()}
    if tag == 7:
        return {"type": "delete_account", "beneficiary_id": reader.string()}
    raise NearBridgeError(f"unsupported action tag {tag}")


def parse_signed_transaction(data: bytes) -> dict:
    """Parse a borsh SignedTransaction (V0).  Also returns the unsigned
    prefix bytes and the transaction hash (sha256 of the unsigned part)."""
    if type(data) is not bytes or len(data) < 65:
        raise NearBridgeError("malformed signed transaction")
    unsigned, sig_tail = data[:-65], data[-65:]
    if sig_tail[0] != 0:
        raise NearBridgeError("only ED25519 signatures are supported")
    reader = _Reader(unsigned)
    signer_id = reader.string()
    pubkey = reader.public_key()
    nonce = reader.u64()
    receiver_id = reader.string()
    block_hash = reader.take(32)
    actions = [_parse_action(reader) for _ in range(reader.u32())]
    if not reader.done():
        raise NearBridgeError("trailing bytes in transaction")
    return {"signer_id": signer_id, "public_key": pubkey, "nonce": nonce,
            "receiver_id": receiver_id, "block_hash": block_hash,
            "actions": actions, "signature": sig_tail[1:],
            "unsigned": unsigned,
            "tx_hash": hashlib.sha256(unsigned).digest()}


# ---------------------------------------------------------------------------
# JSON-RPC client (stdlib only, mirroring the SolanaRPC discipline)
# ---------------------------------------------------------------------------

class NearRPCError(NearBridgeError):
    pass


class NearRPC:
    """Minimal NEAR JSON-RPC client.  HTTPS, or HTTP for loopback only.

    Method shapes follow near-api-js / the NEAR JSON-RPC API:
    ``broadcast_tx_commit`` takes the base64 signed transaction as the
    bare params value; ``query`` takes an object; ``tx`` takes
    [tx_hash, signer_account_id].
    """

    def __init__(self, endpoint: str):
        parts = urlsplit(endpoint)
        host = (parts.hostname or "").lower()
        loopback = host in ("127.0.0.1", "localhost", "::1")
        if parts.scheme == "http" and not loopback:
            raise NearRPCError("NEAR RPC over HTTP is only allowed for loopback")
        if parts.scheme not in ("http", "https") or not host:
            raise NearRPCError("invalid NEAR RPC endpoint")
        if parts.username or parts.password or parts.fragment:
            raise NearRPCError("NEAR RPC endpoint must not carry credentials/fragment")
        self.endpoint = endpoint
        self._id = 0

    def rpc(self, method: str, params):
        self._id += 1
        payload = json.dumps({"jsonrpc": "2.0", "id": self._id,
                              "method": method, "params": params},
                             separators=(",", ":")).encode()

        class _NoRedirect(HTTPRedirectHandler):
            def redirect_request(self, req, fp, code, msg, headers, newurl):
                raise NearRPCError("NEAR RPC redirect denied")

        req = Request(self.endpoint, data=payload,
                      headers={"Content-Type": "application/json"}, method="POST")
        try:
            with build_opener(_NoRedirect()).open(req, timeout=30) as response:
                raw = response.read(4_000_001)
        except NearRPCError:
            raise
        except Exception as exc:
            raise NearRPCError(f"NEAR RPC transport failure: {exc}") from exc
        if len(raw) > 4_000_000:
            raise NearRPCError("NEAR RPC response oversized")
        doc = json.loads(raw)
        if type(doc) is not dict or doc.get("id") != self._id:
            raise NearRPCError("NEAR RPC response malformed")
        if "error" in doc:
            raise NearRPCError(f"NEAR RPC error: {doc['error']}")
        return doc.get("result")

    def status(self) -> dict:
        return self.rpc("status", [])

    def latest_block_hash(self) -> bytes:
        result = self.rpc("block", {"finality": "final"})
        return _b58_hash32(result["header"]["hash"], "block hash")

    def view_account(self, account_id: str) -> dict | None:
        validate_account_id(account_id)
        try:
            result = self.rpc("query", {"request_type": "view_account",
                                        "finality": "final",
                                        "account_id": account_id})
        except NearRPCError as exc:
            if "UNKNOWN_ACCOUNT" in str(exc) or "does not exist" in str(exc):
                return None
            raise
        return result

    def view_access_key_nonce(self, account_id: str, pubkey: bytes) -> int:
        result = self.rpc("query", {
            "request_type": "view_access_key", "finality": "final",
            "account_id": account_id,
            "public_key": "ed25519:" + b58encode(pubkey)})
        return int(result["nonce"])

    def call_function(self, account_id: str, method_name: str, args: dict):
        import base64
        result = self.rpc("query", {
            "request_type": "call_function", "finality": "final",
            "account_id": account_id, "method_name": method_name,
            "args_base64": base64.b64encode(
                json.dumps(args, separators=(",", ":")).encode()).decode()})
        raw = bytes(result["result"])
        if not raw:
            return None
        return json.loads(raw.decode("utf-8"))

    def broadcast_tx_commit(self, signed_tx: bytes) -> dict:
        import base64
        result = self.rpc("broadcast_tx_commit",
                          base64.b64encode(signed_tx).decode())
        status = (result or {}).get("status") or {}
        if "Failure" in status:
            raise NearRPCError(f"NEAR transaction failed: {status['Failure']}")
        return result

    def tx_status(self, tx_hash_b58: str, signer_id: str) -> dict | None:
        try:
            return self.rpc("tx", [tx_hash_b58, signer_id])
        except NearRPCError as exc:
            text = str(exc)
            if "UNKNOWN_TRANSACTION" in text or "not found" in text.lower():
                return None
            raise


# ---------------------------------------------------------------------------
# Coordinator state machine (mirrors SolanaBridgeCoordinator)
# ---------------------------------------------------------------------------

class NearBridgeCoordinator:
    def __init__(self, contract_account: str, attesters: NearAttesterSet):
        self.contract_account = validate_account_id(contract_account)
        self.attesters = attesters
        self.intents: dict[str, dict] = {}
        self.mint_packages: dict[str, dict] = {}
        self.burns: dict[str, dict] = {}

    def expected_lock_id(self, state: dict, owner: str, nonce: int) -> str:
        return lock_id_for(state["genesis_hash"], owner, nonce)

    def register_intent(self, intent: dict) -> dict:
        payload = verify_intent(intent)
        if payload["dest_contract"] != self.contract_account:
            raise NearBridgeError("intent targets a different bridge contract")
        lock_id = payload["lock_id"]
        if lock_id in self.intents and self.intents[lock_id] != payload:
            raise NearBridgeError("conflicting intent already registered for lock")
        self.intents[lock_id] = payload
        return payload

    def check_lock_for_near(self, state: dict, genesis_hash: str,
                            lock_id: str) -> dict:
        """The internal lock must exist, be fully minted into escrow, and
        name the NEAR gateway as its destination."""
        lock = (state.get("bridge_locks") or {}).get(lock_id)
        if type(lock) is not dict:
            raise NearBridgeError("unknown internal bridge lock")
        intent = self.intents.get(lock_id)
        if intent is None:
            raise NearBridgeError("no NEAR intent registered for this lock")
        if lock.get("dest_evm") != GATEWAY_EVM_ADDRESS:
            raise NearBridgeError("lock destination is not the NEAR gateway")
        if lock.get("status") != "minted":
            raise NearBridgeError("internal lock is not in minted state")
        if lock.get("owner") != intent["owner"] \
                or int(lock.get("amount", -1)) != intent["amount"] \
                or intent["genesis"] != genesis_hash:
            raise NearBridgeError("lock does not match the registered intent")
        return lock

    # -- outbound: FORTYX -> NEAR --------------------------------------

    def build_mint_package(self, state: dict, genesis_hash: str, lock_id: str,
                           credentials: list[dict]) -> dict:
        """Collect and verify BOTH attestation layers for a mint.

        ``credentials`` items: {"wallet": native validator wallet,
        "bridge_seed": 32-byte Ed25519 seed}.  The native layer is what
        authorises the coordinator to relay at all; the Ed25519 layer is
        what the NEAR contract will verify on-chain.
        """
        lock = self.check_lock_for_near(state, genesis_hash, lock_id)
        intent = self.intents[lock_id]
        message = mint_message(genesis_hash, lock_id, lock["amount"],
                               intent["dest_account"], self.contract_account)
        native_records = [attest_native(c["wallet"], message) for c in credentials]
        check_native_attestations(self.attesters, message, native_records)
        bridge_records = [attest_bridge(c["bridge_seed"], message) for c in credentials]
        check_bridge_attestations(self.attesters, message, bridge_records)
        package = {"lock_id": lock_id, "amount": lock["amount"],
                   "dest_account": intent["dest_account"],
                   "message": message.hex(),
                   "native_attestations": native_records,
                   "bridge_attestations": bridge_records}
        self.mint_packages[lock_id] = package
        return package

    def mint_call_args(self, package: dict) -> dict:
        """Function-call arguments for the contract's ``mint_wrapped``."""
        return {"genesis": parse_mint_message(bytes.fromhex(package["message"]))["genesis"],
                "lock_id": package["lock_id"],
                "amount": str(package["amount"]),
                "dest": package["dest_account"],
                "attestations": [{"public_key": r["public_key"],
                                  "signature": r["signature"]}
                                 for r in package["bridge_attestations"]]}

    def build_mint_transaction(self, relayer_account: str, relayer_seed: bytes,
                               nonce: int, block_hash: bytes,
                               package: dict) -> tuple[bytes, str]:
        action = function_call_action("mint_wrapped",
                                      self.mint_call_args(package),
                                      MINT_GAS, 0)
        return sign_transaction(relayer_seed, relayer_account, nonce,
                                self.contract_account, block_hash, [action])

    # -- inbound: NEAR -> FORTYX ---------------------------------------

    def build_burn_transaction(self, holder_account: str, holder_seed: bytes,
                               nonce: int, block_hash: bytes, lock_id: str,
                               amount: int, fortyx_owner: str) -> tuple[bytes, str]:
        args = {"lock_id": lock_id, "amount": str(amount),
                "fortyx_owner": fortyx_owner}
        action = function_call_action("burn_for_release", args, DEFAULT_GAS, 0)
        return sign_transaction(holder_seed, holder_account, nonce,
                                self.contract_account, block_hash, [action])

    def verify_burn_package(self, rpc: NearRPC, genesis_hash: str, lock_id: str,
                            burn_tx_hash_b58: str,
                            native_records: list[dict]) -> dict:
        """Accept a NEAR burn only with: the intent, a finalised NEAR
        transaction calling burn_for_release with matching arguments, a
        matching on-chain burn record, and a threshold of native
        attester signatures over the release message binding the exact
        NEAR transaction hash."""
        intent = self.intents.get(lock_id)
        if intent is None:
            raise NearBridgeError("no NEAR intent registered for this lock")
        burn_hash = _b58_hash32(burn_tx_hash_b58, "NEAR burn transaction hash")
        tx = rpc.tx_status(burn_tx_hash_b58, intent["dest_account"])
        if tx is None:
            raise NearBridgeError("NEAR burn transaction not found")
        status = tx.get("status") or {}
        if "SuccessValue" not in status and "SuccessReceiptId" not in status:
            raise NearBridgeError("NEAR burn transaction did not succeed")
        view = tx.get("transaction") or {}
        if view.get("receiver_id") != self.contract_account:
            raise NearBridgeError("NEAR burn was not sent to the bridge contract")
        matched = False
        for action in view.get("actions") or []:
            call = action.get("FunctionCall") if type(action) is dict else None
            if not call or call.get("method_name") != "burn_for_release":
                continue
            import base64
            try:
                args = json.loads(base64.b64decode(call["args"]))
            except Exception:
                raise NearBridgeError("unparseable burn arguments") from None
            if args.get("lock_id") == lock_id \
                    and args.get("amount") == str(intent["amount"]) \
                    and args.get("fortyx_owner") == intent["owner"]:
                matched = True
        if not matched:
            raise NearBridgeError("no matching burn_for_release call in NEAR tx")
        record = rpc.call_function(self.contract_account, "get_burn_record",
                                   {"lock_id": lock_id})
        if record is None:
            raise NearBridgeError("NEAR burn record missing")
        if int(record.get("amount", -1)) != intent["amount"] \
                or record.get("burner") != intent["dest_account"] \
                or record.get("fortyx_owner") != intent["owner"]:
            raise NearBridgeError("NEAR burn record does not match the intent")
        message = release_message(genesis_hash, lock_id, intent["amount"],
                                  burn_hash, intent["owner"])
        check_native_attestations(self.attesters, message, native_records)
        package = {"lock_id": lock_id, "amount": intent["amount"],
                   "owner": intent["owner"], "burn_tx_hash": burn_tx_hash_b58,
                   "burner": record["burner"], "message": message.hex(),
                   "native_attestations": native_records}
        self.burns[lock_id] = package
        return package

    def attest_release_message(self, wallet: dict, genesis_hash: str,
                               lock_id: str, burn_tx_hash_b58: str) -> dict:
        """Validator-side helper for the inbound leg."""
        intent = self.intents.get(lock_id)
        if intent is None:
            raise NearBridgeError("no NEAR intent registered for this lock")
        burn_hash = _b58_hash32(burn_tx_hash_b58, "NEAR burn transaction hash")
        message = release_message(genesis_hash, lock_id, intent["amount"],
                                  burn_hash, intent["owner"])
        return attest_native(wallet, message)

    def build_release_policy(self, state: dict, genesis_hash: str,
                             lock_id: str, validator_wallets: list[dict]) -> dict:
        """Gate the internal release on a verified NEAR burn package and
        on the internal lock being in 'burned' state, then produce the
        internal bridge.attest policy (identical construction to the
        Solana leg)."""
        package = self.burns.get(lock_id)
        if package is None:
            raise NearBridgeError("no verified NEAR burn package for this lock")
        lock = (state.get("bridge_locks") or {}).get(lock_id)
        if type(lock) is not dict or lock.get("status") != "burned" \
                or int(lock.get("amount", -1)) != package["amount"] \
                or lock.get("owner") != package["owner"]:
            raise NearBridgeError("internal lock is not ready for release")
        records = [_internal_attest(wallet, genesis_hash, "release", lock)
                   for wallet in validator_wallets]
        return {"lock_id": lock_id, "attestations": records}


# ---------------------------------------------------------------------------
# Mock NEAR RPC + Python model of the wFYX bridge contract (offline E2E)
#
# The mock consumes the same borsh SignedTransactions the real client
# sends, verifies the Ed25519 signature over the transaction hash
# cryptographically, enforces access-key nonces (tx nonce must equal
# stored nonce + 1), and applies the contract model method by method,
# mirroring near/wfyx-bridge/contract/src/lib.rs check by check.
# Documented simplifications: gas is not metered, receipt/promises are
# not emulated (ft_transfer_call performs the transfer and reports 0
# unused), a failed transaction rolls back as a whole including the
# nonce, and account creation does not enforce NEAR's sub-account
# naming rules.
# ---------------------------------------------------------------------------

def _parse_u128_arg(value, name: str) -> int:
    if type(value) is not str or not value.isdigit():
        raise NearRPCError(f"invalid {name}")
    number = int(value)
    if number >= 2 ** 128:
        raise NearRPCError(f"{name} out of range")
    return number


def _contract_mint_message(genesis: str, lock_id: str, amount: int,
                           dest: str, contract_id: str) -> bytes:
    if amount > MAX_AMOUNT:
        raise NearRPCError("amount does not fit the bridge message")
    return mint_message(genesis, lock_id, amount, dest, contract_id)


class MockNearRPC(NearRPC):
    def __init__(self):
        # No network endpoint: rpc() is overridden.
        self.endpoint = "mock://near-testnet"
        self._id = 0
        self.accounts: dict[str, dict] = {}
        self.transactions: dict[str, dict] = {}
        self.height = 1

    # -- test-setup helpers (not RPC) -----------------------------------

    def add_account(self, account_id: str, pubkey: bytes | None = None,
                    balance: int = 0):
        validate_account_id(account_id)
        keys = {}
        if pubkey is not None:
            keys[pubkey.hex()] = {"nonce": 0, "permission": {"type": "full_access"}}
        self.accounts[account_id] = {"balance": balance, "keys": keys,
                                     "code": None, "contract": None}

    def fund(self, account_id: str, yocto: int):
        self.accounts[account_id]["balance"] += yocto

    def block_hash(self) -> bytes:
        return hashlib.sha256(b"near-mock-block-" + str(self.height).encode()).digest()

    # -- RPC surface ------------------------------------------------------

    def rpc(self, method: str, params):
        if method == "status":
            return {"chain_id": "testnet", "version": {"version": "mock"},
                    "latest_block_height": self.height,
                    "latest_block_hash": b58encode(self.block_hash()),
                    "sync_info": {"syncing": False}}
        if method == "block":
            return {"header": {"height": self.height,
                               "hash": b58encode(self.block_hash())}}
        if method == "query":
            return self._query(params)
        if method == "broadcast_tx_commit":
            import base64
            raw_b64 = params[0] if type(params) is list else params
            try:
                raw = base64.b64decode(raw_b64)
            except Exception:
                raise NearRPCError("invalid base64 transaction") from None
            return self._apply(raw)
        if method == "tx":
            record = self.transactions.get(params[0])
            if record is None:
                return None
            return {"status": {"SuccessValue": ""},
                    "transaction": record["view"],
                    "receipts_outcome": [
                        {"outcome": {"status": {"SuccessValue": ""}}}]}
        raise NearRPCError(f"unsupported mock method {method}")

    def _query(self, params: dict):
        request_type = params.get("request_type")
        if request_type == "view_account":
            account = self.accounts.get(params["account_id"])
            if account is None:
                raise NearRPCError(
                    f"account {params['account_id']} UNKNOWN_ACCOUNT")
            code_hash = ("11111111111111111111111111111111" if account["code"] is None
                         else b58encode(hashlib.sha256(account["code"]).digest()))
            return {"amount": str(account["balance"]), "locked": "0",
                    "code_hash": code_hash,
                    "storage_usage": len(account["code"] or b""),
                    "block_height": self.height,
                    "block_hash": b58encode(self.block_hash())}
        if request_type == "view_access_key":
            account = self.accounts.get(params["account_id"])
            pubkey = params["public_key"]
            raw = _b58_pubkey(pubkey.split(":", 1)[1]) if ":" in pubkey else None
            key = (account or {}).get("keys", {}).get(raw.hex()) if account else None
            if key is None:
                raise NearRPCError("access key not found")
            permission = key["permission"]
            view_permission: object = "FullAccess"
            if permission["type"] == "function_call":
                view_permission = {"FunctionCall": {
                    "allowance": (None if permission["allowance"] is None
                                  else str(permission["allowance"])),
                    "receiver_id": permission["receiver_id"],
                    "method_names": permission["method_names"]}}
            return {"nonce": key["nonce"], "permission": view_permission,
                    "block_height": self.height,
                    "block_hash": b58encode(self.block_hash())}
        if request_type == "call_function":
            import base64
            account = self.accounts.get(params["account_id"])
            if account is None or account["contract"] is None:
                raise NearRPCError("contract is not initialised on this account")
            try:
                args = json.loads(base64.b64decode(params["args_base64"]))
            except Exception:
                raise NearRPCError("invalid function call args") from None
            value, _transfers = _contract_call(
                account["contract"], params["account_id"], params["account_id"],
                params["method_name"], args, 0, view_only=True)
            return {"result": list(json.dumps(value).encode()), "logs": [],
                    "block_height": self.height,
                    "block_hash": b58encode(self.block_hash())}
        raise NearRPCError(f"unsupported query type {request_type}")

    # -- transaction application ------------------------------------------

    def _apply(self, raw: bytes) -> dict:
        import copy
        parsed = parse_signed_transaction(raw)
        try:
            Ed25519PublicKey.from_public_bytes(parsed["public_key"]).verify(
                parsed["signature"], parsed["tx_hash"])
        except (InvalidSignature, ValueError):
            raise NearRPCError("transaction signature invalid") from None
        snapshot = copy.deepcopy(self.accounts)
        try:
            view = self._execute(parsed)
        except NearRPCError:
            self.accounts = snapshot
            raise
        except NearBridgeError as exc:
            self.accounts = snapshot
            raise NearRPCError(str(exc)) from None
        tx_hash_b58 = b58encode(parsed["tx_hash"])
        self.transactions[tx_hash_b58] = {"parsed": parsed, "view": view}
        self.height += 1
        return {"status": {"SuccessValue": ""},
                "transaction": {"hash": tx_hash_b58,
                                "signer_id": parsed["signer_id"],
                                "receiver_id": parsed["receiver_id"]},
                "transaction_outcome": {"id": tx_hash_b58, "outcome": {
                    "status": {"SuccessReceiptId":
                               b58encode(hashlib.sha256(raw).digest())}}},
                "receipts_outcome": []}

    def _execute(self, parsed: dict) -> dict:
        signer_id = parsed["signer_id"]
        receiver_id = parsed["receiver_id"]
        signer = self.accounts.get(signer_id)
        if signer is None:
            raise NearRPCError("signer account does not exist")
        key = signer["keys"].get(parsed["public_key"].hex())
        if key is None:
            raise NearRPCError("access key not found for signer")
        if parsed["nonce"] != key["nonce"] + 1:
            raise NearRPCError("invalid nonce")
        permission = key["permission"]
        if receiver_id not in self.accounts and not (
                parsed["actions"] and parsed["actions"][0]["type"] == "create_account"):
            raise NearRPCError("receiver account does not exist")
        total_deposit = sum(a.get("deposit", 0) for a in parsed["actions"])
        if total_deposit > signer["balance"]:
            raise NearRPCError("signer balance too low for attached deposits")
        key["nonce"] = parsed["nonce"]
        for action in parsed["actions"]:
            if permission["type"] == "function_call":
                if action["type"] != "function_call" \
                        or receiver_id != permission["receiver_id"] \
                        or (permission["method_names"]
                            and action["method_name"] not in permission["method_names"]):
                    raise NearRPCError("function-call access key scope violated")
            self._execute_action(signer_id, receiver_id, action)
        import base64
        view_actions = []
        for action in parsed["actions"]:
            kind = action["type"]
            if kind == "function_call":
                view_actions.append({"FunctionCall": {
                    "method_name": action["method_name"],
                    "args": base64.b64encode(action["args"]).decode(),
                    "gas": action["gas"], "deposit": str(action["deposit"])}})
            elif kind == "transfer":
                view_actions.append({"Transfer": {"deposit": str(action["deposit"])}})
            elif kind == "create_account":
                view_actions.append("CreateAccount")
            elif kind == "deploy_contract":
                view_actions.append({"DeployContract": {
                    "code": base64.b64encode(action["code"]).decode()}})
            elif kind == "add_key":
                view_actions.append({"AddKey": {
                    "public_key": "ed25519:" + b58encode(action["public_key"]),
                    "access_key": {"nonce": action["access_key"]["nonce"],
                                   "permission": "FullAccess"}}})
            elif kind == "delete_key":
                view_actions.append({"DeleteKey": {
                    "public_key": "ed25519:" + b58encode(action["public_key"])}})
            elif kind == "delete_account":
                view_actions.append({"DeleteAccount": {
                    "beneficiary_id": action["beneficiary_id"]}})
            else:
                view_actions.append({kind: {}})
        return {"signer_id": signer_id,
                "public_key": "ed25519:" + b58encode(parsed["public_key"]),
                "nonce": parsed["nonce"], "receiver_id": receiver_id,
                "block_hash": b58encode(parsed["block_hash"]),
                "actions": view_actions}

    def _execute_action(self, signer_id: str, receiver_id: str, action: dict):
        signer = self.accounts[signer_id]
        kind = action["type"]
        if kind == "create_account":
            if receiver_id in self.accounts:
                raise NearRPCError("receiver account already exists")
            self.accounts[receiver_id] = {"balance": 0, "keys": {},
                                          "code": None, "contract": None}
            return
        receiver = self.accounts.get(receiver_id)
        if receiver is None:
            raise NearRPCError("receiver account does not exist")
        if kind == "transfer":
            signer["balance"] -= action["deposit"]
            receiver["balance"] += action["deposit"]
            return
        if kind == "deploy_contract":
            if receiver_id != signer_id and receiver["code"] is not None:
                raise NearRPCError("contract already deployed")
            receiver["code"] = action["code"]
            return
        if kind == "add_key":
            permission = action["access_key"]["permission"]
            stored = {"type": permission["type"]}
            if permission["type"] == "function_call":
                stored.update({"allowance": permission["allowance"],
                               "receiver_id": permission["receiver_id"],
                               "method_names": permission["method_names"]})
            receiver["keys"][action["public_key"].hex()] = {
                "nonce": action["access_key"]["nonce"], "permission": stored}
            return
        if kind == "delete_key":
            receiver["keys"].pop(action["public_key"].hex(), None)
            return
        if kind == "delete_account":
            beneficiary = self.accounts.get(action["beneficiary_id"])
            if beneficiary is None:
                raise NearRPCError("beneficiary account does not exist")
            beneficiary["balance"] += receiver["balance"]
            del self.accounts[receiver_id]
            return
        if kind == "function_call":
            if receiver["code"] is None:
                raise NearRPCError("receiver has no contract code")
            deposit = action["deposit"]
            signer["balance"] -= deposit
            receiver["balance"] += deposit
            try:
                args = json.loads(action["args"].decode("utf-8"))
            except Exception:
                raise NearRPCError("function call args are not JSON") from None
            if action["method_name"] == "new" and receiver["contract"] is None:
                receiver["contract"] = _contract_new(args)
                return
            if receiver["contract"] is None:
                raise NearRPCError("contract is not initialised")
            _value, transfers = _contract_call(
                receiver["contract"], receiver_id, signer_id,
                action["method_name"], args, deposit, view_only=False)
            for target, amount in transfers:
                if amount > receiver["balance"]:
                    raise NearRPCError("contract balance too low for refund")
                receiver["balance"] -= amount
                self.accounts[target]["balance"] += amount
            return
        raise NearRPCError(f"unsupported action {kind}")


# ---------------------------------------------------------------------------
# Python model of the bridge contract (mirrors the Rust implementation)
# ---------------------------------------------------------------------------

def _contract_new(args: dict) -> dict:
    owner_id = validate_account_id(args.get("owner_id"))
    attesters_arg = args.get("attesters")
    threshold = args.get("threshold")
    if type(attesters_arg) is not list \
            or not (1 <= len(attesters_arg) <= MAX_ATTESTERS):
        raise NearRPCError("attester count out of range")
    attesters = []
    for item in attesters_arg:
        try:
            raw = bytes.fromhex(item)
        except (TypeError, ValueError):
            raise NearRPCError("attester public key is not hex") from None
        if len(raw) != 32:
            raise NearRPCError("attester public key must be 32 bytes")
        if raw in attesters:
            raise NearRPCError("duplicate attester public key")
        attesters.append(raw)
    if type(threshold) is not int or not (1 <= threshold <= len(attesters)):
        raise NearRPCError("threshold out of range")
    return {"owner_id": owner_id, "attesters": attesters, "threshold": threshold,
            "total_supply": 0, "balances": {}, "storage": {},
            "processed_locks": {}, "burn_records": {}}


def _require_owner(state: dict, caller: str):
    if caller != state["owner_id"]:
        raise NearRPCError("only the contract owner may do this")


def _contract_call(state: dict, contract_id: str, caller: str, method: str,
                   args: dict, deposit: int, view_only: bool):
    """Returns (return_value, transfers_out).  ``caller`` is the
    predecessor account (for views invoked via query: the contract
    itself, which is why owner-gated mutating methods also fail there).
    """
    mutating = method in ("update_attesters", "mint_wrapped", "burn_for_release",
                          "ft_transfer", "ft_transfer_call", "storage_deposit",
                          "storage_withdraw", "storage_unregister")
    if view_only and mutating:
        raise NearRPCError("mutating method called as a view")
    if method == "get_owner":
        return state["owner_id"], []
    if method == "get_attesters":
        return [key.hex() for key in state["attesters"]], []
    if method == "get_threshold":
        return state["threshold"], []
    if method == "update_attesters":
        _require_owner(state, caller)
        fresh = _contract_new({"owner_id": state["owner_id"],
                               "attesters": args.get("attesters"),
                               "threshold": args.get("threshold")})
        state["attesters"] = fresh["attesters"]
        state["threshold"] = fresh["threshold"]
        return None, []
    if method == "mint_wrapped":
        if deposit != 0:
            raise NearRPCError("mint_wrapped does not accept a deposit")
        genesis = args.get("genesis")
        lock_id = args.get("lock_id")
        _hex32(genesis, "genesis hash")
        _hex32(lock_id, "lock id")
        amount = _parse_u128_arg(args.get("amount"), "amount")
        if amount == 0:
            raise NearRPCError("mint amount must be positive")
        dest = validate_account_id(args.get("dest"))
        message = _contract_mint_message(genesis, lock_id, amount, dest, contract_id)
        seen: set[bytes] = set()
        for record in args.get("attestations") or []:
            try:
                pub = bytes.fromhex(record["public_key"])
                sig = bytes.fromhex(record["signature"])
            except (KeyError, TypeError, ValueError):
                raise NearRPCError("attestation is not valid hex") from None
            if pub not in state["attesters"] or pub in seen:
                continue
            try:
                Ed25519PublicKey.from_public_bytes(pub).verify(sig, message)
            except (InvalidSignature, ValueError):
                continue
            seen.add(pub)
        if len(seen) < state["threshold"]:
            raise NearRPCError("attestation threshold not reached")
        if lock_id in state["processed_locks"]:
            raise NearRPCError("lock already processed")
        if dest not in state["storage"]:
            raise NearRPCError("destination account is not storage-registered")
        state["balances"][dest] = state["balances"].get(dest, 0) + amount
        state["total_supply"] += amount
        state["processed_locks"][lock_id] = {"dest": dest, "amount": amount}
        return None, []
    if method == "burn_for_release":
        if deposit != 0:
            raise NearRPCError("burn_for_release does not accept a deposit")
        lock_id = args.get("lock_id")
        _hex32(lock_id, "lock id")
        amount = _parse_u128_arg(args.get("amount"), "amount")
        if amount == 0:
            raise NearRPCError("burn amount must be positive")
        owner = args.get("fortyx_owner")
        if type(owner) is not str or not (0 < len(owner) <= 64) \
                or not all(c.isascii() and c.isalnum() for c in owner):
            raise NearRPCError("invalid FORTYX owner string")
        if lock_id in state["burn_records"]:
            raise NearRPCError("burn already recorded for this lock")
        balance = state["balances"].get(caller, 0)
        if balance < amount:
            raise NearRPCError("insufficient wFYX balance")
        state["balances"][caller] = balance - amount
        state["total_supply"] -= amount
        state["burn_records"][lock_id] = {"burner": caller, "amount": amount,
                                          "fortyx_owner": owner}
        return None, []
    if method == "get_processed_lock":
        record = state["processed_locks"].get(args.get("lock_id"))
        if record is None:
            return None, []
        return {"dest": record["dest"], "amount": str(record["amount"])}, []
    if method == "get_burn_record":
        record = state["burn_records"].get(args.get("lock_id"))
        if record is None:
            return None, []
        return {"burner": record["burner"], "amount": str(record["amount"]),
                "fortyx_owner": record["fortyx_owner"]}, []
    if method in ("ft_transfer", "ft_transfer_call"):
        if deposit != 1:
            raise NearRPCError("ft_transfer requires exactly 1 yoctoNEAR")
        receiver = validate_account_id(args.get("receiver_id"))
        amount = _parse_u128_arg(args.get("amount"), "amount")
        if amount == 0:
            raise NearRPCError("transfer amount must be positive")
        if receiver not in state["storage"]:
            raise NearRPCError("receiver account is not registered for storage")
        if caller == receiver:
            raise NearRPCError("transfer to self is not allowed")
        balance = state["balances"].get(caller, 0)
        if balance < amount:
            raise NearRPCError("insufficient wFYX balance")
        state["balances"][caller] = balance - amount
        state["balances"][receiver] = state["balances"].get(receiver, 0) + amount
        # Promise/callback emulation is out of scope for the mock:
        # ft_transfer_call performs the transfer and reports 0 unused.
        return ("0" if method == "ft_transfer_call" else None), []
    if method == "ft_balance_of":
        return str(state["balances"].get(args.get("account_id"), 0)), []
    if method == "ft_total_supply":
        return str(state["total_supply"]), []
    if method == "ft_metadata":
        return {"spec": "ft-1.0.0", "name": "Wrapped FYX", "symbol": "wFYX",
                "icon": None, "reference": None, "reference_hash": None,
                "decimals": WFYX_DECIMALS}, []
    if method == "storage_deposit":
        account_id = args.get("account_id") or caller
        validate_account_id(account_id)
        total = state["storage"].get(account_id, 0)
        if total == 0 and deposit < MIN_STORAGE_DEPOSIT:
            raise NearRPCError("attached deposit less than the minimum storage balance")
        state["storage"][account_id] = total + deposit
        return {"total": str(total + deposit),
                "available": str(total + deposit - MIN_STORAGE_DEPOSIT)}, []
    if method == "storage_withdraw":
        if deposit != 0:
            raise NearRPCError("storage_withdraw does not accept a deposit")
        total = state["storage"].get(caller)
        if total is None:
            raise NearRPCError("account is not storage-registered")
        available = total - MIN_STORAGE_DEPOSIT
        amount_arg = args.get("amount")
        amount = available if amount_arg is None else _parse_u128_arg(amount_arg, "amount")
        if amount == 0 or amount > available:
            raise NearRPCError("withdraw amount out of range")
        state["storage"][caller] = total - amount
        return ({"total": str(total - amount),
                 "available": str(available - amount)}, [(caller, amount)])
    if method == "storage_unregister":
        if deposit != 0:
            raise NearRPCError("storage_unregister does not accept a deposit")
        total = state["storage"].get(caller)
        if total is None:
            return False, []
        balance = state["balances"].get(caller, 0)
        if balance > 0:
            if not args.get("force"):
                # Mirrors the Rust contract: refuses by returning false,
                # leaving all state untouched (the call itself succeeds).
                return False, []
            state["balances"][caller] = 0
            state["total_supply"] -= balance
        del state["storage"][caller]
        return True, [(caller, total)]
    if method == "storage_balance_of":
        total = state["storage"].get(args.get("account_id"))
        if total is None:
            return None, []
        return {"total": str(total),
                "available": str(total - MIN_STORAGE_DEPOSIT)}, []
    if method == "storage_balance_bounds":
        return {"min": str(MIN_STORAGE_DEPOSIT), "max": None}, []
    raise NearRPCError(f"unknown contract method {method}")
