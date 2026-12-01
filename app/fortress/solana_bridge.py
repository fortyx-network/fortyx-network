"""External bridge leg: FORTYX <-> Solana devnet (RESEARCH PROTOTYPE).

DEVNET ONLY -- NO REAL ASSETS.  This module is the off-chain coordinator
layer for moving FYX between a FORTYX research devnet and Solana devnet as
a wrapped SPL token (wFYX).  It deliberately does NOT add consensus
transaction kinds: the FORTYX side reuses the internal bridge
(``fortress/bridge.py``) as its escrow engine, with the Solana gateway as
the internal destination:

  outbound   owner bridge_lock(dest_evm=GATEWAY_EVM_ADDRESS)
             -> relayer bridge_mint (internal wrapped claim is credited to
                the gateway address, i.e. held by the bridge, not by a user)
             -> attesters sign the binary Solana mint message; the Solana
                program verifies >= threshold Ed25519 signatures in-program
                and mints wFYX to the owner's Solana address.
  inbound    owner burns wFYX in the Solana program (one-shot BurnRecord)
             -> coordinator verifies the burn proof package (Solana tx +
                BurnRecord account + attester threshold signatures over the
                binary release message binding the Solana burn tx signature)
             -> owner bridge_burn (internal claim at the gateway is burned)
             -> relayer bridge_release with the internal validator
                attestations; escrow returns to the owner.

Trust model and limits are specified in
docs/SOLANA_BRIDGE_DESIGN_20261117.md.  The main prototype limitation: the
binding between the Solana burn and the FORTYX release is enforced by the
attester/coordinator policy layer, exactly like the internal bridge's
attestations -- consensus itself only sees the internal bridge kinds.

Solana specifics implemented here with the standard library only:
base58, PDA derivation (with a real ed25519 curve check), legacy
transaction serialisation, the Ed25519 signature-verification
instruction, SPL-token / associated-token instruction encodings, a
JSON-RPC client, and a mock RPC that applies the same wire formats and
signature rules for offline end-to-end tests.
"""
from __future__ import annotations

import hashlib
import json
import struct
from urllib.parse import urlsplit
from urllib.request import Request, build_opener, HTTPRedirectHandler

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey, Ed25519PublicKey)

from .bridge import attest as _internal_attest, lock_id_for
from .core import MAX_AMOUNT, Reject, min_quorum
from .crypto import DEMO, canonical, digest, sign, verify

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

DEST_CHAIN = "solana-devnet"
SOLANA_CLUSTER = "devnet"

# Internal bridge destination used for every Solana-bound lock.  The
# internal wrapped claim is credited here at bridge_mint time; it is the
# bridge's bookkeeping claim backing the SPL wFYX on Solana.
GATEWAY_EVM_ADDRESS = "0x" + digest({"bridge": "fortyx-solana-gateway-v1"})[:40]

DOMAIN_INTENT = b"FORTYX/SOLANA-BRIDGE/INTENT/V1\0"
MINT_MESSAGE_PREFIX = b"FORTYX/SOL-BRIDGE-MINT/V1"          # 25 bytes
RELEASE_MESSAGE_PREFIX = b"FORTYX/SOL-BRIDGE-RELEASE/V1"    # 28 bytes

SYSTEM_PROGRAM_ID = bytes(32)
TOKEN_PROGRAM_ID_B58 = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"
ATA_PROGRAM_ID_B58 = "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL"
ED25519_PROGRAM_ID_B58 = "Ed25519SigVerify111111111111111111111111111"
SYSVAR_INSTRUCTIONS_B58 = "Sysvar1nstructions1111111111111111111111111"
SYSVAR_RENT_B58 = "SysvarRent111111111111111111111111111111111"

WFYX_DECIMALS = 0  # 1 native FYX unit == 1 wFYX base unit, integer-exact

CONFIG_DISC = b"WFYXCFG1"
LOCK_DISC = b"WFYXLCK1"
BURN_DISC = b"WFYXBRN1"
MAX_ATTESTERS = 16
CONFIG_SIZE = 76 + 32 * MAX_ATTESTERS          # 588
LOCK_RECORD_SIZE = 8 + 32 + 8 + 32             # 80
BURN_RECORD_SIZE = 8 + 32 + 8 + 32 + 1 + 64    # 145
MINT_ACCOUNT_SIZE = 82
TOKEN_ACCOUNT_SIZE = 165

_B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


class SolanaBridgeError(Reject):
    """A Solana bridge package, message or RPC view was rejected."""


# ---------------------------------------------------------------------------
# base58 (general purpose)
# ---------------------------------------------------------------------------

def b58encode(data: bytes) -> str:
    if type(data) is not bytes:
        raise SolanaBridgeError("base58 input must be bytes")
    n = int.from_bytes(data, "big") if data else 0
    encoded = ""
    while n:
        n, r = divmod(n, 58)
        encoded = _B58_ALPHABET[r] + encoded
    return "1" * (len(data) - len(data.lstrip(b"\x00"))) + encoded


def b58decode(value: str) -> bytes:
    if type(value) is not str or not value or len(value) > 128:
        raise SolanaBridgeError("invalid base58 string")
    n = 0
    for c in value:
        if c not in _B58_ALPHABET:
            raise SolanaBridgeError("invalid base58 character")
        n = n * 58 + _B58_ALPHABET.index(c)
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b""
    result = b"\x00" * (len(value) - len(value.lstrip("1"))) + raw
    return result


def b58decode_pubkey(value: str) -> bytes:
    raw = b58decode(value)
    if len(raw) != 32:
        raise SolanaBridgeError("Solana public key must decode to 32 bytes")
    return raw


TOKEN_PROGRAM_ID = b58decode_pubkey(TOKEN_PROGRAM_ID_B58)
ATA_PROGRAM_ID = b58decode_pubkey(ATA_PROGRAM_ID_B58)
ED25519_PROGRAM_ID = b58decode_pubkey(ED25519_PROGRAM_ID_B58)
SYSVAR_INSTRUCTIONS_ID = b58decode_pubkey(SYSVAR_INSTRUCTIONS_B58)
SYSVAR_RENT_ID = b58decode_pubkey(SYSVAR_RENT_B58)


# ---------------------------------------------------------------------------
# PDA derivation (ed25519 point check implemented from the curve equation)
# ---------------------------------------------------------------------------

_ED_P = 2 ** 255 - 19
_ED_D = (-121665 * pow(121666, _ED_P - 2, _ED_P)) % _ED_P
_ED_I = pow(2, (_ED_P - 1) // 4, _ED_P)


def _is_on_curve(point: bytes) -> bool:
    if len(point) != 32:
        return False
    y = int.from_bytes(point, "little") & ((1 << 255) - 1)  # strip the sign bit
    if y >= _ED_P:
        return False
    yy = y * y % _ED_P
    xx = (yy - 1) * pow((_ED_D * yy + 1) % _ED_P, _ED_P - 2, _ED_P) % _ED_P
    x = pow(xx, (_ED_P + 3) // 8, _ED_P)
    if (x * x - xx) % _ED_P != 0:
        x = x * _ED_I % _ED_P
    return (x * x - xx) % _ED_P == 0


def find_program_address(seeds: list[bytes], program_id: bytes) -> tuple[bytes, int]:
    if len(program_id) != 32 or len(seeds) > 16:
        raise SolanaBridgeError("invalid PDA inputs")
    for seed in seeds:
        if type(seed) is not bytes or len(seed) > 32:
            raise SolanaBridgeError("invalid PDA seed")
    for bump in range(255, -1, -1):
        candidate = hashlib.sha256(
            b"".join(seeds) + bytes([bump]) + program_id + b"ProgramDerivedAddress").digest()
        if not _is_on_curve(candidate):
            return candidate, bump
    raise SolanaBridgeError("no viable PDA bump")


def associated_token_address(owner: bytes, mint: bytes) -> bytes:
    ata, _ = find_program_address([owner, TOKEN_PROGRAM_ID, mint], ATA_PROGRAM_ID)
    return ata


# ---------------------------------------------------------------------------
# Cross-chain binary messages (must match solana/wfyx-bridge program exactly)
# ---------------------------------------------------------------------------

def _hex32(value: str, name: str) -> bytes:
    if type(value) is not str:
        raise SolanaBridgeError(f"invalid {name}")
    try:
        raw = bytes.fromhex(value)
    except ValueError:
        raise SolanaBridgeError(f"invalid {name}") from None
    if len(raw) != 32:
        raise SolanaBridgeError(f"invalid {name} length")
    return raw


def mint_message(genesis_hash: str, lock_id: str, amount: int,
                 dest_pubkey: bytes, mint_pubkey: bytes) -> bytes:
    """The exact byte string attesters sign and the Solana program rebuilds."""
    if type(amount) is not int or not 0 < amount <= MAX_AMOUNT:
        raise SolanaBridgeError("invalid mint amount")
    if len(dest_pubkey) != 32 or len(mint_pubkey) != 32:
        raise SolanaBridgeError("invalid Solana public key in mint message")
    return (MINT_MESSAGE_PREFIX + _hex32(genesis_hash, "genesis hash")
            + _hex32(lock_id, "lock id") + struct.pack("<Q", amount)
            + dest_pubkey + mint_pubkey)


def parse_mint_message(message: bytes) -> dict:
    if type(message) is not bytes or len(message) != len(MINT_MESSAGE_PREFIX) + 136:
        raise SolanaBridgeError("malformed mint message")
    if not message.startswith(MINT_MESSAGE_PREFIX):
        raise SolanaBridgeError("mint message prefix mismatch")
    off = len(MINT_MESSAGE_PREFIX)
    return {"genesis": message[off:off + 32].hex(),
            "lock_id": message[off + 32:off + 64].hex(),
            "amount": struct.unpack("<Q", message[off + 64:off + 72])[0],
            "dest": message[off + 72:off + 104],
            "mint": message[off + 104:off + 136]}


def release_message(genesis_hash: str, lock_id: str, amount: int,
                    burn_tx_signature: bytes, fortyx_owner: str) -> bytes:
    """Binds a FORTYX release to one specific Solana burn transaction."""
    if type(amount) is not int or not 0 < amount <= MAX_AMOUNT:
        raise SolanaBridgeError("invalid release amount")
    if len(burn_tx_signature) != 64:
        raise SolanaBridgeError("invalid Solana burn transaction signature")
    owner = fortyx_owner.encode("ascii")
    if not (0 < len(owner) <= 64):
        raise SolanaBridgeError("invalid FORTYX owner address")
    return (RELEASE_MESSAGE_PREFIX + _hex32(genesis_hash, "genesis hash")
            + _hex32(lock_id, "lock id") + struct.pack("<Q", amount)
            + burn_tx_signature + bytes([len(owner)]) + owner)


def parse_release_message(message: bytes) -> dict:
    head = len(RELEASE_MESSAGE_PREFIX) + 32 + 32 + 8 + 64
    if type(message) is not bytes or len(message) < head + 1:
        raise SolanaBridgeError("malformed release message")
    if not message.startswith(RELEASE_MESSAGE_PREFIX):
        raise SolanaBridgeError("release message prefix mismatch")
    off = len(RELEASE_MESSAGE_PREFIX)
    owner_len = message[head]
    if len(message) != head + 1 + owner_len:
        raise SolanaBridgeError("malformed release message length")
    return {"genesis": message[off:off + 32].hex(),
            "lock_id": message[off + 32:off + 64].hex(),
            "amount": struct.unpack("<Q", message[off + 64:off + 72])[0],
            "burn_tx_signature": message[off + 72:off + 136],
            "owner": message[head + 1:].decode("ascii")}


# ---------------------------------------------------------------------------
# Owner intent (signed on the FORTYX side with the lock owner's wallet)
# ---------------------------------------------------------------------------

def intent_payload(genesis_hash: str, lock_id: str, amount: int, owner: str,
                   dest_address: str, dest_mint: str) -> dict:
    return {"dest_chain": DEST_CHAIN, "cluster": SOLANA_CLUSTER,
            "genesis": genesis_hash, "lock_id": lock_id, "amount": amount,
            "owner": owner, "dest_address": dest_address, "dest_mint": dest_mint}


def sign_intent(wallet: dict, genesis_hash: str, lock_id: str, amount: int,
                dest_address: str, dest_mint: str) -> dict:
    payload = intent_payload(genesis_hash, lock_id, amount, wallet["address"],
                             dest_address, dest_mint)
    return {**payload,
            "auth": {"algorithm": wallet["algorithm"], "public_key": wallet["public_key"],
                     "signature": sign(wallet["algorithm"], wallet["private_key"],
                                       DOMAIN_INTENT + canonical(payload))}}


def verify_intent(intent: dict) -> dict:
    if type(intent) is not dict:
        raise SolanaBridgeError("malformed bridge intent")
    payload = {k: intent.get(k) for k in
               ("dest_chain", "cluster", "genesis", "lock_id", "amount",
                "owner", "dest_address", "dest_mint")}
    if payload["dest_chain"] != DEST_CHAIN or payload["cluster"] != SOLANA_CLUSTER:
        raise SolanaBridgeError("intent is not for Solana devnet")
    if type(payload["amount"]) is not int or not 0 < payload["amount"] <= MAX_AMOUNT:
        raise SolanaBridgeError("invalid intent amount")
    _hex32(payload["genesis"], "genesis hash")
    _hex32(payload["lock_id"], "lock id")
    b58decode_pubkey(payload["dest_address"])
    b58decode_pubkey(payload["dest_mint"])
    auth = intent.get("auth")
    if type(auth) is not dict or set(auth) != {"algorithm", "public_key", "signature"}:
        raise SolanaBridgeError("malformed intent auth")
    from .crypto import address as _address
    if _address(auth["algorithm"], auth["public_key"]) != payload["owner"]:
        raise SolanaBridgeError("intent signer is not the stated owner")
    if not verify(auth["algorithm"], auth["public_key"],
                  DOMAIN_INTENT + canonical(payload), auth["signature"]):
        raise SolanaBridgeError("invalid intent signature")
    return payload


# ---------------------------------------------------------------------------
# Attester set (Ed25519 threshold; extends the internal bridge model)
# ---------------------------------------------------------------------------

class AttesterSet:
    """M-of-N Ed25519 attesters for the Solana leg.

    On an Ed25519-validator devnet this is exactly the validator registry
    (``from_chain_state``).  On a PQ-validator chain the members are the
    validators' separately registered bridge keys -- Solana's Ed25519
    instruction cannot verify ML-DSA, see the design doc.
    """

    def __init__(self, public_keys_hex: list[str]):
        keys: list[bytes] = []
        for item in public_keys_hex:
            try:
                raw = bytes.fromhex(item)
            except (TypeError, ValueError):
                raise SolanaBridgeError("invalid attester public key") from None
            if len(raw) != 32:
                raise SolanaBridgeError("attester keys must be Ed25519 (32 bytes)")
            if raw not in keys:
                keys.append(raw)
        if not (1 <= len(keys) <= MAX_ATTESTERS):
            raise SolanaBridgeError("attester set size out of range")
        self.keys = keys
        self.threshold = min_quorum(len(keys))

    @classmethod
    def from_chain_state(cls, state: dict) -> "AttesterSet":
        registry = state.get("registry") or {}
        if not registry:
            raise SolanaBridgeError("chain state has no validator registry")
        keys = []
        for member in registry.values():
            if member.get("algorithm") != DEMO:
                raise SolanaBridgeError(
                    "registry contains a non-Ed25519 validator; the Solana "
                    "attester set must be supplied explicitly (bridge keys)")
            keys.append(member["public_key"])
        return cls(keys)

    def pubkeys_b58(self) -> list[str]:
        return [b58encode(k) for k in self.keys]


def attest_message(wallet: dict, message: bytes) -> dict:
    if wallet.get("algorithm") != DEMO:
        raise SolanaBridgeError("Solana bridge attestations require Ed25519 keys")
    return {"public_key": wallet["public_key"],
            "signature": sign(DEMO, wallet["private_key"], message)}


def check_attestations(attesters: AttesterSet, message: bytes, records) -> int:
    """Verify a threshold of distinct attester signatures over ``message``."""
    if type(records) is not list or not records or len(records) > len(attesters.keys):
        raise SolanaBridgeError("bad attestation list")
    seen: set[bytes] = set()
    for record in records:
        if type(record) is not dict or set(record) != {"public_key", "signature"}:
            raise SolanaBridgeError("malformed attestation")
        try:
            pub = bytes.fromhex(record["public_key"])
            sig = bytes.fromhex(record["signature"])
        except (TypeError, ValueError):
            raise SolanaBridgeError("malformed attestation encoding") from None
        if pub not in attesters.keys or pub in seen:
            raise SolanaBridgeError("duplicate or unauthorized attester")
        if not verify(DEMO, record["public_key"], message, record["signature"]):
            raise SolanaBridgeError("invalid attestation signature")
        seen.add(pub)
    if len(seen) < attesters.threshold:
        raise SolanaBridgeError("attestation threshold not reached")
    return len(seen)


# ---------------------------------------------------------------------------
# Solana account layouts (must match solana/wfyx-bridge program exactly)
# ---------------------------------------------------------------------------

def config_pda(program_id: bytes) -> tuple[bytes, int]:
    return find_program_address([b"config"], program_id)


def mint_authority_pda(program_id: bytes) -> tuple[bytes, int]:
    return find_program_address([b"mint-authority"], program_id)


def processed_lock_pda(program_id: bytes, lock_id: str) -> tuple[bytes, int]:
    return find_program_address([b"lock", _hex32(lock_id, "lock id")], program_id)


def burn_record_pda(program_id: bytes, lock_id: str) -> tuple[bytes, int]:
    return find_program_address([b"burn", _hex32(lock_id, "lock id")], program_id)


def encode_config(authority: bytes, mint: bytes, threshold: int,
                  attesters: list[bytes], config_bump: int, mint_authority_bump: int) -> bytes:
    out = bytearray(CONFIG_SIZE)
    out[0:8] = CONFIG_DISC
    out[8:40] = authority
    out[40:72] = mint
    out[72] = threshold
    out[73] = len(attesters)
    out[74] = config_bump
    out[75] = mint_authority_bump
    for i, key in enumerate(attesters):
        out[76 + 32 * i:76 + 32 * (i + 1)] = key
    return bytes(out)


def decode_config(data: bytes) -> dict:
    if type(data) is not bytes or len(data) != CONFIG_SIZE or data[0:8] != CONFIG_DISC:
        raise SolanaBridgeError("malformed bridge config account")
    count = data[73]
    if count > MAX_ATTESTERS:
        raise SolanaBridgeError("bridge config attester count out of range")
    return {"authority": data[8:40], "mint": data[40:72], "threshold": data[72],
            "attesters": [data[76 + 32 * i:76 + 32 * (i + 1)] for i in range(count)],
            "config_bump": data[74], "mint_authority_bump": data[75]}


def decode_burn_record(data: bytes) -> dict:
    if type(data) is not bytes or len(data) != BURN_RECORD_SIZE or data[0:8] != BURN_DISC:
        raise SolanaBridgeError("malformed burn record account")
    owner_len = data[8 + 32 + 8 + 32]
    if owner_len > 64:
        raise SolanaBridgeError("burn record owner too long")
    return {"lock_id": data[8:40].hex(),
            "amount": struct.unpack("<Q", data[40:48])[0],
            "burner": data[48:80],
            "owner": data[81:81 + owner_len].decode("ascii")}


def decode_processed_lock(data: bytes) -> dict:
    if type(data) is not bytes or len(data) != LOCK_RECORD_SIZE or data[0:8] != LOCK_DISC:
        raise SolanaBridgeError("malformed processed-lock account")
    return {"lock_id": data[8:40].hex(),
            "amount": struct.unpack("<Q", data[40:48])[0],
            "dest": data[48:80]}


# ---------------------------------------------------------------------------
# Legacy transaction serialisation
# ---------------------------------------------------------------------------

def _shortvec(n: int) -> bytes:
    out = bytearray()
    while True:
        byte = n & 0x7F
        n >>= 7
        if n:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def _read_shortvec(data: bytes, off: int) -> tuple[int, int]:
    value = 0
    shift = 0
    while True:
        if off >= len(data):
            raise SolanaBridgeError("truncated shortvec")
        byte = data[off]
        off += 1
        value |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return value, off
        shift += 7
        if shift > 28:
            raise SolanaBridgeError("shortvec too long")


class Instruction:
    __slots__ = ("program_id", "accounts", "data")

    def __init__(self, program_id: bytes, accounts: list[tuple[bytes, bool, bool]], data: bytes):
        self.program_id = program_id
        self.accounts = accounts  # (pubkey, is_signer, is_writable)
        self.data = data


def compile_message(instructions: list[Instruction], payer: bytes, blockhash: bytes) -> tuple[bytes, list[bytes]]:
    if len(blockhash) != 32 or len(payer) != 32:
        raise SolanaBridgeError("invalid payer or blockhash")
    # key -> [is_signer, is_writable]; payer is writable signer, first key.
    metas: dict[bytes, list] = {payer: [True, True]}
    for ix in instructions:
        for pubkey, is_signer, is_writable in ix.accounts:
            entry = metas.setdefault(pubkey, [False, False])
            entry[0] = entry[0] or is_signer
            entry[1] = entry[1] or is_writable
        metas.setdefault(ix.program_id, [False, False])
    ordered = sorted(metas.items(),
                     key=lambda kv: (0 if kv[0] == payer else 1,
                                     0 if kv[1][0] else 1,
                                     0 if kv[1][1] else 1))
    keys = [k for k, _ in ordered]
    index = {k: i for i, k in enumerate(keys)}
    num_signers = sum(1 for _, v in ordered if v[0])
    num_ro_signers = sum(1 for _, v in ordered if v[0] and not v[1])
    num_ro = sum(1 for _, v in ordered if not v[0] and not v[1])
    out = bytearray([num_signers, num_ro_signers, num_ro])
    out += _shortvec(len(keys))
    for key in keys:
        out += key
    out += blockhash
    out += _shortvec(len(instructions))
    for ix in instructions:
        out.append(index[ix.program_id])
        out += _shortvec(len(ix.accounts))
        for pubkey, _, _ in ix.accounts:
            out.append(index[pubkey])
        out += _shortvec(len(ix.data))
        out += ix.data
    return bytes(out), keys


def build_transaction(instructions: list[Instruction], payer: bytes,
                      blockhash: bytes, signer_seeds: dict[bytes, bytes]) -> tuple[bytes, str]:
    """Sign a legacy transaction.  ``signer_seeds``: pubkey -> 32-byte seed."""
    message, keys = compile_message(instructions, payer, blockhash)
    num_signers = message[0]
    signatures = []
    for key in keys[:num_signers]:
        seed = signer_seeds.get(key)
        if seed is None:
            raise SolanaBridgeError("missing signer key for transaction")
        sig = Ed25519PrivateKey.from_private_bytes(seed).sign(message)
        signatures.append(sig)
    tx = _shortvec(len(signatures)) + b"".join(signatures) + message
    return tx, b58encode(signatures[0])


def parse_transaction(tx: bytes) -> dict:
    """Parse a legacy transaction (used by the mock RPC and the verifier)."""
    n_sig, off = _read_shortvec(tx, 0)
    signatures = []
    for _ in range(n_sig):
        signatures.append(tx[off:off + 64])
        off += 64
    message = tx[off:]
    if len(message) < 3:
        raise SolanaBridgeError("malformed transaction message")
    num_signers, num_ro_signers, num_ro = message[0], message[1], message[2]
    if n_sig != num_signers:
        raise SolanaBridgeError("signature count does not match message header")
    moff = 3
    n_keys, moff = _read_shortvec(message, moff)
    keys = []
    for _ in range(n_keys):
        keys.append(message[moff:moff + 32])
        moff += 32
    blockhash = message[moff:moff + 32]
    moff += 32
    n_instructions, moff = _read_shortvec(message, moff)
    instructions = []
    for _ in range(n_instructions):
        program = keys[message[moff]]
        moff += 1
        n_acc, moff = _read_shortvec(message, moff)
        accs = [keys[message[moff + i]] for i in range(n_acc)]
        moff += n_acc
        dlen, moff = _read_shortvec(message, moff)
        data = message[moff:moff + dlen]
        moff += dlen
        instructions.append({"program_id": program, "accounts": accs, "data": data})
    return {"signatures": signatures, "keys": keys, "blockhash": blockhash,
            "num_signers": num_signers, "instructions": instructions,
            "message": message}


# ---------------------------------------------------------------------------
# Instruction builders
# ---------------------------------------------------------------------------

def ed25519_verify_instruction(entries: list[tuple[bytes, bytes, bytes]]) -> Instruction:
    """entries: (pubkey32, signature64, message).  Offsets reference itself."""
    data = bytearray()
    header_size = 2 + 14 * len(entries)
    data += bytes([len(entries), 0])
    payload = bytearray()
    offsets = []
    cursor = header_size
    blobs = []
    for pubkey, sig, message in entries:
        blob = bytearray()
        sig_off = cursor
        blob += sig
        cursor += 64
        pk_off = cursor
        blob += pubkey
        cursor += 32
        msg_off = cursor
        blob += message
        cursor += len(message)
        offsets.append((sig_off, pk_off, msg_off, len(message)))
        blobs.append(bytes(blob))
    for sig_off, pk_off, msg_off, msg_len in offsets:
        data += struct.pack("<HHHHHHH", sig_off, 0xFFFF, pk_off, 0xFFFF,
                            msg_off, msg_len, 0xFFFF)
    for blob in blobs:
        data += blob
    return Instruction(ED25519_PROGRAM_ID, [], bytes(data))


def parse_ed25519_instruction(data: bytes) -> list[tuple[bytes, bytes, bytes]]:
    """Extract (pubkey, signature, message) entries; mirrors the program."""
    if len(data) < 2:
        raise SolanaBridgeError("malformed ed25519 instruction")
    count = data[0]
    entries = []
    for i in range(count):
        base = 2 + 14 * i
        if base + 14 > len(data):
            raise SolanaBridgeError("malformed ed25519 instruction offsets")
        sig_off, sig_ix, pk_off, pk_ix, msg_off, msg_len, msg_ix = struct.unpack(
            "<HHHHHHH", data[base:base + 14])
        if sig_ix != 0xFFFF or pk_ix != 0xFFFF or msg_ix != 0xFFFF:
            raise SolanaBridgeError("ed25519 entries must reference the current instruction")
        sig = data[sig_off:sig_off + 64]
        pub = data[pk_off:pk_off + 32]
        msg = data[msg_off:msg_off + msg_len]
        if len(sig) != 64 or len(pub) != 32 or len(msg) != msg_len:
            raise SolanaBridgeError("ed25519 entry out of bounds")
        entries.append((pub, sig, msg))
    return entries


def system_create_account(payer: bytes, new_account: bytes, lamports: int,
                          space: int, owner: bytes) -> Instruction:
    data = struct.pack("<IQQ", 0, lamports, space) + owner
    return Instruction(SYSTEM_PROGRAM_ID,
                       [(payer, True, True), (new_account, True, True)], data)


def system_transfer(source: bytes, dest: bytes, lamports: int) -> Instruction:
    return Instruction(SYSTEM_PROGRAM_ID,
                       [(source, True, True), (dest, False, True)],
                       struct.pack("<IQ", 2, lamports))


def ata_create_instruction(payer: bytes, ata: bytes, owner: bytes, mint: bytes) -> Instruction:
    return Instruction(ATA_PROGRAM_ID,
                       [(payer, True, True), (ata, False, True), (owner, False, False),
                        (mint, False, False), (SYSTEM_PROGRAM_ID, False, False),
                        (TOKEN_PROGRAM_ID, False, False)],
                       b"\x01")  # CreateIdempotent


def bridge_initialize_instruction(program_id: bytes, payer: bytes, config: bytes,
                                  mint: bytes, attesters: AttesterSet) -> Instruction:
    # The config authority is the payer of the initialise transaction.
    data = bytearray([0, attesters.threshold, len(attesters.keys)])
    for key in attesters.keys:
        data += key
    return Instruction(program_id,
                       [(payer, True, True), (config, False, True), (mint, False, True),
                        (mint_authority_pda(program_id)[0], False, False),
                        (TOKEN_PROGRAM_ID, False, False), (SYSVAR_RENT_ID, False, False)],
                       bytes(data))


def bridge_mint_instruction(program_id: bytes, payer: bytes, config: bytes, mint: bytes,
                            dest_token_account: bytes, processed_lock: bytes,
                            genesis_hash: str, lock_id: str, amount: int,
                            dest_owner: bytes) -> Instruction:
    data = (bytes([2]) + _hex32(genesis_hash, "genesis hash") + _hex32(lock_id, "lock id")
            + struct.pack("<Q", amount) + dest_owner)
    return Instruction(program_id,
                       [(payer, True, True), (config, False, False), (mint, False, True),
                        (dest_token_account, False, True),
                        (mint_authority_pda(program_id)[0], False, False),
                        (processed_lock, False, True), (TOKEN_PROGRAM_ID, False, False),
                        (SYSTEM_PROGRAM_ID, False, False),
                        (SYSVAR_INSTRUCTIONS_ID, False, False)],
                       data)


def bridge_burn_instruction(program_id: bytes, user: bytes, config: bytes, mint: bytes,
                            user_token_account: bytes, burn_record: bytes,
                            lock_id: str, amount: int, fortyx_owner: str) -> Instruction:
    owner = fortyx_owner.encode("ascii")
    data = (bytes([3]) + _hex32(lock_id, "lock id") + struct.pack("<Q", amount)
            + bytes([len(owner)]) + owner)
    return Instruction(program_id,
                       [(user, True, True), (config, False, False), (mint, False, True),
                        (user_token_account, False, True), (burn_record, False, True),
                        (TOKEN_PROGRAM_ID, False, False),
                        (SYSTEM_PROGRAM_ID, False, False)],
                       data)


def bridge_update_attesters_instruction(program_id: bytes, authority: bytes,
                                        config: bytes, attesters: AttesterSet) -> Instruction:
    data = bytearray([1, attesters.threshold, len(attesters.keys)])
    for key in attesters.keys:
        data += key
    return Instruction(program_id,
                       [(authority, True, False), (config, False, True)], bytes(data))


# ---------------------------------------------------------------------------
# JSON-RPC client (stdlib only)
# ---------------------------------------------------------------------------

class SolanaRPCError(SolanaBridgeError):
    pass


class SolanaRPC:
    """Minimal Solana JSON-RPC client.  HTTPS, or HTTP for loopback only."""

    def __init__(self, endpoint: str):
        parts = urlsplit(endpoint)
        host = (parts.hostname or "").lower()
        loopback = host in ("127.0.0.1", "localhost", "::1")
        if parts.scheme == "http" and not loopback:
            raise SolanaRPCError("Solana RPC over HTTP is only allowed for loopback")
        if parts.scheme not in ("http", "https") or not host:
            raise SolanaRPCError("invalid Solana RPC endpoint")
        if parts.username or parts.password or parts.fragment:
            raise SolanaRPCError("Solana RPC endpoint must not carry credentials/fragment")
        self.endpoint = endpoint
        self._id = 0

    def rpc(self, method: str, params: list):
        self._id += 1
        payload = json.dumps({"jsonrpc": "2.0", "id": self._id,
                              "method": method, "params": params},
                             separators=(",", ":")).encode()

        class _NoRedirect(HTTPRedirectHandler):
            def redirect_request(self, req, fp, code, msg, headers, newurl):
                raise SolanaRPCError("Solana RPC redirect denied")

        req = Request(self.endpoint, data=payload,
                      headers={"Content-Type": "application/json"}, method="POST")
        try:
            with build_opener(_NoRedirect()).open(req, timeout=30) as response:
                raw = response.read(2_000_001)
        except SolanaRPCError:
            raise
        except Exception as exc:  # network errors surface as RPC errors
            raise SolanaRPCError(f"Solana RPC transport failure: {exc}") from exc
        if len(raw) > 2_000_000:
            raise SolanaRPCError("Solana RPC response oversized")
        doc = json.loads(raw)
        if type(doc) is not dict or doc.get("id") != self._id:
            raise SolanaRPCError("Solana RPC response malformed")
        if "error" in doc:
            raise SolanaRPCError(f"Solana RPC error: {doc['error']}")
        return doc.get("result")

    def get_latest_blockhash(self) -> bytes:
        result = self.rpc("getLatestBlockhash", [{"commitment": "finalized"}])
        return b58decode_pubkey(result["value"]["blockhash"])

    def get_balance(self, pubkey: bytes) -> int:
        return self.rpc("getBalance", [b58encode(pubkey), {"commitment": "confirmed"}])["value"]

    def get_account_info(self, pubkey: bytes) -> dict | None:
        import base64
        result = self.rpc("getAccountInfo",
                          [b58encode(pubkey), {"encoding": "base64", "commitment": "confirmed"}])
        value = result["value"]
        if value is None:
            return None
        return {"lamports": value["lamports"], "owner": b58decode_pubkey(value["owner"]),
                "data": base64.b64decode(value["data"][0]), "executable": value["executable"]}

    def get_transaction(self, signature_b58: str) -> dict | None:
        import base64
        result = self.rpc("getTransaction",
                          [signature_b58, {"encoding": "base64",
                                           "commitment": "confirmed",
                                           "maxSupportedTransactionVersion": 0}])
        if result is None:
            return None
        raw = base64.b64decode(result["transaction"][0])
        return {"slot": result["slot"], "err": (result.get("meta") or {}).get("err"),
                "raw": raw, "parsed": parse_transaction(raw)}

    def get_signature_status(self, signature_b58: str) -> dict | None:
        result = self.rpc("getSignatureStatuses", [[signature_b58]])
        return result["value"][0]

    def send_transaction(self, tx: bytes) -> str:
        import base64
        return self.rpc("sendTransaction",
                        [base64.b64encode(tx).decode(),
                         {"encoding": "base64", "skipPreflight": False,
                          "preflightCommitment": "confirmed"}])

    def request_airdrop(self, pubkey: bytes, lamports: int) -> str:
        return self.rpc("requestAirdrop", [b58encode(pubkey), lamports])

    def get_minimum_balance_for_rent_exemption(self, space: int) -> int:
        return self.rpc("getMinimumBalanceForRentExemption", [space])


# ---------------------------------------------------------------------------
# Coordinator: off-chain state machine over the existing bridge kinds
# ---------------------------------------------------------------------------

def _get_lock(state: dict, lock_id: str) -> dict:
    lock = (state.get("bridge_locks") or {}).get(lock_id)
    if lock is None:
        raise SolanaBridgeError("unknown bridge lock on FORTYX")
    return lock


class SolanaBridgeCoordinator:
    """Tracks Solana-bound locks from intent to release.

    The coordinator never moves FORTYX funds itself; it produces and
    verifies the packages that relayers attach to the ordinary internal
    bridge transactions, and the Solana transactions for the external leg.
    """

    def __init__(self, program_id: bytes, attesters: AttesterSet, wfyx_mint: bytes):
        if len(program_id) != 32 or len(wfyx_mint) != 32:
            raise SolanaBridgeError("invalid program id or mint")
        self.program_id = program_id
        self.attesters = attesters
        self.wfyx_mint = wfyx_mint
        self.intents: dict[str, dict] = {}       # lock_id -> verified intent payload
        self.minted: dict[str, dict] = {}        # lock_id -> mint relay record
        self.burns: dict[str, dict] = {}         # lock_id -> verified burn package

    # -- outbound ----------------------------------------------------------

    def register_intent(self, intent: dict) -> dict:
        payload = verify_intent(intent)
        if payload["dest_mint"] != b58encode(self.wfyx_mint):
            raise SolanaBridgeError("intent mint is not the wFYX mint")
        lid = payload["lock_id"]
        if lid in self.intents and self.intents[lid] != payload:
            raise SolanaBridgeError("conflicting intent for lock")
        self.intents[lid] = payload
        return payload

    def expected_lock_id(self, genesis_hash: str, owner: str, nonce: int) -> str:
        return lock_id_for(genesis_hash, owner, nonce)

    def check_lock_for_solana(self, state: dict, genesis_hash: str, lock_id: str) -> dict:
        """The lock must be internally minted to the gateway before Solana mint."""
        intent = self.intents.get(lock_id)
        if intent is None:
            raise SolanaBridgeError("no registered intent for lock")
        if intent["genesis"] != genesis_hash:
            raise SolanaBridgeError("intent genesis mismatch")
        lock = _get_lock(state, lock_id)
        if lock["dest_evm"] != GATEWAY_EVM_ADDRESS:
            raise SolanaBridgeError("lock destination is not the Solana gateway")
        if lock["owner"] != intent["owner"] or lock["amount"] != intent["amount"]:
            raise SolanaBridgeError("lock does not match the registered intent")
        if lock["status"] != "minted":
            raise SolanaBridgeError(
                f"lock must be internally minted before Solana mint (status={lock['status']})")
        return lock

    def build_mint_package(self, state: dict, genesis_hash: str, lock_id: str,
                           attester_wallets: list[dict]) -> dict:
        lock = self.check_lock_for_solana(state, genesis_hash, lock_id)
        intent = self.intents[lock_id]
        dest = b58decode_pubkey(intent["dest_address"])
        message = mint_message(genesis_hash, lock_id, lock["amount"], dest, self.wfyx_mint)
        records = [attest_message(w, message) for w in attester_wallets]
        check_attestations(self.attesters, message, records)
        return {"message": message, "attestations": records,
                "dest_owner": dest, "amount": lock["amount"]}

    def build_mint_transaction(self, state: dict, genesis_hash: str, lock_id: str,
                               attester_wallets: list[dict], payer_seed: bytes,
                               blockhash: bytes) -> tuple[bytes, str, dict]:
        package = self.build_mint_package(state, genesis_hash, lock_id, attester_wallets)
        payer = Ed25519PrivateKey.from_private_bytes(payer_seed).public_key().public_bytes_raw()
        entries = []
        for record in package["attestations"]:
            entries.append((bytes.fromhex(record["public_key"]),
                            bytes.fromhex(record["signature"]), package["message"]))
        config, _ = config_pda(self.program_id)
        lock_pda, _ = processed_lock_pda(self.program_id, lock_id)
        dest_ata = associated_token_address(package["dest_owner"], self.wfyx_mint)
        instructions = [
            ed25519_verify_instruction(entries),
            bridge_mint_instruction(self.program_id, payer, config, self.wfyx_mint,
                                    dest_ata, lock_pda, genesis_hash, lock_id,
                                    package["amount"], package["dest_owner"]),
        ]
        tx, signature = build_transaction(instructions, payer, blockhash,
                                          {payer: payer_seed})
        return tx, signature, package

    def note_mint_relayed(self, lock_id: str, solana_signature: str) -> None:
        if lock_id not in self.intents:
            raise SolanaBridgeError("mint relayed for unknown lock")
        self.minted[lock_id] = {"solana_signature": solana_signature}

    # -- inbound -----------------------------------------------------------

    def build_burn_transaction(self, lock_id: str, amount: int, fortyx_owner: str,
                               user_seed: bytes, blockhash: bytes) -> tuple[bytes, str]:
        user = Ed25519PrivateKey.from_private_bytes(user_seed).public_key().public_bytes_raw()
        config, _ = config_pda(self.program_id)
        record_pda, _ = burn_record_pda(self.program_id, lock_id)
        user_ata = associated_token_address(user, self.wfyx_mint)
        ix = bridge_burn_instruction(self.program_id, user, config, self.wfyx_mint,
                                     user_ata, record_pda, lock_id, amount, fortyx_owner)
        return build_transaction([ix], user, blockhash, {user: user_seed})

    def verify_burn_package(self, rpc: SolanaRPC, genesis_hash: str, lock_id: str,
                            burn_tx_signature_b58: str,
                            attester_records: list[dict]) -> dict:
        """Verify a Solana burn before any FORTYX release is authorised.

        Checks, in order: the burn transaction exists, succeeded, and
        contains this program's burn instruction for the lock; the
        BurnRecord account (a PDA, so only the program could write it)
        matches lock/amount/owner; and a threshold of attesters signed
        the release message binding that exact burn transaction.
        """
        intent = self.intents.get(lock_id)
        if intent is None:
            raise SolanaBridgeError("no registered intent for lock")
        try:
            burn_sig = b58decode(burn_tx_signature_b58)
        except SolanaBridgeError:
            raise SolanaBridgeError("invalid burn transaction signature") from None
        if len(burn_sig) != 64:
            raise SolanaBridgeError("invalid burn transaction signature length")
        tx = rpc.get_transaction(burn_tx_signature_b58)
        if tx is None or tx["err"] is not None:
            raise SolanaBridgeError("burn transaction not found or failed")
        record_pda, _ = burn_record_pda(self.program_id, lock_id)
        found = False
        for ix in tx["parsed"]["instructions"]:
            if ix["program_id"] != self.program_id or not ix["data"] or ix["data"][0] != 3:
                continue
            parsed_lock = ix["data"][1:33].hex()
            parsed_amount = struct.unpack("<Q", ix["data"][33:41])[0]
            if parsed_lock == lock_id and parsed_amount == intent["amount"] \
                    and record_pda in ix["accounts"]:
                found = True
        if not found:
            raise SolanaBridgeError("transaction contains no matching burn instruction")
        info = rpc.get_account_info(record_pda)
        if info is None or info["owner"] != self.program_id:
            raise SolanaBridgeError("burn record account missing or foreign-owned")
        record = decode_burn_record(info["data"])
        if record["lock_id"] != lock_id or record["amount"] != intent["amount"] \
                or record["owner"] != intent["owner"]:
            raise SolanaBridgeError("burn record does not match the lock/intent")
        message = release_message(genesis_hash, lock_id, intent["amount"],
                                  burn_sig, intent["owner"])
        check_attestations(self.attesters, message, attester_records)
        package = {"lock_id": lock_id, "amount": intent["amount"],
                   "owner": intent["owner"], "burn_tx_signature": burn_tx_signature_b58,
                   "burner": b58encode(record["burner"])}
        self.burns[lock_id] = package
        return package

    def attest_release_message(self, wallet: dict, genesis_hash: str, lock_id: str,
                               burn_tx_signature_b58: str) -> dict:
        """Attester-side helper: sign the release message for a verified burn."""
        intent = self.intents.get(lock_id)
        if intent is None:
            raise SolanaBridgeError("no registered intent for lock")
        message = release_message(genesis_hash, lock_id, intent["amount"],
                                  b58decode(burn_tx_signature_b58), intent["owner"])
        return attest_message(wallet, message)

    def build_release_policy(self, state: dict, genesis_hash: str, lock_id: str,
                             validator_wallets: list[dict]) -> dict:
        """Internal bridge_release policy, gated on a verified burn package.

        The caller (owner) must already have executed the internal
        bridge_burn; this produces the validator attestations for
        bridge_release only if this coordinator verified the Solana burn.
        """
        if lock_id not in self.burns:
            raise SolanaBridgeError("no verified Solana burn for this lock")
        lock = _get_lock(state, lock_id)
        if lock["status"] != "burned":
            raise SolanaBridgeError(
                f"internal lock must be burned before release (status={lock['status']})")
        records = [_internal_attest(w, genesis_hash, "release", lock)
                   for w in validator_wallets]
        return {"lock_id": lock_id, "attestations": records}


# ---------------------------------------------------------------------------
# Mock Solana RPC: applies the real wire formats and signature rules
# ---------------------------------------------------------------------------

class MockSolanaRPC(SolanaRPC):
    """In-process stand-in for a Solana cluster + the wFYX bridge program.

    It consumes REAL serialised transactions (same bytes a cluster would
    receive), verifies Ed25519 instruction signatures cryptographically,
    enforces the attester threshold, one-shot PDAs and SPL balances.  It
    exists so the coordinator/relayer logic can be tested end-to-end
    offline; it is NOT a validator and proves nothing about the real
    program beyond message-format compatibility (the Rust program has
    its own tests, and deployment targets a local test validator).
    """

    def __init__(self, program_id: bytes):
        self.program_id = program_id
        self.accounts: dict[bytes, dict] = {}
        self.token_accounts: dict[bytes, dict] = {}
        self.transactions: dict[str, dict] = {}
        self.slot = 1
        self._blockhash_counter = 0

    # -- helpers -----------------------------------------------------------

    def _account(self, pubkey: bytes) -> dict:
        return self.accounts.setdefault(
            pubkey, {"lamports": 0, "owner": SYSTEM_PROGRAM_ID, "data": b""})

    def fund(self, pubkey: bytes, lamports: int) -> None:
        self._account(pubkey)["lamports"] += lamports

    def _fail(self, message: str):
        raise SolanaRPCError(f"mock transaction failed: {message}")

    # -- RPC surface ---------------------------------------------------------

    def rpc(self, method: str, params: list):  # noqa: D102 - dispatch shim
        if method == "getLatestBlockhash":
            self._blockhash_counter += 1
            blockhash = hashlib.sha256(b"mock-blockhash" +
                                       struct.pack("<Q", self._blockhash_counter)).digest()
            return {"value": {"blockhash": b58encode(blockhash)}}
        if method == "getBalance":
            account = self.accounts.get(b58decode_pubkey(params[0]))
            return {"value": account["lamports"] if account else 0}
        if method == "getMinimumBalanceForRentExemption":
            return 890_880 + params[0] * 6960
        if method == "requestAirdrop":
            pubkey = b58decode_pubkey(params[0])
            self.fund(pubkey, params[1])
            return b58encode(hashlib.sha256(b"airdrop" + pubkey).digest() +
                             hashlib.sha256(b"airdrop2" + pubkey).digest())
        if method == "sendTransaction":
            import base64
            raw = base64.b64decode(params[0])
            signature = self._apply_transaction(raw)
            return signature
        if method == "getAccountInfo":
            import base64
            pubkey = b58decode_pubkey(params[0])
            account = self.accounts.get(pubkey)
            if account is None:
                return {"value": None}
            return {"value": {"lamports": account["lamports"],
                              "owner": b58encode(account["owner"]),
                              "data": [base64.b64encode(account["data"]).decode(), "base64"],
                              "executable": account["owner"] == self.program_id}}
        if method == "getTransaction":
            record = self.transactions.get(params[0])
            if record is None:
                return None
            import base64
            return {"slot": record["slot"], "meta": {"err": None},
                    "transaction": [base64.b64encode(record["raw"]).decode(), "base64"]}
        if method == "getSignatureStatuses":
            return {"value": [{"confirmationStatus": "confirmed", "err": None}
                              if s in self.transactions else None
                              for s in params[0]]}
        raise SolanaRPCError(f"mock does not implement {method}")

    # -- transaction application --------------------------------------------

    def _apply_transaction(self, raw: bytes) -> str:
        parsed = parse_transaction(raw)
        # Verify the transaction's own signatures over the message.
        for i in range(parsed["num_signers"]):
            key = parsed["keys"][i]
            try:
                Ed25519PublicKey.from_public_bytes(key).verify(
                    parsed["signatures"][i], parsed["message"])
            except (InvalidSignature, ValueError):
                self._fail("transaction signature verification failed")
        ed25519_entries: list[tuple[bytes, bytes, bytes]] = []
        for ix in parsed["instructions"]:
            program = ix["program_id"]
            if program == ED25519_PROGRAM_ID:
                entries = parse_ed25519_instruction(ix["data"])
                for pub, sig, msg in entries:
                    try:
                        Ed25519PublicKey.from_public_bytes(pub).verify(sig, msg)
                    except (InvalidSignature, ValueError):
                        self._fail("ed25519 instruction signature invalid")
                ed25519_entries = entries
            elif program == SYSTEM_PROGRAM_ID:
                self._apply_system(ix)
            elif program == ATA_PROGRAM_ID:
                self._apply_ata(ix)
            elif program == self.program_id:
                self._apply_bridge_program(ix, ed25519_entries, parsed)
            elif program == TOKEN_PROGRAM_ID:
                self._fail("direct token instructions are not used by the bridge client")
            else:
                self._fail(f"unknown program {b58encode(program)}")
        signature = b58encode(parsed["signatures"][0])
        self.slot += 1
        self.transactions[signature] = {"raw": raw, "slot": self.slot}
        return signature

    def _apply_system(self, ix: dict) -> None:
        data = ix["data"]
        if len(data) >= 4 and struct.unpack("<I", data[0:4])[0] == 0:
            lamports, space = struct.unpack("<QQ", data[4:20])
            owner = data[20:52]
            new_account = ix["accounts"][1]
            account = self._account(new_account)
            if account["lamports"] != 0 or account["data"]:
                self._fail("account already in use")
            payer = self._account(ix["accounts"][0])
            if payer["lamports"] < lamports:
                self._fail("insufficient lamports for create_account")
            payer["lamports"] -= lamports
            account["lamports"] = lamports
            account["owner"] = owner
            account["data"] = bytes(space)
        elif len(data) >= 4 and struct.unpack("<I", data[0:4])[0] == 2:
            lamports = struct.unpack("<Q", data[4:12])[0]
            source = self._account(ix["accounts"][0])
            if source["lamports"] < lamports:
                self._fail("insufficient lamports for transfer")
            source["lamports"] -= lamports
            self._account(ix["accounts"][1])["lamports"] += lamports
        else:
            self._fail("unsupported system instruction")

    def _apply_ata(self, ix: dict) -> None:
        ata = ix["accounts"][1]
        owner = ix["accounts"][2]
        mint = ix["accounts"][3]
        if ata in self.token_accounts:
            return  # CreateIdempotent
        expected = associated_token_address(owner, mint)
        if ata != expected:
            self._fail("ATA address mismatch")
        account = self._account(ata)
        account["owner"] = TOKEN_PROGRAM_ID
        account["data"] = bytes(TOKEN_ACCOUNT_SIZE)
        self.token_accounts[ata] = {"mint": mint, "owner": owner, "amount": 0}

    def _bridge_config(self, ix: dict) -> dict:
        # Every bridge instruction carries the config account at index 1.
        config_account = self.accounts.get(ix["accounts"][1])
        if config_account is None or config_account["owner"] != self.program_id:
            self._fail("bridge config account missing")
        return decode_config(config_account["data"])

    def _apply_bridge_program(self, ix: dict, ed25519_entries, parsed: dict) -> None:
        data = ix["data"]
        disc = data[0]
        if disc == 0:  # Initialize
            payer, config_key, mint_key = ix["accounts"][0], ix["accounts"][1], ix["accounts"][2]
            expected_config, config_bump = config_pda(self.program_id)
            _, ma_bump = mint_authority_pda(self.program_id)
            if config_key != expected_config:
                self._fail("config PDA mismatch")
            if self.accounts.get(config_key, {}).get("data"):
                self._fail("config already initialised")
            threshold, count = data[1], data[2]
            attesters = [data[3 + 32 * i:3 + 32 * (i + 1)] for i in range(count)]
            account = self._account(config_key)
            account["owner"] = self.program_id
            account["data"] = encode_config(payer, mint_key, threshold, attesters,
                                            config_bump, ma_bump)
            mint_account = self._account(mint_key)
            if mint_account["owner"] != TOKEN_PROGRAM_ID:
                self._fail("mint account is not token-owned")
            mint_account["data"] = bytes(MINT_ACCOUNT_SIZE)
            self.mint = mint_key
        elif disc == 1:  # UpdateAttesters
            config = self._bridge_config(ix)
            if ix["accounts"][0] != config["authority"]:
                self._fail("attester update requires the config authority")
            threshold, count = data[1], data[2]
            attesters = [data[3 + 32 * i:3 + 32 * (i + 1)] for i in range(count)]
            account = self.accounts[ix["accounts"][1]]
            account["data"] = encode_config(config["authority"], config["mint"],
                                            threshold, attesters,
                                            config["config_bump"],
                                            config["mint_authority_bump"])
        elif disc == 2:  # MintWrapped
            config = self._bridge_config(ix)
            genesis = data[1:33].hex()
            lock_id = data[33:65].hex()
            amount = struct.unpack("<Q", data[65:73])[0]
            dest_owner = data[73:105]
            mint_key = ix["accounts"][2]
            if mint_key != config["mint"]:
                self._fail("mint mismatch")
            expected = mint_message(genesis, lock_id, amount, dest_owner, mint_key)
            seen = set()
            for pub, _sig, msg in ed25519_entries:
                if msg == expected and pub in config["attesters"]:
                    seen.add(pub)
            if len(seen) < config["threshold"]:
                self._fail("attester threshold not reached in ed25519 instruction")
            lock_pda, _ = processed_lock_pda(self.program_id, lock_id)
            if ix["accounts"][5] != lock_pda:
                self._fail("processed-lock PDA mismatch")
            if self.accounts.get(lock_pda, {}).get("data"):
                self._fail("lock already processed (replay)")
            account = self._account(lock_pda)
            account["owner"] = self.program_id
            blob = bytearray(LOCK_RECORD_SIZE)
            blob[0:8] = LOCK_DISC
            blob[8:40] = bytes.fromhex(lock_id)
            blob[40:48] = struct.pack("<Q", amount)
            blob[48:80] = dest_owner
            account["data"] = bytes(blob)
            dest_ata = ix["accounts"][3]
            token = self.token_accounts.get(dest_ata)
            if token is None or token["owner"] != dest_owner or token["mint"] != mint_key:
                self._fail("destination token account mismatch")
            token["amount"] += amount
        elif disc == 3:  # BurnForRelease
            config = self._bridge_config(ix)
            lock_id = data[1:33].hex()
            amount = struct.unpack("<Q", data[33:41])[0]
            owner_len = data[41]
            owner = data[42:42 + owner_len].decode("ascii")
            user = ix["accounts"][0]
            user_ata = ix["accounts"][3]
            record_pda = ix["accounts"][4]
            expected_pda, _ = burn_record_pda(self.program_id, lock_id)
            if record_pda != expected_pda:
                self._fail("burn record PDA mismatch")
            if self.accounts.get(record_pda, {}).get("data"):
                self._fail("burn record already exists (replay)")
            token = self.token_accounts.get(user_ata)
            if token is None or token["owner"] != user or token["mint"] != config["mint"]:
                self._fail("burn source token account mismatch")
            if token["amount"] < amount:
                self._fail("insufficient wFYX balance to burn")
            token["amount"] -= amount
            account = self._account(record_pda)
            account["owner"] = self.program_id
            blob = bytearray(BURN_RECORD_SIZE)
            blob[0:8] = BURN_DISC
            blob[8:40] = bytes.fromhex(lock_id)
            blob[40:48] = struct.pack("<Q", amount)
            blob[48:80] = user
            blob[80] = owner_len
            blob[81:81 + owner_len] = owner.encode("ascii")
            account["data"] = bytes(blob)
        else:
            self._fail(f"unknown bridge instruction {disc}")
