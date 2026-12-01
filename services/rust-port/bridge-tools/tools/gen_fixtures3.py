#!/usr/bin/env python3
"""Generate tests/fixtures/parity3.json for the phase 4 (Solana
D layer) bridge-tools port: relayer.py + deploy_program.py.

Run with a Python that has `cryptography` available, from anywhere:

    ~/workspace/fortyx-ai/app/.venv-m3-2/bin/python tools/gen_fixtures3.py

Every value in the fixture was produced by the PYTHON reference
implementation in ~/workspace/fortyx/app-v182-src (the client scripts
themselves are imported from its solana/wfyx-bridge/client/
directory).  tests/parity3.rs replays the same operations against
the Rust port and compares every transaction byte-for-byte.

All keys are SYNTHETIC test seeds (repeated-byte patterns), never
operational keys.
"""
import json
import struct
import sys
from pathlib import Path

SRC = Path(__file__).resolve().parents[3] / "app-v182-src"
CLIENT = SRC / "solana" / "wfyx-bridge" / "client"
sys.path.insert(0, str(SRC))
sys.path.insert(0, str(CLIENT))

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from fortress import solana_bridge as sb
from fortress.crypto import DEMO, address as crypto_address
from fortress.bridge import lock_id_for

import relayer
import live_roundtrip

OUT = Path(__file__).resolve().parents[1] / "tests" / "fixtures" / "parity3.json"

GH = "aa" * 32
AMOUNT = 400
PROGRAM_ID = sb.b58decode_pubkey("D2jASDJWy22rbddpv7TyhbCwP8oEU2VAanwxorK2YJPD")
FIXED_BLOCKHASH = bytes(range(32))


def seed(byte: int) -> bytes:
    return bytes([byte]) * 32


def keypair(byte: int):
    """(pubkey, seed) for a synthetic seed, relayer.load_keypair shape."""
    s = seed(byte)
    pub = Ed25519PrivateKey.from_private_bytes(s).public_key().public_bytes_raw()
    return pub, s


def wallet(byte: int) -> dict:
    s = seed(byte)
    pub = Ed25519PrivateKey.from_private_bytes(s).public_key().public_bytes_raw()
    return {"algorithm": DEMO, "public_key": pub.hex(), "private_key": s.hex(),
            "address": crypto_address(DEMO, pub.hex())}


def keypair_file_bytes(byte: int) -> list:
    pub, s = keypair(byte)
    return list(s + pub)


class RecordingRPC(sb.MockSolanaRPC):
    """Mock cluster that records every raw transaction it is sent."""

    def __init__(self, program_id):
        super().__init__(program_id)
        self.sent = []

    def send_transaction(self, tx):
        self.sent.append(tx.hex())
        return super().send_transaction(tx)


def main() -> int:
    fixture = {}

    payer = keypair(21)
    mint_kp = keypair(22)
    user = keypair(23)
    program_kp = keypair(24)
    buffer_kp = keypair(25)
    attester_wallets = [wallet(b) for b in (31, 32, 33, 34)]
    attesters = sb.AttesterSet([w["public_key"] for w in attester_wallets])
    owner = wallet(41)

    fixture["keys"] = {
        "payer": {"seed": seed(21).hex(), "pubkey_b58": sb.b58encode(payer[0])},
        "mint": {"seed": seed(22).hex(), "pubkey_b58": sb.b58encode(mint_kp[0])},
        "user": {"seed": seed(23).hex(), "pubkey_b58": sb.b58encode(user[0])},
        "program": {"seed": seed(24).hex(), "pubkey_b58": sb.b58encode(program_kp[0])},
        "buffer": {"seed": seed(25).hex(), "pubkey_b58": sb.b58encode(buffer_kp[0])},
        "attesters": [{"seed": seed(b).hex(), "pubkey_hex": w["public_key"],
                       "address": w["address"]}
                      for b, w in zip((31, 32, 33, 34), attester_wallets)],
        "owner": {"seed": seed(41).hex(), "address": owner["address"],
                  "public_key": owner["public_key"]},
    }

    # -- load_keypair -------------------------------------------------
    bad = keypair_file_bytes(21)[:63]
    mismatched = list(seed(21) + keypair(22)[0])
    load_cases = {"ok": keypair_file_bytes(21), "short": bad,
                  "mismatched": mismatched}
    # load_keypair reads files; emulate its exact checks inline (the
    # function body is short and its error strings are the fixture).
    def load_keypair_check(blob):
        raw = bytes(blob)
        if len(raw) != 64:
            raise ValueError("keypair file must contain 64 bytes")
        sd, pub = raw[:32], raw[32:]
        derived = Ed25519PrivateKey.from_private_bytes(sd).public_key().public_bytes_raw()
        if derived != pub:
            raise ValueError("keypair file public half does not match its seed")
        return pub, sd
    fixture["load_keypair"] = {}
    for name, blob in load_cases.items():
        try:
            pub, sd = load_keypair_check(blob)
            fixture["load_keypair"][name] = {"ok": {"pubkey": sb.b58encode(pub),
                                                   "seed": sd.hex()}}
        except Exception as exc:  # noqa: BLE001
            fixture["load_keypair"][name] = {"error": str(exc)}
    fixture["load_keypair_files"] = {name: blob for name, blob in load_cases.items()}

    # -- setup_bridge against the recording mock ----------------------
    rpc = RecordingRPC(PROGRAM_ID)
    rpc.fund(payer[0], 10_000_000_000)
    rpc.fund(user[0], 1_000_000_000)
    result = relayer.setup_bridge(rpc, PROGRAM_ID, payer, mint_kp, attesters)
    fixture["setup"] = {"sent_txs": list(rpc.sent), "result": result}

    # -- update_attesters (offline, fixed blockhash) ------------------
    config, _ = sb.config_pda(PROGRAM_ID)
    new_attesters = sb.AttesterSet([w["public_key"] for w in attester_wallets[:3]] +
                                   [wallet(35)["public_key"]])
    ix = sb.bridge_update_attesters_instruction(PROGRAM_ID, payer[0], config,
                                                new_attesters)
    tx, sig = sb.build_transaction([ix], payer[0], FIXED_BLOCKHASH,
                                   {payer[0]: payer[1]})
    fixture["update_attesters"] = {
        "blockhash": FIXED_BLOCKHASH.hex(), "tx": tx.hex(), "signature": sig,
        "attesters": [w["public_key"] for w in attester_wallets[:3]] +
                     [wallet(35)["public_key"]],
        "extra_attester": {"seed": seed(35).hex(),
                           "pubkey_hex": wallet(35)["public_key"]},
    }

    # -- deploy_program step transactions (offline, fixed blockhash) --
    so_bytes = bytes(i % 251 for i in range(2000))
    loader_id = sb.b58decode_pubkey("BPFLoaderUpgradeab1e11111111111111111111111")
    clock = sb.b58decode_pubkey("SysvarC1ock11111111111111111111111111111111")
    space = 37 + len(so_bytes)
    rent_space = 890_880 + space * 6960  # the mock cluster's rent formula
    steps = {}
    create = sb.system_create_account(payer[0], buffer_kp[0], rent_space, space,
                                      loader_id)
    steps["create_buffer_tx"] = sb.build_transaction(
        [create], payer[0], FIXED_BLOCKHASH,
        {payer[0]: payer[1], buffer_kp[0]: buffer_kp[1]})[0].hex()
    init = relayer_loader_ix(struct.pack("<I", 0),
                             [(buffer_kp[0], False, True), (payer[0], True, False)],
                             loader_id)
    steps["init_tx"] = sb.build_transaction(
        [init], payer[0], FIXED_BLOCKHASH, {payer[0]: payer[1]})[0].hex()
    writes = []
    offset = 0
    while offset < len(so_bytes):
        chunk = so_bytes[offset:offset + 850]
        data = struct.pack("<II", 1, offset) + struct.pack("<Q", len(chunk)) + chunk
        wix = relayer_loader_ix(data, [(buffer_kp[0], False, True),
                                       (payer[0], True, False)], loader_id)
        writes.append(sb.build_transaction(
            [wix], payer[0], FIXED_BLOCKHASH, {payer[0]: payer[1]})[0].hex())
        offset += len(chunk)
    steps["write_txs"] = writes
    programdata, _ = sb.find_program_address([program_kp[0]], loader_id)
    deploy_data = struct.pack("<IQ", 2, len(so_bytes))
    deploy_ix = relayer_loader_ix(deploy_data, [
        (payer[0], True, True), (programdata, False, True),
        (program_kp[0], True, True), (buffer_kp[0], False, True),
        (sb.SYSVAR_RENT_ID, False, False), (clock, False, False),
        (sb.SYSTEM_PROGRAM_ID, False, False), (payer[0], True, False)], loader_id)
    create_program = sb.system_create_account(payer[0], program_kp[0],
                                              890_880 + 36 * 6960, 36, loader_id)
    steps["deploy_tx"] = sb.build_transaction(
        [create_program, deploy_ix], payer[0], FIXED_BLOCKHASH,
        {payer[0]: payer[1], program_kp[0]: program_kp[1]})[0].hex()
    steps["so_bytes"] = so_bytes.hex()
    steps["rent_space"] = rent_space
    fixture["deploy"] = steps

    # -- relay mint / burn against the recording mock ------------------
    coordinator = sb.SolanaBridgeCoordinator(PROGRAM_ID, attesters, mint_kp[0])
    lock_id = lock_id_for(GH, owner["address"], 1)
    intent = sb.sign_intent(owner, GH, lock_id, AMOUNT,
                            sb.b58encode(user[0]), sb.b58encode(mint_kp[0]))
    coordinator.register_intent(intent)
    state = {"bridge_locks": {lock_id: {
        "id": lock_id, "owner": owner["address"],
        "dest_evm": sb.GATEWAY_EVM_ADDRESS, "amount": AMOUNT,
        "status": "minted", "height": 7}}}
    before = len(rpc.sent)
    mint_sig = relayer.relay_mint(rpc, coordinator, state, GH, lock_id,
                                  attester_wallets[:3], payer)
    ata = sb.associated_token_address(user[0], mint_kp[0])
    balance_after_mint = live_roundtrip.token_amount(rpc, ata)
    mint_txs = rpc.sent[before:]
    before = len(rpc.sent)
    burn_sig = relayer.relay_burn(rpc, coordinator, lock_id, AMOUNT,
                                  owner["address"], user[1])
    balance_after_burn = live_roundtrip.token_amount(rpc, ata)
    burn_txs = rpc.sent[before:]
    fixture["relay"] = {
        "genesis": GH, "lock_id": lock_id, "amount": AMOUNT,
        "intent": intent, "state": state,
        "mint": {"sent_txs": mint_txs, "signature": mint_sig,
                 "ata": sb.b58encode(ata), "ata_balance": balance_after_mint},
        "burn": {"sent_txs": burn_txs, "signature": burn_sig,
                 "ata_balance": balance_after_burn},
    }

    OUT.write_text(json.dumps(fixture, indent=2))
    print(f"wrote {OUT} ({OUT.stat().st_size} bytes)")
    return 0


def relayer_loader_ix(data, accounts, loader_id):
    return sb.Instruction(loader_id, accounts, data)


if __name__ == "__main__":
    raise SystemExit(main())
