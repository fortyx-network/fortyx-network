#!/usr/bin/env python3
"""Generate byte-parity fixtures from the Python bridge tools.

Runs the REAL Python modules of ``~/workspace/fortyx/app-v182-src``
(the tree carrying the 2026-11-28 System Program fix) over fixed,
deterministic inputs and records every output as hex / base58 / plain
JSON in ``../tests/fixtures/parity.json``.  The Rust crate's parity
test then replays the same inputs and compares byte-for-byte.

Requires the ``cryptography`` package (Ed25519).  No network, no chain
access, no key files: all signing keys are fixed synthetic seeds.

Usage:
    PYTHONPATH=~/workspace/fortyx/app-v182-src \\
        python3 tools/gen_fixtures.py
"""
from __future__ import annotations

import hashlib
import json
import struct
import sys
from pathlib import Path

sys.dont_write_bytecode = True

from fortress import solana_bridge as sol
from fortress import near_bridge as near
from fortress import bridge as internal
from fortress.crypto import digest

OUT = Path(__file__).resolve().parent.parent / "tests" / "fixtures" / "parity.json"

GENESIS = "aa" * 32
LOCK_ID = "bb" * 32
PROGRAM_ID = sol.b58decode_pubkey("D2jASDJWy22rbddpv7TyhbCwP8oEU2VAanwxorK2YJPD")


def H(label: str) -> bytes:
    return hashlib.sha256(label.encode()).digest()


def hx(b: bytes) -> str:
    return b.hex()


def attempt(fn):
    """Run fn(); return its result or {'error': True} like the Rust side."""
    try:
        return fn()
    except Exception:
        return {"error": True}


def ix_json(ix) -> dict:
    return {
        "program_id": hx(ix.program_id),
        "accounts": [[hx(k), s, w] for (k, s, w) in ix.accounts],
        "data": hx(ix.data),
    }


fx: dict = {}

# ---------------------------------------------------------------- base58
enc_cases = [b"", b"\x00", b"\x00\x00", b"\x00\x00\x01", bytes(32),
             H("fortyx"), bytes(range(32)), b"\xff" * 32, H("wfyx-mint")]
fx["b58_encode"] = [{"input": hx(c), "output": sol.b58encode(c)} for c in enc_cases]
dec_cases = ["", "1", "11111111111111111111111111111111",
             sol.TOKEN_PROGRAM_ID_B58, sol.ATA_PROGRAM_ID_B58,
             sol.ED25519_PROGRAM_ID_B58, sol.SYSVAR_INSTRUCTIONS_B58,
             sol.SYSVAR_RENT_B58, "0OIl", "x" * 129]
fx["b58_decode"] = [
    {"input": c, **attempt(lambda c=c: {"output": hx(sol.b58decode(c))})}
    for c in dec_cases]
fx["b58_constants"] = {
    "token_program": hx(sol.TOKEN_PROGRAM_ID),
    "ata_program": hx(sol.ATA_PROGRAM_ID),
    "ed25519_program": hx(sol.ED25519_PROGRAM_ID),
    "sysvar_instructions": hx(sol.SYSVAR_INSTRUCTIONS_ID),
    "sysvar_rent": hx(sol.SYSVAR_RENT_ID),
    "system_program": hx(sol.SYSTEM_PROGRAM_ID),
}

# ------------------------------------------------------------------- PDA
pda_cases = []
for name, fn in [("config", lambda: sol.config_pda(PROGRAM_ID)),
                 ("mint_authority", lambda: sol.mint_authority_pda(PROGRAM_ID)),
                 ("processed_lock", lambda: sol.processed_lock_pda(PROGRAM_ID, LOCK_ID)),
                 ("burn_record", lambda: sol.burn_record_pda(PROGRAM_ID, LOCK_ID))]:
    addr, bump = fn()
    pda_cases.append({"name": name, "address": hx(addr), "bump": bump})
ata = sol.associated_token_address(H("owner-a"), H("mint-a"))
pda_cases.append({"name": "ata", "address": hx(ata), "bump": None})
stress = []
for i in range(48):
    addr, bump = sol.find_program_address([H(f"pda-stress-{i}")], PROGRAM_ID)
    stress.append({"seeds": [hx(H(f"pda-stress-{i}"))], "program": hx(PROGRAM_ID),
                   "address": hx(addr), "bump": bump})
multi = sol.find_program_address([b"bridge", H("x"), b"\x07"], PROGRAM_ID)
stress.append({"seeds": [b"bridge".hex(), hx(H("x")), "07"],
               "program": hx(PROGRAM_ID), "address": hx(multi[0]), "bump": multi[1]})
fx["pda"] = {"named": pda_cases, "stress": stress}

# ------------------------------------------------------- Solana messages
mint_msg = sol.mint_message(GENESIS, LOCK_ID, 12345, H("dest"), H("mint"))
rel_msg = sol.release_message(GENESIS, LOCK_ID, 777, H("sig-lo") + H("sig-hi"),
                              "fort1" + "ab" * 20)
fx["sol_messages"] = {
    "mint": {"bytes": hx(mint_msg), "parsed": {
        "genesis": GENESIS, "lock_id": LOCK_ID, "amount": 12345,
        "dest": hx(H("dest")), "mint": hx(H("mint"))}},
    "release": {"bytes": hx(rel_msg), "parsed": {
        "genesis": GENESIS, "lock_id": LOCK_ID, "amount": 777,
        "burn_tx_signature": hx(H("sig-lo") + H("sig-hi")),
        "owner": "fort1" + "ab" * 20}},
    "errors": [
        {"kind": "mint_amount_zero", **attempt(lambda: sol.mint_message(GENESIS, LOCK_ID, 0, H("d"), H("m")))},
        {"kind": "mint_amount_over", **attempt(lambda: sol.mint_message(GENESIS, LOCK_ID, 2**63, H("d"), H("m")))},
        {"kind": "mint_bad_genesis", **attempt(lambda: sol.mint_message("zz", LOCK_ID, 1, H("d"), H("m")))},
        {"kind": "release_bad_sig_len", **attempt(lambda: sol.release_message(GENESIS, LOCK_ID, 1, b"\x00" * 63, "fort1x"))},
        {"kind": "parse_mint_short", **attempt(lambda: sol.parse_mint_message(b"\x00" * 10))},
    ],
}

# -------------------------------------------------------- Solana layouts
att_keys = [H(f"attester-{i}") for i in range(4)]
cfg = sol.encode_config(H("authority"), H("mint"), 3, att_keys[:3], 254, 253)
dec = sol.decode_config(cfg)
burn_raw = (sol.BURN_DISC + bytes.fromhex(LOCK_ID) + struct.pack("<Q", 4242)
            + H("burner") + bytes([11]) + b"fort1owner!" + bytes(145 - 81 - 11))
lock_raw = sol.LOCK_DISC + bytes.fromhex(LOCK_ID) + struct.pack("<Q", 99) + H("dest")
fx["sol_layouts"] = {
    "config_bytes": hx(cfg),
    "config_decoded": {"authority": hx(dec["authority"]), "mint": hx(dec["mint"]),
                       "threshold": dec["threshold"],
                       "attesters": [hx(a) for a in dec["attesters"]],
                       "config_bump": dec["config_bump"],
                       "mint_authority_bump": dec["mint_authority_bump"]},
    "burn_record_raw": hx(burn_raw),
    "burn_record_decoded": {"lock_id": LOCK_ID, "amount": 4242,
                            "burner": hx(H("burner")), "owner": "fort1owner!"},
    "lock_record_raw": hx(lock_raw),
    "lock_record_decoded": {"lock_id": LOCK_ID, "amount": 99, "dest": hx(H("dest"))},
}

# --------------------------------------------------- Solana instructions
config_addr, _ = sol.config_pda(PROGRAM_ID)
mint_addr = H("mint")
dest_ata = sol.associated_token_address(H("dest-owner"), mint_addr)
lock_pda, _ = sol.processed_lock_pda(PROGRAM_ID, LOCK_ID)
burn_pda, _ = sol.burn_record_pda(PROGRAM_ID, LOCK_ID)
att3 = sol.AttesterSet([k.hex() for k in att_keys[:3]])
att4 = sol.AttesterSet([k.hex() for k in att_keys])
fx["attester_thresholds"] = {"n1": sol.AttesterSet([att_keys[0].hex()]).threshold,
                             "n2": sol.AttesterSet([k.hex() for k in att_keys[:2]]).threshold,
                             "n3": att3.threshold, "n4": att4.threshold}
instructions = {
    # REGRESSION (2026-11-28): initialize must carry the System Program
    # account as its 7th meta; the Rust program consumes 7 accounts.
    "initialize": sol.bridge_initialize_instruction(PROGRAM_ID, H("payer"), config_addr, mint_addr, att3),
    "initialize_att4": sol.bridge_initialize_instruction(PROGRAM_ID, H("payer"), config_addr, mint_addr, att4),
    "mint": sol.bridge_mint_instruction(PROGRAM_ID, H("payer"), config_addr, mint_addr,
                                        dest_ata, lock_pda, GENESIS, LOCK_ID, 5000, H("dest-owner")),
    "burn": sol.bridge_burn_instruction(PROGRAM_ID, H("user"), config_addr, mint_addr,
                                        dest_ata, burn_pda, LOCK_ID, 5000, "fort1" + "cd" * 20),
    "update_attesters": sol.bridge_update_attesters_instruction(PROGRAM_ID, H("payer"), config_addr, att4),
    "system_create": sol.system_create_account(H("payer"), H("newacct"), 1_000_000, 588, PROGRAM_ID),
    "system_transfer": sol.system_transfer(H("payer"), H("dest"), 123_456),
    "ata_create": sol.ata_create_instruction(H("payer"), dest_ata, H("dest-owner"), mint_addr),
}
fx["sol_instructions"] = {name: ix_json(ix) for name, ix in instructions.items()}

# ed25519 verify instruction with two entries
sig1 = bytes(range(64))
entries = [(att_keys[0], sig1, mint_msg), (att_keys[1], bytes(reversed(range(64))), rel_msg)]
ed_ix = sol.ed25519_verify_instruction(entries)
fx["sol_ed25519_ix"] = {"data": hx(ed_ix.data),
                        "parsed": [[hx(p), hx(s), hx(m)] for (p, s, m) in
                                   sol.parse_ed25519_instruction(ed_ix.data)]}

# ------------------------------------------- Solana transaction assembly
blockhash = H("blockhash")
payer_seed = bytes(range(32))
payer_pub = None  # filled from the built transaction keys below
tx_instructions = [ed_ix, instructions["mint"]]
# payer of the mint instruction is H("payer"); sign with a seed whose
# pubkey equals H("payer") is impossible, so build a dedicated scenario:
# payer = the ed25519 pubkey of seed 0..31, used in a transfer + mint set.
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
payer_pub = Ed25519PrivateKey.from_private_bytes(payer_seed).public_key().public_bytes_raw()
mint2 = sol.bridge_mint_instruction(PROGRAM_ID, payer_pub, config_addr, mint_addr,
                                    dest_ata, lock_pda, GENESIS, LOCK_ID, 5000, H("dest-owner"))
tx2, tx2_sig = sol.build_transaction(
    [sol.system_transfer(payer_pub, H("dest"), 999), mint2],
    payer_pub, blockhash, {payer_pub: payer_seed})
parsed = sol.parse_transaction(tx2)
fx["sol_tx"] = {
    "payer_pub": hx(payer_pub),
    "tx": hx(tx2), "signature_b58": tx2_sig,
    "parsed": {"signatures": [hx(s) for s in parsed["signatures"]],
               "keys": [hx(k) for k in parsed["keys"]],
               "blockhash": hx(parsed["blockhash"]),
               "num_signers": parsed["num_signers"],
               "instructions": [{"program_id": hx(i["program_id"]),
                                 "accounts": [hx(a) for a in i["accounts"]],
                                 "data": hx(i["data"])} for i in parsed["instructions"]]},
    "message": hx(parsed["message"]),
}

# --------------------------------------------------------- NEAR messages
near_mint = near.mint_message(GENESIS, LOCK_ID, 31337, "dest.testnet", "wfyx.testnet")
near_rel = near.release_message(GENESIS, LOCK_ID, 888, H("burn-tx"), "fort1" + "ef" * 20)
fx["near_messages"] = {
    "mint": {"bytes": hx(near_mint), "parsed": {
        "genesis": GENESIS, "lock_id": LOCK_ID, "amount": 31337,
        "dest_hash": hx(near.account_hash("dest.testnet")),
        "contract_hash": hx(near.account_hash("wfyx.testnet"))}},
    "release": {"bytes": hx(near_rel), "parsed": {
        "genesis": GENESIS, "lock_id": LOCK_ID, "amount": 888,
        "burn_tx_hash": hx(H("burn-tx")), "owner": "fort1" + "ef" * 20}},
    "account_hash": hx(near.account_hash("dest.testnet")),
    "account_ids": [{"input": v, **attempt(lambda v=v: {"output": near.validate_account_id(v)})}
                    for v in ["alice.testnet", "a.b", "A.testnet", "x", "a" * 65,
                              "bad..dots", "ok-name_1.testnet", "-lead.testnet"]],
}

# ------------------------------------------------------------ NEAR borsh
fc_args = near.function_call_action(
    "mint_wfyx", {"lock_id": LOCK_ID, "amount": "5000", "nested": {"b": 1, "a": [1, 2, 3]}},
    100_000_000_000_000, 1)
actions = {
    "create_account": ("create_account",),
    "deploy_contract": ("deploy_contract", b"\x00asm\x01\x00\x00\x00"),
    "function_call": fc_args,
    "transfer": ("transfer", 10**24),
    "add_key_full": ("add_key", att_keys[0], near.full_access_key_borsh(7)),
    "add_key_fc": ("add_key", att_keys[1],
                   near.function_call_key_borsh(9, 10**25, "wfyx.testnet", ["mint_wfyx", "burn_wfyx"])),
    "add_key_fc_none": ("add_key", att_keys[1],
                        near.function_call_key_borsh(9, None, "wfyx.testnet", [])),
    "delete_key": ("delete_key", att_keys[2]),
    "delete_account": ("delete_account", "beneficiary.testnet"),
}
fx["near_borsh"] = {name: hx(near.action_borsh(a)) for name, a in actions.items()}
fx["near_borsh"]["fc_args_bytes"] = hx(fc_args[2])

# ------------------------------------------------------- NEAR transaction
near_seed = bytes(reversed(range(32)))
near_pub = Ed25519PrivateKey.from_private_bytes(near_seed).public_key().public_bytes_raw()
tx_actions = [actions["function_call"], actions["transfer"], actions["create_account"]]
unsigned = near.build_unsigned_transaction("relayer.testnet", near_pub, 42,
                                           "wfyx.testnet", H("near-blockhash"), tx_actions)
signed, near_tx_hash = near.sign_transaction(near_seed, "relayer.testnet", 42,
                                             "wfyx.testnet", H("near-blockhash"), tx_actions)
nparsed = near.parse_signed_transaction(signed)
fx["near_tx"] = {
    "pubkey": hx(near_pub),
    "unsigned": hx(unsigned), "signed": hx(signed), "tx_hash_b58": near_tx_hash,
    "parsed": {"signer_id": nparsed["signer_id"], "public_key": hx(nparsed["public_key"]),
               "nonce": nparsed["nonce"], "receiver_id": nparsed["receiver_id"],
               "block_hash": hx(nparsed["block_hash"]),
               "signature": hx(nparsed["signature"]),
               "tx_hash": hx(nparsed["tx_hash"]),
               "actions": json.loads(json.dumps(nparsed["actions"], default=lambda b: hx(b) if isinstance(b, bytes) else str(b)))},
}

# ----------------------------------------------------- internal (bridge.py)
lock = {"id": LOCK_ID, "amount": 5000, "owner": "fort1" + "ab" * 20,
        "dest_evm": "0x" + "12" * 20}
fx["internal"] = {
    "lock_id_none": internal.lock_id_for(None, "fort1" + "ab" * 20, 7),
    "lock_id_genesis": internal.lock_id_for(GENESIS, "fort1" + "ab" * 20, 7),
    "attestation_mint": hx(internal.attestation_message(GENESIS, "mint", lock)),
    "attestation_release": hx(internal.attestation_message(None, "release", lock)),
    "gateway_solana": sol.GATEWAY_EVM_ADDRESS,
    "gateway_near": near.GATEWAY_EVM_ADDRESS,
    "digest_bridge_lock": digest({"bridge": "lock-v1", "genesis": None,
                                  "sender": "fort1" + "ab" * 20, "nonce": 7}),
    "digest_unicode": digest({"note": "FORTYX テスト", "n": 1}),
}

OUT.write_text(json.dumps(fx, indent=1, sort_keys=True) + "\n")
print(f"wrote {OUT} ({OUT.stat().st_size} bytes)")
