#!/usr/bin/env python3
"""Generate tests/fixtures/parity2.json for the phase 2/3 bridge-tools
port (RPC clients, coordinators, mocks, watch, interop, labs).

Run with a Python that has `cryptography` available, from anywhere:

    ~/workspace/fortyx-ai/app/.venv-m3-2/bin/python tools/gen_fixtures2.py

Every value in the fixture was produced by the PYTHON reference
implementation in ~/workspace/fortyx/app-v182-src.  tests/parity2.rs
replays the same operations against the Rust port and compares.
"""
import base64
import hashlib
import json
import sys
import urllib.error
from pathlib import Path

SRC = Path(__file__).resolve().parents[3] / "app-v182-src"
sys.path.insert(0, str(SRC))

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from fortress import crypto
from fortress.crypto import DEMO, PQC, SLH, address, sign, verify
from fortress import solana_bridge as sb
from fortress import near_bridge as nb
from fortress import interop as iop
from fortress import external_bridge_watch as ebw
from fortress import svm_transfer_lab as svm
from fortress import bridge_receipt_lab as rlab
from fortress import commitments as com
from fortress.core import make_genesis, local_finalize, create_signed_tx, verify_chain
from fortress.bridge import lock_id_for, attest as internal_attest

OUT = Path(__file__).resolve().parents[1] / "tests" / "fixtures" / "parity2.json"

GH = "aa" * 32
AMOUNT = 400


def ser(value):
    """JSON-native rendering: bytes -> {"$b": hex}, tuples -> lists."""
    if isinstance(value, bytes):
        return {"$b": value.hex()}
    if isinstance(value, dict):
        return {k: ser(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [ser(v) for v in value]
    return value


def rec(fn):
    try:
        return {"ok": ser(fn())}
    except Exception as exc:  # noqa: BLE001 - the message IS the fixture
        return {"error": str(exc)}


def wallet(seed_byte):
    seed = bytes([seed_byte]) * 32
    pub = Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes_raw()
    return {"algorithm": DEMO, "private_key": seed.hex(), "public_key": pub.hex(),
            "address": address(DEMO, pub.hex())}


VALIDATORS = [wallet(0xA0 + i) for i in range(4)]
OWNER = wallet(0x0B)
FAUCET = wallet(0x0F)


def state_dict(gateway, lid, status, amount=AMOUNT, owner=None):
    return {
        "genesis_hash": GH,
        "registry": {w["address"]: {"algorithm": w["algorithm"],
                                     "public_key": w["public_key"]}
                     for w in VALIDATORS},
        "bridge_locks": {lid: {"id": lid, "owner": owner or OWNER["address"],
                               "dest_evm": gateway, "amount": amount,
                               "status": status, "height": 1}},
    }


# ---------------------------------------------------------------------------
# wallet (fortress/crypto.py)
# ---------------------------------------------------------------------------

def gen_wallet():
    w = wallet(0x01)
    msg = b"fortyx bridge wallet fixture"
    sig = sign(DEMO, w["private_key"], msg)
    pem_body = base64.b64encode(bytes(range(100))).decode()
    pem = f"-----BEGIN PUBLIC KEY-----\n{pem_body}\n-----END PUBLIC KEY-----\n"
    return {
        "demo_address": rec(lambda: address(DEMO, w["public_key"])),
        "demo_sign": rec(lambda: sig),
        "demo_verify_ok": rec(lambda: verify(DEMO, w["public_key"], msg, sig)),
        "demo_verify_wrong_msg": rec(lambda: verify(DEMO, w["public_key"], b"other", sig)),
        "demo_verify_short_key": rec(lambda: verify(DEMO, "abcd", msg, sig)),
        "demo_verify_unknown_alg": rec(lambda: verify("nope", w["public_key"], msg, sig)),
        "address_short_demo_key": rec(lambda: address(DEMO, "abcd")),
        "address_unknown_alg": rec(lambda: address("nope", w["public_key"])),
        "pq_address_synthetic_pem": rec(lambda: address(PQC, pem.encode().hex())),
        "pq_address_bad_pem": rec(lambda: address(PQC, "abcd")),
        "slh_address_synthetic_pem": rec(lambda: address(SLH, pem.encode().hex())),
        "sign_unknown_alg": rec(lambda: sign("nope", w["private_key"], msg)),
        "wallet": w,
        "message_hex": msg.hex(),
    }


# ---------------------------------------------------------------------------
# Solana intents + attestations
# ---------------------------------------------------------------------------

PAYER_PUB, PAYER_SEED = (Ed25519PrivateKey.from_private_bytes(bytes([0x51]) * 32)
                         .public_key().public_bytes_raw(), bytes([0x51]) * 32)
USER_PUB, USER_SEED = (Ed25519PrivateKey.from_private_bytes(bytes([0x52]) * 32)
                       .public_key().public_bytes_raw(), bytes([0x52]) * 32)
MINT_PUB, MINT_SEED = (Ed25519PrivateKey.from_private_bytes(bytes([0x53]) * 32)
                       .public_key().public_bytes_raw(), bytes([0x53]) * 32)
PROGRAM_ID = sb.b58decode_pubkey("D2jASDJWy22rbddpv7TyhbCwP8oEU2VAanwxorK2YJPD")
LOCK_ID = lock_id_for(GH, OWNER["address"], 1)


def gen_sol_intent():
    intent = sb.sign_intent(OWNER, GH, LOCK_ID, AMOUNT,
                            sb.b58encode(USER_PUB), sb.b58encode(MINT_PUB))
    tampered = json.loads(json.dumps(intent))
    tampered["amount"] = AMOUNT + 1
    wrong_net = json.loads(json.dumps(intent))
    wrong_net["network"] = "solana-mainnet"
    bad_sig = json.loads(json.dumps(intent))
    bad_sig["auth"]["signature"] = "00" * 64
    return {
        "intent": intent,
        "verify_ok": rec(lambda: sb.verify_intent(intent)),
        "verify_tampered_amount": rec(lambda: sb.verify_intent(tampered)),
        "verify_wrong_network": rec(lambda: sb.verify_intent(wrong_net)),
        "verify_bad_signature": rec(lambda: sb.verify_intent(bad_sig)),
        "verify_not_a_dict": rec(lambda: sb.verify_intent(["x"])),
    }


def gen_sol_attest():
    attesters = sb.AttesterSet([w["public_key"] for w in VALIDATORS])
    message = sb.mint_message(GH, LOCK_ID, AMOUNT, USER_PUB, MINT_PUB)
    records = [sb.attest_message(w, message) for w in VALIDATORS[:3]]
    two = records[:2]
    dup = records + [records[0]]
    outsider = sb.attest_message(wallet(0x77), message)
    return {
        "message_hex": message.hex(),
        "records3": records,
        "check3": rec(lambda: sb.check_attestations(attesters, message, records)),
        "check2": rec(lambda: sb.check_attestations(attesters, message, two)),
        "check_dup": rec(lambda: sb.check_attestations(attesters, message, dup)),
        "check_outsider": rec(lambda: sb.check_attestations(
            attesters, message, records[:2] + [outsider])),
        "attest_non_demo": rec(lambda: sb.attest_message(
            {"algorithm": PQC, "public_key": "abcd", "private_key": "00" * 32},
            message)),
    }


# ---------------------------------------------------------------------------
# RPC client stubs (monkeypatched build_opener)
# ---------------------------------------------------------------------------

class FakeResponse:
    def __init__(self, body: bytes):
        self._body = body

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def read(self, n=-1):
        if n is None or n < 0:
            return self._body
        return self._body[:n]


class FakeOpener:
    """Pops scripted outcomes; records request payloads (parsed)."""

    def __init__(self, outcomes, requests):
        self._outcomes = list(outcomes)
        self._requests = requests

    def open(self, req, timeout=None):
        self._requests.append(json.loads(req.data.decode()))
        outcome = self._outcomes.pop(0)
        kind = outcome["kind"]
        if kind == "doc":
            return FakeResponse(json.dumps(outcome["doc"]).encode())
        if kind == "raw":
            return FakeResponse(outcome["body"].encode())
        if kind == "big":
            return FakeResponse(b"x" * outcome["size"])
        if kind == "http_error":
            raise urllib.error.HTTPError(req.full_url, outcome["code"],
                                         outcome["reason"], {}, None)
        if kind == "redirect":
            raise outcome["error_type"](outcome["message"])
        raise AssertionError(kind)


def client_cases(module, error_type, make_client, calls):
    """calls: list of (name, lambda client -> value, outcomes).

    Outcomes are recorded into the fixture in JSON-safe form; the
    Rust test replays them through its stub transport.
    """
    cases = []
    for name, fn, outcomes in calls:
        requests = []
        opener = FakeOpener(outcomes, requests)
        original = module.build_opener
        module.build_opener = lambda *a, **k: opener  # noqa: ARG005
        try:
            client = make_client()
            result = rec(lambda: fn(client))
        finally:
            module.build_opener = original
        recorded = []
        for outcome in outcomes:
            entry = {"kind": outcome["kind"]}
            for key in ("doc", "body", "size", "code"):
                if key in outcome:
                    entry[key] = outcome[key]
            recorded.append(entry)
        cases.append({"name": name, "result": result,
                      "requests": requests, "outcomes": recorded})
    return cases


def gen_sol_rpc_client():
    from fortress import solana_bridge as module

    def make():
        return sb.SolanaRPC("https://api.devnet.solana.com")

    bh = sb.b58encode(bytes([0x09]) * 32)
    acct_data = base64.b64encode(bytes(range(64))).decode()
    calls = [
        ("blockhash_ok",
         lambda c: c.get_latest_blockhash(),
         [{"kind": "doc", "doc": {"jsonrpc": "2.0", "id": 1,
                                  "result": {"value": {"blockhash": bh}}}}]),
        ("balance_ok",
         lambda c: c.get_balance(USER_PUB),
         [{"kind": "doc", "doc": {"jsonrpc": "2.0", "id": 1,
                                  "result": {"value": 12345}}}]),
        ("account_info_ok",
         lambda c: c.get_account_info(USER_PUB),
         [{"kind": "doc", "doc": {"jsonrpc": "2.0", "id": 1, "result": {"value": {
             "lamports": 777, "owner": sb.b58encode(PROGRAM_ID),
             "data": [acct_data, "base64"], "executable": False}}}}]),
        ("account_info_null",
         lambda c: c.get_account_info(USER_PUB),
         [{"kind": "doc", "doc": {"jsonrpc": "2.0", "id": 1,
                                  "result": {"value": None}}}]),
        ("error_doc",
         lambda c: c.get_balance(USER_PUB),
         [{"kind": "doc", "doc": {"jsonrpc": "2.0", "id": 1,
                                  "error": {"code": -32602,
                                            "message": "invalid params"}}}]),
        ("bad_id",
         lambda c: c.get_balance(USER_PUB),
         [{"kind": "doc", "doc": {"jsonrpc": "2.0", "id": 99,
                                  "result": {"value": 1}}}]),
        ("non_json",
         lambda c: c.get_balance(USER_PUB),
         [{"kind": "raw", "body": "garbage"}]),
        ("oversize",
         lambda c: c.get_balance(USER_PUB),
         [{"kind": "big", "size": 2_000_001}]),
        ("http_500",
         lambda c: c.get_balance(USER_PUB),
         [{"kind": "http_error", "code": 500, "reason": "Internal Server Error"}]),
        ("redirect",
         lambda c: c.get_balance(USER_PUB),
         [{"kind": "redirect", "error_type": sb.SolanaRPCError,
           "message": "Solana RPC redirect denied"}]),
    ]
    cases = client_cases(module, sb.SolanaRPCError, make, calls)
    endpoint_cases = [
        {"endpoint": "http://api.devnet.solana.com",
         "result": rec(lambda: sb.SolanaRPC("http://api.devnet.solana.com"))},
        {"endpoint": "ftp://example.com",
         "result": rec(lambda: sb.SolanaRPC("ftp://example.com"))},
        {"endpoint": "https://user:pass@example.com",
         "result": rec(lambda: sb.SolanaRPC("https://user:pass@example.com"))},
        {"endpoint": "http://127.0.0.1:8899",
         "result": rec(lambda: sb.SolanaRPC("http://127.0.0.1:8899"))},
    ]
    for case in endpoint_cases:
        if "ok" in case["result"]:
            case["result"] = {"ok": "constructed"}
    return {"cases": cases, "endpoints": endpoint_cases}


# ---------------------------------------------------------------------------
# Solana coordinator + mock scenario (trace)
# ---------------------------------------------------------------------------

def gen_sol_scenario():
    trace = []

    def step(name, fn):
        trace.append({"step": name, **rec(fn)})

    attesters = sb.AttesterSet.from_chain_state(state_dict(sb.GATEWAY_EVM_ADDRESS, LOCK_ID, "minted"))
    coord = sb.SolanaBridgeCoordinator(PROGRAM_ID, attesters, MINT_PUB)
    rpc = sb.MockSolanaRPC(PROGRAM_ID)
    rpc.fund(PAYER_PUB, 10_000_000_000)
    config, _ = sb.config_pda(PROGRAM_ID)

    def setup():
        instructions = [
            sb.system_create_account(
                PAYER_PUB, MINT_PUB,
                rpc.get_minimum_balance_for_rent_exemption(sb.MINT_ACCOUNT_SIZE),
                sb.MINT_ACCOUNT_SIZE, sb.TOKEN_PROGRAM_ID),
            sb.bridge_initialize_instruction(PROGRAM_ID, PAYER_PUB, config,
                                             MINT_PUB, attesters),
        ]
        tx, _sig = sb.build_transaction(instructions, PAYER_PUB,
                                        rpc.get_latest_blockhash(),
                                        {PAYER_PUB: PAYER_SEED, MINT_PUB: MINT_SEED})
        return rpc.send_transaction(tx)
    step("setup_send", setup)

    def config_view():
        info = rpc.get_account_info(config)
        cfg = sb.decode_config(info["data"])
        return {"mint": sb.b58encode(cfg["mint"]), "threshold": cfg["threshold"],
                "attesters": [sb.b58encode(k) for k in cfg["attesters"]]}
    step("config", config_view)

    intent = sb.sign_intent(OWNER, GH, LOCK_ID, AMOUNT,
                            sb.b58encode(USER_PUB), sb.b58encode(MINT_PUB))
    step("register_intent", lambda: coord.register_intent(intent))
    step("register_conflicting", lambda: coord.register_intent(
        sb.sign_intent(OWNER, GH, LOCK_ID, AMOUNT + 1,
                       sb.b58encode(USER_PUB), sb.b58encode(MINT_PUB))))

    state_locked = state_dict(sb.GATEWAY_EVM_ADDRESS, LOCK_ID, "locked")
    step("mint_package_locked", lambda: coord.build_mint_package(
        state_locked, GH, LOCK_ID, VALIDATORS[:3]))
    state_minted = state_dict(sb.GATEWAY_EVM_ADDRESS, LOCK_ID, "minted")
    step("mint_package_subquorum", lambda: coord.build_mint_package(
        state_minted, GH, LOCK_ID, VALIDATORS[:2]))

    ata = sb.associated_token_address(USER_PUB, MINT_PUB)

    def create_ata():
        tx, _sig = sb.build_transaction(
            [sb.ata_create_instruction(PAYER_PUB, ata, USER_PUB, MINT_PUB)],
            PAYER_PUB, rpc.get_latest_blockhash(), {PAYER_PUB: PAYER_SEED})
        return rpc.send_transaction(tx)
    step("create_ata", create_ata)

    def relay_mint():
        tx, sig, _pkg = coord.build_mint_transaction(
            state_minted, GH, LOCK_ID, VALIDATORS[:3], PAYER_SEED,
            rpc.get_latest_blockhash())
        sent = rpc.send_transaction(tx)
        coord.note_mint_relayed(LOCK_ID, sent)
        return sent
    step("relay_mint", relay_mint)
    step("token_balance_after_mint", lambda: rpc.token_accounts[ata]["amount"])

    def lock_record():
        pda, _ = sb.processed_lock_pda(PROGRAM_ID, LOCK_ID)
        info = rpc.get_account_info(pda)
        record = sb.decode_processed_lock(info["data"])
        return {"lock_id": record["lock_id"], "amount": record["amount"],
                "dest": sb.b58encode(record["dest"])}
    step("processed_lock", lock_record)
    step("replay_mint", relay_mint)

    burn_result = {}

    def relay_burn():
        tx, _sig = coord.build_burn_transaction(
            LOCK_ID, AMOUNT, OWNER["address"], USER_SEED,
            rpc.get_latest_blockhash())
        sent = rpc.send_transaction(tx)
        burn_result["sig"] = sent
        return sent
    step("relay_burn", relay_burn)
    step("token_balance_after_burn", lambda: rpc.token_accounts[ata]["amount"])

    def burn_record():
        pda, _ = sb.burn_record_pda(PROGRAM_ID, LOCK_ID)
        info = rpc.get_account_info(pda)
        return sb.decode_burn_record(info["data"])
    step("burn_record", burn_record)

    burn_sig = burn_result["sig"]
    weak = [coord.attest_release_message(w, GH, LOCK_ID, burn_sig)
            for w in VALIDATORS[:2]]
    step("verify_burn_subquorum", lambda: coord.verify_burn_package(
        rpc, GH, LOCK_ID, burn_sig, weak))
    good = [coord.attest_release_message(w, GH, LOCK_ID, burn_sig)
            for w in VALIDATORS[:3]]
    step("verify_burn_unknown_tx", lambda: coord.verify_burn_package(
        rpc, GH, LOCK_ID, sb.b58encode(b"\x05" * 64), good))
    step("verify_burn_ok", lambda: coord.verify_burn_package(
        rpc, GH, LOCK_ID, burn_sig, good))
    step("release_policy_not_burned", lambda: coord.build_release_policy(
        state_minted, GH, LOCK_ID, VALIDATORS[:3]))
    state_burned = state_dict(sb.GATEWAY_EVM_ADDRESS, LOCK_ID, "burned")
    step("release_policy", lambda: coord.build_release_policy(
        state_burned, GH, LOCK_ID, VALIDATORS[:3]))
    step("note_mint_unknown_lock", lambda: coord.note_mint_relayed("ff" * 32, "x"))
    return {"trace": trace,
            "state_minted": state_minted,
            "state_locked": state_locked,
            "state_burned": state_burned,
            "lock_id": LOCK_ID}


# ---------------------------------------------------------------------------
# NEAR intents + attestations
# ---------------------------------------------------------------------------

CONTRACT = "wfyx.testnet"


def near_members(wallets=VALIDATORS):
    return [{"algorithm": w["algorithm"], "public_key": w["public_key"],
             "bridge_public_key": w["public_key"]} for w in wallets]


def gen_near_intent():
    attesters = nb.NearAttesterSet(near_members())
    intent = nb.sign_intent(OWNER, GH, LOCK_ID, AMOUNT, "user.testnet", CONTRACT)
    tampered = json.loads(json.dumps(intent))
    tampered["amount"] = AMOUNT + 1
    wrong_cluster = json.loads(json.dumps(intent))
    wrong_cluster["cluster"] = "mainnet"
    bad_auth = json.loads(json.dumps(intent))
    del bad_auth["auth"]["signature"]
    return {
        "intent": intent,
        "verify_ok": rec(lambda: nb.verify_intent(intent)),
        "verify_tampered_amount": rec(lambda: nb.verify_intent(tampered)),
        "verify_wrong_cluster": rec(lambda: nb.verify_intent(wrong_cluster)),
        "verify_bad_auth": rec(lambda: nb.verify_intent(bad_auth)),
        "attesters_threshold": attesters.threshold,
        "attesters_bridge": attesters.bridge_pubkeys_hex(),
        "set_empty": rec(lambda: nb.NearAttesterSet([])),
        "set_dup": rec(lambda: nb.NearAttesterSet(near_members()[:1] * 2)),
        "set_bad_bridge_key": rec(lambda: nb.NearAttesterSet(
            [{"algorithm": DEMO, "public_key": VALIDATORS[0]["public_key"],
              "bridge_public_key": "zz"}])),
        "set_short_bridge_key": rec(lambda: nb.NearAttesterSet(
            [{"algorithm": DEMO, "public_key": VALIDATORS[0]["public_key"],
              "bridge_public_key": "abcd"}])),
        "from_state_no_bridge_keys_pq": rec(lambda: nb.NearAttesterSet.from_chain_state(
            {"registry": {"fort1x": {"algorithm": PQC, "public_key": "abcd"}}})),
        "expected_lock_id": rec(lambda: nb.NearBridgeCoordinator(
            CONTRACT, attesters).expected_lock_id(
                state_dict(nb.GATEWAY_EVM_ADDRESS, LOCK_ID, "minted"),
                OWNER["address"], 1)),
    }


def gen_near_attest():
    attesters = nb.NearAttesterSet(near_members())
    message = nb.mint_message(GH, LOCK_ID, AMOUNT, "user.testnet", CONTRACT)
    native = [nb.attest_native(w, message) for w in VALIDATORS[:3]]
    bridge = [nb.attest_bridge(bytes.fromhex(w["private_key"]), message)
              for w in VALIDATORS[:3]]
    return {
        "message_hex": message.hex(),
        "native_records": native,
        "bridge_records": bridge,
        "check_native3": rec(lambda: nb.check_native_attestations(attesters, message, native)),
        "check_native2": rec(lambda: nb.check_native_attestations(attesters, message, native[:2])),
        "check_native_dup": rec(lambda: nb.check_native_attestations(
            attesters, message, native + [native[0]])),
        "check_native_empty": rec(lambda: nb.check_native_attestations(attesters, message, [])),
        "check_bridge3": rec(lambda: nb.check_bridge_attestations(attesters, message, bridge)),
        "check_bridge2": rec(lambda: nb.check_bridge_attestations(attesters, message, bridge[:2])),
        "check_bridge_bad_sig": rec(lambda: nb.check_bridge_attestations(
            attesters, message,
            bridge[:2] + [{"public_key": bridge[2]["public_key"],
                           "signature": "00" * 64}])),
        "attest_bridge_short_seed": rec(lambda: nb.attest_bridge(b"\x01" * 16, message)),
    }


# ---------------------------------------------------------------------------
# NEAR RPC client
# ---------------------------------------------------------------------------

def gen_near_rpc_client():
    from fortress import near_bridge as module

    def make():
        return nb.NearRPC("https://rpc.testnet.near.org")

    call_result = list(json.dumps({"ok": 1}).encode())
    calls = [
        ("status_ok",
         lambda c: c.status(),
         [{"kind": "doc", "doc": {"jsonrpc": "2.0", "id": 1,
                                  "result": {"chain_id": "testnet",
                                             "latest_block_height": 42}}}]),
        ("view_account_unknown",
         lambda c: c.view_account("ghost.testnet"),
         [{"kind": "doc", "doc": {"jsonrpc": "2.0", "id": 1, "error": {
             "code": -32000, "message": "account ghost.testnet UNKNOWN_ACCOUNT"}}}]),
        ("view_account_ok",
         lambda c: c.view_account("user.testnet"),
         [{"kind": "doc", "doc": {"jsonrpc": "2.0", "id": 1, "result": {
             "amount": "1000", "block_height": 7}}}]),
        ("call_function_ok",
         lambda c: c.call_function(CONTRACT, "ft_balance_of",
                                   {"account_id": "user.testnet"}),
         [{"kind": "doc", "doc": {"jsonrpc": "2.0", "id": 1, "result": {
             "result": list(json.dumps("400").encode()), "logs": []}}}]),
        ("call_function_json",
         lambda c: c.call_function(CONTRACT, "get_info", {}),
         [{"kind": "doc", "doc": {"jsonrpc": "2.0", "id": 1, "result": {
             "result": call_result, "logs": []}}}]),
        ("broadcast_failure",
         lambda c: c.broadcast_tx_commit(b"\x01\x02\x03"),
         [{"kind": "doc", "doc": {"jsonrpc": "2.0", "id": 1, "result": {
             "status": {"Failure": {"ActionError": "boom"}}}}}]),
        ("tx_unknown",
         lambda c: c.tx_status("4hGHNp5GBcihPGE5ynE69Kmq3LNA8yBZqFQyLNzrXj",
                               "user.testnet"),
         [{"kind": "doc", "doc": {"jsonrpc": "2.0", "id": 1, "error": {
             "code": -32000, "message": "UNKNOWN_TRANSACTION"}}}]),
        ("bad_id",
         lambda c: c.status(),
         [{"kind": "doc", "doc": {"jsonrpc": "2.0", "id": 5, "result": {}}}]),
        ("oversize",
         lambda c: c.status(),
         [{"kind": "big", "size": 4_000_001}]),
        ("http_500",
         lambda c: c.status(),
         [{"kind": "http_error", "code": 500, "reason": "Internal Server Error"}]),
        ("redirect",
         lambda c: c.status(),
         [{"kind": "redirect", "error_type": nb.NearRPCError,
           "message": "NEAR RPC redirect denied"}]),
    ]
    cases = client_cases(module, nb.NearRPCError, make, calls)
    endpoint_cases = [
        {"endpoint": "http://rpc.testnet.near.org",
         "result": rec(lambda: nb.NearRPC("http://rpc.testnet.near.org"))},
        {"endpoint": "https://user@example.com",
         "result": rec(lambda: nb.NearRPC("https://user@example.com"))},
        {"endpoint": "http://localhost:3030",
         "result": rec(lambda: nb.NearRPC("http://localhost:3030"))},
    ]
    for case in endpoint_cases:
        if "ok" in case["result"]:
            case["result"] = {"ok": "constructed"}
    return {"cases": cases, "endpoints": endpoint_cases}


# ---------------------------------------------------------------------------
# NEAR coordinator + mock scenario (trace)
# ---------------------------------------------------------------------------

def _triple(account, seed_byte):
    seed = bytes([seed_byte]) * 32
    pub = Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes_raw()
    return account, pub, seed


CREATOR = _triple("creator.testnet", 0x11)
USER_N = _triple("user.testnet", 0x22)
CONTRACT_KEY = _triple(CONTRACT, 0x33)
OTHER_N = _triple("other.testnet", 0x44)


def gen_near_scenario():
    trace = []

    def step(name, fn):
        trace.append({"step": name, **rec(fn)})

    attesters = nb.NearAttesterSet.from_chain_state(
        state_dict(nb.GATEWAY_EVM_ADDRESS, LOCK_ID, "minted"))
    coord = nb.NearBridgeCoordinator(CONTRACT, attesters)
    rpc = nb.MockNearRPC()
    rpc.add_account(CREATOR[0], CREATOR[1], 100 * nb.YOCTO_PER_NEAR)
    rpc.add_account(USER_N[0], USER_N[1], 10 * nb.YOCTO_PER_NEAR)
    rpc.add_account(OTHER_N[0], OTHER_N[1], 10 * nb.YOCTO_PER_NEAR)

    def send(signer, receiver, actions):
        account, pub, seed = signer
        nonce = rpc.view_access_key_nonce(account, pub) + 1
        signed, tx_hash = nb.sign_transaction(seed, account, nonce, receiver,
                                              rpc.latest_block_hash(), actions)
        rpc.broadcast_tx_commit(signed)
        return tx_hash

    step("deploy_create", lambda: send(CREATOR, CONTRACT, [
        ("create_account",),
        ("transfer", 5 * nb.YOCTO_PER_NEAR),
        ("add_key", CONTRACT_KEY[1], nb.full_access_key_borsh(0)),
    ]))
    step("deploy_contract", lambda: send(CONTRACT_KEY, CONTRACT, [
        ("deploy_contract", b"\x00asm\x01\x00\x00\x00"),
        nb.function_call_action("new", {
            "owner_id": CREATOR[0],
            "attesters": attesters.bridge_pubkeys_hex(),
            "threshold": attesters.threshold}, nb.DEFAULT_GAS, 0),
    ]))
    step("get_threshold", lambda: rpc.call_function(CONTRACT, "get_threshold", {}))
    step("get_attesters", lambda: rpc.call_function(CONTRACT, "get_attesters", {}))
    step("storage_deposit", lambda: send(CREATOR, CONTRACT, [
        nb.function_call_action("storage_deposit", {"account_id": USER_N[0]},
                                nb.DEFAULT_GAS, nb.MIN_STORAGE_DEPOSIT)]))
    step("balance_before", lambda: rpc.call_function(
        CONTRACT, "ft_balance_of", {"account_id": USER_N[0]}))

    intent = nb.sign_intent(OWNER, GH, LOCK_ID, AMOUNT, USER_N[0], CONTRACT)
    step("register_intent", lambda: coord.register_intent(intent))
    state_minted = state_dict(nb.GATEWAY_EVM_ADDRESS, LOCK_ID, "minted")
    state_locked = state_dict(nb.GATEWAY_EVM_ADDRESS, LOCK_ID, "locked")
    credentials = [{"wallet": w, "bridge_seed": bytes.fromhex(w["private_key"])}
                   for w in VALIDATORS[:3]]
    step("mint_package_locked", lambda: coord.build_mint_package(
        state_locked, GH, LOCK_ID, credentials))
    step("mint_package_subquorum", lambda: coord.build_mint_package(
        state_minted, GH, LOCK_ID, credentials[:2]))
    package_holder = {}

    def build_package():
        package = coord.build_mint_package(state_minted, GH, LOCK_ID, credentials)
        package_holder["package"] = package
        return package
    step("mint_package", build_package)
    step("mint_call_args", lambda: coord.mint_call_args(package_holder["package"]))

    def relay_mint():
        nonce = rpc.view_access_key_nonce(CREATOR[0], CREATOR[1]) + 1
        signed, tx_hash = coord.build_mint_transaction(
            CREATOR[0], CREATOR[2], nonce, rpc.latest_block_hash(),
            package_holder["package"])
        rpc.broadcast_tx_commit(signed)
        return tx_hash
    step("relay_mint", relay_mint)
    step("balance_after_mint", lambda: rpc.call_function(
        CONTRACT, "ft_balance_of", {"account_id": USER_N[0]}))
    step("replay_mint", relay_mint)

    burn_holder = {}

    def relay_burn():
        nonce = rpc.view_access_key_nonce(USER_N[0], USER_N[1]) + 1
        signed, tx_hash = coord.build_burn_transaction(
            USER_N[0], USER_N[2], nonce, rpc.latest_block_hash(), LOCK_ID,
            AMOUNT, OWNER["address"])
        rpc.broadcast_tx_commit(signed)
        burn_holder["hash"] = tx_hash
        return tx_hash
    step("relay_burn", relay_burn)
    step("balance_after_burn", lambda: rpc.call_function(
        CONTRACT, "ft_balance_of", {"account_id": USER_N[0]}))
    step("burn_record", lambda: rpc.call_function(
        CONTRACT, "get_burn_record", {"lock_id": LOCK_ID}))

    burn_hash = burn_holder["hash"]
    weak = [coord.attest_release_message(w, GH, LOCK_ID, burn_hash)
            for w in VALIDATORS[:2]]
    step("verify_burn_subquorum", lambda: coord.verify_burn_package(
        rpc, GH, LOCK_ID, burn_hash, weak))
    good = [coord.attest_release_message(w, GH, LOCK_ID, burn_hash)
            for w in VALIDATORS[:3]]
    step("verify_burn_unknown_tx", lambda: coord.verify_burn_package(
        rpc, GH, LOCK_ID, nb.b58encode(b"\x07" * 32), good))
    step("verify_burn_ok", lambda: coord.verify_burn_package(
        rpc, GH, LOCK_ID, burn_hash, good))
    step("release_policy_not_ready", lambda: coord.build_release_policy(
        state_minted, GH, LOCK_ID, VALIDATORS[:3]))
    state_burned = state_dict(nb.GATEWAY_EVM_ADDRESS, LOCK_ID, "burned")
    step("release_policy", lambda: coord.build_release_policy(
        state_burned, GH, LOCK_ID, VALIDATORS[:3]))
    step("mock_unknown_method", lambda: rpc.rpc("experimental_tx_status", []))
    step("mock_bad_nonce", lambda: nb.sign_transaction(
        CREATOR[2], CREATOR[0], 99, CONTRACT, rpc.latest_block_hash(),
        [nb.function_call_action("get_threshold", {}, nb.DEFAULT_GAS, 0)])
        and rpc.broadcast_tx_commit(nb.sign_transaction(
            CREATOR[2], CREATOR[0], 99, CONTRACT, rpc.latest_block_hash(),
            [("transfer", 1)])[0]))
    return {"trace": trace, "state_minted": state_minted,
            "state_locked": state_locked, "state_burned": state_burned,
            "lock_id": LOCK_ID}


# ---------------------------------------------------------------------------
# External bridge watch
# ---------------------------------------------------------------------------

WATCH_TX = "0x" + "ab" * 32
WATCH_CONTRACT = "0x" + "12" * 20
WATCH_TOPIC0 = "0x" + "34" * 32


def _watch_docs(head_hash="0x" + "cd" * 32, chain_result="0x1"):
    log_entry = {"logIndex": "0x0", "address": WATCH_CONTRACT,
                 "topics": [WATCH_TOPIC0, "0x" + "00" * 32],
                 "data": "0x1234", "removed": False,
                 "transactionHash": WATCH_TX,
                 "blockHash": "0x" + "ef" * 32}
    return {
        "chain_id_result": chain_result,
        "head": {"hash": head_hash, "number": "0x20"},
        "block": {"hash": "0x" + "ef" * 32, "number": "0x10"},
        "receipt": {"status": "0x1", "blockNumber": "0x10",
                    "blockHash": "0x" + "ef" * 32,
                    "transactionHash": WATCH_TX, "logs": [log_entry]},
    }


class WatchResponse:
    def __init__(self, doc):
        self.status = 200
        self._body = json.dumps(doc).encode()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def read(self, n=-1):
        return self._body if n is None or n < 0 else self._body[:n]


class WatchOpener:
    def __init__(self, docs_by_url):
        self._docs = docs_by_url

    def open(self, req, timeout=None):
        payload = json.loads(req.data.decode())
        docs = self._docs[req.full_url]
        method = payload["method"]
        if method == "eth_chainId":
            result = docs["chain_id_result"]
        elif method == "eth_getBlockByNumber":
            result = docs["head"] if payload["params"][0] == "finalized" else docs["block"]
        elif method == "eth_getTransactionReceipt":
            result = docs["receipt"]
        else:  # pragma: no cover
            raise AssertionError(method)
        return WatchResponse({"jsonrpc": "2.0", "id": 1, "result": result})


def gen_watch():
    import tempfile
    url_a = "https://rpc-a.example"
    url_b = "https://rpc-b.example"
    variants = {
        "ok": {"a": _watch_docs(), "b": _watch_docs()},
        "disagree": {"a": _watch_docs(), "b": _watch_docs(head_hash="0x" + "99" * 32)},
        "wrong_chain": {"a": _watch_docs(), "b": _watch_docs(chain_result="0x2")},
    }
    results = {}
    original = ebw.build_opener
    try:
        for name, variant in variants.items():
            docs = {url_a: variant["a"], url_b: variant["b"]}
            opener = WatchOpener(docs)
            ebw.build_opener = lambda *a, **k: opener  # noqa: ARG005
            observer = ebw.EthereumObserver(url_a, url_b, 1, WATCH_CONTRACT, WATCH_TOPIC0)
            results[name] = rec(lambda: observer.observe(WATCH_TX, 0))
    finally:
        ebw.build_opener = original
    obs = results["ok"]["ok"]
    tmp = Path(tempfile.mkdtemp())
    store = ebw.ObservationStore(tmp / "obs.sqlite3")
    first = store.record(obs)
    second = store.record(obs)
    authorizing = dict(obs)
    authorizing["mint_authorized"] = True
    authorizing_error = rec(lambda: store.record(authorizing))
    import sqlite3
    with sqlite3.connect(tmp / "obs.sqlite3") as db:
        rows = db.execute(
            "SELECT chain_id, tx_hash, log_index, body FROM observations").fetchall()
    bad_endpoint = rec(lambda: ebw.EthereumObserver(
        "http://rpc-a.example", url_b, 1, WATCH_CONTRACT, WATCH_TOPIC0))
    same_host = rec(lambda: ebw.EthereumObserver(
        url_a, "https://rpc-a.example/other", 1, WATCH_CONTRACT, WATCH_TOPIC0))
    return {"variants": variants, "results": results,
            "record_first": first, "record_second": second,
            "record_authorizing": authorizing_error,
            "rows": [list(r) for r in rows],
            "bad_endpoint": bad_endpoint, "same_host": same_host,
            "tx": WATCH_TX, "contract": WATCH_CONTRACT, "topic0": WATCH_TOPIC0,
            "url_a": url_a, "url_b": url_b}


# ---------------------------------------------------------------------------
# Interop / SVM lab / receipt lab / commitments
# ---------------------------------------------------------------------------

def gen_interop():
    cases = []
    probes = [
        ("ethereum", "0x" + "ab" * 20),
        ("ethereum", "0x" + "AB" * 20),
        ("ethereum", "0x123"),
        ("ethereum_evm", "0x" + "cd" * 20),
        ("near", "user.testnet"),
        ("near", "a" * 64),
        ("near", "User.testnet"),
        ("near", ".user.testnet"),
        ("near", "user..testnet"),
        ("near", "x"),
        ("solana", sb.b58encode(bytes([0x07]) * 32)),
        ("solana", "11111111111111111111111111111111"),
        ("solana", "0" * 40),
        ("bitcoin", "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"),
        ("bitcoin", "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy"),
        ("bitcoin", "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb"),
        ("bitcoin", "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"),
        ("litecoin", "0x" + "ab" * 20),
    ]
    for chain, addr in probes:
        cases.append({"chain": chain, "address": addr,
                      "valid": iop.validate_external_address(chain, addr)})
    block = "ab" * 32
    return {
        "cases": cases,
        "watch_ok": rec(lambda: iop.watch_request(
            "ethereum", "0x" + "ab" * 20, external_block_id=block,
            min_finality=12, local_nonce=7)),
        "watch_bad_block": rec(lambda: iop.watch_request(
            "ethereum", "0x" + "ab" * 20, external_block_id="AB" * 32,
            min_finality=12, local_nonce=7)),
        "watch_bad_finality": rec(lambda: iop.watch_request(
            "ethereum", "0x" + "ab" * 20, external_block_id=block,
            min_finality=0, local_nonce=7)),
        "watch_bad_nonce": rec(lambda: iop.watch_request(
            "ethereum", "0x" + "ab" * 20, external_block_id=block,
            min_finality=12, local_nonce=-1)),
        "watch_bad_chain": rec(lambda: iop.watch_request(
            "litecoin", "0x" + "ab" * 20, external_block_id=block,
            min_finality=12, local_nonce=7)),
        "submit": rec(lambda: iop.submit_external_tx("ethereum", {})),
    }


def gen_svm_lab():
    sender_seed = bytes([0x51]) * 32
    recipient_seed = bytes([0x52]) * 32
    sender_key = Ed25519PrivateKey.from_private_bytes(sender_seed)
    recipient_key = Ed25519PrivateKey.from_private_bytes(recipient_seed)
    sender = svm.b58encode(sender_key.public_key().public_bytes_raw())
    recipient = svm.b58encode(recipient_key.public_key().public_bytes_raw())
    trace = []

    def step(name, fn):
        trace.append({"step": name, **rec(fn)})

    lab = svm.SVMTransferLab({sender: 1_000_000, recipient: 500})
    msg = svm.transfer_message(sender, recipient, 250_000, 0)
    sig = sender_key.sign(msg)
    step("submit_ok", lambda: vars(lab.submit(
        sender, recipient, 250_000, 0, sig,
        writable_accounts=(sender, recipient))))
    step("snapshot", lambda: lab.snapshot())
    step("replay", lambda: lab.submit(sender, recipient, 250_000, 0, sig,
                                      writable_accounts=(sender, recipient)))
    msg2 = svm.transfer_message(sender, recipient, 900_000, 1)
    step("insufficient", lambda: lab.submit(
        sender, recipient, 900_000, 1, sender_key.sign(msg2),
        writable_accounts=(sender, recipient)))
    step("not_writable", lambda: lab.submit(
        sender, recipient, 1, 1, sender_key.sign(
            svm.transfer_message(sender, recipient, 1, 1)),
        writable_accounts=None))
    step("bad_signature", lambda: lab.submit(
        sender, recipient, 1, 1, recipient_key.sign(
            svm.transfer_message(sender, recipient, 1, 1)),
        writable_accounts=(sender, recipient)))
    step("self_transfer", lambda: svm.transfer_message(sender, sender, 1, 0))
    step("system_fixture", lambda: svm.SVMTransferLab({svm.SYSTEM_PROGRAM: 5}))
    step("bad_key_fixture", lambda: svm.SVMTransferLab({"0bad": 5}))
    step("message", lambda: svm.transfer_message(sender, recipient, 250_000, 0))
    return {"trace": trace, "sender": sender, "recipient": recipient}


def gen_receipt_lab():
    chain, _faucet, _validators, _owner = (None, None, None, None)
    faucet = FAUCET
    validators = VALIDATORS
    publics = [{"algorithm": w["algorithm"], "public_key": w["public_key"]}
               for w in validators]
    chain = make_genesis(faucet["address"], publics, supply=500_000_000,
                         native_symbol="FYX")
    chain["origin"] = {"initial_address": faucet["address"],
                       "supply": 500_000_000}
    owner = OWNER
    local_finalize(chain, [create_signed_tx(faucet, owner["address"], 10_000, 1)],
                   validators)
    local_finalize(chain, [create_signed_tx(faucet, owner["address"], 5, 2),
                           create_signed_tx(owner, faucet["address"], 7, 1)],
                   validators)
    receipt = rlab.proof_for(chain, 2, 1, destination="near-testnet")
    spent = set()
    unique = rlab.verify_receipt(chain, receipt, spent)
    tampered = json.loads(json.dumps(receipt))
    tampered["scope"] = "MINT"
    bad_block = json.loads(json.dumps(receipt))
    bad_block["block_hash"] = "00" * 32
    items = [{"a": 1}, {"b": "x"}, {"c": [1, 2]}]
    proof = com.inclusion_proof(items, 1)
    root = com.merkle_root(items)
    return {
        "chain": chain,
        "verify_chain": verify_chain(chain),
        "receipt": receipt,
        "unique_id": unique,
        "replay": rec(lambda: rlab.verify_receipt(chain, receipt, spent)),
        "bad_scope": rec(lambda: rlab.verify_receipt(chain, tampered, set())),
        "bad_block": rec(lambda: rlab.verify_receipt(chain, bad_block, set())),
        "bad_destination": rec(lambda: rlab.proof_for(
            chain, 2, 1, destination="")),
        "merkle_empty": com.merkle_root([]),
        "merkle_root": root,
        "merkle_proof": proof,
        "merkle_verify_ok": com.verify_inclusion(items[1], proof, root),
        "merkle_verify_wrong_root": com.verify_inclusion(
            items[1], proof, com.merkle_root([{"z": 9}])),
        "merkle_verify_wrong_item": com.verify_inclusion(items[0], proof, root),
    }


def main():
    fixture = {
        "wallet": gen_wallet(),
        "sol_intent": gen_sol_intent(),
        "sol_attest": gen_sol_attest(),
        "sol_rpc_client": gen_sol_rpc_client(),
        "sol_scenario": gen_sol_scenario(),
        "near_intent": gen_near_intent(),
        "near_attest": gen_near_attest(),
        "near_rpc_client": gen_near_rpc_client(),
        "near_scenario": gen_near_scenario(),
        "watch": gen_watch(),
        "interop": gen_interop(),
        "svm_lab": gen_svm_lab(),
        "receipt_lab": gen_receipt_lab(),
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(fixture, indent=1) + "\n")
    print(f"wrote {OUT} ({OUT.stat().st_size} bytes)")


if __name__ == "__main__":
    main()
