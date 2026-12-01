#!/usr/bin/env python3
"""Live-cluster round trip for the wFYX bridge prototype.

Drives the full cycle against a REAL Solana cluster (local test validator
or devnet) with the program already deployed:

  FORTYX lock+internal mint -> Solana wFYX mint -> Solana burn ->
  FORTYX internal burn+release, asserting balances at each step via RPC.

Devnet/test assets only.  Keypairs are Solana CLI JSON files kept outside
the shipped tree.  Usage:

  python3 live_roundtrip.py --cluster local \
      --keys-dir ~/workspace/fortyx/work/solana-bridge-lab/keys \
      --amount 400
"""
from __future__ import annotations

import argparse
import json
import struct
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))

from fortress import solana_bridge as sb
from fortress.core import create_signed_tx, local_finalize, make_genesis, verify_chain
from fortress.crypto import new_wallet
from fortress.bridge import attest, lock_id_for

sys.path.insert(0, str(Path(__file__).resolve().parent))
from relayer import load_keypair, relay_burn, relay_mint, relay_release_steps, setup_bridge


def token_amount(rpc: sb.SolanaRPC, ata: bytes) -> int:
    info = rpc.get_account_info(ata)
    if info is None:
        return 0
    data = info["data"]
    if len(data) != sb.TOKEN_ACCOUNT_SIZE:
        raise RuntimeError("unexpected token account size")
    return struct.unpack("<Q", data[64:72])[0]


def wait_status(rpc: sb.SolanaRPC, signature: str, timeout: float = 60.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        status = rpc.get_signature_status(signature)
        if status is not None:
            if status.get("err") is not None:
                raise RuntimeError(f"transaction failed: {status['err']}")
            if status.get("confirmationStatus") in ("confirmed", "finalized"):
                return
        time.sleep(1.0)
    raise RuntimeError("timed out waiting for transaction confirmation")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--cluster", choices=["local", "devnet"], default="local")
    parser.add_argument("--rpc-url", default=None)
    parser.add_argument("--keys-dir", required=True)
    parser.add_argument("--program-id", default="D2jASDJWy22rbddpv7TyhbCwP8oEU2VAanwxorK2YJPD")
    parser.add_argument("--amount", type=int, default=400)
    parser.add_argument("--airdrop-sol", type=float, default=2.0)
    args = parser.parse_args(argv)

    keys = Path(args.keys_dir)
    program_id = sb.b58decode_pubkey(args.program_id)
    url = args.rpc_url or ("https://api.devnet.solana.com" if args.cluster == "devnet"
                           else "http://127.0.0.1:8899")
    rpc = sb.SolanaRPC(url)
    payer = load_keypair(keys / "payer.json")
    user = load_keypair(keys / "user.json")
    mint = load_keypair(keys / "mint.json")
    report: dict = {"cluster": args.cluster, "rpc": url,
                    "program": args.program_id, "steps": []}

    def step(name, **fields):
        report["steps"].append({"step": name, **fields})
        print(f"[{name}] {fields}", flush=True)

    # Fund the payer (devnet airdrop may be rate-limited; local is instant).
    balance = rpc.get_balance(payer[0])
    if balance < 500_000_000:
        for attempt in range(4):
            try:
                sig = rpc.request_airdrop(payer[0], int(args.airdrop_sol * 1e9))
                wait_status(rpc, sig)
                break
            except Exception as exc:  # noqa: BLE001 - report and retry
                step("airdrop-retry", attempt=attempt, error=str(exc)[:200])
                time.sleep(5)
        balance = rpc.get_balance(payer[0])
    step("funded", payer=sb.b58encode(payer[0]), lamports=balance)
    if rpc.get_balance(user[0]) < 100_000_000:
        try:
            wait_status(rpc, rpc.request_airdrop(user[0], 500_000_000))
        except Exception as exc:  # noqa: BLE001
            step("user-airdrop-failed", error=str(exc)[:200])

    # FORTYX chain (in-process devnet, Ed25519 validators = attester set).
    faucet = new_wallet()
    validators = [new_wallet() for _ in range(4)]
    publics = [{"algorithm": w["algorithm"], "public_key": w["public_key"]} for w in validators]
    chain = make_genesis(faucet["address"], publics, supply=500_000_000, native_symbol="FYX")
    chain["origin"] = {"initial_address": faucet["address"], "supply": 500_000_000}
    owner = new_wallet()
    local_finalize(chain, [create_signed_tx(faucet, owner["address"], 10_000, 1)], validators)
    gh = chain["genesis"]["hash"]
    attesters = sb.AttesterSet.from_chain_state(chain["state"])
    coordinator = sb.SolanaBridgeCoordinator(program_id, attesters, mint[0])
    amount = args.amount
    lock_id = lock_id_for(gh, owner["address"], 1)

    config, _ = sb.config_pda(program_id)
    if rpc.get_account_info(config) is None:
        result = setup_bridge(rpc, program_id, payer, mint, attesters)
        wait_status(rpc, result["signature"])
        step("setup", **result)
    else:
        step("setup", config=sb.b58encode(config), note="already initialised")

    intent = sb.sign_intent(owner, gh, lock_id, amount,
                            sb.b58encode(user[0]), sb.b58encode(mint[0]))
    coordinator.register_intent(intent)

    local_finalize(chain, [create_signed_tx(
        owner, owner["address"], amount, 1, kind="bridge_lock",
        policy={"dest_evm": sb.GATEWAY_EVM_ADDRESS})], validators)
    lock = chain["state"]["bridge_locks"][lock_id]
    local_finalize(chain, [create_signed_tx(
        faucet, faucet["address"], amount, 2, kind="bridge_mint",
        policy={"lock_id": lock_id,
                "attestations": [attest(w, gh, "mint", lock) for w in validators[:3]]})],
        validators)
    step("fortyx-locked", lock_id=lock_id,
         escrow=chain["state"]["bridge_escrow"])

    mint_sig = relay_mint(rpc, coordinator, chain["state"], gh, lock_id,
                          validators[:3], payer)
    wait_status(rpc, mint_sig)
    ata = sb.associated_token_address(user[0], mint[0])
    step("solana-minted", signature=mint_sig, ata=sb.b58encode(ata),
         wfyx_balance=token_amount(rpc, ata))
    assert token_amount(rpc, ata) == amount

    burn_sig = relay_burn(rpc, coordinator, lock_id, amount, owner["address"], user[1])
    wait_status(rpc, burn_sig)
    step("solana-burned", signature=burn_sig, wfyx_balance=token_amount(rpc, ata))
    assert token_amount(rpc, ata) == 0

    records = [coordinator.attest_release_message(w, gh, lock_id, burn_sig)
               for w in validators[:3]]
    package = coordinator.verify_burn_package(rpc, gh, lock_id, burn_sig, records)
    step("burn-package-verified", **package)

    relay_release_steps(chain, coordinator, gh, lock_id, amount, faucet,
                        validators, owner, owner_nonce=2, relayer_nonce=3)
    state = chain["state"]
    step("fortyx-released", status=state["bridge_locks"][lock_id]["status"],
         escrow=state["bridge_escrow"],
         owner_balance=state["balances"][owner["address"]])
    assert state["bridge_locks"][lock_id]["status"] == "released"
    assert state["bridge_escrow"] == 0
    assert state["balances"][owner["address"]] == 10_000 - 2  # two MIN_FEEs
    assert verify_chain(chain) is True
    report["result"] = "ROUND TRIP OK"
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
