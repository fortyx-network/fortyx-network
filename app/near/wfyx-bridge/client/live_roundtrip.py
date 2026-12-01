#!/usr/bin/env python3
"""Round trip for the wFYX NEAR bridge prototype.

Drives the full cycle and asserts balances at each step:

  FORTYX lock+internal mint -> NEAR wFYX mint -> NEAR burn ->
  FORTYX internal burn+release.

Clusters:
  --cluster mock     in-process MockNearRPC (offline; always available)
  --cluster testnet  real NEAR testnet RPC.  Requires pre-funded keys in
                     --keys-dir (creator.json, user.json) and deploys
                     the contract if needed.  NEAR testnet funding is a
                     web-faucet flow, so on an unfunded creator this
                     script stops and reports exactly that.

Testnet/test assets only.  Key files are NEAR CLI JSON, kept outside the
shipped tree.  Usage:

  python3 live_roundtrip.py --cluster mock \
      --keys-dir ~/workspace/fortyx/work/near-bridge-lab/keys --amount 400
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from fortress import near_bridge as nb
from fortress.bridge import attest, lock_id_for
from fortress.core import create_signed_tx, local_finalize, make_genesis, verify_chain
from fortress.crypto import new_wallet
from deploy_contract import deploy
from relayer import (TESTNET_RPC, ensure_storage_registration, load_near_key,
                     relay_burn, relay_mint, relay_release_steps, save_near_key)

WASM_DEFAULT = (Path(__file__).resolve().parents[1] / "contract" / "target"
                / "wasm32-unknown-unknown" / "release" / "wfyx_bridge_near.wasm")


def wfyx_balance(rpc: nb.NearRPC, contract: str, account_id: str) -> int:
    return int(rpc.call_function(contract, "ft_balance_of",
                                 {"account_id": account_id}))


def main(argv=None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--cluster", choices=["mock", "testnet"], default="mock")
    parser.add_argument("--rpc-url", default=None)
    parser.add_argument("--keys-dir", required=True)
    parser.add_argument("--contract-account", default=None,
                        help="default: wfyx.testnet (mock) or "
                             "wfyx.<creator>.testnet (testnet)")
    parser.add_argument("--wasm", default=str(WASM_DEFAULT))
    parser.add_argument("--amount", type=int, default=400)
    args = parser.parse_args(argv)

    keys = Path(args.keys_dir)
    keys.mkdir(parents=True, exist_ok=True)
    report: dict = {"cluster": args.cluster, "steps": []}

    def step(name, **fields):
        report["steps"].append({"step": name, **fields})
        print(f"[{name}] {fields}", flush=True)

    # ---- NEAR accounts -------------------------------------------------
    if args.cluster == "mock":
        rpc: nb.NearRPC = nb.MockNearRPC()  # type: ignore[assignment]
        creator_seed, user_seed, contract_seed = (b"\x11" * 32, b"\x22" * 32,
                                                  b"\x33" * 32)
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PrivateKey)

        def triple(account_id, seed):
            pub = Ed25519PrivateKey.from_private_bytes(seed) \
                .public_key().public_bytes_raw()
            return account_id, pub, seed

        creator = triple("creator.testnet", creator_seed)
        user = triple("user.testnet", user_seed)
        contract_id = args.contract_account or "wfyx.testnet"
        contract = triple(contract_id, contract_seed)
        rpc.add_account(creator[0], creator[1], 100 * nb.YOCTO_PER_NEAR)
        rpc.add_account(user[0], user[1], 10 * nb.YOCTO_PER_NEAR)
        step("mock-accounts", creator=creator[0], user=user[0],
             contract=contract_id)
    else:
        rpc = nb.NearRPC(args.rpc_url or TESTNET_RPC)
        status = rpc.status()
        step("rpc-status", chain_id=status.get("chain_id"))
        if status.get("chain_id") != "testnet":
            raise SystemExit("RPC is not NEAR testnet; refusing to continue")
        creator = load_near_key(keys / "creator.json")
        user = load_near_key(keys / "user.json")
        contract_id = args.contract_account or f"wfyx.{creator[0]}"
        key_path = keys / "contract.json"
        if key_path.exists():
            contract = load_near_key(key_path)
        else:
            contract = save_near_key(key_path, contract_id, os.urandom(32))
        account = rpc.view_account(creator[0])
        if account is None or int(account["amount"]) < 6 * nb.YOCTO_PER_NEAR:
            raise SystemExit(
                "creator account is missing or underfunded on testnet "
                f"({creator[0]}); fund it via the testnet web faucet and retry "
                "-- no programmatic faucet route is available to this script")

    # ---- FORTYX chain (in-process devnet, Ed25519 validators) ----------
    faucet = new_wallet()
    validators = [new_wallet() for _ in range(4)]
    publics = [{"algorithm": w["algorithm"], "public_key": w["public_key"]}
               for w in validators]
    chain = make_genesis(faucet["address"], publics, supply=500_000_000,
                         native_symbol="FYX")
    chain["origin"] = {"initial_address": faucet["address"],
                       "supply": 500_000_000}
    owner = new_wallet()
    local_finalize(chain, [create_signed_tx(faucet, owner["address"], 10_000, 1)],
                   validators)
    gh = chain["genesis"]["hash"]
    attesters = nb.NearAttesterSet.from_chain_state(chain["state"])
    coordinator = nb.NearBridgeCoordinator(contract_id, attesters)
    credentials = [{"wallet": w, "bridge_seed": bytes.fromhex(w["private_key"])}
                   for w in validators[:3]]
    amount = args.amount
    lock_id = lock_id_for(gh, owner["address"], 1)

    # ---- deploy (testnet) or create+init (mock) -------------------------
    if rpc.view_account(contract_id) is None:
        wasm = Path(args.wasm).read_bytes()
        result = deploy(rpc, creator, contract, wasm, creator[0],
                        attesters.bridge_pubkeys_hex(), attesters.threshold,
                        5 * nb.YOCTO_PER_NEAR, {}, lambda **kw: None)
        step("deploy", **result)
    else:
        step("deploy", contract=contract_id, note="already initialised")

    if ensure_storage_registration(rpc, contract_id, creator, user[0]):
        step("storage-registered", account=user[0])

    # ---- outbound --------------------------------------------------------
    intent = nb.sign_intent(owner, gh, lock_id, amount, user[0], contract_id)
    coordinator.register_intent(intent)
    local_finalize(chain, [create_signed_tx(
        owner, owner["address"], amount, 1, kind="bridge_lock",
        policy={"dest_evm": nb.GATEWAY_EVM_ADDRESS})], validators)
    lock = chain["state"]["bridge_locks"][lock_id]
    local_finalize(chain, [create_signed_tx(
        faucet, faucet["address"], amount, 2, kind="bridge_mint",
        policy={"lock_id": lock_id,
                "attestations": [attest(w, gh, "mint", lock) for w in validators[:3]]})],
        validators)
    step("fortyx-locked", lock_id=lock_id, escrow=chain["state"]["bridge_escrow"])

    mint_tx = relay_mint(rpc, coordinator, chain["state"], gh, lock_id,
                         credentials, creator)
    step("near-minted", tx=mint_tx, wfyx_balance=wfyx_balance(rpc, contract_id,
                                                              user[0]))
    assert wfyx_balance(rpc, contract_id, user[0]) == amount

    # ---- inbound ---------------------------------------------------------
    burn_tx = relay_burn(rpc, coordinator, lock_id, amount, owner["address"], user)
    step("near-burned", tx=burn_tx, wfyx_balance=wfyx_balance(rpc, contract_id,
                                                              user[0]))
    assert wfyx_balance(rpc, contract_id, user[0]) == 0

    records = [coordinator.attest_release_message(w, gh, lock_id, burn_tx)
               for w in validators[:3]]
    package = coordinator.verify_burn_package(rpc, gh, lock_id, burn_tx, records)
    step("burn-package-verified", lock_id=package["lock_id"],
         amount=package["amount"], burner=package["burner"])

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
