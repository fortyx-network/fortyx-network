#!/usr/bin/env python3
"""Deploy + initialise the wFYX bridge contract on NEAR testnet.

Two transactions, mirroring how NEAR account creation actually works:

  tx1 (signed by the creator/funder): CreateAccount + Transfer(funding)
      + AddKey(contract account's own full-access key) -- all addressed
      to the new contract account.
  tx2 (signed by the contract account itself): DeployContract(wasm)
      + FunctionCall("new", {owner_id, attesters, threshold}).

Progress is recorded in a state file so an interrupted deploy resumes
(tx1 is skipped when the account already exists, tx2 when the contract
already answers get_owner).  Testnet only.  The creator must already be
funded -- NEAR testnet funding is a web-faucet flow (create the creator
account in a testnet wallet first); there is no programmatic faucet
this script can call, and it will say so plainly if the balance is
short.

Usage:
  python3 deploy_contract.py --keys-dir <lab keys dir> \
      --creator creator.json --contract-account wfyx.<creator>.testnet \
      --wasm ../contract/target/wasm32-unknown-unknown/release/wfyx_bridge_near.wasm \
      --attesters <hex,hex,...> --threshold 3 --state deploy-state.json
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from fortress.near_bridge import (
    DEFAULT_GAS, NearRPC, YOCTO_PER_NEAR, full_access_key_borsh,
    function_call_action)
from relayer import TESTNET_RPC, load_near_key, save_near_key, send_actions

DEFAULT_FUNDING_NEAR = 5  # covers ~150 KB of code storage + state + gas float


def deploy(rpc: NearRPC, creator: tuple[str, bytes, bytes],
           contract: tuple[str, bytes, bytes], wasm: bytes,
           owner_id: str, attesters_hex: list[str], threshold: int,
           funding_yocto: int, state: dict, save) -> dict:
    contract_id, contract_pub, _contract_seed = contract
    existing = rpc.view_account(contract_id)
    if existing is None:
        actions = [("create_account",),
                   ("transfer", funding_yocto),
                   ("add_key", contract_pub, full_access_key_borsh(0))]
        tx_hash = send_actions(rpc, creator, contract_id, actions)
        save(created_tx=tx_hash)
        print(f"created {contract_id}: {tx_hash}", flush=True)
    else:
        print(f"{contract_id} already exists", flush=True)
    try:
        owner = rpc.call_function(contract_id, "get_owner", {})
    except Exception:
        owner = None
    if owner is None:
        init_args = {"owner_id": owner_id, "attesters": attesters_hex,
                     "threshold": threshold}
        actions = [("deploy_contract", wasm),
                   function_call_action("new", init_args, DEFAULT_GAS, 0)]
        tx_hash = send_actions(rpc, contract, contract_id, actions)
        save(deployed_tx=tx_hash, wasm_sha256=hashlib.sha256(wasm).hexdigest())
        print(f"deployed + initialised {contract_id}: {tx_hash}", flush=True)
    else:
        print(f"contract already initialised, owner={owner}", flush=True)
    return {"contract": contract_id,
            "owner": rpc.call_function(contract_id, "get_owner", {}),
            "attesters": rpc.call_function(contract_id, "get_attesters", {}),
            "threshold": rpc.call_function(contract_id, "get_threshold", {})}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--rpc-url", default=TESTNET_RPC)
    parser.add_argument("--keys-dir", required=True)
    parser.add_argument("--creator", default="creator.json")
    parser.add_argument("--contract-key", default="contract.json")
    parser.add_argument("--contract-account", required=True)
    parser.add_argument("--wasm", required=True)
    parser.add_argument("--owner", default=None,
                        help="contract owner account (default: the creator)")
    parser.add_argument("--attesters", required=True,
                        help="comma-separated Ed25519 bridge pubkeys (hex)")
    parser.add_argument("--threshold", type=int, required=True)
    parser.add_argument("--funding-near", type=int, default=DEFAULT_FUNDING_NEAR)
    parser.add_argument("--state", default="deploy-state.json")
    args = parser.parse_args(argv)

    keys = Path(args.keys_dir)
    rpc = NearRPC(args.rpc_url)
    status = rpc.status()
    if status.get("chain_id") != "testnet":
        raise SystemExit(f"refusing to deploy: chain_id is {status.get('chain_id')!r}, "
                         "not testnet")
    creator = load_near_key(keys / args.creator)
    account = rpc.view_account(creator[0])
    if account is None:
        raise SystemExit(f"creator account {creator[0]} does not exist on testnet; "
                         "create and fund it via a testnet wallet/faucet first")
    balance = int(account["amount"])
    funding = args.funding_near * YOCTO_PER_NEAR
    if balance < funding:
        raise SystemExit(
            f"creator balance {balance} yocto is below the {args.funding_near} NEAR "
            "funding target; top it up via the testnet faucet (web flow) and retry")

    contract_key_path = keys / args.contract_key
    if contract_key_path.exists():
        contract = load_near_key(contract_key_path)
        if contract[0] != args.contract_account:
            raise SystemExit("contract key file account does not match "
                             "--contract-account")
    else:
        import os
        contract = save_near_key(contract_key_path, args.contract_account,
                                 os.urandom(32))
        print(f"generated contract key at {contract_key_path} (lab only)")

    state_path = Path(args.state)
    state = json.loads(state_path.read_text()) if state_path.exists() else {}

    def save(**kw):
        state.update(kw)
        state_path.write_text(json.dumps(state, indent=2))

    result = deploy(rpc, creator, contract, Path(args.wasm).read_bytes(),
                    args.owner or creator[0],
                    [k.strip() for k in args.attesters.split(",")],
                    args.threshold, funding, state, save)
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
