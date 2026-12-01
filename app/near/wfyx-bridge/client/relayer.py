#!/usr/bin/env python3
"""wFYX bridge relayer / client (NEAR testnet prototype — NO REAL ASSETS).

Relays both legs between a FORTYX chain and the wFYX contract on NEAR
testnet:

  * outbound: internal lock+mint on FORTYX -> dual-attested wFYX mint
  * inbound:  wFYX burn on NEAR -> verified burn package -> FORTYX
              internal burn + threshold-attested release

All cryptography, message formats and transaction serialisation live in
``fortress/near_bridge.py``; this script is the operational glue.  Run
from the FORTYX tree root so ``fortress`` is importable.

Keys are NEAR CLI JSON files ({"account_id", "public_key",
"private_key"} with ed25519: base58 values).  Keep them OUT of the
shipped tree.  Nothing here ever touches a real asset: the default
cluster is the in-process mock; testnet requires --cluster testnet and
testnet-only keys.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from fortress.near_bridge import (
    DEFAULT_GAS, MIN_STORAGE_DEPOSIT, MockNearRPC, NearBridgeCoordinator,
    NearRPC, b58decode, function_call_action, sign_transaction)
from fortress.core import create_signed_tx, local_finalize

TESTNET_RPC = "https://rpc.testnet.near.org"


def load_near_key(path: str | Path) -> tuple[str, bytes, bytes]:
    """Return (account_id, pubkey, seed) from a NEAR CLI key file."""
    doc = json.loads(Path(path).read_text())
    account_id = doc["account_id"]
    private = doc["private_key"]
    if not private.startswith("ed25519:"):
        raise ValueError("only ed25519 keys are supported")
    raw = b58decode(private.split(":", 1)[1])
    if len(raw) != 64:
        raise ValueError("NEAR private key must decode to 64 bytes (seed || pubkey)")
    seed, pubkey = raw[:32], raw[32:]
    derived = Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes_raw()
    if derived != pubkey:
        raise ValueError("key file public half does not match its seed")
    stated = doc.get("public_key", "")
    if stated.startswith("ed25519:") and b58decode(stated.split(":", 1)[1]) != pubkey:
        raise ValueError("key file public_key does not match its private key")
    return account_id, pubkey, seed


def save_near_key(path: str | Path, account_id: str, seed: bytes) -> tuple[str, bytes, bytes]:
    from fortress.near_bridge import b58encode
    pubkey = Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes_raw()
    doc = {"account_id": account_id,
           "public_key": "ed25519:" + b58encode(pubkey),
           "private_key": "ed25519:" + b58encode(seed + pubkey)}
    Path(path).write_text(json.dumps(doc, indent=2))
    return account_id, pubkey, seed


def next_nonce(rpc: NearRPC, account_id: str, pubkey: bytes) -> int:
    return rpc.view_access_key_nonce(account_id, pubkey) + 1


def send_actions(rpc: NearRPC, signer: tuple[str, bytes, bytes],
                 receiver_id: str, actions: list) -> str:
    account_id, pubkey, seed = signer
    nonce = next_nonce(rpc, account_id, pubkey)
    signed, tx_hash = sign_transaction(seed, account_id, nonce, receiver_id,
                                       rpc.latest_block_hash(), actions)
    rpc.broadcast_tx_commit(signed)
    return tx_hash


def ensure_storage_registration(rpc: NearRPC, contract_id: str,
                                payer: tuple[str, bytes, bytes],
                                account_id: str,
                                deposit: int = MIN_STORAGE_DEPOSIT) -> bool:
    """Register ``account_id`` for wFYX storage (NEP-145) if needed."""
    balance = rpc.call_function(contract_id, "storage_balance_of",
                                {"account_id": account_id})
    if balance is not None:
        return False
    action = function_call_action("storage_deposit", {"account_id": account_id},
                                  DEFAULT_GAS, deposit)
    send_actions(rpc, payer, contract_id, [action])
    return True


def relay_mint(rpc: NearRPC, coordinator: NearBridgeCoordinator,
               chain_state: dict, genesis_hash: str, lock_id: str,
               credentials: list[dict],
               relayer: tuple[str, bytes, bytes]) -> str:
    """Relay one internally-minted lock to a NEAR wFYX mint.  The
    relayer is keyless with respect to the bridge: it only pays gas."""
    package = coordinator.build_mint_package(chain_state, genesis_hash,
                                             lock_id, credentials)
    account_id, _pubkey, seed = relayer
    nonce = next_nonce(rpc, account_id, _pubkey)
    signed, tx_hash = coordinator.build_mint_transaction(
        account_id, seed, nonce, rpc.latest_block_hash(), package)
    rpc.broadcast_tx_commit(signed)
    return tx_hash


def relay_burn(rpc: NearRPC, coordinator: NearBridgeCoordinator,
               lock_id: str, amount: int, fortyx_owner: str,
               holder: tuple[str, bytes, bytes]) -> str:
    """Burn wFYX on NEAR (signed by the holder's own NEAR key)."""
    account_id, pubkey, seed = holder
    nonce = next_nonce(rpc, account_id, pubkey)
    signed, tx_hash = coordinator.build_burn_transaction(
        account_id, seed, nonce, rpc.latest_block_hash(), lock_id, amount,
        fortyx_owner)
    rpc.broadcast_tx_commit(signed)
    return tx_hash


def relay_release_steps(chain: dict, coordinator: NearBridgeCoordinator,
                        genesis_hash: str, lock_id: str, amount: int,
                        relayer_wallet: dict, validator_wallets: list[dict],
                        owner_wallet: dict, owner_nonce: int,
                        relayer_nonce: int) -> None:
    """Full inbound FORTYX leg: internal burn by the owner, then release."""
    burn = create_signed_tx(owner_wallet, owner_wallet["address"], amount,
                            owner_nonce, kind="bridge_burn",
                            policy={"lock_id": lock_id})
    local_finalize(chain, [burn], validator_wallets)
    policy = coordinator.build_release_policy(chain["state"], genesis_hash,
                                              lock_id, validator_wallets)
    release = create_signed_tx(relayer_wallet, relayer_wallet["address"], amount,
                               relayer_nonce, kind="bridge_release", policy=policy)
    local_finalize(chain, [release], validator_wallets)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="wFYX NEAR bridge relayer (testnet prototype)")
    parser.add_argument("--cluster", default="mock", choices=["mock", "testnet"])
    parser.add_argument("--rpc-url", default=None)
    parser.add_argument("--contract", required=True,
                        help="bridge contract account id")
    sub = parser.add_subparsers(dest="command", required=True)
    p_reg = sub.add_parser("register-storage")
    p_reg.add_argument("--payer", required=True, help="NEAR key file paying the deposit")
    p_reg.add_argument("--account", required=True, help="account id to register")
    args = parser.parse_args(argv)

    if args.cluster == "mock":
        rpc: NearRPC = MockNearRPC()  # type: ignore[assignment]
    else:
        rpc = NearRPC(args.rpc_url or TESTNET_RPC)

    if args.command == "register-storage":
        payer = load_near_key(args.payer)
        created = ensure_storage_registration(rpc, args.contract, payer, args.account)
        print(json.dumps({"account": args.account, "registered_now": created}))
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
