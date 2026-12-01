#!/usr/bin/env python3
"""wFYX bridge relayer / client (Solana devnet prototype — NO REAL ASSETS).

Watches a FORTYX chain home for Solana-bound bridge locks and relays both
legs:

  * outbound: internal lock+mint on FORTYX -> attested wFYX mint on Solana
  * inbound:  wFYX burn on Solana -> verified burn package -> FORTYX
              internal burn + threshold-attested release

All cryptography, message formats and transaction serialisation live in
``fortress/solana_bridge.py``; this script is the operational glue.  Run
from the FORTYX tree root so ``fortress`` is importable.

Keypairs are Solana CLI JSON files (arrays of 64 bytes).  Keep them OUT of
the shipped tree.  Nothing here ever touches a real asset: the default
endpoint is a local test validator; devnet requires --cluster devnet and
devnet-only keys.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from fortress.solana_bridge import (
    TOKEN_PROGRAM_ID, AttesterSet, MockSolanaRPC, SolanaBridgeCoordinator,
    SolanaRPC, associated_token_address, ata_create_instruction,
    bridge_initialize_instruction, build_transaction, b58encode, config_pda,
    mint_authority_pda, system_create_account, MINT_ACCOUNT_SIZE)
from fortress.core import create_signed_tx, local_finalize

PROGRAM_ID_B58_DEFAULT = "D2jASDJWy22rbddpv7TyhbCwP8oEU2VAanwxorK2YJPD"


def load_keypair(path: str | Path) -> tuple[bytes, bytes]:
    """Return (pubkey, seed) from a Solana CLI keypair JSON file."""
    raw = bytes(json.loads(Path(path).read_text()))
    if len(raw) != 64:
        raise ValueError("keypair file must contain 64 bytes")
    seed, pubkey = raw[:32], raw[32:]
    derived = Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes_raw()
    if derived != pubkey:
        raise ValueError("keypair file public half does not match its seed")
    return pubkey, seed


def rent(rpc: SolanaRPC, space: int) -> int:
    return rpc.get_minimum_balance_for_rent_exemption(space)


def setup_bridge(rpc: SolanaRPC, program_id: bytes, payer: tuple[bytes, bytes],
                 mint_keypair: tuple[bytes, bytes], attesters: AttesterSet) -> dict:
    """Create the wFYX mint and initialise the bridge config (one tx)."""
    payer_pub, payer_seed = payer
    mint_pub, mint_seed = mint_keypair
    config, _ = config_pda(program_id)
    if rpc.get_account_info(config) is not None:
        raise RuntimeError("bridge config already initialised")
    blockhash = rpc.get_latest_blockhash()
    instructions = [
        system_create_account(payer_pub, mint_pub, rent(rpc, MINT_ACCOUNT_SIZE),
                              MINT_ACCOUNT_SIZE, TOKEN_PROGRAM_ID),
        bridge_initialize_instruction(program_id, payer_pub, config, mint_pub, attesters),
    ]
    tx, signature = build_transaction(instructions, payer_pub, blockhash,
                                      {payer_pub: payer_seed, mint_pub: mint_seed})
    sent = rpc.send_transaction(tx)
    return {"config": b58encode(config), "mint": b58encode(mint_pub),
            "mint_authority": b58encode(mint_authority_pda(program_id)[0]),
            "signature": sent}


def ensure_ata(rpc: SolanaRPC, payer: tuple[bytes, bytes], owner: bytes, mint: bytes) -> bytes:
    ata = associated_token_address(owner, mint)
    if rpc.get_account_info(ata) is None:
        payer_pub, payer_seed = payer
        ix = ata_create_instruction(payer_pub, ata, owner, mint)
        tx, _ = build_transaction([ix], payer_pub, rpc.get_latest_blockhash(),
                                  {payer_pub: payer_seed})
        rpc.send_transaction(tx)
    return ata


def relay_mint(rpc: SolanaRPC, coordinator: SolanaBridgeCoordinator,
               chain_state: dict, genesis_hash: str, lock_id: str,
               attester_wallets: list[dict], payer: tuple[bytes, bytes]) -> str:
    """Relay one internally-minted lock to a Solana wFYX mint."""
    payer_pub, payer_seed = payer
    intent = coordinator.intents[lock_id]
    from fortress.solana_bridge import b58decode_pubkey
    dest_owner = b58decode_pubkey(intent["dest_address"])
    ensure_ata(rpc, payer, dest_owner, coordinator.wfyx_mint)
    tx, _sig, _pkg = coordinator.build_mint_transaction(
        chain_state, genesis_hash, lock_id, attester_wallets, payer_seed,
        rpc.get_latest_blockhash())
    signature = rpc.send_transaction(tx)
    coordinator.note_mint_relayed(lock_id, signature)
    return signature


def relay_burn(rpc: SolanaRPC, coordinator: SolanaBridgeCoordinator,
               lock_id: str, amount: int, fortyx_owner: str,
               user_seed: bytes) -> str:
    tx, _sig = coordinator.build_burn_transaction(
        lock_id, amount, fortyx_owner, user_seed, rpc.get_latest_blockhash())
    return rpc.send_transaction(tx)


def relay_release_steps(chain: dict, coordinator: SolanaBridgeCoordinator,
                        genesis_hash: str, lock_id: str, amount: int,
                        relayer_wallet: dict, validator_wallets: list[dict],
                        owner_wallet: dict, owner_nonce: int, relayer_nonce: int) -> None:
    """Full inbound FORTYX leg: internal burn by the owner, then release."""
    burn = create_signed_tx(owner_wallet, owner_wallet["address"], amount, owner_nonce,
                            kind="bridge_burn", policy={"lock_id": lock_id})
    local_finalize(chain, [burn], validator_wallets)
    policy = coordinator.build_release_policy(chain["state"], genesis_hash, lock_id,
                                              validator_wallets)
    release = create_signed_tx(relayer_wallet, relayer_wallet["address"], amount,
                               relayer_nonce, kind="bridge_release", policy=policy)
    local_finalize(chain, [release], validator_wallets)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="wFYX Solana bridge relayer (devnet prototype)")
    parser.add_argument("--cluster", default="local",
                        choices=["local", "devnet", "mock"],
                        help="local test validator, Solana devnet, or in-process mock")
    parser.add_argument("--rpc-url", default=None)
    parser.add_argument("--program-id", default=PROGRAM_ID_B58_DEFAULT)
    sub = parser.add_subparsers(dest="command", required=True)
    p_setup = sub.add_parser("setup")
    p_setup.add_argument("--payer", required=True)
    p_setup.add_argument("--mint-keypair", required=True)
    p_setup.add_argument("--attesters", required=True,
                         help="comma-separated Ed25519 pubkeys (hex) of the attester set")
    args = parser.parse_args(argv)

    from fortress.solana_bridge import b58decode_pubkey
    program_id = b58decode_pubkey(args.program_id)
    if args.cluster == "mock":
        rpc: SolanaRPC = MockSolanaRPC(program_id)  # type: ignore[assignment]
    elif args.cluster == "devnet":
        rpc = SolanaRPC(args.rpc_url or "https://api.devnet.solana.com")
    else:
        rpc = SolanaRPC(args.rpc_url or "http://127.0.0.1:8899")

    if args.command == "setup":
        payer = load_keypair(args.payer)
        mint = load_keypair(args.mint_keypair)
        attesters = AttesterSet([k.strip() for k in args.attesters.split(",")])
        print(json.dumps(setup_bridge(rpc, program_id, payer, mint, attesters), indent=2))
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
