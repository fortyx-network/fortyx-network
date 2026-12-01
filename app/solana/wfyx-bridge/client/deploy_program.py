#!/usr/bin/env python3
"""Paced, resumable BPF-loader program deployer (devnet prototype tooling).

`solana program deploy` bursts buffer writes; on constrained hosts (and
against a single-threaded RPC) that can wedge the cluster.  This deployer
writes the buffer in small chunks, confirms each one, paces itself, and
records progress in a state file so an interrupted deploy resumes where
it stopped (the buffer account persists on-chain).

Devnet/test assets only.  Usage:

  python3 deploy_program.py --rpc-url http://127.0.0.1:8899 \
      --program-so program/target/deploy/wfyx_bridge.so \
      --program-keypair keys/program.json --buffer-keypair keys/buffer.json \
      --payer-keypair keys/payer.json --state deploy-state.json
"""
from __future__ import annotations

import argparse
import json
import struct
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from fortress import solana_bridge as sb
from relayer import load_keypair

LOADER_ID = sb.b58decode_pubkey("BPFLoaderUpgradeab1e11111111111111111111111")
CLOCK_SYSVAR = sb.b58decode_pubkey("SysvarC1ock11111111111111111111111111111111")
BUFFER_HEADER = 37  # 4 account-type + 1 option + 32 authority
CHUNK = 850


def loader_ix(data: bytes, accounts) -> sb.Instruction:
    return sb.Instruction(LOADER_ID, accounts, data)


def confirm(rpc: sb.SolanaRPC, signature: str, timeout: float = 90.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        status = rpc.get_signature_status(signature)
        if status is not None:
            if status.get("err") is not None:
                raise RuntimeError(f"transaction failed: {status['err']}")
            return
        time.sleep(1.0)
    raise RuntimeError(f"confirmation timed out: {signature}")


def send(rpc: sb.SolanaRPC, instructions, payer, signers, pace: float) -> str:
    tx, _ = sb.build_transaction(instructions, payer[0], rpc.get_latest_blockhash(),
                                 signers)
    signature = rpc.send_transaction(tx)
    confirm(rpc, signature)
    if pace:
        time.sleep(pace)
    return signature


def main(argv=None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--rpc-url", required=True)
    parser.add_argument("--program-so", required=True)
    parser.add_argument("--program-keypair", required=True)
    parser.add_argument("--buffer-keypair", required=True)
    parser.add_argument("--payer-keypair", required=True)
    parser.add_argument("--state", required=True)
    parser.add_argument("--pace", type=float, default=0.6)
    args = parser.parse_args(argv)

    rpc = sb.SolanaRPC(args.rpc_url)
    payer = load_keypair(args.payer_keypair)
    program = load_keypair(args.program_keypair)
    buffer = load_keypair(args.buffer_keypair)
    program_bytes = Path(args.program_so).read_bytes()
    state_path = Path(args.state)
    state = json.loads(state_path.read_text()) if state_path.exists() else {}

    def save(**kw):
        state.update(kw)
        state_path.write_text(json.dumps(state))

    space = BUFFER_HEADER + len(program_bytes)
    info = rpc.get_account_info(buffer[0])
    if info is None:
        rent_lamports = rpc.get_minimum_balance_for_rent_exemption(space)
        send(rpc, [sb.system_create_account(payer[0], buffer[0], rent_lamports,
                                            space, LOADER_ID)],
             payer, {payer[0]: payer[1], buffer[0]: buffer[1]}, args.pace)
        init = loader_ix(struct.pack("<I", 0),
                         [(buffer[0], False, True), (payer[0], True, False)])
        send(rpc, [init], payer, {payer[0]: payer[1]}, args.pace)
        save(offset=0)
        print("buffer created and initialised", flush=True)

    offset = int(state.get("offset", 0))
    # Re-verify the resume point against on-chain bytes.
    if offset:
        current = rpc.get_account_info(buffer[0])
        onchain = current["data"][BUFFER_HEADER:BUFFER_HEADER + offset]
        if onchain != program_bytes[:offset]:
            raise RuntimeError("buffer contents diverged from local progress; aborting")
    while offset < len(program_bytes):
        chunk = program_bytes[offset:offset + CHUNK]
        data = struct.pack("<II", 1, offset) + struct.pack("<I", len(chunk)) + chunk
        write = loader_ix(data, [(buffer[0], False, True), (payer[0], True, False)])
        send(rpc, [write], payer, {payer[0]: payer[1]}, args.pace)
        offset += len(chunk)
        save(offset=offset)
        print(f"wrote {offset}/{len(program_bytes)}", flush=True)

    if rpc.get_account_info(program[0]) is None:
        programdata, _ = sb.find_program_address([program[0]], LOADER_ID)
        deploy_data = struct.pack("<IQ", 2, len(program_bytes))
        deploy = loader_ix(deploy_data, [
            (payer[0], True, True), (program[0], True, True),
            (buffer[0], False, False), (programdata, False, True),
            (sb.SYSVAR_RENT_ID, False, False), (CLOCK_SYSVAR, False, False),
            (sb.SYSTEM_PROGRAM_ID, False, False), (payer[0], True, False)])
        signature = send(rpc, [deploy], payer,
                         {payer[0]: payer[1], program[0]: program[1]}, args.pace)
        save(deployed=signature)
        print("deployed:", signature, flush=True)
    print(json.dumps({"program": sb.b58encode(program[0]), "offset": offset}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
