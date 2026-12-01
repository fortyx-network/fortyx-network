"""Opt-in revm verification for FORTYX native-ledger EIP-1559 simple transfers.

Default consensus stays Python (`FORTRESS_EVM_BACKEND` unset or `python`).
With `FORTRESS_EVM_BACKEND=revm-verify`, every `evm_raw_transfer` admitted by
the Python reference is re-executed by the independent Rust binary
`revm_transfer` (own RLP decoder, k256 sender recovery, revm 43 Cancun
execution). Any difference in sender, nonce, gas used, effective gas price,
fee, balances or fee pool rejects the transaction (fail closed). A missing
binary also fails closed.

Execution compat modes in the Rust binary:
- ``ethereum`` (default; used for verification since EVM rules v2): revm uses
  the signed gas_limit/max_fee exactly. Since rules v2 FORTYX applies the same
  up-front check (balance >= value + gas_limit*max_fee).
- ``fortyx-21000`` (legacy v1 comparison only): gas_limit=21000 and
  max_fee=effective price, matching the retired v1 rule.

Scope: simple value transfers only. No Solidity, MetaMask or standard RPC.
The FORTYX state root is the Python canonical digest of the FORTYX state, not an
Ethereum Merkle-Patricia root.
"""
from __future__ import annotations

import copy
import json
import os
from pathlib import Path
import subprocess
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parent.parent
_EXE = 'revm_transfer.exe' if os.name == 'nt' else 'revm_transfer'


class RevmLedgerError(RuntimeError):
    pass


def backend() -> str:
    mode = os.environ.get('FORTRESS_EVM_BACKEND', 'python')
    # 'revm-exec' is recognised here so core's backend probe does not choke;
    # core itself only acts on 'revm-verify'. revm-exec is consumed by the
    # consensus RPC layer (fortress/revm_exec.py + evm_consensus_rpc.py).
    if mode not in ('python', 'revm-verify', 'revm-exec'):
        raise RevmLedgerError('unknown FORTRESS_EVM_BACKEND')
    return mode


def binary() -> Path:
    env = os.environ.get('FORTRESS_REVM_TRANSFER')
    candidates = [Path(env)] if env else []
    if os.environ.get('CARGO_TARGET_DIR'):
        candidates.append(Path(os.environ['CARGO_TARGET_DIR']) / 'release' / _EXE)
    candidates += [PROJECT_ROOT / 'rust' / 'target-build' / 'release' / _EXE,
                   PROJECT_ROOT / 'rust' / 'fortress-evm-revm' / 'target' / 'release' / _EXE]
    for c in candidates:
        if c.is_file():
            return c
    raise RevmLedgerError('revm_transfer binary not installed; build rust/fortress-evm-revm')


def run_revm(accounts: dict[str, dict], fee_pool: int, raw_txs: list[str], *,
             chain_id: int, max_amount: int, compat: str = 'ethereum',
             base_fee: int = 1, timeout: int = 30) -> dict[str, Any]:
    request = {'chain_id': chain_id, 'base_fee': base_fee, 'max_amount': max_amount,
               'fee_pool': fee_pool, 'accounts': accounts, 'txs': raw_txs, 'compat': compat}
    out = subprocess.run([str(binary())], input=json.dumps(request).encode(),
                         capture_output=True, timeout=timeout, check=False)
    if out.returncode:
        raise RevmLedgerError('revm_transfer failed: ' + out.stderr.decode(errors='replace')[:300])
    return json.loads(out.stdout)


def accounts_of(state: dict) -> dict[str, dict]:
    keys = set(state['evm_balances']) | set(state['evm_nonces'])
    return {k: {'balance': state['evm_balances'].get(k, 0), 'nonce': state['evm_nonces'].get(k, 0)}
            for k in sorted(keys)}


def project_state(pre_state: dict, revm_out: dict) -> dict:
    """Map revm post-accounts back onto the FORTYX state layout (deterministic)."""
    post = copy.deepcopy(pre_state)
    senders = {r['from'] for r in revm_out['receipts'] if r['status'] == 'success'}
    touched = senders | {r['to'] for r in revm_out['receipts'] if r['status'] == 'success'}
    for addr, acc in revm_out['accounts'].items():
        if addr in pre_state['evm_balances'] or addr in touched:
            post['evm_balances'][addr] = acc['balance']
        if addr in pre_state['evm_nonces'] or addr in senders:
            post['evm_nonces'][addr] = acc['nonce']
    post['fee_pool'] = revm_out['fee_pool']
    return post


def verify_transfer(pre: dict, raw_hex: str, expected: dict) -> None:
    """Called by core._apply_evm_raw in revm-verify mode BEFORE mutation."""
    from .core import EVM_CONSENSUS_CHAIN_ID, MAX_AMOUNT
    # Rule v2: revm executes with the signed gas_limit/max_fee (exact Ethereum semantics).
    out = run_revm(pre['accounts'], pre['fee_pool'], [raw_hex],
                   chain_id=EVM_CONSENSUS_CHAIN_ID, max_amount=MAX_AMOUNT, compat='ethereum')
    receipt = out['receipts'][0]
    if receipt['status'] != 'success':
        raise RevmLedgerError('revm rejected a Python-admitted transfer: ' + receipt.get('reason', ''))
    got = {'from': receipt['from'], 'to': receipt['to'], 'nonce': receipt['nonce'],
           'value': receipt['value'], 'gas_used': receipt['gas_used'],
           'effective_gas_price': receipt['effective_gas_price'], 'fee': receipt['fee'],
           'fee_pool': out['fee_pool'],
           'sender_balance': out['accounts'][receipt['from']]['balance'],
           'sender_nonce': out['accounts'][receipt['from']]['nonce'],
           'recipient_balance': out['accounts'][receipt['to']]['balance']}
    if got != expected:
        raise RevmLedgerError(f'revm/Python mismatch: {got!r} != {expected!r}')
