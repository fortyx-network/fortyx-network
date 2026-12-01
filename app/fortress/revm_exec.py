"""revm execution adapter: real EVM bytecode execution for the FORTYX EVM
subledger (contract deployment, contract calls, eth_call, gas estimation).

This is the execution counterpart to `fortress/revm_ledger.py`:

- `revm_ledger` (revm-verify) re-executes SIMPLE TRANSFERS inside the Rust
  binary `revm_transfer` and cross-checks the Python consensus result.
- `revm_exec` (this module) drives the Rust binary `revm_exec`, a general
  revm (Cancun) engine. Execution results — status, revm's actual
  per-opcode `gas_used`, logs, return data and the full post-state
  (balances, nonces, code, storage) — come from revm and are what callers
  record. There is NO Python-side simulation to fall back to: if the binary
  is missing or errors, every entry point raises `RevmExecError`
  (fail closed), it never degrades to a fixed-gas approximation.

State format (identical to the wire format of the Rust binary)::

    {"accounts": {"0x<addr>": {"balance": int, "nonce": int,
                               "code": "0x..",                # optional
                               "storage": {"0x<64hex>": "0x<64hex>"}}},
     "fee_pool": int}

The adapter is stateless: callers own the state dict (the consensus RPC
persists it as `revm_exec_state.json` next to the devnet home). Chain id is
the EVM subledger id 913702; address/receipt formats match the existing
subledger. FORTYX fee convention matches `revm_ledger`: no burn, the full
charged fee (base + tip) accrues to `fee_pool`.

Scope limits (honest): signed EIP-1559 transactions only; access lists are
rejected explicitly by the engine; contract transactions are recorded by
the RPC layer journal, NOT by native BFT blocks — `fortress/core.py`
still admits only simple transfers as `evm_raw_transfer` envelopes, so
consensus inclusion of contract txs requires a core envelope extension.
"""
from __future__ import annotations

import copy
import json
import os
from pathlib import Path
import subprocess
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parent.parent
_EXE = 'revm_exec.exe' if os.name == 'nt' else 'revm_exec'
ZERO_ADDRESS = '0x' + '00' * 20


class RevmExecError(RuntimeError):
    pass


def binary() -> Path:
    env = os.environ.get('FORTRESS_REVM_EXEC')
    candidates = [Path(env)] if env else []
    if os.environ.get('CARGO_TARGET_DIR'):
        candidates.append(Path(os.environ['CARGO_TARGET_DIR']) / 'release' / _EXE)
    candidates += [PROJECT_ROOT / 'rust' / 'target-build' / 'release' / _EXE,
                   PROJECT_ROOT / 'rust' / 'fortress-evm-revm' / 'target' / 'release' / _EXE]
    for c in candidates:
        if c.is_file():
            return c
    raise RevmExecError('revm_exec binary not installed; build rust/fortress-evm-revm')


def _run(request: dict[str, Any], *, timeout: int = 60) -> dict[str, Any]:
    out = subprocess.run([str(binary())], input=json.dumps(request).encode(),
                         capture_output=True, timeout=timeout, check=False)
    if out.returncode:
        raise RevmExecError('revm_exec failed: ' + out.stderr.decode(errors='replace')[:300])
    try:
        return json.loads(out.stdout)
    except (ValueError, TypeError) as exc:
        raise RevmExecError('revm_exec returned invalid JSON') from exc


def _defaults() -> tuple[int, int]:
    from .core import EVM_CONSENSUS_CHAIN_ID, MAX_AMOUNT
    return EVM_CONSENSUS_CHAIN_ID, MAX_AMOUNT


def new_state() -> dict[str, Any]:
    return {'accounts': {}, 'fee_pool': 0}


def execute_txs(state: dict[str, Any], raw_txs: list[str], *,
                chain_id: int | None = None, base_fee: int = 1,
                max_amount: int | None = None) -> tuple[list[dict], dict[str, Any]]:
    """Execute signed EIP-1559 txs through revm.

    Returns (receipts, new_state). The input state is never mutated. Each
    receipt has status success/reverted/halted/rejected plus revm's actual
    gas_used; rejected txs change nothing. Any engine failure raises
    RevmExecError and the caller must discard everything (fail closed).
    """
    default_chain, default_max = _defaults()
    request = {'mode': 'execute',
               'chain_id': default_chain if chain_id is None else chain_id,
               'base_fee': base_fee,
               'max_amount': default_max if max_amount is None else max_amount,
               'fee_pool': state.get('fee_pool', 0),
               'accounts': copy.deepcopy(state.get('accounts', {})),
               'txs': list(raw_txs)}
    out = _run(request)
    if out.get('mode') != 'execute' or type(out.get('receipts')) is not list \
            or type(out.get('accounts')) is not dict:
        raise RevmExecError('revm_exec malformed execute response')
    return out['receipts'], {'accounts': out['accounts'], 'fee_pool': out['fee_pool']}


def eth_call(state: dict[str, Any], *, sender: str, to: str, data: str = '0x',
             value: int = 0, gas_limit: int = 30_000_000,
             chain_id: int | None = None, base_fee: int = 1) -> dict[str, Any]:
    """Read-only call against the given state. Never modifies state."""
    default_chain, _ = _defaults()
    request = {'mode': 'call',
               'chain_id': default_chain if chain_id is None else chain_id,
               'base_fee': base_fee,
               'accounts': copy.deepcopy(state.get('accounts', {})),
               'call': {'from': sender.lower(), 'to': to.lower(), 'data': data,
                        'value': value, 'gas_limit': gas_limit}}
    out = _run(request)
    if out.get('mode') != 'call':
        raise RevmExecError('revm_exec malformed call response')
    return out


def estimate_gas(state: dict[str, Any], *, sender: str, to: str | None,
                 data: str = '0x', value: int = 0, gas_limit: int = 30_000_000,
                 chain_id: int | None = None, base_fee: int = 1) -> int:
    """revm-derived gas estimate for an unsigned tx template.

    Raises RevmExecError if the execution reverts, halts, or cannot run at
    the supplied gas cap (mirrors eth_estimateGas error behaviour).
    """
    default_chain, _ = _defaults()
    request = {'mode': 'estimate',
               'chain_id': default_chain if chain_id is None else chain_id,
               'base_fee': base_fee,
               'accounts': copy.deepcopy(state.get('accounts', {})),
               'tx': {'from': sender.lower(),
                      'to': None if to is None else to.lower(),
                      'data': data, 'value': value, 'gas_limit': gas_limit}}
    out = _run(request)
    if out.get('mode') != 'estimate':
        raise RevmExecError('revm_exec malformed estimate response')
    if 'error' in out:
        raise RevmExecError('revm estimate failed: ' + str(out['error'])[:200])
    return int(out['gas_estimate'])


def _account(state: dict[str, Any], address: str) -> dict[str, Any]:
    return state.get('accounts', {}).get(address.lower(), {})


def get_balance(state: dict[str, Any], address: str) -> int:
    return int(_account(state, address).get('balance', 0))


def get_nonce(state: dict[str, Any], address: str) -> int:
    return int(_account(state, address).get('nonce', 0))


def get_code(state: dict[str, Any], address: str) -> str:
    return _account(state, address).get('code') or '0x'


def slot_key(slot: int) -> str:
    if type(slot) is not int or not 0 <= slot < 1 << 256:
        raise ValueError('invalid storage slot')
    return '0x' + slot.to_bytes(32, 'big').hex()


def get_storage_at(state: dict[str, Any], address: str, slot: int) -> str:
    return _account(state, address).get('storage', {}).get(slot_key(slot), '0x' + '00' * 32)


def seed_from_subledger(state: dict[str, Any], evm_balances: dict, evm_nonces: dict) -> dict[str, Any]:
    """Merge native-subledger balances/nonces into an exec state.

    The native chain is the source of truth for EOA balances/nonces; code
    and storage already present in the exec state are preserved. Returns a
    new state dict; the input is not mutated.
    """
    merged = copy.deepcopy(state)
    accounts = merged.setdefault('accounts', {})
    for address in set(evm_balances) | set(evm_nonces):
        entry = accounts.setdefault(address.lower(), {})
        entry['balance'] = int(evm_balances.get(address, 0))
        entry['nonce'] = int(evm_nonces.get(address, 0))
    return merged


def project_balances(state: dict[str, Any]) -> tuple[dict, dict]:
    """Project an exec state back to (evm_balances, evm_nonces) plain dicts."""
    balances, nonces = {}, {}
    for address, entry in state.get('accounts', {}).items():
        balances[address] = int(entry.get('balance', 0))
        nonces[address] = int(entry.get('nonce', 0))
    return balances, nonces


def save_state(path: Path, state: dict[str, Any]) -> None:
    path = Path(path)
    tmp = path.with_suffix(path.suffix + '.tmp')
    tmp.write_text(json.dumps(state, sort_keys=True, separators=(',', ':')))
    tmp.replace(path)


def load_state(path: Path) -> dict[str, Any]:
    path = Path(path)
    if not path.is_file():
        return new_state()
    state = json.loads(path.read_text())
    if type(state) is not dict or type(state.get('accounts')) is not dict:
        raise RevmExecError('corrupt revm exec state file')
    state.setdefault('fee_pool', 0)
    return state


# ---------------------------------------------------------------------------
# v1.8.0: consensus apply of one EVM tx on a flag-on FORTYX ledger, executed by
# the Rust consensus code (fortress_core::core::apply_tx_with_ctx) inside
# revm_exec. No EVM semantics are implemented in Python.
FORTYX_SUBSTATE_KEYS = ("evm_mode", "evm_balances", "evm_nonces", "evm_code_hash",
                        "evm_codes", "evm_storage", "fee_pool")


def fortyx_apply(state: dict[str, Any], tx: dict[str, Any], ctx: dict[str, Any] | None) -> dict | None:
    """Apply one evm_raw_contract / evm_raw_transfer envelope IN PLACE.

    `ctx` is core.evm_block_ctx(chain) (mutated: gas_used, receipts) or None
    outside block production. Rust rejects raise core.Reject; engine failures
    raise RevmExecError (fail closed).
    """
    from .core import Reject
    sub = {k: state[k] for k in FORTYX_SUBSTATE_KEYS if k in state}
    request = {'mode': 'fortyx-apply', 'state': sub, 'tx': tx,
               'ctx': None if ctx is None else {k: ctx[k] for k in ('height', 'parent_hash', 'hashes', 'gas_used')}}
    out = _run(request)
    if out.get('ok') is False:
        raise Reject(str(out.get('reject', 'EVM tx rejected')))
    if out.get('ok') is not True or type(out.get('state')) is not dict:
        raise RevmExecError('revm_exec malformed fortyx-apply response')
    for key in FORTYX_SUBSTATE_KEYS:
        state[key] = out['state'][key]
    if ctx is not None:
        ctx['gas_used'] = out['gas_used']
        ctx['receipts'].append(out['receipt'])
    return out.get('receipt')
