"""Opt-in native FORTE execution and differential verification for local research networks.

The Python VM remains the consensus reference. In `rust-verify`, all successfully executed
contract calls must produce equivalent JSON results from the independent
native runner before the block can commit. Runner failures stop execution.

No Rust compilation or third-party audit is claimed by importing this module.
"""
from __future__ import annotations

import copy
import json
import os
from pathlib import Path
import subprocess

from .crypto import canonical
from .forte_contract import (
    CompileError, ContractFault, MAX_EVENTS_PER_CALL, _flatten_code, typed, verify_program,
)

MAX_CALL_DEPTH = 4
MAX_PAYLOAD_BYTES = 200_000
PUBLIC_VM_FAULTS = {
    b'require failed': 'FORTE require failed',
    b'FORTE invariant failed': 'FORTE invariant failed',
    b'owner-only function': 'owner-only function',
    b'cross-contract target not found': 'cross-contract target not found',
    b'cross-contract reentrancy denied': 'cross-contract reentrancy denied',
    b'cross-contract call depth exceeded': 'cross-contract call depth exceeded',
    b'out of gas': 'execution gas exceeded',
    b'no gas for nested call': 'no gas for nested call',
    b'invalid child gas usage': 'invalid child gas usage',
}

_RUNNER_NAME = 'forte_runner.exe' if os.name == 'nt' else 'forte_runner'
_ROOT = Path(__file__).resolve().parent.parent


def _default_runner() -> Path:
    """Locate the built runner (2026-11-17 fix): explicit env, $CARGO_TARGET_DIR,
    rust/target-build (used by scripts/build_rust_v240.sh), then the crate target."""
    candidates = []
    if os.environ.get('FORTRESS_FORTE_RUNNER'):
        candidates.append(Path(os.environ['FORTRESS_FORTE_RUNNER']))
    if os.environ.get('CARGO_TARGET_DIR'):
        candidates.append(Path(os.environ['CARGO_TARGET_DIR']) / 'release' / _RUNNER_NAME)
    candidates += [_ROOT / 'rust' / 'target-build' / 'release' / _RUNNER_NAME,
                   _ROOT / 'rust' / 'fortress-engine' / 'target' / 'release' / _RUNNER_NAME]
    for c in candidates:
        if c.is_file():
            return c
    return candidates[-1]


RUNNER = _default_runner()


def verify_native(program: dict, storage: dict, function: str, args: dict, *, caller: str,
                  owner: str, block_height: int, gas_limit: int, result: tuple) -> None:
    if vm_backend() == 'python':
        return
    request = {'program': program, 'storage': storage, 'function': function,
               'args': args, 'caller': caller, 'owner': owner,
               'block_height': block_height, 'gas_limit': gas_limit}
    expected = {'storage': result[0], 'gas_used': result[1], 'return_value': result[2],
                'events': result[3]}
    _verify_request(request, expected)


def vm_backend() -> str:
    mode = os.environ.get('FORTRESS_VM_BACKEND', 'python')
    if mode not in ('python', 'rust-verify', 'rust-shadow', 'rust-native'):
        raise ContractFault('unknown FORTE VM backend')
    return mode


def verify_atomic(contracts, address, function, args, *, caller, block_height,
                  gas_limit, writes, gas_used, return_value, events):
    request = {'contracts': contracts, 'address': address, 'function': function,
               'args': args, 'caller': caller, 'block_height': block_height,
               'gas_limit': gas_limit}
    expected = {'writes': writes, 'gas_used': gas_used, 'return_value': return_value,
                'events': events}
    return _verify_request(request, expected)


def execute_native(contracts, address, function, args, *, caller, block_height, gas_limit):
    """Run verified bytecode in Rust with a bounded, read-only contract snapshot."""
    if type(function) is not str or not typed(caller, 'address') or not typed(block_height, 'u64'):
        raise ContractFault('bad native call context')
    contracts_snapshot = _call_snapshot(contracts, address, function)
    result = _run_request({
        'contracts': contracts_snapshot, 'address': address, 'function': function, 'args': args,
        'caller': caller, 'block_height': block_height, 'gas_limit': gas_limit,
    })
    _validate_result(result, contracts_snapshot, address, function, gas_limit)
    changed = {target: copy.deepcopy(contracts[target]) for target in result['writes']}
    for target, storage in result['writes'].items():
        changed[target]['storage'] = storage
    return {**contracts, **changed}, result['gas_used'], result['return_value'], result['events']


def _call_snapshot(contracts, address, function):
    pending = [(address, function, 1)]
    seen = set()
    snapshot = {}
    snapshot_bytes = 0
    while pending:
        target, method, depth = pending.pop()
        if (target, method, depth) in seen or target not in contracts:
            continue
        seen.add((target, method, depth))
        record = contracts[target]
        if target not in snapshot:
            try:
                program = record['program']
                verify_program(program)
                entry = {key: record[key] for key in ('program', 'owner', 'storage')}
                snapshot_bytes += len(canonical({target: entry})) - 1
                if snapshot_bytes > MAX_PAYLOAD_BYTES:
                    raise ContractFault('native verification input size exceeded')
                snapshot[target] = entry
            except (CompileError, KeyError, TypeError) as exc:
                raise ContractFault('invalid native contract snapshot') from exc
        function_spec = record['program']['functions'].get(method)
        if function_spec is not None and depth < MAX_CALL_DEPTH:
            pending.extend((inst[1], inst[2], depth + 1)
                           for inst in _flatten_code(function_spec['code']) if inst[0] == 'INVOKE')
    if address not in snapshot or function not in snapshot[address]['program']['functions']:
        raise ContractFault('unknown contract or method')
    return snapshot


def _validate_result(result, snapshot, address, function, gas_limit):
    if set(result) != {'writes', 'gas_used', 'return_value', 'events'}:
        raise ContractFault('invalid native result shape')
    writes, gas, value, events = (result[key] for key in ('writes', 'gas_used', 'return_value', 'events'))
    if (type(writes) is not dict or address not in writes or not writes.keys() <= snapshot.keys()
            or type(gas) is not int or not 0 <= gas <= gas_limit
            or type(events) is not list or len(events) > MAX_EVENTS_PER_CALL):
        raise ContractFault('invalid native result bounds')
    spec = snapshot[address]['program']['functions'][function]
    kind = spec.get('return_type')
    if (kind is None and value is not None) or (kind is not None and not typed(value, kind)):
        raise ContractFault('invalid native return type')
    for target, storage in writes.items():
        contract = snapshot[target]
        fields = contract['program']['state']
        if (type(storage) is not dict or storage.keys() != fields.keys()
                or any(not typed(storage[key], field['type']) for key, field in fields.items())):
            raise ContractFault('invalid native storage')
        resources = [key for key, field in fields.items() if field['type'] == 'resource']
        if sum(storage[key] for key in resources) != sum(contract['storage'][key] for key in resources):
            raise ContractFault('native resource conservation failed')
    if spec.get('mode') == 'view' and (events or set(writes) != {address}
                                       or writes[address] != snapshot[address]['storage']):
        raise ContractFault('invalid native view effects')
    for event in events:
        if type(event) is not dict or set(event) not in ({'event', 'fields'}, {'event', 'fields', 'contract'}):
            raise ContractFault('invalid native event shape')
        origin = event.get('contract', address)
        name, values = event['event'], event['fields']
        if (not typed(origin, 'address') or origin not in writes or type(name) is not str
                or type(values) is not dict or ('contract' in event and origin == address)):
            raise ContractFault('invalid native event origin or fields')
        schema = snapshot[origin]['program'].get('events', {}).get(name)
        if (schema is None or values.keys() != {key for key, _kind in schema}
                or any(not typed(values[key], kind) for key, kind in schema)):
            raise ContractFault('invalid native event schema')


def _verify_request(request: dict, expected: dict) -> dict:
    decoded = _run_request(request)
    if canonical(decoded) != canonical(expected):
        raise ContractFault('native FORTE/Python state, gas, return or event mismatch')
    return decoded


def _run_request(request: dict) -> dict:
    executable = os.environ.get('FORTRESS_FORTE_RUNNER', str(RUNNER))
    if not Path(executable).is_file():
        raise ContractFault('native FORTE runner is not installed/built')
    payload = canonical(request)
    if len(payload) > MAX_PAYLOAD_BYTES:
        raise ContractFault('native verification input size exceeded')
    try:
        complete = subprocess.run([executable], input=payload, stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE, timeout=3, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ContractFault('native FORTE runner unavailable or timed out') from exc
    if complete.returncode == 1 and not complete.stdout:
        reason = complete.stderr.strip().removeprefix(b'FORTE native VM: ')
        if reason in PUBLIC_VM_FAULTS:
            raise ContractFault(PUBLIC_VM_FAULTS[reason])
    if complete.returncode or len(complete.stdout) > MAX_PAYLOAD_BYTES:
        raise ContractFault('native FORTE runner rejected program or failed')
    try:
        decoded = json.loads(complete.stdout)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ContractFault('native FORTE runner malformed response') from exc
    if type(decoded) is not dict:
        raise ContractFault('native FORTE runner malformed result')
    return decoded
