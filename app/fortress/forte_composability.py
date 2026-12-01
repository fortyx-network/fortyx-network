"""Deterministic read-only multi-contract queries for dApps.

Not contract-to-contract calls. No state mutation, reentrancy, or async sending.
"""
from __future__ import annotations
from .forte_contract import verify_program, execute_contract_result, ContractFault, MAX_GAS


class QueryFault(ValueError):
    pass


def query_bundle(contracts: dict, requests: list[dict], *, caller: str, block_height: int,
                 max_total_gas: int = 4096) -> dict:
    if type(requests) is not list or not 1 <= len(requests) <= 16:
        raise QueryFault('bundle must have 1..16 queries')
    if type(max_total_gas) is not int or not 1 <= max_total_gas <= 32768:
        raise QueryFault('invalid total gas budget')
    if type(contracts) is not dict or len(contracts) > 64:
        raise QueryFault('invalid contract table')
    result = []
    total_gas = 0
    for request in requests:
        if type(request) is not dict or set(request) != {'address', 'method', 'args'}:
            raise QueryFault('invalid query request')
        address, method, args = request['address'], request['method'], request['args']
        if type(address) is not str or type(method) is not str or type(args) is not dict:
            raise QueryFault('invalid query types')
        contract = contracts.get(address)
        if type(contract) is not dict or set(contract) != {'program', 'storage', 'owner'}:
            raise QueryFault('unknown or malformed contract')
        program = contract['program']
        verify_program(program)
        fn = program['functions'].get(method)
        if fn is None or fn.get('mode') != 'view':
            raise QueryFault('function not found or not read-only')
        per_call_gas = min(MAX_GAS, max_total_gas - total_gas)
        if per_call_gas <= 0:
            raise QueryFault('bundle gas exhausted')
        try:
            next_storage, spent, value, events = execute_contract_result(
                program, contract['storage'], method, args, caller=caller,
                owner=contract['owner'], block_height=block_height, gas_limit=per_call_gas)
        except ContractFault as exc:
            raise QueryFault(f'view function failed: {exc}') from exc
        if next_storage != contract['storage'] or events:
            raise QueryFault('view function had forbidden effects')
        total_gas += spent
        if total_gas > max_total_gas:
            raise QueryFault('bundle gas exhausted')
        result.append({'address': address, 'method': method, 'value': value, 'gas': spent})
    return {'results': result, 'gas_used': total_gas, 'gas_limit': max_total_gas,
            'mode': 'off-chain snapshot views only, no contract-to-contract state changes'}
