"""Atomic, deterministic FORTE contract-to-contract execution (research version).

All writes are staged in an isolated overlay. Cross-contract calls cannot
reenter any contract on the active call stack; no Python callbacks or host IO.
The VM enforces the shared gas budget, and the runtime limits call depth.
"""
from __future__ import annotations

import copy
from .forte_contract import (ContractFault, MAX_GAS, U64_MAX, check_invariants,
                             execute_contract_result, typed)

from .native_bridge import MAX_CALL_DEPTH, execute_native, verify_atomic, vm_backend


def execute_atomic_call(contracts: dict, address: str, method: str, args: dict, *,
                        caller: str, block_height: int, gas_limit: int = MAX_GAS,
                        resource_policies: dict | None = None):
    if type(contracts) is not dict or not typed(address, 'address'):
        raise ContractFault('invalid contract registry/target')
    if type(gas_limit) is not int or not 1 <= gas_limit <= MAX_GAS:
        raise ContractFault('invalid aggregate gas budget')
    # Never mutate caller's registry on failed execution.
    # Copy-on-write: copy only contracts that are actually invoked. This avoids
    # cloning the full registry on every small transfer/contract call.
    mode = vm_backend()
    if mode == 'rust-native':
        return execute_native(contracts, address, method, args, caller=caller,
                              block_height=block_height, gas_limit=gas_limit)
    staged: dict = {}
    stack: list[str] = []

    def invoke(target, function, arguments, invoked_by, budget):
        if not typed(target, 'address') or target not in contracts:
            raise ContractFault('cross-contract target not found')
        if target in stack:
            raise ContractFault('cross-contract reentrancy denied')
        if len(stack) >= MAX_CALL_DEPTH:
            raise ContractFault('cross-contract call depth exceeded')
        if target not in staged:
            staged[target] = copy.deepcopy(contracts[target])
        contract = staged[target]
        stack.append(target)
        try:
            new_storage, used, result, events = execute_contract_result(
                contract['program'], contract['storage'], function, arguments,
                caller=invoked_by, owner=contract['owner'], block_height=block_height,
                gas_limit=budget,
                call_handler=lambda next_target, next_method, next_args, remaining:
                    handler(next_target, next_method, next_args, target, remaining),
                resource_handler=None if resource_policies is None else
                    (lambda next_target, next_field, quantity, remaining:
                        settle_resource(target, next_target, next_field, quantity, remaining)))
            contract['storage'] = new_storage
            # Preserve legacy top-level receipt shape. Nested events need an
            # origin address, otherwise callers could impersonate their events.
            if len(stack) > 1:
                events = [{'contract':target, **event} if 'contract' not in event else event for event in events]
            return used, result, events
        finally:
            stack.pop()

    def handler(target, function, arguments, invoked_by, budget):
        used, _result, events = invoke(target, function, arguments, invoked_by, budget)
        return used, events

    def settle_resource(sender, receiver, field, quantity, budget):
        """Stage 4 cross-contract settlement (SDK network shape).

        Policies come only from chain state resolved by the caller (core.py);
        call data can never substitute them.  The credit is staged into the
        same overlay as contract calls, so a later fault anywhere in the call
        discards it, and a later invoke of the receiver reads the staged
        balance.  Returns the receiver's metered invariant gas.
        """
        if receiver in stack:
            raise ContractFault('resource send to an active contract is denied')
        source_policy = resource_policies.get(sender)
        destination_policy = resource_policies.get(receiver)
        if (source_policy is None or destination_policy is None
                or source_policy['asset'] != destination_policy['asset']
                or sender not in destination_policy['accept_from']):
            raise ContractFault('resource destination or asset is not authorized')
        if receiver not in contracts:
            raise ContractFault('cross-contract target not found')
        if receiver not in staged:
            staged[receiver] = copy.deepcopy(contracts[receiver])
        record = staged[receiver]
        if record['program']['state'].get(field, {}).get('type') != 'resource':
            raise ContractFault('resource destination or asset is not authorized')
        updated = copy.deepcopy(record['storage'])
        if updated[field] > U64_MAX - quantity:
            raise ContractFault('resource destination overflow')
        updated[field] += quantity
        metered = [0]
        check_invariants(record['program'], updated, already_verified=True,
                         meter=metered, gas_limit=budget)
        record['storage'] = updated
        return metered[0]

    used, result, events = invoke(address, method, args, caller, gas_limit)
    if mode != 'python':
        native = verify_atomic(
            {target: {key: contracts[target][key] for key in ('program', 'storage', 'owner')}
             for target in staged},
            address, method, args, caller=caller, block_height=block_height,
            gas_limit=gas_limit, writes={target: record['storage'] for target, record in staged.items()},
            gas_used=used, return_value=result, events=events,
        )
        if mode == 'rust-verify':
            for target, storage in native['writes'].items():
                staged[target]['storage'] = storage
            used, result, events = native['gas_used'], native['return_value'], native['events']
    return {**contracts, **staged}, used, result, events
