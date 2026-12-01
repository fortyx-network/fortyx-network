"""Bounded model exploration for FORTE contracts (NOT formal proof of all u64 values).

Explores up to the given depth over a finite parameter domain. Checks VM
atomicity, view nonmutation, gas limits, and linear resource conservation.
"""
from __future__ import annotations
import argparse
from itertools import product
import json
from pathlib import Path
from .forte_contract import (compile_contract, verify_program, execute_contract_result,
                             ContractFault, MAX_GAS)
from .crypto import canonical


def explore(program: dict, *, depth: int = 3, state_cap: int = 256) -> dict:
    if not 0 <= depth <= 5 or not 1 <= state_cap <= 2048:
        raise ValueError('model exploration bounds are depth 0..5 and state cap 1..2048')
    verify_program(program)
    storage = {name:field['initial'] for name, field in program['state'].items()}
    asset_names = [name for name,field in program['state'].items() if field['type'] == 'resource']
    expected_assets = sum(storage[name] for name in asset_names)
    owner, visitor = 'fort1' + 'a'*40, 'fort1' + 'b'*40
    domain = {'u64': [0,1,2,3,10,100,2**64-1], 'bool':[False,True],
              'address':[owner,visitor]}
    frontier = [storage]
    visited = {canonical(storage)}
    accepted = rejected = attempted = 0
    truncated = False
    for step in range(depth):
        upcoming = []
        for current in frontier:
            for fn_name,fn in sorted(program['functions'].items()):
                for caller in (owner, visitor):
                    params = list(fn['params'].items())
                    for sample in product(*(domain[kind] for _name,kind in params)):
                        attempted += 1
                        args = dict(zip((name for name,_typ in params),sample))
                        snapshot = canonical(current)
                        try:
                            next_storage, gas, _value, _events = execute_contract_result(
                                program,current,fn_name,args,caller=caller,
                                owner=owner,block_height=1+step,gas_limit=MAX_GAS)
                        except ContractFault:
                            rejected += 1
                            if canonical(current) != snapshot:
                                raise AssertionError('failed call mutated input state')
                            continue
                        accepted += 1
                        if not 0 <= gas <= MAX_GAS:
                            raise AssertionError('VM gas budget violated')
                        if sum(next_storage[name] for name in asset_names) != expected_assets:
                            raise AssertionError('linear resource conservation violated')
                        if fn.get('mode') == 'view' and next_storage != current:
                            raise AssertionError('view function changed storage')
                        if canonical(current) != snapshot:
                            raise AssertionError('VM changed original state in-place')
                        key = canonical(next_storage)
                        if key not in visited:
                            if len(visited) >= state_cap:
                                truncated = True
                                break
                            visited.add(key)
                            upcoming.append(next_storage)
                    if truncated: break
                if truncated: break
            if truncated: break
        if truncated: break
        frontier = upcoming
        if not frontier: break
    return {'result':'bounded properties passed', 'proof':'NOT exhaustive or independently audited',
            'depth':depth, 'tested_input_domain': domain,
            'states_explored':len(visited),'calls_attempted':attempted,
            'calls_accepted':accepted,'calls_rejected':rejected,
            'state_cap_reached':truncated,'resource_fields':asset_names,
            'resource_total':expected_assets}


def main(argv=None):
    ap=argparse.ArgumentParser(description='FORTE bounded state explorer; never a formal audit substitute')
    ap.add_argument('source')
    ap.add_argument('--depth',type=int,default=3)
    ap.add_argument('--state-cap',type=int,default=256)
    a=ap.parse_args(argv)
    program=compile_contract(Path(a.source).read_text(encoding='utf8'))
    print(json.dumps(explore(program,depth=a.depth,state_cap=a.state_cap),indent=2))

if __name__=='__main__': main()
