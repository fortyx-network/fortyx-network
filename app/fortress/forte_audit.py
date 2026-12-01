"""Conservative FORTE v3 audit and bounded exhaustive state exploration.

This is NOT a formal proof for arbitrary inputs or an independent audit.
It checks finite argument/caller/state combinations, deterministic replay,
resource conservation, gas, and simple call-graph risks.
"""
from __future__ import annotations

import copy
import itertools
import json
from collections import deque
from .crypto import canonical, digest
from .forte_contract import (verify_program, execute_contract_result, typed, ContractFault,
                             U64_MAX, _flatten_code)

OWNER = 'fort1' + '1'*40
OUTSIDER = 'fort1' + '2'*40


def audit_program(program: dict, *, registry: dict | None = None) -> dict:
    verify_program(program)
    findings = []
    methods = {}
    for method, fn in sorted(program['functions'].items()):
        effects = fn.get('effects', {'reads':[], 'writes':[], 'events':[]})
        calls = []
        for op in _flatten_code(fn['code']):
            if op[0] == 'INVOKE':
                calls.append({'target':op[1], 'method':op[2], 'arg_types':op[3]})
                if registry is not None:
                    target=registry.get(op[1])
                    if target is None or op[2] not in target['program']['functions']:
                        findings.append({'severity':'warning','code':'UNKNOWN_CALLEE',
                                         'function':method,'detail':'callee not resolved in registry'})
                    else:
                        callee=target['program']['functions'][op[2]]
                        declared = {n:t for n,t in op[3]}
                        if declared != callee['params']:
                            findings.append({'severity':'error','code':'ABI_MISMATCH',
                                             'function':method,'detail':'target ABI does not match'})
            if op[0] == 'DIV':
                findings.append({'severity':'info','code':'DIVISION_RUNTIME_CHECK',
                                 'function':method,'detail':'zero divisors are rejected by VM'})
        if fn.get('visibility') == 'public' and calls:
            findings.append({'severity':'review','code':'PUBLIC_EXTERNAL_CALL',
                             'function':method,'detail':'review trust assumptions for public external calls'})
        methods[method]={'visibility':fn['visibility'], 'effects':effects, 'calls':calls}
    return {'program_hash':program['code_hash'], 'program_version':program['version'],
            'verified_bytecode':True,'methods':methods, 'findings':findings,
            'scope':'finite static checks; not a whole-program safety proof'}


def _inputs(params: dict, domain: tuple[int, ...]):
    vals=[]
    for typ in params.values():
        vals.append(domain if typ == 'u64' else (False, True) if typ == 'bool' else (OWNER, OUTSIDER))
    for each in itertools.product(*vals):
        yield dict(zip(params, each))


def bounded_model_check(program: dict, *, depth: int = 2, domain=(0,1,2,10),
                        max_states: int = 256, max_probes: int = 2000) -> dict:
    verify_program(program)
    if type(depth) is not int or not 0 <= depth <= 5:
        raise ValueError('depth must be 0..5')
    if type(max_probes) is not int or not 1 <= max_probes <= 50000:
        raise ValueError('max_probes must be 1..50000')
    domain=tuple(domain)
    if not domain or len(domain)>16 or any(not typed(x,'u64') for x in domain):
        raise ValueError('invalid finite model domain')
    initial = {k:copy.deepcopy(v['initial']) for k,v in program['state'].items()}
    resources=[k for k,v in program['state'].items() if v['type']=='resource']
    original_supply=sum(initial[k] for k in resources)
    queue=deque([(initial,0)])
    visited={canonical(initial)}
    probes=0; valid=0; rejected=0; truncated=False
    methods=sorted(program['functions'])
    while queue:
        state, level=queue.popleft()
        if level>=depth: continue
        for method in methods:
            signature=program['functions'][method]
            for args in _inputs(signature['params'],domain):
                for caller in (OWNER, OUTSIDER):
                    if probes >= max_probes: truncated=True; break
                    probes+=1
                    try:
                        a,gas,value,events=execute_contract_result(program,state,method,args,caller=caller,
                            owner=OWNER,block_height=level+1,gas_limit=2048)
                        b,gas_b,value_b,events_b=execute_contract_result(program,state,method,args,caller=caller,
                            owner=OWNER,block_height=level+1,gas_limit=2048)
                    except ContractFault:
                        rejected+=1
                        continue
                    if (a,gas,value,events)!=(b,gas_b,value_b,events_b):
                        raise AssertionError('deterministic execution violated')
                    if sum(a[k] for k in resources)!=original_supply:
                        raise AssertionError('linear supply invariant violated')
                    if signature.get('mode') == 'view' and a!=state:
                        raise AssertionError('view wrote state')
                    if not 0<=gas<=2048:
                        raise AssertionError('gas violation')
                    valid+=1
                    key=canonical(a)
                    if key not in visited:
                        if len(visited)>=max_states:
                            truncated=True
                        else:
                            visited.add(key)
                            queue.append((a,level+1))
                if truncated: break
            if truncated: break
        if truncated: break
    return {'program_hash': program['code_hash'], 'depth':depth, 'domain':list(domain),
            'states_seen':len(visited), 'probes':probes, 'valid':valid, 'rejected':rejected,
            'truncated':truncated, 'checked_properties':['determinism','resource_conservation','view_purity','gas_bounds'],
            'scope':'bounded enumeration only; no exhaustive unbounded formal proof'}
