"""Bounded, branch-aware resource-operation report over verified FORTE bytecode.

This reports operations, not balances, runtime feasibility or lifetime proofs.
"""
from .contract import compile_contract, CompileError

RESOURCE_OPS = ('TAKE_RESOURCE', 'PUT_RESOURCE', 'MOVE_RESOURCE')


def resource_flow_report(source, max_paths=256):
    if type(max_paths) is not int or not 1 <= max_paths <= 4096:
        raise ValueError('max_paths must be an integer between 1 and 4096')
    try:
        program = compile_contract(source)
    except CompileError as exc:
        return {'ok': False, 'diagnostics': [{'code': 'FORTE-COMPILE', 'message': str(exc)}]}

    def walk(block, states):
        truncated = False
        for inst in block:
            op = inst[0]
            active = {s for s in states if not s[2]}
            ended = states - active
            if op == 'IF':
                left, cut_l = walk(inst[1], active)
                right, cut_r = walk(inst[2], active)
                states = ended | left | right
                truncated |= cut_l or cut_r
            elif op in ('SC_AND', 'SC_OR'):
                branch, cut = walk(inst[1], active)
                states = ended | active | branch
                truncated |= cut
            elif op == 'RETURN':
                states = ended | {(ops, external, True) for ops, external, _ in active}
            elif op in RESOURCE_OPS:
                states = ended | {(ops | {op}, external, False) for ops, external, _ in active}
            elif op == 'INVOKE':
                states = ended | {(ops, True, False) for ops, _, _ in active}
            else:
                states = ended | active
            if len(states) > max_paths:
                states = set(sorted(states, key=lambda s: (tuple(sorted(s[0])), s[1], s[2]))[:max_paths])
                truncated = True
        return states, truncated

    functions = {}
    for name, fn in sorted(program['functions'].items()):
        states, truncated = walk(fn['code'], {(frozenset(), False, False)})
        functions[name] = {
            'possible_operations': sorted(set().union(*(s[0] for s in states))),
            'resource_and_external_call_on_same_path': any(ops and external for ops, external, _ in states),
            'terminated_paths': sum(1 for _, _, ended in states if ended),
            'abstract_states': len(states),
            'truncated': truncated,
        }
    return {'ok': True, 'contract': program['name'], 'functions': functions,
            'limitations': ['Operation presence does not prove balances or reachability',
                            'State cap may truncate possible paths',
                            'No interprocedural ownership or lifetime proof']}
