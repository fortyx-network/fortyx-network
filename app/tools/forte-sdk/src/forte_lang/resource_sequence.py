"""Bounded path-sensitive resource opcode sequence audit.

A review aid over compiler-verified bytecode, not a borrow/lifetime proof.
"""
from .contract import compile_contract, CompileError

RESOURCE_OPS = frozenset(('TAKE_RESOURCE', 'PUT_RESOURCE', 'MOVE_RESOURCE'))


def resource_sequence_report(source, max_states=256):
    if type(max_states) is not int or not 1 <= max_states <= 4096:
        raise ValueError('max_states must be an integer between 1 and 4096')
    try:
        program = compile_contract(source)
    except CompileError as exc:
        return {'ok': False, 'diagnostics': [{'code': 'FORTE-COMPILE', 'message': str(exc)}]}

    def walk(block, incoming):
        states = set(incoming)  # (resource_before_call, call_before_resource, seen_resource, seen_call, terminated)
        truncated = False
        for inst in block:
            op = inst[0]
            active = {s for s in states if not s[4]}
            ended = states - active
            if op == 'IF':
                a, ca = walk(inst[1], active)
                b, cb = walk(inst[2], active)
                states = ended | a | b
                truncated |= ca or cb
            elif op in ('SC_AND', 'SC_OR'):
                a, ca = walk(inst[1], active)
                states = ended | active | a
                truncated |= ca
            elif op == 'RETURN':
                states = ended | {(rb, cr, r, c, True) for rb, cr, r, c, _ in active}
            elif op in RESOURCE_OPS:
                states = ended | {(rb, cr or c, True, c, False) for rb, cr, r, c, _ in active}
            elif op == 'INVOKE':
                states = ended | {(rb or r, cr, r, True, False) for rb, cr, r, c, _ in active}
            else:
                states = ended | active
            if len(states) > max_states:
                # Keep a bounded deterministic subset, and always disclose loss of coverage.
                states = set(sorted(states, reverse=True)[:max_states])
                truncated = True
        return states, truncated

    functions = {}
    for name, fn in sorted(program['functions'].items()):
        states, truncated = walk(fn['code'], {(False, False, False, False, False)})
        functions[name] = {
            'resource_before_external_call': any(s[0] for s in states),
            'external_call_before_resource': any(s[1] for s in states),
            'resource_and_external_call_same_path': any(s[2] and s[3] for s in states),
            'abstract_states': len(states),
            'truncated': truncated,
        }
    return {'ok': True, 'contract': program['name'], 'functions': functions,
            'limitations': ['Opcode-level path approximation; branch conditions not proven feasible',
                            'State truncation can hide paths',
                            'No ownership balance, lifetime, interprocedural or exploit proof']}
