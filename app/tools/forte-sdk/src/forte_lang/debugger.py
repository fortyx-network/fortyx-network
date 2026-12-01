"""Offline deterministic FORTE VM trace and replay utilities.

Trace entries are emitted *before* each instruction. No secrets, stack values,
local values, or mutable storage are exposed by the execution hook.
"""
from .contract import compile_contract, execute_contract_result, MAX_GAS
from copy import deepcopy


def debug_run(source, function, args, *, caller, owner, block_height=1,
              storage=None, gas_limit=MAX_GAS, max_steps=2048):
    if type(max_steps) is not int or not 1 <= max_steps <= 100_000:
        raise ValueError('max_steps must be between 1 and 100000')
    program = compile_contract(source)
    if storage is None:
        storage = {name: spec['initial'] for name, spec in program['state'].items()}
    # Preserve the caller's initial state, even if the execution fails.
    initial = deepcopy(storage)
    storage = deepcopy(storage)
    initial_storage = deepcopy(storage)
    trace = []
    total_steps = 0

    def hook(step):
        nonlocal total_steps
        total_steps += 1
        if len(trace) < max_steps:
            trace.append(dict(step))

    try:
        final, gas, result, events = execute_contract_result(
            program, storage, function, args, caller=caller, owner=owner,
            block_height=block_height, gas_limit=gas_limit, trace_hook=hook)
        return {'ok': True, 'trace': trace, 'gas_used': gas,
                'initial_storage': initial, 'final_storage': final,
                'return_value': result, 'events': events,
                'total_steps': total_steps, 'trace_truncated': total_steps > len(trace)}
    except Exception as exc:
        return {'ok': False, 'trace': trace, 'error': str(exc),
                'initial_storage': initial, 'rollback': True,
                'total_steps': total_steps, 'trace_truncated': total_steps > len(trace)}


def replay_trace(result, *, breakpoints=(), start=0, limit=100):
    """Return a bounded, deterministic trace page and matching opcode breakpoints.

    This is offline trace replay, NOT a live pause/resume debugger. Breakpoints
    match exact opcode names; no code is executed by this function.
    """
    if not isinstance(result, dict) or not isinstance(result.get('trace'), list):
        raise ValueError('invalid trace result')
    if type(start) is not int or start < 0 or type(limit) is not int or not 1 <= limit <= 1000:
        raise ValueError('invalid replay window')
    if not isinstance(breakpoints, (list, tuple, set, frozenset)) or not all(isinstance(x, str) for x in breakpoints):
        raise ValueError('breakpoints must be opcode names')
    steps = result['trace'][start:start + limit]
    names = set(breakpoints)
    return {'steps': steps, 'start': start, 'next': start + len(steps),
            'has_more': start + len(steps) < len(result['trace']),
            'breakpoint_hits': [start + i for i, step in enumerate(steps)
                                if step.get('opcode') in names],
            'trace_truncated': bool(result.get('trace_truncated', False))}


class TraceSession:
    """Bounded offline trace cursor with forward/back and opcode breakpoints.

    Does not pause the live VM or expose runtime stack variables.
    """
    def __init__(self, result):
        if not isinstance(result, dict) or not isinstance(result.get('trace'), list):
            raise ValueError('invalid trace result')
        if len(result['trace']) > 100_000:
            raise ValueError('trace too large')
        self.result = result
        self.index = 0

    def current(self):
        trace = self.result['trace']
        return {'index': self.index, 'step': trace[self.index] if self.index < len(trace) else None,
                'total': len(trace), 'truncated': bool(self.result.get('trace_truncated', False))}

    def step(self, delta=1):
        if type(delta) is not int or abs(delta) > 100_000:
            raise ValueError('invalid step delta')
        self.index = max(0, min(len(self.result['trace']), self.index + delta))
        return self.current()

    def run_to(self, opcodes):
        if not isinstance(opcodes, (list, tuple, set, frozenset)) or not opcodes or not all(isinstance(x, str) for x in opcodes):
            raise ValueError('invalid breakpoint opcodes')
        for index in range(self.index + 1, len(self.result['trace'])):
            if self.result['trace'][index].get('opcode') in opcodes:
                self.index = index
                return self.current()
        self.index = len(self.result['trace'])
        return self.current()
