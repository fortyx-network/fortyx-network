"""Bounded, offline trace navigation. Never resumes or mutates a VM."""
from __future__ import annotations


def _validated_trace(result):
    if type(result) is not dict or type(result.get('trace')) is not list:
        raise ValueError('invalid debug result')
    trace = result['trace']
    if len(trace) > 100_000 or any(type(step) is not dict for step in trace):
        raise ValueError('invalid trace entries')
    return trace


def navigate(result, *, cursor=0, direction='next', breakpoints=()):
    """Find next/previous recorded instruction, optionally stopping at an opcode.

    Cursor is a zero-based trace index. Returns None at a boundary. Breakpoints
    are exact opcode strings. A truncated trace is never treated as complete.
    """
    trace = _validated_trace(result)
    if type(cursor) is not int or cursor < 0 or (trace and cursor >= len(trace)):
        raise ValueError('invalid cursor')
    if direction not in ('next', 'previous'):
        raise ValueError('invalid direction')
    if not isinstance(breakpoints, (tuple, list, set, frozenset)) or any(type(b) is not str or not b or len(b) > 128 for b in breakpoints):
        raise ValueError('invalid breakpoints')
    if not trace:
        return {'cursor': None, 'step': None, 'trace_truncated': bool(result.get('trace_truncated'))}
    stride = 1 if direction == 'next' else -1
    allowed = set(breakpoints)
    index = cursor + stride
    while 0 <= index < len(trace):
        step = trace[index]
        if not allowed or step.get('opcode', step.get('op')) in allowed:
            return {'cursor': index, 'step': step.copy(), 'trace_truncated': bool(result.get('trace_truncated'))}
        index += stride
    return {'cursor': None, 'step': None, 'trace_truncated': bool(result.get('trace_truncated'))}


def trace_statistics(result):
    """Aggregate recorded steps without claiming omitted steps or gas precision."""
    trace = _validated_trace(result)
    counts = {}
    for step in trace:
        op = step.get('opcode', step.get('op', '<unknown>'))
        if type(op) is not str:
            op = '<unknown>'
        counts[op] = counts.get(op, 0) + 1
    return {'recorded_steps': len(trace), 'total_steps': result.get('total_steps'),
            'trace_truncated': bool(result.get('trace_truncated')),
            'opcode_counts': dict(sorted(counts.items()))}
