"""Safe offline trace inspection helpers; no VM execution or chain side effects."""
from __future__ import annotations


def inspect_trace(result, *, offset=0, limit=100, opcode=None):
    """Return a bounded page of captured VM trace entries.

    The trace may be truncated by the original recorder; this function never
    assumes an omitted instruction was executed or that gas is monotonic.
    """
    if type(result) is not dict or type(result.get("trace")) is not list:
        raise ValueError("invalid debug result")
    if type(offset) is not int or offset < 0:
        raise ValueError("offset must be nonnegative integer")
    if type(limit) is not int or not 1 <= limit <= 1000:
        raise ValueError("limit must be between 1 and 1000")
    if opcode is not None and (type(opcode) is not str or len(opcode) > 128):
        raise ValueError("invalid opcode filter")
    trace = result["trace"]
    if len(trace) > 100000:
        raise ValueError("trace too large")
    for entry in trace:
        if type(entry) is not dict:
            raise ValueError("invalid trace entry")
    indices = [i for i, step in enumerate(trace) if opcode is None or step.get("op") == opcode or step.get("opcode") == opcode]
    selected = indices[offset:offset+limit]
    return {
        "total_matches": len(indices),
        "offset": offset,
        "next_offset": offset + len(selected) if offset + len(selected) < len(indices) else None,
        "items": [{"trace_index": i, "step": trace[i].copy()} for i in selected],
        "trace_truncated": bool(result.get("trace_truncated", False)),
        "execution_ok": result.get("ok"),
    }


def compare_storage(result):
    """Describe changes between initial and final storage for successful runs."""
    if type(result) is not dict or result.get("ok") is not True:
        raise ValueError("storage diff requires successful debug run")
    before, after = result.get("initial_storage"), result.get("final_storage")
    if type(before) is not dict or type(after) is not dict:
        raise ValueError("missing storage snapshots")
    changes = []
    for key in sorted(set(before) | set(after)):
        if key not in before or key not in after or before[key] != after[key]:
            changes.append({"field": key, "before": before.get(key), "after": after.get(key),
                            "added": key not in before, "removed": key not in after})
    return {"changes": changes, "count": len(changes)}
