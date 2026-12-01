"""Conservative borrow report; lexical enforcement is in contract.Compiler."""
from .ir import verify_ir
from .contract import compile_contract, CompileError

def audit(ir):
    verify_ir(ir)
    warnings=[]
    for name,fn in ir['functions'].items():
        effects=fn.get('effects',{})
        if fn.get('visibility') == 'public' and effects.get('writes'):
            warnings.append({'function':name,'rule':'PUBLIC_STATE_WRITE','message':'Review caller authorization and state invariants'})
        if effects.get('calls'):
            warnings.append({'function':name,'rule':'EXTERNAL_CALL','message':'Review reentrancy and borrowed state across calls'})
    return {'contract':ir['contract'],'warnings':warnings,'proof':'not a borrow checker or ownership proof'}

def check_source(source):
    """Use the canonical compiler to enforce lexical state-field borrowing."""
    try:
        program = compile_contract(source)
        return {'ok': True, 'contract': program['name'], 'scope': 'lexical state-field borrows only', 'lifetime_inference': False}
    except CompileError as exc:
        return {'ok': False, 'error': str(exc), 'scope': 'lexical state-field borrows only'}


def safety_report(source):
    """Compiler-backed lexical borrow/linear resource gate for editor tooling.

    This is not a lifetime proof, whole-program analysis, or a formal audit.
    """
    result = check_source(source)
    if result['ok']:
        return {'ok': True, 'contract': result['contract'], 'diagnostics': [],
                'checks': ['lexical state borrow conflicts', 'linear resource consumption',
                           'resource state conservation at VM runtime'],
                'limitations': ['no general reference lifetimes', 'no interprocedural proof',
                                'runtime conservation requires execution']}
    error = result['error']
    lowered = error.lower()
    if 'borrow' in lowered:
        code = 'FORTE-BORROW'
    elif 'resource' in lowered or 'linear' in lowered:
        code = 'FORTE-RESOURCE'
    else:
        code = 'FORTE-COMPILE'
    return {'ok': False, 'diagnostics': [{'code': code, 'severity': 'error', 'message': error}],
            'checks': ['compiler rejection'],
            'limitations': ['compiler errors do not constitute a formal security proof']}


def _flatten_instructions(code):
    """Walk compiler-verified nested control-flow blocks without executing them."""
    pending = [code]
    while pending:
        block = pending.pop()
        for instruction in block:
            yield instruction
            if instruction[0] == 'IF':
                pending.extend((instruction[1], instruction[2]))
            elif instruction[0] in ('SC_AND', 'SC_OR'):
                pending.append(instruction[1])


def effect_risk_report(source):
    """Conservative opcode-level review hints, never a vulnerability proof.

    Detects whether external calls and local state mutations coexist in a
    function, including nested branches. It deliberately does not claim that
    their execution order is reachable or exploitable.
    """
    base = effect_report(source)
    if not base['ok']:
        return base
    program = compile_contract(source)
    findings = []
    for name, fn in sorted(program['functions'].items()):
        opcodes = [inst[0] for inst in _flatten_instructions(fn['code'])]
        external = 'INVOKE' in opcodes
        state_write = any(op in ('STORE_STATE', 'MOVE_RESOURCE', 'TAKE_RESOURCE', 'PUT_RESOURCE') for op in opcodes)
        if external and state_write:
            findings.append({'function': name, 'rule': 'EXTERNAL_CALL_WITH_STATE_MUTATION',
                             'severity': 'warning', 'message': 'Review reentrancy and state consistency across external calls'})
        if fn['visibility'] == 'public' and state_write:
            findings.append({'function': name, 'rule': 'PUBLIC_STATE_MUTATION',
                             'severity': 'info', 'message': 'Review access controls for public state mutation'})
    return {'ok': True, 'contract': base['contract'], 'functions': base['functions'],
            'findings': findings, 'limitations': [
                'Opcode presence is path-insensitive and not a proof of reachability',
                'No authorization, interprocedural, or reentrancy exploit proof']}

def effect_report(source):
    """Compiler-verified, deterministic per-function state access summary.

    The report is a conservative review aid, not a proof of authorization,
    lifetime safety, or freedom from reentrancy.
    """
    try:
        program = compile_contract(source)
    except CompileError as exc:
        return {'ok': False, 'diagnostics': [{'severity': 'error', 'code': 'FORTE-COMPILE',
                                               'message': str(exc)}], 'functions': {},
                'limitations': ['source did not compile']}
    # Legacy v1 omits effect metadata; recompute from verified bytecode.
    from .contract import analyze_effects
    functions = {}
    for name, fn in sorted(program['functions'].items()):
        effects = fn.get('effects') or analyze_effects(fn['code'])
        external = sorted(x for x in effects['writes'] if x.startswith('@external:'))
        state_writes = sorted(x for x in effects['writes'] if not x.startswith('@external:'))
        warnings = []
        if external:
            warnings.append('External contract invocation requires reentrancy and authorization review')
        if fn['visibility'] == 'public' and state_writes:
            warnings.append('Public state mutation requires caller authorization review')
        functions[name] = {'visibility': fn['visibility'], 'reads': list(effects['reads']),
                           'writes': state_writes, 'external_calls': external,
                           'events': list(effects['events']), 'warnings': warnings}
    return {'ok': True, 'contract': program['name'], 'functions': functions,
            'diagnostics': [], 'limitations': [
                'Static effect summary only; no interprocedural or lifetime proof',
                'External-call safety and caller authorization require manual review']}


def control_flow_effect_report(source, max_paths=256):
    """Branch-aware, bounded review of external calls and state mutations.

    Paths are opcode-level approximations: expressions, early returns and
    runtime feasibility are not modeled. Truncation is explicitly reported.
    """
    if type(max_paths) is not int or not 1 <= max_paths <= 4096:
        raise ValueError('max_paths must be an integer between 1 and 4096')
    try:
        program = compile_contract(source)
    except CompileError as exc:
        return {'ok': False, 'diagnostics': [{'code': 'FORTE-COMPILE', 'message': str(exc)}]}

    def advance(block, paths):
        truncated = False
        for inst in block:
            op = inst[0]
            if op == 'IF':
                left, left_cut = advance(inst[1], paths)
                right, right_cut = advance(inst[2], paths)
                paths = list(dict.fromkeys(left + right))
                truncated |= left_cut or right_cut
            elif op in ('SC_AND', 'SC_OR'):
                branch, cut = advance(inst[1], paths)
                paths = list(dict.fromkeys(paths + branch))
                truncated |= cut
            else:
                external = op == 'INVOKE'
                write = op in ('STORE_STATE', 'MOVE_RESOURCE', 'TAKE_RESOURCE', 'PUT_RESOURCE')
                if external or write:
                    paths = [(a or external, b or write) for a, b in paths]
            paths = list(dict.fromkeys(paths))
            if len(paths) > max_paths:
                paths = paths[:max_paths]
                truncated = True
        return paths, truncated

    results = {}
    for name, fn in sorted(program['functions'].items()):
        paths, truncated = advance(fn['code'], [(False, False)])
        results[name] = {
            'possible_external_call_and_state_write': any(a and b for a, b in paths),
            'possible_external_call': any(a for a, _ in paths),
            'possible_state_write': any(b for _, b in paths),
            'approximated_paths': len(paths),
            'truncated': truncated,
        }
    return {'ok': True, 'contract': program['name'], 'functions': results,
            'limitations': ['Branch-sensitive opcode approximation only',
                            'Return and expression feasibility not modeled',
                            'Truncated paths may omit risks; not a security proof']}


def termination_aware_effect_report(source, max_states=256):
    """Bounded branch-aware effect audit with explicit RETURN termination.

    Tracks whether an external invocation and a state mutation can occur on
    the same approximate execution path. Does not infer condition feasibility,
    expression semantics, or cross-contract behavior.
    """
    if type(max_states) is not int or not 1 <= max_states <= 4096:
        raise ValueError('max_states must be an integer between 1 and 4096')
    try:
        program = compile_contract(source)
    except CompileError as exc:
        return {'ok': False, 'diagnostics': [{'code': 'FORTE-COMPILE', 'message': str(exc)}]}

    def walk(code, incoming):
        states = set(incoming)  # (external, write, terminated)
        truncated = False
        for inst in code:
            op = inst[0]
            active = {s for s in states if not s[2]}
            ended = states - active
            if op == 'IF':
                a, ac = walk(inst[1], active)
                b, bc = walk(inst[2], active)
                states = ended | a | b
                truncated |= ac or bc
            elif op in ('SC_AND', 'SC_OR'):
                a, ac = walk(inst[1], active)
                states = ended | active | a
                truncated |= ac
            elif op == 'RETURN':
                states = ended | {(e, w, True) for e, w, _ in active}
            else:
                external = op == 'INVOKE'
                write = op in ('STORE_STATE', 'MOVE_RESOURCE', 'TAKE_RESOURCE', 'PUT_RESOURCE')
                states = ended | {(e or external, w or write, False) for e, w, _ in active}
            if len(states) > max_states:
                states = set(sorted(states)[:max_states])
                truncated = True
        return states, truncated

    functions = {}
    for name, fn in sorted(program['functions'].items()):
        states, truncated = walk(fn['code'], {(False, False, False)})
        functions[name] = {
            'possible_external_call_and_state_write': any(e and w for e, w, _ in states),
            'possible_external_call': any(e for e, _, _ in states),
            'possible_state_write': any(w for _, w, _ in states),
            'terminated_paths': sum(t for _, _, t in states),
            'approximated_states': len(states),
            'truncated': truncated,
        }
    return {'ok': True, 'contract': program['name'], 'functions': functions,
            'limitations': ['Branch conditions and expression feasibility are not proven',
                            'State cap can truncate possible paths',
                            'No interprocedural lifetime, authorization or exploit proof']}


def ordered_effect_report(source):
    """Conservative, termination-aware ordering audit for external calls and writes.

    Tracks two risk orders independently, with branch joins and early returns.
    The finite state domain is bounded (at most 32 states), so no path-cap
    truncation is necessary. Conditions and expression feasibility are unknown.
    """
    try:
        program = compile_contract(source)
    except CompileError as exc:
        return {'ok': False, 'diagnostics': [{'code': 'FORTE-COMPILE', 'message': str(exc)}]}

    # seen_external, seen_write, external_then_write, write_then_external, terminated
    def walk(block, states):
        for inst in block:
            op = inst[0]
            active = {s for s in states if not s[4]}
            ended = states - active
            if not active:
                states = ended
            elif op == 'IF':
                states = ended | walk(inst[1], active) | walk(inst[2], active)
            elif op in ('SC_AND', 'SC_OR'):
                states = ended | active | walk(inst[1], active)
            elif op == 'RETURN':
                states = ended | {(e, w, ew, we, True) for e, w, ew, we, _ in active}
            elif op == 'INVOKE':
                states = ended | {(True, w, ew, we or w, False) for e, w, ew, we, _ in active}
            elif op in ('STORE_STATE', 'MOVE_RESOURCE', 'TAKE_RESOURCE', 'PUT_RESOURCE'):
                states = ended | {(e, True, ew or e, we, False) for e, w, ew, we, _ in active}
            else:
                states = ended | active
        return states

    functions = {}
    for name, fn in sorted(program['functions'].items()):
        states = walk(fn['code'], {(False, False, False, False, False)})
        functions[name] = {
            'external_call_before_state_write': any(s[2] for s in states),
            'state_write_before_external_call': any(s[3] for s in states),
            'both_on_same_approximate_path': any(s[2] or s[3] for s in states),
            'abstract_states': len(states),
        }
    return {'ok': True, 'contract': program['name'], 'functions': functions,
            'limitations': ['Branch feasibility and expression side effects are not proven',
                            'No interprocedural or reentrancy exploit proof',
                            'Not a substitute for a complete borrow checker']}
