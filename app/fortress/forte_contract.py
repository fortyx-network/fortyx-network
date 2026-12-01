"""FORTE Contract VM 0.6: bounded, typed, deterministic state-machine DSL.

All execution happens in a tiny closed bytecode interpreter; never eval/exec Python.
No loops, dynamic calls, recursion, unbounded allocations, floats or host IO.
The compiler and verifier are separate: validation rechecks *untrusted on-chain code*.
This is an experimental VM and is NOT formally verified or audited.
"""
from __future__ import annotations

import copy
import hashlib
import re
from dataclasses import dataclass
from .crypto import digest

U64_MAX = 2**64 - 1
TYPES = ('u64', 'bool', 'address')
STATE_TYPES = (*TYPES, 'resource')
ADDRESS_RE = re.compile(r'fort1[0-9a-f]{40}\Z')
NAME_RE = re.compile(r'[A-Za-z_][A-Za-z_0-9]{0,63}\Z')
CONTEXT = {'caller': 'address', 'block_height': 'u64'}
MAX_SOURCE = 32_768
MAX_TOKENS = 4096
MAX_FIELDS = 32
MAX_FUNCTIONS = 24
MAX_EVENTS = 16
MAX_EVENT_FIELDS = 6
MAX_EVENTS_PER_CALL = 16
MAX_INVARIANTS = 16
MAX_INVARIANT_GAS = 1024
MAX_INSTRUCTIONS = 512
MAX_NESTING = 5
MAX_GAS = 2048
MAX_STACK = 64
RESERVED = {'contract', 'state', 'fn', 'pub', 'view', 'event', 'emit', 'return', 'invariant', 'let', 'set', 'require',
            'if', 'else', 'true', 'false', 'u64', 'bool', 'address', 'resource', 'move', 'balance', 'take', 'put', 'invoke', 'borrow', 'borrow_mut', 'signatures', 'parallel', 'auto', 'compact_proof', 'prefer', 'fn_dsa_1024', *CONTEXT}


class CompileError(ValueError):
    pass


class ContractFault(ValueError):
    pass


def typed(value, kind):
    return ((kind == 'u64' and type(value) is int and 0 <= value <= U64_MAX) or
            (kind == 'bool' and type(value) is bool) or
            (kind == 'resource' and type(value) is int and 0 <= value <= U64_MAX) or
            (kind == 'address' and type(value) is str and ADDRESS_RE.fullmatch(value) is not None))


def identifier(token):
    return type(token) is str and NAME_RE.fullmatch(token) and token not in RESERVED


def derived_address(owner: str, nonce: int) -> str:
    if type(owner) is not str or not ADDRESS_RE.fullmatch(owner) or type(nonce) is not int or not 1 <= nonce <= 2**63-1:
        raise ContractFault('invalid contract creation identity')
    payload = f'FORTRESS/FORTE/CONTRACT/V1\0{owner}\0{nonce}'.encode()
    return 'fort1' + hashlib.sha3_256(payload).hexdigest()[:40]


# Lexically bounded, with explicit rejection of unknown tokens and unterminated strings.
_TOKEN = re.compile(r'\s+|//[^\n]*|/\*[\s\S]*?\*/|"[^"\n]*"|\d+|[A-Za-z_][A-Za-z_0-9]*|&&|\|\||<=|>=|==|!=|->|[{}();,:.=+*/%<>!-]')


def tokenize(source):
    if type(source) is not str or len(source.encode('utf-8')) > MAX_SOURCE:
        raise CompileError('FORTE source too large')
    tokens = []
    pos = 0
    while pos < len(source):
        match = _TOKEN.match(source, pos)
        if not match:
            raise CompileError(f'FORTE invalid token at offset {pos}')
        tok = match.group()
        if not tok.isspace() and not tok.startswith('//') and not tok.startswith('/*'):
            tokens.append(tok)
            if len(tokens) > MAX_TOKENS:
                raise CompileError('FORTE token budget exceeded')
        pos = match.end()
    return tokens


@dataclass
class Code:
    typ: str
    ops: list[list]


class Compiler:
    def __init__(self, source):
        self.toks = tokenize(source)
        self.pos = 0
        self.fields = {}
        self.functions = {}
        self.events = {}
        self.invariants = []
        self.extended = False
        self.v3_used = False
        self.signature_policy = None
        self.parallel_policy = None
        self.compact_proof_profile = None
        self.function_return = None
        self.function_view = False
        self._expr_depth = 0
        # Lexically scoped reference capabilities; no reference escapes to runtime.
        self._borrow_stack = []

    def peek(self):
        return self.toks[self.pos] if self.pos < len(self.toks) else None

    def take(self):
        if self.pos >= len(self.toks):
            raise CompileError('unexpected end of FORTE source')
        t = self.toks[self.pos]
        self.pos += 1
        return t

    def eat(self, expected):
        if self.peek() == expected:
            self.pos += 1
            return True
        return False

    def need(self, expected):
        if not self.eat(expected):
            raise CompileError(f'expected {expected}, got {self.peek()}')

    def name(self):
        n = self.take()
        if not identifier(n):
            raise CompileError(f'invalid or reserved identifier {n}')
        return n

    def type(self, *, allow_resource=False):
        t = self.take()
        if t not in (STATE_TYPES if allow_resource else TYPES):
            raise CompileError(f'unknown type {t}')
        return t

    def literal(self):
        t = self.take()
        if t == 'true': return True, 'bool'
        if t == 'false': return False, 'bool'
        if t.isascii() and t.isdecimal():
            n = int(t)
            if n > U64_MAX:
                raise CompileError('u64 literal overflow')
            return n, 'u64'
        if t.startswith('"') and t.endswith('"') and ADDRESS_RE.fullmatch(t[1:-1]):
            return t[1:-1], 'address'
        raise CompileError('state initializer must be a typed literal')

    def compile(self):
        self.need('contract')
        name = self.name()
        self.need('{')
        seen_func = False
        while not self.eat('}'):
            if self.peek() is None:
                raise CompileError('missing contract closing brace')
            if self.eat('signatures'):
                if seen_func:
                    raise CompileError('signature policies must precede functions')
                if self.eat('auto'):
                    if self.signature_policy is not None:
                        raise CompileError('duplicate signatures auto policy')
                    self.need(';')
                    self.signature_policy = 'auto'
                elif self.eat('compact_proof'):
                    if self.compact_proof_profile is not None:
                        raise CompileError('duplicate compact_proof policy')
                    self.need('prefer'); self.need('fn_dsa_1024'); self.need(';')
                    # A future-only preference, NOT permission to verify FN signatures.
                    self.compact_proof_profile = 'prefer_fn_dsa_1024'
                else:
                    raise CompileError('unsupported signatures directive')
                self.extended = True
            elif self.eat('parallel'):
                if seen_func or self.parallel_policy is not None:
                    raise CompileError('parallel policy must appear once before functions')
                self.need('auto'); self.need(';')
                self.parallel_policy = 'auto'
                self.extended = True
            elif self.eat('state'):
                if seen_func: raise CompileError('state declarations must precede functions')
                field = self.name()
                if field in self.fields: raise CompileError('duplicate state field')
                self.need(':'); typ = self.type(allow_resource=True); self.need('=')
                initial, actual = self.literal()
                if typ != actual and not (typ == 'resource' and actual == 'u64'): raise CompileError('state initializer type mismatch')
                self.need(';')
                self.fields[field] = {'type': typ, 'initial': initial}
                if len(self.fields) > MAX_FIELDS: raise CompileError('too many state fields')
            elif self.eat('invariant'):
                self.extended = True
                if seen_func: raise CompileError('invariants must precede functions')
                self.need('(')
                condition = self.expr({})
                self.need(')'); self.need(';')
                if condition.typ != 'bool': raise CompileError('invariant must be boolean')
                if any(inst[0]=='LOAD_CTX' for inst in condition.ops):
                    raise CompileError('invariants must depend only on contract state')
                if any(inst[0]=='LOAD_CTX' for inst in _flatten_code(condition.ops)):
                    raise CompileError('invariants cannot use caller or block height')
                self.invariants.append(condition.ops + [['REQUIRE']])
                if len(self.invariants) > MAX_INVARIANTS: raise CompileError('too many invariants')
            elif self.eat('event'):
                self.extended = True
                if seen_func: raise CompileError('event declarations must precede functions')
                event_name = self.name()
                if event_name in self.events or event_name in self.fields:
                    raise CompileError('duplicate event name')
                self.need('(')
                event_fields = {}
                if not self.eat(')'):
                    while True:
                        field = self.name()
                        if field in event_fields: raise CompileError('duplicate event field')
                        self.need(':'); event_fields[field] = self.type()
                        if len(event_fields) > MAX_EVENT_FIELDS: raise CompileError('too many event fields')
                        if self.eat(')'): break
                        self.need(',')
                self.need(';')
                self.events[event_name] = [[name, kind] for name, kind in event_fields.items()]
                if len(self.events) > MAX_EVENTS: raise CompileError('too many event declarations')
            else:
                seen_func = True
                public = self.eat('pub')
                view = self.eat('view')
                if view: self.extended = True
                self.need('fn')
                fun = self.name()
                if fun in self.fields or fun in self.functions or fun in self.events: raise CompileError('duplicate name')
                self.need('(')
                params = {}
                if not self.eat(')'):
                    while True:
                        p = self.name()
                        if p in params or p in self.fields: raise CompileError('duplicate parameter')
                        self.need(':'); params[p] = self.type()
                        if len(params) > 8: raise CompileError('too many parameters')
                        if self.eat(')'): break
                        self.need(',')
                result_type = None
                if self.eat('->'):
                    self.extended = True
                    result_type = self.type()
                self._borrow_stack = []
                self.function_return = result_type
                self.function_view = view
                env = {p: ('arg', t) for p, t in params.items()}
                declared = set(params) | set(self.fields)
                code = self.block(env, declared, depth=0, live=set())
                if result_type is not None and not always_returns(code):
                    raise CompileError('typed function must return on every path')
                effects = analyze_effects(code)
                if view and (effects['writes'] or effects['events']):
                    raise CompileError('view functions cannot mutate state or emit events')
                self.functions[fun] = {'visibility': 'public' if public else 'owner',
                                       'params': params, 'code': code, 'return_type': result_type,
                                       'mode': 'view' if view else 'write', 'effects': effects}
                if len(self.functions) > MAX_FUNCTIONS: raise CompileError('too many functions')
        if self.peek() is not None: raise CompileError('trailing FORTE source')
        if not self.functions: raise CompileError('contract needs at least one function')
        if self.extended:
            version = (5 if self.compact_proof_profile is not None else 4) if self.signature_policy is not None or self.parallel_policy is not None or self.compact_proof_profile is not None else (3 if self.v3_used else 2)
            program = {'version': version, 'name': name, 'state': self.fields,
                       'events': self.events, 'invariants': self.invariants, 'functions': self.functions}
            if version in (4, 5):
                # v4/v5 programs MUST carry both manifests. Unset parallel defaults
                # to the same safe auto scheduler; signatures requires opt-in.
                if self.signature_policy != 'auto':
                    raise CompileError('v4 requires explicit signatures auto declaration')
                program['signatures'] = self.signature_policy
                program['parallel'] = self.parallel_policy or 'auto'
                if version == 5:
                    program['compact_proof'] = self.compact_proof_profile
        else:
            legacy_functions = {n: {k: ent[k] for k in ('visibility', 'params', 'code')}
                                for n, ent in self.functions.items()}
            program = {'version': 1, 'name': name, 'state': self.fields,
                       'functions': legacy_functions}
        program['code_hash'] = digest(program)
        verify_program(program)
        return program

    def _guard_write(self, *fields):
        # Shared borrows freeze their field. An exclusive mutable borrow
        # permits writes only inside its own lexical scope.
        for field in fields:
            if any(name == field and mode == 'shared' for name, mode in self._borrow_stack):
                raise CompileError('cannot mutate state while immutably borrowed: ' + field)

    def block(self, env, declared, depth, live):
        if depth > MAX_NESTING: raise CompileError('too deeply nested')
        self.need('{')
        code = []
        while not self.eat('}'):
            if self.peek() is None: raise CompileError('unterminated block')
            if self.peek() in ('borrow', 'borrow_mut'):
                # Compile-time lexical scopes, no pointer/reference escapes.
                mode = 'exclusive' if self.take() == 'borrow_mut' else 'shared'
                field = self.name()
                if field not in self.fields:
                    raise CompileError('borrow requires an existing state field')
                if mode == 'exclusive' and self.function_view:
                    raise CompileError('view cannot take exclusive borrow')
                # Multiple immutable borrows may coexist; an exclusive borrow
                # conflicts with every existing borrow of the same state field.
                if any(name == field and (mode == 'exclusive' or held == 'exclusive')
                       for name, held in self._borrow_stack):
                    raise CompileError('conflicting state field borrow: ' + field)
                self.extended = True
                self._borrow_stack.append((field, mode))
                try:
                    code.extend(self.block(dict(env), set(declared), depth + 1, live))
                finally:
                    self._borrow_stack.pop()
            elif self.eat('let'):
                var = self.name()
                if var in declared or var in CONTEXT: raise CompileError('duplicate or reserved local')
                self.need(':'); kind = self.type(allow_resource=True); self.need('=')
                if kind == 'resource':
                    self.extended = self.v3_used = True
                    self.need('take')
                    src = self.name()
                    if self.fields.get(src, {}).get('type') != 'resource':
                        raise CompileError('take needs resource state')
                    self.need('(')
                    qty = self.expr(env)
                    self.need(')'); self.need(';')
                    if qty.typ != 'u64': raise CompileError('take quantity must be u64')
                    self._guard_write(src)
                    code.extend(qty.ops)
                    code.append(['TAKE_RESOURCE', src, var])
                    env[var] = ('local', 'resource')
                    declared.add(var)
                    live.add(var)
                else:
                    expr = self.expr(env)
                    if expr.typ != kind: raise CompileError('let initializer type mismatch')
                    self.need(';')
                    code.extend(expr.ops)
                    code.append(['STORE_LOCAL', var])
                    env[var] = ('local', kind)
                    declared.add(var)
            elif self.eat('set'):
                if self.function_view: raise CompileError('view function cannot write state')
                field = self.name()
                if field not in self.fields: raise CompileError('set only writes declared state')
                if self.fields[field]['type'] == 'resource': raise CompileError('resource cannot be copied or directly assigned; use move')
                self._guard_write(field)
                self.need('=')
                expr = self.expr(env)
                if expr.typ != self.fields[field]['type']: raise CompileError('state assignment type mismatch')
                self.need(';')
                code.extend(expr.ops)
                code.append(['STORE_STATE', field])
            elif self.eat('move'):
                if self.function_view: raise CompileError('view function cannot move resources')
                source = self.name()
                self.need('->')
                destination = self.name()
                if source == destination or source not in self.fields or destination not in self.fields or \
                   self.fields[source]['type'] != 'resource' or self.fields[destination]['type'] != 'resource':
                    raise CompileError('move requires two different resource state fields')
                self.need('(')
                quantity = self.expr(env)
                self.need(')'); self.need(';')
                if quantity.typ != 'u64': raise CompileError('move quantity must be u64')
                self._guard_write(source, destination)
                code.extend(quantity.ops)
                code.append(['MOVE_RESOURCE',source,destination])
            elif self.eat('put'):
                self.extended = self.v3_used = True
                if self.function_view: raise CompileError('view cannot move assets')
                item = self.name()
                self.need('->')
                dst = self.name()
                self.need(';')
                if item not in live or self.fields.get(dst, {}).get('type') != 'resource':
                    raise CompileError('put must consume one live resource into resource state')
                self._guard_write(dst)
                live.remove(item)
                code.append(['PUT_RESOURCE', item, dst])
            elif self.eat('invoke'):
                self.extended = self.v3_used = True
                if self.function_view: raise CompileError('view cannot invoke another contract')
                if self._borrow_stack: raise CompileError('cross-contract invoke forbidden while borrowed')
                target = self.take()
                if not target.startswith('"') or not ADDRESS_RE.fullmatch(target[1:-1]):
                    raise CompileError('invoke requires a literal contract address')
                self.need('.')
                method = self.name()
                self.need('(')
                arg_spec = []
                if not self.eat(')'):
                    while True:
                        argname = self.name()
                        if any(a[0] == argname for a in arg_spec): raise CompileError('duplicate invoke argument')
                        self.need('=')
                        expr = self.expr(env)
                        code.extend(expr.ops)
                        arg_spec.append([argname, expr.typ])
                        if len(arg_spec) > 8: raise CompileError('too many invoke arguments')
                        if self.eat(')'): break
                        self.need(',')
                self.need(';')
                code.append(['INVOKE', target[1:-1], method, arg_spec])
            elif self.eat('require'):
                self.need('(')
                expr = self.expr(env)
                self.need(')'); self.need(';')
                if expr.typ != 'bool': raise CompileError('require expects bool')
                code.extend(expr.ops)
                code.append(['REQUIRE'])
            elif self.eat('emit'):
                self.extended = True
                if self.function_view: raise CompileError('view function cannot emit events')
                event_name = self.name()
                if event_name not in self.events: raise CompileError('unknown event')
                fields = self.events[event_name]
                self.need('(')
                names = [name for name, _ in fields]
                for i, field in enumerate(names):
                    if i: self.need(',')
                    expr = self.expr(env)
                    if expr.typ != fields[i][1]: raise CompileError('event argument type mismatch')
                    code.extend(expr.ops)
                self.need(')'); self.need(';')
                code.append(['EMIT', event_name, len(names)])
            elif self.eat('return'):
                self.extended = True
                if self.function_return is None:
                    raise CompileError('return requires a declared return type')
                expr = self.expr(env)
                if expr.typ != self.function_return:
                    raise CompileError('return type mismatch')
                self.need(';')
                if live: raise CompileError('linear resource must be consumed before return')
                code.extend(expr.ops)
                code.append(['RETURN'])
            elif self.eat('if'):
                self.need('(')
                condition = self.expr(env)
                self.need(')')
                if condition.typ != 'bool': raise CompileError('if expects bool')
                live1, live2 = set(live), set(live)
                branch1 = self.block(dict(env), set(declared), depth+1, live1)
                branch2 = self.block(dict(env), set(declared), depth+1, live2) if self.eat('else') else []
                if live1 != live2: raise CompileError('linear resource must be consumed on all branches')
                live.clear(); live.update(live1)
                code.extend(condition.ops)
                code.append(['IF', branch1, branch2])
            else:
                raise CompileError(f'unsupported statement {self.peek()}')
            if count_instructions(code) > MAX_INSTRUCTIONS:
                raise CompileError('instruction limit exceeded')
        if depth == 0 and live:
            raise CompileError('linear resource left unconsumed')
        return code

    # Pratt expression parser: identifiers always statically resolved; no calls/dynamic eval.
    _PREC = {'||': 1, '&&': 2, '==': 3, '!=': 3, '<': 4, '<=': 4,
             '>': 4, '>=': 4, '+': 5, '-': 5, '*': 6, '/': 6, '%': 6}
    _OPS = {'||': 'OR', '&&': 'AND', '==': 'EQ', '!=': 'NE', '<': 'LT',
            '<=': 'LE', '>': 'GT', '>=': 'GE', '+': 'ADD', '-': 'SUB',
            '*': 'MUL', '/': 'DIV', '%': 'MOD'}

    def expr(self, env, minprec=1):
        self._expr_depth += 1
        if self._expr_depth > 64:
            raise CompileError('expression nesting limit exceeded')
        try:
            return self._expr_impl(env, minprec)
        finally:
            self._expr_depth -= 1

    def _expr_impl(self, env, minprec=1):
        if self.eat('!'):
            rhs = self.expr(env, 7)
            if rhs.typ != 'bool': raise CompileError('! requires bool')
            left = Code('bool', rhs.ops + [['NOT']])
        elif self.eat('('):
            left = self.expr(env)
            self.need(')')
        else:
            t = self.take()
            if t == 'true' or t == 'false':
                left = Code('bool', [['PUSH_BOOL', t == 'true']])
            elif t.isascii() and t.isdecimal():
                number = int(t)
                if number > U64_MAX: raise CompileError('u64 literal overflow')
                left = Code('u64', [['PUSH_UINT', number]])
            elif t.startswith('"') and t.endswith('"') and ADDRESS_RE.fullmatch(t[1:-1]):
                left = Code('address', [['PUSH_ADDRESS', t[1:-1]]])
            elif t == 'balance':
                self.need('(')
                field = self.name()
                self.need(')')
                if field not in self.fields or self.fields[field]['type'] != 'resource':
                    raise CompileError('balance() requires a resource state field')
                left = Code('u64', [['LOAD_RESOURCE_BALANCE',field]])
            elif t in self.fields:
                if self.fields[t]['type'] == 'resource':
                    raise CompileError('resource values cannot be copied; use balance() or move')
                left = Code(self.fields[t]['type'], [['LOAD_STATE', t]])
            elif t in env:
                kind, typ = env[t]
                if typ == 'resource': raise CompileError('linear resource cannot be copied or used as value')
                left = Code(typ, [['LOAD_ARG' if kind == 'arg' else 'LOAD_LOCAL', t]])
            elif t in CONTEXT:
                left = Code(CONTEXT[t], [['LOAD_CTX', t]])
            else:
                raise CompileError(f'unknown identifier/literal {t}')
        while self.peek() in self._PREC and self._PREC[self.peek()] >= minprec:
            op = self.take()
            right = self.expr(env, self._PREC[op] + 1)
            if op in ('+', '-', '*', '/', '%', '<', '<=', '>', '>='):
                if (left.typ, right.typ) != ('u64', 'u64'):
                    raise CompileError('arithmetic and ordered comparisons require u64')
                result = 'bool' if op in ('<', '<=', '>', '>=') else 'u64'
            elif op in ('&&', '||'):
                if (left.typ, right.typ) != ('bool', 'bool'):
                    raise CompileError('logic requires bool')
                result = 'bool'
            else:
                if left.typ != right.typ: raise CompileError('equality requires matching types')
                result = 'bool'
            # Short-circuit booleans: avoid evaluating unsafe right-hand expressions.
            # Their nested bytecode is verified and separately metered.
            if op in ('&&', '||'):
                left = Code('bool', left.ops + [["SC_AND" if op == '&&' else "SC_OR", right.ops]])
            else:
                left = Code(result, left.ops + right.ops + [[self._OPS[op]]])
        return left


def count_instructions(code):
    """Iterative budget check to avoid recursion bombs in untrusted bytecode."""
    count = 0
    pending = [(code, 0)]
    while pending:
        block, depth = pending.pop()
        if type(block) is not list or depth > MAX_NESTING:
            raise CompileError('invalid or deeply nested bytecode block')
        for inst in block:
            if type(inst) is not list or not inst or type(inst[0]) is not str:
                raise CompileError('malformed bytecode instruction')
            count += 1
            if count > MAX_INSTRUCTIONS:
                raise CompileError('instruction budget exceeded')
            if inst[0] == 'IF' and len(inst) == 3:
                pending.extend([(inst[1], depth+1), (inst[2], depth+1)])
            elif inst[0] in ('SC_AND', 'SC_OR') and len(inst) == 2:
                pending.append((inst[1], depth+1))
    return count



def _flatten_code(code):
    queue = [code]
    while queue:
        for inst in queue.pop():
            yield inst
            if inst[0] == 'IF': queue.extend((inst[1], inst[2]))
            elif inst[0] in ('SC_AND', 'SC_OR'): queue.append(inst[1])


def always_returns(code):
    """Conservative, loop-free control-flow return analysis."""
    for inst in code:
        if inst[0] == 'RETURN':
            return True
        if inst[0] == 'IF' and always_returns(inst[1]) and always_returns(inst[2]):
            return True
    return False


def analyze_effects(code):
    reads, writes, events = set(), set(), set()
    pending = [code]
    while pending:
        for inst in pending.pop():
            if inst[0] in ('LOAD_STATE','LOAD_RESOURCE_BALANCE'): reads.add(inst[1])
            elif inst[0] == 'MOVE_RESOURCE': reads.update((inst[1],inst[2])); writes.update((inst[1],inst[2]))
            elif inst[0] == 'STORE_STATE': writes.add(inst[1])
            elif inst[0] == 'EMIT': events.add(inst[1])
            elif inst[0] == 'TAKE_RESOURCE': reads.add(inst[1]); writes.add(inst[1])
            elif inst[0] == 'PUT_RESOURCE': reads.add(inst[2]); writes.add(inst[2])
            elif (inst[0] == 'SEND_RESOURCE' and len(inst) == 4
                  and all(type(value) is str for value in inst[1:])):
                reads.add(inst[1]); writes.update((inst[1], '@external:' + inst[2]))
            elif inst[0] == 'INVOKE': writes.add('@external:' + inst[1])
            elif inst[0] == 'IF': pending.extend((inst[1], inst[2]))
            elif inst[0] in ('SC_AND', 'SC_OR'): pending.append(inst[1])
    return {'reads': sorted(reads), 'writes': sorted(writes), 'events': sorted(events)}


def _check_code(code, fields, params, env, depth=0, expression_result=None, *, events=None, return_type=None, view=False, version=2, live=None):
    if type(code) is not list or depth > MAX_NESTING:
        raise CompileError('invalid code block')
    stack = []
    local_env = dict(env)
    live = set() if live is None else set(live)
    for inst in code:
        if type(inst) is not list or not inst or type(inst[0]) is not str:
            raise CompileError('malformed instruction')
        op = inst[0]
        if op.startswith('PUSH_') and len(inst) == 2:
            kind = {'PUSH_UINT': 'u64', 'PUSH_BOOL': 'bool', 'PUSH_ADDRESS': 'address'}.get(op)
            if not kind or not typed(inst[1], kind): raise CompileError('bad PUSH instruction')
            stack.append(kind)
        elif op in ('LOAD_STATE', 'LOAD_ARG', 'LOAD_LOCAL', 'LOAD_CTX') and len(inst) == 2:
            source = {'LOAD_STATE': fields, 'LOAD_ARG': params, 'LOAD_LOCAL': local_env, 'LOAD_CTX': CONTEXT}[op]
            if inst[1] not in source: raise CompileError('invalid load name')
            if op in ('LOAD_STATE', 'LOAD_LOCAL') and source[inst[1]] == 'resource':
                raise CompileError('raw resource loads are forbidden')
            stack.append(source[inst[1]])
        elif op == 'LOAD_RESOURCE_BALANCE' and len(inst) == 2:
            if inst[1] not in fields or fields[inst[1]] != 'resource':
                raise CompileError('invalid resource balance access')
            stack.append('u64')
        elif op == 'TAKE_RESOURCE' and len(inst) == 3 and version in (3, 4, 5):
            src, name = inst[1:]
            if view or fields.get(src) != 'resource' or not identifier(name) or name in local_env or name in fields or name in params or name in CONTEXT or not stack or stack.pop() != 'u64':
                raise CompileError('invalid resource acquisition')
            local_env[name] = 'resource'; live.add(name)
        elif op == 'PUT_RESOURCE' and len(inst) == 3 and version in (3, 4, 5):
            name, dst = inst[1:]
            if view or name not in live or fields.get(dst) != 'resource':
                raise CompileError('linear resource already consumed or invalid destination')
            live.remove(name)
        elif op == 'SEND_RESOURCE' and len(inst) == 4 and version in (3, 4, 5):
            source, target, destination = inst[1:]
            if view or live or fields.get(source) != 'resource' or not typed(target, 'address') or not identifier(destination) or not stack or stack.pop() != 'u64':
                raise CompileError('invalid cross-contract resource send')
        elif op == 'INVOKE' and len(inst) == 4 and version in (3, 4, 5):
            target, method, arg_spec = inst[1:]
            if view or not typed(target, 'address') or not identifier(method) or type(arg_spec) is not list or len(arg_spec) > 8:
                raise CompileError('invalid contract invocation')
            if len({x[0] for x in arg_spec if type(x) is list and len(x) == 2}) != len(arg_spec):
                raise CompileError('duplicate/malformed invoke arguments')
            expected = []
            for item in arg_spec:
                if type(item) is not list or len(item) != 2 or not identifier(item[0]) or item[1] not in TYPES:
                    raise CompileError('malformed invoke argument')
                expected.append(item[1])
            if len(stack) < len(expected) or [stack.pop() for _ in expected][::-1] != expected:
                raise CompileError('invoke argument type mismatch')
        elif op == 'MOVE_RESOURCE' and len(inst) == 3:
            if view or not stack or stack.pop() != 'u64':
                raise CompileError('invalid resource move quantity or effect')
            src, dst = inst[1:]
            if src == dst or fields.get(src) != 'resource' or fields.get(dst) != 'resource':
                raise CompileError('invalid linear resource move')
        elif op in ('STORE_STATE', 'STORE_LOCAL') and len(inst) == 2:
            if not stack: raise CompileError('stack underflow')
            val = stack.pop()
            if op == 'STORE_LOCAL' and val == 'resource':
                raise CompileError('resource values cannot be copied to locals')
            if op == 'STORE_STATE':
                if view: raise CompileError('view cannot write state')
                if inst[1] not in fields or fields[inst[1]] == 'resource' or val != fields[inst[1]]:
                    raise CompileError('state assignment type mismatch')
            else:
                if not identifier(inst[1]) or inst[1] in local_env or inst[1] in params or inst[1] in fields or inst[1] in CONTEXT:
                    raise CompileError('invalid local declaration')
                local_env[inst[1]] = val
        elif op in ('ADD', 'SUB', 'MUL', 'DIV', 'MOD', 'LT', 'LE', 'GT', 'GE', 'EQ', 'NE', 'AND', 'OR') and len(inst) == 1:
            if len(stack) < 2: raise CompileError('stack underflow')
            right, left = stack.pop(), stack.pop()
            if op in ('ADD', 'SUB', 'MUL', 'DIV', 'MOD', 'LT', 'LE', 'GT', 'GE') and (left, right) != ('u64', 'u64'):
                raise CompileError('bad numeric op')
            if op in ('AND', 'OR') and (left, right) != ('bool', 'bool'):
                raise CompileError('bad boolean op')
            if op in ('EQ', 'NE') and left != right:
                raise CompileError('bad equality op')
            stack.append('bool' if op in ('LT', 'LE', 'GT', 'GE', 'EQ', 'NE', 'AND', 'OR') else 'u64')
        elif op == 'NOT' and len(inst) == 1:
            if not stack or stack.pop() != 'bool': raise CompileError('bad NOT')
            stack.append('bool')
        elif op == 'REQUIRE' and len(inst) == 1:
            if not stack or stack.pop() != 'bool': raise CompileError('bad REQUIRE')
        elif op in ('SC_AND', 'SC_OR') and len(inst) == 2:
            if not stack or stack.pop() != 'bool':
                raise CompileError('short-circuit operator requires boolean left operand')
            _check_code(inst[1], fields, params, local_env, depth+1, expression_result='bool', events=events, return_type=return_type, view=view, version=version, live=live)
            stack.append('bool')
        elif op == 'RETURN' and len(inst) == 1:
            if live or return_type is None or not stack or stack.pop() != return_type:
                raise CompileError('invalid return type')
        elif op == 'EMIT' and len(inst) == 3:
            if view: raise CompileError('view cannot emit events')
            if events is None or inst[1] not in events or type(inst[2]) is not int:
                raise CompileError('invalid event emission')
            expected = [entry[1] for entry in events[inst[1]]]
            if inst[2] != len(expected) or len(stack) < len(expected):
                raise CompileError('event argument count mismatch')
            observed = [stack.pop() for _ in expected][::-1]
            if observed != expected: raise CompileError('event argument type mismatch')
        elif op == 'IF' and len(inst) == 3:
            if not stack or stack.pop() != 'bool': raise CompileError('bad IF condition')
            first = _check_code(inst[1], fields, params, local_env, depth+1, events=events, return_type=return_type, view=view, version=version, live=live)
            second = _check_code(inst[2], fields, params, local_env, depth+1, events=events, return_type=return_type, view=view, version=version, live=live)
            if first != second: raise CompileError('linear branch ownership mismatch')
            live = first
        else:
            raise CompileError('forbidden or malformed opcode')
        if len(stack) > MAX_STACK: raise CompileError('stack overflow')
    if stack != ([expression_result] if expression_result is not None else []):
        raise CompileError('bad stack result at statement boundary')
    if depth == 0 and live: raise CompileError('linear resource left unconsumed')
    return live


def verify_program(program):
    """Fail closed for malformed, untrusted serialized bytecode."""
    try:
        return _verify_program(program)
    except CompileError:
        raise
    except (AttributeError, TypeError, ValueError, IndexError, KeyError,
            OverflowError, RecursionError) as exc:
        raise CompileError('malformed or unsafe bytecode') from exc


def _verify_program(program):
    from .crypto import canonical
    try:
        raw = canonical(program)
    except (ValueError, TypeError, OverflowError, RecursionError) as exc:
        raise CompileError('program must be bounded canonical JSON') from exc
    if len(raw) > 32_768:
        raise CompileError('compiled program too large')
    if type(program) is not dict or type(program.get('version')) is not int:
        raise CompileError('malformed program')
    version = program['version']
    expected = {'version', 'name', 'state', 'functions', 'code_hash'}
    if version in (2, 3, 4, 5): expected |= {'events', 'invariants'}
    if version in (4, 5): expected |= {'signatures', 'parallel'}
    if version == 5: expected |= {'compact_proof'}
    if version not in (1, 2, 3, 4, 5) or set(program) != expected:
        raise CompileError('malformed program')
    if version in (4, 5) and (program['signatures'] != 'auto' or program['parallel'] != 'auto'):
        raise CompileError('invalid FORTE v4/v5 security/execution manifest')
    if version == 5 and program['compact_proof'] != 'prefer_fn_dsa_1024':
        raise CompileError('invalid FORTE v5 compact proof preference')
    if not identifier(program['name']):
        raise CompileError('unsupported program version/name')
    if type(program['state']) is not dict or len(program['state']) > MAX_FIELDS:
        raise CompileError('bad state layout')
    fields = {}
    for name, entry in program['state'].items():
        if not identifier(name) or type(entry) is not dict or set(entry) != {'type', 'initial'}:
            raise CompileError('bad state descriptor')
        if entry['type'] not in STATE_TYPES or not typed(entry['initial'], entry['type']):
            raise CompileError('bad state initializer')
        fields[name] = entry['type']
    events = {}
    if version in (2, 3, 4, 5):
        if type(program['events']) is not dict or len(program['events']) > MAX_EVENTS:
            raise CompileError('invalid event table')
        for event, event_fields in program['events'].items():
            if not identifier(event) or event in fields or type(event_fields) is not list or len(event_fields) > MAX_EVENT_FIELDS:
                raise CompileError('invalid event descriptor')
            seen_event_fields = set()
            for entry in event_fields:
                if type(entry) is not list or len(entry) != 2:
                    raise CompileError('invalid event field descriptor')
                n,t = entry
                if not identifier(n) or t not in TYPES or n in seen_event_fields:
                    raise CompileError('invalid/duplicate event field')
                seen_event_fields.add(n)
            events[event] = event_fields
    if version in (2, 3, 4, 5):
        if type(program['invariants']) is not list or len(program['invariants']) > MAX_INVARIANTS:
            raise CompileError('invalid invariant table')
        for rule in program['invariants']:
            if count_instructions(rule) > MAX_INSTRUCTIONS:
                raise CompileError('invariant instruction limit exceeded')
            _check_code(rule, fields, {}, {}, events=events, view=True)
            if any(inst[0]=='LOAD_CTX' for inst in _flatten_code(rule)):
                raise CompileError('invariant cannot depend on execution context')
    if type(program['functions']) is not dict or not 1 <= len(program['functions']) <= MAX_FUNCTIONS:
        raise CompileError('bad function table')
    for fun, entry in program['functions'].items():
        expected_fn = {'visibility', 'params', 'code'}
        if version in (2, 3, 4, 5): expected_fn |= {'return_type', 'mode', 'effects'}
        if not identifier(fun) or fun in fields or fun in events or type(entry) is not dict or set(entry) != expected_fn:
            raise CompileError('bad function descriptor')
        if entry['visibility'] not in ('owner', 'public') or type(entry['params']) is not dict or len(entry['params']) > 8:
            raise CompileError('bad function signature')
        for p, kind in entry['params'].items():
            if not identifier(p) or p in fields or kind not in TYPES:
                raise CompileError('bad parameter')
        if count_instructions(entry['code']) > MAX_INSTRUCTIONS:
            raise CompileError('function bytecode too long')
        if entry['visibility'] == 'public' and any(
                inst[0] == 'SEND_RESOURCE' for inst in _flatten_code(entry['code'])):
            raise CompileError('cross-contract resource send requires an owner-only function')
        if version in (2, 3, 4, 5):
            if entry['return_type'] is not None and entry['return_type'] not in TYPES:
                raise CompileError('bad return type')
            if entry['mode'] not in ('write', 'view'):
                raise CompileError('bad function effect mode')
            effects = analyze_effects(entry['code'])
            if type(entry['effects']) is not dict or entry['effects'] != effects:
                raise CompileError('effect manifest mismatch')
            if entry['mode'] == 'view' and (effects['writes'] or effects['events']):
                raise CompileError('view effect violation')
            if entry['return_type'] is not None and not always_returns(entry['code']):
                raise CompileError('missing return on some control flow path')
            _check_code(entry['code'], fields, entry['params'], {}, events=events,
                        return_type=entry['return_type'], view=entry['mode']=='view', version=version)
        else:
            _check_code(entry['code'], fields, entry['params'], {})
    without_hash = {k: v for k, v in program.items() if k != 'code_hash'}
    if type(program['code_hash']) is not str or digest(without_hash) != program['code_hash']:
        raise CompileError('compiled program hash mismatch')
    return True


def contains_resource_send(code):
    """True when any instruction in the flattened code is a SEND_RESOURCE
    (mirror of Rust forte::contains_resource_send)."""
    return any(inst[0] == 'SEND_RESOURCE' for inst in _flatten_code(code))


def compile_contract(source):
    return Compiler(source).compile()


def _arith(op, l, r):
    if op == 'ADD': result = l + r
    elif op == 'SUB': result = l - r
    elif op == 'MUL': result = l * r
    elif op == 'DIV':
        if r == 0: raise ContractFault('division by zero')
        result = l // r
    elif op == 'MOD':
        if r == 0: raise ContractFault('modulo by zero')
        result = l % r
    else: raise ContractFault('unknown arithmetic opcode')
    if result < 0 or result > U64_MAX: raise ContractFault('checked u64 overflow/underflow')
    return result


def check_invariants(program, storage, *, already_verified=False, meter=None, gas_limit=None):
    """Pure, bounded invariants. Runtime callers must meter this work too.

    Even successful invariants consume gas; user-authored guards must not offer
    an unmetered CPU path. The deploy-time check stays separately capped.
    """
    if not already_verified: verify_program(program)
    if program['version'] not in (2, 3, 4, 5): return True
    fields = program['state']
    if type(storage) is not dict or set(storage) != set(fields):
        raise ContractFault('invariant storage schema mismatch')
    if any(not typed(storage[k], d['type']) for k,d in fields.items()):
        raise ContractFault('invariant storage type mismatch')
    gas = [0]

    def run(code, expect_bool=False):
        stack = []
        for inst in code:
            gas[0] += 1
            if gas[0] > MAX_INVARIANT_GAS:
                raise ContractFault('invariant gas exceeded')
            if meter is not None:
                meter[0] += 1
                if gas_limit is not None and meter[0] > gas_limit:
                    raise ContractFault('execution gas exceeded')
            op = inst[0]
            if op.startswith('PUSH_'): stack.append(inst[1])
            elif op in ('LOAD_STATE', 'LOAD_RESOURCE_BALANCE'): stack.append(storage[inst[1]])
            elif op == 'NOT': stack.append(not stack.pop())
            elif op == 'REQUIRE':
                if stack.pop() is not True: raise ContractFault('FORTE invariant failed')
            elif op in ('SC_AND','SC_OR'):
                lhs = stack.pop()
                stop = (op == 'SC_AND' and lhs is False) or (op == 'SC_OR' and lhs is True)
                stack.append(lhs if stop else run(inst[1], expect_bool=True))
            else:
                right, left = stack.pop(), stack.pop()
                if op in ('ADD','SUB','MUL','DIV','MOD'): val = _arith(op,left,right)
                elif op == 'EQ': val = left == right
                elif op == 'NE': val = left != right
                elif op == 'LT': val = left < right
                elif op == 'LE': val = left <= right
                elif op == 'GT': val = left > right
                elif op == 'GE': val = left >= right
                elif op == 'AND': val = left and right
                elif op == 'OR': val = left or right
                else: raise ContractFault('invalid invariant opcode')
                stack.append(val)
        if expect_bool:
            if len(stack) != 1 or type(stack[0]) is not bool:
                raise ContractFault('invalid invariant expression')
            return stack[0]
        if stack: raise ContractFault('unbalanced invariant stack')

    for condition in program['invariants']:
        run(condition)
    return True


def execute_contract(program, storage, function, args, *, caller, block_height, owner, gas_limit=MAX_GAS):
    """v0.5 compatible execution API returning (new_storage, gas_used)."""
    new_storage, gas, _returned, _events = execute_contract_result(
        program, storage, function, args, caller=caller, block_height=block_height,
        owner=owner, gas_limit=gas_limit)
    return new_storage, gas


def execute_contract_result(program, storage, function, args, *, caller, block_height, owner, gas_limit=MAX_GAS, readonly=False, call_handler=None, trace_hook=None, resource_handler=None):
    """Execute atomically; returns (new_storage, gas_used, return_value, events)."""
    try:
        verify_program(program)
    except CompileError as exc:
        raise ContractFault('invalid program: ' + str(exc)) from exc
    if type(function) is not str or function not in program['functions']:
        raise ContractFault('unknown contract method')
    fn = program['functions'][function]
    if readonly and fn.get('mode') != 'view': raise ContractFault('query requires view function')
    if not typed(caller, 'address') or not typed(owner, 'address') or not typed(block_height, 'u64'):
        raise ContractFault('bad execution context')
    if fn['visibility'] == 'owner' and caller != owner:
        raise ContractFault('owner-only function')
    if type(args) is not dict or set(args) != set(fn['params']):
        raise ContractFault('argument names mismatch')
    if any(not typed(args[p], t) for p, t in fn['params'].items()):
        raise ContractFault('argument type mismatch')
    if type(storage) is not dict or set(storage) != set(program['state']):
        raise ContractFault('storage schema mismatch')
    if any(not typed(storage[p], ent['type']) for p, ent in program['state'].items()):
        raise ContractFault('storage value type mismatch')
    if type(gas_limit) is not int or not 1 <= gas_limit <= MAX_GAS:
        raise ContractFault('invalid gas limit')
    state = copy.deepcopy(storage)
    resource_fields = [name for name, desc in program['state'].items() if desc['type'] == 'resource']
    resource_total = sum(state[name] for name in resource_fields)
    locals_map = {}
    ctx = {'caller': caller, 'block_height': block_height}
    gas = 0
    emitted = []
    returned = [False, None]

    class _Return(Exception):
        pass

    def run(code, expression_result=False):
        nonlocal gas, resource_total
        stack = []
        for inst in code:
            gas += 1
            if gas > gas_limit: raise ContractFault('execution gas exceeded')
            op = inst[0]
            if trace_hook is not None:
                # A local debugging callback only: never passes storage, keys,
                # VM objects or mutable stacks to the hook.
                trace_hook({'step': gas, 'opcode': op, 'stack_depth': len(stack)})
            if op.startswith('PUSH_'):
                stack.append(inst[1])
            elif op in ('LOAD_STATE','LOAD_RESOURCE_BALANCE'): stack.append(state[inst[1]])
            elif op == 'TAKE_RESOURCE':
                count = stack.pop()
                src, name = inst[1:]
                if type(count) is not int or count < 0 or state[src] < count or name in locals_map:
                    raise ContractFault('resource take invalid or already owned')
                state[src] -= count
                locals_map[name] = count
            elif op == 'PUT_RESOURCE':
                name, dst = inst[1:]
                if name not in locals_map or type(locals_map[name]) is not int or state[dst] > U64_MAX - locals_map[name]:
                    raise ContractFault('resource already consumed or destination overflow')
                state[dst] += locals_map.pop(name)
            elif op == 'SEND_RESOURCE':
                # Stage 4 settlement is only wired by the runtime when the
                # chain's genesis flag enables it; without a handler the
                # instruction faults exactly like any unsupported opcode.
                if resource_handler is None:
                    raise ContractFault('invalid opcode')
                source, target, destination = inst[1:]
                quantity = stack.pop()
                if not 0 < quantity <= state[source]:
                    raise ContractFault('resource send amount must be positive and available')
                remaining = gas_limit - gas
                receiver_gas = resource_handler(target, destination, quantity, remaining)
                if type(receiver_gas) is not int or not 0 <= receiver_gas <= remaining:
                    raise ContractFault('invalid resource settlement gas')
                gas += receiver_gas
                state[source] -= quantity
                resource_total -= quantity
            elif op == 'INVOKE':
                if call_handler is None: raise ContractFault('cross-contract execution environment is required')
                target, method, arg_spec = inst[1:]
                vals = [stack.pop() for _ in arg_spec][::-1]
                child_args = {spec[0]: v for spec, v in zip(arg_spec, vals)}
                remaining = gas_limit - gas
                if remaining <= 0: raise ContractFault('no gas for nested call')
                child_gas, child_events = call_handler(target, method, child_args, remaining)
                if type(child_gas) is not int or child_gas < 1 or child_gas > remaining:
                    raise ContractFault('invalid child gas usage')
                gas += child_gas
                if len(emitted) + len(child_events) > MAX_EVENTS_PER_CALL:
                    raise ContractFault('event emission limit exceeded')
                emitted.extend(child_events)
            elif op == 'MOVE_RESOURCE':
                count = stack.pop()
                src, dst = inst[1:]
                if type(count) is not int or count < 0 or state[src] < count or state[dst] > U64_MAX - count:
                    raise ContractFault('resource move would create or lose assets')
                state[src] -= count
                state[dst] += count
            elif op == 'LOAD_ARG': stack.append(args[inst[1]])
            elif op == 'LOAD_LOCAL': stack.append(locals_map[inst[1]])
            elif op == 'LOAD_CTX': stack.append(ctx[inst[1]])
            elif op == 'STORE_STATE': state[inst[1]] = stack.pop()
            elif op == 'STORE_LOCAL': locals_map[inst[1]] = stack.pop()
            elif op == 'NOT': stack.append(not stack.pop())
            elif op == 'REQUIRE':
                if stack.pop() is not True: raise ContractFault('FORTE require failed')
            elif op == 'RETURN':
                returned[0], returned[1] = True, stack.pop()
                raise _Return()
            elif op == 'EMIT':
                if len(emitted) >= MAX_EVENTS_PER_CALL:
                    raise ContractFault('event emission limit exceeded')
                values = [stack.pop() for _ in range(inst[2])][::-1]
                field_names = [e[0] for e in program['events'][inst[1]]]
                emitted.append({'event': inst[1], 'fields': dict(zip(field_names, values))})
            elif op in ('SC_AND', 'SC_OR'):
                lhs = stack.pop()
                short_circuit = (op == 'SC_AND' and lhs is False) or (op == 'SC_OR' and lhs is True)
                stack.append(lhs if short_circuit else run(inst[1], expression_result=True))
            elif op == 'IF':
                condition = stack.pop()
                run(inst[1] if condition else inst[2])
            else:
                r, l = stack.pop(), stack.pop()
                if op in ('ADD', 'SUB', 'MUL', 'DIV', 'MOD'): value = _arith(op, l, r)
                elif op == 'EQ': value = l == r
                elif op == 'NE': value = l != r
                elif op == 'LT': value = l < r
                elif op == 'LE': value = l <= r
                elif op == 'GT': value = l > r
                elif op == 'GE': value = l >= r
                elif op == 'AND': value = l and r
                elif op == 'OR': value = l or r
                else: raise ContractFault('invalid opcode')
                stack.append(value)
        if expression_result:
            if len(stack) != 1 or type(stack[0]) is not bool:
                raise ContractFault('invalid short-circuit expression result')
            return stack.pop()
        if stack: raise ContractFault('unbalanced expression stack')

    try:
        run(fn['code'])
    except _Return:
        pass
    if program['version'] in (2, 3, 4, 5) and fn['return_type'] is not None and not returned[0]:
        raise ContractFault('typed function returned no value')
    if any(not typed(state[p], ent['type']) for p, ent in program['state'].items()):
        raise ContractFault('storage type violated')
    if sum(state[name] for name in resource_fields) != resource_total:
        raise ContractFault('linear resource conservation violated')
    metered_gas = [gas]
    check_invariants(program, state, already_verified=True, meter=metered_gas,
                     gas_limit=gas_limit)
    return state, metered_gas[0], returned[1], emitted
