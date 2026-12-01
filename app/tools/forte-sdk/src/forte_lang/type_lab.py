"""FORTE prospective algebraic / generic type checker, OFF CHAIN.

Parses structs, enums, and Option<T>/Result<T,E> type expressions. This
module is deliberately NOT wired into the consensus FORTE compiler/VM until
bytecode, serialization, resource semantics, and upgrades are specified.
"""
from __future__ import annotations
from dataclasses import dataclass
import re

_IDENTIFIER = re.compile(r'[A-Za-z_][A-Za-z_0-9]*\Z')
_TOKENS = re.compile(r'\s*([A-Za-z_][A-Za-z_0-9]*|[<>,])')


@dataclass(frozen=True)
class Type:
    name: str
    args: tuple['Type', ...] = ()

    def __str__(self):
        return self.name + ('<' + ','.join(map(str, self.args)) + '>' if self.args else '')


@dataclass(frozen=True)
class Struct:
    fields: dict[str, str]
    params: tuple[str, ...] = ()


@dataclass(frozen=True)
class Enum:
    variants: dict[str, str | None]
    params: tuple[str, ...] = ()


def parse_type(source: str) -> Type:
    if type(source) is not str or len(source) > 256:
        raise ValueError('invalid type expression length')
    tokens = []
    pos = 0
    while pos < len(source):
        m = _TOKENS.match(source, pos)
        if not m:
            raise ValueError('invalid character in type expression')
        tokens.append(m.group(1))
        if len(tokens) > 64:
            raise ValueError('type expression too complex')
        pos = m.end()
    cursor = 0

    def rec(depth):
        nonlocal cursor
        if depth > 12 or cursor >= len(tokens) or not _IDENTIFIER.fullmatch(tokens[cursor]):
            raise ValueError('invalid or overly nested type')
        name=tokens[cursor];cursor+=1
        args=[]
        if cursor < len(tokens) and tokens[cursor]=='<':
            cursor+=1
            while True:
                args.append(rec(depth+1))
                if len(args)>8 or cursor>=len(tokens):
                    raise ValueError('unterminated or oversized generic type')
                delim=tokens[cursor];cursor+=1
                if delim=='>': break
                if delim!=',': raise ValueError('expected comma or >')
        return Type(name,tuple(args))
    result=rec(0)
    if cursor!=len(tokens): raise ValueError('trailing type tokens')
    return result


def check_value(value, expected: Type | str, registry: dict[str, Struct | Enum] | None = None,
                *, depth: int = 0, bindings: dict[str, Type] | None = None) -> bool:
    """Exact data shape check; never treats a resource as a copyable JSON value."""
    if depth>12: return False
    if isinstance(expected,str): expected=parse_type(expected)
    registry=registry or {}
    bindings=bindings or {}
    if expected.name in bindings and not expected.args:
        return check_value(value,bindings[expected.name],registry,depth=depth+1,bindings=bindings)
    name,args=expected.name,expected.args
    if name=='resource':
        return False  # requires affine handle semantics beyond JSON validation
    if name=='u64': return not args and type(value) is int and 0<=value<=2**64-1
    if name=='bool': return not args and type(value) is bool
    if name=='address': return not args and type(value) is str and re.fullmatch(r'fort1[0-9a-f]{40}',value) is not None
    if name=='Option':
        return len(args)==1 and type(value) is dict and (
            (set(value)=={'None'} and value['None'] is None) or
            (set(value)=={'Some'} and check_value(value['Some'],args[0],registry,depth=depth+1,bindings=bindings)))
    if name=='Result':
        return len(args)==2 and type(value) is dict and (
            (set(value)=={'Ok'} and check_value(value['Ok'],args[0],registry,depth=depth+1,bindings=bindings)) or
            (set(value)=={'Err'} and check_value(value['Err'],args[1],registry,depth=depth+1,bindings=bindings)))
    schema=registry.get(name)
    if schema is None or len(args)!=len(schema.params) or not isinstance(value,dict):
        return False
    local={**bindings,**dict(zip(schema.params,args))}
    if isinstance(schema,Struct):
        return set(value)==set(schema.fields) and all(check_value(value[k],parse_type(t),registry,
                        depth=depth+1,bindings=local) for k,t in schema.fields.items())
    if isinstance(schema,Enum):
        if len(value)!=1: return False
        key=next(iter(value))
        if key not in schema.variants: return False
        member=schema.variants[key]
        return value[key] is None if member is None else check_value(value[key],parse_type(member),registry,
                         depth=depth+1,bindings=local)
    return False
