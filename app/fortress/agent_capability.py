"""Bounded, deterministic AI-agent call capabilities for the FORTRESS devnet.

This module does not run an LLM or treat prompts as authorizations. Only the
owner's on-chain, signed and bounded grant controls an agent signing key.
Capabilities are non-transferable and can be revoked at the next finalized tx.
"""
from __future__ import annotations
from dataclasses import dataclass
import re

_ADDR = re.compile(r"fort1[0-9a-f]{40}\Z")
_METHOD = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,63}\Z")
MAX_CALL_GAS = 2048

class CapabilityError(ValueError):
    pass

@dataclass(frozen=True)
class AgentCallScope:
    """Typed account-level capability, distinct from the incomplete FORTE type system."""
    allowed: tuple[tuple[str, tuple[str,...]], ...]
    max_calls: int
    max_call_gas: int

    @classmethod
    def from_grant(cls, grant: dict) -> AgentCallScope | None:
        opts = {'allowed_calls', 'max_calls', 'max_call_gas'}
        supplied = opts.intersection(grant)
        if not supplied:
            return None
        if supplied != opts:
            raise CapabilityError('AI contract capability requires allowed_calls, max_calls and max_call_gas')
        raw = grant['allowed_calls']
        if type(raw) is not list or not 1 <= len(raw) <= 8:
            raise CapabilityError('AI contract allowlist must contain 1..8 contracts')
        pairs = []
        seen = set()
        for item in raw:
            if type(item) is not dict or set(item) != {'contract', 'methods'}:
                raise CapabilityError('invalid AI contract scope entry')
            dest, methods = item['contract'], item['methods']
            if type(dest) is not str or not _ADDR.fullmatch(dest) or dest in seen:
                raise CapabilityError('invalid or duplicate AI contract address')
            seen.add(dest)
            if type(methods) is not list or not 1 <= len(methods) <= 16 or any(type(m) is not str or not _METHOD.fullmatch(m) for m in methods) or len(set(methods)) != len(methods):
                raise CapabilityError('invalid AI contract methods')
            pairs.append((dest, tuple(methods)))
        calls, gas = grant['max_calls'], grant['max_call_gas']
        if type(calls) is not int or not 1 <= calls <= 10_000:
            raise CapabilityError('invalid AI call budget')
        if type(gas) is not int or not 1 <= gas <= MAX_CALL_GAS:
            raise CapabilityError('invalid AI gas ceiling')
        # Canonical ordering is not required; grant JSON is signed as submitted.
        return cls(tuple(pairs), calls, gas)

    def authorize(self, *, contract: str, method: str, gas_limit: int, calls_used: int) -> None:
        if type(contract) is not str or type(method) is not str or not any(addr == contract and method in methods for addr, methods in self.allowed):
            raise CapabilityError('AI contract method not allowed')
        if type(gas_limit) is not int or not 1 <= gas_limit <= self.max_call_gas:
            raise CapabilityError('AI contract gas limit exceeded')
        if type(calls_used) is not int or not 0 <= calls_used < self.max_calls:
            raise CapabilityError('AI contract call budget exhausted')

    def authorize_call_graph(self, contracts: dict, contract: str, method: str) -> None:
        """Conservatively authorize *every* statically reachable contract call.

        An allowlisted root method must not be usable to smuggle a write into an
        unapproved destination via a nested INVOKE. Dynamic calls are forbidden
        by the current FORTE language; unresolved targets fail closed here.
        """
        from .forte_contract import _flatten_code
        visited: set[tuple[str, str]] = set()
        allowed = {addr: methods for addr, methods in self.allowed}

        def walk(target: str, fn: str, depth: int) -> None:
            if depth > 4 or fn not in allowed.get(target, ()):
                raise CapabilityError('AI nested contract method not allowed')
            if (target, fn) in visited:
                return
            visited.add((target, fn))
            obj = contracts.get(target)
            if type(obj) is not dict or type(obj.get('program')) is not dict:
                raise CapabilityError('AI nested contract target missing')
            funcs = obj['program'].get('functions', {})
            if type(funcs) is not dict or fn not in funcs:
                raise CapabilityError('AI nested contract function missing')
            for inst in _flatten_code(funcs[fn]['code']):
                if inst[0] == 'INVOKE':
                    walk(inst[1], inst[2], depth + 1)
        walk(contract, method, 0)
