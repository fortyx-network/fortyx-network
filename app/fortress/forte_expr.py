"""FORTE 0.4 expression compiler and bytecode verifier.

Pure, statically typed *predicate* subset. It has no host calls, dynamic memory,
iteration, storage writes, imports, contracts with mutable storage, or external IO.
The VM validates bytecode before trusting it as a consensus rule.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

U64_MAX = 2**64 - 1
FIELD_TYPES = {
    "amount": "u64",
    "block_height": "u64",
    "sender_balance": "u64",
    "fee": "u64",
    "recipient": "address",
    "cooldown_ok": "bool",
}
OPERATORS = {"!", "<", "<=", ">", ">=", "==", "!=", "&&", "||", "(", ")"}
TOKEN = re.compile(r'\s*(?:(?P<address>"fort1[0-9a-f]{40}")|(?P<integer>[0-9]+)|(?P<id>[A-Za-z_][A-Za-z_0-9]*)|(?P<op>&&|\|\||<=|>=|==|!=|[()!<>]))')


class ForteTypeError(ValueError):
    """Static parser, typing or bytecode verification error."""


def parse_constant(source: str, wanted: str):
    """Constants are literal-only to avoid hidden dependency or side effects."""
    value = source.strip()
    if wanted == "u64" and re.fullmatch(r"\d+", value):
        number = int(value)
        if number > U64_MAX:
            raise ForteTypeError("FORTE u64 constant overflows")
        return number
    if wanted == "bool" and value in ("true", "false"):
        return value == "true"
    if wanted == "address" and re.fullmatch(r'"fort1[0-9a-f]{40}"', value):
        return value[1:-1]
    raise ForteTypeError("FORTE let initializer must be a literal of its declared type")


def _push(value):
    if type(value) is bool:
        return ["PUSH_BOOL", value], "bool"
    if type(value) is int and 0 <= value <= U64_MAX:
        return ["PUSH_UINT", value], "u64"
    if isinstance(value, str) and re.fullmatch(r"fort1[0-9a-f]{40}", value):
        return ["PUSH_ADDRESS", value], "address"
    raise ForteTypeError("FORTE invalid constant")


@dataclass
class Expr:
    typ: str
    code: list[list]


class Parser:
    def __init__(self, source: str, constants: dict):
        self.tokens: list[tuple[str, str]] = []
        pos = 0
        while pos < len(source):
            if not source[pos:].strip():
                break
            match = TOKEN.match(source, pos)
            if not match:
                raise ForteTypeError("FORTE invalid expression token")
            kind = match.lastgroup
            self.tokens.append((kind, match.group(kind)))
            pos = match.end()
            if len(self.tokens) > 128:
                raise ForteTypeError("FORTE expression is too long")
        self.i = 0
        self.constants = constants

    def peek(self):
        return self.tokens[self.i][1] if self.i < len(self.tokens) else ""

    def eat(self, word):
        if self.peek() == word:
            self.i += 1
            return True
        return False

    def expect(self, word):
        if not self.eat(word):
            raise ForteTypeError(f"FORTE expected {word}")

    def binary(self, operand, subparser, allowed, opcode):
        left = subparser()
        while self.peek() in opcode:
            operator = self.peek()
            self.i += 1
            right = subparser()
            if left.typ not in allowed or right.typ not in allowed:
                raise ForteTypeError("FORTE incompatible operand types")
            if operator in ("==", "!=") and left.typ != right.typ:
                raise ForteTypeError("FORTE comparing different types")
            left = Expr("bool", left.code + right.code + [[opcode[operator]]])
        return left

    def expression(self):
        out = self.logical_or()
        if self.i != len(self.tokens):
            raise ForteTypeError("FORTE trailing expression tokens")
        if out.typ != "bool":
            raise ForteTypeError("FORTE require needs bool")
        return out.code

    def logical_or(self):
        return self.binary(None, self.logical_and, ("bool",), {"||": "OR"})

    def logical_and(self):
        return self.binary(None, self.equality, ("bool",), {"&&": "AND"})

    def equality(self):
        return self.binary(None, self.compare, ("u64", "bool", "address"), {"==": "EQ", "!=": "NE"})

    def compare(self):
        return self.binary(None, self.unary, ("u64",), {"<": "LT", "<=": "LE", ">": "GT", ">=": "GE"})

    def unary(self):
        if self.eat("!"):
            expr = self.unary()
            if expr.typ != "bool":
                raise ForteTypeError("FORTE ! requires bool")
            return Expr("bool", expr.code + [["NOT"]])
        return self.atom()

    def atom(self):
        if self.eat("("):
            nested = self.logical_or()
            self.expect(")")
            return nested
        if self.i >= len(self.tokens):
            raise ForteTypeError("FORTE unexpected end of expression")
        kind, value = self.tokens[self.i]
        self.i += 1
        if kind == "integer":
            opcode, typ = _push(int(value))
            return Expr(typ, [opcode])
        if kind == "address":
            opcode, typ = _push(value[1:-1])
            return Expr(typ, [opcode])
        if kind == "id":
            if value in ("true", "false"):
                return Expr("bool", [["PUSH_BOOL", value == "true"]])
            if value in self.constants:
                op, typ = _push(self.constants[value][1])
                return Expr(typ, [op])
            if value in FIELD_TYPES:
                return Expr(FIELD_TYPES[value], [["LOAD", value]])
        raise ForteTypeError("FORTE unknown identifier or unsafe construct")


def compile_require(expression: str, constants: dict) -> list[list]:
    code = Parser(expression, constants).expression() + [["REQUIRE", "FORTE require failed"]]
    verify_require_code(code)
    return code


def verify_require_code(code: list) -> None:
    """Static stack type-checker for *untrusted* on-chain bytecode.

    No arbitrary jump, no dynamic gas, no IO, and no unchecked arithmetic.
    """
    if not isinstance(code, list) or not 2 <= len(code) <= 128:
        raise ForteTypeError("FORTE bytecode length invalid")
    stack: list[str] = []
    requires = 0
    for inst in code:
        if not isinstance(inst, list) or not inst or not isinstance(inst[0], str):
            raise ForteTypeError("FORTE bytecode instruction malformed")
        op = inst[0]
        if op == "LOAD" and len(inst) == 2 and isinstance(inst[1], str) and inst[1] in FIELD_TYPES:
            stack.append(FIELD_TYPES[inst[1]])
        elif op == "PUSH_UINT" and len(inst) == 2 and type(inst[1]) is int and 0 <= inst[1] <= U64_MAX:
            stack.append("u64")
        elif op == "PUSH_BOOL" and len(inst) == 2 and type(inst[1]) is bool:
            stack.append("bool")
        elif op == "PUSH_ADDRESS" and len(inst) == 2 and type(inst[1]) is str and re.fullmatch(r"fort1[0-9a-f]{40}", inst[1]):
            stack.append("address")
        elif op == "NOT" and len(inst) == 1 and stack and stack.pop() == "bool":
            stack.append("bool")
        elif op in ("LE", "LT", "GE", "GT", "EQ", "NE", "AND", "OR") and len(inst) == 1:
            if len(stack) < 2:
                raise ForteTypeError("FORTE bytecode stack underflow")
            right, left = stack.pop(), stack.pop()
            if op in ("LE", "LT", "GE", "GT") and (left, right) != ("u64", "u64"):
                raise ForteTypeError("FORTE bytecode expected two u64 values")
            if op in ("AND", "OR") and (left, right) != ("bool", "bool"):
                raise ForteTypeError("FORTE bytecode expected two booleans")
            if op in ("EQ", "NE") and left != right:
                raise ForteTypeError("FORTE bytecode type mismatch")
            stack.append("bool")
        elif op == "REQUIRE" and len(inst) == 2 and inst[1] == "FORTE require failed":
            if not stack or stack.pop() != "bool" or stack:
                raise ForteTypeError("FORTE REQUIRE expects exactly one bool")
            requires += 1
            if requires > 8:
                raise ForteTypeError("FORTE too many requirements")
        else:
            raise ForteTypeError("FORTE forbidden or malformed opcode")
        if len(stack) > 32:
            raise ForteTypeError("FORTE stack limit")
    if stack or not requires or code[-1][0] != "REQUIRE":
        raise ForteTypeError("FORTE script must end with REQUIRE and empty stack")
