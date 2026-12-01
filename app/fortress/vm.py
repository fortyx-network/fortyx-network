"""FORTE policy virtual machine v0.4: deterministic, bounded, no side effects.

The accepted language is a typed policy/assertion subset. This is NOT
an arbitrary-smart-contract VM and does not execute untrusted Python or host IO.
"""
from __future__ import annotations


class VMFault(ValueError):
    pass


def compile_policy(policy: dict) -> tuple[tuple, ...]:
    """Turn an already schema-validated policy into a fixed instruction sequence."""
    program: list[tuple] = [
        ("LOAD", "amount"),
        ("PUSH_UINT", policy["max_transfer"]),
        ("LE",),
        ("REQUIRE", "transfer exceeds limit"),
    ]
    if policy["allow_recipients"]:
        program += [
            ("LOAD", "recipient"),
            ("PUSH_ALLOWLIST", tuple(policy["allow_recipients"])),
            ("IN",),
            ("REQUIRE", "recipient not allowed"),
        ]
    if policy.get("cooldown_blocks", 0):
        program += [
            ("LOAD", "cooldown_ok"),
            ("REQUIRE", "cooldown not elapsed"),
        ]
    if "require_code" in policy:
        from .forte_expr import verify_require_code
        verify_require_code(policy["require_code"])
        program += [tuple(inst) for inst in policy["require_code"]]
    program.append(("HALT",))
    return tuple(program)


def execute_policy(policy: dict, *, amount: int, recipient: str, block_height: int,
                   last_transfer_height: int | None, sender_balance: int = 0,
                   fee: int = 1, gas_limit: int = 256) -> int:
    """Run fixed bytecode and return charged instruction-gas. Throws on violated policy."""
    from .core import validate_policy  # late import avoids circular import
    validate_policy(policy)
    code = compile_policy(policy)
    cooldown = policy.get("cooldown_blocks", 0)
    cooldown_ok = (last_transfer_height is None or block_height > last_transfer_height + cooldown)
    context = {"amount": amount, "recipient": recipient, "cooldown_ok": cooldown_ok,
               "block_height": block_height, "sender_balance": sender_balance, "fee": fee}
    stack: list[object] = []
    gas = 0
    halted = False
    for insn in code:
        gas += 1
        if gas > gas_limit:
            raise VMFault("FORTE gas exceeded")
        op = insn[0]
        if op == "LOAD":
            stack.append(context[insn[1]])
        elif op in ("PUSH_UINT", "PUSH_ALLOWLIST", "PUSH_BOOL", "PUSH_ADDRESS"):
            stack.append(insn[1])
        elif op in ("LE", "IN", "LT", "GT", "GE", "EQ", "NE", "AND", "OR"):
            if len(stack) < 2:
                raise VMFault("FORTE stack underflow")
            right, left = stack.pop(), stack.pop()
            if op == "LE": value = left <= right
            elif op == "IN": value = left in right
            elif op == "LT": value = left < right
            elif op == "GT": value = left > right
            elif op == "GE": value = left >= right
            elif op == "EQ": value = left == right
            elif op == "NE": value = left != right
            elif op == "AND": value = left and right
            else: value = left or right
            stack.append(value)
        elif op == "NOT":
            if not stack or type(stack[-1]) is not bool:
                raise VMFault("FORTE NOT type error")
            stack.append(not stack.pop())
        elif op == "REQUIRE":
            if not stack or stack.pop() is not True:
                raise VMFault("FORTE policy: " + insn[1])
        elif op == "HALT":
            if stack:
                raise VMFault("FORTE stack not empty")
            halted = True
        else:
            raise VMFault("FORTE opcode invalid")
        if len(stack) > 32:
            raise VMFault("FORTE stack too deep")
        if halted:
            break
    if not halted:
        raise VMFault("FORTE no HALT")
    return gas
