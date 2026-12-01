"""FORTE v0.4: safe policy language with statically typed, bytecode-compiled assertions.
Still NOT a general-purpose smart-contract language or an EVM replacement.
"""
from __future__ import annotations
import re
from .core import validate_policy, Reject
from .crypto import digest
from .vm import compile_policy
from .forte_expr import compile_require, parse_constant, FIELD_TYPES, ForteTypeError

# FORTE policy programs are pure, gas-free, deterministic, no IO, loops, imports, callbacks.
# Example:
# contract MyVault {
#   max_transfer 100;
#   allow_recipient "fort1<40 hex>";
# }

HEADER = re.compile(r"\A\s*contract\s+([A-Za-z_][A-Za-z0-9_]{0,63})\s*\{(.*?)\}\s*\Z", re.S)
LIMIT = re.compile(r"max_transfer\s+(\d+)\s*\Z")
COOLDOWN = re.compile(r"cooldown_blocks\s+(\d+)\s*\Z")
ALLOWED = re.compile(r'allow_recipient\s+"(fort1[0-9a-f]{40})"\s*\Z')
GUARDIAN_COUNT = re.compile(r"guardian_threshold\s+(\d+)\s*\Z")
LET = re.compile(r"let\s+([A-Za-z_][A-Za-z0-9_]{0,63})\s*:\s*(u64|bool|address)\s*=\s*(.+)\Z", re.S)
REQUIRE = re.compile(r"require\s*\((.*)\)\s*\Z", re.S)
GUARDIAN = re.compile(r'guardian\s+(ed25519-demo|ML-DSA-65|SLH-DSA-SHA2-128s)\s+"([0-9a-f]+)"\s*\Z')


def compile_forte(source: str) -> dict:
    if not isinstance(source, str) or len(source.encode()) > 65_536:
        raise Reject("FORTE input exceeds 64KB")
    source = re.sub(r"//[^\n]*", "", source)
    match = HEADER.fullmatch(source)
    if not match:
        raise Reject("FORTE syntax: contract Name { max_transfer N; allow_recipient \"fort1...\"; }")
    name, body = match.groups()
    statements = [v.strip() for v in body.split(";") if v.strip()]
    if not statements or len(statements) > 64:
        raise Reject("FORTE requires 1..64 statements")
    limit = None
    cooldown = None
    threshold = None
    guardians = []
    recipients = []
    constants = {}
    require_code = []
    for stmt in statements:
        m_limit = LIMIT.fullmatch(stmt)
        m_allowed = ALLOWED.fullmatch(stmt)
        m_cooldown = COOLDOWN.fullmatch(stmt)
        m_guardian = GUARDIAN.fullmatch(stmt)
        m_threshold = GUARDIAN_COUNT.fullmatch(stmt)
        m_let = LET.fullmatch(stmt)
        m_require = REQUIRE.fullmatch(stmt)
        if m_let:
            identifier, typename, value = m_let.groups()
            if identifier in FIELD_TYPES or identifier in ("true", "false") or identifier in constants or len(constants) >= 16:
                raise Reject("FORTE duplicate/reserved constant name or too many constants")
            try:
                constants[identifier] = (typename, parse_constant(value, typename))
            except ForteTypeError as exc:
                raise Reject(str(exc)) from exc
        elif m_require:
            if len(require_code) >= 128 or sum(1 for i in require_code if i[0] == "REQUIRE") >= 8:
                raise Reject("FORTE assertion limit exceeded")
            try:
                require_code += compile_require(m_require.group(1), constants)
            except ForteTypeError as exc:
                raise Reject(str(exc)) from exc
            if len(require_code) > 128:
                raise Reject("FORTE bytecode length limit exceeded")
        elif m_limit:
            if limit is not None:
                raise Reject("duplicate max_transfer")
            limit = int(m_limit.group(1))
        elif m_cooldown:
            if cooldown is not None:
                raise Reject("duplicate cooldown_blocks")
            cooldown = int(m_cooldown.group(1))
        elif m_allowed:
            recipients.append(m_allowed.group(1))
        elif m_threshold:
            if threshold is not None:
                raise Reject("duplicate guardian_threshold")
            threshold = int(m_threshold.group(1))
        elif m_guardian:
            guardians.append({"algorithm": m_guardian.group(1), "public_key": m_guardian.group(2)})
        else:
            raise Reject("unsupported or unsafe FORTE statement: " + stmt[:60])
    if limit is None:
        raise Reject("max_transfer is mandatory")
    policy = {"max_transfer": limit, "allow_recipients": recipients}
    if cooldown is not None:
        policy["cooldown_blocks"] = cooldown
    if guardians or threshold is not None:
        policy["guardians"] = guardians
        policy["guardian_threshold"] = threshold
    if require_code:
        policy["require_version"] = 1
        policy["require_code"] = require_code
    validate_policy(policy)
    bytecode = [list(v) for v in compile_policy(policy)]
    out = {"language": "FORTE-policy-VM-0.4" if require_code else "FORTE-policy-VM-0.2", "name": name,
           "policy": policy, "bytecode": bytecode, "max_gas": 256}
    out["compiled_hash"] = digest(out)
    return out
