"""Versioned chain-independent FORTE typed stack IR."""
import json

from .contract import CompileError, verify_program
from .hashing import canonical

IR_FORMAT = "forte-ir"
IR_VERSION = 1


def make_ir(program: dict) -> dict:
    verify_program(program)
    return {"format": IR_FORMAT, "ir_version": IR_VERSION,
            "module": json.loads(canonical(program))}


def verify_ir(ir: dict) -> dict:
    if (type(ir) is not dict or set(ir) != {"format", "ir_version", "module"}
            or ir["format"] != IR_FORMAT or type(ir["ir_version"]) is not int
            or ir["ir_version"] != IR_VERSION):
        raise CompileError("invalid or unsupported FORTE IR envelope")
    verify_program(ir["module"])
    return json.loads(canonical(ir["module"]))
