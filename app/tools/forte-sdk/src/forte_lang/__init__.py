"""FORTE language SDK: offline compiler, bytecode verifier, deterministic interpreter.

No network activity, no wallet, and no implicit target-specific deployment.
"""
from .contract import (compile_contract, verify_program, execute_contract_result,
                       CompileError, ContractFault, check_invariants)
__version__ = "0.3.3"
__all__ = ["compile_contract", "verify_program", "execute_contract_result",
           "CompileError", "ContractFault", "check_invariants"]
