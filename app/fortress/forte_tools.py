"""Local-only FORTE check / bytecode inspect / one-call simulation tooling.

Simulates one contract in memory, never broadcasts or signs a transaction.
This is an early CLI debugger, NOT an IDE, compiler proof or on-chain execution.
"""
from __future__ import annotations

import argparse
import copy
import json
import sys
from pathlib import Path

from .forte_contract import CompileError, ContractFault, compile_contract, execute_contract_result
from .forte_audit import audit_program, bounded_model_check

DEV_OWNER = 'fort1' + '1' * 40


def analyze(source: str):
    program = compile_contract(source)
    return {'name': program['name'], 'code_hash': program['code_hash'],
            'version': program['version'], 'state': program['state'],
            'signatures': program.get('signatures', 'legacy-account-signer'),
            'parallel': program.get('parallel', 'chain-default'),
            'compact_proof': program.get('compact_proof', 'not-declared'),
            'methods': {name: {'params': item['params'],
                               'visibility': item['visibility'], 'mode': item.get('mode', 'write'),
                               'effect': item.get('effects', {})}
                        for name, item in program['functions'].items()}}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description='Offline FORTE compiler and VM inspector (development only)')
    parser.add_argument('command', choices=['check', 'bytecode', 'simulate', 'audit', 'auto'])
    parser.add_argument('source', type=Path, help='a local .forte file')
    parser.add_argument('--function', default='', help='method to simulate')
    parser.add_argument('--args', default='{}', help='JSON arguments for simulation')
    parser.add_argument('--storage', default='', help='optional JSON initial state override')
    parser.add_argument('--gas', type=int, default=2048)
    parser.add_argument('--trace', action='store_true', help='include executed VM opcodes in simulation')
    parser.add_argument('--depth', type=int, default=2)
    options = parser.parse_args(argv)
    try:
        program = compile_contract(options.source.read_text(encoding='utf-8'))
        result = analyze(options.source.read_text(encoding='utf-8'))
        if options.command == 'bytecode':
            result['functions'] = {name: entry['code'] for name, entry in program['functions'].items()}
        elif options.command == 'simulate':
            if not options.function:
                raise ValueError('--function required for simulate')
            input_args = json.loads(options.args)
            storage = json.loads(options.storage) if options.storage else {
                key: copy.deepcopy(entry['initial']) for key, entry in program['state'].items()}
            trace = []
            changed, gas, returned, events = execute_contract_result(
                program, storage, options.function, input_args,
                caller=DEV_OWNER, owner=DEV_OWNER, block_height=1, gas_limit=options.gas,
                trace_hook=trace.append if options.trace else None)
            result['simulation'] = {'state_before': storage, 'state_after': changed,
                                    'gas_used': gas, 'return_value': returned, 'events': events,
                                    'trace': trace if options.trace else None,
                                    'note': 'one in-memory call; trace excludes invariant checks and nested contracts; no ledger or signature'}
        elif options.command == 'auto':
            from .crypto_router import select_signature, compact_proof_plan, ML
            result['signature_router'] = {
                intent: select_signature(intent, (ML,)).__dict__
                for intent in ('transfer', 'contract_call', 'cross_shard', 'compact_proof', 'ai_agent')}
            if program.get('version') == 5:
                result['compact_proof_future_plan'] = compact_proof_plan()
                result['compact_proof_strict_now'] = compact_proof_plan(strict_compact=True)['current_status']
            result['parallel_analysis'] = {
                'functions': {n: item.get('effects', {})
                              for n, item in program['functions'].items()},
                'policy': program.get('parallel', 'chain-default'),
                'note': 'real transaction overlap is calculated at block assembly, not at compile time; no automatic multi-host sharding',
            }
        elif options.command == 'audit':
            result['audit'] = audit_program(program)
            result['bounded_model_check'] = bounded_model_check(program, depth=options.depth)
        print(json.dumps(result, indent=2, ensure_ascii=False))
        return 0
    except (CompileError, ContractFault, OSError, UnicodeError, ValueError, TypeError, KeyError) as exc:
        print(json.dumps({'ok': False, 'error': type(exc).__name__,
                          'detail': str(exc)[:400]}, ensure_ascii=False), file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
