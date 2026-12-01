"""Offline security review report adapters. Findings are heuristics, not proofs."""
from __future__ import annotations
from .audit import audit_program

LEVELS = {'error': 'error', 'warning': 'warning', 'review': 'warning', 'info': 'note'}

def security_report(program: dict) -> dict:
    audit = audit_program(program)
    findings = audit['findings']
    counts = {key: sum(x['severity'] == key for x in findings) for key in LEVELS}
    return {'code_hash': audit['program_hash'], 'verified_bytecode': True,
            'findings': findings, 'counts': counts,
            'scope': 'heuristic static checks only; no security certification'}

def to_sarif(report: dict, source: str) -> dict:
    rules = sorted({x['code'] for x in report['findings']})
    return {'version': '2.1.0', '$schema': 'https://json.schemastore.org/sarif-2.1.0.json',
            'runs': [{'tool': {'driver': {'name': 'FORTE Security',
                       'informationUri': 'https://github.com',
                       'rules': [{'id': code, 'shortDescription': {'text': code}} for code in rules]}},
                      'results': [{'ruleId': x['code'], 'level': LEVELS[x['severity']],
                                   'message': {'text': f"{x['function']}: {x['detail']}"},
                                   'locations': [{'physicalLocation': {'artifactLocation': {'uri': source}}}]}
                                  for x in report['findings']]}]}
