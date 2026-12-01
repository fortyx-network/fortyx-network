"""Conservative, machine-checkable FORTRESS throughput qualification gate.

A local benchmark cannot establish sustained production mainnet TPS. This gate
requires independent host evidence, p95 transaction latency, and workload mix.
It does not certify BFT correctness, security or external audits.
"""
from __future__ import annotations
import argparse
import json
from pathlib import Path

TARGETS = (1000, 3000, 5000, 10000)


def evaluate(report: dict, *, target_tps: int = 10000) -> dict:
    if target_tps not in TARGETS:
        raise ValueError('target must be a defined qualification step')
    if type(report) is not dict:
        raise ValueError('benchmark report must be a dictionary')
    requirements = {
        'independent_hosts_4plus': type(report.get('independent_hosts')) is int and report['independent_hosts'] >= 4,
        'ml_dsa_65_transactions': report.get('transaction_signature') == 'ML-DSA-65',
        'ml_dsa_65_validator_consensus': report.get('validator_signature') == 'ML-DSA-65',
        'bft_actual_finality': report.get('finality') == 'bft-committed',
        'sustained_at_least_60s': type(report.get('duration_seconds')) in (int,float) and report['duration_seconds'] >= 60,
        'achieved_tps': type(report.get('confirmed_tps')) in (int,float) and report['confirmed_tps'] >= target_tps,
        'confirmed_count': type(report.get('confirmed_transactions')) is int and report['confirmed_transactions'] >= target_tps * 60,
        'failure_rate_lte_0_1pct': type(report.get('transaction_failure_rate')) in (int,float) and 0 <= report['transaction_failure_rate'] <= .001,
        'p95_latency_observed': type(report.get('transaction_p95_ms')) in (int,float) and report['transaction_p95_ms'] > 0,
        'queue_does_not_grow': report.get('pending_queue_growth') is not None and type(report.get('pending_queue_growth')) is int and report['pending_queue_growth'] <= 0,
        'all_validator_states_match': report.get('validator_state_match') is True,
        'resource_and_hardware_reported': isinstance(report.get('hardware'),dict) and bool(report['hardware']) and isinstance(report.get('network_conditions'),dict) and bool(report['network_conditions']),
        'independent_and_contended_workloads': isinstance(report.get('workloads'),dict) and report['workloads'].get('independent') is True and report['workloads'].get('same_account') is True,
        'evm_and_forte_workloads': isinstance(report.get('workloads'),dict) and report['workloads'].get('evm') is True and report['workloads'].get('forte') is True,
    }
    return {'target_tps':target_tps,'passed':all(requirements.values()),
            'requirements':requirements,'failed_requirements':[k for k,v in requirements.items() if not v],
            'disclaimer':'Performance gate only; third-party security audit and public-network BFT proof remain separate.'}


def main(argv=None):
    p=argparse.ArgumentParser()
    p.add_argument('report',type=Path)
    p.add_argument('--target',type=int,choices=TARGETS,default=10000)
    a=p.parse_args(argv)
    outcome=evaluate(json.loads(a.report.read_text()),target_tps=a.target)
    print(json.dumps(outcome,indent=2,ensure_ascii=False))
    return 0 if outcome['passed'] else 2

if __name__=='__main__':raise SystemExit(main())
