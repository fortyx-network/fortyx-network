"""Release preflight. Explicitly FAIL-CLOSED for public mainnet.

This is a machine-readable operator checklist, not a certificate of security.
It is intentionally impossible to obtain `mainnet_ready: true` merely by
running unit tests or setting flags in this repository.
"""
from __future__ import annotations

import argparse
import json
import platform
import shutil
from pathlib import Path

from .storage import load
from .core import verify_chain
from . import __version__

MUST_COMPLETE_EXTERNALLY = (
    ('third_party_audit', 'Independent security audit with remediation re-review'),
    ('machine_checked_proofs', 'Formal verification of consensus and asset invariants'),
    ('production_bft', 'Multi-host Byzantine fault injection, view changes and liveness'),
    ('production_p2p', 'Public-peer discovery, identity/rate limits, DDoS evaluation'),
    ('hsm_pqc', 'Production key ceremony, HSM/KMS or reviewed secure signer'),
    ('rust_full_parity', 'Extended differential fuzzing and independently audited bytecode parity'),
    ('multi_host_10k_tps', '10,000 finalized TPS sustained 60s with PQC + BFT + DB'),
    ('third_party_zk', 'Soundness review of real proof system and bridge light clients'),
    ('operational_dr', 'Disaster recovery, secure upgrades and monitoring runbooks'),
    ('evm_consensus_compatibility', 'Signed EVM transactions in revm with audited gas, state root and full JSON-RPC'),
    ('multi_shard_finality', 'Independently validated BFT shards, safe cross-shard receipts, timeouts and recovery'),
    ('svm_near', 'SVM execution and NEAR WASM hosts cross-VM correctness tests'),
    ('pq_zk', 'Real STARK proof system with privacy and PQC soundness/security review'),
)


def report(home: Path | None = None) -> dict:
    details = {'python': platform.python_version(), 'machine': platform.machine(),
               'rust_compiler_found': shutil.which('rustc') is not None,
               'cargo_found': shutil.which('cargo') is not None}
    local_checks = {}
    if home is not None:
        config_path = home / 'network.json'
        if not config_path.is_file():
            local_checks['network'] = {'ok':False,'reason':'network.json missing'}
        else:
            try:
                c=load(config_path)
                local_checks['consensus_bft_lab'] = {'ok':c.get('consensus')=='bft-lab'}
                local_checks['transport_mtls'] = {'ok':c.get('transport')=='mtls'}
                local_checks['keys_encrypted'] = {'ok':c.get('encrypted_keys') is True}
                local_checks['pqc_enabled'] = {'ok':c.get('algorithm') in ('ML-DSA-65','SLH-DSA')}
                hashes=[]
                from .chain_store import load_chain_dir
                for i in range(c['validator_count']):
                    # KV-aware read (v1.4 item 3): nodes persist blocks in
                    # chain.kv.sqlite3; chain.json is only an export now.
                    chain=load_chain_dir(home/f'node{i}')
                    verify_chain(chain)
                    if chain['genesis']['hash'] != c['genesis_hash']:
                        raise ValueError('genesis mismatch')
                    hashes.append((len(chain['blocks']), chain['blocks'][-1]['hash'] if chain['blocks'] else c['genesis_hash']))
                local_checks['node_chain_replay']={'ok':True,'nodes':len(hashes)}
                local_checks['node_heads_equal']={'ok':len(set(hashes))==1}
            except (OSError, ValueError, KeyError, TypeError, IndexError) as exc:
                local_checks['network']={'ok':False,'reason':type(exc).__name__ + ': ' + str(exc)[:120]}
    if home is not None:
        # Security event summary (hardening 2026-11-17, Task F #6): counts
        # only, informational — recorded attacks never flip this to not-ok.
        from .security_log import summarize_file
        sec_total, sec_events = 0, {}
        candidates = [home / 'security-events.jsonl',
                      *sorted(home.glob('node*/security-events.jsonl'))]
        for candidate in candidates:
            summary = summarize_file(candidate)
            sec_total += summary['total']
            for name, count in summary['events'].items():
                sec_events[name] = sec_events.get(name, 0) + count
        local_checks['security_events'] = {'ok': True, 'total': sec_total,
                                           'events': sec_events}
    blockers = [{'id':k,'requirement':v,'status':'NOT CERTIFIED'} for k,v in MUST_COMPLETE_EXTERNALLY]
    capabilities = {
        'evm_standard_raw_tx': 'two separate modes: 913701 off-consensus disposable lab; 913702 BFT-committed SIMPLE VALUE TRANSFER subledger; NO revm or full EVM',
        'multi_host_private_bft': 'private-IP mTLS bundle, leader-local signatures, single-machine isolated-key failover verified; physical WAN NOT verified',
        'svm_transfer': 'off-consensus authenticated system-transfer subset only',
        'near_wasm': 'off-consensus import-free i32 WASM subset only',
        'sampled_trace': 'Merkle and Fiat-Shamir demonstration; NOT a STARK or ZK proof',
        'gossip_envelope': 'signed message and replay check; NOT an operational P2P overlay',
        'fn_dsa_1024': 'not implemented / not activated',
        'native_rust_compiled_in_this_release': True,
        'native_rust_build_scope': 'Linux x86_64 test build; see docs/CONTINUATION_RESULTS.md',
        'bft_multi_host_certified': False,
        'tps_10000_60sec_certified': False,
    }
    return {'project':'FORTRESS', 'version':__version__, 'scope':'local research / devnet',
            'research_capabilities':capabilities,
            'devnet_inspection_ok':bool(local_checks) and all(x['ok'] for x in local_checks.values()),
            'mainnet_ready':False, 'release_decision':'NO-GO',
            'environment':details,'local_checks':local_checks,'blocking_gates':blockers,
            'note':'No self-certification of external audit, production BFT, formal proof or 10k finalized TPS.'}


def main(argv=None):
    p=argparse.ArgumentParser(description='FORTRESS fail-closed mainnet release gate')
    p.add_argument('--home', type=Path)
    p.add_argument('--output', type=Path)
    a=p.parse_args(argv)
    data=report(a.home)
    blob=json.dumps(data,ensure_ascii=False,indent=2)
    if a.output:
        a.output.write_text(blob+'\n',encoding='utf-8')
    print(blob)
    return 2 if not data['mainnet_ready'] else 0

if __name__=='__main__':raise SystemExit(main())
