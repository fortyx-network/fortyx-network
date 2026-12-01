"""Machine-readable *blocking* readiness status for FORTRESS v1.4.0.

NEVER treat existence of code or a passing unit test as independent audit.
"""
from __future__ import annotations
import argparse
import json
import shutil
from pathlib import Path

ROOT=Path(__file__).resolve().parent.parent


def status():
    rust_runner=ROOT/'rust/fortress-engine/target/release/forte_runner'
    return {
      'release':'FORTRESS L1 1.4.0',
      'chain_id':'fortress-local-devnet-6',
      'mainnet_go':False,
      'safety':'NO-GO: development-only; no real assets',
      'features':{
        'forte_python_vm':'development implementation; on-chain execution',
        'forte_linear_ownership':'static/resource checks for supported v3 syntax; incomplete generalized borrow/reference system',
        'contract_atomic_rollback':'development implementation + regression tests',
        'local_dual_parallel':'development implementation; optional serial parity check',
        'cross_shard_receipts':'off-chain research model; no independent shard consensus',
        'post_quantum_ml_dsa':'local validator signature experiments; no PQ FORTE contract API',
        'ethereum_keccak_abi_rlp':'test vectors passed for new primitives',
        'evm_opcode_lab':'bounded experimental subset; off-consensus',
        'ethereum_json_rpc':'read-only partial RPC on separate localhost port',
        'ethereum_eip1559':'syntax-only parsing, NO signature verification',
        'revm_upstream':'pinned dependency + initialization spike source; not built locally',
      },
      'required_before_mainnet':[
        'Build and verify all Rust FORTE VM opcodes including INVOKE, gas/rollback/event parity',
        'Revm full Ethereum fork-consistent EVM execution + state trie + gas + receipts',
        'EIP-1559 signature recovery/validation, chain ID replay protection, transaction persistence',
        'Ethereum JSON-RPC coverage including eth_sendRawTransaction/eth_estimateGas and MetaMask/ethers.js suite',
        'Cross-VM and cross-shard signed/verified settlement with failure atomicity',
        'Multiple hosts fault-injection BFT, PQ workload and 60s confirmed-TPS measurement',
        'Independent third-party security audit with remediations verified',
        'HSM/KMS and network operations hardening',
      ],
      'local_toolchain':{'cargo_present':shutil.which('cargo') is not None,
                         'rustc_present':shutil.which('rustc') is not None,
                         'runner_file_present':rust_runner.is_file()},
    }

def main():
    p=argparse.ArgumentParser()
    p.add_argument('--require-mainnet',action='store_true')
    args=p.parse_args()
    print(json.dumps(status(),ensure_ascii=False,indent=2))
    if args.require_mainnet and not status()['mainnet_go']:raise SystemExit(2)
if __name__=='__main__':main()
