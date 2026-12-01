"""Validate EVM rules v2 on a FRESH local 4-node BFT-lab devnet (mTLS, same genesis format).

1. `fortress.network init` a fresh devnet, start 4 `serve` processes (single host; this
   is NOT the independent-host test).
2. Genesis identity: the devnet's genesis must be re-derivable byte-for-byte by the
   PRE-change code (ORIG_SNAPSHOT) -> genesis/chain ID unchanged by the rule bump.
3. Fund an EVM address via evm_fund, then finalize EIP-1559 transfers through BFT:
   (a) plain 21000-gas transfer accepted, (b) exact up-front boundary accepted,
   (c) v1-admissible but v2-insufficient tx rejected with no state change,
   all with FORTRESS_EVM_BACKEND=revm-verify set in the coordinator AND every node.
4. All 4 heads equal, verify_chain passes.
"""
from __future__ import annotations
import json, os, subprocess, sys, tempfile, time
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT)); sys.path.insert(0, str(ROOT / 'scripts'))
os.environ['FORTRESS_EVM_BACKEND'] = 'revm-verify'
from fortress.network import configure_transport, finalize_bft, request, _ports
from fortress.storage import load
from fortress.vault import load_signer
from fortress.core import create_signed_tx, verify_chain, wrap_evm_transaction, EVM_RULES_VERSION, CHAIN_ID
from cryptography.hazmat.primitives.asymmetric import ec
from test_revm_ledger_differential import signed, addr
from bench_sustained_smoke_v200 import free_base

ORIG = Path(os.environ.get('FORTYX_ORIG_TREE', '/workspace/fortyx/ORIG_SNAPSHOT'))


def main():
    out = {'evm_rules_version': EVM_RULES_VERSION, 'chain_id': CHAIN_ID, 'checks': {}}
    base = free_base()
    with tempfile.TemporaryDirectory(prefix='fortyx-rulesv2-') as td:
        home = Path(td)
        subprocess.run([sys.executable, '-m', 'fortress.network', '--home', str(home), 'init', '--algorithm', 'ed25519-demo',
                        '--consensus', 'bft-lab', '--secure-transport', '--base-port', str(base)],
                       cwd=ROOT, check=True, capture_output=True)
        cfg = load(home / 'network.json')
        g = load(home / 'node0' / 'chain.json')
        # genesis re-derivation with the PRE-change code
        probe = ("import json,sys; sys.path.insert(0,sys.argv[1]); from fortress.core import make_genesis; "
                 "g=json.load(open(sys.argv[2])); r=make_genesis(g['origin']['initial_address'], g['genesis']['validator_set'], "
                 "g['total_supply'], native_symbol=g['genesis'].get('native_symbol')); print(r['genesis']['hash'])")
        orig_hash = subprocess.run([sys.executable, '-c', probe, str(ORIG), str(home / 'node0' / 'chain.json')],
                                   capture_output=True, text=True, check=True, cwd='/').stdout.strip()
        out['genesis_hash'] = cfg['genesis_hash']
        out['checks']['genesis_rederived_by_pre_change_code'] = orig_hash == cfg['genesis_hash'] == g['genesis']['hash']
        env = {**os.environ, 'PYTHONPATH': str(ROOT), 'FORTRESS_EVM_BACKEND': 'revm-verify'}
        procs = [subprocess.Popen([sys.executable, '-m', 'fortress.network', '--home', str(home), 'serve', '--node', str(i),
                                   '--port', str(base + i)], cwd=ROOT, env=env,
                                  stdout=open(home / f'n{i}.log', 'w'), stderr=subprocess.STDOUT) for i in range(4)]
        try:
            configure_transport(home); ports = _ports(base, 4)
            end = time.time() + 30
            while True:
                try:
                    [request(p, '/status') for p in ports]; break
                except Exception:
                    if time.time() > end: raise
                    time.sleep(.2)
            faucet = load_signer(home / 'wallets' / 'faucet.json')
            key = ec.derive_private_key(0xBEEF, ec.SECP256K1()); a = addr(key); to = '0x' + '56' * 20
            r = finalize_bft(home, [create_signed_tx(faucet, faucet['address'], 400_000, 1, kind='evm_fund',
                                                     policy={'evm_address': a})], ports)
            out['checks']['fund_committed'] = r['quorum_committed']
            # (a) plain transfer: 1000 + 21000*2
            r = finalize_bft(home, [wrap_evm_transaction(signed(key, to=to, nonce=0, value=1000))], ports)
            out['checks']['plain_transfer_committed'] = r['quorum_committed']
            bal = request(ports[0], '/chain/summary')['state']['evm_balances'][a]  # 400000-43000 = 357000
            # (b) exact boundary: value + gas*cap == balance
            gas, cap = 100_000, 3; value = bal - gas * cap
            r = finalize_bft(home, [wrap_evm_transaction(signed(key, to=to, nonce=1, value=value, gas=gas, cap=cap, tip=1))], ports)
            out['checks']['exact_upfront_boundary_committed'] = r['quorum_committed']
            st = request(ports[0], '/chain/summary')['state']
            out['checks']['charged_only_21000_x_price'] = st['evm_balances'][a] == bal - value - 21000 * 2
            # (c) v1-admissible, v2-insufficient
            bal2 = st['evm_balances'][a]; h_before = request(ports[0], '/status')['height']
            bad = wrap_evm_transaction(signed(key, to=to, nonce=2, value=1, gas=21000 * 10, cap=max(1, bal2 // (21000 * 10)) + 1, tip=0))
            try:
                finalize_bft(home, [bad], ports); rejected = False; reason = None
            except Exception as e:
                rejected = True; reason = str(e)[:200]
                p = home / 'pending.json'
                if p.exists(): p.unlink()
            out['checks']['v2_insufficient_rejected'] = rejected and 'up-front' in (reason or '')
            out['reject_reason'] = reason
            heads = [request(p, '/status') for p in ports]
            out['checks']['no_state_change_on_reject'] = all(h['height'] == h_before for h in heads)
            out['checks']['four_heads_equal'] = len({(h['height'], h['latest_hash']) for h in heads}) == 1
            out['checks']['verify_chain_node3'] = bool(verify_chain(request(ports[3], '/chain')))
            out['final_height'] = heads[0]['height']
        finally:
            for p in procs: p.terminate()
            for p in procs: p.wait(5)
    out['all_ok'] = all(out['checks'].values())
    (ROOT / 'docs' / 'run_20261117' / 'evm_rules_v2_fresh_devnet.json').write_text(json.dumps(out, indent=2))
    print(json.dumps(out, indent=2))
    if not out['all_ok']: raise SystemExit(1)


if __name__ == '__main__':
    main()
