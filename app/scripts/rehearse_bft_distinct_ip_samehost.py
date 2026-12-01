"""REHEARSAL ONLY — NOT the independent-host test the user asked for.

Runs scripts/launch_independent_node.sh exactly as on real hosts, but the four
"hosts" are distinct loopback IPs (127.0.0.11-14) on ONE machine, each node in
its own home directory extracted from the same bundle. This does NOT satisfy
"4 independent hosts with different IPs": same kernel, same CPU, same disk,
no real network. Use scripts/INDEPENDENT_HOSTS_RUNBOOK_20261117.md on real hosts.

Checks: (1) 4 nodes finalize; (2) one node stopped -> remaining 3 still
finalize (leader rotation via timeout certificate if needed); (3) restarted node
syncs to the same verified head and participates again.
"""
from __future__ import annotations
import json, os, shutil, signal, subprocess, sys, tempfile, time
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from fortress.network import configure_transport, configure_peers, finalize_bft, request, _ports
from fortress.storage import load
from fortress.vault import load_signer
from fortress.core import create_signed_tx, verify_chain, Reject
from fortress.crypto import new_wallet

HOSTS = ['127.0.0.11', '127.0.0.12', '127.0.0.13', '127.0.0.14']
BASE = int(os.environ.get('BASE_PORT', '18811'))
log = []
def say(**kw):
    kw['t'] = round(time.time(), 3); log.append(kw); print(json.dumps(kw), flush=True)


def main():
    work = Path(tempfile.mkdtemp(prefix='fortyx-rehearsal-'))
    env = {**os.environ, 'PEER_HOSTS': ','.join(HOSTS), 'BASE_PORT': str(BASE)}
    coord = work / 'coordinator'
    subprocess.run(['bash', 'scripts/launch_independent_node.sh'], cwd=ROOT, check=True,
                   env={**env, 'INIT_ONLY': '1', 'FORTRESS_HOME': str(coord)}, capture_output=True)
    bundle = work / 'network-bundle.tgz'
    subprocess.run(['tar', 'czf', str(bundle), '-C', str(coord), '.'], check=True)
    procs = {}
    def start(i):
        h = work / f'host{i}'
        lf = open(work / f'host{i}.log', 'a')
        procs[i] = subprocess.Popen(['bash', 'scripts/launch_independent_node.sh'], cwd=ROOT,
                                    env={**env, 'NODE_INDEX': str(i), 'NETWORK_BUNDLE': str(bundle),
                                         'FORTRESS_HOME': str(h)}, stdout=lf, stderr=subprocess.STDOUT,
                                    start_new_session=True)
    for i in range(4): start(i)
    cfg = load(coord / 'network.json')
    configure_transport(coord); configure_peers(cfg)
    ports = _ports(BASE, 4)
    def wait_up(idx, timeout=30):
        end = time.time() + timeout
        while True:
            try:
                return [request(ports[i], '/status') for i in idx]
            except Exception:
                if time.time() > end: raise
                time.sleep(0.2)
    wait_up(range(4)); say(step='4 nodes up', bind_ips=HOSTS)
    faucet = load_signer(coord / 'wallets' / 'faucet.json')
    nonce = [0]
    def send_block(n=5, live=None):
        anchor = request(ports[live[0] if live else 0], '/status')
        txs = []
        for _ in range(n):
            nonce[0] += 1
            txs.append(create_signed_tx(faucet, new_wallet(cfg['algorithm'])['address'], 1, nonce[0]))
        for rnd in range(0, 6):
            try:
                r = finalize_bft(coord, txs, ports, round=rnd)
                return r, rnd
            except Exception as e:
                say(step='round failed, rotating leader', round=rnd, error=str(e)[:160])
                p = coord / 'pending.json'
                if p.exists(): p.unlink()
        raise RuntimeError('no round finalized')
    def heads(idx):
        return {i: (s['height'], s['latest_hash']) for i, s in zip(idx, [request(ports[i], '/status') for i in idx])}
    ok = {}
    for _ in range(3):
        r, rnd = send_block()
        say(step='finalized with 4 nodes', height=r['height'], round=rnd, committed=r['nodes_committed'])
    h = heads(range(4)); ok['all4_same_head'] = len(set(h.values())) == 1; say(step='heads', heads=h)
    # stop node 3 (simulated host down)
    os.killpg(procs[3].pid, signal.SIGTERM); procs[3].wait(10); say(step='node 3 stopped')
    for _ in range(4):
        r, rnd = send_block(live=[0, 1, 2])
        say(step='finalized with node3 down', height=r['height'], round=rnd, committed=r['nodes_committed'],
            quorum=r['quorum_committed'])
    h3 = heads([0, 1, 2]); ok['three_nodes_finalize'] = len(set(h3.values())) == 1 and r['quorum_committed']
    # restart node 3 and sync
    start(3); wait_up([3]); say(step='node 3 restarted', status=heads([3]))
    out = subprocess.run([sys.executable, '-m', 'fortress.network', '--home', str(coord), 'sync',
                          '--from-port', str(ports[0]), '--to-port', str(ports[3])], cwd=ROOT,
                         capture_output=True, text=True, timeout=60)
    say(step='sync node0 -> node3', rc=out.returncode, out=out.stdout[-300:], err=out.stderr[-300:])
    h = heads(range(4)); ok['restarted_synced'] = len(set(h.values())) == 1; say(step='heads after sync', heads=h)
    r, rnd = send_block()
    say(step='finalized after rejoin', height=r['height'], round=rnd, committed=r['nodes_committed'])
    ok['restarted_participates'] = ports[3] in r['nodes_committed']
    chain = request(ports[3], '/chain'); ok['node3_verify_chain'] = bool(verify_chain(chain))
    for p in procs.values():
        try: os.killpg(p.pid, signal.SIGTERM)
        except ProcessLookupError: pass
    result = {'rehearsal': 'SAME-HOST distinct loopback IPs (NOT independent hosts)',
              'meets_user_requirement_independent_hosts': False, 'checks': ok, 'log': log}
    out = ROOT / 'docs' / 'run_20261117' / 'bft_rehearsal_samehost.json'
    out.write_text(json.dumps(result, indent=2)); print(json.dumps(ok))
    shutil.rmtree(work, ignore_errors=True)

if __name__ == '__main__':
    main()
