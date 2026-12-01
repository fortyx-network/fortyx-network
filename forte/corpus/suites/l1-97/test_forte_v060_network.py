"""4-validator (3 live) local v2 program after JSON serialization: deterministic event/return replay."""
import json
import os
import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest
from fortress.core import create_signed_tx, verify_chain
from fortress.forte_contract import compile_contract, derived_address
from fortress.network import init, finalize, request
from fortress.storage import load

SOURCE='''contract Service {
 state supply: u64 = 20;
 invariant (supply <= 20);
 event Moved(value: u64, destination: address);
 pub view fn amount() -> u64 { return supply; }
 pub fn reduce(n: u64, target: address) -> u64 {
   require (supply >= n);
   set supply = supply - n;
   emit Moved(n, target);
   return supply;
 }
}'''


def test_forte_v2_three_validators_json_order_consensus(tmp_path):
    home = tmp_path / 'v06net'
    init(home)
    ports = None
    for base in range(27601, 28300, 6):
        sockets=[]
        try:
            for port in range(base,base+4):
                s=socket.socket(); s.bind(('127.0.0.1',port)); sockets.append(s)
            ports=list(range(base,base+4)); break
        except OSError: pass
        finally:
            for s in sockets:s.close()
    if ports is None: pytest.skip('no available local ports')
    procs=[]
    try:
        for i in range(3):
            env={**os.environ, 'PYTHONPATH':str(Path(__file__).resolve().parents[1])}
            p=subprocess.Popen([sys.executable,'-m','fortress.network','--home',str(home),
                'serve','--node',str(i),'--port',str(ports[i])],
                env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            procs.append(p)
            for _ in range(80):
                try: request(ports[i],'/status'); break
                except ConnectionError: time.sleep(.05)
            else: raise RuntimeError('validator failed to start')
        faucet=load(home/'wallets'/'faucet.json')
        program=compile_contract(SOURCE)
        # V2 events are positional lists, not JSON key-order-dependent dicts.
        assert program['events']['Moved']==[['value','u64'],['destination','address']]
        assert compile_contract(SOURCE)==json.loads(json.dumps(program))
        tx=create_signed_tx(faucet,faucet['address'],0,1,
            kind='deploy_contract',policy={'program':program})
        assert finalize(home,tx,ports)['quorum_committed']
        contract_addr=derived_address(faucet['address'],1)
        tx=create_signed_tx(faucet,contract_addr,0,2,
            kind='call_contract',policy={'function':'reduce',
            'args':{'n':3,'target':faucet['address']},'gas_limit':512})
        assert finalize(home,tx,ports)['quorum_committed']
        roots=set(); hashes=set()
        for port in ports[:3]:
            chain=request(port,'/chain')
            assert verify_chain(chain)
            inst=chain['state']['contracts'][contract_addr]
            assert inst['storage']['supply']==17
            assert inst['last_call']['return_value']==17
            assert inst['last_call']['events']==[{'event':'Moved',
               'fields':{'value':3,'destination':faucet['address']}}]
            hashes.add(chain['blocks'][-1]['hash'])
            roots.add(chain['blocks'][-1]['state_root'])
        assert len(hashes)==len(roots)==1
        output=subprocess.check_output([
            sys.executable,'-m','fortress.network','--home',str(home),
            'contract','query',contract_addr,'--method','amount',
            '--base-port',str(ports[0])], env={**os.environ,
            'PYTHONPATH':str(Path(__file__).resolve().parents[1])}, timeout=12)
        query=json.loads(output)
        assert query['return_value']==17 and query['storage_unchanged'] is True
    finally:
        for p in procs:p.terminate()
        for p in procs:
            try:p.wait(timeout=3)
            except subprocess.TimeoutExpired:
                p.kill();p.wait(timeout=3)
