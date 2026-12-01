"""Four independent loopback validator processes agree on FORTE v3 nested calls."""
import os
import socket
import subprocess
import sys
import time
from pathlib import Path
import pytest
from fortress.core import create_signed_tx, verify_chain, derived_address
from fortress.forte_contract import compile_contract
from fortress.network import init, finalize, request
from fortress.storage import load


def test_forte_v3_nested_call_multinode_determinism(tmp_path):
    home=tmp_path/'v100net'
    init(home)
    ports=None
    for base in range(30001,30600,6):
        sockets=[]
        try:
            for port in range(base,base+4):
                so=socket.socket(); so.bind(('127.0.0.1',port)); sockets.append(so)
            ports=list(range(base,base+4)); break
        except OSError: pass
        finally:
            for sock in sockets:sock.close()
    if ports is None: pytest.skip('local TCP ports unavailable')
    procs=[]
    try:
        for i in range(4):
            env={**os.environ,'PYTHONPATH':str(Path(__file__).resolve().parents[1]),
                 'FORTRESS_EXEC_BACKEND':'thread','FORTRESS_EXEC_WORKERS':'4'}
            proc=subprocess.Popen([sys.executable,'-m','fortress.network','--home',str(home),
                'serve','--node',str(i),'--port',str(ports[i])],env=env,
                stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            procs.append(proc)
            for _ in range(80):
                try:request(ports[i],'/status'); break
                except ConnectionError:time.sleep(.05)
            else: raise RuntimeError('validator failed to start')
        owner=load(home/'wallets'/'faucet.json')
        child=derived_address(owner['address'],1)
        parent=derived_address(owner['address'],2)
        p0=compile_contract('contract Child {state n:u64=0;pub fn add(by:u64){set n = n+by;}}')
        p1=compile_contract(f'''contract Parent {{
            state n:u64=0;
            pub fn add(by:u64){{set n=n+by;invoke "{child}".add(by=by);}}
        }}''')
        assert p1['version']==3
        for nonce,prog in ((1,p0),(2,p1)):
            tx=create_signed_tx(owner,owner['address'],0,nonce,kind='deploy_contract',policy={'program':prog})
            assert finalize(home,tx,ports)['quorum_committed']
        call=create_signed_tx(owner,parent,0,3,kind='call_contract',policy={
            'function':'add','args':{'by':6},'gas_limit':400})
        assert finalize(home,call,ports)['quorum_committed']
        hashes=set(); roots=set()
        for port in ports:
            chain=request(port,'/chain')
            assert verify_chain(chain)
            assert chain['state']['contracts'][parent]['storage']['n']==6
            assert chain['state']['contracts'][child]['storage']['n']==6
            hashes.add(chain['blocks'][-1]['hash'])
            roots.add(chain['blocks'][-1]['state_root'])
        assert len(hashes)==len(roots)==1
    finally:
        for proc in procs:proc.terminate()
        for proc in procs:
            try: proc.wait(timeout=3)
            except subprocess.TimeoutExpired:proc.kill();proc.wait(timeout=3)
