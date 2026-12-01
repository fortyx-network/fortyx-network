"""FORTE 0.5 actual multi-process local validator integration smoke test."""
from __future__ import annotations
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

SOURCE = 'contract Counter { state total: u64 = 0; pub fn add(by: u64) { require (by > 0); set total = total + by; } }'


def test_forte_stateful_contract_on_three_independent_validator_processes(tmp_path):
    home = tmp_path / 'forte_network'
    init(home)
    ports = None
    for base in range(27001, 27500, 5):
        sock = []
        try:
            for port in range(base, base+4):
                s = socket.socket()
                s.bind(('127.0.0.1', port))
                sock.append(s)
            ports = list(range(base, base+4))
            break
        except OSError:
            pass
        finally:
            for s in sock: s.close()
    if ports is None: pytest.skip('no local ports')
    processes=[]
    try:
        for i in range(3):
            env={**os.environ, 'PYTHONPATH': str(Path(__file__).resolve().parents[1]),
                 'FORTRESS_EXEC_BACKEND': 'thread', 'FORTRESS_EXEC_WORKERS':'4'}
            proc=subprocess.Popen([sys.executable,'-m','fortress.network','--home',str(home),
                                   'serve','--node',str(i),'--port',str(ports[i])],
                                  stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,env=env)
            processes.append(proc)
            for _ in range(75):
                try:
                    request(ports[i], '/status')
                    break
                except ConnectionError:
                    time.sleep(.05)
            else:
                raise RuntimeError('node failed to start')
        faucet=load(home/'wallets'/'faucet.json')
        program=compile_contract(SOURCE)
        deploy=create_signed_tx(faucet,faucet['address'],0,1,kind='deploy_contract',policy={'program':program})
        assert finalize(home,deploy,ports)['quorum_committed']
        addr=derived_address(faucet['address'],1)
        call=create_signed_tx(faucet,addr,0,2,kind='call_contract',
              policy={'function':'add','args':{'by':15},'gas_limit':512})
        assert finalize(home,call,ports)['quorum_committed']
        roots=set()
        hashes=set()
        for port in ports[:3]:
            chain=request(port,'/chain')
            assert verify_chain(chain)
            assert chain['state']['contracts'][addr]['storage']['total']==15
            roots.add(chain['blocks'][-1]['state_root'])
            hashes.add(chain['blocks'][-1]['hash'])
        assert len(roots)==len(hashes)==1
    finally:
        for proc in processes: proc.terminate()
        for proc in processes:
            try: proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=3)
