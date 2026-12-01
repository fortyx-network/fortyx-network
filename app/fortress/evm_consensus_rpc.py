"""LOCAL-ONLY bridge from EIP-1559 transfer RPC into REAL BFT devnet blocks.

Not full Ethereum or production. A fixed private BFT-lab network, one
coordinator process, and a 1-native-unit == 1-lab-wei subledger are required.
No Ethereum mempool, withdrawals or rollups.

Modes (FORTRESS_EVM_BACKEND):
- python / revm-verify (default family): simple transfers only, recorded in
  BFT blocks; receipts report the fixed 21000 gas of the transfer rules.
- revm-exec: additionally, contract creation and contract calls are executed
  by the real revm engine (fortress/revm_exec.py) with revm's actual
  per-opcode gas; eth_call, eth_getStorageAt, eth_getCode and revm-derived
  eth_estimateGas are served from the revm state. Contract txs are recorded
  in the RPC layer's revm journal (revm_exec_state.json /
  revm_exec_receipts.json next to the devnet home), NOT in BFT blocks:
  fortress/core.py still admits only simple transfers as consensus
  envelopes. Simple transfers keep using the BFT path in every mode.
"""
from __future__ import annotations
import argparse
import copy
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from .core import (wrap_evm_transaction, create_signed_tx, Reject, verify_chain,
                   EVM_CONSENSUS_CHAIN_ID)
from .evm_primitives import parse_data, parse_quantity, validate_address
from .evm_signed_lab import recover_eip1559
from .storage import load
from .vault import load_signer
from . import network

MAX_RPC_BYTES=270000


class EVMConsensusRPC:
    def __init__(self, home: Path, *, base_port: int | None = None):
        self.home=Path(home)
        config=load(self.home/'network.json')
        if config.get('consensus')!='bft-lab' or config.get('transport')!='mtls':
            raise Reject('consensus EVM RPC requires mTLS BFT-lab devnet')
        if base_port is not None and base_port!=config['base_port']:
            raise Reject('EVM RPC node port mismatch')
        self.ports=network._ports(config['base_port'],config['validator_count'])
        self.config=config
        network.configure_transport(self.home)
        network.configure_peers(config)
        self._lock=threading.RLock()
        self.revm_mode=False
        self.revm_state=None
        self.revm_receipts={}
        try:
            from .revm_ledger import backend as _backend
            self.revm_mode=_backend()=='revm-exec'
        except Exception:
            self.revm_mode=False
        if self.revm_mode:
            from . import revm_exec as _revm_exec
            self.revm_state=_revm_exec.load_state(self.home/'revm_exec_state.json')
            rpath=self.home/'revm_exec_receipts.json'
            if rpath.is_file():
                try:self.revm_receipts=json.loads(rpath.read_text())
                except ValueError:self.revm_receipts={}

    def _chain(self):
        last=None; best=None
        for p in self.ports:
            try:
                data=network.request(p,'/chain')
                if data['genesis']['hash']!=self.config['genesis_hash'] or not verify_chain(data):
                    raise Reject('unverified EVM RPC chain')
                if best is not None:
                    n=min(len(best['blocks']),len(data['blocks']))
                    if best['blocks'][:n]!=data['blocks'][:n]:
                        raise Reject('conflicting certified peer history; halt EVM RPC')
                if best is None or len(data['blocks'])>len(best['blocks']):best=data
            except (ConnectionError,ValueError,KeyError) as exc:
                last=exc
            except Reject as exc:
                # Certified peer divergence is NOT a recoverable network timeout.
                if 'conflicting certified' in str(exc):raise
                last=exc
        if best is not None:return best
        raise Reject('no trusted chain available') from last

    @staticmethod
    def _receipt(chain, hash_):
        if type(hash_) is not str or len(hash_)!=66 or not hash_.startswith('0x'):
            raise ValueError('invalid transaction hash')
        bytes.fromhex(hash_[2:])
        for block in chain['blocks']:
            for index, envelope in enumerate(block['transactions']):
                if type(envelope) is not dict or envelope.get('kind')!='evm_raw_transfer':continue
                raw=parse_data(envelope['raw'],maximum=131072)
                parsed=recover_eip1559(raw,expected_chain_id=EVM_CONSENSUS_CHAIN_ID)
                if parsed['hash']!=hash_.lower():continue
                price=min(parsed['max_fee_per_gas'],1+parsed['max_priority_fee_per_gas'])
                return {'transactionHash':parsed['hash'],'transactionIndex':hex(index),
                        'blockNumber':hex(block['height']), 'blockHash':'0x'+block['hash'],
                        'from':parsed['from'],'to':parsed['to'], 'gasUsed':hex(21000),
                        'cumulativeGasUsed':hex(21000),'effectiveGasPrice':hex(price),
                        'status':'0x1','type':'0x2','contractAddress':None,'logs':[],
                        'logsBloom':'0x'+'00'*256}
        return None

    def _revm_seed(self, chain):
        """First-touch seeding: accounts absent from the revm state adopt the
        native subledger balance/nonce; accounts the revm journal already
        tracks keep their revm values (the journal is authoritative for them
        once an account has executed a revm tx)."""
        seeded=copy.deepcopy(self.revm_state)
        accounts=seeded.setdefault('accounts',{})
        state=chain['state']
        for address in set(state['evm_balances'])|set(state['evm_nonces']):
            key=address.lower()
            if key not in accounts:
                accounts[key]={'balance':state['evm_balances'].get(address,0),
                               'nonce':state['evm_nonces'].get(address,0)}
        return seeded

    def _revm_persist(self):
        from . import revm_exec as _revm_exec
        _revm_exec.save_state(self.home/'revm_exec_state.json',self.revm_state)
        path=self.home/'revm_exec_receipts.json'
        tmp=path.with_suffix('.json.tmp')
        tmp.write_text(json.dumps(self.revm_receipts))
        tmp.replace(path)

    def _revm_send(self, raw: bytes) -> str:
        """Execute a contract creation/call through revm and journal it.

        The revm execution result (status, gas_used, state changes) is what
        gets recorded. Admission rejections raise Reject and record nothing.
        Engine failures propagate as RevmExecError (fail closed)."""
        from . import revm_exec as _revm_exec
        chain=self._chain()
        seeded=self._revm_seed(chain)
        receipts,new_state=_revm_exec.execute_txs(seeded,['0x'+raw.hex()])
        receipt=receipts[0]
        if receipt['status']=='rejected':
            raise Reject('revm-exec rejected: '+str(receipt.get('reason'))[:160])
        self.revm_state=new_state
        height=len(chain['blocks'])
        block_hash='0x'+(chain['blocks'][-1]['hash'] if height else chain['genesis']['hash'])
        record=dict(receipt)
        record['blockNumber']=hex(height)
        record['blockHash']=block_hash
        record['raw']='0x'+raw.hex()
        self.revm_receipts[receipt['hash']]=record
        self._revm_persist()
        return receipt['hash']

    @staticmethod
    def _revm_receipt_rpc(record):
        logs=[]
        for i,log in enumerate(record.get('logs',[])):
            logs.append({'address':log['address'],'topics':log['topics'],'data':log['data'],
                         'blockNumber':record['blockNumber'],'blockHash':record['blockHash'],
                         'transactionHash':record['hash'],'transactionIndex':'0x0',
                         'logIndex':hex(i),'removed':False})
        return {'transactionHash':record['hash'],'transactionIndex':'0x0',
                'blockNumber':record['blockNumber'],'blockHash':record['blockHash'],
                'from':record['from'],'to':record['to'],'gasUsed':hex(record['gas_used']),
                'cumulativeGasUsed':hex(record['gas_used']),
                'effectiveGasPrice':hex(record['effective_gas_price']),
                'status':'0x1' if record['status']=='success' else '0x0','type':'0x2',
                'contractAddress':record.get('contract_address'),'logs':logs,
                'logsBloom':'0x'+'00'*256}

    def fund(self, address: str, amount: int) -> dict:
        """Explicit trusted faucet-to-EVM allocation; fee accounted in native supply."""
        if not validate_address(address) or type(amount) is not int or not 0<amount<=100000000:
            raise ValueError('invalid research funding request')
        with self._lock:
            chain=self._chain()
            wallet=load_signer(self.home/'wallets'/'faucet.json')
            if wallet['address']!=chain['origin']['initial_address']:
                raise Reject('wrong faucet')
            nonce=chain['state']['nonces'].get(wallet['address'],0)+1
            tx=create_signed_tx(wallet,wallet['address'],amount,nonce,kind='evm_fund',
                                policy={'evm_address':address.lower()})
            result=network.finalize_bft(self.home,tx,self.ports)
            if not result['quorum_committed']:
                raise Reject('EVM funding pending recovery; use network resume')
            return result

    def dispatch(self,method,params):
        if type(method) is not str or type(params) is not list:
            raise ValueError('invalid Ethereum RPC method')
        if method=='web3_clientVersion': return 'FORTRESS/CONSENSUS-EVM-SUBLEDGER/2.3.0 (research only)'
        if method=='eth_chainId': return hex(EVM_CONSENSUS_CHAIN_ID)
        if method=='net_version': return str(EVM_CONSENSUS_CHAIN_ID)
        if method=='eth_accounts': return []
        if method=='eth_gasPrice': return '0x2'
        if method=='eth_maxPriorityFeePerGas': return '0x1'
        if method=='eth_blockNumber': return hex(len(self._chain()['blocks']))
        if method in ('eth_getBalance','eth_getTransactionCount'):
            if len(params) not in (1,2) or not validate_address(params[0]) or \
                    (len(params)==2 and params[1] not in ('latest','pending')):
                raise ValueError('invalid account query')
            state=self._chain()['state']
            name='evm_balances' if method=='eth_getBalance' else 'evm_nonces'
            return hex(state[name].get(params[0].lower(),0))
        if method=='eth_getCode':
            if len(params) not in (1,2) or not validate_address(params[0]):
                raise ValueError('invalid code request')
            if self.revm_mode:
                from . import revm_exec as _revm_exec
                return _revm_exec.get_code(self.revm_state,params[0])
            return '0x'
        if method=='eth_getStorageAt':
            if not self.revm_mode:
                raise ValueError('storage reads require revm-exec mode')
            if len(params) not in (2,3) or not validate_address(params[0]):
                raise ValueError('invalid storage request')
            from . import revm_exec as _revm_exec
            slot=parse_quantity(params[1])
            return _revm_exec.get_storage_at(self.revm_state,params[0],slot)
        if method=='eth_call':
            if not self.revm_mode:
                raise ValueError('eth_call requires revm-exec mode')
            if len(params) not in (1,2) or type(params[0]) is not dict \
                    or not validate_address(params[0].get('to')):
                raise ValueError('invalid eth_call request')
            from . import revm_exec as _revm_exec
            call=params[0]
            sender=call.get('from','0x'+'00'*20)
            if not validate_address(sender):
                raise ValueError('invalid eth_call sender')
            data=parse_data(call.get('data',call.get('input','0x')),maximum=65536)
            value=parse_quantity(call['value']) if 'value' in call else 0
            gas=parse_quantity(call['gas'],maximum=30000000) if 'gas' in call else 30000000
            seeded=self._revm_seed(self._chain())
            out=_revm_exec.eth_call(seeded,sender=sender,to=call['to'],
                                    data='0x'+data.hex(),value=value,gas_limit=gas)
            if out.get('status')!='success':
                raise ValueError('eth_call '+str(out.get('status'))+': '+str(out.get('reason') or out.get('return_data'))[:160])
            return out['return_data']
        if method=='eth_estimateGas':
            if self.revm_mode and len(params) in (1,2) and type(params[0]) is dict:
                from . import revm_exec as _revm_exec
                call=params[0]
                data=parse_data(call.get('data',call.get('input','0x')),maximum=65536)
                to=call.get('to')
                seeded=self._revm_seed(self._chain())
                if data!=b'' or to is None or \
                        (validate_address(to) and _revm_exec.get_code(seeded,to)!='0x'):
                    sender=call.get('from','0x'+'00'*20)
                    if not validate_address(sender):
                        raise ValueError('invalid estimateGas sender')
                    value=parse_quantity(call['value']) if 'value' in call else 0
                    gas=parse_quantity(call['gas'],maximum=30000000) if 'gas' in call else 30000000
                    try:
                        estimate=_revm_exec.estimate_gas(seeded,sender=sender,to=to,
                                                         data='0x'+data.hex(),value=value,gas_limit=gas)
                    except _revm_exec.RevmExecError as exc:
                        raise ValueError(str(exc)[:180]) from exc
                    return hex(estimate)
            if len(params) not in (1,2) or type(params[0]) is not dict or \
                    not validate_address(params[0].get('to')) or \
                    parse_data(params[0].get('data',params[0].get('input','0x')),maximum=4096)!=b'':
                raise ValueError('only EVM value transfer gas estimation supported')
            return hex(21000)
        if method=='eth_getTransactionReceipt':
            if len(params)!=1:raise ValueError('expected one transaction hash')
            if self.revm_mode and type(params[0]) is str \
                    and params[0].lower() in self.revm_receipts:
                return self._revm_receipt_rpc(self.revm_receipts[params[0].lower()])
            return self._receipt(self._chain(),params[0])
        if method=='eth_feeHistory':
            if len(params)!=3 or type(params[0]) is not str or \
                    params[1] not in ('latest','pending') or type(params[2]) is not list:
                raise ValueError('invalid feeHistory arguments')
            count=parse_quantity(params[0],maximum=20)
            if count<1 or len(params[2])>20 or any(type(q) is not int or q<0 or q>100 for q in params[2]):
                raise ValueError('invalid feeHistory request bound')
            height=len(self._chain()['blocks']); n=min(count,height+1)
            return {'oldestBlock':hex(height+1-n),'baseFeePerGas':['0x1']*(n+1),
                    'gasUsedRatio':[0.0]*n,
                    'reward':[['0x1']*len(params[2]) for _ in range(n)]}
        if method=='eth_getTransactionByHash':
            if len(params)!=1:raise ValueError('expected transaction hash')
            hash_=params[0]
            if self.revm_mode and type(hash_) is str \
                    and hash_.lower() in self.revm_receipts:
                record=self.revm_receipts[hash_.lower()]
                parsed=recover_eip1559(parse_data(record['raw']),expected_chain_id=EVM_CONSENSUS_CHAIN_ID)
                return {'hash':hash_,'nonce':hex(parsed['nonce']),'from':parsed['from'],'to':parsed['to'],
                        'value':hex(parsed['value']),'gas':hex(parsed['gas_limit']),
                        'maxFeePerGas':hex(parsed['max_fee_per_gas']),
                        'maxPriorityFeePerGas':hex(parsed['max_priority_fee_per_gas']),
                        'input':parsed['calldata'],'type':'0x2','blockHash':record['blockHash'],
                        'blockNumber':record['blockNumber'],
                        'transactionIndex':'0x0'}
            receipt=self._receipt(self._chain(),hash_)
            if receipt is None:return None
            chain=self._chain()
            block=chain['blocks'][int(receipt['blockNumber'],16)-1]
            entry=block['transactions'][int(receipt['transactionIndex'],16)]
            parsed=recover_eip1559(parse_data(entry['raw']),expected_chain_id=EVM_CONSENSUS_CHAIN_ID)
            return {'hash':hash_,'nonce':hex(parsed['nonce']),'from':parsed['from'],'to':parsed['to'],
                    'value':hex(parsed['value']),'gas':hex(parsed['gas_limit']),
                    'maxFeePerGas':hex(parsed['max_fee_per_gas']),
                    'maxPriorityFeePerGas':hex(parsed['max_priority_fee_per_gas']),
                    'input':'0x','type':'0x2', 'blockHash':receipt['blockHash'],
                    'blockNumber':receipt['blockNumber'],
                    'transactionIndex':receipt['transactionIndex']}
        if method=='eth_getBlockByNumber':
            if len(params)!=2 or type(params[1]) is not bool:
                raise ValueError('invalid block request')
            chain=self._chain();blocks=chain['blocks']
            tag=params[0]
            if tag in ('latest','pending'):height=len(blocks)
            else:height=parse_quantity(tag,maximum=10000000)
            if height>len(blocks):return None
            block=chain['genesis'] if height==0 else blocks[height-1]
            parent=block['parent_hash']
            txs=[]
            for i,entry in enumerate(block['transactions']):
                if type(entry) is dict and entry.get('kind')=='evm_raw_transfer':
                    parsed=recover_eip1559(parse_data(entry['raw']),expected_chain_id=EVM_CONSENSUS_CHAIN_ID)
                    txs.append(self.dispatch('eth_getTransactionByHash',[parsed['hash']]) if params[1] else parsed['hash'])
            return {'number':hex(height),'hash':'0x'+block['hash'],
                    'parentHash':'0x'+parent,'transactions':txs,'gasLimit':hex(30000000),
                    'gasUsed':hex(21000*len(txs)),'baseFeePerGas':'0x1',
                    'timestamp':'0x0','difficulty':'0x0','miner':'0x'+'00'*20,
                    'stateRoot':'0x'+block['state_root'],
                    'transactionsRoot':'0x'+block['tx_root'],
                    'nonce':'0x0000000000000000','sha3Uncles':'0x'+'00'*32,
                    'logsBloom':'0x'+'00'*256,'receiptsRoot':'0x'+'00'*32,
                    'extraData':'0x','size':'0x0','uncles':[]}
        if method=='eth_sendRawTransaction':
            if len(params)!=1 or type(params[0]) is not str:
                raise ValueError('expected one signed raw EIP-1559 transfer')
            raw=parse_data(params[0],maximum=131072)
            if self.revm_mode:
                parsed=recover_eip1559(raw,expected_chain_id=EVM_CONSENSUS_CHAIN_ID)
                if parsed['to'] is None or parsed['calldata']!='0x' \
                        or parsed['access_list_accounts']:
                    # Contract creation/call (or an access-list tx, which the
                    # revm engine rejects explicitly): revm journal path.
                    with self._lock:
                        return self._revm_send(raw)
            tx=wrap_evm_transaction(raw)
            with self._lock:
                result=network.finalize_bft(self.home,tx,self.ports)
                if not result['quorum_committed']:
                    raise Reject('EVM block pending recovery; do not retry until resolved')
                return recover_eip1559(raw,expected_chain_id=EVM_CONSENSUS_CHAIN_ID)['hash']
        raise ValueError('method unsupported by consensus EVM transfer subset')


def serve(home: Path,port:int=18545) -> None:
    if not 1024<=port<=65535:raise ValueError('invalid RPC port')
    lab=EVMConsensusRPC(home)
    # Security hardening follow-up (2026-11-17, Task F documented hook):
    # per-IP rate/payload guard, same pattern as fortress.network.serve.
    from . import net_guard as _net_guard
    guard=_net_guard.from_env()
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            if self.path!='/':self.send_error(404);return
            try:
                guard.check_request(self.client_address[0],self.path)
            except Reject:
                self.send_error(429);return
            code=200; payload={}; request={}
            try:
                count=int(self.headers.get('Content-Length','-1'))
                if not 0<count<=MAX_RPC_BYTES:raise ValueError('invalid payload size')
                raw_body=self.rfile.read(count)
                guard.check_payload(raw_body)
                request=network._loads_strict(raw_body)
                if request.get('jsonrpc')!='2.0' or type(request.get('id')) not in (int,str):
                    raise ValueError('invalid jsonrpc envelope')
                result=lab.dispatch(request.get('method'),request.get('params',[]))
                payload={'jsonrpc':'2.0','id':request['id'],'result':result}
            except (Reject,ValueError,KeyError,ConnectionError,TimeoutError) as exc:
                payload={'jsonrpc':'2.0','id':request.get('id') if isinstance(request,dict) else None,
                         'error':{'code':-32000,'message':str(exc)[:180]}}
            raw=json.dumps(payload,separators=(',',':')).encode()
            self.send_response(code)
            self.send_header('Content-Type','application/json')
            self.send_header('Content-Length',str(len(raw)))
            self.send_header('Cache-Control','no-store')
            self.send_header('X-Content-Type-Options','nosniff')
            self.end_headers();self.wfile.write(raw)
        def log_message(self,*_args):pass
    server=ThreadingHTTPServer(('127.0.0.1',port),Handler)
    server.daemon_threads=True
    server.request_queue_size=32
    print(f'RESEARCH EVM consensus transfer RPC on http://127.0.0.1:{port} -- NO CONTRACTS / NO REAL FUNDS',flush=True)
    try:server.serve_forever()
    finally:server.server_close()


def main(argv=None):
    ap=argparse.ArgumentParser(description='Experimental EVM subledger (NOT full EVM/production)')
    ap.add_argument('--home',default='.fortress-network')
    sub=ap.add_subparsers(dest='action',required=True)
    p=sub.add_parser('serve');p.add_argument('--port',type=int,default=18545)
    p=sub.add_parser('fund');p.add_argument('--to',required=True);p.add_argument('--amount',type=int,required=True)
    a=ap.parse_args(argv)
    if a.action=='serve':serve(Path(a.home),a.port)
    else:print(json.dumps(EVMConsensusRPC(Path(a.home)).fund(a.to,a.amount),indent=2))

if __name__=='__main__':main()
