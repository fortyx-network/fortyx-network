"""Isolated, LOCALHOST-only Ethereum RPC compatibility research laboratory.

Standard raw ETH transfers require --wallet-lab plus disposable balances.
The sandbox is never connected to FORTRESS consensus or real assets.
"""
from __future__ import annotations
import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
from .evm_primitives import parse_data, parse_quantity, validate_address, keccak256
from .evm_lab import EVMFault, execute
from .evm_signed_lab import SignedTransferLab, SignedLabFault

CHAIN_ID=913701  # UNIQUE lab id; never represent as public chain ID

class RPCError(Exception):
    def __init__(self, code, message):
        self.code,self.message=code,message
        super().__init__(message)

class EVMLabRPC:
    def __init__(self, accounts:dict|None=None, signed_laboratory:SignedTransferLab|None=None, *, wallet_lab:bool=False):
        if type(wallet_lab) is not bool or (wallet_lab and signed_laboratory is None):
            raise ValueError("wallet RPC requires disposable signed balances")
        self.signed_laboratory=signed_laboratory
        self.wallet_lab=wallet_lab
        self.wallet_receipts={}
        self.wallet_transactions={}
        self.accounts={}
        if accounts:
            for addr,ent in accounts.items():
                if not validate_address(addr) or type(ent) is not dict or set(ent)-{'code','storage'}:
                    raise ValueError('invalid EVM lab account')
                code=parse_data(ent.get('code','0x'),maximum=8192)
                raw=ent.get('storage',{})
                if type(raw) is not dict or len(raw)>4096:
                    raise ValueError('invalid EVM lab storage')
                storage={parse_quantity(k):parse_quantity(v) for k,v in raw.items()}
                self.accounts[addr.lower()]={'code':code,'storage':storage}

    def dispatch(self, method, params):
        if type(method) is not str or type(params) is not list:
            raise RPCError(-32600,'invalid JSON-RPC request')
        if method=='web3_clientVersion': return 'FORTRESS/EVM-LAB/2.2.0 (off-consensus; research only)'
        # Standard wallet-facing RPC is deliberately opt-in, never advertised as
        # chain consensus.  Pseudo-block fields are simulator metadata only.
        if method=='eth_sendRawTransaction' and self.wallet_lab:
            if len(params)!=1 or type(params[0]) is not str:
                raise RPCError(-32602,'expected one 0x EIP-1559 transaction')
            try:
                raw=parse_data(params[0],maximum=131072)
                receipt=self.signed_laboratory.submit(raw)
            except (ValueError,SignedLabFault) as exc:
                raise RPCError(-32000,'wallet lab rejected signed transfer: '+str(exc)) from exc
            with self.signed_laboratory._lock:
                height=list(self.signed_laboratory.receipts).index(receipt.tx_hash)+1
                block_hash='0x'+keccak256(b'FORTRESS/OFF-CONSENSUS-EVM-LAB\0'+height.to_bytes(8,'big')+bytes.fromhex(receipt.tx_hash[2:])).hex()
                self.wallet_transactions[receipt.tx_hash]={'hash':receipt.tx_hash,
                    'nonce':hex(receipt.nonce),'from':receipt.sender,'to':receipt.recipient,
                    'value':hex(receipt.amount),'gas':'0x5208','gasPrice':hex(receipt.effective_gas_price),
                    'blockNumber':hex(height),'blockHash':block_hash,'transactionIndex':'0x0',
                    'type':'0x2','input':'0x'}
                self.wallet_receipts[receipt.tx_hash]={'transactionHash':receipt.tx_hash,
                    'transactionIndex':'0x0','blockNumber':hex(height),
                    'blockHash':block_hash,'from':receipt.sender,'to':receipt.recipient,
                    'cumulativeGasUsed':hex(receipt.gas_used), 'gasUsed':hex(receipt.gas_used),
                    'effectiveGasPrice':hex(receipt.effective_gas_price),
                    'contractAddress':None,'logs':[],'logsBloom':'0x'+'00'*256,
                    'status':'0x1','type':'0x2'}
            return receipt.tx_hash
        if method=='eth_getTransactionReceipt' and self.wallet_lab:
            if len(params)!=1 or type(params[0]) is not str or len(params[0])!=66 or not params[0].startswith('0x'):
                raise RPCError(-32602,'invalid transaction hash')
            try: bytes.fromhex(params[0][2:])
            except ValueError as exc: raise RPCError(-32602,'invalid transaction hash') from exc
            return self.wallet_receipts.get(params[0].lower())
        if method=='eth_getTransactionByHash' and self.wallet_lab:
            if len(params)!=1 or type(params[0]) is not str or len(params[0])!=66:
                raise RPCError(-32602,'invalid transaction hash')
            try: bytes.fromhex(params[0][2:])
            except ValueError as exc: raise RPCError(-32602,'invalid transaction hash') from exc
            return self.wallet_transactions.get(params[0].lower())
        if method=='eth_getBlockByNumber' and self.wallet_lab:
            if len(params)!=2 or type(params[1]) is not bool:
                raise RPCError(-32602,'expected block tag and fullTransaction flag')
            tag=params[0]
            if tag in ('latest','pending'): height=len(self.wallet_receipts)
            elif type(tag) is str: height=parse_quantity(tag)
            else: raise RPCError(-32602,'invalid block tag')
            if height>len(self.wallet_receipts):return None
            if height==0:
                block_hash='0x'+('00'*32)
                transactions=[];parent='0x'+'00'*32
                gas_used=0
            else:
                tx_hash=list(self.wallet_receipts)[height-1]
                receipt=self.wallet_receipts[tx_hash]
                block_hash=receipt['blockHash']
                parent=('0x'+'00'*32) if height==1 else list(self.wallet_receipts.values())[height-2]['blockHash']
                transactions=[self.wallet_transactions[tx_hash] if params[1] else tx_hash]
                gas_used=21000
            return {'number':hex(height),'hash':block_hash,'parentHash':parent,
                    'nonce':'0x0000000000000000','sha3Uncles':'0x'+'00'*32,
                    'logsBloom':'0x'+'00'*256,'transactionsRoot':'0x'+'00'*32,
                    'stateRoot':'0x'+'00'*32,'receiptsRoot':'0x'+'00'*32,
                    'miner':'0x'+'00'*20,'difficulty':'0x0','totalDifficulty':'0x0',
                    'extraData':'0x','size':'0x0','gasLimit':hex(30_000_000),
                    'gasUsed':hex(gas_used),'timestamp':'0x0',
                    'baseFeePerGas':hex(self.signed_laboratory.base_fee),
                    'transactions':transactions,'uncles':[]}
        if method=='eth_gasPrice' and self.wallet_lab:
            if params: raise RPCError(-32602,'gasPrice takes no arguments')
            return hex(self.signed_laboratory.base_fee+1)
        if method=='eth_maxPriorityFeePerGas' and self.wallet_lab:
            if params: raise RPCError(-32602,'maxPriorityFeePerGas takes no arguments')
            return '0x1'
        if method=='eth_estimateGas' and self.wallet_lab:
            if len(params) not in (1,2) or type(params[0]) is not dict:
                raise RPCError(-32602,'invalid estimateGas arguments')
            tx=params[0]
            if (not validate_address(tx.get('to')) or
                    any(k in tx for k in ('accessList','authorizationList','blobVersionedHashes')) or
                    parse_data(tx.get('data',tx.get('input','0x')),maximum=8192)!=b''):
                raise RPCError(-32000,'wallet lab supports simple transfers only')
            if 'value' in tx: parse_quantity(tx['value'])
            return hex(21000)
        if method=='lab_submitSignedTransfer':
            if self.signed_laboratory is None:
                raise RPCError(-32000,'signed research transfers disabled')
            if len(params)!=1 or type(params[0]) is not str:
                raise RPCError(-32602,'expected one bounded 0x signed transaction')
            try:
                raw=parse_data(params[0],maximum=131072)
                receipt=self.signed_laboratory.submit(raw)
                return {'hash':receipt.tx_hash,'from':receipt.sender,'to':receipt.recipient,
                        'value':hex(receipt.amount),'gasUsed':hex(receipt.gas_used),
                        'effectiveGasPrice':hex(receipt.effective_gas_price),
                        'offConsensus':True,'confirmedOnFortress':False}
            except (ValueError,SignedLabFault) as exc:
                raise RPCError(-32000,'signed sandbox transaction refused: '+str(exc)) from exc
        if method=='lab_signedTransferSnapshot':
            if self.signed_laboratory is None or params:
                raise RPCError(-32000,'signed research transfers disabled or invalid arguments')
            return self.signed_laboratory.snapshot()
        if method in ('eth_getBalance','eth_getTransactionCount') and self.signed_laboratory is not None:
            if len(params) not in (1,2) or not validate_address(params[0]) or (len(params)==2 and params[1] not in ('latest','pending','0x0')):
                raise RPCError(-32602,'invalid lab balance/nonce request')
            account=params[0].lower()
            if method=='eth_getBalance': return hex(self.signed_laboratory.balances.get(account,0))
            return hex(self.signed_laboratory.nonces.get(account,0))
        if method=='eth_chainId': return hex(CHAIN_ID)
        if method=='net_version': return str(CHAIN_ID)
        if method=='eth_blockNumber': return hex(len(self.wallet_receipts)) if self.wallet_lab else '0x0'
        if method=='eth_accounts': return []
        if method in ('eth_getCode','eth_getStorageAt','eth_call'):
            if method=='eth_call':
                if len(params) not in (1,2) or type(params[0]) is not dict or (len(params)==2 and params[1] not in ('latest','0x0')):
                    raise RPCError(-32602,'invalid eth_call arguments')
                arg=params[0]
                to=arg.get('to')
                if not validate_address(to): raise RPCError(-32602,'invalid to address')
                if any(x in arg for x in ('accessList','authorizationList','blobVersionedHashes')):
                    raise RPCError(-32000,'EVM laboratory does not support transaction extensions')
                if parse_quantity(arg.get('value','0x0'))!=0:
                    raise RPCError(-32000,'EVM laboratory forbids value transfer')
                caller=arg.get('from','0x'+'00'*20)
                if not validate_address(caller): raise RPCError(-32602,'invalid from address')
                data=parse_data(arg.get('data',arg.get('input','0x')),maximum=65536)
                entry=self.accounts.get(to.lower(),{'code':b'','storage':{}})
                try:
                    result=execute(entry['code'],data,storage=entry['storage'], address=to, caller=caller, chain_id=CHAIN_ID)
                except EVMFault as exc:
                    raise RPCError(-32000,str(exc)) from exc
                if result.reverted: raise RPCError(-32000,'EVM revert: 0x'+result.returned.hex())
                return '0x'+result.returned.hex()
            if method=='eth_getCode':
                if len(params) not in (1,2) or not validate_address(params[0]) or (len(params)==2 and params[1] not in ('latest','0x0')):raise RPCError(-32602,'invalid address or block tag')
                return '0x'+self.accounts.get(params[0].lower(),{'code':b''})['code'].hex()
            if len(params) not in (2,3) or not validate_address(params[0]) or (len(params)==3 and params[2] not in ('latest','0x0')):raise RPCError(-32602,'invalid storage query')
            slot=parse_quantity(params[1]);st=self.accounts.get(params[0].lower(),{'storage':{}})['storage']
            return '0x'+st.get(slot,0).to_bytes(32,'big').hex()
        # Never lie about unimplemented Ethereum functionality.
        if method in ('eth_sendRawTransaction','eth_sendTransaction','eth_estimateGas','eth_getBalance',
                      'eth_getTransactionCount','eth_getBlockByNumber','eth_getTransactionReceipt',
                      'eth_getLogs','eth_feeHistory','eth_gasPrice','eth_maxPriorityFeePerGas'):
            raise RPCError(-32000,method+' unavailable: no signed Ethereum tx consensus/state/gas backend')
        raise RPCError(-32601,'method not found')

    def handle(self, request):
        ident=request.get('id') if type(request) is dict else None
        reply={'jsonrpc':'2.0','id':ident}
        try:
            if type(request) is not dict or request.get('jsonrpc')!='2.0' or 'method' not in request:
                raise RPCError(-32600,'invalid JSON-RPC request')
            reply['result']=self.dispatch(request['method'],request.get('params',[]))
        except RPCError as e:
            reply['error']={'code':e.code,'message':e.message}
        except (TypeError,ValueError,OverflowError) as e:
            reply['error']={'code':-32602,'message':'invalid parameters'}
        return reply

def run(host='127.0.0.1',port=8766,config=None,signed_balances=None,*,wallet_lab=False):
    if host not in ('127.0.0.1','::1','localhost'): raise ValueError('dev EVM lab must bind to localhost')
    accounts={}
    if config:
        path=Path(config)
        if path.stat().st_size>200_000: raise ValueError('EVM account fixture too large')
        accounts=json.loads(path.read_text())
    lab=None
    if signed_balances:
        path=Path(signed_balances)
        if path.stat().st_size>200_000: raise ValueError('signed transfer fixture too large')
        obj=json.loads(path.read_text())
        if type(obj) is not dict: raise ValueError('signed transfer fixture must be a JSON object')
        amounts={addr:parse_quantity(qty) for addr,qty in obj.items()}
        lab=SignedTransferLab(amounts)
    rpc=EVMLabRPC(accounts,signed_laboratory=lab,wallet_lab=wallet_lab)
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            if self.path!='/':self.send_error(404);return
            if self.headers.get('Content-Type','').split(';')[0]!='application/json':self.send_error(415);return
            try:
                size=int(self.headers.get('Content-Length','0'))
                if size<=0 or size>131072:self.send_error(413);return
                req=json.loads(self.rfile.read(size))
                if type(req) is list:
                    if not 1<=len(req)<=20:self.send_error(413);return
                    reply=[rpc.handle(r) for r in req]
                else:reply=rpc.handle(req)
                payload=json.dumps(reply,separators=(',',':')).encode()
            except (ValueError,json.JSONDecodeError):self.send_error(400);return
            self.send_response(200)
            self.send_header('Content-Type','application/json')
            self.send_header('Cache-Control','no-store')
            self.send_header('X-Content-Type-Options','nosniff')
            self.send_header('Content-Length',str(len(payload)))
            self.end_headers();self.wfile.write(payload)
    server=ThreadingHTTPServer((host,port),Handler)
    print('EVM LAB ONLY: off-consensus sandbox at http://%s:%s; value-transfer lab enabled=%s'% (host,port, bool(lab)),flush=True)
    server.serve_forever()

def main():
    p=argparse.ArgumentParser(description='Read-only off-consensus EVM research sandbox')
    p.add_argument('--port',type=int,default=8766)
    p.add_argument('--accounts',help='static JSON code/storage fixture; not on-chain')
    p.add_argument('--signed-balances',help='OPTIONAL disposable signed-transfer simulator fixture; no actual broadcast')
    p.add_argument('--wallet-lab',action='store_true',help='Opt-in simulated eth_sendRawTransaction/receipt support; NOT on-chain')
    a=p.parse_args();run(port=a.port,config=a.accounts,signed_balances=a.signed_balances,wallet_lab=a.wallet_lab)
if __name__=='__main__':main()
