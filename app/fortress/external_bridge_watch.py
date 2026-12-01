"""Read-only two-endpoint Ethereum finalized-event observer; NO asset minting.

Two RPC providers agreeing is NOT a cryptographic light client and does not
satisfy independent BFT finality. Do not release assets based on these records.
"""
from __future__ import annotations
import json
import re
import sqlite3
from pathlib import Path
from urllib.parse import urlsplit
from urllib.request import Request, build_opener, HTTPRedirectHandler

class ExternalProofError(ValueError):
    pass

_HEX32=re.compile(r'0x[0-9a-fA-F]{64}\Z')
_ADDR=re.compile(r'0x[0-9a-fA-F]{40}\Z')


def _uint(value):
    if type(value) is not str or not re.fullmatch('0x[0-9a-fA-F]+',value):
        raise ExternalProofError('invalid Ethereum numeric encoding')
    return int(value,16)


def _endpoint(url):
    parts=urlsplit(url)
    if parts.scheme!='https' or not parts.hostname or parts.username or parts.password or parts.fragment or parts.query:
        raise ExternalProofError('external bridge RPC requires HTTPS authority only')
    return parts.hostname.lower()


class EthereumObserver:
    def __init__(self, endpoint_a: str, endpoint_b: str, chain_id: int, contract: str, topic0: str):
        a,b=_endpoint(endpoint_a),_endpoint(endpoint_b)
        if a==b:
            raise ExternalProofError('RPC endpoints must have different hostnames')
        if type(chain_id) is not int or chain_id < 1 or chain_id > 2**63-1:
            raise ExternalProofError('invalid expected external chain ID')
        if not _ADDR.fullmatch(contract) or not _HEX32.fullmatch(topic0):
            raise ExternalProofError('invalid allowlisted bridge contract or event topic')
        self.endpoints=(endpoint_a,endpoint_b)
        self.chain_id=chain_id
        self.contract=contract.lower()
        self.topic0=topic0.lower()

    def rpc(self,url: str, method: str, params: list):
        if method not in ('eth_chainId','eth_getBlockByNumber','eth_getTransactionReceipt'):
            raise ExternalProofError('unapproved RPC method')
        payload=json.dumps({'jsonrpc':'2.0','id':1,'method':method,'params':params},
                           separators=(',',':')).encode()
        req=Request(url,data=payload,headers={'Content-Type':'application/json'},method='POST')
        class NoRedirect(HTTPRedirectHandler):
            def redirect_request(self,req,fp,code,msg,headers,newurl):
                raise ExternalProofError('RPC redirect denied')
        with build_opener(NoRedirect()).open(req,timeout=8) as response:
            if response.status!=200:
                raise ExternalProofError('RPC endpoint unavailable')
            raw=response.read(200_001)
        if len(raw)>200_000:
            raise ExternalProofError('RPC response oversized')
        doc=json.loads(raw)
        if type(doc) is not dict or doc.get('id')!=1 or 'error' in doc or 'result' not in doc:
            raise ExternalProofError('RPC response malformed/error')
        return doc['result']

    def observe(self, tx_hash: str, log_index: int) -> dict:
        if not _HEX32.fullmatch(tx_hash) or type(log_index) is not int or not 0<=log_index<=1_000_000:
            raise ExternalProofError('invalid transaction or log index')
        views=[]
        for endpoint in self.endpoints:
            chain=_uint(self.rpc(endpoint,'eth_chainId',[]))
            if chain!=self.chain_id:
                raise ExternalProofError('external RPC chain ID mismatch')
            head=self.rpc(endpoint,'eth_getBlockByNumber',['finalized',False])
            receipt=self.rpc(endpoint,'eth_getTransactionReceipt',[tx_hash])
            if type(head) is not dict or type(receipt) is not dict:
                raise ExternalProofError('no finalized head/receipt')
            if not _HEX32.fullmatch(str(head.get('hash',''))):
                raise ExternalProofError('invalid finalized head hash')
            if type(receipt.get('logs')) is not list or len(receipt['logs'])>500:
                raise ExternalProofError('malformed event list')
            height=_uint(receipt.get('blockNumber'))
            block=self.rpc(endpoint,'eth_getBlockByNumber',[hex(height),False])
            if type(block) is not dict or not _HEX32.fullmatch(str(block.get('hash',''))):
                raise ExternalProofError('missing external source block')
            if height>_uint(head.get('number')) or _uint(block.get('number'))!=height:
                raise ExternalProofError('transaction is not at or below finalized head')
            if receipt.get('status')!='0x1' or receipt.get('blockHash','').lower()!=block['hash'].lower() or \
               receipt.get('transactionHash','').lower()!=tx_hash.lower():
                raise ExternalProofError('unconfirmed/failed external transaction')
            matching=[]
            for entry in receipt['logs']:
                if (type(entry) is dict and _uint(entry.get('logIndex'))==log_index and
                    str(entry.get('address','')).lower()==self.contract and
                    type(entry.get('topics')) is list and entry['topics'] and
                    str(entry['topics'][0]).lower()==self.topic0 and
                    entry.get('removed') is False and
                    str(entry.get('transactionHash','')).lower()==tx_hash.lower()):
                    matching.append(entry)
            if len(matching)!=1:
                raise ExternalProofError('expected external lock event absent/ambiguous')
            log=matching[0]
            views.append({'chain_id':chain,'tx_hash':tx_hash.lower(),'log_index':log_index,
                          'height':height,'block_hash':block['hash'].lower(),
                          'finalized_head_height':_uint(head['number']),
                          'finalized_head_hash':head['hash'].lower(),
                          'contract':self.contract,'topic0':self.topic0,
                          'data':log.get('data'), 'topics':[str(t).lower() for t in log['topics']]})
        if views[0]!=views[1]:
            raise ExternalProofError('RPC providers disagree about source receipt/event')
        return {**views[0], 'status':'finalized-tag-observed-two-rpc-NOT-light-client',
                'mint_authorized':False,'release_authorized':False}


class ObservationStore:
    """Append-only durable idempotency ledger for observations, never mint intent."""
    def __init__(self,path: Path):
        self.path=Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as db:
            db.execute('''CREATE TABLE IF NOT EXISTS observations (
                chain_id INTEGER NOT NULL, tx_hash TEXT NOT NULL, log_index INTEGER NOT NULL,
                body TEXT NOT NULL, PRIMARY KEY(chain_id,tx_hash,log_index))''')
    def _connect(self):
        return sqlite3.connect(self.path,timeout=5)
    def record(self,obs: dict) -> bool:
        if not obs.get('mint_authorized') is False or obs.get('release_authorized') is not False:
            raise ExternalProofError('observation must not authorize asset movement')
        with self._connect() as db:
            before=db.total_changes
            db.execute('''INSERT OR IGNORE INTO observations(chain_id,tx_hash,log_index,body)
                          VALUES (?,?,?,?)''',
                       (obs['chain_id'],obs['tx_hash'],obs['log_index'],json.dumps(obs,sort_keys=True)))
            return db.total_changes>before


def main(argv=None):
    import argparse
    parser=argparse.ArgumentParser(description='FYX external EVM bridge event OBSERVER: no mint or release')
    parser.add_argument('--rpc-a',required=True);parser.add_argument('--rpc-b',required=True)
    parser.add_argument('--chain-id',type=int,required=True);parser.add_argument('--contract',required=True)
    parser.add_argument('--topic0',required=True);parser.add_argument('--tx-hash',required=True)
    parser.add_argument('--log-index',type=int,required=True)
    parser.add_argument('--db',default='.fortyx-bridge-observations.sqlite3')
    args=parser.parse_args(argv)
    obs=EthereumObserver(args.rpc_a,args.rpc_b,args.chain_id,args.contract,args.topic0).observe(args.tx_hash,args.log_index)
    fresh=ObservationStore(Path(args.db)).record(obs)
    print(json.dumps({**obs,'new_observation':fresh},indent=2))
    return 0

if __name__=='__main__':
    raise SystemExit(main())
