"""Canonical Ethereum RLP primitives and EIP-1559 *syntax* parser.

NO signature verification, NO chain submission, NO Ethereum transaction validity
claim. Intentionally isolated from consensus until revm + secp256k1 work is done.
"""
from __future__ import annotations

MAX_RLP=131072
# secp256k1 subgroup order. Canonical low-s is a *shape* check, not
# ECDSA verification or signer recovery.
SECP256K1_N=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141

class RLPFault(ValueError):pass

def encode(item):
    if type(item) is list:
        payload=b''.join(encode(x) for x in item)
        return _prefix(payload, 0xc0, 0xf7)
    if type(item) is int:
        if item<0:raise RLPFault('negative RLP integer')
        return encode(item.to_bytes((item.bit_length()+7)//8,'big'))
    if type(item) is not bytes or len(item)>MAX_RLP:raise RLPFault('invalid RLP atom')
    if len(item)==1 and item[0]<0x80:return item
    return _prefix(item,0x80,0xb7)

def _prefix(payload,short,long):
    n=len(payload)
    if n>MAX_RLP:raise RLPFault('RLP size limit exceeded')
    if n<=55:return bytes([short+n])+payload
    lb=n.to_bytes((n.bit_length()+7)//8,'big')
    return bytes([long+len(lb)])+lb+payload

def decode(payload:bytes):
    if type(payload) is not bytes or not 1<=len(payload)<=MAX_RLP:raise RLPFault('RLP payload bounds')
    obj,pos=_parse(payload,0,0)
    if pos!=len(payload):raise RLPFault('RLP has trailing data')
    return obj

def _parse(s,p,depth):
    if depth>16 or p>=len(s):raise RLPFault('RLP depth or truncated input')
    lead=s[p]
    if lead<0x80:return bytes([lead]),p+1
    if lead<=0xb7:
        n=lead-0x80;start=p+1;end=start+n
        if end>len(s):raise RLPFault('RLP truncated string')
        if n==1 and s[start]<0x80:raise RLPFault('non-canonical RLP single byte')
        return s[start:end],end
    if lead<=0xbf:
        size_n=lead-0xb7;start=p+1;end=start+size_n
        if end>len(s) or s[start]==0:raise RLPFault('non-canonical RLP string length')
        n=int.from_bytes(s[start:end],'big')
        if n<=55 or end+n>len(s):raise RLPFault('non-canonical/truncated RLP long string')
        return s[end:end+n],end+n
    if lead<=0xf7:
        size=lead-0xc0;start=p+1;end=start+size
    else:
        size_n=lead-0xf7;start=p+1;end=start+size_n
        if end>len(s) or s[start]==0:raise RLPFault('non-canonical RLP list length')
        size=int.from_bytes(s[start:end],'big')
        if size<=55:raise RLPFault('non-canonical long RLP list')
        start=end;end=start+size
    if end>len(s):raise RLPFault('RLP truncated list')
    result=[];cursor=start
    while cursor<end:
        if len(result)>=1024:raise RLPFault('RLP list length exceeded')
        child,cursor=_parse(s,cursor,depth+1)
        if cursor>end:raise RLPFault('RLP child overran parent')
        result.append(child)
    return result,end

def _u64(v,label):
    if type(v) is not bytes or len(v)>32 or (len(v)>0 and v[0]==0):
        raise RLPFault('invalid '+label+' integer representation')
    return int.from_bytes(v,'big')

def parse_eip1559_syntax(raw: bytes)->dict:
    """Only parses & bounds the raw tx; sender recovery/signature checks absent."""
    if type(raw) is not bytes or not raw.startswith(b'\x02') or len(raw)>MAX_RLP:
        raise RLPFault('not a bounded EIP-1559 typed transaction')
    fields=decode(raw[1:])
    if type(fields) is not list or len(fields)!=12:
        raise RLPFault('EIP-1559 transaction must have 12 fields')
    (chain,nonce,tip,cap,gas,to,value,data,access,y_parity,r,s)=fields
    if type(to) is not bytes or len(to) not in (0,20) or type(data) is not bytes or len(data)>65536:
        raise RLPFault('bad recipient or calldata')
    if type(access) is not list or len(access)>256:
        raise RLPFault('bad access list')
    for entry in access:
        if type(entry) is not list or len(entry)!=2 or type(entry[0]) is not bytes or len(entry[0])!=20 or type(entry[1]) is not list or len(entry[1])>1024:
            raise RLPFault('bad access list entry')
        if any(type(slot) is not bytes or len(slot)!=32 for slot in entry[1]):
            raise RLPFault('bad access list storage slot')
    result={'chain_id':_u64(chain,'chainId'),'nonce':_u64(nonce,'nonce'),
            'max_priority_fee_per_gas':_u64(tip,'tip'), 'max_fee_per_gas':_u64(cap,'maxFee'),
            'gas_limit':_u64(gas,'gasLimit'),'to':('0x'+to.hex()) if to else None,
            'value':_u64(value,'value'),'calldata':'0x'+data.hex(),
            'access_list_accounts':len(access),'y_parity':_u64(y_parity,'yParity'),
            'r':_u64(r,'r'),'s':_u64(s,'s'),'signature_verified':False}
    if (result['y_parity'] not in (0,1) or not 1 <= result['r'] < SECP256K1_N or
            not 1 <= result['s'] <= SECP256K1_N//2 or
            result['gas_limit'] == 0 or result['max_priority_fee_per_gas']>result['max_fee_per_gas']):
        raise RLPFault('invalid EIP-1559 signature shape/fee fields')
    return result
