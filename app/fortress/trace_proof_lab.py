"""Merkle/Fiat-Shamir trace openings for a tiny Fibonacci constraint system.

STARK-inspired *demonstration only*. This has NO FRI/low-degree extension,
composition polynomial, proof of knowledge, zero-knowledge hiding, or production
soundness guarantee. Never accept it as a blockchain validity/asset proof.
"""
from __future__ import annotations
import hashlib
from .crypto import canonical

P=2**61-1
MAX_STEPS=512
DOMAIN=b'FORTRESS/SAMPLED-TRACE-LAB/V1\0'

class TraceProofFault(ValueError):pass


def _hash(kind:bytes, data:bytes)->bytes:
    return hashlib.sha3_256(DOMAIN+kind+data).digest()


def _tree(values):
    leaves=[_hash(b'leaf',canonical([i,v])) for i,v in enumerate(values)]
    levels=[leaves]
    while len(levels[-1])>1:
        nodes=levels[-1]
        levels.append([_hash(b'node',nodes[i]+nodes[i+1]) for i in range(0,len(nodes),2)])
    return levels


def _opening(values,levels,index):
    i=index;path=[]
    for nodes in levels[:-1]:
        path.append(nodes[i^1].hex());i//=2
    return {'index':index,'value':values[index],'siblings':path}


def _check_opening(root:str, opening:dict, n:int)->bool:
    if type(opening) is not dict or set(opening)!={'index','value','siblings'}:
        return False
    i,v,siblings=opening['index'],opening['value'],opening['siblings']
    if type(i) is not int or not 0<=i<n or type(v) is not int or not 0<=v<P or type(siblings) is not list:
        return False
    if len(siblings)!=(n.bit_length()-1):return False
    h=_hash(b'leaf',canonical([i,v]))
    for sibling in siblings:
        if type(sibling) is not str or len(sibling)!=64:
            return False
        try: other=bytes.fromhex(sibling)
        except ValueError:return False
        h=_hash(b'node',(other+h) if i&1 else (h+other));i//=2
    return h.hex()==root


def _challenges(root:str,n:int,initial:tuple[int,int],last:int)->list[int]:
    # Deterministic challenges derive from the committed root and public inputs.
    seed=_hash(b'fiat-shamir',canonical([root,n,*initial,last]))
    target=min(32,n-2);selected=set();counter=0
    while len(selected)<target:
        sample=int.from_bytes(_hash(b'challenge',seed+counter.to_bytes(4,'big')),'big')%(n-2)
        selected.add(sample);counter+=1
    return sorted(selected)


def prove_fibonacci(first:int, second:int, steps:int=64)->dict:
    if type(steps) is not int or not 8<=steps<=MAX_STEPS or steps&(steps-1):
        raise TraceProofFault('trace size must be power-of-two from 8 to 512')
    if any(type(v) is not int or not 0<=v<P for v in (first,second)):
        raise TraceProofFault('invalid field elements')
    trace=[first,second]
    while len(trace)<steps: trace.append((trace[-1]+trace[-2])%P)
    levels=_tree(trace);root=levels[-1][0].hex();last=trace[-1]
    positions=sorted({0,1,steps-1}|{j for i in _challenges(root,steps,(first,second),last)
                                          for j in (i,i+1,i+2)})
    return {'protocol':'FORTRESS/SAMPLED-TRACE-LAB/V1','root':root,'steps':steps,
            'initial':[first,second],'final':last,
            'openings':[_opening(trace,levels,i) for i in positions],
            'stark_verified':False,'zero_knowledge':False}


def verify_fibonacci(proof:dict)->bool:
    if type(proof) is not dict or set(proof)!={'protocol','root','steps','initial','final','openings','stark_verified','zero_knowledge'}:
        return False
    if proof['protocol']!='FORTRESS/SAMPLED-TRACE-LAB/V1' or proof['stark_verified'] is not False or proof['zero_knowledge'] is not False:
        return False
    n=proof['steps'];root=proof['root'];initial=proof['initial'];final=proof['final']
    if (type(n) is not int or not 8<=n<=MAX_STEPS or n&(n-1) or type(root) is not str or len(root)!=64 or
        type(initial) is not list or len(initial)!=2 or any(type(x) is not int or not 0<=x<P for x in initial) or
        type(final) is not int or not 0<=final<P or type(proof['openings']) is not list):
        return False
    required={0,1,n-1}|{j for i in _challenges(root,n,tuple(initial),final) for j in (i,i+1,i+2)}
    if len(proof['openings'])!=len(required):return False
    opened={}
    for entry in proof['openings']:
        if not _check_opening(root,entry,n):return False
        i=entry['index']
        if i not in required or i in opened:return False
        opened[i]=entry['value']
    if set(opened)!=required or opened[0]!=initial[0] or opened[1]!=initial[1] or opened[n-1]!=final:
        return False
    return all(opened[i+2]==(opened[i]+opened[i+1])%P for i in
               _challenges(root,n,tuple(initial),final))
