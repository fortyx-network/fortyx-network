"""Solana-style System Program transfer *subset*, independently authenticated.

Only native lamport transfers with an Ed25519 signature, writable account metas,
and a strictly increasing nonce are modeled. No SBF, CPI, rent, recent blockhash,
transaction wire format, consensus, or Solana RPC. Off-consensus research only.
"""
from __future__ import annotations
from dataclasses import dataclass
from threading import RLock
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.exceptions import InvalidSignature
from .crypto import canonical

ALPHABET='123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'
SYSTEM_PROGRAM='11111111111111111111111111111111'
DOMAIN='FORTRESS/SVM-TRANSFER-LAB/V1'
MAX_U64=(1<<64)-1

class SVMFault(ValueError): pass


def b58decode(value:str)->bytes:
    if type(value) is not str or not 32<=len(value)<=44:
        raise SVMFault('invalid base58 pubkey length')
    n=0
    for c in value:
        if c not in ALPHABET: raise SVMFault('invalid base58 character')
        n=n*58+ALPHABET.index(c)
    raw=n.to_bytes((n.bit_length()+7)//8,'big') if n else b''
    result=b'\x00'*(len(value)-len(value.lstrip('1')))+raw
    if len(result)!=32: raise SVMFault('Solana public key must contain exactly 32 bytes')
    return result


def b58encode(value:bytes)->str:
    if type(value) is not bytes or len(value)!=32: raise SVMFault('expected 32-byte pubkey')
    leading=len(value)-len(value.lstrip(b'\x00'))
    n=int.from_bytes(value,'big');encoded=''
    while n:
        n,r=divmod(n,58);encoded=ALPHABET[r]+encoded
    return '1'*leading+encoded


def transfer_message(sender:str, recipient:str, lamports:int, nonce:int, *, chain:str='fortress-svm-lab') -> bytes:
    for addr in (sender,recipient): b58decode(addr)
    if sender in (recipient,SYSTEM_PROGRAM) or recipient==SYSTEM_PROGRAM:
        raise SVMFault('self-transfer and System Program account not supported')
    if type(lamports) is not int or not 1<=lamports<=MAX_U64:
        raise SVMFault('invalid lamport transfer amount')
    if type(nonce) is not int or not 0<=nonce<=MAX_U64:
        raise SVMFault('invalid nonce')
    if type(chain) is not str or not 1<=len(chain)<=80:
        raise SVMFault('invalid chain domain')
    return canonical({'domain':DOMAIN,'chain':chain,'program_id':SYSTEM_PROGRAM,
                      'from':sender,'to':recipient,'lamports':lamports,'nonce':nonce,
                      'required_signers':[sender], 'writable_accounts':[sender,recipient]})

@dataclass(frozen=True)
class SVMReceipt:
    sender:str
    recipient:str
    lamports:int
    nonce:int
    post_balance:int
    simulated:bool=True

class SVMTransferLab:
    """Not an SVM VM. Single-host signed-account and account-lock baseline."""
    def __init__(self,balances:dict[str,int],*,chain='fortress-svm-lab'):
        if type(balances) is not dict or len(balances)>10000:
            raise SVMFault('invalid accounts fixture')
        for k,v in balances.items():
            b58decode(k)
            if k==SYSTEM_PROGRAM or type(v) is not int or not 0<=v<=MAX_U64:
                raise SVMFault('invalid account balance')
        self.balances=dict(balances)
        self.nonces={k:0 for k in balances}
        self.chain=chain
        self._lock=RLock()
        self._supply=sum(balances.values())

    def submit(self, sender:str, recipient:str, lamports:int, nonce:int,
               signature:bytes, *, writable_accounts:tuple[str,...]|None=None) -> SVMReceipt:
        msg=transfer_message(sender,recipient,lamports,nonce,chain=self.chain)
        if type(signature) is not bytes or len(signature)!=64:
            raise SVMFault('invalid Ed25519 signature encoding')
        if (writable_accounts is None or type(writable_accounts) is not tuple or
                len(writable_accounts)!=2 or set(writable_accounts)!={sender,recipient}):
            raise SVMFault('source and destination must both be writable')
        for addr in writable_accounts: b58decode(addr)
        try:
            Ed25519PublicKey.from_public_bytes(b58decode(sender)).verify(signature,msg)
        except (InvalidSignature,ValueError) as exc:
            raise SVMFault('invalid transfer signer/signature') from exc
        with self._lock:
            if nonce!=self.nonces.get(sender,0): raise SVMFault('nonce replay or gap')
            current=self.balances.get(sender,0)
            if current<lamports: raise SVMFault('insufficient lamports')
            credited=self.balances.get(recipient,0)+lamports
            if credited>MAX_U64: raise SVMFault('lamport overflow')
            self.balances[sender]=current-lamports
            self.balances[recipient]=credited
            self.nonces[sender]=nonce+1
            assert sum(self.balances.values())==self._supply
            return SVMReceipt(sender,recipient,lamports,nonce,self.balances[sender])

    def snapshot(self):
        with self._lock:
            return {'balances':dict(self.balances),'nonces':dict(self.nonces),
                    'total_lamports':self._supply,'svm_bytecode_supported':False,
                    'on_fortress_consensus':False}
