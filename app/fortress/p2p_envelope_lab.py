"""Authenticated gossip envelope and replay window, off-network research component.

This validates peer identities, message bounds, logical height, and replay-safe
per-peer sequence numbers. It is NOT peer discovery, transport, or BFT.
"""
from __future__ import annotations
from threading import RLock
from .crypto import canonical, sign, verify, address, DEMO, PQC

DOMAIN=b'FORTRESS/P2P-GOSSIP-LAB/V1\0'
MAX_PAYLOAD=65536

class PeerEnvelopeFault(ValueError):pass


def make_envelope(wallet:dict,chain:str,height:int,sequence:int,topic:str,payload:bytes)->dict:
    if type(wallet) is not dict or wallet.get('algorithm') not in (DEMO,PQC):
        raise PeerEnvelopeFault('unsupported test key algorithm')
    if (type(chain) is not str or not 1<=len(chain)<=128 or
        type(height) is not int or height<0 or type(sequence) is not int or not 0<=sequence<2**64 or
        topic not in ('block','vote','receipt') or type(payload) is not bytes or len(payload)>MAX_PAYLOAD):
        raise PeerEnvelopeFault('malformed peer message')
    signed={'chain':chain,'height':height,'seq':sequence,'topic':topic,'payload':payload.hex(),
            'peer':address(wallet['algorithm'],wallet['public_key'])}
    signature=sign(wallet['algorithm'],wallet['private_key'],DOMAIN+canonical(signed))
    return {**signed,'algorithm':wallet['algorithm'],'public_key':wallet['public_key'],'signature':signature}


class GossipReplayWindow:
    """Monotonic per-identity peer sequence gate. State is NOT disk-persistent."""
    def __init__(self,chain:str,peers:dict[str,tuple[str,str]],*,max_height_gap:int=32):
        if type(chain) is not str or not 1<=len(chain)<=128 or type(peers) is not dict or not 1<=len(peers)<=1024:
            raise PeerEnvelopeFault('invalid network configuration')
        for peer, identity in peers.items():
            if (type(identity) is not tuple or len(identity)!=2 or
                    any(type(x) is not str for x in identity)):
                raise PeerEnvelopeFault('invalid peer identity')
            algorithm,public_key=identity
            try: valid=algorithm in (DEMO,PQC) and address(algorithm,public_key)==peer
            except (TypeError,ValueError): valid=False
            if not valid: raise PeerEnvelopeFault('invalid peer identity')
        if len(set(peers.values()))!=len(peers) or type(max_height_gap) is not int or not 1<=max_height_gap<=1024:
            raise PeerEnvelopeFault('invalid peer uniqueness/window')
        self.chain=chain;self.peers=dict(peers);self.height_gap=max_height_gap
        self._seq={};self._lock=RLock()

    def accept(self,message:dict,*,local_height:int)->bool:
        if (type(local_height) is not int or local_height<0 or type(message) is not dict or
                set(message)!={'chain','height','seq','topic','payload','peer','algorithm','public_key','signature'}):
            return False
        try:
            peer=message['peer'];kind=message['algorithm'];key=message['public_key']
            if (type(peer) is not str or type(kind) is not str or type(key) is not str or
                self.peers.get(peer)!=(kind,key) or message['chain']!=self.chain or
                type(message['height']) is not int or not 0<=message['height']<=local_height+self.height_gap or
                message['height']+self.height_gap<local_height or
                type(message['seq']) is not int or not 0<=message['seq']<2**64 or
                message['topic'] not in ('block','vote','receipt') or
                type(message['payload']) is not str or len(message['payload'])>2*MAX_PAYLOAD or
                len(message['payload'])%2):
                return False
            bytes.fromhex(message['payload'])
            signed={k:message[k] for k in ('chain','height','seq','topic','payload','peer')}
            if not verify(kind,key,DOMAIN+canonical(signed),message['signature']):
                return False
            with self._lock:
                if message['seq']<=self._seq.get(peer,-1):return False
                self._seq[peer]=message['seq']
                return True
        except (TypeError,ValueError,KeyError,OverflowError,RuntimeError):
            return False
