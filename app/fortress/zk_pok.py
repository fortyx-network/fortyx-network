"""Development-only noninteractive Schnorr proof of discrete-log knowledge.

This is *not* a STARK, privacy transaction, quantum-resistant proof, or consensus
proof verifier. Fiat-Shamir is used in the random oracle model; no trusted setup.
The 2048-bit safe-prime group is RFC 3526 MODP group 14. The subgroup generator
is 4 (=2**2 mod p), with order q=(p-1)//2. New designs should favor audited ZK
libraries rather than relying on this educational Python construction.
"""
from __future__ import annotations
import hashlib
import secrets
from dataclasses import dataclass

_P_HEX = '''
FFFFFFFF FFFFFFFF C90FDAA2 2168C234 C4C6628B 80DC1CD1
29024E08 8A67CC74 020BBEA6 3B139B22 514A0879 8E3404DD
EF9519B3 CD3A431B 302B0A6D F25F1437 4FE1356D 6D51C245
E485B576 625E7EC6 F44C42E9 A637ED6B 0BFF5CB6 F406B7ED
EE386BFB 5A899FA5 AE9F2411 7C4B1FE6 49286651 ECE45B3D
C2007CB8 A163BF05 98DA4836 1C55D39A 69163FA8 FD24CF5F
83655D23 DCA3AD96 1C62F356 208552BB 9ED52907 7096966D
670C354E 4ABC9804 F1746C08 CA18217C 32905E46 2E36CE3B
E39E772C 180E8603 9B2783A2 EC07A28F B5C55DF0 6F4C52C9
DE2BCBF6 95581718 3995497C EA956AE5 15D22618 98FA0510
15728E5A 8AACAA68 FFFFFFFF FFFFFFFF
'''
P = int(''.join(_P_HEX.split()), 16)
Q = (P - 1) // 2
G = 4
GROUP_BYTES = 256
DOMAIN = b'FORTRESS/ZK-SCHNORR-LAB/V1\0'
MAX_CONTEXT = 128


def _fixed(x: int) -> bytes:
    return x.to_bytes(GROUP_BYTES, 'big')


def _member(y: int) -> bool:
    return type(y) is int and 1 < y < P - 1 and pow(y, Q, P) == 1


def _challenge(y: int, commitment: int, context: bytes) -> int:
    return int.from_bytes(hashlib.sha512(
        DOMAIN + len(context).to_bytes(2, 'big') + context + _fixed(y) + _fixed(commitment)
    ).digest(), 'big') % Q


def public_from_secret(secret: int) -> int:
    if type(secret) is not int or not 1 <= secret < Q:
        raise ValueError('invalid private witness')
    return pow(G, secret, P)


def prove(secret: int, *, context: bytes) -> dict:
    if type(context) is not bytes or not 1 <= len(context) <= MAX_CONTEXT:
        raise ValueError('context is required and bounded')
    y = public_from_secret(secret)
    nonce = secrets.randbelow(Q - 1) + 1
    commitment = pow(G, nonce, P)
    challenge = _challenge(y, commitment, context)
    response = (nonce + challenge * secret) % Q
    return {'scheme': 'schnorr-modp-2048-lab', 'public': format(y, '0512x'),
            'commitment': format(commitment, '0512x'), 'response': format(response, '0512x')}


def verify(proof: dict, *, context: bytes, expected_public: str | None = None) -> bool:
    if type(context) is not bytes or not 1 <= len(context) <= MAX_CONTEXT:
        return False
    if type(proof) is not dict or set(proof) != {'scheme', 'public', 'commitment', 'response'}:
        return False
    if proof['scheme'] != 'schnorr-modp-2048-lab':
        return False
    for field in ('public', 'commitment', 'response'):
        value = proof[field]
        if type(value) is not str or len(value) != 512 or any(c not in '0123456789abcdef' for c in value):
            return False
    if expected_public is not None and (type(expected_public) is not str or proof['public'] != expected_public):
        return False
    y, t, s = (int(proof[field], 16) for field in ('public', 'commitment', 'response'))
    if not _member(y) or not _member(t) or not 0 <= s < Q:
        return False
    challenge = _challenge(y, t, context)
    return pow(G, s, P) == (t * pow(y, challenge, P)) % P
