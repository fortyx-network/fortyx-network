"""Ethereum primitives for *experimental* RPC interop.

Keccak-256 is NOT SHA3-256. Independent known-answer tests are mandatory.
This module provides hash/address/ABI primitives, NOT signed transactions.
"""
from __future__ import annotations
import re

_ROUNDS = [0x0000000000000001,0x0000000000008082,0x800000000000808a,
0x8000000080008000,0x000000000000808b,0x0000000080000001,0x8000000080008081,
0x8000000000008009,0x000000000000008a,0x0000000000000088,0x0000000080008009,
0x000000008000000a,0x000000008000808b,0x800000000000008b,0x8000000000008089,
0x8000000000008003,0x8000000000008002,0x8000000000000080,0x000000000000800a,
0x800000008000000a,0x8000000080008081,0x8000000000008080,0x0000000080000001,
0x8000000080008008]
_MASK = (1 << 64) - 1
_ROTC = [1,3,6,10,15,21,28,36,45,55,2,14,27,41,56,8,25,43,62,18,39,61,20,44]
_PILN = [10,7,11,17,18,3,5,16,8,21,24,4,15,23,19,13,12,2,20,14,22,9,6,1]

def _rot(x, n):
    return ((x << n) | (x >> (64 - n))) & _MASK

def _permute(a):
    for rc in _ROUNDS:
        bc = [a[i] ^ a[i+5] ^ a[i+10] ^ a[i+15] ^ a[i+20] for i in range(5)]
        for i in range(5):
            t = bc[(i+4)%5] ^ _rot(bc[(i+1)%5],1)
            for j in range(0,25,5): a[j+i] ^= t
        t = a[1]
        for r, j in zip(_ROTC, _PILN):
            old = a[j]
            a[j] = _rot(t, r)
            t = old
        for j in range(0,25,5):
            bc = a[j:j+5]
            for i in range(5):
                a[j+i] ^= ((~bc[(i+1)%5]) & bc[(i+2)%5])
                a[j+i] &= _MASK
        a[0] ^= rc

def keccak256(raw: bytes) -> bytes:
    if type(raw) is not bytes or len(raw) > 2_000_000: raise ValueError('invalid keccak input')
    # Legacy Keccak pad10*1 (0x01), not SHA3 domain separation (0x06).
    msg = bytearray(raw)
    msg.append(0x01)
    while len(msg) % 136: msg.append(0)
    msg[-1] |= 0x80
    a = [0]*25
    for pos in range(0, len(msg), 136):
        chunk = msg[pos:pos+136]
        for i in range(17): a[i] ^= int.from_bytes(chunk[8*i:8*i+8], 'little')
        _permute(a)
    return b''.join(a[i].to_bytes(8,'little') for i in range(4))

def checksum_address(address: str) -> str:
    if type(address) is not str or not re.fullmatch(r'0x[0-9a-fA-F]{40}', address):
        raise ValueError('invalid Ethereum address')
    a = address[2:].lower()
    h = keccak256(a.encode('ascii')).hex()
    return '0x'+''.join(c.upper() if int(h[i],16)>=8 else c for i,c in enumerate(a))

def validate_address(address: str) -> bool:
    if type(address) is not str or not re.fullmatch(r'0x[0-9a-fA-F]{40}', address): return False
    body = address[2:]
    if body == body.lower() or body == body.upper(): return True
    return checksum_address(address) == address

def function_selector(signature: str) -> bytes:
    if type(signature) is not str or not 1<=len(signature)<=128 or not re.fullmatch(r'[A-Za-z_][A-Za-z_0-9]*\([A-Za-z0-9_,\[\]]*\)', signature):
        raise ValueError('invalid ABI signature')
    return keccak256(signature.encode())[:4]

def parse_quantity(value: str, *, maximum=(1<<256)-1) -> int:
    if type(value) is not str or not re.fullmatch(r'0x(?:0|[1-9a-f][0-9a-f]*)', value):
        raise ValueError('invalid Ethereum hex quantity')
    n=int(value,16)
    if n>maximum: raise ValueError('quantity out of range')
    return n

def parse_data(value: str, *, maximum=131072) -> bytes:
    if type(value) is not str or not value.startswith('0x') or len(value[2:])%2 or len(value[2:]) > maximum*2 or not re.fullmatch(r'[0-9a-fA-F]*', value[2:]):
        raise ValueError('invalid Ethereum bytes')
    return bytes.fromhex(value[2:])
