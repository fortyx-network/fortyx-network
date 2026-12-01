"""Offline BIP341 single-leaf Taproot address construction (no signing)."""
from __future__ import annotations
import hashlib

P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (55066263022277343669578718895168534326250603453777594175500187360389116729240,
     32670510020758816978083085130507043184471273380659243275938904335757337482424)


def tagged_hash(tag: str, data: bytes) -> bytes:
    t = hashlib.sha256(tag.encode()).digest()
    return hashlib.sha256(t + t + data).digest()


def compact_size(n: int) -> bytes:
    if n < 0 or n >= 2**64: raise ValueError('invalid compact size')
    if n < 253: return bytes([n])
    if n <= 65535: return b'\xfd' + n.to_bytes(2, 'little')
    if n <= 0xffffffff: return b'\xfe' + n.to_bytes(4, 'little')
    return b'\xff' + n.to_bytes(8, 'little')


def lift_x(x: int):
    if not 0 <= x < P: raise ValueError('invalid x coordinate')
    y2 = (pow(x, 3, P) + 7) % P
    y = pow(y2, (P + 1) // 4, P)
    if y * y % P != y2: raise ValueError('x coordinate is not on secp256k1')
    return (x, y if y % 2 == 0 else P - y)


def point_add(a, b):
    if a is None: return b
    if b is None: return a
    x1,y1=a; x2,y2=b
    if x1 == x2 and (y1 + y2) % P == 0: return None
    if a == b:
        if y1 == 0: return None
        m = 3*x1*x1 * pow(2*y1, -1, P) % P
    else: m = (y2-y1)*pow((x2-x1) % P, -1, P) % P
    x3=(m*m-x1-x2)%P
    return (x3,(m*(x1-x3)-y1)%P)


def point_mul(k, p):
    result=None
    while k:
        if k & 1: result=point_add(result,p)
        p=point_add(p,p); k >>= 1
    return result


def polymod(values):
    chk=1
    for v in values:
        top=chk >> 25
        chk=((chk & 0x1ffffff) << 5) ^ v
        for i,g in enumerate((0x3b6a57b2,0x26508e6d,0x1ea119fa,0x3d4233dd,0x2a1462b3)):
            if (top >> i) & 1: chk ^= g
    return chk


def convertbits(data, frombits, tobits):
    acc=0; bits=0; out=[]
    for v in data:
        acc=(acc << frombits) | v; bits += frombits
        while bits >= tobits:
            bits -= tobits; out.append((acc >> bits) & ((1 << tobits)-1))
    if bits: out.append((acc << (tobits-bits)) & ((1 << tobits)-1))
    return out


def bech32m(hrp, version, program):
    charset='qpzry9x8gf2tvdw0s3jn54khce6mua7l'
    data=[version] + convertbits(program,8,5)
    values=[ord(c)>>5 for c in hrp]+[0]+[ord(c)&31 for c in hrp]+data+[0]*6
    checksum=polymod(values) ^ 0x2bc830a3
    return hrp+'1'+''.join(charset[v] for v in data + [(checksum >> (5*(5-i))) & 31 for i in range(6)])


def single_leaf_address(script_hex: str, internal_key_hex: str, network: str = 'regtest') -> dict:
    """Construct BIP341 output key, control block, and P2TR address from one script leaf."""
    if network not in ('mainnet','testnet','signet','regtest'): raise ValueError('unsupported network')
    try:
        script=bytes.fromhex(script_hex)
        key=bytes.fromhex(internal_key_hex)
    except (ValueError,TypeError) as exc: raise ValueError('expected hex script and internal key') from exc
    if len(key) != 32: raise ValueError('internal key must be 32 bytes')
    internal=lift_x(int.from_bytes(key,'big'))
    leaf=tagged_hash('TapLeaf',b'\xc0'+compact_size(len(script))+script)
    tweak=int.from_bytes(tagged_hash('TapTweak',key+leaf),'big')
    if tweak >= N: raise ValueError('invalid Taproot tweak')
    output=point_add(internal,point_mul(tweak,G))
    if output is None: raise ValueError('invalid Taproot output point')
    x,y=output
    hrp={'mainnet':'bc','testnet':'tb','signet':'tb','regtest':'bcrt'}[network]
    return {'network':network,'address':bech32m(hrp,1,x.to_bytes(32,'big')),
            'output_key_hex':x.to_bytes(32,'big').hex(), 'tapleaf_hash_hex':leaf.hex(),
            'control_block_hex':(bytes([0xc0 | (y & 1)])+key).hex(),
            'script_hex':script.hex(),'status':'offline-address-only-no-signing-or-broadcast'}


def verify_bip340(message_hex: str, public_key_hex: str, signature_hex: str) -> bool:
    """Verify a BIP340 Schnorr signature over an already-hashed 32-byte message.

    This is offline verification, not transaction sighash construction or signing.
    """
    try:
        msg = bytes.fromhex(message_hex)
        pub = bytes.fromhex(public_key_hex)
        sig = bytes.fromhex(signature_hex)
    except (TypeError, ValueError):
        return False
    if len(msg) != 32 or len(pub) != 32 or len(sig) != 64:
        return False
    r = int.from_bytes(sig[:32], 'big')
    s = int.from_bytes(sig[32:], 'big')
    if r >= P or s >= N:
        return False
    try:
        point = lift_x(int.from_bytes(pub, 'big'))
    except ValueError:
        return False
    challenge = int.from_bytes(tagged_hash('BIP0340/challenge', sig[:32] + pub + msg), 'big') % N
    negative = (point[0], (-point[1]) % P)
    result = point_add(point_mul(s, G), point_mul(challenge, negative))
    return result is not None and result[1] % 2 == 0 and result[0] == r
