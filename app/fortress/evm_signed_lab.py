"""OFF-CONSENSUS, RESEARCH-ONLY EIP-1559 signature recovery and transfer lab.

This is not revm, Ethereum consensus, a bridge, or a general smart-contract VM.
ECDSA public-key recovery uses reference point arithmetic and independently
verifies the recovered key using cryptography/OpenSSL. Do not use for real funds.
"""
from __future__ import annotations

from dataclasses import dataclass
from threading import RLock

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils
from cryptography.exceptions import InvalidSignature

from .evm_rlp import decode, encode, parse_eip1559_syntax, SECP256K1_N
from .evm_primitives import keccak256, validate_address

P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
G = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)
CHAIN_ID = 913701
MAX_WEI = (1 << 256) - 1

class SignedLabFault(ValueError):
    pass


def _add(a, b):
    if a is None: return b
    if b is None: return a
    x1, y1 = a; x2, y2 = b
    if x1 == x2 and (y1 + y2) % P == 0: return None
    if a == b:
        if y1 == 0: return None
        slope = (3*x1*x1) * pow(2*y1, -1, P) % P
    else:
        slope = (y2-y1) * pow((x2-x1) % P, -1, P) % P
    x3 = (slope*slope - x1 - x2) % P
    return x3, (slope*(x1-x3)-y1) % P


def _mul(k, point):
    if type(k) is not int or k < 0: raise SignedLabFault('invalid scalar')
    out = None
    while k:
        if k & 1: out = _add(out, point)
        point = _add(point, point)
        k >>= 1
    return out


def _recover(digest: bytes, r: int, s: int, y_parity: int):
    if type(digest) is not bytes or len(digest) != 32: raise SignedLabFault('invalid digest')
    if y_parity not in (0, 1) or not (1 <= r < SECP256K1_N and 1 <= s <= SECP256K1_N // 2):
        raise SignedLabFault('invalid ECDSA signature')
    # Ethereum 0/1 recovery IDs use x=r; the exceptionally rare x=r+n
    # needs a recovery id outside the EIP-1559 yParity field.
    x = r
    y2 = (pow(x, 3, P) + 7) % P
    y = pow(y2, (P+1)//4, P)
    if y*y % P != y2: raise SignedLabFault('invalid recovery point')
    if (y & 1) != y_parity: y = P - y
    R = (x, y)
    if _mul(SECP256K1_N, R) is not None: raise SignedLabFault('invalid recovery subgroup')
    e = int.from_bytes(digest, 'big') % SECP256K1_N
    rinv = pow(r, -1, SECP256K1_N)
    Q = _mul(rinv, _add(_mul(s, R), _mul((-e) % SECP256K1_N, G)))
    if Q is None: raise SignedLabFault('invalid recovered key')
    try:
        key = ec.EllipticCurvePublicNumbers(Q[0], Q[1], ec.SECP256K1()).public_key()
        der = utils.encode_dss_signature(r, s)
        # Prehashed SHA256 accepts the already-computed 32-byte Keccak digest;
        # it does NOT hash the message a second time.
        key.verify(der, digest, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
    except (ValueError, InvalidSignature) as exc:
        raise SignedLabFault('ECDSA signature recovery/verification failed') from exc
    return Q


def recover_eip1559(raw: bytes, *, expected_chain_id: int = CHAIN_ID) -> dict:
    """Verify the sender, chain ID, canonical RLP, and signing domain.

    No transaction is admitted to the main FORTRESS chain by this function.
    """
    parsed = parse_eip1559_syntax(raw)
    if type(expected_chain_id) is not int or parsed['chain_id'] != expected_chain_id:
        raise SignedLabFault('wrong chain id (replay protection)')
    fields = decode(raw[1:])
    signing_hash = keccak256(b'\x02' + encode(fields[:9]))
    pub = _recover(signing_hash, parsed['r'], parsed['s'], parsed['y_parity'])
    pub_raw = pub[0].to_bytes(32, 'big') + pub[1].to_bytes(32, 'big')
    parsed['from'] = '0x' + keccak256(pub_raw)[-20:].hex()
    parsed['hash'] = '0x' + keccak256(raw).hex()
    parsed['signing_hash'] = '0x' + signing_hash.hex()
    parsed['signature_verified'] = True
    parsed['signature_scheme'] = 'secp256k1-ECDSA (NOT post-quantum)'
    parsed['consensus_integrated'] = False
    return parsed


@dataclass(frozen=True)
class TransferReceipt:
    tx_hash: str
    sender: str
    recipient: str
    amount: int
    gas_used: int
    effective_gas_price: int
    nonce: int


class SignedTransferLab:
    """Bounded, in-memory EIP-1559 ETH value-transfer simulator; NOT a node.

    No contract creation/calls, mempool, persistence, base-fee adjustment,
    mining, bridge, or real EVM semantics. Fees accrue to a lab-only vault.
    """
    def __init__(self, balances: dict[str, int], *, base_fee: int = 1):
        if type(balances) is not dict or len(balances) > 10000 or not (1 <= base_fee <= 10**12):
            raise SignedLabFault('invalid funding fixture')
        if any(not validate_address(a) or type(v) is not int or not 0 <= v <= MAX_WEI for a, v in balances.items()):
            raise SignedLabFault('invalid fixture accounts')
        self._lock = RLock()
        self.balances = {k.lower(): v for k, v in balances.items()}
        self.nonces = {k.lower(): 0 for k in balances}
        self.base_fee = base_fee
        self.fees = 0
        self.receipts: dict[str, TransferReceipt] = {}
        self._total = sum(self.balances.values())
        self.chain_id = CHAIN_ID

    def submit(self, raw: bytes) -> TransferReceipt:
        # Validate everything before mutating balances/nonces; lock covers
        # duplicate hash/nonce races and atomic state transition.
        verified = recover_eip1559(raw, expected_chain_id=self.chain_id)
        if verified['to'] is None or verified['calldata'] != '0x' or verified['access_list_accounts']:
            raise SignedLabFault('only simple value transfers supported')
        sender = verified['from'].lower()
        recipient = verified['to'].lower()
        if sender == '0x'+'00'*20 or recipient == '0x'+'00'*20:
            raise SignedLabFault('zero address not supported')
        gas_used = 21000
        if verified['gas_limit'] < gas_used:
            raise SignedLabFault('intrinsic gas exceeds supplied gas limit')
        if verified['max_fee_per_gas'] < self.base_fee:
            raise SignedLabFault('fee cap below base fee')
        price = min(verified['max_fee_per_gas'], self.base_fee + verified['max_priority_fee_per_gas'])
        fee = gas_used * price
        total = verified['value'] + fee
        with self._lock:
            if verified['hash'] in self.receipts:
                raise SignedLabFault('transaction replay')
            if verified['nonce'] != self.nonces.get(sender, 0):
                raise SignedLabFault('invalid account nonce')
            current = self.balances.get(sender, 0)
            if total > current: raise SignedLabFault('insufficient balance')
            if sender == recipient:
                self.balances[sender] = current - fee
            else:
                credit = self.balances.get(recipient, 0) + verified['value']
                if credit > MAX_WEI: raise SignedLabFault('recipient balance overflow')
                self.balances[sender] = current - total
                self.balances[recipient] = credit
            self.fees += fee
            self.nonces[sender] = verified['nonce']+1
            receipt = TransferReceipt(verified['hash'], sender, recipient, verified['value'],
                                      gas_used, price, verified['nonce'])
            self.receipts[verified['hash']] = receipt
            if sum(self.balances.values()) + self.fees != self._total:
                raise AssertionError('FATAL: simulator conservation invariant')
            return receipt

    def snapshot(self):
        with self._lock:
            return {'accounts': dict(sorted(self.balances.items())), 'nonces': dict(sorted(self.nonces.items())),
                    'collected_fees': self.fees, 'total_issued': self._total,
                    'receipts': len(self.receipts), 'consensus_integrated': False,
                    'smart_contract_execution': False, 'for_real_assets': False}
