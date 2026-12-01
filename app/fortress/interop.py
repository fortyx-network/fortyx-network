"""Strict, *watch-only* multichain interfaces; never submits or bridges assets.

No light-client proofs or external chain consensus verification are implemented.
The builder rejects chains/addresses it cannot validate unambiguously. Signed
relay authority, light clients, fraud proofs and actual settlement are future work.
"""
from __future__ import annotations
import hashlib
import re
from .crypto import canonical

SUPPORT_PLAN = {
    'ethereum': {'status': 'watch-only request schema', 'method': 'proof-verifying EVM light client needed'},
    'ethereum_evm': {'status': 'watch-only alias (legacy v0.8)', 'method': 'proof-verifying EVM light client needed'},
    'near': {'status': 'watch-only request schema', 'method': 'NEAR light client needed'},
    'solana': {'status': 'watch-only request schema', 'method': 'Solana commitment verification needed'},
    'bitcoin': {'status': 'legacy-address watch-only request schema', 'method': 'Bitcoin header/SPV verification needed'},
}

class IntegrationUnavailable(RuntimeError):
    pass

_ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'


def _b58decode(s: str) -> bytes:
    n = 0
    for c in s:
        idx = _ALPHABET.find(c)
        if idx < 0:
            raise ValueError('invalid base58 character')
        n = n * 58 + idx
    payload = n.to_bytes((n.bit_length() + 7) // 8, 'big') if n else b''
    return b'\0' * (len(s) - len(s.lstrip('1'))) + payload


def _bitcoin_legacy(address: str) -> bool:
    try:
        decoded = _b58decode(address)
        if len(decoded) != 25 or decoded[0] not in (0x00, 0x05):
            return False
        body, checksum = decoded[:-4], decoded[-4:]
        return hashlib.sha256(hashlib.sha256(body).digest()).digest()[:4] == checksum
    except ValueError:
        return False


def validate_external_address(chain: str, address: str) -> bool:
    if type(chain) is not str or type(address) is not str or len(address) > 128:
        return False
    if chain in ('ethereum', 'ethereum_evm'):
        # Case-insensitive hex is accepted; EIP-55 mixed-case checksum NOT verified.
        return re.fullmatch(r'0x[0-9a-fA-F]{40}', address) is not None
    if chain == 'near':
        # Named accounts and implicit (64 lower-case hex) accounts.
        return (re.fullmatch(r'[a-z0-9_\-]+(\.[a-z0-9_\-]+)*', address) is not None
                and 2 <= len(address) <= 64 and not address.startswith('.')
                and not address.endswith('.') and '..' not in address)
    if chain == 'solana':
        try:
            return 32 <= len(address) <= 44 and len(_b58decode(address)) == 32
        except ValueError:
            return False
    if chain == 'bitcoin':
        # Base58Check legacy only; SegWit and Taproot must await a Bech32m verifier.
        return _bitcoin_legacy(address)
    return False


def watch_request(chain: str, account: str, *, external_block_id: str,
                  min_finality: int, local_nonce: int) -> dict:
    """Canonical watch event; deliberately cannot be submitted as a transaction.

    A caller-supplied external block ID is NOT proof of canonical/finalized state.
    min_finality is a local policy hint, not something checked against the chain.
    """
    if chain not in SUPPORT_PLAN or not validate_external_address(chain, account):
        raise IntegrationUnavailable('unsupported chain or invalid address')
    if type(external_block_id) is not str or not re.fullmatch(r'[0-9a-f]{64}', external_block_id):
        raise ValueError('external block identifier must be a 32-byte hex digest')
    if type(min_finality) is not int or not 1 <= min_finality <= 10_000:
        raise ValueError('invalid finality policy')
    if type(local_nonce) is not int or not 0 <= local_nonce <= 2**63 - 1:
        raise ValueError('invalid local nonce')
    payload = {'version': 1, 'mode': 'WATCH_ONLY_NO_ASSET_TRANSFER',
               'chain': chain, 'account': account,
               'external_block_id': external_block_id,
               'min_finality': min_finality, 'local_nonce': local_nonce}
    return {'payload': payload, 'request_id': hashlib.sha3_256(b'FORTRESS/INTEROP/WATCH/V1\0' + canonical(payload)).hexdigest()}


def submit_external_tx(chain: str, tx: object) -> None:
    raise IntegrationUnavailable('external submission not implemented: missing verified light clients; no funds moved')
