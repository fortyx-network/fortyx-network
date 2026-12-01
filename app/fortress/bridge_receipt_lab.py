"""Read-only FYX bridge *proof laboratory*. No cross-chain mint, lock or release.

For a local chain which has already passed complete consensus replay, generate a
transaction inclusion receipt for auditing. Replay IDs are scoped by origin
trusted genesis and destination namespace. A Merkle proof alone is NOT BFT
finality from another chain; verification requires the full trusted source chain.
"""
from __future__ import annotations
from .core import Reject, verify_chain
from .crypto import digest
from .commitments import inclusion_proof, verify_inclusion


def proof_for(chain: dict, height: int, index: int, *, destination: str) -> dict:
    if not isinstance(destination, str) or not 1 <= len(destination) <= 64 or not destination.isascii():
        raise Reject('invalid destination namespace')
    if not verify_chain(chain):
        raise Reject('unverified source ledger')
    if type(height) is not int or not 1 <= height <= len(chain['blocks']):
        raise Reject('invalid height')
    block = chain['blocks'][height-1]
    if type(index) is not int or not 0 <= index < len(block['transactions']):
        raise Reject('invalid index')
    tx = block['transactions'][index]
    return {'origin_genesis':chain['genesis']['hash'], 'height':height,
            'block_hash':block['hash'], 'tx_root':block['tx_root'],
            'tx_hash':digest(tx), 'transaction':tx,
            'proof':inclusion_proof(block['transactions'],index),
            'destination':destination, 'scope':'VERIFIED-LOCAL-SOURCE-NO-MINT'}


def verify_receipt(source_chain: dict, receipt: dict, spent_ids: set[str] | None = None) -> str:
    if type(receipt) is not dict or set(receipt) != {
        'origin_genesis','height','block_hash','tx_root','tx_hash',
        'transaction','proof','destination','scope'}:
        raise Reject('malformed bridge lab receipt')
    if receipt['scope'] != 'VERIFIED-LOCAL-SOURCE-NO-MINT':
        raise Reject('unsupported receipt scope')
    if not verify_chain(source_chain) or source_chain['genesis']['hash'] != receipt['origin_genesis']:
        raise Reject('untrusted or mismatched source chain')
    if type(receipt['height']) is not int or not 1 <= receipt['height'] <= len(source_chain['blocks']):
        raise Reject('unknown source block')
    b = source_chain['blocks'][receipt['height'] - 1]
    if b['hash'] != receipt['block_hash'] or b['tx_root'] != receipt['tx_root']:
        raise Reject('source commitment mismatch')
    if digest(receipt['transaction']) != receipt['tx_hash'] or not verify_inclusion(
            receipt['transaction'], receipt['proof'], b['tx_root']):
        raise Reject('invalid inclusion proof')
    if receipt['transaction'] not in b['transactions']:
        raise Reject('transaction absent from certified block')
    destination = receipt['destination']
    if not isinstance(destination, str) or not 1 <= len(destination) <= 64 or not destination.isascii():
        raise Reject('invalid destination')
    unique_id = digest({'origin':receipt['origin_genesis'],
                        'destination':destination, 'tx':receipt['tx_hash']})
    if spent_ids is not None:
        if unique_id in spent_ids:
            raise Reject('bridge replay detected')
        spent_ids.add(unique_id)
    return unique_id
