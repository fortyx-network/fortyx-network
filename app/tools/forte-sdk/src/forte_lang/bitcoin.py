"""Experimental Bitcoin Taproot leaf policy compiler; no transactions or deployment."""
from __future__ import annotations
import json
import re

class BitcoinUnsupported(ValueError):
    pass

def push_data(data: bytes) -> bytes:
    if len(data) > 75: raise BitcoinUnsupported('push too large')
    return bytes([len(data)]) + data

def script_number(value: int) -> bytes:
    if type(value) is not int or not 0 <= value <= 0xFFFFFFFF: raise BitcoinUnsupported('invalid lock value')
    if value == 0: return bytes([0])
    if 1 <= value <= 16: return bytes([0x50 + value])
    result = bytearray()
    while value:
        result.append(value & 255)
        value >>= 8
    if result[-1] & 0x80: result.append(0)
    return push_data(bytes(result))

def compile_policy(policy: dict) -> dict:
    if not isinstance(policy,dict) or set(policy) - {'kind','xonly_pubkey','lock_value'}: raise BitcoinUnsupported('unknown policy fields')
    kind=policy.get('kind')
    key=policy.get('xonly_pubkey')
    if not isinstance(key,str) or not re.fullmatch('[0-9a-fA-F]{64}',key): raise BitcoinUnsupported('expected 32-byte x-only pubkey hex')
    if kind not in ('checksig','cltv_checksig','csv_checksig'): raise BitcoinUnsupported('unsupported policy kind')
    # Reject timelocks that cannot enforce the intended Bitcoin consensus rule.
    # CLTV compares against nLockTime (uint32); CSV uses BIP68 sequence bits.
    if kind != 'checksig':
        lock = policy.get('lock_value')
        if type(lock) is not int or not 0 <= lock <= 0xFFFFFFFF:
            raise BitcoinUnsupported('invalid lock value')
        if kind == 'csv_checksig':
            if lock & (1 << 31):
                raise BitcoinUnsupported('CSV disable flag would bypass relative timelock')
            if lock & 0x003F0000:
                raise BitcoinUnsupported('CSV reserved bits are not allowed')
            if lock & 0x7F800000:
                raise BitcoinUnsupported('CSV undefined sequence bits are not allowed')
    script=b''
    if kind != 'checksig':
        if 'lock_value' not in policy: raise BitcoinUnsupported('missing lock_value')
        script += script_number(policy['lock_value']) + bytes([0xB1 if kind=='cltv_checksig' else 0xB2,0x75])
    elif 'lock_value' in policy: raise BitcoinUnsupported('unexpected lock_value')
    script += push_data(bytes.fromhex(key)) + bytes([0xAC])
    return {'target':'bitcoin-tapscript-leaf','script_hex':script.hex(),'script_asm_hint':kind,'script_size':len(script),'status':'experimental-not-a-spendable-address','warning':'No Taproot output key tweaking, control block, transaction, witness, signing or broadcast is implemented.'}


def compile_forte_bitcoin(source: str) -> dict:
    """Strict FORTE Bitcoin profile: no EVM-like state or dynamic execution.

    bitcoin contract Vault {
      pubkey <64 hexadecimal chars>;
      require signature;
      require after 850000; // optional CLTV
      // or: require older 144; // optional CSV
    }
    """
    if not isinstance(source, str):
        raise BitcoinUnsupported('FORTE Bitcoin source must be text')
    cleaned = re.sub(r'//[^\n]*', '', source)
    match = re.fullmatch(r'\s*bitcoin\s+contract\s+([A-Za-z_][A-Za-z_0-9]*)\s*\{(.*?)\}\s*', cleaned, re.S)
    if not match:
        raise BitcoinUnsupported('expected bitcoin contract Name { ... }')
    name, body = match.groups()
    statements = [part.strip() for part in body.split(';')]
    if statements[-1] != '':
        raise BitcoinUnsupported('every Bitcoin statement must end in semicolon')
    statements = statements[:-1]
    if not 2 <= len(statements) <= 3:
        raise BitcoinUnsupported('expected pubkey, signature, and optional timelock')
    key_match = re.fullmatch(r'pubkey\s+([0-9a-fA-F]{64})', statements[0])
    if not key_match or statements[1] != 'require signature':
        raise BitcoinUnsupported('expected pubkey <hex>; require signature;')
    policy = {'kind': 'checksig', 'xonly_pubkey': key_match.group(1)}
    if len(statements) == 3:
        lock_match = re.fullmatch(r'require\s+(after|older)\s+([0-9]+)', statements[2])
        if not lock_match:
            raise BitcoinUnsupported('expected require after N; or require older N;')
        mode, number = lock_match.groups()
        policy['kind'] = 'cltv_checksig' if mode == 'after' else 'csv_checksig'
        policy['lock_value'] = int(number)
    result = compile_policy(policy)
    result['source_language'] = 'FORTE Bitcoin restricted profile'
    result['contract_name'] = name
    return result


def compile_forte_address(source: str, internal_key_hex: str, network: str = 'regtest') -> dict:
    """Compile restricted FORTE policy and derive single-leaf P2TR address offline."""
    from .taproot import single_leaf_address
    result = compile_forte_bitcoin(source)
    return {**result, **single_leaf_address(result['script_hex'], internal_key_hex, network)}
