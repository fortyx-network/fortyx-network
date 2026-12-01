"""FORTE v4 deterministic post-quantum signature routing (research release).

IMPORTANT: This router is a policy *decision*, not a cryptographic primitive.
No private key is created or converted by selecting an algorithm. Chain identities
remain bound to their explicit key type/public key. A caller must own a registered
key of the selected type. FN-DSA is reserved but NOT activated or implemented.
No Ed25519 downgrade is permitted for v4 `signatures auto` contracts.

Network activation is a hard-coded protocol feature: local environment variables,
wall clock, peer availability and machine benchmarks NEVER influence consensus.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable

ML = 'ML-DSA-65'
FN = 'FN-DSA-512'  # Level 1, NOT a safe replacement for ML-DSA-65 at Level 3
FN1024 = 'FN-DSA-1024'  # Level 5; compact-proof future candidate
PURPOSES = frozenset({
    'transfer', 'contract_deploy', 'contract_call', 'cross_shard',
    'compact_proof', 'validator_vote', 'ai_agent', 'high_value',
})
# A deliberate, CONSENSUS-CODED schedule; there is no active FN-DSA verifier.
PROTOCOL_ACTIVATED = frozenset({ML})


class SignaturePolicyError(ValueError):
    pass


@dataclass(frozen=True)
class Decision:
    algorithm: str
    purpose: str
    reason: str
    policy_version: int = 1


def select_signature(purpose: str, registered: Iterable[str], *,
                     activated: frozenset[str] = PROTOCOL_ACTIVATED,
                     require_compact: bool = False) -> Decision:
    """Choose from *authenticated account-registered* keys, never arbitrary offers.

    Can prioritize FN-DSA for compact certificates only after a future protocol
    upgrade adds audited signing + verification and activates it on ALL nodes.
    Unactivated FN-DSA cannot silently masquerade as ML-DSA.
    """
    if purpose not in PURPOSES:
        raise SignaturePolicyError('unknown signature purpose')
    registered = tuple(registered)
    if len(registered) > 8 or any(type(a) is not str for a in registered):
        raise SignaturePolicyError('malformed registered key algorithms')
    if type(activated) is not frozenset or not activated.issubset({ML, FN, FN1024}):
        raise SignaturePolicyError('invalid protocol activation')
    if require_compact and purpose != 'compact_proof':
        raise SignaturePolicyError('compact-only policy requires compact_proof purpose')
    # Do not activate a nonimplemented FN-DSA verifier in the current runtime.
    if FN in activated or FN1024 in activated:
        raise SignaturePolicyError('FN-DSA signing/verifying is not implemented/audited in this release')
    if require_compact:
        raise SignaturePolicyError('FN-DSA compact profile is not available; no silent downgrade')
    if ML in activated and ML in registered:
        return Decision(ML, purpose, 'ML-DSA-65 active; FN-DSA is not yet activated')
    raise SignaturePolicyError('no registered, protocol-activated PQ signature key')


def sign_for_purpose(keyring: dict[str, dict], purpose: str, message: bytes, *,
                     expected_signer: str) -> dict:
    """Off-chain helper: sign with the policy-selected key, pin exact account.

    Not a magic conversion of an ML-DSA account into an FN-DSA account.
    Signing a chain transaction must additionally use the protocol tx domain.
    """
    from .crypto import address, sign
    if type(keyring) is not dict or len(keyring) > 8:
        raise SignaturePolicyError('invalid keyring')
    if type(message) is not bytes or not message or len(message) > 2_000_000:
        raise SignaturePolicyError('invalid payload')
    decision = select_signature(purpose, keyring.keys())
    wallet = keyring[decision.algorithm]
    if type(wallet) is not dict or wallet.get('algorithm') != decision.algorithm:
        raise SignaturePolicyError('keyring wallet type mismatch')
    if expected_signer != address(decision.algorithm, wallet['public_key']):
        raise SignaturePolicyError('selected key does not own expected account')
    # Explicit purpose separation prevents one signed intent from being replayed
    # as a different off-chain operation. Chain transactions use core.DOMAIN_TX.
    separated = b'FORTRESS/FORTE/AUTO-INTENT/V1\0' + purpose.encode('ascii') + b'\0' + message
    sig = sign(decision.algorithm, wallet['private_key'], separated)
    return {'algorithm': decision.algorithm, 'public_key': wallet['public_key'],
            'signature': sig, 'purpose': purpose, 'domain': 'FORTRESS/FORTE/AUTO-INTENT/V1'}


def required_algorithm_for_contract(program: dict, purpose: str) -> str | None:
    """Deterministic on-chain auth requirement for explicitly opted-in v4 programs."""
    if type(program) is not dict or program.get('version') not in (4, 5):
        return None
    if program.get('signatures') != 'auto':
        raise SignaturePolicyError('unrecognized FORTE v4 signature policy')
    if program['version'] == 5:
        if program.get('compact_proof') != 'prefer_fn_dsa_1024':
            raise SignaturePolicyError('invalid v5 compact proof preference')
        # v5's compact_proof preference is not a consensus activation signal.
        # All transaction authorizations remain ML-DSA-65 until a protocol fork.
    return select_signature(purpose, (ML,)).algorithm


def compact_proof_plan(*, minimum_security_level: int = 3, strict_compact: bool = False) -> dict:
    """Unambiguous future preference; never authorizes an FN-DSA signature.

    This is a preview of a protocol migration plan, not a signing/verifying API.
    Enabling FN-DSA would require finalized wire format, audited backend, fork
    height and an identical commitment to the activation manifest on all nodes.
    """
    if type(minimum_security_level) is not int or minimum_security_level not in (1, 2, 3, 4, 5):
        raise SignaturePolicyError('invalid minimum security level')
    if type(strict_compact) is not bool:
        raise SignaturePolicyError('invalid strict_compact')
    from .crypto import digest
    # Use FN-DSA-1024 rather than FN-DSA-512: Level 5 vs Level 1.
    future = FN1024
    profile = {
        'purpose': 'compact_proof',
        'min_security_level': minimum_security_level,
        'future_preferred': future,
        'future_preferred_level': 5,
        'future_preferred_signature_bytes_approx': 1280,
        'current_algorithm': ML if (not strict_compact and minimum_security_level <= 3) else None,
        'current_status': ('ML-DSA-65_FALLBACK' if (not strict_compact and minimum_security_level <= 3)
                           else 'REJECT_MIN_SECURITY_OR_COMPACT_UNAVAILABLE'),
        'fn_dsa_activated': False,
        'required_before_activation': [
            'finalized interoperable FN-DSA specification',
            'independently tested and reviewed signer/verifier',
            'consensus fork activation committed identically by all validators',
            'signer registered to the intended account and purpose-separated payload',
        ],
    }
    profile['policy_hash'] = digest(profile)
    return profile


def verify_for_purpose(attestation: dict, purpose: str, message: bytes, *,
                       expected_signer: str) -> bool:
    """Verify a purpose-bound PQ intent from an authenticated account.

    Verifiers always enforce the currently active consensus-coded selector.
    An unknown algorithm, changed domain, wrong signer, changed purpose, or
    altered message MUST return False. This is *not* a compact FN-DSA proof.
    """
    from .crypto import address, verify
    expected_fields = {'algorithm', 'public_key', 'signature', 'purpose', 'domain'}
    if (type(attestation) is not dict or set(attestation) != expected_fields or
            type(message) is not bytes or not message or len(message) > 2_000_000 or
            type(expected_signer) is not str or type(purpose) is not str):
        return False
    try:
        decision = select_signature(purpose, (attestation['algorithm'],))
        if (attestation['algorithm'] != decision.algorithm or
                attestation['purpose'] != purpose or
                attestation['domain'] != 'FORTRESS/FORTE/AUTO-INTENT/V1' or
                type(attestation['public_key']) is not str or
                type(attestation['signature']) is not str or
                address(decision.algorithm, attestation['public_key']) != expected_signer):
            return False
        separated = b'FORTRESS/FORTE/AUTO-INTENT/V1\0' + purpose.encode('ascii') + b'\0' + message
        return verify(decision.algorithm, attestation['public_key'],
                      separated, attestation['signature'])
    except (SignaturePolicyError, ValueError, TypeError, UnicodeEncodeError):
        return False
