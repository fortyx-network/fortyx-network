"""Experimental signed two-phase quorum protocol for fixed-committee devnets.

Not a proven Tendermint/HotStuff implementation. Validator locks are durable and
never unlock conflicting blocks, favoring safety over liveness. Timeout quorum
certificates allow leader rotation while unlocked. No dynamic validators.
"""
from __future__ import annotations
import os
import re
from concurrent.futures import ThreadPoolExecutor
from .crypto import canonical, sign, verify

DOMAIN = b'FORTRESS/BFT-DEVNET/V1\0'
PHASES = ('prevote', 'precommit', 'timeout')

# Signature checks inside a certificate are independent, so they can be
# verified concurrently (v1.4 item 4c).  Structural/membership/duplicate
# checks stay sequential and the FIRST failing vote in list order is the one
# reported, so accept/reject semantics and error messages are unchanged.
# The PQ engines expose no batch-verify API, so parallelism comes from a
# worker pool.  Measured on the reference sandbox (2026-11-17; shared CPU,
# absolute numbers vary with load): a bulk map of 240 ML-DSA-65 verifies
# took 1.22 s sequential vs 0.26 s process-pooled; per-certificate through
# certificate() with a warm pool, ML-DSA-65 took 27.9 ms sequential vs
# 17.5 ms process mode, Ed25519 was a wash (4.0 vs 4.3 ms), and thread mode
# was consistently SLOWEST (GIL-bound in-process verify).  Modes via
# FORTRESS_BFT_PARALLEL_VERIFY: "process" (default; persistent process pool,
# engaged only in single-threaded processes such as the coordinator --
# multi-threaded server processes fall back to sequential rather than
# forking from inside a threaded HTTP server), "thread", "0" (sequential).
_VERIFY_WORKERS = 4
_PROCESS_POOL = None


def _verify_one_check(item):
    algorithm, public_key, data, signature = item
    return verify(algorithm, public_key, data, signature)


def _process_pool():
    global _PROCESS_POOL
    if _PROCESS_POOL is None:
        from concurrent.futures import ProcessPoolExecutor
        _PROCESS_POOL = ProcessPoolExecutor(max_workers=min(_VERIFY_WORKERS, os.cpu_count() or 1))
    return _PROCESS_POOL


def _verify_all(checks: list) -> list:
    """checks: list of (algorithm, public_key, message, signature) -> [bool]."""
    mode = os.environ.get('FORTRESS_BFT_PARALLEL_VERIFY', 'process').lower()
    if len(checks) <= 1 or mode == '0':
        return [_verify_one_check(item) for item in checks]
    if mode == 'thread':
        with ThreadPoolExecutor(max_workers=min(_VERIFY_WORKERS, len(checks))) as pool:
            return list(pool.map(_verify_one_check, checks))
    if mode == 'process':
        import threading
        if threading.active_count() > 1:
            return [_verify_one_check(item) for item in checks]
        return list(_process_pool().map(_verify_one_check, checks, chunksize=4))
    return [_verify_one_check(item) for item in checks]


def msg(genesis_hash: str, height: int, round: int, phase: str, block_hash: str) -> bytes:
    if phase not in PHASES or type(height) is not int or height < 1 or type(round) is not int or not 0 <= round <= 1000:
        raise ValueError('invalid BFT phase/height/round')
    if (type(genesis_hash) is not str or re.fullmatch(r'[0-9a-f]{64}',genesis_hash) is None or
            type(block_hash) is not str or re.fullmatch(r'[0-9a-f]{64}',block_hash) is None):
        raise ValueError('invalid BFT digest')
    return DOMAIN + canonical({'genesis': genesis_hash, 'height': height, 'round': round,
                                'phase': phase, 'block_hash': block_hash})


def vote(wallet: dict, genesis_hash: str, height: int, round: int, phase: str, block_hash: str) -> dict:
    data = msg(genesis_hash, height, round, phase, block_hash)
    return {'algorithm': wallet['algorithm'], 'public_key': wallet['public_key'],
            'signature': sign(wallet['algorithm'], wallet['private_key'], data)}


def certificate(votes: list, validators: list, genesis_hash: str, height: int, round: int,
                phase: str, block_hash: str, *, weights: dict | None = None) -> bool:
    """Verify a phase certificate.

    Legacy mode (weights is None): quorum is min_quorum(len(committee)) votes.
    Stake-weighted mode (weights given, v1.4 item 2): the sum of the voters'
    weights must reach weighted_quorum(total committee weight).  The weights
    mapping is computed by the caller from the pre-block state
    (delegated_staking.voting_weights); this function never reads state.
    """
    from .core import Reject, min_quorum
    from .delegated_staking import weighted_quorum
    if type(votes) is not list or len(votes) > len(validators):
        raise Reject('bad BFT vote list')
    members = {(v['algorithm'], v['public_key']) for v in validators}
    if len(members)!=len(validators) or len(members) not in (4,7):
        raise Reject('duplicate or invalid BFT committee')
    data = msg(genesis_hash, height, round, phase, block_hash)
    seen = set()
    checks = []
    for record in votes:
        if type(record) is not dict or set(record) != {'algorithm', 'public_key', 'signature'}:
            raise Reject('malformed BFT vote')
        member = (record['algorithm'], record['public_key'])
        if member not in members or member in seen:
            raise Reject('duplicate or unauthorized BFT vote')
        checks.append((member[0], member[1], data, record['signature']))
        seen.add(member)
    for ok in _verify_all(checks):
        if not ok:
            raise Reject('invalid BFT signature')
    if weights is not None:
        total = sum(weights.get(member, 0) for member in members)
        if total <= 0:
            raise Reject('non-positive total voting weight')
        got = sum(weights.get(member, 0) for member in seen)
        if got < weighted_quorum(total):
            raise Reject('BFT weighted quorum not reached')
    elif len(seen) < min_quorum(len(members)):
        raise Reject('BFT quorum not reached')
    return True


def verify_bft_certificate(cert: dict, validators: list, genesis_hash: str, height: int, hash_: str,
                           *, weights: dict | None = None) -> bool:
    from .core import Reject
    if type(cert) is not dict or set(cert) != {'mode', 'round', 'prevotes', 'precommits'} or cert['mode'] != 'bft-v1':
        raise Reject('invalid BFT certificate')
    for phase, key in [('prevote', 'prevotes'), ('precommit', 'precommits')]:
        certificate(cert[key], validators, genesis_hash, height, cert['round'], phase, hash_, weights=weights)
    return True


def leader_index(height: int, round: int, count: int) -> int:
    if not 1 <= height or not 0 <= round <= 1000 or count not in (4, 7):
        raise ValueError('invalid proposer rotation settings')
    return (height - 1 + round) % count


def prove_equivocation(vote_a: dict, hash_a: str, vote_b: dict, hash_b: str,
                       validators: list, genesis_hash: str, height: int,
                       round: int, phase: str) -> dict:
    """Validate double-vote evidence (observation only; no automatic slashing).

    Two different signed hashes from the same committee member at identical
    genesis/height/round/phase constitute evidence of equivocation.
    """
    from .core import Reject
    if hash_a == hash_b:
        raise Reject('identical block hashes are not equivocation')
    for record in (vote_a, vote_b):
        if type(record) is not dict or set(record) != {'algorithm', 'public_key', 'signature'}:
            raise Reject('malformed vote evidence')
    member = (vote_a['algorithm'], vote_a['public_key'])
    if member != (vote_b['algorithm'], vote_b['public_key']):
        raise Reject('votes belong to different validators')
    if member not in {(v['algorithm'], v['public_key']) for v in validators}:
        raise Reject('voter is not a committee member')
    if not verify(member[0], member[1], msg(genesis_hash,height,round,phase,hash_a), vote_a['signature']):
        raise Reject('first evidence signature invalid')
    if not verify(member[0], member[1], msg(genesis_hash,height,round,phase,hash_b), vote_b['signature']):
        raise Reject('second evidence signature invalid')
    return {'type': 'equivocation-evidence-v1', 'validator': {'algorithm': member[0], 'public_key': member[1]},
            'genesis_hash': genesis_hash, 'height': height, 'round': round,
            'phase': phase, 'hashes': sorted([hash_a, hash_b]), 'status': 'verified-observation-only'}
