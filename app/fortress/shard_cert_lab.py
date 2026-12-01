"""OFF-CONSENSUS research certificates for cross-shard escrow receipts.

Attestations bind validator set/epoch, chain, source or destination shard,
receipt, step, and height. Verification does not create independent shard
finality; real multi-host BFT/light-client proofs remain a release blocker.
"""
from __future__ import annotations
from dataclasses import dataclass

from .crypto import canonical, digest, verify, address as fortress_address, DEMO, PQC
from .durable_shard_lab import DurableEscrowLab, DurableShardFault

class ShardCertificateFault(ValueError): pass

STEPS = ('source_locked', 'destination_accepted', 'source_refund')
DOMAIN = 'FORTRESS/SHARD-ATTESTATION-LAB/V2'

@dataclass(frozen=True)
class Committee:
    members: dict[str, tuple[str, str]]  # public validator ID -> (algorithm, public-key hex)
    epoch: int
    chain: str
    require_pq: bool = False

    def __post_init__(self):
        if type(self.members) is not dict or len(self.members) not in (4, 7, 10):
            raise ShardCertificateFault('requires 3f+1 members: 4, 7, or 10')
        if type(self.epoch) is not int or self.epoch < 0 or type(self.chain) is not str or not self.chain:
            raise ShardCertificateFault('invalid epoch or chain')
        if any(type(v) is not tuple or len(v)!=2 or any(type(item) is not str for item in v) for v in self.members.values()):
            raise ShardCertificateFault('invalid committee key entry')
        # Quorum counts independent signing keys, not arbitrary validator labels.
        # Without this check, one key copied under three IDs could forge a 3-of-4 quorum.
        keys = [(alg, pub.lower()) for alg, pub in self.members.values()]
        if len(set(keys)) != len(keys):
            raise ShardCertificateFault('duplicate validator signing key')
        for voter, (alg, pub) in self.members.items():
            if type(voter) is not str or len(voter)>128 or not voter:
                raise ShardCertificateFault('invalid voter ID')
            if self.require_pq and alg != PQC:
                raise ShardCertificateFault('PQ-only committee forbids non-PQ signers')
            if alg not in (DEMO, PQC) or fortress_address(alg, pub) is None:
                raise ShardCertificateFault('invalid committee public key')

    @property
    def quorum(self):
        return len(self.members) - (len(self.members)-1)//3

    @property
    def identifier(self):
        return digest({'chain':self.chain,'epoch':self.epoch,'members':
                       {k: [*v] for k,v in sorted(self.members.items())}})


def certificate_message(committee: Committee, *, receipt: str, shard: int, height: int, step: str) -> bytes:
    if type(receipt) is not str or len(receipt)!=64 or any(c not in '0123456789abcdef' for c in receipt):
        raise ShardCertificateFault('invalid receipt ID')
    if type(shard) is not int or shard<0 or shard>1024 or type(height) is not int or height<0:
        raise ShardCertificateFault('invalid shard/height')
    if step not in STEPS: raise ShardCertificateFault('invalid certificate step')
    return canonical({'domain':DOMAIN,'chain':committee.chain,'committee':committee.identifier,
                      'epoch':committee.epoch,'receipt':receipt,'shard':shard,'height':height,'step':step})


def verify_certificate(committee: Committee, cert: dict, *, receipt: str, shard: int, step: str) -> bool:
    if type(cert) is not dict or set(cert)!={'receipt','shard','step','height','signatures'}:
        return False
    if type(cert['shard']) is not int or cert['receipt']!=receipt or cert['shard']!=shard or cert['step']!=step:
        return False
    votes=cert['signatures']
    if (type(votes) is not dict or not committee.quorum<=len(votes)<=len(committee.members)
            or any(type(k) is not str or type(v) is not str for k,v in votes.items())):
        return False
    try:
        msg=certificate_message(committee,receipt=receipt,shard=shard,
                                height=cert['height'],step=step)
        return all(voter in committee.members and type(sig) is str and
                   verify(committee.members[voter][0],committee.members[voter][1],msg,sig)
                   for voter,sig in votes.items())
    except (TypeError,ValueError,RuntimeError,ShardCertificateFault):
        return False


class CertifiedEscrowLab:
    """Uses a single SQLite coordinator and verifies BOTH step attestations.

    Certificate verification != BFT finality. Never use for real assets.
    """
    def __init__(self, escrow: DurableEscrowLab, source: Committee, destination: Committee):
        self.escrow, self.source, self.destination=escrow,source,destination
        # Persist a destination-accepted observation across coordinator restarts.
        # It prevents this coordinator from refunding after observing acceptance,
        # but cannot protect against unseen decisions by an independent shard.
        with escrow._lock:
            escrow.db.execute('CREATE TABLE IF NOT EXISTS destination_observations ('
                              'receipt TEXT PRIMARY KEY, cert_hash TEXT NOT NULL)')
        if source.chain!=destination.chain:
            raise ShardCertificateFault('committee chain mismatch')

    def observe_destination(self, receipt:str, destination_cert:dict):
        from .crypto import digest
        with self.escrow._lock, self.escrow._tx():
            row=self.escrow.db.execute('SELECT dst,status FROM receipts WHERE id=?',(receipt,)).fetchone()
            if row is None or row[1]!='pending':
                raise ShardCertificateFault('receipt not pending')
            if not verify_certificate(self.destination,destination_cert,receipt=receipt,
                                      shard=row[0],step='destination_accepted'):
                raise ShardCertificateFault('invalid destination certificate')
            certificate_hash=digest(destination_cert)
            before=self.escrow.db.execute('SELECT cert_hash FROM destination_observations WHERE receipt=?',
                                           (receipt,)).fetchone()
            if before is not None and before[0]!=certificate_hash:
                raise ShardCertificateFault('conflicting destination acceptance certificate')
            self.escrow.db.execute('INSERT OR IGNORE INTO destination_observations VALUES(?,?)',
                                   (receipt,certificate_hash))

    def settle(self, receipt: str, source_cert:dict, destination_cert:dict):
        row=self.escrow.db.execute('SELECT src,dst,status FROM receipts WHERE id=?',(receipt,)).fetchone()
        if row is None or row[2]!='pending':
            raise ShardCertificateFault('receipt not pending')
        src,dst,_=row
        if not verify_certificate(self.source,source_cert,receipt=receipt,shard=src,step='source_locked'):
            raise ShardCertificateFault('invalid source certificate')
        self.observe_destination(receipt,destination_cert)
        self.escrow.settle(receipt)

    def cancel(self, receipt: str, refund_cert:dict):
        with self.escrow._lock, self.escrow._tx():
            row=self.escrow.db.execute('SELECT src,status FROM receipts WHERE id=?',(receipt,)).fetchone()
            if row is None or row[1]!='pending':
                raise ShardCertificateFault('receipt not pending')
            if not verify_certificate(self.source,refund_cert,receipt=receipt,shard=row[0],step='source_refund'):
                raise ShardCertificateFault('invalid source refund certificate')
            if self.escrow.db.execute('SELECT 1 FROM destination_observations WHERE receipt=?',
                                      (receipt,)).fetchone() is not None:
                raise ShardCertificateFault('refund forbidden after observed destination acceptance')
            # The observation check and refund must hold the same SQLite write
            # transaction. Another connection can otherwise accept in between.
            self.escrow._apply_terminal(receipt, 'cancelled')
