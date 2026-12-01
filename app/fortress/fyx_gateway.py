"""Opt-in *loopback-only* FYX research transaction relay + guarded faucet.

No browser private keys are accepted. Never expose this prototype behind a
public reverse proxy. Caller IP limits do not solve bot/Sybil abuse.
"""
from __future__ import annotations
import copy
import ipaddress
import re
import sqlite3
import threading
import time
from pathlib import Path
from .core import apply_tx, create_signed_tx, create_signed_tx_v2, Reject
from .crypto import address, DEMO, digest
from .storage import load
from .vault import load_signer

ADDR = re.compile(r'fort1[0-9a-f]{40}\Z')
# Browser-executable kinds. Admission beyond this list is NOT relaxed:
# DevnetGateway.submit runs the same admission.precheck_tx + core.apply_tx
# as node admission, so each kind's ledger rules are enforced identically
# on the browser path (audit F1, docs/STAKING_AUDIT_20261118.md):
# * stake/unstake/withdraw_stake (core.py escrow): self-addressed only,
#   empty policy, withdraw_stake requires amount=0 and a mature queue.
# * distribute_staking_rewards (delegated_staking.apply_staking): ANY
#   account may call it -- there is no validator-only caller rule -- but
#   it requires amount=0, an exactly-empty policy, a funded fee balance,
#   and the 10-block epoch gate; all checked inside apply_staking.
ALLOWED_BROWSER_KINDS = {'transfer', 'delegate', 'undelegate',
                         'withdraw_delegated','claim_staking_rewards',
                         'stake', 'unstake', 'withdraw_stake',
                         'distribute_staking_rewards'}


class FaucetQuota:
    """Durable fail-closed reservations. Unknown commit outcomes remain reserved."""
    ADDRESS_WINDOW = 86400
    def __init__(self, location: Path, *, daily_limit: int = 3, cooldown: int = 60):
        if type(daily_limit) is not int or not 1 <= daily_limit <= 100 or \
                type(cooldown) is not int or not 0 <= cooldown <= 86400:
            raise ValueError('invalid faucet limits')
        self.location = Path(location)
        self.location.parent.mkdir(parents=True, exist_ok=True)
        self.daily_limit = daily_limit; self.cooldown = cooldown
        self.lock = threading.RLock()
        with self._connect() as db:
            db.execute('''CREATE TABLE IF NOT EXISTS claims (
                genesis TEXT NOT NULL, address TEXT NOT NULL, ip TEXT NOT NULL,
                created INTEGER NOT NULL, status TEXT NOT NULL,
                tx_hash TEXT, PRIMARY KEY(genesis,address))''')
            db.execute('CREATE INDEX IF NOT EXISTS claims_ip_idx ON claims(genesis,ip,created)')
            # Daily faucet (2026-11-18): superseded claims are archived here so an
            # address may claim again after ADDRESS_WINDOW without losing the audit trail.
            db.execute('''CREATE TABLE IF NOT EXISTS claims_history (
                genesis TEXT NOT NULL, address TEXT NOT NULL, ip TEXT NOT NULL,
                created INTEGER NOT NULL, status TEXT NOT NULL, tx_hash TEXT)''')

    def _connect(self):
        db = sqlite3.connect(self.location, timeout=4, isolation_level=None)
        db.execute('PRAGMA busy_timeout=4000')
        db.execute('PRAGMA journal_mode=WAL')
        return db

    def reserve(self, genesis: str, addr: str, ip: str, *, now: int | None = None):
        if type(genesis) is not str or not re.fullmatch(r'[0-9a-f]{64}', genesis):
            raise Reject('invalid faucet genesis')
        if type(addr) is not str or not ADDR.fullmatch(addr):
            raise Reject('invalid faucet address')
        try:
            ip = str(ipaddress.ip_address(ip))
        except ValueError as exc:
            raise Reject('invalid caller IP') from exc
        t = int(time.time()) if now is None else now
        with self.lock, self._connect() as db:
            try:
                db.execute('BEGIN IMMEDIATE')
                prior = db.execute('SELECT status,created FROM claims WHERE genesis=? AND address=?',
                                   (genesis,addr)).fetchone()
                if prior:
                    # Unresolved (reserved / manual-review) claims always block; a confirmed
                    # claim blocks only for ADDRESS_WINDOW (24h), then the address may claim again.
                    if prior[0] != 'confirmed' or t - prior[1] < self.ADDRESS_WINDOW:
                        raise Reject('address already claimed in the last 24 hours or pending manual review')
                    db.execute('''INSERT INTO claims_history SELECT genesis,address,ip,created,status,tx_hash
                                  FROM claims WHERE genesis=? AND address=?''', (genesis,addr))
                    db.execute('DELETE FROM claims WHERE genesis=? AND address=?', (genesis,addr))
                count, latest = db.execute('''SELECT COUNT(*),MAX(created) FROM claims
                    WHERE genesis=? AND ip=? AND created>=?''',
                    (genesis,ip,t-86400)).fetchone()
                if count >= self.daily_limit:
                    raise Reject('faucet daily IP quota exceeded')
                if latest is not None and t-latest < self.cooldown:
                    raise Reject('faucet IP cooldown')
                db.execute('INSERT INTO claims(genesis,address,ip,created,status) VALUES (?,?,?,?,?)',
                           (genesis,addr,ip,t,'reserved'))
                db.commit()
            except BaseException:
                db.rollback()
                raise

    def completed(self, genesis: str, addr: str, tx_hash: str):
        with self.lock, self._connect() as db:
            db.execute('UPDATE claims SET status=?,tx_hash=? WHERE genesis=? AND address=?',
                       ('confirmed',tx_hash,genesis,addr))

    def uncertain(self, genesis: str, addr: str):
        # Never discard an ambiguous reservation; an operator must reconcile
        # against the certified source chain before manually deciding to reset.
        with self.lock, self._connect() as db:
            db.execute('UPDATE claims SET status=? WHERE genesis=? AND address=? AND status=?',
                       ('manual-review',genesis,addr,'reserved'))

    def status(self, genesis: str, addr: str) -> dict | None:
        with self.lock, self._connect() as db:
            row=db.execute('SELECT status,tx_hash FROM claims WHERE genesis=? AND address=?',
                           (genesis,addr)).fetchone()
            return {'status':row[0], 'tx_hash':row[1]} if row else None


class DevnetGateway:
    def __init__(self, root: Path, *, enable_faucet=False, faucet_amount=100):
        self.root=Path(root).resolve()
        cfg=load(self.root/'network.json')
        if cfg.get('native_symbol')!='FYX' or cfg.get('consensus')!='bft-lab' or cfg.get('transport')!='mtls':
            raise Reject('devnet gateway requires FYX mTLS BFT-lab')
        if cfg.get('encrypted_keys'):
            raise Reject('gateway cannot unlock encrypted operator keys')
        self.config=cfg
        self.ports=list(range(cfg['base_port'], cfg['base_port']+cfg['validator_count']))
        self.enable_faucet=bool(enable_faucet)
        if type(faucet_amount) is not int or not 1 <= faucet_amount <= 1000:
            raise ValueError('faucet amount must be 1..1000')
        self.faucet_amount=faucet_amount
        self.quota=FaucetQuota(self.root/'faucet_claims_v13.sqlite3') if enable_faucet else None
        self.lock=threading.RLock()
        from .network import configure_transport, configure_peers
        configure_transport(self.root)
        configure_peers(cfg)

    def use_light_history(self, seed=None):
        """2026-11-18 diet: keep a bounded verified view (state + tail window)
        instead of a full verified chain copy, and share it with the BFT
        coordinator's history cache (one copy, not two). `seed` returns an
        already verified LightVerifier (the dashboard's checkpoint) so the
        first claim after a restart replays only the missing blocks."""
        from .light_chain import LightHistoryCache
        from . import network as _network
        self._history = LightHistoryCache(seed)
        _network._BFT_COORDINATOR_HISTORY_CACHE = self._history

    def _read_chain(self):
        from .network import request
        from .core import verify_chain
        # Source chain is cryptographically replayed, not accepted from an
        # unauthenticated 'height' or arbitrary RPC response.
        # 2026-11-18 paged-read fix: GET /chain is refused by the nodes once the
        # chain exceeds MAX_CHAIN_SYNC (8 MB). Read through the bounded
        # /chain/summary + /chain/blocks/{start}/{n} pages with a verified
        # history cache: first call replays from the re-derived genesis, later
        # calls replay only appended blocks and re-check head + full state.
        # Callers must treat the returned chain/state as read-only.
        from .verified_history import VerifiedHistoryCache
        if getattr(self,'_history',None) is None:
            self._history=VerifiedHistoryCache()
        try:
            chain=self._history.synchronize(self.ports[0],request)
        except Exception:
            self._history.reset()
            raise
        if chain['genesis']['hash']!=self.config['genesis_hash']:
            raise Reject('untrusted FYX source chain')
        return chain

    def _finalize(self, tx: dict):
        from .network import finalize_bft
        result=finalize_bft(self.root,tx,self.ports)
        if not result.get('quorum_committed'):
            raise Reject('quorum not confirmed; manual recovery required')
        return {'height':result['height'],'block_hash':result['hash'],
                'tx_hash':digest(tx), 'quorum_committed':True}

    def submit(self, tx: dict):
        if type(tx) is not dict or tx.get('kind') not in ALLOWED_BROWSER_KINDS:
            raise Reject('web relay accepts only allowlisted native FYX operations')
        with self.lock:
            chain=self._read_chain()
            if 'registry' not in chain['state']:
                raise Reject('new FYX v1.3 research genesis required')
            # Cheap admission checks (schema/chain/nonce/balance/rate) run
            # BEFORE the expensive signature verification inside apply_tx
            # (security hardening 2026-11-17, Task F #1). No private key or
            # unsigned tx accepted.
            from .admission import precheck_tx
            state=copy.deepcopy(chain['state'])
            precheck_tx(state,tx)
            apply_tx(state,tx,block_height=len(chain['blocks'])+1,
                     genesis_hash=chain['genesis']['hash'])
            return self._finalize(tx)

    def claim(self, addr: str, ip: str):
        if not self.enable_faucet or self.quota is None:
            raise Reject('faucet is not enabled by operator')
        if type(addr) is not str or not ADDR.fullmatch(addr):
            raise Reject('invalid FYX recipient')
        with self.lock:
            chain=self._read_chain()
            sender=chain['origin']['initial_address']
            if addr==sender:
                raise Reject('cannot faucet to operator address')
            # Daily faucet (2026-11-18): the once-ever on-chain history guard is replaced by
            # the durable claim DB's 24h per-address window (FaucetQuota.reserve).
            genesis=chain['genesis']['hash']
            self.quota.reserve(genesis,addr,ip)
            try:
                signer=load_signer(self.root/'wallets'/'faucet.json')
                if signer['address'] != sender:
                    raise Reject('invalid operator signer')
                if chain['genesis'].get('tx_format') == 'slim-v2':
                    # TX-SLIM v2: the faucet wallet registers with its
                    # first claim on a fresh v2 network (design §6.1).
                    tx=create_signed_tx_v2(signer,addr,self.faucet_amount,
                                           chain['state']['nonces'].get(sender,0)+1,
                                           include_public_key=sender not in chain['state'].get('keys', {}))
                else:
                    tx=create_signed_tx(signer,addr,self.faucet_amount,
                                        chain['state']['nonces'].get(sender,0)+1)
                receipt=self._finalize(tx)
                self.quota.completed(genesis,addr,receipt['tx_hash'])
                return receipt
            except BaseException:
                self.quota.uncertain(genesis,addr)
                raise
