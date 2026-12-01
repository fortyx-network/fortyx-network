"""Devnet validator HTTP with mTLS private-host topology, signed BFT vote locks.

BFT-lab leader proposals are signed INSIDE the elected validator. This is NOT
production Tendermint/HotStuff, independent sharded consensus, or P2P gossip.
Default is loopback; multi-host configuration requires explicit private IPs.
"""
from __future__ import annotations
import argparse
import copy
import http.client
import json
import os
import re
import sys
import threading
from time import perf_counter
import socket
from concurrent.futures import ThreadPoolExecutor, as_completed
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.request import Request, urlopen, build_opener, ProxyHandler, HTTPSHandler
import ssl
from .transport import generate_transport, server_context, client_context
from .bft import (vote as bft_vote, certificate as bft_certificate, leader_index, msg as bft_msg)
from urllib.error import HTTPError, URLError
from .core import (Reject, make_genesis, verify_chain, proposal, sign_vote, commit,
                   min_quorum, create_signed_tx, create_signed_tx_v2,
                   DOMAIN_VOTE, DOMAIN_PROPOSAL,
                   consensus_weights)
from .crypto import canonical, digest, DEMO, PQC, SLH, new_wallet, verify, sign, address
from .identity import algorithm_label
from .storage import load, save, save_bytes, ChainEncoder
from .vault import load_signer
from . import admission as _admission
from . import net_guard as _net_guard
from . import security_log as _security_log
from .key_policy import enforce_validator_key_policy as _enforce_key_policy
from .forte import compile_forte
from .forte_contract import compile_contract, execute_contract_result, derived_address, MAX_GAS
from .dashboard import serve as serve_explorer

MAX_REQUEST = 1_500_000
MAX_CHAIN_SYNC = 8_000_000
DEFAULT_BASE_PORT = 18711
_TLS_HOME: Path | None = None
_PEER_HOSTS: dict[int, str] = {}

def configure_transport(home: Path | None) -> None:
    """CLI process-wide transport selection; never silently downgrade TLS to HTTP."""
    global _TLS_HOME, _PEER_HOSTS
    _TLS_HOME = home
    _PEER_HOSTS = {}


def configure_peers(config: dict) -> None:
    """Select explicitly provisioned TLS peers; defaults remain loopback-only."""
    global _PEER_HOSTS
    from ipaddress import IPv4Address
    hosts = config.get('peer_hosts', [])
    if not hosts:
        _PEER_HOSTS = {}
        return
    if config.get('transport') != 'mtls' or config.get('consensus') != 'bft-lab':
        raise Reject('remote peers require BFT-lab and mutual TLS')
    if type(hosts) is not list or len(hosts) != config['validator_count']:
        raise Reject('invalid peer topology')
    vetted = []
    for host in hosts:
        try:
            ip = IPv4Address(host)
        except (ValueError, TypeError) as exc:
            raise Reject('peer hosts must be literal private IPv4 addresses') from exc
        if ip.is_unspecified or ip.is_multicast or ip.is_link_local or not (
                ip.is_loopback or ip in __import__('ipaddress').ip_network('10.0.0.0/8') or
                ip in __import__('ipaddress').ip_network('172.16.0.0/12') or
                ip in __import__('ipaddress').ip_network('192.168.0.0/16')):
            raise Reject('public or non-private peer addresses forbidden in research mode')
        vetted.append(str(ip))
    base = config['base_port']
    _PEER_HOSTS = {base + i: host for i, host in enumerate(vetted)}


def _reject_number(_value):
    raise ValueError("floating-point and non-finite JSON numbers are forbidden")


def _loads_strict(payload: bytes) -> dict:
    """Bounded consensus JSON decoder: no duplicate keys, floats or deep structures."""
    def distinct(pairs):
        out = {}
        for k, v in pairs:
            if k in out:
                raise ValueError("duplicate JSON key")
            out[k] = v
        return out
    try:
        data = json.loads(payload, object_pairs_hook=distinct,
                          parse_float=_reject_number, parse_constant=_reject_number)
    except (RecursionError, UnicodeDecodeError) as exc:
        raise ValueError("invalid JSON nesting / encoding") from exc
    if not isinstance(data, dict):
        raise ValueError("expected a JSON object")
    stack = [(data, 0)]
    nodes = 0
    while stack:
        item, depth = stack.pop()
        nodes += 1
        if nodes > 100_000 or depth > 48:
            raise ValueError("JSON complexity limit exceeded")
        if type(item) is dict:
            stack.extend((v, depth + 1) for v in item.values())
        elif type(item) is list:
            stack.extend((v, depth + 1) for v in item)
        elif type(item) is str and len(item) > 2_000_000:
            raise ValueError("JSON string limit exceeded")
    return data


def authorized_proposal(genesis_hash: str, proposal_body: dict, wallet: dict) -> dict:
    """Coordinator capability for a single proposal, signed under an independent domain.

    This limits unauthorized vote-lock griefing on localhost. It is NOT a BFT
    leader-election or proposer rotation protocol.
    """
    signed = {"genesis_hash": genesis_hash, "proposal": proposal_body}
    return {**signed, "proposer_auth": {
        "algorithm": wallet["algorithm"], "public_key": wallet["public_key"],
        "signature": sign(wallet["algorithm"], wallet["private_key"],
                          DOMAIN_PROPOSAL + canonical(signed))}}


def verify_proposer_request(data: dict, trusted_address: str) -> None:
    if type(data) is not dict or set(data) != {"genesis_hash", "proposal", "proposer_auth"}:
        raise Reject("missing authorized proposal signature")
    auth = data["proposer_auth"]
    if type(auth) is not dict or set(auth) != {"algorithm", "public_key", "signature"}:
        raise Reject("invalid proposer authorization")
    try:
        proposer_address = address(auth["algorithm"], auth["public_key"])
        signed = {"genesis_hash": data["genesis_hash"], "proposal": data["proposal"]}
        valid = verify(auth["algorithm"], auth["public_key"],
                       DOMAIN_PROPOSAL + canonical(signed), auth["signature"])
    except (ValueError, KeyError, TypeError) as exc:
        raise Reject("invalid proposer authorization") from exc
    if proposer_address != trusted_address:
        raise Reject("unauthorized proposer")
    if not valid:
        raise Reject("invalid proposal signature")


_SHARED_POOL: ThreadPoolExecutor | None = None
_SHARED_POOL_LOCK = threading.Lock()


def _shared_pool() -> ThreadPoolExecutor:
    """One process-wide RPC fan-out pool (perf 2026-11-17, TPS opt).

    finalize/finalize_bft/resume previously built (and tore down) a fresh
    ThreadPoolExecutor up to four times per block; thread creation on the
    coordinator is pure overhead. The pool is only used for independent
    per-validator RPC fan-out, never for work that submits back into it.
    """
    global _SHARED_POOL
    if _SHARED_POOL is None:
        with _SHARED_POOL_LOCK:
            if _SHARED_POOL is None:
                _SHARED_POOL = ThreadPoolExecutor(max_workers=7, thread_name_prefix='fortress-rpc')
    return _SHARED_POOL


_OPENER_CACHE: dict = {}


def _opener():
    """Reuse the client SSLContext/opener per TLS home (perf 2026-11-17).

    Re-reading the CA, certificate and key from disk for every validator RPC
    was measurable. The cache key includes the credential files' mtimes so
    regenerated credentials are picked up; verification settings are unchanged.
    """
    if _TLS_HOME is None:
        key = None
    else:
        tls = Path(_TLS_HOME) / 'tls'
        key = (str(Path(_TLS_HOME).resolve()),) + tuple(
            (tls / f).stat().st_mtime_ns for f in ('ca.pem', 'cli.pem', 'cli.key'))
    opener = _OPENER_CACHE.get(key)
    if opener is None:
        opener = (build_opener(ProxyHandler({}), HTTPSHandler(context=client_context(_TLS_HOME)))
                  if _TLS_HOME is not None else build_opener(ProxyHandler({})))
        if len(_OPENER_CACHE) > 8:
            _OPENER_CACHE.clear()
        _OPENER_CACHE[key] = opener
    return opener


# --- Persistent validator RPC connections (perf 2026-11-17, TPS opt) ---
# Previously every validator RPC paid a fresh TCP + TLS 1.3 handshake and an
# HTTP/1.0 teardown (~21 connections per BFT block; the audit measured the
# consensus round trips, not execution, as the TPS bottleneck). Connections
# are now pooled per (TLS credential identity, peer host, port) and reused
# via HTTP/1.1 keep-alive. Pooling changes ONLY the transport: request bytes,
# strict decoding, size limits and every signature/quorum check are byte-for-
# byte the legacy behaviour. A pooled connection that fails before a complete
# response was read is dropped and the request retried exactly once, and only
# when the failed connection was a reused one (possibly stale); every
# validator endpoint is idempotent (sign-once votes, recorded proposals,
# idempotent commit), so such a retry cannot double-apply. A failure on a
# fresh connection is reported immediately, exactly as before.
# FORTRESS_HTTP_KEEPALIVE=0 restores the legacy urllib path.
_CONN_POOL: dict = {}
_CONN_POOL_LOCK = threading.Lock()


def _keepalive_enabled() -> bool:
    return os.environ.get('FORTRESS_HTTP_KEEPALIVE', '1') != '0'


def _tls_identity():
    if _TLS_HOME is None:
        return None
    tls = Path(_TLS_HOME) / 'tls'
    return (str(Path(_TLS_HOME).resolve()),) + tuple(
        (tls / f).stat().st_mtime_ns for f in ('ca.pem', 'cli.pem', 'cli.key'))


class _PooledConn:
    __slots__ = ('lock', 'conn')

    def __init__(self):
        self.lock = threading.Lock()
        self.conn = None


def _pool_entry(port: int, peer_host: str) -> _PooledConn:
    key = (_tls_identity(), peer_host, port)
    with _CONN_POOL_LOCK:
        entry = _CONN_POOL.get(key)
        if entry is None:
            if len(_CONN_POOL) > 64:
                _CONN_POOL.clear()  # dropped entries are re-created on demand
            entry = _PooledConn()
            _CONN_POOL[key] = entry
        return entry


def _open_conn(peer_host: str, port: int):
    if _TLS_HOME is not None:
        conn = http.client.HTTPSConnection(peer_host, port,
                                           context=client_context(_TLS_HOME), timeout=5)
    else:
        conn = http.client.HTTPConnection(peer_host, port, timeout=5)
    conn.connect()
    try:
        conn.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    except OSError:
        pass
    return conn


def _drop_conn(entry: _PooledConn) -> None:
    if entry.conn is not None:
        try:
            entry.conn.close()
        except Exception:
            pass
        entry.conn = None


def _pooled_request(port: int, path: str, data: bytes | None, limit: int) -> dict:
    peer_host = _PEER_HOSTS.get(port, '127.0.0.1')
    entry = _pool_entry(port, peer_host)
    with entry.lock:
        last_exc: Exception | None = None
        for _attempt in (0, 1):
            reused = entry.conn is not None
            try:
                if entry.conn is None:
                    entry.conn = _open_conn(peer_host, port)
                conn = entry.conn
                conn.request("POST" if data is not None else "GET", path, body=data,
                             headers={"Content-Type": "application/json"} if data is not None else {})
                res = conn.getresponse()
                raw = res.read(limit + 1)
                if res.status != 200:
                    _drop_conn(entry)
                    raise Reject(f"peer {port} rejected {path}: HTTP {res.status}, "
                                 + raw[:250].decode(errors="replace"))
                if len(raw) > limit:
                    _drop_conn(entry)
                    raise ValueError("peer response too large")
                return _loads_strict(raw)
            except (Reject, ValueError):
                raise
            except (http.client.HTTPException, OSError) as exc:
                _drop_conn(entry)
                last_exc = exc
                if not reused:
                    break
        raise ConnectionError(f"peer {port} unavailable: {last_exc}") from last_exc


def _request_encoded(port: int, path: str, data: bytes | None, *, limit: int = MAX_CHAIN_SYNC) -> dict:
    """request() with the body already canonical-encoded.

    Vote gathers fan the same body out to every validator; encoding it
    once instead of once per peer removes repeated canonical() work on
    the coordinator (the proposal envelope is the largest body in the
    protocol, ~450 KB under ML-DSA-65).  The bytes on the wire are
    identical either way.  (perf 2026-11-17, vote-stage optimization)
    """
    if not 1024 <= port <= 65535:
        raise ValueError("port out of range")
    if _keepalive_enabled():
        return _pooled_request(port, path, data, limit)
    peer_host = _PEER_HOSTS.get(port, '127.0.0.1')
    req = Request(f"{'https' if _TLS_HOME is not None else 'http'}://{peer_host}:{port}{path}", data=data,
                  headers={"Content-Type": "application/json"} if data is not None else {},
                  method="POST" if data is not None else "GET")
    try:
        # Private validator traffic MUST bypass environment HTTP(S) proxies.
        opener = _opener()
        with opener.open(req, timeout=5) as res:
            raw = res.read(limit + 1)
            if len(raw) > limit:
                raise ValueError("peer response too large")
            return _loads_strict(raw)
    except HTTPError as err:
        raise Reject(f"peer {port} rejected {path}: HTTP {err.code}, " + err.read(250).decode(errors="replace")) from err
    except (URLError, TimeoutError) as err:
        raise ConnectionError(f"peer {port} unavailable: {err}") from err


def request(port: int, path: str, body: dict | None = None, *, limit: int = MAX_CHAIN_SYNC) -> dict:
    return _request_encoded(port, path, canonical(body) if body is not None else None, limit=limit)


def init(home: Path, algorithm: str | None = None, count: int = 4, *, secure_transport: bool = False,
         consensus: str = 'single-round', key_passphrase: str | None = None,
         base_port: int = DEFAULT_BASE_PORT, genesis_supply: int = 1_000_000,
         peer_hosts: list[str] | None = None, native_symbol: str | None = None,
         tx_format: str | None = None) -> None:
    """Creates distinct validator secret files and a shared genesis. Local lab only."""
    if type(genesis_supply) is not int or not 1_000_000 <= genesis_supply <= 500_000_000:
        raise ValueError('devnet genesis supply must be between 1m and 500m')
    if native_symbol is not None and (native_symbol != 'FYX' or genesis_supply != 500_000_000):
        raise ValueError('FYX profile requires exactly 500m genesis supply; use a new empty devnet')
    if consensus not in ("single-round", "bft-lab"):
        raise ValueError("unknown consensus mode")
    if count not in (4, 7):
        raise ValueError("devnet supports 4 or 7 validators")
    _ports(base_port, count)
    if peer_hosts is not None:
        configure_peers({'peer_hosts': peer_hosts, 'transport': 'mtls' if secure_transport else 'loopback-http',
                         'consensus': consensus, 'validator_count': count, 'base_port': base_port})
    if home.exists() and list(home.iterdir()):
        raise ValueError("devnet directory is not empty")
    home.mkdir(parents=True, exist_ok=True)
    if secure_transport:
        generate_transport(home, count, peer_hosts=peer_hosts)
    if key_passphrase is not None and len(key_passphrase.encode('utf-8')) < 12:
        raise ValueError('key passphrase must have at least 12 bytes')
    if algorithm is None:
        # v1.4 default: ML-DSA-65 when a PQ engine is available; fail closed
        # (PQUnavailableError) instead of silently downgrading to the demo
        # algorithm.  An explicit algorithm argument remains the opt-in.
        from .identity import resolve_algorithm
        algorithm = resolve_algorithm()
    wallet = new_wallet(algorithm)
    validators = [new_wallet(algorithm) for _ in range(count)]
    public = [{"algorithm": x["algorithm"], "public_key": x["public_key"]} for x in validators]
    chain = make_genesis(wallet["address"], public, supply=genesis_supply, native_symbol=native_symbol,
                         tx_format=tx_format)
    chain["origin"] = {"initial_address": wallet["address"], "supply": chain["total_supply"]}
    from .vault import lock
    save(home / "wallets" / "faucet.json",
         lock(wallet, key_passphrase) if key_passphrase is not None else wallet, secret=True)
    for i, key in enumerate(validators):
        node = home / f"node{i}"
        save(node / "chain.json", chain)
        save(node / "validator.json",
             lock(key, key_passphrase) if key_passphrase is not None else key, secret=True)
        save(node / "locks.json", {})
        save(node / "bft.json", {"votes": {}, "locked": {}, "locked_round": {}})
    save(home / "network.json", {"validator_count": count, "algorithm": algorithm,
                                  "genesis_hash": chain["genesis"]["hash"],
                                  "base_port": base_port, "transport": "mtls" if secure_transport else "loopback-http",
                                  "consensus": consensus, "encrypted_keys": key_passphrase is not None,
                                  "peer_hosts": peer_hosts or [], "native_symbol": native_symbol,
                                  "tx_format": tx_format})
    print(f"DEVNET initialized {count} independent node directories: {home.resolve()}")
    from .identity import algorithm_label
    print(f"Signature algorithm: {algorithm_label(algorithm)}")
    print(f"Trusted genesis hash: {chain['genesis']['hash']}")
    print("IMPORTANT: local lab only, not mainnet; " +
          ("validator/wallet keys encrypted at rest" if key_passphrase is not None
           else "keys are plaintext in per-node files"))


class Node:
    def __init__(self, path: Path, *, trusted_genesis_hash: str, consensus_mode: str = "single-round"):
        if consensus_mode not in ('single-round', 'bft-lab'):
            raise ValueError('invalid consensus mode')
        self.consensus_mode = consensus_mode
        self.path = path
        self.guard = threading.RLock()
        self.validator = load_signer(path / "validator.json")
        # v1.4 item 3: the chain is persisted in the incremental KV store
        # (chain.kv.sqlite3); chain.json is an export refreshed at startup,
        # no longer rewritten on every block.  First use migrates the
        # existing chain.json home into the store with identical roots.
        from .chain_store import open_node_chain
        self.chain, self._store = open_node_chain(path)
        verify_chain(self.chain)
        if self.chain["genesis"]["hash"] != trusted_genesis_hash:
            raise Reject("trusted genesis hash mismatch")
        self.locks = load(path / "locks.json")
        self.bft_state = load(path / "bft.json") if (path / "bft.json").exists() else {"votes": {}, "locked": {}}
        self.bft_state.setdefault("locked_round", {})
        auth = (self.validator["algorithm"], self.validator["public_key"])
        members = {(v["algorithm"], v["public_key"]) for v in self.chain["genesis"]["validator_set"]}
        if auth not in members:
            raise Reject("validator key not in trusted committee")

    def status(self) -> dict:
        with self.guard:
            return {"mode": "two-phase BFT lab (NOT production liveness)" if self.consensus_mode == "bft-lab" else "signed quorum devnet (NOT full BFT)",
                    "height": len(self.chain["blocks"]),
                    "genesis_hash": self.chain["genesis"]["hash"],
                    "latest_hash": self.chain["blocks"][-1]["hash"] if self.chain["blocks"] else self.chain["genesis"]["hash"],
                    "validator_key": self.validator["public_key"],
                    "algorithm": self.validator["algorithm"],
                    "signature_label": algorithm_label(self.validator["algorithm"]),
                    "locked_heights": len(self.locks)}

    def vote(self, data: dict) -> dict:
        with self.guard:
            if self.consensus_mode == 'bft-lab':
                raise Reject('single-round voting disabled in BFT lab mode')
            verify_proposer_request(data, self.chain["origin"]["initial_address"])
            if data["genesis_hash"] != self.chain["genesis"]["hash"]:
                raise Reject("wrong genesis")
            candidate = data["proposal"]
            if not isinstance(candidate, dict):
                raise Reject("malformed proposal")
            fresh, _ = proposal(self.chain, candidate.get("transactions"))
            if candidate != fresh:
                raise Reject("invalid proposed block")
            height = str(fresh["height"])
            locked = self.locks.get(height)
            if locked is not None:
                if locked["hash"] != fresh["hash"]:
                    raise Reject("equivocation: validator already voted for another block at this height")
                return copy.deepcopy(locked["vote"])
            signed = sign_vote(self.validator, fresh["hash"])
            # Persist lock before revealing the signature to the proposer.
            locks = {**self.locks, height: {"hash": fresh["hash"], "vote": signed}}
            save(self.path / "locks.json", locks)
            self.locks = locks
            return signed

    def _sign_bft_once(self, height: int, round: int, phase: str, hash_: str) -> dict:
        key = f'{height}:{round}:{phase}'
        stored = self.bft_state['votes'].get(key)
        if stored is not None:
            if stored['hash'] != hash_:
                raise Reject('BFT equivocation rejected')
            return copy.deepcopy(stored['vote'])
        signed = bft_vote(self.validator, self.chain['genesis']['hash'], height, round, phase, hash_)
        changed = copy.deepcopy(self.bft_state)
        changed['votes'][key] = {'hash': hash_, 'vote': signed}
        save(self.path/'bft.json', changed)
        self.bft_state = changed
        return signed

    def _check_lock(self, height: int, round: int, candidate_hash, valid_proof) -> None:
        """Tendermint-style locking rule (v1.4 item 4a).

        A validator locked on value L at round lr may vote for a different
        candidate in a later round ONLY when the proposal carries a valid
        proof: a prevote quorum certificate for the CANDIDATE at a round vr
        with lr <= vr < round (the "valid round" the candidate was already
        locked-eligible at).  A timeout certificate alone NEVER unlocks
        (unchanged rule).  Locks recorded without a round (older bft.json)
        cannot be unlocked by proof -- only the same value passes.
        """
        locked = self.bft_state['locked'].get(str(height))
        if locked is None or locked == candidate_hash:
            return
        lock_round = self.bft_state.get('locked_round', {}).get(str(height))
        if lock_round is None or valid_proof is None:
            raise Reject('locked to a different candidate; safety before liveness')
        if type(valid_proof) is not dict or set(valid_proof) != {'round', 'prevotes'}:
            raise Reject('locked to a different candidate; malformed valid-round proof')
        vr = valid_proof['round']
        if type(vr) is not int or not (lock_round <= vr < round):
            raise Reject('locked to a different candidate; valid-round proof out of range')
        bft_certificate(valid_proof['prevotes'], self.chain['genesis']['validator_set'],
                        self.chain['genesis']['hash'], height, vr, 'prevote', candidate_hash,
                        weights=consensus_weights(self.chain))

    def _verify_bft_request(self, data: dict) -> tuple[dict, int]:
        if self.consensus_mode != 'bft-lab':
            raise Reject('BFT voting disabled in single-round mode')
        if type(data) is not dict or not {'genesis_hash', 'proposal', 'round', 'timeouts', 'proposer_auth'} <= set(data) \
                or not set(data) <= {'genesis_hash', 'proposal', 'round', 'timeouts', 'proposer_auth', 'valid_proof'}:
            raise Reject('invalid BFT proposal envelope')
        if data['genesis_hash'] != self.chain['genesis']['hash']:
            raise Reject('wrong genesis')
        p, r = data['proposal'], data['round']
        if type(r) is not int or not 0 <= r <= 1000 or type(p) is not dict:
            raise Reject('bad BFT round / proposal')
        if type(p.get('height')) is not int or p['height'] != len(self.chain['blocks']) + 1:
            raise Reject('invalid BFT proposal height')
        members = self.chain['genesis']['validator_set']
        leader = members[leader_index(p['height'], r, len(members))]
        signed = {k: data[k] for k in ('genesis_hash','proposal','round','timeouts')
                  + (('valid_proof',) if 'valid_proof' in data else ())}
        auth = data['proposer_auth']
        if type(auth) is not dict or set(auth) != {'algorithm','public_key','signature'} or            (auth['algorithm'], auth['public_key']) != (leader['algorithm'],leader['public_key']):
            raise Reject('not the elected BFT leader')
        if not verify(auth['algorithm'],auth['public_key'], b'FORTRESS/BFT-PROPOSER/V1\0' + canonical(signed),auth['signature']):
            raise Reject('invalid BFT leader signature')
        if r == 0:
            if data['timeouts'] != []:
                raise Reject('unexpected timeout certificate in initial round')
        else:
            bft_certificate(data['timeouts'], members, data['genesis_hash'],p['height'],r-1,'timeout','0'*64,
                            weights=consensus_weights(self.chain))
        self._check_lock(p['height'], r, p.get('hash'), data.get('valid_proof'))
        # Do heavy execution and post-state verification only *after* verifying
        # elected-leader authentication and quorum timeout proofs.
        fresh, _ = proposal(self.chain, p.get('transactions'))
        if p != fresh:
            raise Reject('invalid BFT candidate')
        return p, r

    def bft_propose(self, data: dict) -> dict:
        """Elected validator signs its OWN proposal, never exports its secret key.

        The coordinator is still centralized and must authenticate with the genesis
        faucet key. This is a security hardening for private test deployments,
        not production Byzantine consensus/liveness.
        """
        with self.guard:
            if self.consensus_mode != 'bft-lab' or type(data) is not dict or not {
                    'genesis_hash', 'proposal', 'round', 'timeouts', 'request_auth'} <= set(data) \
                    or not set(data) <= {'genesis_hash', 'proposal', 'round', 'timeouts', 'request_auth', 'valid_proof'}:
                raise Reject('invalid leader-proposal request')
            p, r = data['proposal'], data['round']
            if data['genesis_hash'] != self.chain['genesis']['hash'] or type(p) is not dict or \
                    type(r) is not int or not 0 <= r <= 1000 or \
                    p.get('height') != len(self.chain['blocks']) + 1:
                raise Reject('invalid leader proposal height/round/genesis')
            members = self.chain['genesis']['validator_set']
            elected = members[leader_index(p['height'], r, len(members))]
            if (self.validator['algorithm'], self.validator['public_key']) != (
                    elected['algorithm'], elected['public_key']):
                raise Reject('this validator is not elected leader')
            signed_request = {k:data[k] for k in ('genesis_hash','proposal','round','timeouts')
                              + (('valid_proof',) if 'valid_proof' in data else ())}
            auth = data['request_auth']
            if type(auth) is not dict or set(auth) != {'algorithm','public_key','signature'} or \
                    address(auth['algorithm'],auth['public_key']) != self.chain['origin']['initial_address'] or \
                    not verify(auth['algorithm'],auth['public_key'],
                        b'FORTRESS/BFT-LEADER-REQUEST/V1\0' + canonical(signed_request),auth['signature']):
                raise Reject('unauthenticated leader request')
            if r == 0:
                if data['timeouts'] != []: raise Reject('unexpected initial timeout certificate')
            else:
                bft_certificate(data['timeouts'], members, data['genesis_hash'], p['height'],r-1,'timeout','0'*64,
                                weights=consensus_weights(self.chain))
            self._check_lock(p['height'], r, p.get('hash'), data.get('valid_proof'))
            fresh, _ = proposal(self.chain, p.get('transactions'))
            if p != fresh: raise Reject('invalid leader candidate')
            key = f'{p["height"]}:{r}'
            recorded = self.bft_state.get('proposals', {}).get(key)
            if recorded is not None:
                if recorded['hash'] != p['hash']:
                    raise Reject('leader equivocation rejected')
                reply = copy.deepcopy(recorded['envelope'])
                prevote = self.bft_state['votes'].get(f'{p["height"]}:{r}:prevote')
                if prevote is not None and prevote['hash'] == p['hash']:
                    reply['leader_prevote'] = copy.deepcopy(prevote['vote'])
                return reply
            envelope = {**signed_request, 'proposer_auth':{
                'algorithm':self.validator['algorithm'], 'public_key':self.validator['public_key'],
                'signature':sign(self.validator['algorithm'],self.validator['private_key'],
                        b'FORTRESS/BFT-PROPOSER/V1\0' + canonical(signed_request))}}
            durable = copy.deepcopy(self.bft_state)
            durable.setdefault('proposals', {})[key] = {'hash':p['hash'], 'envelope':envelope}
            # The leader has fully validated this candidate above, so it
            # casts its own prevote in the SAME durable write (the
            # persist-before-reveal rule covers both records at once) and
            # returns it with the envelope; the coordinator then gathers
            # prevotes only from the remaining validators.  Sign-once
            # semantics are identical to _sign_bft_once: a stored prevote
            # for a different hash is an equivocation rejection, and a
            # stored matching prevote is returned as-is.
            # (vote-stage optimization 2026-11-17)
            vote_key = f'{p["height"]}:{r}:prevote'
            existing = durable['votes'].get(vote_key)
            if existing is not None and existing['hash'] != p['hash']:
                raise Reject('BFT equivocation rejected')
            if existing is None:
                own_vote = bft_vote(self.validator, self.chain['genesis']['hash'],
                                    p['height'], r, 'prevote', p['hash'])
                durable['votes'][vote_key] = {'hash': p['hash'], 'vote': own_vote}
            else:
                own_vote = existing['vote']
            save(self.path/'bft.json', durable)  # persist BEFORE returning signed proposal
            self.bft_state = durable
            return {**envelope, 'leader_prevote': copy.deepcopy(own_vote)}

    def bft_prevote(self, data: dict) -> dict:
        with self.guard:
            # The lock (incl. valid-round unlock proof) is enforced inside
            # _verify_bft_request via _check_lock.
            p, r = self._verify_bft_request(data)
            return self._sign_bft_once(p['height'], r, 'prevote', p['hash'])

    def _sign_precommit(self, height: int, round: int, hash_: str) -> dict:
        """Bind to this validator's own durable prevote and sign a precommit.

        Shared tail of both precommit request forms.  The caller has
        already verified the prevote certificate for (height, round,
        hash_); here the hash must equal the value this validator actually
        prevoted (its sign-once record), so a coordinator can never obtain
        a precommit for a value the validator did not itself validate and
        prevote at the durable prevote stage.
        """
        prevote = self.bft_state['votes'].get(f"{height}:{round}:prevote")
        if not prevote or prevote['hash'] != hash_:
            raise Reject('validator did not prevote for this value')
        # A differing earlier lock is only reachable here when this
        # validator legitimately unlocked at the prevote stage via a
        # valid-round proof (enforced in _verify_bft_request); the lock
        # now moves to this value and round.
        # Persist the lock AND the precommit vote in ONE atomic durable
        # write BEFORE returning the externally observable signature
        # (previously two sequential fsynced writes; perf 2026-11-17).
        key = f"{height}:{round}:precommit"
        stored = self.bft_state['votes'].get(key)
        if stored is not None and stored['hash'] != hash_:
            raise Reject('BFT equivocation rejected')
        state = copy.deepcopy(self.bft_state)
        state['locked'][str(height)] = hash_
        state.setdefault('locked_round', {})[str(height)] = round
        if stored is None:
            signed = bft_vote(self.validator, self.chain['genesis']['hash'], height, round, 'precommit', hash_)
            state['votes'][key] = {'hash': hash_, 'vote': signed}
        save(self.path/'bft.json',state)
        self.bft_state = state
        return copy.deepcopy(state['votes'][key]['vote'])

    def bft_precommit(self, data: dict) -> dict:
        with self.guard:
            if type(data) is dict and set(data) == {'genesis_hash','height','round','block_hash','prevotes'}:
                # Light form (vote-stage optimization 2026-11-17): the full
                # proposal is NOT re-sent.  This validator already executed
                # and hash-bound the candidate at the prevote stage; the
                # precommit message signs only (genesis, height, round,
                # phase, block hash), and the hash is pinned by both the
                # prevote certificate below and this validator's own
                # durable prevote record (_sign_precommit), so there is no
                # proposal body left to tamper with.
                h, r, hash_ = data['height'], data['round'], data['block_hash']
                if self.consensus_mode != 'bft-lab' or data['genesis_hash'] != self.chain['genesis']['hash'] or \
                        type(h) is not int or h != len(self.chain['blocks']) + 1 or \
                        type(r) is not int or not 0 <= r <= 1000 or \
                        type(hash_) is not str or re.fullmatch(r'[0-9a-f]{64}', hash_) is None:
                    raise Reject('invalid BFT precommit metadata')
                bft_certificate(data['prevotes'], self.chain['genesis']['validator_set'],
                                data['genesis_hash'], h, r, 'prevote', hash_,
                                weights=consensus_weights(self.chain))
                return self._sign_precommit(h, r, hash_)
            if type(data) is not dict or set(data) != {'genesis_hash','proposal','round','prevotes'}:
                raise Reject('malformed BFT precommit request')
            p, r = data['proposal'], data['round']
            if type(p) is not dict or type(r) is not int or not 0 <= r <= 1000 or data['genesis_hash'] != self.chain['genesis']['hash']:
                raise Reject('invalid BFT precommit metadata')
            # Candidate state was recomputed at the durable local prevote stage.
            # Verify the proposal hash now, then bind to our own prior prevote
            # instead of repeating expensive ML-DSA transaction verification.
            if p.get('height') != len(self.chain['blocks']) + 1 or type(p.get('hash')) is not str or \
               p['hash'] != digest({k:v for k,v in p.items() if k != 'hash'}):
                raise Reject('tampered BFT precommit candidate')
            bft_certificate(data['prevotes'], self.chain['genesis']['validator_set'],
                            data['genesis_hash'], p['height'], r,'prevote',p['hash'],
                            weights=consensus_weights(self.chain))
            return self._sign_precommit(p['height'], r, p['hash'])

    def bft_timeout(self, data: dict) -> dict:
        with self.guard:
            if self.consensus_mode != 'bft-lab' or type(data) is not dict or set(data) != {'genesis_hash','height','round','request_auth'}:
                raise Reject('invalid BFT timeout request')
            h,r = data['height'],data['round']
            if type(h) is not int or type(r) is not int or h != len(self.chain['blocks']) + 1 or not 0 <= r <= 1000 or data['genesis_hash'] != self.chain['genesis']['hash']:
                raise Reject('invalid timeout height, round, or genesis')
            signed = {k:data[k] for k in ('genesis_hash','height','round')}
            auth = data['request_auth']
            if type(auth) is not dict or set(auth) != {'algorithm','public_key','signature'}:
                raise Reject('unauthenticated BFT timeout trigger')
            if address(auth['algorithm'],auth['public_key']) != self.chain['origin']['initial_address'] or not verify(
                    auth['algorithm'],auth['public_key'],b'FORTRESS/BFT-TIMEOUT-TRIGGER/V1\0' + canonical(signed),auth['signature']):
                raise Reject('unauthorized BFT timeout trigger')
            # A timeout signature alone NEVER clears a previously acquired lock.
            return self._sign_bft_once(h,r,'timeout','0'*64)

    def accept_block(self, data: dict) -> dict:
        with self.guard:
            if set(data) != {"genesis_hash", "block"} or data["genesis_hash"] != self.chain["genesis"]["hash"]:
                raise Reject("wrong genesis / commit request")
            block = data["block"]
            if not isinstance(block, dict):
                raise Reject("invalid block")
            if block.get("height") == len(self.chain["blocks"]):
                if self.chain["blocks"] and self.chain["blocks"][-1]["hash"] == block.get("hash"):
                    return self.status()  # idempotent commit
            if (self.consensus_mode == 'bft-lab') != isinstance(block.get('certificate'), dict):
                raise Reject('block consensus mode mismatch')
            # commit() never mutates existing block dicts or the old state
            # (proposal executes on a deep copy and commit appends a deep copy
            # of the new block), so a shallow structural copy is sufficient.
            # Avoids an O(chain) deepcopy per block (perf 2026-11-17).
            next_chain = {**self.chain, "blocks": list(self.chain["blocks"])}
            commit(next_chain, block)  # certificate, state, supply checked by core
            # Incremental KV append (one WAL transaction: block + state diff
            # + tip) instead of a full chain.json rewrite (v1.4 item 3).
            self._store.append_block(block, self.chain["state"], next_chain["state"])
            self.chain = next_chain
            if self.consensus_mode == 'bft-lab':
                # Clear only finalized-height lock after durable commit.
                st = copy.deepcopy(self.bft_state)
                st['locked'].pop(str(block['height']), None)
                st.setdefault('locked_round', {}).pop(str(block['height']), None)
                # Prune vote/proposal records below the committed height. Every
                # BFT handler only signs for height == len(blocks)+1, so these
                # records can never be requested again; keeping them made
                # bft.json (rewritten + fsynced several times per block) grow
                # without bound. The latest committed height is kept.
                for section in ('votes', 'proposals'):
                    recs = st.get(section)
                    if isinstance(recs, dict):
                        st[section] = {k: v for k, v in recs.items()
                                       if not (k.split(':', 1)[0].isdigit() and int(k.split(':', 1)[0]) < block['height'])}
                save(self.path/'bft.json',st)
                self.bft_state = st
            return self.status()

    def sync(self, data: dict) -> dict:
        """Accept only verified, append-only chain extension with identical trusted genesis."""
        with self.guard:
            if set(data) != {"genesis_hash", "chain"}:
                raise Reject("invalid sync request")
            incoming = data["chain"]
            if not isinstance(incoming, dict) or data["genesis_hash"] != self.chain["genesis"]["hash"]:
                raise Reject("wrong trusted genesis")
            if incoming.get("genesis") != self.chain["genesis"]:
                raise Reject("genesis mismatch")
            old_blocks = self.chain["blocks"]
            incoming_blocks = incoming.get("blocks")
            if not isinstance(incoming_blocks, list) or len(incoming_blocks) < len(old_blocks):
                raise Reject("rollback forbidden")
            if incoming_blocks[:len(old_blocks)] != old_blocks:
                raise Reject("committed history divergence")
            if len(canonical(incoming)) > MAX_CHAIN_SYNC:
                raise Reject("sync payload too large")
            verify_chain(incoming)
            if len(incoming_blocks) != len(old_blocks):
                adopted = copy.deepcopy(incoming)
                self._store.import_chain(adopted)
                from .chain_store import export_chain_json
                fingerprint = export_chain_json(self.path, adopted)
                self._store._meta_set("chain_json_sha3", fingerprint)
                self.chain = adopted
            return self.status()

    def public_summary(self) -> dict:
        """Atomic snapshot of chain identity + state without unbounded history."""
        with self.guard:
            c=self.chain
            result={'genesis':c['genesis'],'origin':c['origin'],
                    'total_supply':c['total_supply'],'height':len(c['blocks']),
                    'latest_hash':c['blocks'][-1]['hash'] if c['blocks'] else c['genesis']['hash'],
                    'state':c['state']}
            if len(canonical(result))>MAX_CHAIN_SYNC:
                raise Reject('summary too large for research protocol')
            # self.chain and its state are replaced, never mutated in place,
            # so the snapshot is stable without an O(state) deepcopy (perf 2026-11-17).
            return dict(result)

    def public_blocks(self, start:int, limit:int) -> dict:
        """Serve up to eight archived blocks per response; never unbounded JSON."""
        if type(start) is not int or type(limit) is not int or not 0<=start<=10000000 or not 1<=limit<=8:
            raise Reject('invalid historical range')
        with self.guard:
            if start>len(self.chain['blocks']):raise Reject('start beyond chain height')
            out={'from':start,'blocks':copy.deepcopy(self.chain['blocks'][start:start+limit])}
            if len(canonical(out))>MAX_CHAIN_SYNC:raise Reject('historical page exceeds bounded response')
            return out

    def public_chain(self) -> dict:
        with self.guard:
            data = copy.deepcopy(self.chain)
            if len(canonical(data)) > MAX_CHAIN_SYNC:
                raise Reject("chain exceeds prototype sync cap")
            return data


def serve(path: Path, port: int, trusted_genesis_hash: str, *, transport_home: Path | None = None,
          consensus_mode: str = 'single-round', bind_host: str = '127.0.0.1') -> None:
    if not 1024 <= port <= 65535:
        raise ValueError("invalid port")
    # Security hardening (2026-11-17, Task F): per-node security event log,
    # validator key policy (encryption at rest + 0600 permissions) enforced
    # before the key is loaded, and per-IP rate/connection/payload guards.
    _security_log.configure(path / "security-events.jsonl")
    _enforce_key_policy(path, exposed=(bind_host != '127.0.0.1'))
    guard = _net_guard.from_env()
    node = Node(path, trusted_genesis_hash=trusted_genesis_hash, consensus_mode=consensus_mode)

    class Handler(BaseHTTPRequestHandler):
        # HTTP/1.1 + explicit Content-Length on every response enables the
        # client-side keep-alive pool above (perf 2026-11-17, TPS opt). The
        # 8s socket timeout still reaps idle pooled connections.
        protocol_version = "HTTP/1.1"
        def setup(self):
            super().setup()
            self.connection.settimeout(guard.idle_timeout_sec)
            try:
                self.connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            except OSError:
                pass

        def log_message(self, fmt, *args):
            print(f"[{port}] {fmt % args}", file=sys.stderr)

        def respond(self, code: int, content: dict) -> None:
            raw = canonical(content)
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self):
            try:
                guard.check_request(self.client_address[0], self.path)
            except Reject as exc:
                self.respond(429, {"error": str(exc)})
                return
            if self.path == "/status":
                self.respond(200, node.status())
            elif self.path == "/chain":
                try:
                    self.respond(200, node.public_chain())
                except (Reject, ValueError) as exc:
                    self.respond(400, {"error": str(exc)})
            elif self.path == "/chain/summary":
                try:
                    self.respond(200, node.public_summary())
                except (Reject, ValueError) as exc:
                    self.respond(400, {"error": str(exc)})
            elif re.fullmatch(r"/chain/blocks/[0-9]{1,8}/[1-8]", self.path):
                try:
                    _,_,_,start,count=self.path.split('/')
                    self.respond(200,node.public_blocks(int(start),int(count)))
                except (Reject, ValueError) as exc:
                    self.respond(400, {"error": str(exc)})
            else:
                self.respond(404, {"error": "not found"})

        def do_POST(self):
            if self.path not in ("/vote", "/commit", "/sync", "/bft/propose", "/bft/prevote", "/bft/precommit", "/bft/timeout"):
                self.respond(404, {"error": "not found"})
                return
            try:
                guard.check_request(self.client_address[0], self.path)
            except Reject as exc:
                self.respond(429, {"error": str(exc)})
                return
            try:
                size = int(self.headers.get("Content-Length", "-1"))
                max_size = MAX_CHAIN_SYNC if self.path == "/sync" else MAX_REQUEST
                if not 0 < size <= max_size:
                    raise Reject("request size invalid")
                raw_body = self.rfile.read(size)
                guard.check_payload(raw_body)
                data = _loads_strict(raw_body)
                if self.path in ("/vote", "/bft/propose", "/bft/prevote", "/bft/precommit"):
                    # Cheap admission checks run before any signature
                    # verification inside the proposal handlers (Task F #1).
                    _admission.guard_proposal(node.chain, data)
                result = {"/vote": node.vote, "/commit": node.accept_block,
                          "/sync": node.sync, "/bft/propose": node.bft_propose,
                          "/bft/prevote": node.bft_prevote,
                          "/bft/precommit": node.bft_precommit,
                          "/bft/timeout": node.bft_timeout}[self.path](data)
                self.respond(200, result)
            except (Reject, KeyError, TypeError, ValueError, json.JSONDecodeError, TimeoutError,
                    socket.timeout, OverflowError) as exc:
                if "signature" in str(exc):
                    _security_log.record("sig_verify_failure", path=self.path)
                self.respond(409, {"error": str(exc)[:200]})

    class BoundedLoopbackHTTPServer(ThreadingHTTPServer):
        daemon_threads = True
        request_queue_size = 32
        def __init__(self, *a, **kw):
            self._slots = threading.BoundedSemaphore(24)
            super().__init__(*a, **kw)

        def process_request(self, request, client_address):
            if not guard.acquire_conn(client_address[0]):
                self.shutdown_request(request)
                return
            if not self._slots.acquire(blocking=False):
                guard.release_conn(client_address[0])
                self.shutdown_request(request)
                return
            try:
                super().process_request(request, client_address)
            except Exception:
                self._slots.release()
                guard.release_conn(client_address[0])
                raise

        def process_request_thread(self, request, client_address):
            try:
                super().process_request_thread(request, client_address)
            finally:
                self._slots.release()
                guard.release_conn(client_address[0])

    if bind_host != '127.0.0.1':
        from ipaddress import IPv4Address
        try: ip = IPv4Address(bind_host)
        except ValueError as exc: raise ValueError('bind host must be IPv4') from exc
        if (transport_home is None or consensus_mode != 'bft-lab' or
                ip.is_unspecified or ip.is_multicast or ip.is_link_local or not (
                    ip.is_loopback or ip in __import__('ipaddress').ip_network('10.0.0.0/8') or
                    ip in __import__('ipaddress').ip_network('172.16.0.0/12') or
                    ip in __import__('ipaddress').ip_network('192.168.0.0/16'))):
            raise ValueError('nondefault bind requires private peer IP, mTLS and BFT-lab')
    http = BoundedLoopbackHTTPServer((bind_host, port), Handler)
    if transport_home is not None:
        ctx = server_context(transport_home, path.name)
        http.socket = ctx.wrap_socket(http.socket, server_side=True)
    protocol = 'https' if transport_home is not None else 'http'
    print(f"FORTRESS validator node on {protocol}://{bind_host}:{port} | {node.status()}", flush=True)
    try:
        http.serve_forever()
    finally:
        http.server_close()


def _ports(base_port: int, count: int) -> list[int]:
    if base_port < 1024 or base_port + count - 1 > 65535:
        raise ValueError("invalid base port")
    return list(range(base_port, base_port + count))



def _paged_verified_chain(port: int) -> dict:
    """2026-11-18 paged-read fix: full GET /chain is refused once the chain
    exceeds the node's MAX_CHAIN_SYNC (8 MB). Rebuild the chain from the bounded
    /chain/summary + /chain/blocks/{start}/{n} pages with a fresh verified
    history cache (genesis re-derivation, full block replay, head/state check).
    The returned blocks/state are shared read-only by the cache snapshot; the
    callers below only read them (and re-run verify_chain on top)."""
    from .verified_history import VerifiedHistoryCache
    return VerifiedHistoryCache().synchronize(port, request)

def finalize(home: Path, tx: dict | list[dict], ports: list[int]) -> dict:
    """Collect validator votes concurrently, then atomically persist and broadcast.

    `tx` may be a signed transaction or a signed block batch (up to 100).
    Signatures are validated at every node; responses are processed in port order.
    """
    config = load(home / "network.json")
    if len(ports) != config["validator_count"]:
        raise ValueError("ports must cover all configured validators")
    chain = _paged_verified_chain(ports[0])
    if chain["genesis"]["hash"] != config["genesis_hash"] or not verify_chain(chain):
        raise Reject("untrusted chain from proposer")
    if (home / "pending.json").exists():
        raise Reject("pending commit exists; use 'resume' before next send")
    txs = [tx] if isinstance(tx, dict) else tx
    if not isinstance(txs, list) or not txs:
        raise Reject("batch must contain 1..100 signed transactions")
    p, _ = proposal(chain, txs)
    proposer = load_signer(home / "wallets" / "faucet.json")
    if proposer["address"] != chain["origin"]["initial_address"]:
        raise Reject("local coordinator key does not match trusted genesis")
    vote_request = authorized_proposal(config["genesis_hash"], p, proposer)
    votes = []
    seen = set()
    members = {(v["algorithm"], v["public_key"]) for v in chain["genesis"]["validator_set"]}
    errors = []
    # Independent validator HTTP requests run concurrently, without weakening
    # authenticated signatures or certificate quorum requirements.
    pool = _shared_pool()
    pending_votes = [pool.submit(request, port, "/vote", vote_request)
                     for port in ports]
    for port, future in zip(ports, pending_votes):
        try:
            vote = future.result()
            key = (vote.get("algorithm"), vote.get("public_key"))
            if key not in members or key in seen:
                raise Reject("unexpected or duplicated validator response")
            if not verify(key[0], key[1], DOMAIN_VOTE + p["hash"].encode("ascii"), vote["signature"]):
                raise Reject("invalid validator signature from node")
            seen.add(key)
            votes.append(vote)
        except (ConnectionError, Reject, ValueError, KeyError, TimeoutError) as exc:
            errors.append(f"node {port}: {exc}")
    weights = consensus_weights(chain)
    if weights is not None:
        from .delegated_staking import weighted_quorum
        total = sum(weights.get(member, 0) for member in members)
        got = sum(weights.get((v["algorithm"], v["public_key"]), 0) for v in votes)
        if got < weighted_quorum(total):
            raise Reject(f"only {got}/{weighted_quorum(total)} weighted validator votes "
                         f"(of total weight {total}); " + "; ".join(errors)[:300])
    elif len(votes) < min_quorum(len(members)):
        raise Reject(f"only {len(votes)}/{min_quorum(len(members))} validator votes; " + "; ".join(errors)[:300])
    block = {**p, "certificate": votes}
    # Validate locally before publishing, and persist for crash recovery.
    expected = copy.deepcopy(chain)
    commit(expected, block)
    save(home / "pending.json", {"genesis_hash": config["genesis_hash"], "block": block}, secret=True)
    return resume(home, ports)


def resume(home: Path, ports: list[int]) -> dict:
    pending = load(home / "pending.json")
    config = load(home / "network.json")
    if pending["genesis_hash"] != config["genesis_hash"]:
        raise Reject("pending genesis mismatch")
    good = []
    errors = []
    pool = _shared_pool()
    pending_commits = [pool.submit(request, port, "/commit", pending) for port in ports]
    for port, future in zip(ports, pending_commits):
        try:
            result = future.result()
            if result["latest_hash"] == pending["block"]["hash"]:
                good.append(port)
            else:
                errors.append(f"node {port}: unexpected commit hash")
        except (ConnectionError, Reject, ValueError, KeyError) as exc:
            errors.append(f"node {port}: {exc}")
    if len(good) >= min_quorum(config["validator_count"]):
        (home / "pending.json").unlink()
    return {"height": pending["block"]["height"], "hash": pending["block"]["hash"],
            "vote_count": len(pending["block"]["certificate"]), "nodes_committed": good,
            "quorum_committed": len(good) >= min_quorum(config["validator_count"]),
            "pending_recovery": (home / "pending.json").exists(), "errors": errors}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="FORTRESS multi-process validator lab. Local-only; no mainnet.")
    ap.add_argument("--home", default=".fortress-network")
    sub = ap.add_subparsers(dest="action", required=True)
    p = sub.add_parser("init")
    p.add_argument("--algorithm", default=None, choices=[DEMO, PQC, SLH],
                   help="default: ML-DSA-65 when a PQ engine is available (fail closed otherwise); ed25519-demo is an explicit dev opt-in only")
    p.add_argument("--nodes", type=int, choices=[4, 7], default=4)
    p.add_argument('--genesis-supply',type=int,default=1_000_000,
                   help='Disposable devnet-only initial supply; legacy default 1m, FYX profile 500m')
    p.add_argument('--native-symbol',choices=['FYX'],default=None,
                   help='Opt-in FYX genesis metadata, only with --genesis-supply 500000000')
    p.add_argument("--base-port", type=int, default=DEFAULT_BASE_PORT)
    p.add_argument("--secure-transport", action="store_true", help="mutual TLS 1.3 devnet (opt-in)")
    p.add_argument('--peer-host', action='append', default=[],
                   help='one private/loopback IPv4 per node (requires mTLS and bft-lab)')
    p.add_argument("--consensus", choices=["single-round", "bft-lab"], default="single-round")
    p.add_argument("--encrypt-keys", action="store_true", help="prompt to encrypt all initial signing keys (interactive)")
    p = sub.add_parser("serve")
    p.add_argument("--node", type=int, required=True)
    p.add_argument("--port", type=int)
    p = sub.add_parser("wallet")
    p.add_argument("name")
    p = sub.add_parser("send")
    p.add_argument("--from-wallet", dest="who", required=True)
    p.add_argument("--to", required=True)
    p.add_argument("--amount", type=int, required=True)
    p.add_argument("--cosigner", action="append", default=[])
    p.add_argument("--base-port", type=int, default=DEFAULT_BASE_PORT)
    p.add_argument("--round", type=int, default=0, help="BFT lab round; use bft-timeouts to move to later rounds")
    p = sub.add_parser("bridge-proof")
    p.add_argument("--height", type=int, required=True)
    p.add_argument("--index", type=int, required=True)
    p.add_argument("--destination", required=True)
    p = sub.add_parser("bridge-verify")
    p.add_argument("--file", required=True)
    p = sub.add_parser("faucet")
    p.add_argument("--to", required=True, help="Recipient fort1... or local wallet name")
    p.add_argument("--amount", type=int, default=100, help="Maximum 1000 native units; one claim per address")
    p.add_argument("--base-port", type=int, default=DEFAULT_BASE_PORT)
    p = sub.add_parser("stake")
    p.add_argument("--from-wallet", dest="who", required=True)
    p.add_argument("--amount", type=int, required=True)
    p.add_argument("--base-port", type=int, default=DEFAULT_BASE_PORT)
    p = sub.add_parser("unstake")
    p.add_argument("--from-wallet", dest="who", required=True)
    p.add_argument("--amount", type=int, required=True)
    p.add_argument("--base-port", type=int, default=DEFAULT_BASE_PORT)
    p = sub.add_parser("withdraw-stake")
    p.add_argument("--from-wallet", dest="who", required=True)
    p.add_argument("--base-port", type=int, default=DEFAULT_BASE_PORT)
    p = sub.add_parser("amm-create-pool")
    p.add_argument("--from-wallet", dest="who", required=True)
    p.add_argument("--asset-a", required=True)
    p.add_argument("--asset-b", required=True)
    p.add_argument("--base-port", type=int, default=DEFAULT_BASE_PORT)
    p = sub.add_parser("amm-add-liquidity")
    p.add_argument("--from-wallet", dest="who", required=True)
    p.add_argument("--pool-id", required=True)
    p.add_argument("--amount-a", type=int, required=True)
    p.add_argument("--amount-b", type=int, required=True)
    p.add_argument("--min-shares", type=int, default=0)
    p.add_argument("--evm-address")
    p.add_argument("--base-port", type=int, default=DEFAULT_BASE_PORT)
    p = sub.add_parser("amm-remove-liquidity")
    p.add_argument("--from-wallet", dest="who", required=True)
    p.add_argument("--pool-id", required=True)
    p.add_argument("--shares", type=int, required=True)
    p.add_argument("--min-a", type=int, default=0)
    p.add_argument("--min-b", type=int, default=0)
    p.add_argument("--evm-address")
    p.add_argument("--base-port", type=int, default=DEFAULT_BASE_PORT)
    p = sub.add_parser("amm-swap")
    p.add_argument("--from-wallet", dest="who", required=True)
    p.add_argument("--pool-id", required=True)
    p.add_argument("--asset-in", required=True)
    p.add_argument("--amount-in", type=int, required=True)
    p.add_argument("--min-out", type=int, default=0)
    p.add_argument("--evm-address")
    p.add_argument("--max-height", type=int)
    p.add_argument("--base-port", type=int, default=DEFAULT_BASE_PORT)
    for action in ('delegate','undelegate'):
        p=sub.add_parser(action)
        p.add_argument('--from-wallet',dest='who',required=True)
        p.add_argument('--validator-id',required=True)
        p.add_argument('--amount',type=int,required=True)
        p.add_argument('--base-port',type=int,default=DEFAULT_BASE_PORT)
    for action in ('withdraw-delegated','claim-rewards','distribute-rewards'):
        p=sub.add_parser(action)
        p.add_argument('--from-wallet',dest='who',required=True)
        p.add_argument('--base-port',type=int,default=DEFAULT_BASE_PORT)
    p=sub.add_parser('slash-evidence')
    p.add_argument('--from-wallet',dest='who',required=True)
    p.add_argument('--file',required=True,help='JSON genuine double-vote evidence; research only')
    p.add_argument('--base-port',type=int,default=DEFAULT_BASE_PORT)
    p = sub.add_parser("batch")
    p.add_argument("--file", required=True, help="JSON array of {from,to,amount} transfer rows")
    p.add_argument("--base-port", type=int, default=DEFAULT_BASE_PORT)
    p = sub.add_parser("forte")
    p.add_argument("mode", choices=["check", "deploy"])
    p.add_argument("file")
    p.add_argument("--owner", default="faucet")
    p.add_argument("--cosigner", action="append", default=[])
    p.add_argument("--base-port", type=int, default=DEFAULT_BASE_PORT)
    p = sub.add_parser("contract")
    p.add_argument("mode", choices=["check", "deploy", "call", "info", "query"])
    p.add_argument("file_or_address")
    p.add_argument("--from-wallet", dest="who", default="faucet")
    p.add_argument("--method")
    p.add_argument("--args", default="{}")
    p.add_argument("--gas-limit", type=int, default=MAX_GAS)
    p.add_argument("--cosigner", action="append", default=[])
    p.add_argument("--base-port", type=int, default=DEFAULT_BASE_PORT)
    p = sub.add_parser("agent-grant")
    p.add_argument("--owner", required=True)
    p.add_argument("--agent", required=True)
    p.add_argument("--limit", type=int, required=True)
    p.add_argument("--total-limit", type=int, required=True)
    p.add_argument("--expires-height", type=int, required=True)
    p.add_argument("--contract-call", action="append", default=[], metavar="ADDRESS:METHOD")
    p.add_argument("--max-calls", type=int)
    p.add_argument("--max-call-gas", type=int)
    p.add_argument("--allow", action="append", default=[])
    p.add_argument("--cosigner", action="append", default=[])
    p.add_argument("--base-port", type=int, default=DEFAULT_BASE_PORT)
    p = sub.add_parser("agent-call")
    p.add_argument("--owner", required=True)
    p.add_argument("--agent", required=True)
    p.add_argument("--contract", required=True)
    p.add_argument("--method", required=True)
    p.add_argument("--args", default="{}")
    p.add_argument("--gas-limit", type=int, default=MAX_GAS)
    p.add_argument("--cosigner", action="append", default=[])
    p.add_argument("--base-port", type=int, default=DEFAULT_BASE_PORT)
    p = sub.add_parser("agent-send")
    p.add_argument("--owner", required=True)
    p.add_argument("--agent", required=True)
    p.add_argument("--to", required=True)
    p.add_argument("--amount", type=int, required=True)
    p.add_argument("--cosigner", action="append", default=[])
    p.add_argument("--base-port", type=int, default=DEFAULT_BASE_PORT)
    p = sub.add_parser("agent-revoke")
    p.add_argument("--owner", required=True)
    p.add_argument("--cosigner", action="append", default=[])
    p.add_argument("--base-port", type=int, default=DEFAULT_BASE_PORT)
    p = sub.add_parser("resume")
    p.add_argument("--base-port", type=int, default=DEFAULT_BASE_PORT)
    p = sub.add_parser("bft-timeouts")
    p.add_argument("--round", type=int, required=True)
    p.add_argument("--base-port", type=int, default=DEFAULT_BASE_PORT)
    p = sub.add_parser("sync")
    p.add_argument("--from-port", type=int, required=True)
    p.add_argument("--to-port", type=int, required=True)
    p = sub.add_parser("status")
    p.add_argument("--base-port", type=int, default=DEFAULT_BASE_PORT)
    p = sub.add_parser("explorer")
    p.add_argument('--enable-devnet-services',action='store_true',
                   help='EXPLICIT opt-in: signed local web transactions, loopback only')
    p.add_argument('--enable-faucet',action='store_true',
                   help='EXPLICIT opt-in: devnet FYX faucet with durable local quotas')
    p.add_argument("--port", type=int, default=8765)
    p.add_argument("--base-port", type=int, default=DEFAULT_BASE_PORT)
    args = ap.parse_args(argv)
    home = Path(args.home)
    try:
        if args.action != "init" and (home / "network.json").exists():
            _cfg = load(home / "network.json")
            configure_transport(home if _cfg.get("transport") == "mtls" else None)
            configure_peers(_cfg)
        if args.action == "init":
            passphrase = None
            if args.encrypt_keys:
                import getpass
                passphrase = getpass.getpass('Initial signing key password (12+ bytes): ')
                repeated = getpass.getpass('Repeat password: ')
                if passphrase != repeated:
                    raise ValueError('passwords do not match')
            init(home, args.algorithm, args.nodes, secure_transport=args.secure_transport,
                 consensus=args.consensus, key_passphrase=passphrase, base_port=args.base_port,
                 genesis_supply=args.genesis_supply, native_symbol=args.native_symbol,
                 peer_hosts=args.peer_host or None)
        elif args.action == "serve":
            config = load(home / "network.json")
            if not 0 <= args.node < config["validator_count"]:
                raise ValueError("invalid node index")
            serve(home / f"node{args.node}", args.port or config["base_port"] + args.node,
                  config["genesis_hash"], transport_home=home if config.get("transport") == "mtls" else None,
                  consensus_mode=config.get("consensus", "single-round"),
                  bind_host=(config.get('peer_hosts') or ['127.0.0.1'] * config['validator_count'])[args.node])
        elif args.action == "explorer":
            config = load(home / "network.json")
            serve_explorer(home / "node0", args.port, network_base_port=args.base_port,
                           network_count=config["validator_count"],
                           transport_home=home if config.get('transport') == 'mtls' else None,
                           consensus_mode=config.get('consensus', 'single-round'),
                           allow_devnet_writes=args.enable_devnet_services,
                           allow_faucet=args.enable_faucet)
        elif args.action in ("bridge-proof", "bridge-verify"):
            from .bridge_receipt_lab import proof_for, verify_receipt
            cfg = load(home / 'network.json')
            chain = load(home / 'node0' / 'chain.json')
            if chain['genesis']['hash'] != cfg['genesis_hash'] or not verify_chain(chain):
                raise Reject('untrusted source chain')
            if args.action == 'bridge-proof':
                receipt = proof_for(chain,args.height,args.index,destination=args.destination)
                print(json.dumps(receipt,ensure_ascii=False,indent=2))
            else:
                path = Path(args.file)
                if path.stat().st_size > 150000:
                    raise Reject('receipt file too large')
                receipt=load(path)
                receipt_id=verify_receipt(chain,receipt)
                print(json.dumps({'receipt_id':receipt_id,'verified_local_source':True,
                    'cross_chain_mint':False, 'replay_check':'local only; no durable destination chain'},indent=2))
        elif args.action == "wallet":
            config = load(home / "network.json")
            if not args.name.isidentifier() or len(args.name) > 40:
                raise ValueError("wallet name invalid")
            path = home / "wallets" / (args.name + ".json")
            if path.exists():
                raise ValueError("wallet exists")
            w = new_wallet(config["algorithm"])
            if config.get('encrypted_keys'):
                from .vault import lock
                import getpass
                w = lock(w, getpass.getpass('Wallet encryption password (12+ bytes): '))
            save(path, w, secret=True)
            print(json.dumps({"address": w["address"], "algorithm": w["algorithm"]}))
        elif args.action == "contract" and args.mode == "check":
            program = compile_contract(Path(args.file_or_address).read_text(encoding="utf-8"))
            print(json.dumps(program, indent=2))
        elif args.action == "forte" and args.mode == "check":
            print(json.dumps(compile_forte(Path(args.file).read_text(encoding="utf-8")), indent=2))
        elif args.action in ("send", "batch", "resume", "status", "bft-timeouts", "forte", "contract", "agent-grant", "agent-send", "agent-call", "agent-revoke", "faucet", "stake", "unstake", "withdraw-stake", "delegate", "undelegate", "withdraw-delegated", "claim-rewards", "distribute-rewards", "slash-evidence", "amm-create-pool", "amm-add-liquidity", "amm-remove-liquidity", "amm-swap"):
            config = load(home / "network.json")
            ports = _ports(args.base_port, config["validator_count"])
            if args.action == "status":
                info = {}
                for port in ports:
                    try:
                        info[port] = request(port, "/status")
                    except ConnectionError as exc:
                        info[port] = str(exc)
                print(json.dumps(info, ensure_ascii=False, indent=2))
            elif args.action == "bft-timeouts":
                chain = _paged_verified_chain(ports[0])
                votes = gather_timeouts(chain, ports, args.round, home)
                print(json.dumps({'height':len(chain['blocks'])+1, 'round': args.round,
                                  'timeout_certificate':votes},indent=2))
            elif args.action == "resume":
                print(json.dumps(resume(home, ports), indent=2))
            elif args.action == "contract" and args.mode == "query":
                if not args.method: raise Reject("--method is required")
                chain = _paged_verified_chain(ports[0])
                if not verify_chain(chain) or chain["genesis"]["hash"] != config["genesis_hash"]:
                    raise Reject("untrusted chain")
                instance = chain["state"]["contracts"].get(args.file_or_address)
                if instance is None: raise Reject("contract not found")
                if not args.who.isidentifier() or len(args.who) > 40:
                    raise Reject("invalid view caller wallet")
                caller = load_signer(home / "wallets" / (args.who + ".json"))["address"]
                result_state, gas, value, events = execute_contract_result(
                    instance["program"], instance["storage"], args.method,
                    json.loads(args.args), caller=caller, owner=instance["owner"],
                    block_height=len(chain["blocks"]), gas_limit=args.gas_limit, readonly=True)
                print(json.dumps({"return_value": value, "gas_estimate": gas,
                                  "storage_unchanged": result_state == instance["storage"],
                                  "events": events}, indent=2))
            elif args.action == "contract" and args.mode == "info":
                chain = _paged_verified_chain(ports[0])
                if not verify_chain(chain) or chain["genesis"]["hash"] != config["genesis_hash"]:
                    raise Reject("untrusted chain")
                info = chain["state"]["contracts"].get(args.file_or_address)
                if info is None: raise Reject("contract not found")
                print(json.dumps(info, indent=2))
            elif args.action == "batch":
                from .parallel import execution_plan
                with Path(args.file).open("rb") as handle:
                    raw = handle.read(200_001)
                if len(raw) > 200_000:
                    raise Reject("batch manifest too large")
                rows = json.loads(raw)
                if not isinstance(rows, list) or not 1 <= len(rows) <= 100:
                    raise Reject("batch manifest requires 1..100 rows")
                chain = _paged_verified_chain(ports[0])
                if not verify_chain(chain) or chain["genesis"]["hash"] != config["genesis_hash"]:
                    raise Reject("untrusted chain")
                nonce_by_sender = dict(chain["state"]["nonces"])
                prepared = []
                for row in rows:
                    if not isinstance(row, dict) or set(row) != {"from", "to", "amount"}:
                        raise Reject("manifest rows must contain from/to/amount")
                    name = row["from"]
                    if not isinstance(name, str) or not name.isidentifier() or len(name) > 40:
                        raise Reject("invalid source wallet")
                    signer = load_signer(home / "wallets" / (name + ".json"))
                    recipient_name = row["to"]
                    if not isinstance(recipient_name, str):
                        raise Reject("invalid batch recipient")
                    target = home / "wallets" / (recipient_name + ".json") if recipient_name.isidentifier() and len(recipient_name) <= 40 else None
                    recipient = load(target)["address"] if target is not None and target.exists() else recipient_name
                    sender = signer["address"]
                    nonce = nonce_by_sender.get(sender, 0) + 1
                    nonce_by_sender[sender] = nonce
                    prepared.append((signer, recipient, row["amount"], nonce))
                # PQC signatures invoke OpenSSL; bounded concurrent signing can
                # reduce interactive batch latency while preserving row order.
                def sign_one(item):
                    signer, recipient, amount, nonce = item
                    if chain["genesis"].get("tx_format") == "slim-v2":
                        # TX-SLIM v2: carry the key only while the sender
                        # is unregistered (idempotent re-carriage is
                        # accepted, so later same-batch rows are safe).
                        return create_signed_tx_v2(
                            signer, recipient, amount, nonce,
                            include_public_key=signer["address"] not in chain["state"].get("keys", {}))
                    return create_signed_tx(signer, recipient, amount, nonce)
                if len(prepared) > 1:
                    with ThreadPoolExecutor(max_workers=min(4, len(prepared))) as signing_pool:
                        txs = list(signing_pool.map(sign_one, prepared))
                else:
                    txs = [sign_one(prepared[0])]
                plan = execution_plan(txs)
                result = finalize_bft(home, txs, ports) if config.get("consensus") == "bft-lab" else finalize(home, txs, ports)
                print(json.dumps({**result, "batch_transactions": len(txs),
                    "parallel_plan": {"waves": plan["wave_count"],
                                      "peak_parallel": plan["peak_parallel"],
                                      "cross_shard_transfers": plan["cross_shard_transfers"]}},
                    ensure_ascii=False, indent=2))
            else:
                def wallet(name: str) -> dict:
                    if not name.isidentifier() or len(name) > 40:
                        raise ValueError("wallet name invalid")
                    return load_signer(home / "wallets" / (name + ".json"))
                def resolved(name: str) -> str:
                    if name.isidentifier() and len(name) <= 40:
                        f = home / "wallets" / (name + ".json")
                        if f.exists():
                            return load(f)["address"]
                    return name
                chain = _paged_verified_chain(ports[0])
                if not verify_chain(chain) or chain["genesis"]["hash"] != config["genesis_hash"]:
                    raise Reject("untrusted chain")
                cosigner_names = getattr(args, 'cosigner', [])
                cosigners = [wallet(n) for n in cosigner_names] if cosigner_names else None
                policy = None
                if args.action == "faucet":
                    # Operator-only, no public API; check confirmed chain history,
                    # not a volatile counter. This is one claim per native address.
                    if chain['genesis'].get('native_symbol') != 'FYX':
                        raise Reject('FYX faucet requires FYX opt-in devnet')
                    signer = wallet('faucet')
                    sender = signer['address']
                    if sender != chain['origin']['initial_address']:
                        raise Reject('faucet signer does not own genesis allocation')
                    recipient = resolved(args.to)
                    if type(args.amount) is not int or not 1 <= args.amount <= 1000:
                        raise Reject('faucet amount must be 1..1000 native FYX units')
                    if recipient == sender:
                        raise Reject('faucet cannot pay itself')
                    from .core import Reject as ConsensusReject
                    from .crypto import address as derive_addr
                    import re
                    if not isinstance(recipient,str) or not re.fullmatch(r'fort1[0-9a-f]{40}',recipient):
                        raise ConsensusReject('invalid faucet recipient')
                    for b in chain['blocks']:
                        if any(t.get('kind') == 'transfer' and t.get('sender') == sender and
                               t.get('recipient') == recipient for t in b['transactions']):
                            raise Reject('recipient has already claimed from this faucet')
                    amount, kind = args.amount, 'transfer'
                elif args.action in ('delegate','undelegate','withdraw-delegated','claim-rewards','distribute-rewards','slash-evidence'):
                    if 'registry' not in chain['state']:
                        raise Reject('v1.3 delegate operations require new FYX genesis')
                    signer=wallet(args.who)
                    sender=recipient=signer['address']
                    amount=getattr(args,'amount',0)
                    if args.action in ('delegate','undelegate'):
                        policy={'validator_id':args.validator_id}
                    elif args.action=='slash-evidence':
                        path=Path(args.file)
                        if path.stat().st_size>40000: raise Reject('evidence file oversized')
                        policy={'evidence':json.loads(path.read_text(encoding='utf-8'))}
                    kind={'delegate':'delegate','undelegate':'undelegate',
                          'withdraw-delegated':'withdraw_delegated',
                          'claim-rewards':'claim_staking_rewards',
                          'distribute-rewards':'distribute_staking_rewards',
                          'slash-evidence':'slash_equivocation'}[args.action]
                elif args.action in ('stake','unstake','withdraw-stake'):
                    if chain['genesis'].get('native_symbol') != 'FYX':
                        raise Reject('staking CLI requires FYX opt-in devnet')
                    signer = wallet(args.who)
                    sender = recipient = signer['address']
                    amount = 0 if args.action == 'withdraw-stake' else args.amount
                    kind = {'stake':'stake','unstake':'unstake',
                            'withdraw-stake':'withdraw_stake'}[args.action]
                elif args.action in ('amm-create-pool','amm-add-liquidity','amm-remove-liquidity','amm-swap'):
                    signer = wallet(args.who)
                    sender = recipient = signer['address']
                    if args.action == 'amm-create-pool':
                        amount, kind = 0, 'amm_create_pool'
                        policy = {'asset_a': args.asset_a, 'asset_b': args.asset_b}
                    elif args.action == 'amm-add-liquidity':
                        amount, kind = args.amount_a, 'amm_add_liquidity'
                        policy = {'pool_id': args.pool_id, 'amount_b': args.amount_b,
                                  'min_shares': args.min_shares}
                    elif args.action == 'amm-remove-liquidity':
                        amount, kind = args.shares, 'amm_remove_liquidity'
                        policy = {'pool_id': args.pool_id, 'min_a': args.min_a,
                                  'min_b': args.min_b}
                    else:
                        amount, kind = args.amount_in, 'amm_swap'
                        policy = {'pool_id': args.pool_id, 'asset_in': args.asset_in,
                                  'min_out': args.min_out}
                        if args.max_height is not None:
                            policy['max_height'] = args.max_height
                    if getattr(args, 'evm_address', None):
                        policy['evm_address'] = args.evm_address
                elif args.action == "send":
                    signer = wallet(args.who)
                    sender = signer["address"]
                    recipient = resolved(args.to)
                    amount, kind = args.amount, "transfer"
                elif args.action == "forte":
                    signer = wallet(args.owner)
                    sender = recipient = signer["address"]
                    policy = compile_forte(Path(args.file).read_text(encoding="utf-8"))["policy"]
                    amount, kind = 0, "set_policy"
                elif args.action == "contract":
                    signer = wallet(args.who)
                    sender = signer["address"]
                    if args.mode == "deploy":
                        recipient = sender
                        policy = {"program": compile_contract(Path(args.file_or_address).read_text(encoding="utf-8"))}
                        amount, kind = 0, "deploy_contract"
                    elif args.mode == "call":
                        if not args.method: raise Reject("--method is required")
                        recipient = args.file_or_address
                        policy = {"function": args.method, "args": json.loads(args.args),
                                  "gas_limit": args.gas_limit}
                        amount, kind = 0, "call_contract"
                    else:
                        raise Reject("unsupported contract action")
                elif args.action == "agent-grant":
                    signer = wallet(args.owner)
                    bot = wallet(args.agent)
                    sender = recipient = signer["address"]
                    policy = {"algorithm": bot["algorithm"], "public_key": bot["public_key"],
                              "max_transfer": args.limit, "max_total": args.total_limit,
                              "expires_height": args.expires_height,
                              "allow_recipients": [resolved(n) for n in args.allow]}
                    if args.contract_call or args.max_calls is not None or args.max_call_gas is not None:
                        scopes = {}
                        for spec in args.contract_call:
                            pair = spec.rsplit(':', 1)
                            if len(pair) != 2:
                                raise Reject('--contract-call expects ADDRESS:METHOD')
                            scopes.setdefault(resolved(pair[0]), []).append(pair[1])
                        policy.update(allowed_calls=[{'contract': contract, 'methods': methods} for contract, methods in scopes.items()],
                                      max_calls=args.max_calls, max_call_gas=args.max_call_gas)
                    amount, kind = 0, "grant_agent"
                elif args.action == "agent-revoke":
                    signer = wallet(args.owner)
                    sender = recipient = signer["address"]
                    amount, kind = 0, "revoke_agent"
                elif args.action == "agent-call":
                    signer = wallet(args.agent)
                    sender = wallet(args.owner)["address"]
                    recipient = resolved(args.contract)
                    policy = {"function": args.method, "args": json.loads(args.args), "gas_limit": args.gas_limit}
                    amount, kind = 0, "agent_call_contract"
                elif args.action == "agent-send":
                    signer = wallet(args.agent)
                    sender = wallet(args.owner)["address"]
                    recipient = resolved(args.to)
                    amount, kind = args.amount, "agent_transfer"
                nonce = chain["state"]["nonces"].get(sender, 0) + 1
                if chain["genesis"].get("tx_format") == "slim-v2":
                    # TX-SLIM v2: agent kinds never carry a key (their key
                    # resolves from state["agents"]); other kinds carry
                    # only while the sender is unregistered.
                    tx = create_signed_tx_v2(
                        signer, recipient, amount, nonce, kind=kind, policy=policy,
                        owner_address=sender, guardian_wallets=cosigners,
                        include_public_key=kind not in ("agent_transfer", "agent_call_contract")
                        and sender not in chain["state"].get("keys", {}))
                else:
                    tx = create_signed_tx(signer, recipient, amount, nonce, kind=kind, policy=policy,
                                          owner_address=sender, guardian_wallets=cosigners)
                finalized = finalize_bft(home, tx, ports, round=getattr(args,"round",0)) if config.get("consensus") == "bft-lab" else finalize(home, tx, ports)
                if args.action == "contract" and args.mode == "deploy":
                    finalized["contract_address"] = derived_address(sender, nonce)
                    finalized["code_hash"] = policy["program"]["code_hash"]
                print(json.dumps(finalized, indent=2))
        elif args.action == "sync":
            data = request(args.from_port, "/chain")
            destination = request(args.to_port, "/status")
            if data["genesis"]["hash"] != destination["genesis_hash"]:
                raise Reject("different trusted genesis")
            print(json.dumps(request(args.to_port, "/sync", {"genesis_hash": destination["genesis_hash"],
                                                               "chain": data}), indent=2))
    except (ValueError, Reject, OSError, KeyError, RuntimeError, ConnectionError) as exc:
        print("ERROR:", str(exc), file=sys.stderr)
        return 1
    return 0


# This helper is intentionally defined after main for import use. Called only
# through imported network module/CLI dispatch, not when run as __main__.
class _VoteAccumulator:
    """Incremental quorum accumulation for coordinator-side vote gathers.

    Each arriving vote is structurally checked, membership/duplicate
    checked and signature-verified exactly once, mirroring the per-record
    checks in bft.certificate, and the committee weights/quorum are
    resolved once up front.  A vote that fails any check is discarded
    (remembered as last_error) instead of poisoning the batch -- the
    previous re-verify-the-whole-prefix approach both repeated every
    signature check on each arrival and let one invalid vote block quorum
    forever.  The assembled certificate is still verified in full by
    every validator (precommit handler and commit()), so this changes
    only how the coordinator assembles it, never what counts as valid.
    (perf 2026-11-17, vote-stage optimization)
    """

    def __init__(self, validators, genesis_hash, height, round, phase, block_hash, *, weights):
        from .delegated_staking import weighted_quorum
        self._members = {(v['algorithm'], v['public_key']) for v in validators}
        if len(self._members) != len(validators) or len(self._members) not in (4, 7):
            raise Reject('duplicate or invalid BFT committee')
        self._data = bft_msg(genesis_hash, height, round, phase, block_hash)
        self._weights = weights
        if weights is not None:
            total = sum(weights.get(member, 0) for member in self._members)
            if total <= 0:
                raise Reject('non-positive total voting weight')
            self._quorum = weighted_quorum(total)
        else:
            self._quorum = min_quorum(len(self._members))
        self.votes: list = []
        self._seen: set = set()
        self._tally = 0
        self.last_error: Exception | None = None

    def add(self, record) -> bool:
        """Count one vote; return True once quorum is reached."""
        try:
            if type(record) is not dict or set(record) != {'algorithm', 'public_key', 'signature'}:
                raise Reject('malformed BFT vote')
            member = (record['algorithm'], record['public_key'])
            if member not in self._members or member in self._seen:
                raise Reject('duplicate or unauthorized BFT vote')
            if not verify(member[0], member[1], self._data, record['signature']):
                raise Reject('invalid BFT signature')
        except Reject as exc:
            self.last_error = exc
            return False
        self._seen.add(member)
        self.votes.append(record)
        self._tally += self._weights.get(member, 0) if self._weights is not None else 1
        return self._tally >= self._quorum


def gather_timeouts(chain: dict, ports: list[int], round: int, home: Path) -> list[dict]:
    signed = {'genesis_hash': chain['genesis']['hash'],
              'height': len(chain['blocks']) + 1, 'round': round}
    owner = load_signer(home/'wallets'/'faucet.json')
    if owner['address'] != chain['origin']['initial_address']:
        raise Reject('bad timeout authorization')
    request_body = {**signed, 'request_auth':{
        'algorithm':owner['algorithm'], 'public_key':owner['public_key'],
        'signature': sign(owner['algorithm'],owner['private_key'],
                          b'FORTRESS/BFT-TIMEOUT-TRIGGER/V1\0' + canonical(signed))}}
    pool = _shared_pool()
    futures = [pool.submit(request,p,'/bft/timeout',request_body) for p in ports]
    # Early quorum (v1.4 item 4b): return as soon as a valid timeout
    # certificate exists instead of waiting for stragglers/dead nodes.
    acc = _VoteAccumulator(chain['genesis']['validator_set'], request_body['genesis_hash'],
                           request_body['height'], round, 'timeout', '0'*64,
                           weights=consensus_weights(chain))
    for future in as_completed(futures):
        try:
            record = future.result()
        except (Reject, ConnectionError, ValueError):
            continue
        if acc.add(record):
            return acc.votes
    raise Reject(f'timeout quorum not reached: {acc.last_error}')


_BFT_COORDINATOR_HISTORY_CACHE = None

class _RoundFailure(Reject):
    """A BFT round failed at the leader/vote stage; a later round may succeed.

    Raised ONLY before pending.json is written, so escalating to the next
    round can never duplicate a commit broadcast.  Deterministic failures
    (bad transactions, local validation) raise plain Reject instead and are
    never retried by the round-escalation loop.
    """


def _finalize_bft_attempt(home: Path, txs: list, ports: list[int], *, round: int,
                          timings: dict | None, config: dict,
                          prepared: tuple | None = None, publish: bool = True,
                          valid_proof: dict | None = None) -> tuple[dict | None, dict]:
    """One two-phase BFT round attempt.  Returns (receipt|None, checked_chain).

    With publish=False the block is locally validated and journalled to
    pending.json but not broadcast; the caller must publish it via resume()
    (finalize_bft_batch overlaps that broadcast with the next proposal).
    `prepared` may carry (chain, proposal) computed in advance on a locally
    validated chain, skipping the peer re-sync and proposal execution.
    """
    from .bft import leader_index
    from .verified_history import VerifiedHistoryCache
    global _BFT_COORDINATOR_HISTORY_CACHE
    if _BFT_COORDINATOR_HISTORY_CACHE is None:
        _BFT_COORDINATOR_HISTORY_CACHE = VerifiedHistoryCache()
    phase_start = perf_counter()
    def record_phase(name):
        nonlocal phase_start
        now = perf_counter()
        if timings is not None:
            timings[name] = now - phase_start
        phase_start = now

    if prepared is not None:
        chain, p = prepared
        record_phase("verified_peer_sync")
    else:
        chain = None
        errors = []
        # Fetch the four /chain/summary snapshots concurrently (I/O only); every
        # snapshot is still verified sequentially below exactly as before
        # (perf 2026-11-17).
        def _summary(port):
            try:
                return request(port, '/chain/summary')
            except Exception as exc:  # re-raised inside synchronize for that port
                return exc
        prefetched = dict(zip(ports, _shared_pool().map(_summary, ports)))
        def _fetch_for(port_):
            def fetch(port, path):
                if port == port_ and path == '/chain/summary' and port in prefetched:
                    value = prefetched.pop(port)
                    if isinstance(value, Exception):
                        raise value
                    return value
                return request(port, path)
            return fetch
        for active_port in ports:
            try:
                # Full replay on first sync; afterwards verify only appended blocks
                # and final state. Pages cap each HTTP/JSON response at 8 blocks.
                candidate = _BFT_COORDINATOR_HISTORY_CACHE.synchronize(active_port, _fetch_for(active_port))
                if candidate['genesis']['hash'] != config['genesis_hash']:
                    raise Reject('untrusted proposal chain')
                if chain is None or len(candidate['blocks']) > len(chain['blocks']):
                    chain = candidate
                elif len(candidate['blocks']) == len(chain['blocks']) and \
                        candidate['blocks'] != chain['blocks']:
                    raise Reject('conflicting certified BFT chain at same height')
            except (ConnectionError, Reject, ValueError, KeyError) as exc:
                errors.append(f'{active_port}: {exc}')
        if chain is None:
            raise Reject('no trusted validator chain available: ' + '; '.join(errors)[:240])
        record_phase("verified_peer_sync")
        p, _ = proposal(chain, txs)
    round = int(round)
    if round < 0 or round > 1000:
        raise Reject('invalid BFT round')
    leader = leader_index(p['height'],round,len(chain['genesis']['validator_set']))
    try:
        timeout_cert = gather_timeouts(chain, ports, round-1, home) if round > 0 else []
    except Reject as exc:
        raise _RoundFailure(f'round {round}: timeout certificate unavailable: {exc}') from exc
    signed = {'genesis_hash':config['genesis_hash'],'proposal':p,
              'round':round,'timeouts':timeout_cert}
    if valid_proof is not None:
        signed['valid_proof'] = valid_proof
    coordinator = load_signer(home/'wallets'/'faucet.json')
    if coordinator['address'] != chain['origin']['initial_address']:
        raise Reject('coordinator genesis identity mismatch')
    envelope = {**signed, 'request_auth':{
        'algorithm': coordinator['algorithm'], 'public_key': coordinator['public_key'],
        'signature': sign(coordinator['algorithm'], coordinator['private_key'],
                          b'FORTRESS/BFT-LEADER-REQUEST/V1\0' + canonical(signed))}}
    record_phase("proposal_and_auth")
    try:
        vote_request = request(ports[leader], '/bft/propose', envelope)
    except (ConnectionError, Reject, ValueError, TimeoutError) as exc:
        raise _RoundFailure(f'round {round}: elected leader unavailable: {exc}') from exc
    if type(vote_request) is not dict or not set(signed) | {'proposer_auth'} <= set(vote_request) or \
            not set(vote_request) <= set(signed) | {'proposer_auth', 'leader_prevote'} or \
            {k:vote_request[k] for k in signed} != signed:
        raise _RoundFailure(f'round {round}: unexpected BFT leader proposal reply')
    # The leader may bundle its own prevote (see Node.bft_propose).  It is
    # stripped from the envelope before the envelope is fanned out, and is
    # only used as a gather seed after passing the same checks as any
    # gathered vote; otherwise the leader is asked over RPC as before.
    leader_prevote = vote_request.pop('leader_prevote', None)
    def gather(path: str, body: dict, phase: str, *, seed=(), skip=frozenset()) -> list[dict]:
        # Early quorum (v1.4 item 4b): stop waiting as soon as a valid
        # certificate exists; stragglers finish in the background and their
        # idempotent votes for this same block remain harmless.  Votes are
        # accumulated incrementally (_VoteAccumulator): each signature is
        # verified once on arrival instead of re-verifying the whole
        # prefix after every vote (vote-stage optimization 2026-11-17).
        acc = _VoteAccumulator(chain['genesis']['validator_set'], config['genesis_hash'],
                               p['height'], round, phase, p['hash'],
                               weights=consensus_weights(chain))
        for record in seed:
            if acc.add(record):
                return acc.votes
        pool = _shared_pool()
        data = canonical(body)  # encode once for the whole fan-out
        futures = [pool.submit(_request_encoded, port, path, data) for port in ports if port not in skip]
        for f in as_completed(futures):
            try: record = f.result()
            except (Reject, ConnectionError, ValueError, TimeoutError): continue
            if acc.add(record):
                return acc.votes
        raise _RoundFailure(f'round {round}: {phase} quorum not reached: {acc.last_error}')
    prevote_seed, prevote_skip = (), frozenset()
    if leader_prevote is not None:
        probe = _VoteAccumulator(chain['genesis']['validator_set'], config['genesis_hash'],
                                 p['height'], round, 'prevote', p['hash'],
                                 weights=consensus_weights(chain))
        probe.add(leader_prevote)
        if probe.votes:
            prevote_seed, prevote_skip = (leader_prevote,), frozenset({ports[leader]})
    prevotes = gather('/bft/prevote',vote_request,'prevote', seed=prevote_seed, skip=prevote_skip)
    # Light precommit form: validators already executed and hash-bound
    # the candidate at the prevote stage, so the ~full proposal body is
    # not re-sent (it is the largest message in the protocol under
    # ML-DSA-65).  If the light gather cannot reach quorum, retry once
    # with the original full-proposal form before abandoning the round;
    # precommit votes are sign-once idempotent, so the retry can never
    # double-count a validator that answered the light form.
    precommit_request = {'genesis_hash': config['genesis_hash'], 'height': p['height'],
                         'round': round, 'block_hash': p['hash'], 'prevotes': prevotes}
    try:
        precommits = gather('/bft/precommit',precommit_request,'precommit')
    except _RoundFailure:
        full_request = {'genesis_hash': config['genesis_hash'], 'proposal': p,
                        'round': round, 'prevotes': prevotes}
        precommits = gather('/bft/precommit',full_request,'precommit')
    record_phase("leader_and_votes")
    block = {**p,'certificate':{'mode':'bft-v1','round':round,
                                 'prevotes':prevotes,'precommits':precommits}}
    # commit replaces state and appends a new block. The historical prefix is
    # read-only here, so a separate list suffices for local validation.
    # .copy(): works for a list and for the dashboard's bounded TailBlocks view
    # (light_chain, 2026-11-18 diet); same shallow-copy semantics as list().
    checked = {**chain, "blocks": chain["blocks"].copy()}
    commit(checked,block)
    record_phase("local_block_validation")
    save(home/'pending.json', {'genesis_hash':config['genesis_hash'],'block':block},secret=True)
    record_phase("pending_journal_write")
    if not publish:
        return None, checked
    receipt = resume(home, ports)
    record_phase("peer_validation_and_commit")
    return {**receipt, 'bft_round': round, 'consensus': 'two-phase BFT lab'}, checked


def finalize_bft(home: Path, tx: dict | list[dict], ports: list[int], *, round: int = 0,
                 timings: dict | None = None, max_rounds: int | None = None,
                 valid_proof: dict | None = None) -> dict:
    """Two-phase signed commit in fixed 4/7-validator local devnet.

    Round escalation (v1.4 item 4a): if the elected leader stalls or a vote
    quorum cannot be reached in the current round, the coordinator collects a
    timeout certificate and retries with the next round's leader, up to
    `max_rounds` escalations (default: validator count).  Validators locked
    on a conflicting value stay locked unless the new proposal carries a
    valid-round proof (see Node._check_lock); a timeout certificate alone
    never unlocks.  Deterministic failures (invalid transactions, local
    validation) are NOT retried.

    Still a lab protocol: coordinator centralization, no HSM, no byzantine
    networking evaluation.  Not a production BFT deployment.
    """
    config = load(home/'network.json')
    if config.get('consensus') != 'bft-lab':
        raise Reject('this devnet is not in BFT-lab mode')
    if len(ports) != config['validator_count'] or (home/'pending.json').exists():
        raise Reject('port count mismatch or pending commit; resume first')
    txs = [tx] if isinstance(tx, dict) else tx
    start = int(round)
    if start < 0 or start > 1000:
        raise Reject('invalid BFT round')
    budget = config['validator_count'] if max_rounds is None else int(max_rounds)
    attempts = 0
    current = start
    while True:
        try:
            receipt, _checked = _finalize_bft_attempt(
                home, txs, ports, round=current, timings=timings, config=config,
                valid_proof=valid_proof)
            receipt['round_attempts'] = attempts + 1
            return receipt
        except _RoundFailure:
            attempts += 1
            if attempts > budget or current >= 1000:
                raise
            current += 1


def finalize_bft_batch(home: Path, batches: list, ports: list[int], *,
                       timings: dict | None = None) -> list[dict]:
    """Finalize back-to-back batches with a pipelined coordinator (item 4b).

    While block H's commit broadcast (resume) runs on the shared pool, the
    coordinator already executes the proposal for block H+1 on its locally
    validated chain.  Safety is unchanged: H+1's parent is the locally
    commit()-validated H, H+1 votes are gathered only after resume()
    confirms a quorum committed H, and every block still requires the full
    two-phase certificate and journal-before-broadcast ordering.  A batch
    whose pipelined attempt fails falls back to finalize_bft (full peer
    re-sync with round escalation).  Returns one receipt per batch.
    """
    config = load(home/'network.json')
    if config.get('consensus') != 'bft-lab':
        raise Reject('this devnet is not in BFT-lab mode')
    if len(ports) != config['validator_count'] or (home/'pending.json').exists():
        raise Reject('port count mismatch or pending commit; resume first')
    receipts: list[dict] = []
    prepared = None
    pending = None  # (future, checked_chain) awaiting quorum confirmation
    for tx in batches:
        txs = [tx] if isinstance(tx, dict) else tx
        if pending is not None:
            future, checked_chain = pending
            receipt = future.result()
            receipts.append(receipt)
            if not receipt['quorum_committed']:
                raise Reject('pipelined commit lost quorum; batch aborted, use resume')
            prepared = (checked_chain, proposal(checked_chain, txs)[0])
            pending = None
        try:
            _none, checked = _finalize_bft_attempt(
                home, txs, ports, round=0, timings=timings, config=config,
                prepared=prepared, publish=False)
        except _RoundFailure:
            receipt = finalize_bft(home, txs, ports, timings=timings)
            receipts.append(receipt)
            prepared = None
            continue
        prepared = None
        pending = (_shared_pool().submit(resume, home, ports), checked)
    if pending is not None:
        future, _checked_chain = pending
        receipts.append(future.result())
    return receipts

if __name__ == "__main__":
    raise SystemExit(main())
