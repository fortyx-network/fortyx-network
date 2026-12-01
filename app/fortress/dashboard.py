"""Read-only localhost FORTRESS dashboard with validated chain snapshots.

Never exposes wallets/keys, binds to loopback only, no transaction mutation.
Not an independently audited blockchain explorer or a public RPC.
"""
from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import RLock
from urllib.parse import parse_qs, unquote, urlsplit
from urllib.request import urlopen
from typing import Any
import json
import re
import sqlite3
import time

from .commitments import inclusion_proof, verify_inclusion
from .core import verify_chain
from .crypto import canonical, digest, PQC, SLH, address as derive_wallet_address
from .interop import SUPPORT_PLAN
from .parallel import execution_plan
from .sharding import partition, partition_roots
from .storage import load
from .verified_history import VerifiedHistoryCache
from . import __version__

ADDR = re.compile(r"fort1[0-9a-f]{40}\Z")
HASH = re.compile(r"[0-9a-f]{64}\Z")
MAX_RESPONSE = 2_000_000
RESOURCES = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/assets/dashboard.css": ("dashboard.css", "text/css; charset=utf-8"),
    "/assets/dashboard.js": ("dashboard.js", "text/javascript; charset=utf-8"),
    "/assets/i18n.js": ("i18n.js", "text/javascript; charset=utf-8"),
    "/assets/fortyx.css": ("fortyx.css", "text/css; charset=utf-8"),
    "/assets/fortyx.js": ("fortyx.js", "text/javascript; charset=utf-8"),
    "/assets/fyx_wallet_v13.js": ("fyx_wallet_v13.js", "text/javascript; charset=utf-8"),
    "/assets/wallet_connect.js": ("wallet_connect.js", "text/javascript; charset=utf-8"),
    "/assets/wallet_connect_wc.js": ("wallet_connect_wc.js", "text/javascript; charset=utf-8"),
    "/assets/fortyx-coin.webp": ("fortyx-coin.webp", "image/webp"),
    "/assets/fortyx-wordmark.svg": ("fortyx-wordmark.svg", "image/svg+xml"),
    "/favicon.svg": ("favicon.svg", "image/svg+xml"),
}
CSP = "default-src 'none'; connect-src 'self' wss://*.walletconnect.com https://*.walletconnect.com; script-src 'self'; style-src 'self'; img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"


class DashboardError(Exception):
    def __init__(self, message: str, status: int = 400):
        super().__init__(message)
        self.status = status


def tx_id(tx: dict) -> str:
    return digest(tx)


class ChainCache:
    """Keep a verified snapshot per (node, file stat); no unverified fallback.

    Sources are node DIRECTORIES, not just chain.json files: a running
    node persists its chain in the incremental KV store
    (``chain.kv.sqlite3``) and only refreshes the chain.json export at
    startup, so reading chain.json alone serves the genesis snapshot of
    a live home (finding F2, docs/STAKING_AUDIT_20261118.md). Each
    directory is loaded through :func:`fortress.chain_store.load_chain_dir`,
    which makes the KV store authoritative unless chain.json was modified
    externally (operator surgery wins, via the store's recorded
    fingerprint) and falls back to chain.json for legacy homes.

    The verify-only discipline is unchanged: a loaded dict -- from either
    format -- is never trusted as-is. It must pass the same
    VerifiedHistoryCache as a chain.json snapshot always did (full
    genesis-to-tip replay on first read; afterwards only newly appended
    blocks are certified via core.commit, and the reported final state
    must equal the verified transition). The KV loader's own checks
    (block linkage, reconstructed state == tip state root) are extra
    integrity gates, never a substitute for replay verification.
    """
    #: Files whose stats form the per-source cache marker. The WAL file
    #: is included because a live node's appends land there first; the
    #: -shm file is excluded (it changes on reads as well as writes).
    _SOURCE_FILES = ("chain.kv.sqlite3", "chain.kv.sqlite3-wal", "chain.json")

    def __init__(self, home: Path, count: int = 0, expected_genesis: str | None = None):
        self.home = Path(home)
        self.count = count
        self.expected_genesis = expected_genesis
        self.guard = RLock()
        self._cache: dict[str, tuple[tuple, dict]] = {}
        self._history: dict[str, VerifiedHistoryCache] = {}
        self.verifications = 0

    def _sources(self):
        if self.count:
            for i in range(self.count):
                yield i, self.home / f"node{i}"
        else:
            yield 0, self.home

    @classmethod
    def _marker(cls, directory: Path) -> tuple:
        # stat signature is for the *read-only UI cache*, not consensus.
        parts = []
        for name in cls._SOURCE_FILES:
            try:
                stat = (directory / name).stat()
                parts.append((stat.st_ino, stat.st_size, stat.st_mtime_ns))
            except OSError:
                parts.append((-1, -1, -1))
        return tuple(parts)

    @staticmethod
    def _load_source(directory: Path) -> dict:
        from .chain_store import load_chain_dir
        try:
            return load_chain_dir(directory)
        except sqlite3.Error as exc:
            # A corrupt/locked KV store must fail closed like any other
            # unreadable snapshot, not escape read()'s error accounting.
            raise ValueError(f"chain store unreadable: {exc}") from exc

    def read(self) -> tuple[dict, int, list[str]]:
        errors = []
        candidates: list[tuple[dict, int]] = []
        with self.guard:
            for index, directory in self._sources():
                try:
                    marker = self._marker(directory)
                    key = str(directory)
                    cached = self._cache.get(key)
                    if cached and cached[0] == marker:
                        chain = cached[1]
                    else:
                        chain = self._load_source(directory)
                        # Full replay on first read, then only certify newly
                        # appended blocks; rollback/fork or tampering fails closed.
                        if self.expected_genesis and chain['genesis']['hash'] != self.expected_genesis:
                            raise ValueError("genesis hash mismatch")
                        checker = self._history.setdefault(key, VerifiedHistoryCache())
                        checker.verify(chain)
                        self._cache[key] = (marker, chain)
                        self.verifications += 1
                    candidates.append((chain, index))
                except (OSError, ValueError, TypeError, KeyError, RecursionError) as exc:
                    errors.append(f"node{index}: {type(exc).__name__}: {str(exc)[:80]}")
            if not candidates:
                raise DashboardError("検証できる台帳がありません。ノードを起動するか台帳を確認してください。", 503)
            # Prefer the most widely replicated verified head, then the highest
            # height among ties. A single fast/minority disk must not override
            # three matching local peers in the operator display.
            counts = Counter((len(c["blocks"]), (c["blocks"][-1]["hash"] if c["blocks"] else c["genesis"]["hash"]))
                             for c, _ in candidates)
            winner = max(counts, key=lambda head: (counts[head], head[0]))
            if len(counts) > 1:
                errors.append("Local validator snapshots disagree on block height/hash; showing most replicated verified head")
            best = next((c, i) for c, i in candidates
                        if (len(c["blocks"]), c["blocks"][-1]["hash"] if c["blocks"] else c["genesis"]["hash"]) == winner)
            return best[0], best[1], errors


def _brief_tx(tx: dict, height: int, pos: int) -> dict:
    return {"hash": tx_id(tx), "height": height, "index": pos,
            "kind": tx.get("kind", "unknown"), "sender": tx.get("sender"),
            "recipient": tx.get("recipient"), "amount": tx.get("amount"), "fee": tx.get("fee")}


def _brief_block(block: dict) -> dict:
    cert = block.get("certificate", [])
    if isinstance(cert, dict):
        sig_count = len(cert.get("precommits", []))
        cert_mode = cert.get("mode", "unknown")
    else:
        sig_count = len(cert)
        cert_mode = "signed-quorum"
    return {"height": block["height"], "hash": block["hash"],
            "parent_hash": block["parent_hash"], "tx_root": block["tx_root"],
            "state_root": block["state_root"], "transactions": len(block["transactions"]),
            "signatures": sig_count, "certificate_mode": cert_mode}


P2P_MODES = ("off", "highspeed", "privacy")
P2P_TOR_STATES = ("unavailable", "bootstrapping", "ready", "down")
P2P_COUNTER_FIELDS = ("peers_connected", "peers_discovered", "bootnodes_configured",
                      "tx_announced", "tx_received", "block_announced", "block_received",
                      "dropped_invalid", "dropped_replay")
P2P_STATUS_MAX_BYTES = 65_536


def _p2p_default_status() -> dict:
    return {"enabled": False, "mode": "off", "fail_closed": False, "transports": [],
            "peers_connected": None, "peers_discovered": None,
            "bootnodes_configured": None, "tx_announced": None, "tx_received": None,
            "block_announced": None, "block_received": None,
            "dropped_invalid": None, "dropped_replay": None,
            "last_propagation_ms": None, "tor_state": None,
            "updated_at": None, "source": "none"}


def _p2p_clean_status(raw: Any) -> dict | None:
    """Validate a node-written P2P status payload; None rejects the whole file.

    Only known fields survive, with strict types (a bool is not an int here).
    The status file is written by the local node but is treated as untrusted
    input: any violation discards the file rather than serving a partially
    valid status that the UI would render as fact.
    """
    if not isinstance(raw, dict):
        return None
    status = _p2p_default_status()
    for key in ("enabled", "fail_closed"):
        if key in raw:
            if type(raw[key]) is not bool:
                return None
            status[key] = raw[key]
    if "mode" in raw:
        if raw["mode"] not in P2P_MODES:
            return None
        status["mode"] = raw["mode"]
    if "transports" in raw:
        transports = raw["transports"]
        if not isinstance(transports, list) or len(transports) > 8:
            return None
        if any(not isinstance(t, str) or not 1 <= len(t) <= 32 for t in transports):
            return None
        status["transports"] = list(transports)
    for field in P2P_COUNTER_FIELDS:
        if field in raw:
            value = raw[field]
            if value is not None and (type(value) is not int or value < 0):
                return None
            status[field] = value
    if "last_propagation_ms" in raw:
        value = raw["last_propagation_ms"]
        if value is not None:
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                return None
            if value < 0 or value != value or value in (float("inf"), float("-inf")):
                return None
            status["last_propagation_ms"] = value
    if "tor_state" in raw:
        if raw["tor_state"] is not None and raw["tor_state"] not in P2P_TOR_STATES:
            return None
        status["tor_state"] = raw["tor_state"]
    if "updated_at" in raw:
        value = raw["updated_at"]
        if value is not None and (not isinstance(value, str) or len(value) > 64):
            return None
        status["updated_at"] = value
    return status


def _bounded(query: dict, key: str, default: int, cap: int) -> int:
    value = query.get(key, [str(default)])
    if len(value) != 1 or not value[0].isdigit():
        raise DashboardError(f"invalid {key}")
    number = int(value[0])
    if not 1 <= number <= cap:
        raise DashboardError(f"{key} must be 1..{cap}")
    return number


class Dashboard:
    def __init__(self, home: Path, *, network_base_port: int | None = None,
                 network_count: int = 4, transport_home: Path | None = None,
                 consensus_mode: str = "single-round"):
        home = Path(home)
        self.base_port = network_base_port
        self.count = network_count if network_base_port is not None else 0
        self.transport_home = Path(transport_home) if transport_home is not None else None
        self.consensus_mode = consensus_mode
        # 'home' may be a node0 dir from older CLI, or single-chain home.
        root = home.parent if self.count and home.name.startswith("node") else home
        config_path = root / "network.json"
        expected = load(config_path).get("genesis_hash") if config_path.exists() else None
        # 2026-11-18 diet: KV-backed network homes use the bounded-memory
        # verified cache (one replay verifier + on-disk index); legacy
        # chain.json homes keep the original full ChainCache.
        from .dashboard_light import DiskBlocks, LightChainCache
        self._disk_blocks = DiskBlocks
        if LightChainCache.applicable(root, self.count):
            self.cache = LightChainCache(root, self.count, expected)
        else:
            self.cache = ChainCache(root, self.count, expected)

    def p2p_status(self) -> dict:
        """Public P2P plane status for the UI panel; never raises.

        Contract with the Rust node: fortress-node / fortress-p2p reports
        its public-plane (libp2p) state by ATOMICALLY replacing
        ``p2p_status.json`` in the dashboard home — write a temp file in
        the same directory, then rename it over the target — at its own
        cadence. The dashboard only ever reads the file. A missing,
        unreadable, oversized or schema-invalid file yields the honest
        default (source "none", counters null) so the panel renders
        "not enabled" instead of an error or invented numbers. When a
        valid file is served, source is forced to "node": the data came
        from the node, whatever the file itself claims.
        """
        path = self.cache.home / "p2p_status.json"
        try:
            with path.open("rb") as handle:
                raw = handle.read(P2P_STATUS_MAX_BYTES + 1)
            if len(raw) > P2P_STATUS_MAX_BYTES:
                return _p2p_default_status()
            cleaned = _p2p_clean_status(json.loads(raw))
        except (OSError, ValueError):
            return _p2p_default_status()
        if cleaned is None:
            return _p2p_default_status()
        cleaned["source"] = "node"
        return cleaned

    def peers(self) -> list[dict]:
        if not self.count:
            return []
        result = []
        from .transport import client_context
        for i in range(self.count):
            port = self.base_port + i
            try:
                scheme = "https" if self.transport_home else "http"
                ctx = client_context(self.transport_home) if self.transport_home else None
                with urlopen(f"{scheme}://127.0.0.1:{port}/status", timeout=0.35, context=ctx) as res:
                    raw = res.read(16_385)
                    if len(raw) > 16_384:
                        raise ValueError("oversized peer response")
                    payload = json.loads(raw)
                if not isinstance(payload, dict) or not isinstance(payload.get("height"), int) or not HASH.fullmatch(str(payload.get("latest_hash", ""))):
                    raise ValueError("malformed peer response")
                if self.cache.expected_genesis and payload.get("genesis_hash") != self.cache.expected_genesis:
                    raise ValueError("untrusted genesis")
                result.append({"index": i, "port": port, "online": True,
                               "height": payload["height"], "latest_hash": payload["latest_hash"],
                               "mode": payload.get("mode", "unknown")})
            except (OSError, ValueError, KeyError, TypeError, TimeoutError) as exc:
                result.append({"index": i, "port": port, "online": False, "error": type(exc).__name__})
        return result

    def overview(self, chain: dict, source: int, errors: list[str]) -> dict:
        blocks = chain["blocks"]
        latest = blocks[-1] if blocks else chain["genesis"]
        peers = self.peers()
        online = [n for n in peers if n['online']]
        heads = Counter((n["height"], n["latest_hash"]) for n in online)
        quorum = ((self.count * 2) // 3 + 1) if self.count else 1
        same_head = heads.most_common(1)[0][1] if heads else 0
        if not self.count:
            condition = "single"
        elif same_head >= quorum:
            condition = "quorum_observed"
        elif not online:
            condition = "offline"
        else:
            condition = "degraded"
        # A quorum of matching heads is a UI observation, not a BFT safety proof.
        return {'version': __version__, 'network': 'FORTYX LOCAL RESEARCH DEVNET',
                'network_name': 'FORTYX NETWORK', 'native_symbol': chain['genesis'].get('native_symbol'),
                'tx_format': chain['genesis'].get('tx_format'),
                'native_supply': chain['total_supply'], 'native_profile': 'FYX-500M-DEVNET' if chain['genesis'].get('native_symbol') == 'FYX' else 'LEGACY',
                'chain_id': chain['genesis']['chain_id'],
                "genesis_hash": chain["genesis"]["hash"], "height": len(blocks),
                "latest_hash": latest["hash"], "state_root": latest["state_root"],
                "latest_transactions": len(latest.get("transactions", [])),
                "total_transactions": (blocks.total_transactions() if isinstance(blocks, self._disk_blocks)
                                       else sum(len(b["transactions"]) for b in blocks)),
                "signature_algorithm": chain["genesis"]["validator_set"][0]["algorithm"],
                "post_quantum_signature": chain["genesis"]["validator_set"][0]["algorithm"] in (PQC, SLH),
                "validators": len(chain["genesis"]["validator_set"]), "total_supply": chain["total_supply"],
                "fee_pool": chain["state"]["fee_pool"], "contracts": len(chain["state"]["contracts"]),
                "accounts": len(chain["state"]["balances"]),
                "parallel": execution_plan(blocks[-1]["transactions"]) if blocks else execution_plan([]),
                "activity": (blocks.activity(18) if isinstance(blocks, self._disk_blocks) else
                             [{"height": b["height"], "count": len(b["transactions"])} for b in blocks[-18:]]),
                "nodes": peers, "online_nodes": len(online), "quorum_threshold": quorum,
                "matching_head_nodes": same_head, "network_condition": condition,
                "source_node": source, "snapshot_verified": True, "snapshot_warnings": errors,
                "consensus_mode": self.consensus_mode, "sampled_at": datetime.now(timezone.utc).isoformat(),
                "note": "Local verified snapshot, not proof of production BFT, WAN finality, or 10k TPS."}

    def api(self, path: str, query: dict) -> dict | list:
        if path == "/api/p2p/status":
            # Independent of the chain snapshot: the P2P panel must render
            # even when no ledger can be verified yet, and never 500s.
            return self.p2p_status()
        chain, source, errors = self.cache.read()
        blocks = chain["blocks"]
        if path == "/api/readiness":
            from .production_check import report
            return report()  # Intentionally NO-GO, never self-certifies.
        if path == "/api/compatibility":
            return {
                "project": "FORTYX NETWORK", "version": __version__, "mainnet_ready": False,
                "rust_vm": "Rust core stages 1-3 implemented: fortress-core ledger (25 tx kinds, 339-check Python differential, 0 failures) + fortress-node BFT/networking; mixed Python/Rust devnet finalized with identical state roots; FORTE engine parity fuzz-verified; Python remains the reference implementation; external audit NOT CONDUCTED",
                "evm": "BFT-confirmed separate EIP-1559 value-transfer subledger (chain ID 913702), private localhost RPC; revm-exec opt-in executes contract deploy/call with real per-opcode gas via RPC; contract txs are NOT yet included in BFT blocks; NO full EVM. Old 913701 wallet lab is still off-consensus",
                "solana_svm": "Off-consensus Ed25519-authenticated lamport-transfer and writable-account subset; NO SBF/CPI/consensus",
                "near_wasm": "Off-consensus Node/V8 import-free WASM i32 subset; NO NEAR host APIs/storage/gas/Promise runtime",
                "fn_dsa_1024": "future-only policy; signer and verifier NOT IMPLEMENTED",
                "zk_stark_private_transfer": "Winterfell STARK shielded pool implemented in devnet (deposit/spend/withdraw tx kinds, depth-20 tree, ~120-bit security estimate); same-owner 1-in/1-out only; production use NOT approved",
                "sharding": "unified execution engine (sharded receipt routing + parallel wave segments + serial barriers) is the DEFAULT proposal path with per-block sequential validation and deterministic fallback; all validators still hold all shards; NOT independent sharded finality",
                "signed_shard_receipts": "quorum-attestation verification + observed destination refund lock; NOT independent BFT finality",
                "forte": "Python VM; resource checks, multiple shared lexical borrows, exclusive conflicts and AI capability controls (not full Rust ownership)",
                "tps_10000_sustained_60s": "NOT ACHIEVED; sustained bench (10s, 40 tx/block, mTLS, 1.5-vCPU sandbox): Python Ed25519 ~388 TPS, full-Rust Ed25519 428 TPS, ML-DSA-65 Python 24 / full-Rust 96 TPS; 10k needs structural work and real multi-core hardware",
                "safety": "mainnet NO-GO; third-party security audit NOT CONDUCTED",
            }
        if path == "/api/auto":
            from .crypto_router import ML, FN, select_signature, compact_proof_plan
            from .parallel import configured_executor
            workers, backend = configured_executor()
            return {
                'feature': 'FORTE v5 signature and safe parallel policies',
                'available_post_quantum_signatures': [ML],
                'fn_dsa': 'NOT ACTIVE / NO VERIFIED SIGNER',
                'compact_proof_future_plan': compact_proof_plan(),
                'compact_proof_strict_now': compact_proof_plan(strict_compact=True)['current_status'],
                'signature_selection': {p: select_signature(p, (ML,)).algorithm
                                        for p in ('transfer','contract_call','compact_proof','ai_agent')},
                'local_execution_backend': backend,
                'canonical_serial_parity_modes': ['smart-verified', 'dual-verified'],
                'canonical_serial_parity_enabled': backend in ('smart-verified', 'dual-verified'),
                'parity_scope': 'opt-in local audit; separate serial replay, not TPS optimization',
                'local_workers': workers,
                'scope': 'development only; no global FN activation; no automatic cross-account key migration',
            }
        if path in ("/api/overview", "/api/status"):
            overview = self.overview(chain, source, errors)
            if path == "/api/status":
                return {**overview, "mode": "BFT development network" if self.count else "single prototype",
                        "post_quantum_signature_active": overview["post_quantum_signature"],
                        "post_quantum_system_audited": False,
                        "sharding": "logical commitments; not distributed sharding", "interop": "design only",
                        "zk": "demo PoK only; no private onchain ZK",
                        "forte_contract_vm": "FORTE v3 experimental",
                        "forte_v5_compact_proof": "declaration supported; FN-DSA-1024 future-only",
                        "forte_v4_policies": "FORTE v5 signatures compact_proof prefer fn_dsa_1024; (future only)",
                        "deployed_contracts": overview["contracts"]}
            return overview
        if path == "/api/nodes":
            return self.peers()
        if path == "/api/health":
            overview = self.overview(chain, source, errors)
            return {"dashboard": "up", "verified_snapshot": True,
                    "network_condition": overview["network_condition"],
                    "online_nodes": overview["online_nodes"], "quorum_threshold": overview["quorum_threshold"]}
        if path == "/api/blocks":
            limit = _bounded(query, "limit", 20, 100)
            page = _bounded(query, "page", 1, 1_000_000)
            latest_index = max(0, len(blocks) - (page - 1) * limit)
            start = max(0, latest_index - limit)
            if isinstance(blocks, self._disk_blocks):
                data = blocks.briefs_desc(start, latest_index)
            else:
                data = [_brief_block(b) for b in reversed(blocks[start:latest_index])]
            return {"total": len(blocks), "page": page, "limit": limit, "items": data}
        if path.startswith("/api/block/"):
            needle = path[len("/api/block/"):]
            if needle.isdigit():
                height = int(needle)
                if not 1 <= height <= len(blocks):
                    raise DashboardError("block not found", 404)
                block = blocks[height - 1]
            elif HASH.fullmatch(needle):
                if isinstance(blocks, self._disk_blocks):
                    found = blocks.height_of_hash(needle)
                    block = blocks[found - 1] if found else None
                else:
                    block = next((b for b in blocks if b["hash"] == needle), None)
                if block is None:
                    raise DashboardError("block not found", 404)
            else:
                raise DashboardError("invalid block identifier")
            return {**_brief_block(block), "tx_root": block["tx_root"],
                    "shard_roots": block.get("shard_roots", []),
                    "txs": [_brief_tx(tx, block["height"], i) for i, tx in enumerate(block["transactions"])]}
        if path == "/api/transactions":
            limit = _bounded(query, "limit", 25, 100)
            page = _bounded(query, "page", 1, 1_000_000)
            # Count without hashing every transaction, then visit only needed page.
            skip = (page - 1) * limit
            if isinstance(blocks, self._disk_blocks):
                return {"page": page, "limit": limit, "total": blocks.total_transactions(),
                        "items": blocks.txs_desc(skip, limit)}
            total = sum(len(b["transactions"]) for b in blocks)
            rows = []
            seen = 0
            for block in reversed(blocks):
                if seen + len(block["transactions"]) <= skip:
                    seen += len(block["transactions"])
                    continue
                for i in range(len(block["transactions"]) - 1, -1, -1):
                    if seen >= skip and len(rows) < limit:
                        rows.append(_brief_tx(block["transactions"][i], block["height"], i))
                    seen += 1
                    if len(rows) >= limit:
                        break
                if len(rows) >= limit:
                    break
            return {"page": page, "limit": limit, "total": total, "items": rows}
        if path.startswith("/api/tx/"):
            needle = path[len("/api/tx/"):]
            if not HASH.fullmatch(needle):
                raise DashboardError("invalid transaction hash")
            if isinstance(blocks, self._disk_blocks):
                found = blocks.tx_position(needle)
                scan = [blocks[found[0] - 1]] if found else []
            else:
                scan = reversed(blocks)
            for block in scan:
                for i, tx in enumerate(block["transactions"]):
                    if tx_id(tx) == needle:
                        proof = inclusion_proof(block["transactions"], i)
                        return {**_brief_tx(tx, block["height"], i), "proof": proof,
                                "proof_verified": verify_inclusion(tx, proof, block["tx_root"]),
                                "raw": tx, "block_hash": block["hash"]}
            raise DashboardError("transaction not found", 404)
        if path.startswith("/api/account/"):
            addr = path[len("/api/account/"):]
            if not ADDR.fullmatch(addr):
                raise DashboardError("invalid address")
            return {"address": addr, "balance": chain["state"]["balances"].get(addr, 0),
                    "key_registered": addr in chain["state"].get("keys", {}),
                    "nonce": chain["state"]["nonces"].get(addr, 0),
                    "partition": partition(addr),
                    "policy": chain["state"]["policies"].get(addr),
                    "agent": chain["state"]["agents"].get(addr),
                    "agent_spent": chain["state"].get("agent_spent", {}).get(addr, 0),
                    "locked_stake": chain["state"].get("stakes", {}).get(addr, 0),
                    "unbonding": chain["state"].get("unbonding", {}).get(addr, []),
                    "agent_calls_used": chain["state"].get("agents", {}).get(addr, {}).get("calls_used", 0)}
        if path.startswith('/api/wallet/history/'):
            addr=path[len('/api/wallet/history/'):]
            if not ADDR.fullmatch(addr):
                raise DashboardError('invalid FYX wallet address')
            if isinstance(blocks, self._disk_blocks):
                return {'address':addr, 'items':blocks.history(addr, 50),'limit':50,
                        'note':'verified confirmed history, newest first'}
            rows=[]
            for block in reversed(blocks):
                for index,tx in reversed(list(enumerate(block['transactions']))):
                    if tx.get('sender') == addr or tx.get('recipient') == addr:
                        rows.append(_brief_tx(tx, block['height'], index))
                        if len(rows)>=50:
                            break
                if len(rows)>=50:
                    break
            return {'address':addr, 'items':rows,'limit':50,
                    'note':'verified confirmed history, newest first'}
        if path == "/api/staking":
            escrows = chain["state"].get("stakes", {})
            queues = chain["state"].get("unbonding", {})
            from .delegated_staking import validator_id, delegated_total, delegation_unbonding_total
            registry=chain['state'].get('registry', {})
            recent=chain['state'].get('staking_distributions',[])
            gross_rewards=sum(chain['state'].get('staking_rewards',{}).values())
            return {'delegation_research':bool(registry), 'validator_registry':[
                        {'validator_id':v, 'algorithm':rec['algorithm'],
                         'active_delegation':sum(d.get(v,0) for d in chain['state'].get('delegations',{}).values())}
                        for v,rec in sorted(registry.items())],
                    'total_delegated':delegated_total(chain['state']),
                    'delegation_unbonding':delegation_unbonding_total(chain['state']),
                    'claimable_rewards':gross_rewards,
                    'fee_funded_distributions':recent[-12:],
                    'reward_source':'existing collected native FYX transaction fees only',
                    'apr_estimate':None,'apy_estimate':None,
                    'slashing':'signed double-vote evidence; research penalty only',
                    "mode": "devnet-escrow-only", "validator_delegation": bool(registry),
                    "rewards_enabled": False, "delegation_rewards_enabled": bool(registry), "unbonding_blocks": 12,
                    "total_staked": sum(escrows.values()),
                    "total_unbonding": sum(x["amount"] for v in queues.values() for x in v),
                    "positions": len([v for v in escrows.values() if v > 0]),
                    "height": len(blocks), "network": chain["genesis"].get("native_symbol") or "legacy"}
        if path.startswith("/api/staking/"):
            addr = path[len("/api/staking/"):]
            if not ADDR.fullmatch(addr):
                raise DashboardError("invalid address")
            entries = chain["state"].get("unbonding", {}).get(addr, [])
            return {'delegations':chain['state'].get('delegations',{}).get(addr,{}),
                    'delegation_unbonding':chain['state'].get('delegation_unbonding',{}).get(addr,[]),
                    'claimable_rewards':chain['state'].get('staking_rewards',{}).get(addr,0),
                    "address": addr, "locked": chain["state"].get("stakes", {}).get(addr, 0),
                    "unbonding": entries, "height": len(blocks),
                    "withdrawable": sum(x["amount"] for x in entries if x["unlock_height"] <= len(blocks) + 1),
                    "staking_rewards": False}
        if path == "/api/amm":
            from .amm import ASSETS, FEE_BPS, reserve
            pools = []
            for pid, pool in sorted(chain["state"].get("amm_pools", {}).items()):
                ra = reserve(chain["state"], pool, pool["asset_a"])
                rb = reserve(chain["state"], pool, pool["asset_b"])
                pools.append({"pool_id": pid, "asset_a": pool["asset_a"],
                              "asset_b": pool["asset_b"],
                              "reserve_a": ra, "reserve_b": rb,
                              "total_shares": pool["total_shares"],
                              "providers": len([s for s in pool["shares"].values() if s > 0]),
                              "price_a_in_b": (rb / ra) if ra else None,
                              "price_b_in_a": (ra / rb) if rb else None})
            return {"pools": pools, "pool_count": len(pools),
                    "assets": sorted(ASSETS), "fee_bps": FEE_BPS,
                    "height": len(blocks),
                    "note": "native constant-product AMM (x*y=k, 0.3% fee kept in pool); reserves are pool-account ledger balances; research devnet only"}
        if path == "/api/amm/quote":
            from .amm import find_pool, get_amount_in, get_amount_out, price_impact_bps, reserve
            from .core import Reject as _Reject
            def _q1(key):
                vals = query.get(key, [])
                if len(vals) != 1 or not vals[0]:
                    raise DashboardError(f"quote needs exactly one {key}")
                return vals[0]
            try:
                pool = find_pool(chain["state"], _q1("asset_a"), _q1("asset_b"))
                if pool is None:
                    raise DashboardError("no amm pool for that pair", 404)
                asset_in = _q1("asset_in")
                if asset_in not in (pool["asset_a"], pool["asset_b"]):
                    raise DashboardError("asset_in is not one of the pool assets")
                asset_out = pool["asset_b"] if asset_in == pool["asset_a"] else pool["asset_a"]
                reserve_in = reserve(chain["state"], pool, asset_in)
                reserve_out = reserve(chain["state"], pool, asset_out)
                mode = _q1("mode") if query.get("mode") else "exact_in"
                if mode == "exact_in":
                    amount_in = int(_q1("amount_in"))
                    amount_out = get_amount_out(amount_in, reserve_in, reserve_out)
                    impact = price_impact_bps(amount_in, reserve_in, reserve_out)
                elif mode == "exact_out":
                    amount_out = int(_q1("amount_out"))
                    amount_in = get_amount_in(amount_out, reserve_in, reserve_out)
                    impact = price_impact_bps(amount_in, reserve_in, reserve_out)
                else:
                    raise DashboardError("mode must be exact_in or exact_out")
            except _Reject as exc:
                raise DashboardError(str(exc))
            except ValueError:
                raise DashboardError("quote amounts must be integers")
            return {"pool_id": pool["id"], "asset_in": asset_in, "asset_out": asset_out,
                    "amount_in": amount_in, "amount_out": amount_out,
                    "reserve_in": reserve_in, "reserve_out": reserve_out,
                    "price_impact_bps": impact, "fee_bps": 30,
                    "height": len(blocks)}
        if path == "/api/agents":
            # Only public, confirmed policy metadata. Never expose private keys.
            head = len(blocks)
            result = []
            for owner, grant in sorted(chain["state"]["agents"].items()):
                used = grant.get("calls_used", 0)
                max_calls = grant.get("max_calls", 0)
                result.append({"owner": owner,
                               "agent_algorithm": grant["algorithm"],
                               "agent_address": derive_wallet_address(grant["algorithm"], grant["public_key"]),
                               "expires_height": grant["expires_height"],
                               "expired": head + 1 > grant["expires_height"],
                               "max_transfer": grant["max_transfer"],
                               "max_total": grant.get("max_total"),
                               "spent": chain["state"].get("agent_spent", {}).get(owner, 0),
                               "allowed_calls": grant.get("allowed_calls", []),
                               "max_calls": max_calls, "calls_used": used,
                               "remaining_calls": max(0, max_calls-used),
                               "max_call_gas": grant.get("max_call_gas", 0)})
            return {"items": result, "count": len(result), "height": head,
                    "note": "confirmed delegation state, read-only; no AI model runs on-chain"}
        if path == "/api/contracts":
            return [{"address": a, "name": obj["program"]["name"],
                     "owner": obj["owner"], "functions": len(obj["program"]["functions"]),
                     "code_hash": obj["program"]["code_hash"]}
                    for a, obj in sorted(chain["state"]["contracts"].items())]
        if path.startswith("/api/contract/"):
            addr = path[len("/api/contract/"):]
            if not ADDR.fullmatch(addr):
                raise DashboardError("invalid address")
            obj = chain["state"]["contracts"].get(addr)
            if obj is None:
                raise DashboardError("contract not found", 404)
            return {"address": addr, "name": obj["program"]["name"],
                    "owner": obj["owner"], "code_hash": obj["program"]["code_hash"],
                    "storage": obj["storage"],
                    "functions": {k: {"visibility": v["visibility"], "params": v["params"]}
                                  for k, v in obj["program"]["functions"].items()}}
        if path == "/api/shards":
            counts = [0, 0, 0, 0]
            contract_counts = [0, 0, 0, 0]
            active = set(chain["state"]["balances"]) | set(chain["state"]["nonces"]) | set(chain["state"]["contracts"])
            for addr in active:
                counts[partition(addr)] += 1
            for addr in chain["state"]["contracts"]:
                contract_counts[partition(addr)] += 1
            recent = execution_plan(blocks[-1]["transactions"]) if blocks else execution_plan([])
            roots = partition_roots(chain["state"])
            return {"shard_roots": roots, "shard_count": 4,
                    "shards": [{"id": i, "accounts": counts[i], "contracts": contract_counts[i],
                                "state_root": roots[i]} for i in range(4)],
                    "latest_block": len(blocks),
                    "latest_block_cross_shard_txs": recent["cross_shard_transfers"],
                    "latest_block_safe_parallel": recent["peak_parallel"],
                    "mode": "same-host logical shards + optional dual parallel workers; single ledger only",
                    "distributed_shard_consensus": False}
        if path == "/api/parallel":
            return {"height": len(blocks),
                    "plan": execution_plan(blocks[-1]["transactions"]) if blocks else execution_plan([]),
                    "note": "Theoretical parallel plan; not verified full-chain TPS"}
        if path.startswith("/api/parallel/"):
            h = path[len("/api/parallel/"):]
            if not h.isdigit() or not 1 <= int(h) <= len(blocks):
                raise DashboardError("invalid height")
            return {"height": int(h), "plan": execution_plan(blocks[int(h) - 1]["transactions"])}
        if path == "/api/interop":
            return SUPPORT_PLAN
        if path.startswith("/api/proof/"):
            parts = path.split("/")
            if len(parts) != 5 or not parts[3].isdigit() or not parts[4].isdigit():
                raise DashboardError("invalid proof route")
            height, idx = int(parts[3]), int(parts[4])
            if not 1 <= height <= len(blocks) or not 0 <= idx < len(blocks[height - 1]["transactions"]):
                raise DashboardError("proof item not found", 404)
            block = blocks[height - 1]
            tx = block["transactions"][idx]
            proof = inclusion_proof(block["transactions"], idx)
            return {"transaction": tx, "tx_hash": tx_id(tx), "root": block["tx_root"],
                    "proof": proof, "verified": verify_inclusion(tx, proof, block["tx_root"]),
                    "zero_knowledge": False}
        if path == "/api/search":
            qvals = query.get("q", [])
            if len(qvals) != 1 or not 1 <= len(qvals[0]) <= 128:
                raise DashboardError("query must contain one search term")
            term = qvals[0].strip()
            if ADDR.fullmatch(term):
                return {"type": "contract" if term in chain["state"]["contracts"] else "account", "value": term}
            if term.isdigit() and 1 <= int(term) <= len(blocks):
                return {"type": "block", "value": int(term)}
            if HASH.fullmatch(term) and isinstance(blocks, self._disk_blocks):
                hb = blocks.height_of_hash(term, newest=True)
                tx = blocks.tx_position(term)
                if hb is not None and (tx is None or hb >= tx[0]):
                    return {"type": "block", "value": hb}
                if tx is not None:
                    return {"type": "transaction", "value": term}
                raise DashboardError("not found", 404)
            if HASH.fullmatch(term):
                for b in reversed(blocks):
                    if b["hash"] == term:
                        return {"type": "block", "value": b["height"]}
                    for tx in b["transactions"]:
                        if tx_id(tx) == term:
                            return {"type": "transaction", "value": term}
                raise DashboardError("not found", 404)
            raise DashboardError("invalid search term")
        raise DashboardError("API endpoint not found", 404)


def make_server(home: Path, port: int = 8765, *, allow_devnet_writes: bool = False,
                allow_faucet: bool = False, **kwargs) -> ThreadingHTTPServer:
    """Testable server factory; serves only on loopback, never on public interfaces."""
    dash = Dashboard(home, **kwargs)
    ui_dir = Path(__file__).parent / "ui"
    if allow_faucet and not allow_devnet_writes:
        raise ValueError('faucet requires explicitly enabled devnet transaction relay')
    gateway = None
    if allow_devnet_writes:
        from .fyx_gateway import DevnetGateway
        gateway = DevnetGateway(dash.cache.home, enable_faucet=allow_faucet, faucet_amount=10)
        if hasattr(dash.cache, 'verified_seed'):
            # 2026-11-18 diet: bounded faucet/coordinator view seeded from the
            # dashboard's verified checkpoint (no full chain copy, fast cold start).
            gateway.use_light_history(dash.cache.verified_seed)
        expected_port = dash.base_port
        if expected_port != gateway.config['base_port']:
            raise ValueError('gateway and explorer base ports do not match')

    # Security hardening follow-up (2026-11-17, Task F documented hook):
    # per-IP rate/payload guard for this explorer surface, mirroring the
    # fortress.network.serve integration pattern.
    from . import net_guard as _net_guard
    from .core import Reject
    guard = _net_guard.from_env()

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.0"
        def log_message(self, fmt: str, *args):
            # Do not accidentally print full query strings/account addresses.
            print(f"[FORTRESS UI] {self.address_string()} {self.command} {self.path.split('?')[0]} {args[1] if len(args)>1 else ''}")

        def respond(self, code: int, content: bytes, media: str):
            self.send_response(code)
            self.send_header("Content-Type", media)
            self.send_header("Content-Length", str(len(content)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Security-Policy", CSP)
            self.end_headers()
            self.wfile.write(content)

        def do_GET(self):
            try:
                guard.check_request(self.client_address[0], self.path)
            except Reject as exc:
                self.respond(429, json.dumps({"error": str(exc)}).encode(), "application/json")
                return
            try:
                parts = urlsplit(self.path)
                path = unquote(parts.path)
                if path in RESOURCES:
                    name, media = RESOURCES[path]
                    self.respond(200, (ui_dir / name).read_bytes(), media)
                    return
                if not path.startswith("/api/"):
                    raise DashboardError("not found", 404)
                query = parse_qs(parts.query, keep_blank_values=True, max_num_fields=6)
                if path == '/api/services':
                    response={'network':'FYX research-only','web_signed_transactions':bool(gateway),
                              'faucet_claims':bool(gateway and gateway.enable_faucet),
                              'production_ready':False,'browser_wallet_algorithm':'ML-DSA-65 default with encrypted vault; Ed25519 dev legacy only'}
                elif path == '/api/wallet/derive':
                    from .crypto import DEMO, address
                    raw=query.get('public_key',[])
                    if len(raw)!=1 or not re.fullmatch(r'[0-9a-f]{64}',raw[0]):
                        raise DashboardError('invalid Ed25519 demo public key')
                    response={'address':address(DEMO,raw[0]),'algorithm':DEMO}
                else:
                    response = dash.api(path, query)
                self.respond(200, json.dumps(response, ensure_ascii=False, separators=(",", ":")).encode(),
                             "application/json; charset=utf-8")
            except DashboardError as exc:
                self.respond(exc.status, json.dumps({"error": str(exc)}, ensure_ascii=False).encode(), "application/json")
            except (OSError, ValueError, KeyError, TypeError, IndexError) as exc:
                # Fail closed; a bad snapshot must not be shown as verified.
                self.respond(503, json.dumps({"error": "台帳の読み取り・検証に失敗しました", "type": type(exc).__name__}, ensure_ascii=False).encode(), "application/json")

        def do_POST(self):
            import copy
            from .core import Reject
            try:
                guard.check_request(self.client_address[0], self.path)
            except Reject as exc:
                self.respond(429,json.dumps({'error':str(exc)}).encode(),'application/json')
                return
            if gateway is None:
                self.respond(405,b'{"error":"dashboard is read-only"}',"application/json")
                return
            try:
                # Server binds exclusively to 127.0.0.1. Ignore forwarded IP
                # headers. Browser writes must have a same-origin Origin header.
                port=self.server.server_port
                origin=f'http://127.0.0.1:{port}'
                if self.headers.get('Host')!=f'127.0.0.1:{port}' or \
                   self.headers.get('Origin')!=origin or \
                   self.headers.get('Content-Type')!='application/json':
                    raise DashboardError('origin/content-type denied',403)
                if self.headers.get('Transfer-Encoding'):
                    raise DashboardError('chunked requests denied',400)
                content_length=self.headers.get('Content-Length','')
                if not content_length.isdigit() or not 1<=int(content_length)<=120000:
                    raise DashboardError('request size rejected',413)
                raw=self.rfile.read(int(content_length))
                guard.check_payload(raw)
                def unique(pairs):
                    result={}
                    for k,v in pairs:
                        if k in result: raise ValueError('duplicate key')
                        result[k]=v
                    return result
                def reject_constant(value): raise ValueError('invalid number')
                obj=json.loads(raw,object_pairs_hook=unique,
                               parse_constant=reject_constant,
                               parse_float=reject_constant)
                if type(obj) is not dict:
                    raise DashboardError('expected JSON object')
                path=urlsplit(self.path).path
                if path=='/api/transactions/submit' and set(obj)=={'tx'}:
                    receipt=gateway.submit(obj['tx'])
                elif path=='/api/faucet/claim' and set(obj)=={'address'}:
                    # Public faucet (2026-11-18): the loopback-only public filter proxy
                    # forwards the Cloudflare client IP so per-IP quotas apply per visitor
                    # instead of to 127.0.0.1. Honoured only from loopback callers.
                    caller=self.client_address[0]
                    fwd=self.headers.get('X-Fyx-Public-Client-IP','')
                    if fwd and caller=='127.0.0.1':
                        import ipaddress as _ip
                        try: caller=str(_ip.ip_address(fwd))
                        except ValueError: raise DashboardError('bad forwarded client',400)
                    receipt=gateway.claim(obj['address'],caller)
                else:
                    raise DashboardError('unknown service request',404)
                self.respond(200,json.dumps(receipt,separators=(',',':')).encode(),
                             'application/json; charset=utf-8')
            except DashboardError as exc:
                self.respond(exc.status,json.dumps({'error':str(exc)}).encode(),'application/json')
            except (Reject, ValueError, KeyError, TypeError) as exc:
                self.respond(400,json.dumps({'error':str(exc)[:160]}).encode(),'application/json')
            except (OSError, RuntimeError, TimeoutError) as exc:
                self.respond(503,b'{"error":"research service unavailable; check pending recovery"}',
                             'application/json')

    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    server.daemon_threads = True
    return server


def serve(home: Path, port: int = 8765, **kwargs):
    server = make_server(home, port, **kwargs)
    print(f"\nFORTYX NETWORK Explorer: http://127.0.0.1:{server.server_port}", flush=True)
    print("Read-only / localhost only / research devnet, not mainnet", flush=True)
    try:
        server.serve_forever(poll_interval=0.3)
    finally:
        server.server_close()
