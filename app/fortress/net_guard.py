"""Connection / rate / payload guards for the validator HTTP surfaces.

Security hardening 2026-11-17 (Task F, item 2). The BFT HTTP transport and
the public RPC surfaces previously accepted an unbounded request rate from
any peer that could reach the socket (the server had only a global 24-slot
thread semaphore and per-request size caps). This module adds:

- a per-source-IP token bucket over *logical requests* (HTTP requests, not
  TCP connections), so the keep-alive connection pool introduced by the TPS
  optimisation (docs/TPS_OPT_20261117.md) is unaffected: a pooled connection
  may carry unlimited requests as long as the request *rate* is within the
  bucket, and connections are never torn down by the rate limiter;
- a per-source-IP cap on concurrently open connections (counted at accept
  time and released when the handler thread finishes);
- payload bounds: maximum bytes and maximum JSON nesting depth, checked on
  the raw body *before* parsing (cheap byte scan, no full parse);
- a configurable idle/socket timeout (the server previously hard-coded 8 s).

All limits are configurable through environment variables and are ON by
default in the node startup path (``fortress.network.serve``). Defaults are
deliberately generous for a same-host lab cluster (all validators share
127.0.0.1): they stop floods and pathological payloads, not honest BFT
traffic (~120 requests/s per node in the sustained bench).

Env vars (defaults in parentheses):
- ``FORTYX_NET_GUARD`` (1) — set to 0 to disable the guard entirely.
- ``FORTYX_NET_RATE_PER_SEC`` (300) — sustained logical requests/s per IP.
- ``FORTYX_NET_RATE_BURST`` (600) — token bucket capacity per IP.
- ``FORTYX_NET_MAX_CONN_PER_IP`` (32) — concurrent connections per IP.
- ``FORTYX_NET_MAX_MESSAGE_BYTES`` (16000000) — raw body cap at guard level
  (per-path caps in the handlers still apply on top).
- ``FORTYX_NET_MAX_DEPTH`` (64) — JSON nesting depth cap, pre-parse scan.
- ``FORTYX_NET_IDLE_TIMEOUT_SEC`` (8) — socket timeout for handlers.

Every trip is recorded in :mod:`fortress.security_log`.
"""
from __future__ import annotations

import os
import threading
import time

from .core import Reject
from . import security_log


def _env_float(name: str, default: float) -> float:
    try:
        return float(os.environ.get(name, "") or default)
    except ValueError:
        return default


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, "") or default)
    except ValueError:
        return default


class RequestGuard:
    """Thread-safe per-IP rate/connection/payload guard."""

    def __init__(self, *, enabled: bool = True, rate_per_sec: float = 300.0,
                 burst: float = 600.0, max_conn_per_ip: int = 32,
                 max_message_bytes: int = 16_000_000, max_depth: int = 64,
                 idle_timeout_sec: float = 8.0):
        self.enabled = enabled
        self.rate_per_sec = max(0.0, rate_per_sec)
        self.burst = max(1.0, burst)
        self.max_conn_per_ip = max(1, max_conn_per_ip)
        self.max_message_bytes = max(1, max_message_bytes)
        self.max_depth = max(8, max_depth)
        self.idle_timeout_sec = max(1.0, idle_timeout_sec)
        self._lock = threading.Lock()
        self._buckets: dict[str, tuple[float, float]] = {}  # ip -> (tokens, last_ts)
        self._conns: dict[str, int] = {}

    # -- logical request rate -------------------------------------------------
    def check_request(self, ip: str, path: str = "") -> None:
        """Consume one token for ``ip`` or raise Reject (HTTP 429 upstream)."""
        if not self.enabled:
            return
        now = time.monotonic()
        with self._lock:
            tokens, last = self._buckets.get(ip, (self.burst, now))
            tokens = min(self.burst, tokens + (now - last) * self.rate_per_sec)
            if tokens < 1.0:
                self._buckets[ip] = (tokens, now)
                allowed = False
            else:
                self._buckets[ip] = (tokens - 1.0, now)
                allowed = True
        if not allowed:
            security_log.record("rate_limit_trip", ip=ip, path=path)
            raise Reject("rate limit exceeded for peer")

    # -- concurrent connections ------------------------------------------------
    def acquire_conn(self, ip: str) -> bool:
        """Reserve a connection slot for ``ip``; False when at the cap."""
        if not self.enabled:
            return True
        with self._lock:
            current = self._conns.get(ip, 0)
            if current >= self.max_conn_per_ip:
                security_log.record("conn_limit_trip", ip=ip)
                return False
            self._conns[ip] = current + 1
            return True

    def release_conn(self, ip: str) -> None:
        if not self.enabled:
            return
        with self._lock:
            current = self._conns.get(ip, 0)
            if current <= 1:
                self._conns.pop(ip, None)
            else:
                self._conns[ip] = current - 1

    def active_conns(self, ip: str) -> int:
        with self._lock:
            return self._conns.get(ip, 0)

    # -- payload bounds ----------------------------------------------------------
    def check_payload(self, raw: bytes) -> None:
        """Reject oversized or pathologically nested bodies *before* parsing."""
        if not self.enabled:
            return
        if len(raw) > self.max_message_bytes:
            security_log.record("payload_reject", reason="oversize",
                                size=len(raw))
            raise Reject("request body too large")
        depth = _max_nesting(raw, limit=self.max_depth)
        if depth > self.max_depth:
            security_log.record("payload_reject", reason="too_deep", depth=depth)
            raise Reject("JSON nesting too deep")


def _max_nesting(raw: bytes, limit: int | None = None) -> int:
    """Cheap bracket-depth scan that ignores brackets inside JSON strings.

    Returns early once depth exceeds ``limit`` (when given): hostile
    payloads are rejected after O(limit) nesting, not O(size) scanning.
    """
    depth = peak = 0
    in_str = False
    escaped = False
    for byte in raw:
        if in_str:
            if escaped:
                escaped = False
            elif byte == 0x5C:  # backslash
                escaped = True
            elif byte == 0x22:  # quote
                in_str = False
            continue
        if byte == 0x22:
            in_str = True
        elif byte in (0x7B, 0x5B):  # { [
            depth += 1
            if depth > peak:
                peak = depth
                if limit is not None and peak > limit:
                    return peak
        elif byte in (0x7D, 0x5D):  # } ]
            depth -= 1
    return peak


def from_env() -> RequestGuard:
    """Build a guard from FORTYX_NET_* env vars (defaults documented above)."""
    return RequestGuard(
        enabled=os.environ.get("FORTYX_NET_GUARD", "1") != "0",
        rate_per_sec=_env_float("FORTYX_NET_RATE_PER_SEC", 300.0),
        burst=_env_float("FORTYX_NET_RATE_BURST", 600.0),
        max_conn_per_ip=_env_int("FORTYX_NET_MAX_CONN_PER_IP", 32),
        max_message_bytes=_env_int("FORTYX_NET_MAX_MESSAGE_BYTES", 16_000_000),
        max_depth=_env_int("FORTYX_NET_MAX_DEPTH", 64),
        idle_timeout_sec=_env_float("FORTYX_NET_IDLE_TIMEOUT_SEC", 8.0),
    )
