"""Structured security event log (JSON lines) + in-process counters.

Security hardening 2026-11-17 (Task F, item 6). This is a *self-monitoring*
aid for a local research devnet: it records admission rejections, rate-limit
trips, signature-verification failure spikes and peer anomalies so an operator
can see attack-shaped traffic. It is NOT an IDS and NOT a substitute for an
external audit or production monitoring.

Design:
- Append-only JSONL file, one event per line: {"ts": <unix float>,
  "event": <name>, ...fields}. Writes are serialised by a lock and flushed
  per event (security evidence must survive a crash of the request thread).
- In-process counters are always kept, even when no file is configured, so
  tests and status surfaces can query them cheaply.
- Signature-failure spike detection: a sliding window over
  ``sig_verify_failure`` events; when the count inside the window reaches the
  threshold, exactly one ``sig_failure_spike`` event is emitted per window.
- The log path is chosen by :func:`configure`. ``serve()`` points it at
  ``<node dir>/security-events.jsonl``; the ``FORTYX_SECURITY_LOG`` env var
  overrides. If the file cannot be opened, logging degrades to counters-only
  (never raises into the request path).
"""
from __future__ import annotations

import json
import os
import threading
import time
from collections import deque
from pathlib import Path

_LOCK = threading.Lock()
_PATH: Path | None = None
_COUNTERS: dict[str, int] = {}
_REASONS: dict[str, int] = {}
_SIG_TIMES: deque[float] = deque()
_SPIKE_UNTIL = 0.0

#: Event names used across the hardening modules.
EVENTS = (
    "admission_reject",
    "rate_limit_trip",
    "conn_limit_trip",
    "payload_reject",
    "sig_verify_failure",
    "sig_failure_spike",
    "peer_anomaly",
    "key_policy_override",
    "key_policy_refused",
)


def _spike_threshold() -> int:
    try:
        return max(1, int(os.environ.get("FORTYX_SIG_SPIKE_THRESHOLD", "50")))
    except ValueError:
        return 50


def _spike_window() -> float:
    try:
        return max(1.0, float(os.environ.get("FORTYX_SIG_SPIKE_WINDOW_SEC", "60")))
    except ValueError:
        return 60.0


def configure(path: Path | None) -> None:
    """Point the JSONL sink at ``path`` (None = counters only)."""
    global _PATH
    with _LOCK:
        _PATH = Path(path) if path is not None else None


def configured_path() -> Path | None:
    env = os.environ.get("FORTYX_SECURITY_LOG")
    if env:
        return Path(env)
    return _PATH


def record(event: str, **fields: object) -> None:
    """Append one event; never raises into the caller."""
    global _SPIKE_UNTIL
    now = time.time()
    spike = False
    with _LOCK:
        _COUNTERS[event] = _COUNTERS.get(event, 0) + 1
        reason = fields.get("reason")
        if isinstance(reason, str):
            key = f"{event}:{reason}"
            _REASONS[key] = _REASONS.get(key, 0) + 1
        if event == "sig_verify_failure":
            window = _spike_window()
            while _SIG_TIMES and now - _SIG_TIMES[0] > window:
                _SIG_TIMES.popleft()
            _SIG_TIMES.append(now)
            if len(_SIG_TIMES) >= _spike_threshold() and now >= _SPIKE_UNTIL:
                _SPIKE_UNTIL = now + window
                _COUNTERS["sig_failure_spike"] = _COUNTERS.get("sig_failure_spike", 0) + 1
                spike = True
        _append({"ts": now, "event": event, **fields})
        if spike:
            _append({"ts": now, "event": "sig_failure_spike",
                     "window_sec": _spike_window(),
                     "failures_in_window": len(_SIG_TIMES)})


def _append(row: dict) -> None:
    path = configured_path()
    if path is None:
        return
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8") as fp:
            fp.write(json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n")
            fp.flush()
    except OSError:
        pass  # counters-only degradation; logging must never break serving


def counters() -> dict:
    """Snapshot: totals per event and per (event, reason)."""
    with _LOCK:
        return {"events": dict(_COUNTERS), "by_reason": dict(_REASONS)}


def reset() -> None:
    """Test helper: clear counters and spike state (file is left as-is)."""
    global _SPIKE_UNTIL
    with _LOCK:
        _COUNTERS.clear()
        _REASONS.clear()
        _SIG_TIMES.clear()
        _SPIKE_UNTIL = 0.0


def summarize_file(path: Path) -> dict:
    """Count events in an existing JSONL file (used by production_check)."""
    events: dict[str, int] = {}
    total = 0
    try:
        with Path(path).open("r", encoding="utf-8") as fp:
            for line in fp:
                line = line.strip()
                if not line:
                    continue
                try:
                    row = json.loads(line)
                except ValueError:
                    continue
                name = row.get("event")
                if isinstance(name, str):
                    events[name] = events.get(name, 0) + 1
                    total += 1
    except OSError:
        return {"total": 0, "events": {}}
    return {"total": total, "events": events}
