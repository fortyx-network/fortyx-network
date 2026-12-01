#!/usr/bin/env python3
"""classify.py — error-category mapping for the FORTE corpus.

Implements the formalized scheme in ../ERROR_SCHEME.md (v1, 2026-11-29),
which supersedes the provisional P1 table this module started as. The
scheme is a corpus-local convention, NOT part of the language standard:
each implementation reports free-text messages, and only SDK-2057 carries
source positions. This module maps raw messages from all six
implementations onto the scheme's category set so the runner can compare
*categories* (roadmap §3.3: errors must match in category and position;
positions are extracted where an implementation provides them, which in
practice is only inside the raw SDK-2057 message text).

Unmapped messages fall into "other" and are reported verbatim.
Rule order matters: more specific patterns come first (first match wins).

v1 changes vs the P1 provisional table (see ERROR_SCHEME.md §3):
  - "program hash mismatch" added to the code-hash rule (the measured
    message "compiled program hash mismatch" fell into "other").
  - new category "malformed-program" for the measured message
    "malformed program" (was "other").
"""
import re

RULES = [
    (r"unreachable (statement|instruction)", "unreachable"),
    (r"view (function )?(cannot|can not)|view cannot", "view-restriction"),
    (r"linear branch ownership mismatch|must be consumed on all branches",
     "linear-branch-merge"),
    (r"put must consume one live resource|already consumed|no longer live",
     "linear-double-consume"),
    (r"must be consumed|never consumed|unconsumed", "linear-unconsumed"),
    (r"expected fn, got", "unsupported-construct"),
    (r"invalid or reserved identifier|identifier too long|name too long",
     "identifier"),
    (r"unknown identifier|undeclared|unknown (name|variable|field|function)",
     "unknown-name"),
    (r"borrow", "borrow-rule"),
    (r"malformed program", "malformed-program"),
    (r"code_hash|code hash|program hash mismatch", "code-hash"),
    (r"too many state fields", "limit-fields"),
    (r"too many functions", "limit-functions"),
    (r"too many parameters", "limit-params"),
    (r"too many event|event declarations", "limit-events"),
    (r"event fields", "limit-event-fields"),
    (r"too many invariants", "limit-invariants"),
    (r"too deeply nested|nesting", "limit-nesting"),
    (r"instruction budget|too many instructions|instruction (count|limit)",
     "instruction-limit"),
    (r"token", "token-limit"),
    (r"source too large|source .* (size|long)|source exceeds",
     "source-size-limit"),
    (r"serialized|program .* (size|large)", "program-size-limit"),
    (r"stack", "stack-limit"),
    (r"missing|required key|expected key", "missing-key"),
    (r"send", "send-resource"),
    (r"unsupported statement|unsupported|not supported", "unsupported"),
    (r"must return on every path|return", "return-rule"),
    (r"expected .* got|type mismatch|incompatible", "type-error"),
    (r"version", "version"),
    (r"opcode|unknown instruction", "opcode"),
    (r"require failed", "require-failed"),
    (r"owner-only|owner only", "owner-only"),
    (r"effect", "effects-mismatch"),
    (r"invariant", "invariant"),
    (r"resource|conservation|balance", "resource-error"),
    (r"gas", "gas-limit"),
]


def classify(message):
    """Return the scheme category for a raw error message."""
    if message is None:
        return None
    text = str(message).lower()
    for pattern, category in RULES:
        if re.search(pattern, text):
            return category
    return "other"


_POSITION_RE = re.compile(r"at offset (\d+)")


def extract_position(message):
    """Return the scheme position record for a raw error message.

    ERROR_SCHEME.md §4: the only position kind in v1 is "source-offset",
    extracted from a trailing `at offset N` (last match wins); every other
    message yields {"kind": "none"}.
    """
    if message is None:
        return {"kind": "none"}
    matches = _POSITION_RE.findall(str(message))
    if matches:
        return {"kind": "source-offset", "offset": int(matches[-1])}
    return {"kind": "none"}


def classify_record(message):
    """Return the full scheme error record {category, position}."""
    return {"category": classify(message),
            "position": extract_position(message)}
