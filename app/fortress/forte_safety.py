"""Advisory static safety analysis for FORTE contract programs.

Wraps the static analyzers of the vendored FORTE Language SDK
(``tools/forte-sdk/``, package version 0.26.0) behind one deploy-time-friendly API.

Two analyzer families exist in the SDK and they take different inputs:

* **Program analyzers** operate on compiled program JSON (the exact dict the
  L1 deploys): ``forte_lang.audit.audit_program`` (effect audit + call-graph
  checks) and ``forte_lang.security.security_report`` (its SARIF-oriented
  adapter). These always run in :func:`analyze_program`.
* **Source analyzers** operate on ``.forte`` source text, because they walk
  the compiler's branch structure: ``forte_lang.security_gate.review_source``
  (the release security gate), ``forte_lang.resource_flow``,
  ``forte_lang.resource_sequence`` and ``forte_lang.ownership``
  (safety + effect reports). These run only when the caller also supplies
  the source, via ``analyze_program(program, source=...)`` or directly via
  :func:`analyze_source`.

This module is **advisory only**. It never rejects a deployment by itself and
it is deliberately NOT wired into ``fortress.core`` (see
``docs/FORTE_SDK_20261117.md`` for the exact wiring note). Consensus validity
remains whatever ``fortress.forte_contract.verify_program`` decides; the SDK
analyzers are heuristics on top of an already-verified program, exactly as
their own docstrings state ("not a security certification").

The vendored SDK is imported lazily from ``tools/forte-sdk/src`` so importing
this module never fails on a tree without the SDK; the analysis entry points
raise :class:`ForteSafetyUnavailable` instead.
"""
from __future__ import annotations

import copy
import sys
from pathlib import Path

from .forte_contract import ContractFault, execute_contract_result, verify_program

_SDK_SRC = Path(__file__).resolve().parent.parent / "tools" / "forte-sdk" / "src"
_SDK_ROOT = _SDK_SRC.parent

__all__ = [
    "ForteSafetyUnavailable",
    "sdk_available",
    "sdk_version_info",
    "analyze_program",
    "analyze_source",
    "query_view",
]


class ForteSafetyUnavailable(RuntimeError):
    """The vendored FORTE SDK could not be imported."""


def sdk_version_info() -> dict:
    """Report the vendored SDK package and VERSION labels."""
    info = {"package": None, "version_file": None}
    pyproject = _SDK_ROOT / "pyproject.toml"
    if pyproject.is_file():
        for line in pyproject.read_text(encoding="utf-8").splitlines():
            if line.startswith("version"):
                info["package"] = line.split("=", 1)[1].strip().strip('"')
                break
    version_file = _SDK_ROOT / "VERSION"
    if version_file.is_file():
        info["version_file"] = version_file.read_text(encoding="utf-8").strip()
    return info


def _load_sdk():
    """Import the vendored forte_lang package, or raise ForteSafetyUnavailable."""
    try:
        import forte_lang  # noqa: F401
        return forte_lang
    except ImportError:
        pass
    if not _SDK_SRC.is_dir():
        raise ForteSafetyUnavailable(
            f"vendored FORTE SDK not found at {_SDK_ROOT} (tools/forte-sdk missing)")
    if str(_SDK_SRC) not in sys.path:
        sys.path.insert(0, str(_SDK_SRC))
    try:
        import forte_lang
        return forte_lang
    except ImportError as exc:  # pragma: no cover - tree is shipped together
        raise ForteSafetyUnavailable(f"vendored FORTE SDK failed to import: {exc}") from exc


def sdk_available() -> bool:
    try:
        _load_sdk()
        return True
    except ForteSafetyUnavailable:
        return False


def _finding(severity, code, function, detail, origin):
    return {"severity": severity, "code": code, "function": function,
            "detail": detail, "origin": origin}


def _run_program_analyzers(program: dict) -> tuple[list, dict]:
    from forte_lang.audit import audit_program
    from forte_lang.security import security_report

    findings: list = []
    audit = audit_program(program)
    for f in audit["findings"]:
        findings.append(_finding(f["severity"], f["code"], f.get("function"),
                                 f["detail"], "sdk.audit_program"))
    security = security_report(program)
    # security_report re-wraps audit_program's findings; keep only its counts
    # as a cross-check instead of double-reporting the same findings.
    details = {
        "audit": {"program_version": audit["program_version"],
                  "verified_bytecode": audit["verified_bytecode"],
                  "methods": audit["methods"], "scope": audit["scope"]},
        "security": {"counts": security["counts"], "scope": security["scope"]},
    }
    return findings, details


def _run_source_analyzers(source: str) -> tuple[list, dict]:
    from forte_lang.ownership import effect_report, safety_report
    from forte_lang.resource_flow import resource_flow_report
    from forte_lang.resource_sequence import resource_sequence_report
    from forte_lang.security_gate import review_source

    findings: list = []
    gate = review_source(source)
    for f in gate.get("findings", []):
        findings.append(_finding(f.get("severity", "error"), f.get("rule", "FORTE-GATE"),
                                 None, f.get("message", ""), "sdk.security_gate"))
    flow = resource_flow_report(source)
    sequence = resource_sequence_report(source)
    for name, rep in (("resource_flow", flow), ("resource_sequence", sequence)):
        for fn_name, fn_rep in rep.get("functions", {}).items():
            if fn_rep.get("resource_and_external_call_on_same_path") or \
                    fn_rep.get("resource_and_external_call_same_path"):
                findings.append(_finding(
                    "review", "RESOURCE_AND_EXTERNAL_CALL", fn_name,
                    "a resource operation and an external call share an execution "
                    "path; review ordering (checks-effects-interactions)",
                    f"sdk.{name}"))
    ownership = safety_report(source)
    for d in ownership.get("diagnostics", []):
        findings.append(_finding("error", d.get("code", "FORTE-OWNERSHIP"), None,
                                 d.get("message", ""), "sdk.ownership"))
    effects = effect_report(source)
    details = {
        "security_gate": {"ok": gate["ok"], "compile_ok": gate.get("compile_ok"),
                          "limitations": gate.get("limitations")},
        "resource_flow": flow,
        "resource_sequence": sequence,
        "ownership_safety": ownership,
        "ownership_effects": effects,
    }
    return findings, details


_SEVERITIES = ("error", "warning", "review", "info")


def _summarize(findings: list) -> dict:
    counts = {key: 0 for key in _SEVERITIES}
    for f in findings:
        if f["severity"] in counts:
            counts[f["severity"]] += 1
    return counts


def analyze_program(program: dict, source: str | None = None) -> dict:
    """Run the SDK safety analyzers over a compiled FORTE program.

    ``program`` is the L1 program JSON dict (as carried by a
    ``deploy_contract`` transaction). It is first checked with the L1's own
    ``verify_program``; an invalid program short-circuits with
    ``program_valid=False`` and a single error finding — the SDK analyzers
    assume verified bytecode. When ``source`` (the original ``.forte`` text)
    is also given, the source-level analyzers run as well.

    Returns a JSON-serializable advisory report. ``ok`` means "no
    error-severity findings"; it is NOT a deployment decision.
    """
    _load_sdk()
    report = {
        "advisory_only": True,
        "sdk": sdk_version_info(),
        "program_valid": False,
        "code_hash": program.get("code_hash") if type(program) is dict else None,
        "program_version": program.get("version") if type(program) is dict else None,
        "ok": False,
        "findings": [],
        "counts": _summarize([]),
        "program_checks": None,
        "source_checks": None,
    }
    try:
        verify_program(program)
    except Exception as exc:  # CompileError and friends: advisory surface
        report["findings"] = [_finding("error", "INVALID_PROGRAM", None,
                                       str(exc), "l1.verify_program")]
        report["counts"] = _summarize(report["findings"])
        return report
    report["program_valid"] = True
    findings, details = _run_program_analyzers(program)
    report["program_checks"] = details
    if source is not None:
        src_findings, src_details = _run_source_analyzers(source)
        findings += src_findings
        report["source_checks"] = src_details
    report["findings"] = findings
    report["counts"] = _summarize(findings)
    report["ok"] = report["counts"]["error"] == 0
    return report


def analyze_source(source: str) -> dict:
    """Run the source-level analyzers, compiling with the L1 compiler too.

    Convenience entry point for tooling that starts from ``.forte`` text:
    compiles via the SDK-independent L1 compiler, then delegates to
    :func:`analyze_program` with the source attached. A source that does not
    compile returns ``program_valid=False`` with the compile error as the
    single finding (plus whatever the security gate reports on its own).
    """
    _load_sdk()
    from .forte_contract import CompileError, compile_contract

    try:
        program = compile_contract(source)
    except CompileError as exc:
        findings, details = _run_source_analyzers(source)
        findings.insert(0, _finding("error", "INVALID_PROGRAM", None,
                                    str(exc), "l1.compile_contract"))
        return {
            "advisory_only": True,
            "sdk": sdk_version_info(),
            "program_valid": False,
            "code_hash": None,
            "program_version": None,
            "ok": False,
            "findings": findings,
            "counts": _summarize(findings),
            "program_checks": None,
            "source_checks": details,
        }
    return analyze_program(program, source=source)


def query_view(program: dict, storage: dict, function: str, args: dict, *,
               caller: str, owner: str, block_height: int,
               gas_limit: int = 2048) -> dict:
    """Off-chain read-only call of a ``view`` function against a snapshot.

    The L1 VM already supports view functions end to end
    (``execute_contract_result(..., readonly=True)``; exposed by
    ``fortress.cli`` and the node CLI ``contract --mode query``). This helper
    is the smallest embeddable form of that path for tooling: it executes on
    a deep copy of ``storage`` — never inside a transaction, never touching
    consensus state — and refuses anything whose manifest mode is not
    ``view`` (including all v1 programs, which have no view functions).

    Returns ``{"return_value", "gas_used", "events"}``; raises
    :class:`ContractFault` on any VM rejection.
    """
    snapshot = copy.deepcopy(storage)
    new_storage, gas_used, value, events = execute_contract_result(
        program, snapshot, function, args, caller=caller, owner=owner,
        block_height=block_height, gas_limit=gas_limit, readonly=True)
    if new_storage != snapshot:
        # A verified view function cannot write; treat any drift as a fault
        # rather than silently returning a mutated snapshot.
        raise ContractFault("view function produced side effects")
    return {"return_value": value, "gas_used": gas_used, "events": events}
