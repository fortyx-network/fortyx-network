#!/usr/bin/env python3
"""run_suites.py — run the existing pytest suites (corpus C2) in staged
/tmp copies and record the results, separating environment-caused failures
(sandbox OpenSSL 3.0.13 has no ML-DSA; needs 3.5+) from semantic failures.

Suites:
  l1-97      13 test_forte_*.py files from the v1.3 tree (target: L1-1043)
  stage4-17  3 test_forte_*.py files from work-ecdsa/tree (target: L1-1076
             + SDK-2057 + Rust-S CLI via FORTYX_RUST_CORE_CLI)
  sdk-core   12 language-core test files from the SDK v0.26 test suite
             (target: SDK-2057)

Originals are never modified: each suite runs in a fresh /tmp staging copy
with PYTHONDONTWRITEBYTECODE=1.

Output: results/suites-YYYYMMDD.json + printed summary.
Run: /tmp/a0venv/bin/python runner/run_suites.py
"""
import json
import re
import shutil
import subprocess
from datetime import date
from pathlib import Path

HERE = Path(__file__).resolve().parent
CORPUS = HERE.parent
ROOT = Path.home() / "workspace" / "fortyx"
VENV_PY = "/tmp/a0venv/bin/python"
STAGE = Path("/tmp/p1suites")
RUST_S = str(HERE / "bin" / "fortress-core-cli-rust-s")

ENV_MARKERS = re.compile(r"ml[-_ ]?dsa|ML-DSA|OpenSSL|openssl|unsupported.*"
                         r"(algorithm|operation)|no such algorithm",
                         re.IGNORECASE)


def run_pytest(cwd, targets, extra_env=None):
    env = {"PYTHONDONTWRITEBYTECODE": "1", "PATH": "/usr/bin:/bin:/usr/local/bin",
           "HOME": str(Path.home())}
    if extra_env:
        env.update(extra_env)
    p = subprocess.run([VENV_PY, "-m", "pytest", "-q", "--tb=short", "-rf",
                        *targets],
                       cwd=cwd, env=env, capture_output=True, text=True,
                       timeout=1800)
    out = p.stdout + "\n" + p.stderr
    summary = {"raw_tail": out[-3000:]}
    m = re.search(r"(\d+) passed", out)
    summary["passed"] = int(m.group(1)) if m else 0
    m = re.search(r"(\d+) failed", out)
    summary["failed"] = int(m.group(1)) if m else 0
    m = re.search(r"(\d+) skipped", out)
    summary["skipped"] = int(m.group(1)) if m else 0
    m = re.search(r"(\d+) error", out)
    summary["errors"] = int(m.group(1)) if m else 0
    # failure blocks from the FAILURES section: ___ <name> ___
    blocks = {}
    for m in re.finditer(r"^_{3,} (.+?) _{3,}\n(.*?)(?=^_{3,} |\Z)",
                         out, re.MULTILINE | re.DOTALL):
        blocks[m.group(1).strip()] = m.group(2)
    failed = []
    for line in out.splitlines():
        if line.startswith("FAILED "):
            test_id = line.split()[1]
            name = test_id.split("::")[-1]
            block = blocks.get(name, "")
            reason_lines = [ln.strip() for ln in block.splitlines()
                            if ln.startswith("E ") or "Error" in ln]
            reason = reason_lines[-1] if reason_lines else ""
            failed.append({
                "test": test_id,
                "reason": reason[:300],
                "environment": bool(ENV_MARKERS.search(block)),
            })
    summary["failed_tests"] = failed
    summary["env_failures"] = sum(1 for f in failed if f["environment"])
    summary["semantic_failures"] = sum(1 for f in failed
                                       if not f["environment"])
    return summary


def fresh_stage(name):
    dst = STAGE / name
    if dst.exists():
        shutil.rmtree(dst)
    dst.mkdir(parents=True)
    return dst


def main():
    results = {}

    # ---- L1 97-case suite (13 files) in the v1.3 tree layout
    src = ROOT / "v1.3-extracted" / "FORTYX_NETWORK_SERVICES_v1.3_20261117"
    st = fresh_stage("l1")
    for part in ["fortress", "tests", "examples"]:
        shutil.copytree(src / part, st / part)
    targets = [f"tests/{p.name}"
               for p in sorted((CORPUS / "suites" / "l1-97").glob("*.py"))]
    print("l1-97:", len(targets), "files")
    results["l1-97"] = run_pytest(st, targets)
    print("  ", {k: results["l1-97"][k] for k in
                  ("passed", "failed", "skipped", "errors",
                   "env_failures", "semantic_failures")})

    # ---- work-ecdsa tree staging (Stage 4 + SDK suites share it)
    src = ROOT / "work-ecdsa" / "tree"
    st = fresh_stage("ecdsa")

    def ignore(dirpath, names):
        return [n for n in names
                if n == "target" or n == "__pycache__" or n == ".git"]

    shutil.copytree(src, st, dirs_exist_ok=True, ignore=ignore)
    targets = [f"tests/{p.name}"
               for p in sorted((CORPUS / "suites" / "stage4-17").glob("*.py"))]
    print("stage4-17:", len(targets), "files")
    results["stage4-17"] = run_pytest(
        st, targets, {"FORTYX_RUST_CORE_CLI": RUST_S})
    print("  ", {k: results["stage4-17"][k] for k in
                  ("passed", "failed", "skipped", "errors",
                   "env_failures", "semantic_failures")})

    targets = [f"tools/forte-sdk/tests/{p.name}"
               for p in sorted((CORPUS / "suites" / "sdk-core").glob("*.py"))]
    print("sdk-core:", len(targets), "files")
    results["sdk-core"] = run_pytest(
        st, targets,
        {"PYTHONPATH": str(st / "tools" / "forte-sdk" / "src")})
    print("  ", {k: results["sdk-core"][k] for k in
                  ("passed", "failed", "skipped", "errors",
                   "env_failures", "semantic_failures")})

    out_path = CORPUS / "results" / f"suites-{date.today():%Y%m%d}.json"
    out_path.write_text(json.dumps(results, indent=1, ensure_ascii=False))
    print("wrote", out_path)


if __name__ == "__main__":
    main()
