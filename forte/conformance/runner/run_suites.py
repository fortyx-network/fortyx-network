#!/usr/bin/env python3
"""C2: run the pre-existing test suites (in /tmp copies; original trees are
never modified) and record pass/fail/skip with environment failures separated.

Suites:
  S97    - 97 FORTE tests (13 files, v1.3-extracted tree; L1 lineage)
  S17    - Stage 4 tests (3 files, work-ecdsa/tree; SDK-2057 x L1-1076)
  SSDK   - SDK v0.26 language-core tests (8 files, work-ecdsa/tree SDK)
Environment: sandbox OpenSSL 3.0.13 (no ML-DSA) - PQ-signature failures are
classified ENV, not semantic (COMPATIBILITY_SURVEY G3).
"""
import json, os, re, shutil, subprocess, sys

BASE = os.path.expanduser("~/workspace/fortyx")
ROOT = os.path.join(BASE, "forte-conformance")
PY = "/tmp/a0venv/bin/python"
WORK = "/tmp/forte-p1-suites"

def fresh_copy(src, dst, ignore_names=("target", ".git", "__pycache__")):
    if os.path.exists(dst):
        shutil.rmtree(dst)
    def ig(d, names):
        return [n for n in names if n in ignore_names]
    shutil.copytree(src, dst, ignore=ig)

def run_pytest(cwd, args, env_extra=None):
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
    if env_extra:
        env.update(env_extra)
    p = subprocess.run([PY, "-m", "pytest", "-q", "--no-header", "-p", "no:cacheprovider"] + args,
                       cwd=cwd, capture_output=True, text=True, timeout=1800, env=env)
    tail = p.stdout.strip().splitlines()[-1] if p.stdout.strip() else ""
    fails = re.findall(r"^(FAILED|ERROR) (\S+)", p.stdout, re.M)
    return {"exit": p.returncode, "summary_line": tail, "failures": [f[1] for f in fails],
            "raw_tail": "\n".join((p.stdout + p.stderr).strip().splitlines()[-15:])}

results = {}
os.makedirs(WORK, exist_ok=True)

# S97
src97 = os.path.join(BASE, "v1.3-extracted/FORTYX_NETWORK_SERVICES_v1.3_20261117")
dst97 = os.path.join(WORK, "v13")
fresh_copy(src97, dst97)
FORTE13 = ["tests/test_forte_auto_v150.py", "tests/test_forte_borrow_shared_v220.py",
           "tests/test_forte_compact_v160.py", "tests/test_forte_contract_network_v050.py",
           "tests/test_forte_contract_v050.py", "tests/test_forte_type_lab_v130.py",
           "tests/test_forte_v040.py", "tests/test_forte_v060.py",
           "tests/test_forte_v060_network.py", "tests/test_forte_v100.py",
           "tests/test_forte_v100_network.py", "tests/test_forte_v130.py",
           "tests/test_forte_verified_v170.py"]
results["S97"] = run_pytest(dst97, FORTE13)
results["S97"]["scope"] = "v1.3-extracted tree tests/test_forte_*.py (13 files, 97 test functions, L1-1043 lineage)"

# S17
dstE = os.path.join(WORK, "ecdsa")
fresh_copy(os.path.join(BASE, "work-ecdsa/tree"), dstE)
results["S17"] = run_pytest(dstE, ["tests/test_forte_resources_prod_gate.py",
                                   "tests/test_forte_sdk_v026_integration.py",
                                   "tests/test_forte_sdk_v026_node_parity.py"])
results["S17"]["scope"] = "work-ecdsa/tree Stage 4 forte tests (3 files, 17 cases; SDK-2057 compiler x L1-1076 base)"

# SSDK core 8 files (the set A0 used for its 95-pass partial run)
core8 = ["test_language.py", "test_control_flow.py", "test_source_syntax.py", "test_references.py",
         "test_resource_send.py", "test_resource_helpers.py", "test_branch_borrows.py", "test_local_borrow.py"]
sdk_root = os.path.join(dstE, "tools/forte-sdk")
results["SSDK"] = run_pytest(sdk_root, [os.path.join("tests", f) for f in core8],
                             env_extra={"PYTHONPATH": os.path.join(sdk_root, "src")})
results["SSDK"]["scope"] = "SDK v0.26 language-core 8 files: " + ", ".join(core8)

json.dump(results, open(os.path.join(ROOT, "results", "suites.json"), "w"), indent=1)
for k, v in results.items():
    print(k, v["exit"], v["summary_line"], "failures:", len(v["failures"]))
