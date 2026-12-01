#!/usr/bin/env python3
"""diff_suites.py — differential compile check beyond the corpus.

Extracts every FORTE source string (any Python string literal containing
'contract ') from the SDK core suite and the stage4/L1 suite test files,
then compiles each with SDK-2057 (the 案B reference) and with Rust-P2,
comparing status, error category/position (ERROR_SCHEME v1), and program
bytes. Divergences are printed grouped so E2/E3-scope ones can be told
apart from core ones.

Usage: /tmp/a0venv/bin/python harness/diff_suites.py [--out report.json]
"""
import argparse
import ast
import hashlib
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path.home() / "workspace" / "fortyx"
CORPUS = ROOT / "forte-corpus"
RUNNER = CORPUS / "runner"
BIN = ROOT / "forte-compiler" / "target" / "release" / "forte-compiler"
sys.path.insert(0, str(RUNNER))
from classify import classify, extract_position  # noqa: E402
import run_corpus as rc  # noqa: E402

TMP = Path("/tmp/p2diff")
TMP.mkdir(parents=True, exist_ok=True)


def extract_sources():
    suites = [
        CORPUS / "suites" / "sdk-core",
        CORPUS / "suites" / "stage4-17",
        CORPUS / "suites" / "l1-97",
    ]
    found = {}
    for suite in suites:
        if not suite.exists():
            continue
        for path in sorted(suite.glob("test_*.py")):
            try:
                tree = ast.parse(path.read_text())
            except SyntaxError:
                continue
            for node in ast.walk(tree):
                if isinstance(node, ast.Constant) and isinstance(node.value, str):
                    text = node.value
                    if "contract " in text and "{" in text:
                        key = hashlib.sha256(text.encode()).hexdigest()[:12]
                        found.setdefault(key, {"source": text, "origin": path.name})
    return found


def p2_batch(ops):
    ops_path = TMP / "ops.json"
    out_path = TMP / "out.json"
    ops_path.write_text(json.dumps({"ops": ops}))
    subprocess.run([str(BIN), "driver", "--ops", str(ops_path),
                    "--out", str(out_path)], check=True)
    data = json.loads(out_path.read_text())
    return {r["id"]: r for r in data["results"]}


def canon(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=None)
    args = ap.parse_args()

    sources = extract_sources()
    print(f"extracted {len(sources)} unique FORTE sources from suites")
    ids = sorted(sources)
    sdk = rc.py_batch("SDK-2057", [{"id": i, "op": "compile",
                                    "source": sources[i]["source"]} for i in ids])
    mine = p2_batch([{"id": i, "op": "compile", "source": sources[i]["source"]}
                     for i in ids])

    stats = {"agree": 0, "status_diverge": 0, "program_diverge": 0,
             "category_diverge": 0, "position_diverge": 0}
    divergences = []
    for i in ids:
        a, b = sdk[i], mine[i]
        problems = []
        if a["status"] != b["status"]:
            problems.append(f"status sdk={a['status']} mine={b['status']}")
            stats["status_diverge"] += 1
        elif a["status"] == "accept":
            if canon(a["program"]) != canon(b["program"]):
                problems.append("program bytes differ")
                stats["program_diverge"] += 1
        else:
            ca, cb = classify(a.get("error", "")), classify(b.get("error", ""))
            if ca != cb:
                problems.append(f"category sdk={ca} mine={cb}")
                stats["category_diverge"] += 1
            pa, pb = extract_position(a.get("error", "")), extract_position(b.get("error", ""))
            if pa["kind"] == "source-offset" and pb["kind"] == "source-offset" \
                    and pa["offset"] != pb["offset"]:
                problems.append(f"offset sdk={pa['offset']} mine={pb['offset']}")
                stats["position_diverge"] += 1
        if problems:
            divergences.append({
                "id": i, "origin": sources[i]["origin"],
                "problems": problems,
                "sdk_error": a.get("error", "")[:200],
                "my_error": b.get("error", "")[:200],
                "source": sources[i]["source"][:400],
            })
        else:
            stats["agree"] += 1
    print(json.dumps(stats, indent=1))
    for d in divergences:
        print(f"--- {d['id']} ({d['origin']}): {'; '.join(d['problems'])}")
        print(f"    sdk : {d['sdk_error']}")
        print(f"    mine: {d['my_error']}")
    if args.out:
        Path(args.out).write_text(json.dumps(
            {"stats": stats, "divergences": divergences}, indent=1,
            ensure_ascii=False))
        print("wrote", args.out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
