#!/usr/bin/env python3
"""check_tokens.py — S-1 verification: compare the Rust-P2 lexer against
the reference Python `tokenize()` (SDK-2057, with spans) on every FORTE
source available: corpus sources + SDK suite test sources.

Usage: /tmp/a0venv/bin/python harness/check_tokens.py
"""
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path.home() / "workspace" / "fortyx"
CORPUS = ROOT / "forte-corpus"
BIN = ROOT / "forte-compiler" / "target" / "release" / "forte-compiler"
sys.path.insert(0, str(ROOT / "work-ecdsa" / "tree" / "tools" / "forte-sdk" / "src"))
from forte_lang.contract import tokenize  # noqa: E402

TMP = Path("/tmp/p2tokens")
TMP.mkdir(parents=True, exist_ok=True)


def rust_tokens(source: str):
    src_path = TMP / "src.forte"
    src_path.write_text(source)
    p = subprocess.run([str(BIN), "tokens", str(src_path)],
                       capture_output=True, text=True)
    if p.returncode != 0:
        return ("reject", p.stderr.strip())
    return ("accept", json.loads(p.stdout))


def py_tokens(source: str):
    try:
        toks, spans = tokenize(source, with_spans=True)
    except Exception as exc:  # CompileError
        return ("reject", str(exc))
    return ("accept", [[t, s[0]] for t, s in zip(toks, spans)])


def main():
    sources = {}
    for path in sorted((CORPUS / "sources").glob("*.forte")):
        sources[f"corpus:{path.name}"] = path.read_text()
    # SDK suite sources (extracted .forte-like strings are checked by the
    # differential harness; here we add every suite file's raw text too —
    # tokenizing Python code is not meaningful, so only corpus sources and
    # any standalone .forte files in the trees are used.)
    for base in [ROOT / "work-ecdsa" / "tree", ROOT / "app-v182-src"]:
        for path in sorted(base.rglob("*.forte")):
            rel = path.relative_to(ROOT)
            if str(rel) not in sources:
                sources[str(rel)] = path.read_text()
    failures = 0
    checked = 0
    for name, source in sources.items():
        checked += 1
        mine = rust_tokens(source)
        ref = py_tokens(source)
        if mine[0] != ref[0]:
            failures += 1
            print(f"{name}: status mine={mine[0]} ref={ref[0]} ({mine[1]!r} vs {ref[1]!r})")
        elif mine[0] == "accept" and mine[1] != ref[1]:
            failures += 1
            for i, (a, b) in enumerate(zip(mine[1], ref[1])):
                if a != b:
                    print(f"{name}: token {i} mine={a} ref={b}")
                    break
            else:
                print(f"{name}: length mine={len(mine[1])} ref={len(ref[1])}")
    print(f"checked {checked} sources, {failures} failures")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
