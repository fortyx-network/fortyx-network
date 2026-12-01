#!/usr/bin/env python3
"""Verify SOURCE_MANIFEST_SHA256.json against the extracted release tree.

The manifest uses the dict format:
  {"release": ..., "version": ..., "algorithm": "SHA-256",
   "scope": ..., "files": {relative_path: sha256hex, ...}}

This script roots at its own tree (the parent directory of scripts/),
never at the caller's working directory. Exit code 0 = all files match.
"""
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MANIFEST = ROOT / "SOURCE_MANIFEST_SHA256.json"


def sha256_of(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def main() -> int:
    if not MANIFEST.is_file():
        print(f"FAIL: manifest not found: {MANIFEST}")
        return 1
    data = json.loads(MANIFEST.read_text(encoding="utf-8"))
    files = data.get("files")
    if not isinstance(files, dict):
        print("FAIL: manifest 'files' is not a dict (list format is not supported)")
        return 1
    print(f"release: {data.get('release')}  version: {data.get('version')}")
    print(f"scope:   {data.get('scope')}")
    print(f"entries: {len(files)}")

    missing, mismatched = [], []
    for rel, expected in sorted(files.items()):
        target = ROOT / rel
        if not target.is_file():
            missing.append(rel)
            continue
        actual = sha256_of(target)
        if actual.lower() != str(expected).lower():
            mismatched.append(rel)

    extra = []
    for path in sorted(ROOT.rglob("*")):
        if path.is_file():
            rel = path.relative_to(ROOT).as_posix()
            if rel != "SOURCE_MANIFEST_SHA256.json" and rel not in files:
                extra.append(rel)

    for rel in missing:
        print(f"MISSING:    {rel}")
    for rel in mismatched:
        print(f"MISMATCH:   {rel}")
    for rel in extra:
        print(f"UNLISTED:   {rel}")

    if missing or mismatched:
        print(f"FAIL: {len(missing)} missing, {len(mismatched)} mismatched")
        return 1
    print(f"OK: all {len(files)} files verified ({len(extra)} unlisted extras)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
