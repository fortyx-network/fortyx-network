#!/usr/bin/env python3
"""Check each file in a FORTE SDK release against MANIFEST.sha256 (stdlib only)."""
from pathlib import Path
import hashlib
import sys

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / "MANIFEST.sha256"


def main():
    if not MANIFEST.is_file():
        print("No MANIFEST.sha256", file=sys.stderr)
        return 1
    count = 0
    for line in MANIFEST.read_text(encoding="utf-8").splitlines():
        expected, sep, name = line.partition("  ")
        if not sep or not name or Path(name).is_absolute() or ".." in Path(name).parts:
            print("Invalid manifest entry", file=sys.stderr)
            return 1
        path = ROOT / name
        if not path.is_file() or hashlib.sha256(path.read_bytes()).hexdigest() != expected:
            print("SHA-256 mismatch: " + name, file=sys.stderr)
            return 1
        count += 1
    print(f"PASS: {count} file SHA-256 entries match")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
