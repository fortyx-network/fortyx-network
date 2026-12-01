"""Verify the extracted source release on Windows or Linux."""
import hashlib
import json
from pathlib import Path


def main() -> int:
    root = Path(__file__).resolve().parents[1]
    manifest = json.loads((root / 'SOURCE_MANIFEST_SHA256.json').read_text(encoding='utf-8'))
    if manifest['algorithm'] != 'SHA-256' or not manifest['files']:
        print('Invalid release manifest')
        return 1
    failed = []
    for name, expected in manifest['files'].items():
        path = (root / name).resolve()
        if not path.is_relative_to(root) or not path.is_file():
            failed.append(name)
            continue
        with path.open('rb') as stream:
            actual = hashlib.file_digest(stream, 'sha256').hexdigest()
        if actual != expected:
            failed.append(name)
    if failed:
        for name in failed:
            print(f'FAILED: {name}')
        return 1
    print(f"SHA-256 verified: {len(manifest['files'])} release files")
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
