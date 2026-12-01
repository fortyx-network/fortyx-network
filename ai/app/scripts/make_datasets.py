#!/usr/bin/env python3
"""Build train/eval datasets for the FORTYX AI applied-track LoRA smoke test.

Sources are the project owner's own FORTYX documents (no external data, no
LLM-generated text). Train and eval excerpts come from *different* documents,
and disjointness is verified mechanically:
  - SHA-256 of every normalized non-empty line must be disjoint, and
  - SHA-256 of every 50-character shingle must be disjoint.
Outputs data/train.txt, data/eval.txt and data/PROVENANCE.md.
"""
import hashlib
import pathlib
import sys

ROOT = pathlib.Path.home() / "workspace" / "fortyx"
OUT = pathlib.Path.home() / "workspace" / "fortyx-ai" / "app" / "data"

# (source file, start line, end line) — 1-based, inclusive. Chosen as prose
# sections (not tables of hashes) so the text is natural language.
TRAIN_SOURCES = [
    ("DEVELOPMENT_POLICY_20261128.md", 1, 60),
    ("CHAIN_LINEAGE.md", 1, 60),
]
EVAL_SOURCES = [
    ("PERFORMANCE_STATUS_20261128.md", 1, 60),
    ("MULTIHOST_READINESS_20261128.md", 1, 60),
]


def excerpt(relpath: str, lo: int, hi: int) -> str:
    lines = (ROOT / relpath).read_text(encoding="utf-8").splitlines()
    kept = []
    for line in lines[lo - 1 : hi]:
        # Drop markdown table rows: they are mostly syntax/numbers, are not
        # useful language-model text, and their shared syntax (separator
        # rows, column patterns) would create spurious train/eval overlap.
        if line.lstrip().startswith("|"):
            continue
        kept.append(line)
    return "\n".join(kept).strip() + "\n"


def line_hashes(text: str) -> set:
    out = set()
    for line in text.splitlines():
        norm = " ".join(line.split())
        if len(norm) >= 8:
            out.add(hashlib.sha256(norm.encode()).hexdigest())
    return out


def shingle_hashes(text: str, n: int = 50) -> set:
    flat = " ".join(text.split())
    return {
        hashlib.sha256(flat[i : i + n].encode()).hexdigest()
        for i in range(max(0, len(flat) - n + 1))
    }


def main() -> int:
    train = "\n".join(excerpt(*s) for s in TRAIN_SOURCES)
    eval_ = "\n".join(excerpt(*s) for s in EVAL_SOURCES)

    lh_t, lh_e = line_hashes(train), line_hashes(eval_)
    sh_t, sh_e = shingle_hashes(train), shingle_hashes(eval_)
    line_overlap = lh_t & lh_e
    shingle_overlap = sh_t & sh_e
    print(f"train: {len(train)} chars, {len(lh_t)} hashed lines, {len(sh_t)} shingles")
    print(f"eval : {len(eval_)} chars, {len(lh_e)} hashed lines, {len(sh_e)} shingles")
    print(f"line overlap: {len(line_overlap)}, shingle(50ch) overlap: {len(shingle_overlap)}")
    if line_overlap or shingle_overlap:
        print("ERROR: train/eval overlap detected", file=sys.stderr)
        return 1

    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "train.txt").write_text(train, encoding="utf-8")
    (OUT / "eval.txt").write_text(eval_, encoding="utf-8")

    def sha(p: pathlib.Path) -> str:
        return hashlib.sha256(p.read_bytes()).hexdigest()

    prov = ["# Dataset provenance (LoRA smoke test, milestone 1)\n"]
    prov.append(
        "All text is excerpted from the project owner's own FORTYX documents "
        "under `~/workspace/fortyx/`. No external data and no LLM-generated "
        "text is used. Train and eval come from different documents and were "
        "verified disjoint by SHA-256 line hashes and 50-char shingle hashes "
        "(0 overlaps).\n"
    )
    prov.append("## Train sources")
    for rel, lo, hi in TRAIN_SOURCES:
        prov.append(f"- `{rel}` lines {lo}-{hi} (file sha256: {sha(ROOT / rel)})")
    prov.append("## Eval sources (held out, never trained on)")
    for rel, lo, hi in EVAL_SOURCES:
        prov.append(f"- `{rel}` lines {lo}-{hi} (file sha256: {sha(ROOT / rel)})")
    prov.append("## Output files")
    for name in ("train.txt", "eval.txt"):
        prov.append(f"- `{name}` sha256: {sha(OUT / name)}")
    prov.append(
        f"- line-hash overlap: 0 ({len(lh_t)} train / {len(lh_e)} eval hashed lines)"
    )
    prov.append(
        f"- 50-char shingle overlap: 0 ({len(sh_t)} train / {len(sh_e)} eval shingles)"
    )
    (OUT / "PROVENANCE.md").write_text("\n".join(prov) + "\n", encoding="utf-8")
    print("wrote data/train.txt, data/eval.txt, data/PROVENANCE.md")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
