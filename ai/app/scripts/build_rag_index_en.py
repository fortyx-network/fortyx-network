#!/usr/bin/env python3
"""Build the English RAG chunk index (M2 addendum).

Mirrors build_rag_index.py exactly (same chunking: split on markdown
headings, pack paragraphs into <=700-char chunks), over the English
corpus: the eight English QA training-source documents AND the two
held-out English evaluation-source documents. Open-book by design,
same as the Japanese index; the corpus is stated here explicitly.
"""
import importlib.util
import json
from pathlib import Path

spec = importlib.util.spec_from_file_location(
    "rag_ja", Path(__file__).resolve().parent / "build_rag_index.py"
)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)  # provides chunk_doc(); its main() is not run

DOCS = Path.home() / "workspace" / "fortyx" / "app-current-20261120" / "docs"
FORTYXAI = Path.home() / "workspace" / "fortyx-ai"
EN_DOCS = [
    DOCS / "ARCHITECTURE.md",
    DOCS / "FORTYX_REBRAND_AND_FYX_GENESIS.md",
    DOCS / "FYX_SERVICES_V130.md",
    DOCS / "AMM_SWAP_20261118.md",
    DOCS / "TX_SLIM_DESIGN_20261118.md",
    DOCS / "STARK_POOL_V2_20261118.md",
    DOCS / "FORTE_LANGUAGE.md",
    FORTYXAI / "CONTINUAL_LEARNING_DESIGN.md",
    DOCS / "DANDELION_20261117.md",  # held-out eval source (open-book)
    DOCS / "P2P_BASE_20261117.md",  # held-out eval source (open-book)
]


def main():
    out = []
    for doc in EN_DOCS:
        text = doc.read_text(encoding="utf-8")
        for i, ch in enumerate(mod.chunk_doc(text)):
            out.append({"id": f"{doc.name}#{i}", "source": doc.name, "text": ch})
    dest = Path(__file__).resolve().parent.parent / "eval" / "rag_chunks_en.json"
    dest.parent.mkdir(exist_ok=True)
    dest.write_text(json.dumps(out, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"wrote {dest}: {len(out)} chunks from {len(EN_DOCS)} documents")
    from collections import Counter

    print(Counter(c["source"] for c in out))


if __name__ == "__main__":
    main()
