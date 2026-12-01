#!/usr/bin/env python3
"""Build the RAG chunk index over the owner's FORTYX documents.

Corpus (stated explicitly, open-book by design): exactly the seven
documents the QA datasets were extracted from — the five training-source
documents AND the two held-out evaluation documents. Retrieval is an
inference-time mechanism; including the eval-source documents is the
point of RAG (the model may look facts up instead of memorizing them),
and the milestone report states this corpus openly.

Chunks: split on markdown headings, then pack paragraphs into chunks of
at most ~700 chars (long sections are cut at paragraph boundaries, then
hard-cut). Each chunk records its source file. Deterministic.
"""
import json
import re
from pathlib import Path

FORTYX = Path.home() / "workspace" / "fortyx"
FORTYXAI = Path.home() / "workspace" / "fortyx-ai"

DOCS = [
    FORTYX / "DEVELOPMENT_POLICY_20261128.md",
    FORTYX / "CHAIN_LINEAGE.md",
    FORTYX / "MULTIHOST_PLAN_V2_20261128.md",
    FORTYX / "app-v182-src" / "docs" / "FORTE_LANGUAGE.md",
    FORTYXAI / "FORTYX_AI_FEASIBILITY_20261128.md",
    FORTYX / "PERFORMANCE_STATUS_20261128.md",
    FORTYX / "MULTIHOST_READINESS_20261128.md",
]

MAX_CHARS = 700


def chunk_doc(text: str):
    # Split into sections by headings, keep heading with its body.
    parts = re.split(r"(?m)^(#{1,4} .+)$", text)
    sections = []
    cur_head = ""
    # parts alternates: pre, head, body, head, body...
    if parts and not parts[0].startswith("#"):
        if parts[0].strip():
            sections.append(("", parts[0]))
        parts = parts[1:]
    for i in range(0, len(parts) - 1, 2):
        sections.append((parts[i], parts[i + 1]))
    if cur_head:
        pass
    chunks = []
    for head, body in sections:
        body = body.strip()
        if not body and not head:
            continue
        text_block = (head + "\n" + body).strip() if head else body
        if len(text_block) <= MAX_CHARS:
            if len(text_block) >= 40:
                chunks.append(text_block)
            continue
        # Pack paragraphs.
        paras = [p.strip() for p in re.split(r"\n\s*\n", text_block) if p.strip()]
        buf = head.strip()
        for p in paras:
            if buf and len(buf) + len(p) + 1 > MAX_CHARS:
                if len(buf) >= 40:
                    chunks.append(buf)
                buf = p
            else:
                buf = (buf + "\n" + p) if buf else p
            while len(buf) > MAX_CHARS:
                chunks.append(buf[:MAX_CHARS])
                buf = buf[MAX_CHARS:]
        if len(buf) >= 40:
            chunks.append(buf)
    return chunks


def main():
    out = []
    for doc in DOCS:
        text = doc.read_text(encoding="utf-8")
        for i, ch in enumerate(chunk_doc(text)):
            out.append({"id": f"{doc.name}#{i}", "source": doc.name, "text": ch})
    dest = Path(__file__).resolve().parent.parent / "eval" / "rag_chunks.json"
    dest.parent.mkdir(exist_ok=True)
    dest.write_text(json.dumps(out, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"wrote {dest}: {len(out)} chunks from {len(DOCS)} documents")
    from collections import Counter
    print(Counter(c["source"] for c in out))


if __name__ == "__main__":
    main()
