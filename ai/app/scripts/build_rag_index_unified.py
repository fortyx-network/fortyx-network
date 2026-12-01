#!/usr/bin/env python3
"""Build the UNIFIED JA+EN RAG chunk index (M3-1, design APP_M3_DESIGN §1.2).

Merges the two M2 corpora into a single chunk store:
- JA corpus: the 7 documents of build_rag_index.py
- EN corpus: the 10 documents of build_rag_index_en.py
Chunking is byte-identical to M2 (same chunk_doc: markdown-heading split,
paragraph packing into <=700-char chunks).

M3 additions, per the design:
- Deduplication by CONTENT HASH (sha256 of the chunk text), not by file
  name. FORTE_LANGUAGE.md appears in both corpora; identical chunks are
  kept once. The surviving copy keeps the id/source of its first
  occurrence (JA corpus is processed first).
- Every chunk carries metadata {id, source, lang, heading, text}:
  - lang: deterministic CJK-ratio rule (no human/LLM judgement):
    cjk / (cjk + latin letters) >= 0.20 -> "ja", else "en".
  - heading: the chunk's first line if it is a markdown heading, else "".
- The file records the corpus manifest (per-document sha256 and chunk
  counts) so evaluation results can name the exact index version.

Deterministic. No LLM involvement anywhere.
"""
import hashlib
import importlib.util
import json
import re
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent


def load_mod(name, fname):
    spec = importlib.util.spec_from_file_location(name, HERE / fname)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


ja_mod = load_mod("rag_ja", "build_rag_index.py")  # DOCS + chunk_doc
en_mod = load_mod("rag_en", "build_rag_index_en.py")  # EN_DOCS

CJK_RE = re.compile(r"[぀-ヿ㐀-䶿一-鿿ｦ-ﾝ]")
LATIN_RE = re.compile(r"[A-Za-z]")
HEAD_RE = re.compile(r"^#{1,4}\s+(.*)$")


def lang_of(text: str) -> str:
    cjk = len(CJK_RE.findall(text))
    latin = len(LATIN_RE.findall(text))
    denom = cjk + latin
    if denom == 0:
        return "en"
    return "ja" if cjk / denom >= 0.20 else "en"


def heading_of(text: str) -> str:
    first = text.split("\n", 1)[0].strip()
    m = HEAD_RE.match(first)
    return m.group(1).strip() if m else ""


def main():
    docs = [("ja", p) for p in ja_mod.DOCS] + [("en", p) for p in en_mod.EN_DOCS]
    seen = {}  # content hash -> kept chunk
    chunks = []
    manifest = []
    dropped = []
    for corpus_lang, path in docs:
        raw = path.read_bytes()
        file_hash = hashlib.sha256(raw).hexdigest()
        text = raw.decode("utf-8")
        doc_chunks = ja_mod.chunk_doc(text)
        kept = 0
        for i, ch in enumerate(doc_chunks):
            h = hashlib.sha256(ch.encode("utf-8")).hexdigest()
            cid = f"{path.name}#{i}"
            if h in seen:
                dropped.append(
                    {"dropped_id": cid, "source": path.name, "kept_id": seen[h]["id"]}
                )
                continue
            chunk = {
                "id": cid,
                "source": path.name,
                "lang": lang_of(ch),
                "heading": heading_of(ch),
                "text": ch,
            }
            seen[h] = chunk
            chunks.append(chunk)
            kept += 1
        manifest.append(
            {
                "source": path.name,
                "corpus": corpus_lang,
                "sha256": file_hash,
                "chunks_total": len(doc_chunks),
                "chunks_kept": kept,
            }
        )

    out = {
        "version": "m3-unified-1",
        "chunking": "headings + paragraph pack <=700 chars (identical to M2)",
        "dedup": "sha256 of chunk text, first occurrence kept (JA corpus first)",
        "lang_rule": "cjk/(cjk+latin) >= 0.20 -> ja else en",
        "corpus": manifest,
        "duplicates_dropped": dropped,
        "chunks": chunks,
    }
    dest = HERE.parent / "eval" / "rag_chunks_unified.json"
    dest.write_text(json.dumps(out, ensure_ascii=False, indent=1), encoding="utf-8")
    total = sum(m["chunks_total"] for m in manifest)
    print(f"wrote {dest}")
    print(f"chunks: {total} before dedup -> {len(chunks)} after ({len(dropped)} dropped)")
    print("by source:", dict(Counter(c["source"] for c in chunks)))
    print("by lang tag:", dict(Counter(c["lang"] for c in chunks)))
    for d in dropped:
        print("  dup:", d["dropped_id"], "== kept", d["kept_id"])


if __name__ == "__main__":
    main()
