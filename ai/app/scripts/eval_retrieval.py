#!/usr/bin/env python3
"""Retrieval metrics for M3-1 (design APP_M3_DESIGN §1.6).

Consumes the ranked hit lists produced by the Rust `rag-eval` subcommand
(the same code path as generation-time retrieval) and computes
Recall@2 / Recall@5 / MRR per language and category.

Gold chunks are determined MECHANICALLY, per item, per index:
  gold(chunk) := chunk.source is one of the item's source documents
                 AND the chunk text contains the item's expected evidence.
Evidence by scorer:
  - contains:     any expected string, verbatim.
  - exact_number: any number token in the chunk equals the expected
                  number (commas stripped on both sides).
  - json_fields:  any expected scalar value whose string rendering is
                  >= 4 chars (numbers also tried comma-formatted).
Evaluable items: categories network / fyx / json (19 per language) —
the document-fact items. forte_compile (code generation), rust
(computed answers), fap verdict/negation (code semantics) and refusal
(absent entities) have no gold chunk by construction and are excluded
from retrieval metrics; they remain in the generation suite.

Conventions: Recall/MRR denominators are ALL evaluable items (an item
whose gold is absent from the index counts as a miss). Coverage (share
of evaluable items with >= 1 gold chunk in the index) is reported
alongside, plus recall over covered items only, so index absence and
ranking failure stay distinguishable.
"""
import json
import re
import sys
from pathlib import Path

APP = Path(__file__).resolve().parent.parent

INDEX_FILES = {
    "separate_ja": APP / "eval" / "rag_chunks.json",
    "separate_en": APP / "eval" / "rag_chunks_en.json",
    "unified": APP / "eval" / "rag_chunks_unified.json",
}

CONFIGS = [
    ("ja", "separate_legacy", "eval_items.json", "separate_ja",
     "results/m3_rag_ja_separate_legacy.json"),
    ("en", "separate_legacy", "eval_items_en.json", "separate_en",
     "results/m3_rag_en_separate_legacy.json"),
    ("ja", "unified_legacy", "eval_items.json", "unified",
     "results/m3_rag_ja_unified_legacy.json"),
    ("en", "unified_legacy", "eval_items_en.json", "unified",
     "results/m3_rag_en_unified_legacy.json"),
    ("ja", "unified_a", "eval_items.json", "unified",
     "results/m3_rag_ja_unified_a.json"),
    ("en", "unified_a", "eval_items_en.json", "unified",
     "results/m3_rag_en_unified_a.json"),
    ("ja", "unified_a_rrf", "eval_items.json", "unified",
     "results/m3_rag_ja_unified_arrf.json"),
    ("en", "unified_a_rrf", "eval_items_en.json", "unified",
     "results/m3_rag_en_unified_arrf.json"),
]

EVALUABLE_CATS = {"network", "fyx", "json"}
NUM_RE = re.compile(r"\d[\d,]*")
DOC_RE = re.compile(r"[A-Z0-9_]+\.md")


def load_chunks(key):
    raw = json.loads(INDEX_FILES[key].read_text(encoding="utf-8"))
    chunks = raw["chunks"] if isinstance(raw, dict) else raw
    return {c["id"]: c for c in chunks}


def evidence_in(text, item):
    scorer = item["scorer"]
    exp = item["expected"]
    if scorer == "contains":
        return any(e in text for e in exp)
    if scorer == "exact_number":
        want = str(exp[0]).replace(",", "")
        return any(tok.replace(",", "") == want for tok in NUM_RE.findall(text))
    if scorer == "json_fields":
        for v in exp.values():
            s = str(v)
            cands = [s]
            if isinstance(v, (int, float)) and abs(v) >= 1000:
                cands.append(f"{v:,}")
            if any(len(c) >= 4 and c in text for c in cands):
                return True
        return False
    return False


def gold_ids(item, chunks):
    docs = set(DOC_RE.findall(item["source"]))
    return {
        cid
        for cid, c in chunks.items()
        if c["source"] in docs and evidence_in(c["text"], item)
    }


def metrics(lang, name, items_file, index_key, rag_file):
    items = {i["id"]: i for i in json.loads((APP / items_file).read_text(encoding="utf-8"))}
    chunks = load_chunks(index_key)
    rag = json.loads((APP / "eval" / rag_file).read_text(encoding="utf-8"))
    rows = []
    for row in rag["items"]:
        item = items[row["id"]]
        if item["category"] not in EVALUABLE_CATS:
            continue
        gold = gold_ids(item, chunks)
        rank = None
        for pos, h in enumerate(row["hits"], start=1):
            if h["id"] in gold:
                rank = pos
                break
        rows.append(
            {
                "id": row["id"], "category": item["category"],
                "n_gold": len(gold), "gold_rank": rank,
                "top1_score": row["hits"][0]["score"] if row["hits"] else 0.0,
                "top1_id": row["hits"][0]["id"] if row["hits"] else None,
            }
        )

    def agg(sub):
        n = len(sub)
        if n == 0:
            return None
        cov = [r for r in sub if r["n_gold"] > 0]
        r2 = sum(1 for r in sub if r["gold_rank"] and r["gold_rank"] <= 2) / n
        r5 = sum(1 for r in sub if r["gold_rank"] and r["gold_rank"] <= 5) / n
        mrr = sum(1.0 / r["gold_rank"] for r in sub if r["gold_rank"]) / n
        r2c = (
            sum(1 for r in cov if r["gold_rank"] and r["gold_rank"] <= 2) / len(cov)
            if cov else 0.0
        )
        return {
            "n": n, "coverage": len(cov) / n, "recall@2": r2, "recall@5": r5,
            "mrr": mrr, "recall@2_covered": r2c,
        }

    out = {"lang": lang, "config": name, "overall": agg(rows), "per_category": {}, "items": rows}
    for cat in sorted(EVALUABLE_CATS):
        out["per_category"][cat] = agg([r for r in rows if r["category"] == cat])
    return out


def main():
    results = [metrics(*c) for c in CONFIGS]
    dest = APP / "eval" / "results" / "m3_retrieval_metrics.json"
    dest.write_text(json.dumps(results, ensure_ascii=False, indent=1), encoding="utf-8")
    for r in results:
        o = r["overall"]
        print(
            f"{r['lang']} {r['config']:16s} n={o['n']} coverage={o['coverage']:.0%} "
            f"R@2={o['recall@2']:.0%} R@5={o['recall@5']:.0%} MRR={o['mrr']:.3f} "
            f"R@2(covered)={o['recall@2_covered']:.0%}"
        )
        for cat, m in r["per_category"].items():
            if m:
                print(
                    f"    {cat:8s} n={m['n']} cov={m['coverage']:.0%} "
                    f"R@2={m['recall@2']:.0%} R@5={m['recall@5']:.0%} MRR={m['mrr']:.3f}"
                )
    print(f"-> {dest}")


if __name__ == "__main__":
    sys.exit(main())
