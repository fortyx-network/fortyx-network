#!/usr/bin/env python3
"""Per-item retrieval failure classification for M3-1.

For each language and configuration, classify every evaluable item
(network/fyx/json) into:
  delivered   gold chunk at rank <= 2 (what generation actually receives)
  near_miss   gold at rank 3..5
  deep_miss   gold in the index but ranked > 5 or score 0
  no_gold     no gold chunk exists in this index (coverage failure)
Also diffs JA unified-A against the M2 separate-legacy configuration
item by item (regressions / improvements, with the displacing chunks).
Reuses gold determination from eval_retrieval.py.
"""
import json
from pathlib import Path

import importlib.util

spec = importlib.util.spec_from_file_location(
    "er", Path(__file__).resolve().parent / "eval_retrieval.py"
)
er = importlib.util.module_from_spec(spec)
spec.loader.exec_module(er)

APP = er.APP


def classify(lang, items_file, index_key, rag_file):
    items = {i["id"]: i for i in json.loads((APP / items_file).read_text(encoding="utf-8"))}
    chunks = er.load_chunks(index_key)
    rag = json.loads((APP / "eval" / rag_file).read_text(encoding="utf-8"))
    out = {}
    for row in rag["items"]:
        item = items[row["id"]]
        if item["category"] not in er.EVALUABLE_CATS:
            # still record top hits for excluded categories (diagnostics)
            out[row["id"]] = {
                "category": item["category"], "excluded": True,
                "top": [(h["id"], h["source"]) for h in row["hits"][:2]],
            }
            continue
        gold = er.gold_ids(item, chunks)
        rank = None
        for pos, h in enumerate(row["hits"], start=1):
            if h["id"] in gold:
                rank = pos
                break
        if not gold:
            cls = "no_gold"
        elif rank is not None and rank <= 2:
            cls = "delivered"
        elif rank is not None and rank <= 5:
            cls = "near_miss"
        else:
            cls = "deep_miss"
        out[row["id"]] = {
            "category": item["category"], "class": cls, "gold_rank": rank,
            "n_gold": len(gold),
            "top": [(h["id"], h["source"]) for h in row["hits"][:2]],
        }
    return out


def main():
    res = {
        "ja_separate_legacy": classify("ja", "eval_items.json", "separate_ja",
                                       "results/m3_rag_ja_separate_legacy.json"),
        "en_separate_legacy": classify("en", "eval_items_en.json", "separate_en",
                                       "results/m3_rag_en_separate_legacy.json"),
        "ja_unified_a": classify("ja", "eval_items.json", "unified",
                                 "results/m3_rag_ja_unified_a.json"),
        "en_unified_a": classify("en", "eval_items_en.json", "unified",
                                 "results/m3_rag_en_unified_a.json"),
        "ja_unified_a_rrf": classify("ja", "eval_items.json", "unified",
                                     "results/m3_rag_ja_unified_arrf.json"),
        "en_unified_a_rrf": classify("en", "eval_items_en.json", "unified",
                                     "results/m3_rag_en_unified_arrf.json"),
    }
    dest = APP / "eval" / "results" / "m3_retrieval_classification.json"
    dest.write_text(json.dumps(res, ensure_ascii=False, indent=1), encoding="utf-8")
    from collections import Counter
    for name, rows in res.items():
        c = Counter(r.get("class", "excluded") for r in rows.values())
        print(name, dict(c))
    print("== JA regressions: separate_legacy delivered -> unified_a not delivered ==")
    for iid, r in res["ja_separate_legacy"].items():
        if r.get("class") == "delivered":
            u = res["ja_unified_a"][iid]
            if u.get("class") != "delivered":
                print(f"  {iid} ({r['category']}): gold_rank {r['gold_rank']} -> {u['gold_rank']} "
                      f"class={u['class']} unified_top={u['top']}")
    print("== EN unified_a_rrf delivered items ==")
    for iid, r in res["en_unified_a_rrf"].items():
        if r.get("class") == "delivered":
            print(f"  {iid} ({r['category']}): gold_rank={r['gold_rank']} top={r['top']}")
    print("== EN unified_a deep/no-gold items ==")
    for iid, r in res["en_unified_a"].items():
        if r.get("class") in ("deep_miss", "no_gold"):
            print(f"  {iid} ({r['category']}): gold_rank={r['gold_rank']} top={r['top']}")
    print(f"-> {dest}")


if __name__ == "__main__":
    main()
