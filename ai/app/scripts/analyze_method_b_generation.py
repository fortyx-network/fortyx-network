#!/usr/bin/env python3
"""Hit-conditioned accuracy for the M3 method-B generation runs.

Same method as scripts/analyze_generation.py (M3-1): join each scored
generation run with the mechanically determined gold chunk sets and the
rag_hits actually delivered to the model, and split fact-item accuracy
into "evidence delivered" vs "evidence missed", so retrieval gains and
generation behaviour stay separated. Each config is also compared
item-by-item against the M2 best config and the M3-1 method-A config.

CONFIGS is filled in after the retrieval metrics decide which fusion
(if any) earns a generation run; entries are
(lang, name, items_file, gen_stem, m2_stem, m3a_stem).
"""
import importlib.util
import json
import sys
from pathlib import Path

spec = importlib.util.spec_from_file_location(
    "er", Path(__file__).resolve().parent / "eval_retrieval.py"
)
er = importlib.util.module_from_spec(spec)
spec.loader.exec_module(er)
APP = er.APP

CONFIGS = [
    ("ja", "unified_be5", "eval_items.json", "results/m3b_gen_ja_be5",
     "results/merged_q4_rag", "results/m3_gen_ja_unified_a"),
    ("en", "unified_be5", "eval_items_en.json", "results/m3b_gen_en_be5",
     "results/mixq4_en_rag", "results/m3_gen_en_unified_a"),
    ("ja", "unified_be5f1", "eval_items.json", "results/m3b_gen_ja_be5f1",
     "results/merged_q4_rag", "results/m3_gen_ja_unified_a"),
]


def load_scored(stem):
    d = json.loads((APP / "eval" / f"{stem}.scored.json").read_text(encoding="utf-8"))
    return {r["id"]: r["pass"] for r in d["details"]}, d


def main():
    chunks = er.load_chunks("unified")
    out = {}
    for lang, name, items_file, gen_stem, m2_stem, m3a_stem in CONFIGS:
        items = {i["id"]: i for i in json.loads((APP / items_file).read_text(encoding="utf-8"))}
        gen = json.loads((APP / "eval" / f"{gen_stem}.json").read_text(encoding="utf-8"))
        passed, scored = load_scored(gen_stem)
        m2_passed, m2_scored = load_scored(m2_stem)
        a_passed, a_scored = load_scored(m3a_stem)
        delivered = {"pass": 0, "n": 0}
        missed = {"pass": 0, "n": 0}
        for r in gen["results"]:
            item = items[r["id"]]
            if item["category"] not in er.EVALUABLE_CATS:
                continue
            gold = er.gold_ids(item, chunks)
            hit_ids = {h["id"] for h in r.get("rag_hits", [])}
            bucket = delivered if (gold & hit_ids) else missed
            bucket["n"] += 1
            bucket["pass"] += 1 if passed[r["id"]] else 0
        out[f"{lang}_{name}"] = {
            "total": scored["total"], "m2_total": m2_scored["total"],
            "m3a_total": a_scored["total"],
            "hallucination": scored["hallucination"],
            "fact_items_evidence_delivered": delivered,
            "fact_items_evidence_missed": missed,
            "flips_up_vs_m2": [i for i in passed if passed[i] and not m2_passed.get(i)],
            "flips_down_vs_m2": [i for i in passed if not passed[i] and m2_passed.get(i)],
            "flips_up_vs_m3a": [i for i in passed if passed[i] and not a_passed.get(i)],
            "flips_down_vs_m3a": [i for i in passed if not passed[i] and a_passed.get(i)],
            "peak_rss_mb": gen.get("peak_rss_mb"),
        }
        d, m = delivered, missed
        print(f"{lang} {name}: total {scored['total'][0]}/39 "
              f"(M2 {m2_scored['total'][0]}/39, M3-A {a_scored['total'][0]}/39) "
              f"| fact: delivered {d['pass']}/{d['n']} "
              f"({d['pass'] / max(d['n'], 1):.0%}), missed {m['pass']}/{m['n']} "
              f"({m['pass'] / max(m['n'], 1):.0%}) | peak_rss={gen.get('peak_rss_mb')} MB")
    dest = APP / "eval" / "results" / "m3_method_b_generation_analysis.json"
    dest.write_text(json.dumps(out, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"-> {dest}")


if __name__ == "__main__":
    sys.exit(main())
