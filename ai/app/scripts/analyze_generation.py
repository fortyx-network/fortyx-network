#!/usr/bin/env python3
"""Hit-conditioned accuracy + item-level diffs vs M2 (M3-1, design §1.6).

For each M3 generation config, join the scored results with the gold
chunk sets (same mechanical determination as eval_retrieval.py) and the
rag_hits actually delivered to the model (recorded by cmd_eval):
  - accuracy over fact items (network/fyx/json) whose delivered top-2
    contained a gold chunk ("evidence delivered")
  - accuracy over fact items where it did not ("evidence missed")
This separates retrieval failure from generation failure on the SAME
runs. Also lists item-level pass flips against the M2 scored files.
"""
import importlib.util
import json
from pathlib import Path

spec = importlib.util.spec_from_file_location(
    "er", Path(__file__).resolve().parent / "eval_retrieval.py"
)
er = importlib.util.module_from_spec(spec)
spec.loader.exec_module(er)
APP = er.APP

CONFIGS = [
    ("ja", "unified_a", "eval_items.json", "results/m3_gen_ja_unified_a",
     "results/merged_q4_rag"),
    ("en", "unified_a", "eval_items_en.json", "results/m3_gen_en_unified_a",
     "results/mixq4_en_rag"),
    ("ja", "unified_a_rrf", "eval_items.json", "results/m3_gen_ja_unified_arrf",
     "results/merged_q4_rag"),
    ("en", "unified_a_rrf", "eval_items_en.json", "results/m3_gen_en_unified_arrf",
     "results/mixq4_en_rag"),
]


def load_scored(stem):
    d = json.loads((APP / "eval" / f"{stem}.scored.json").read_text(encoding="utf-8"))
    return {r["id"]: r["pass"] for r in d["details"]}, d


def main():
    chunks = er.load_chunks("unified")
    out = {}
    for lang, name, items_file, gen_stem, m2_stem in CONFIGS:
        items = {i["id"]: i for i in json.loads((APP / items_file).read_text(encoding="utf-8"))}
        gen = json.loads((APP / "eval" / f"{gen_stem}.json").read_text(encoding="utf-8"))
        passed, scored = load_scored(gen_stem)
        m2_passed, m2_scored = load_scored(m2_stem)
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
        flips_up = [i for i in passed if passed[i] and not m2_passed.get(i)]
        flips_down = [i for i in passed if not passed[i] and m2_passed.get(i)]
        out[f"{lang}_{name}"] = {
            "total": scored["total"], "m2_total": m2_scored["total"],
            "hallucination": scored["hallucination"],
            "fact_items_evidence_delivered": delivered,
            "fact_items_evidence_missed": missed,
            "flips_up_vs_m2": flips_up, "flips_down_vs_m2": flips_down,
            "peak_rss_mb": gen.get("peak_rss_mb"),
        }
        d, m = delivered, missed
        print(f"{lang} {name}: total {scored['total'][0]}/39 (M2 {m2_scored['total'][0]}/39) "
              f"| fact items: delivered {d['pass']}/{d['n']} "
              f"({d['pass']/max(d['n'],1):.0%}), missed {m['pass']}/{m['n']} "
              f"({m['pass']/max(m['n'],1):.0%}) | peak_rss={gen.get('peak_rss_mb')} MB")
        print(f"    flips up vs M2: {flips_up} | down: {flips_down}")
    dest = APP / "eval" / "results" / "m3_generation_analysis.json"
    dest.write_text(json.dumps(out, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"-> {dest}")


if __name__ == "__main__":
    main()
