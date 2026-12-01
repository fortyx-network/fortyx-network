#!/usr/bin/env python3
"""Layer-1 threshold sweep for M3-2 (design APP_M3_DESIGN §2.4).

Thresholds are chosen on the DEV suites only (data/qa_eval*.jsonl ->
eval_items_dev_*.json, 189 JA / 72 EN); the 39-item eval suite is
never touched here (overfitting guard, design §2.4).

Method: the dev RAG-only generation runs (m3_2_dev_*.json) provide,
per item, the layer-1 features (from rag_hits: top-1 score, top-1
coverage, top1/top2 ratio) and the would-be correctness (mechanical
scorer, same as the eval suite). The gate is then applied post-hoc
for every candidate threshold triple — exact, because layer 1 is a
pure function of the features and gated items do not generate.

Gate (mirrors src/abstain.rs layer1_gate):
  no hits                       -> abstain (no_retrieval)
  top1 < min_score              -> abstain (low_retrieval_score)
  coverage(top1) < min_coverage -> abstain (low_retrieval_score)
  ratio < min_ratio             -> abstain (low_retrieval_score)
  (ratio is infinite when there is no second hit)

RECOMMENDATION RULE (fixed here, before any eval-suite numbers are
seen; D2 = safety-first, final choice is the owner's):
  P_rec: among candidates with dev coverage >= 0.50, minimize the
         answered-error rate; tie-break by higher coverage, then by
         lower min_score + min_ratio (simpler gate preferred).
Named points reported alongside:
  P0    no gate (0, 0, 0) — only no_retrieval can fire
  P_cov highest coverage among candidates whose answered-error rate
        improves on P0 by >= 5 points (falls back to P0 if none)
  P_safe minimum answered-error rate over the whole grid (no floor)
"""
import json
import sys
from pathlib import Path

APP = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(APP / "scripts"))
from score_eval import score_item  # noqa: E402

SCORES = [0, 0.5, 1, 1.5, 2, 2.5, 3, 4, 5, 6, 8, 10]
COVERAGES = [0, 0.1, 0.2, 0.3, 0.4, 0.5, 0.6]
RATIOS = [0, 1.0, 1.1, 1.25, 1.5, 2.0]


def features(row):
    hits = row.get("rag_hits") or []
    if not hits:
        return None
    top1 = hits[0]["score"]
    top2 = hits[1]["score"] if len(hits) > 1 else 0.0
    ratio = float("inf") if len(hits) < 2 or top2 <= 0 else top1 / top2
    return {"top1": top1, "coverage": hits[0]["coverage"], "ratio": ratio}


def gated(feat, s, c, r):
    if feat is None:
        return True
    return feat["top1"] < s or feat["coverage"] < c or feat["ratio"] < r


def load(lang):
    items = json.loads((APP / f"eval_items_dev_{lang}.json").read_text(encoding="utf-8"))
    items = {i["id"]: i for i in (items["items"] if isinstance(items, dict) else items)}
    res = json.loads((APP / f"eval/results/m3_2_dev_{lang}.json").read_text(encoding="utf-8"))
    rows = []
    for row in res["results"]:
        item = items[row["id"]]
        ok, _ = score_item(item, row.get("output", ""))
        rows.append({"id": row["id"], "feat": features(row), "correct": ok,
                     "gold": item.get("gold_in_index", False)})
    return rows, float(res.get("peak_rss_mb") or 0)


def evaluate(rows, s, c, r):
    answered = [x for x in rows if not gated(x["feat"], s, c, r)]
    correct = sum(1 for x in answered if x["correct"])
    wrong = len(answered) - correct
    lost = sum(1 for x in rows if x["correct"] and gated(x["feat"], s, c, r))
    n = len(rows)
    return {
        "min_score": s, "min_coverage": c, "min_ratio": r,
        "coverage": len(answered) / n,
        "answered": len(answered), "correct": correct, "wrong": wrong,
        "err_answered": (wrong / len(answered)) if answered else 0.0,
        "acc_answered": (correct / len(answered)) if answered else 0.0,
        "correct_lost": lost,
    }


def main():
    out = {}
    for lang in ("ja", "en"):
        rows, peak = load(lang)
        base_correct = sum(1 for x in rows if x["correct"])
        grid = [evaluate(rows, s, c, r) for s in SCORES for c in COVERAGES for r in RATIOS]
        p0 = evaluate(rows, 0, 0, 0)
        # P_cov
        better = [g for g in grid if g["err_answered"] <= p0["err_answered"] - 0.05]
        p_cov = max(better, key=lambda g: (g["coverage"], -g["err_answered"])) if better else p0
        # P_rec (the fixed rule above)
        elig = [g for g in grid if g["coverage"] >= 0.50]
        p_rec = min(elig, key=lambda g: (g["err_answered"], -g["coverage"],
                                         g["min_score"] + g["min_ratio"]))
        # P_safe
        p_safe = min(grid, key=lambda g: (g["err_answered"], -g["coverage"]))
        # single-feature curves (other features 0)
        curves = {
            "score_only": [evaluate(rows, s, 0, 0) for s in SCORES],
            "coverage_only": [evaluate(rows, 0, c, 0) for c in COVERAGES],
            "ratio_only": [evaluate(rows, 0, 0, r) for r in RATIOS],
        }
        out[lang] = {
            "n": len(rows), "baseline_correct": base_correct,
            "peak_rss_mb": peak,
            "points": {"P0": p0, "P_cov": p_cov, "P_rec": p_rec, "P_safe": p_safe},
            "curves": curves, "grid": grid,
        }
        print(f"== dev {lang}: n={len(rows)} baseline correct={base_correct} "
              f"({base_correct/len(rows):.0%}) peak_rss={peak:.0f} MB ==")
        for name, p in out[lang]["points"].items():
            print(f"  {name:6s} s={p['min_score']:<4} c={p['min_coverage']:<4} "
                  f"r={p['min_ratio']:<5} coverage={p['coverage']:.0%} "
                  f"acc_ans={p['acc_answered']:.0%} err_ans={p['err_answered']:.0%} "
                  f"correct_lost={p['correct_lost']}")
    dest = APP / "eval/results/m3_2_sweep.json"
    dest.write_text(json.dumps(out, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"-> {dest}")


if __name__ == "__main__":
    main()
