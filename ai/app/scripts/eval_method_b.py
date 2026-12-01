#!/usr/bin/env python3
"""Method-B retrieval evaluation + A/B fusions (M3, design §1.3/§1.6).

Consumes embedding files produced by the Rust `rag-embed` subcommand
(Qwen3-0.6B self-embeddings, tag "bqwen") and scripts/embed_e5.py
(multilingual-e5-small, tag "be5"), builds cosine-similarity rankings
in the same rag-eval output format as method A, then builds three
A+B rank fusions and scores ALL configurations with the unchanged
mechanical gold-chunk metrics of scripts/eval_retrieval.py.

Fusion definitions (fixed BEFORE any B result was inspected):
  F1  plain reciprocal-rank fusion (k=60) of the A and B rankings.
  F2  F1 with a same-language boost: each list's contribution for a
      chunk is multiplied by (1 + 0.5) when the chunk's language tag
      equals the query language, else by 1.0.
  F3  query-language-weighted RRF: the B list's contribution is
      weighted wB = 2.0 for English queries and 0.5 for Japanese
      queries (A always 1.0) — embeddings are expected to matter most
      exactly where method A is weakest (cross-language EN ranking),
      while JA trusts the stronger lexical ranking more.
Chunks absent from a list contribute 0 from that list (method A's list
only contains score>0 chunks; B ranks all 427 chunks).

Outputs: ranking files eval/results/m3_rag_{ja,en}_unified_<cfg>.json
and the metrics table eval/results/m3_method_b_metrics.json.
"""
import importlib.util
import json
import sys
from pathlib import Path

import numpy as np

spec = importlib.util.spec_from_file_location(
    "er", Path(__file__).resolve().parent / "eval_retrieval.py"
)
er = importlib.util.module_from_spec(spec)
spec.loader.exec_module(er)
APP = er.APP
RES = APP / "eval" / "results"
K_RRF = 60
LANG_BOOST = 0.5

ARMS = [
    ("bqwen", RES / "m3_embed_qwen.json"),
    ("be5", RES / "m3_embed_e5.json"),
]


def load_ranking(lang, fname):
    d = json.loads((RES / fname).read_text(encoding="utf-8"))
    return {row["id"]: [h["id"] for h in row["hits"]] for row in d["items"]}


def write_ranking(lang, method, rows):
    """rows: {item_id: (category, [(chunk_id, score), ...])}"""
    items = []
    for iid, (cat, hits) in rows.items():
        items.append({
            "id": iid, "category": cat,
            "hits": [{"id": cid, "score": round(float(s), 6), "coverage": 0.0}
                     for cid, s in hits],
        })
    fname = f"m3_rag_{lang}_unified_{method}.json"
    (RES / fname).write_text(json.dumps(
        {"index": "eval/rag_chunks_unified.json", "method": method, "items": items},
        ensure_ascii=False), encoding="utf-8")
    return fname


def main():
    chunks_meta = er.load_chunks("unified")
    chunk_lang = {cid: c["lang"] for cid, c in chunks_meta.items()}

    a_rank = {
        "ja": load_ranking("ja", "m3_rag_ja_unified_a.json"),
        "en": load_ranking("en", "m3_rag_en_unified_a.json"),
    }
    configs = [  # (lang, metrics-name, items_file, index_key, rag_file)
        ("ja", "unified_a", "eval_items.json", "unified", "results/m3_rag_ja_unified_a.json"),
        ("en", "unified_a", "eval_items_en.json", "unified", "results/m3_rag_en_unified_a.json"),
        ("ja", "unified_a_rrf", "eval_items.json", "unified", "results/m3_rag_ja_unified_arrf.json"),
        ("en", "unified_a_rrf", "eval_items_en.json", "unified", "results/m3_rag_en_unified_arrf.json"),
    ]

    for tag, emb_path in ARMS:
        if not emb_path.exists():
            print(f"skip {tag}: {emb_path} missing")
            continue
        emb = json.loads(emb_path.read_text(encoding="utf-8"))
        cids = [c["id"] for c in emb["chunks"]]
        cmat = np.array([c["vec"] for c in emb["chunks"]], dtype=np.float64)
        cmat /= (np.linalg.norm(cmat, axis=1, keepdims=True) + 1e-12)
        queries = {}
        for q in emb["queries"]:
            queries.setdefault(q["lang"], {})[q["id"]] = (
                q["category"], np.array(q["vec"], dtype=np.float64))
        for lang in ("ja", "en"):
            # --- B ranking by cosine similarity ---
            b_rows = {}
            b_rank = {}
            for iid, (cat, qv) in queries[lang].items():
                qn = qv / (np.linalg.norm(qv) + 1e-12)
                sims = cmat @ qn
                order = np.argsort(-sims)
                b_rows[iid] = (cat, [(cids[i], float(sims[i])) for i in order])
                b_rank[iid] = {cids[i]: r + 1 for r, i in enumerate(order)}
            write_ranking(lang, tag, b_rows)
            configs.append((lang, f"unified_{tag}",
                            "eval_items.json" if lang == "ja" else "eval_items_en.json",
                            "unified",
                            f"results/m3_rag_{lang}_unified_{tag}.json"))
            # --- fusions ---
            a_r = {iid: {cid: r + 1 for r, cid in enumerate(ids)}
                   for iid, ids in a_rank[lang].items()}
            w_b = 2.0 if lang == "en" else 0.5
            for ftag, use_boost, use_weight in [
                ("f1", False, False), ("f2", True, False), ("f3", False, True),
            ]:
                rows = {}
                for iid, (cat, _) in b_rows.items():
                    cand = set(b_rank[iid]) | set(a_r.get(iid, {}))
                    scored = []
                    for cid in cand:
                        s = 0.0
                        boost = (1.0 + LANG_BOOST) if (
                            use_boost and chunk_lang.get(cid) == lang) else 1.0
                        if cid in a_r.get(iid, {}):
                            s += boost / (K_RRF + a_r[iid][cid])
                        if cid in b_rank[iid]:
                            w = w_b if use_weight else 1.0
                            s += w * boost / (K_RRF + b_rank[iid][cid])
                        scored.append((cid, s))
                    scored.sort(key=lambda x: -x[1])
                    rows[iid] = (cat, scored)
                write_ranking(lang, f"{tag}{ftag}", rows)
                configs.append((lang, f"unified_{tag}{ftag}",
                                "eval_items.json" if lang == "ja" else "eval_items_en.json",
                                "unified",
                                f"results/m3_rag_{lang}_unified_{tag}{ftag}.json"))

    results = [er.metrics(*c) for c in configs]
    dest = RES / "m3_method_b_metrics.json"
    dest.write_text(json.dumps(results, ensure_ascii=False, indent=1), encoding="utf-8")
    for r in results:
        o = r["overall"]
        print(f"{r['lang']} {r['config']:18s} n={o['n']} cov={o['coverage']:.0%} "
              f"R@2={o['recall@2']:.0%} R@5={o['recall@5']:.0%} MRR={o['mrr']:.3f}")
        for cat, m in r["per_category"].items():
            if m:
                print(f"    {cat:8s} n={m['n']} R@2={m['recall@2']:.0%} "
                      f"R@5={m['recall@5']:.0%} MRR={m['mrr']:.3f}")
    print(f"-> {dest}")


if __name__ == "__main__":
    sys.exit(main())
