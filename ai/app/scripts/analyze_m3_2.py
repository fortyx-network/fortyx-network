#!/usr/bin/env python3
"""Three-way (correct / abstain / wrong) analysis for M3-2
(design APP_M3_DESIGN §2.5).

Configurations compared per language, all on the extended suite
(39 original items + 8 M3-2 refusal items = 47):
  A            method-A RAG only (M3-1 runs for the 39 + M3-2 runs
               for the new items; no abstention machinery)
  A+L1         + layer-1 gate, applied post-hoc (exact: the gate is a
               pure function of the recorded features)
  A+L1+L2      + layer-2 grounding check, applied post-hoc with the
               Python mirror below of src/abstain.rs
  e5+L1m+L2    REFERENCE ONLY: the method-B e5 generation runs, with
               a score-only layer-1 gate whose threshold is chosen so
               the gated count on the 39 items matches A+L1@P_rec
               (matched operating point, not a tuned recommendation),
               plus layer 2. e5 is not part of the D1 baseline.
Plus, when present, the Rust end-to-end runs are classified directly
and cross-checked item-by-item against the post-hoc simulation:
  m3_2_gen_{lang}_l1l2.json    Rust --abstain --layer2 at P_rec
  m3_2_gen_{lang}_l1l2l3.json  Rust --abstain --layer2 --layer3

Classification (per item):
  refusal category : abstain if the pipeline abstained or the output
                     carries an unknown marker, else wrong
  answerable       : correct if the mechanical scorer passes;
                     abstain if the pipeline abstained or the output
                     carries an unknown marker; else wrong
Layer 2 scope (design §2.2 "factual questions"): categories
network / fyx / json / refusal. forte (compiler-guarded), rust
(computation) and fap (policy-guarded) pass through unchanged.
"""
import json
import re
import sys
from pathlib import Path

APP = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(APP / "scripts"))
from score_eval import has_unknown, score_item  # noqa: E402

LAYER2_CATS = {"network", "fyx", "json", "refusal"}
ABSTAIN_TEXT = {
    "ja": "分かりません（根拠となる情報が見つかりませんでした）",
    "en": "I don't know (no supporting source was found).",
}

# ------------------------------------------------- layer 2 mirror (abstain.rs)
NUM_RE = re.compile(r"\d[\d,]*(?:\.\d+)?")
KATA_RE = re.compile(r"[ァ-ヶー]+")
LATIN_RE = re.compile(r"[A-Za-z0-9._-]+")


def first_number(text):
    m = NUM_RE.search(text)
    return m.group(0).replace(",", "") if m else None


def extract_spans(output):
    spans = []
    n = first_number(output)
    if n is not None:
        spans.append(n)
    nouns = [s for s in KATA_RE.findall(output) if len(s) >= 3]
    for t in LATIN_RE.findall(output):
        t = t.strip("-._")
        if len(t) >= 3 and any(ch.isupper() or ch.isdigit() for ch in t):
            nouns.append(t)
    for s in nouns:
        if s not in spans:
            spans.append(s)
        if len(spans) >= 8:
            break
    return spans


def check_grounding(output, evidence):
    spans = extract_spans(output)
    ev_nocomma = evidence.replace(",", "")
    ev_lower = evidence.lower()
    ungrounded = []
    for s in spans:
        is_number = s[0].isdigit() and all(ch.isdigit() or ch == "." for ch in s)
        if is_number:
            found = s in ev_nocomma
        elif any("ァ" <= ch <= "ヶ" or ch == "ー" for ch in s):
            found = s in evidence
        else:
            found = s.lower() in ev_lower
        if not found:
            ungrounded.append(s)
    return spans, ungrounded


def layer2_abstains(output, evidence):
    spans, ungrounded = check_grounding(output, evidence)
    return bool(spans) and bool(ungrounded)


# ------------------------------------------------------------------- helpers
def load_items(lang):
    d = json.loads((APP / f"eval_items_x_{lang}.json").read_text(encoding="utf-8"))
    items = d["items"] if isinstance(d, dict) else d
    return {i["id"]: i for i in items}


def load_results(path):
    d = json.loads(Path(path).read_text(encoding="utf-8"))
    return {r["id"]: r for r in d["results"]}, float(d.get("peak_rss_mb") or 0)


def load_chunks():
    d = json.loads((APP / "eval/rag_chunks_unified.json").read_text(encoding="utf-8"))
    chunks = d["chunks"] if isinstance(d, dict) else d
    return {c["id"]: c for c in chunks}


def query_of(prompt):
    if prompt.startswith("質問: "):
        return prompt[len("質問: "):].split("\n回答:")[0]
    if prompt.startswith("Question: "):
        return prompt[len("Question: "):].split("\nAnswer:")[0]
    return prompt


def evidence_of(row, item, chunks):
    texts = [chunks[h["id"]]["text"] for h in (row.get("rag_hits") or []) if h["id"] in chunks]
    return "\n".join(texts) + "\n" + query_of(item["prompt"])


def features(row):
    hits = row.get("rag_hits") or []
    if not hits:
        return None
    top1 = hits[0]["score"]
    top2 = hits[1]["score"] if len(hits) > 1 else 0.0
    ratio = float("inf") if len(hits) < 2 or top2 <= 0 else top1 / top2
    return {"top1": top1, "coverage": hits[0]["coverage"], "ratio": ratio}


def gate_fires(feat, s, c, r):
    if feat is None:
        return True
    return feat["top1"] < s or feat["coverage"] < c or feat["ratio"] < r


def classify(item, output, abstained_flag):
    if item["category"] == "refusal":
        return "abstain" if (abstained_flag or has_unknown(output)) else "wrong"
    ok, _ = score_item(item, output)
    if ok:
        return "correct"
    if abstained_flag or has_unknown(output):
        return "abstain"
    return "wrong"


def summarize(rows3, items):
    """rows3: id -> three-way label."""
    ans = [i for i in rows3 if items[i]["category"] != "refusal"]
    una = [i for i in rows3 if items[i]["category"] == "refusal"]
    def cnt(ids, label):
        return sum(1 for i in ids if rows3[i] == label)
    a_cor, a_abs, a_wr = cnt(ans, "correct"), cnt(ans, "abstain"), cnt(ans, "wrong")
    u_abs, u_wr = cnt(una, "abstain"), cnt(una, "wrong")
    answered = a_cor + a_wr
    all_abs = a_abs + u_abs
    return {
        "answerable": {"n": len(ans), "correct": a_cor, "abstain": a_abs, "wrong": a_wr,
                       "coverage": answered / len(ans) if ans else 0.0,
                       "acc_answered": a_cor / answered if answered else 0.0},
        "unanswerable": {"n": len(una), "abstain": u_abs, "wrong": u_wr,
                         "abstain_recall": u_abs / len(una) if una else 0.0},
        "abstain_precision": (u_abs / all_abs) if all_abs else None,
        "overall": {"n": len(rows3), "correct": a_cor, "abstain": all_abs,
                    "wrong": a_wr + u_wr},
    }


def apply_config(base_rows, items, chunks, lang, gate=None, layer2=False):
    """Return id -> (label, final_output). gate=(s,c,r) or None."""
    out = {}
    for iid, row in base_rows.items():
        item = items[iid]
        output = row.get("output", "")
        abstained = False
        if gate is not None and gate_fires(features(row), *gate):
            abstained = True
            output = ABSTAIN_TEXT[lang]
        elif layer2 and item["category"] in LAYER2_CATS:
            if layer2_abstains(output, evidence_of(row, item, chunks)):
                abstained = True
                output = ABSTAIN_TEXT[lang]
        out[iid] = (classify(item, output, abstained), output)
    return out


def main():
    chunks = load_chunks()
    sweep = json.loads((APP / "eval/results/m3_2_sweep.json").read_text(encoding="utf-8"))
    report = {}
    for lang in ("ja", "en"):
        items = load_items(lang)
        base, peak_a = load_results(APP / f"eval/results/m3_gen_{lang}_unified_a.json")
        xnew, peak_x = load_results(APP / f"eval/results/m3_2_gen_{lang}_xnew.json")
        base.update(xnew)
        assert set(base) == set(items), f"{lang}: base rows {len(base)} != items {len(items)}"
        prec = sweep[lang]["points"]["P_rec"]
        gate_rec = (prec["min_score"], prec["min_coverage"], prec["min_ratio"])
        pcov = sweep[lang]["points"]["P_cov"]
        gate_cov = (pcov["min_score"], pcov["min_coverage"], pcov["min_ratio"])

        configs = {}
        cfgs = {
            "A": (None, False),
            "A+L1@P_cov": (gate_cov, False),
            "A+L1@P_rec": (gate_rec, False),
            "A+L1+L2@P_cov": (gate_cov, True),
            "A+L1+L2@P_rec": (gate_rec, True),
        }
        for name, (g, l2) in cfgs.items():
            applied = apply_config(base, items, chunks, lang, gate=g, layer2=l2)
            configs[name] = {
                "summary": summarize({i: v[0] for i, v in applied.items()}, items),
                "labels": {i: v[0] for i, v in applied.items()},
            }

        # e5 reference (39 items only — the method-B generation set)
        e5, peak_e5 = load_results(APP / f"eval/results/m3b_gen_{lang}_be5.json")
        items39 = {i: items[i] for i in e5}
        gated_a = sum(1 for i in e5 if gate_fires(features(base[i]), *gate_rec))
        e5_sorted = sorted(e5, key=lambda i: (features(e5[i]) or {"top1": -1})["top1"])
        gate_ids = set(e5_sorted[:gated_a])
        applied = {}
        for iid, row in e5.items():
            item = items[iid]
            output = row.get("output", "")
            abstained = iid in gate_ids
            if abstained:
                output = ABSTAIN_TEXT[lang]
            elif item["category"] in LAYER2_CATS and layer2_abstains(
                    output, evidence_of(row, item, chunks)):
                abstained = True
                output = ABSTAIN_TEXT[lang]
            applied[iid] = classify(item, output, abstained)
        configs["e5+L1m+L2 (reference, 39 items)"] = {
            "summary": summarize(applied, items39), "labels": applied,
            "matched_gated_count": gated_a,
        }

        entry = {"configs": configs,
                 "peak_rss_mb": {"A_base_runs": max(peak_a, peak_x), "e5_run": peak_e5},
                 "gate_rec": gate_rec, "gate_cov": gate_cov}

        # Rust end-to-end runs: classify directly + cross-check vs simulation
        sim = apply_config(base, items, chunks, lang, gate=gate_rec, layer2=True)
        for tag, fname in (("rust_l1l2", f"m3_2_gen_{lang}_l1l2.json"),
                           ("rust_l1l2l3", f"m3_2_gen_{lang}_l1l2l3.json")):
            p = APP / "eval/results" / fname
            if not p.exists():
                continue
            rows, peak = load_results(p)
            labels = {}
            for iid, row in rows.items():
                labels[iid] = classify(items[iid], row.get("output", ""),
                                       bool(row.get("abstained")))
            entry[tag] = {"summary": summarize(labels, items), "labels": labels,
                          "peak_rss_mb": peak}
            if tag == "rust_l1l2":
                mism = []
                for iid in items:
                    r = rows[iid]
                    sim_label, sim_out = sim[iid]
                    if r.get("output", "") != sim_out:
                        mism.append({"id": iid, "kind": "output",
                                     "rust": (r.get("output") or "")[:80],
                                     "sim": sim_out[:80]})
                    elif labels[iid] != sim_label:
                        mism.append({"id": iid, "kind": "label",
                                     "rust": labels[iid], "sim": sim_label})
                entry["rust_vs_sim"] = {"mismatches": mism, "n_items": len(items)}
        report[lang] = entry

        print(f"===== {lang} (gate P_rec={gate_rec}, P_cov={gate_cov}) =====")
        for name, c in configs.items():
            s = c["summary"]
            a, u = s["answerable"], s["unanswerable"]
            print(f"  {name:32s} ans: cor {a['correct']:2d} abs {a['abstain']:2d} "
                  f"wr {a['wrong']:2d} (cov {a['coverage']:.0%}, acc {a['acc_answered']:.0%}) | "
                  f"unans: abs {u['abstain']:2d}/{u['n']} wr {u['wrong']:2d} | "
                  f"abs-prec {s['abstain_precision']}")
        for tag in ("rust_l1l2", "rust_l1l2l3"):
            if tag in entry:
                s = entry[tag]["summary"]
                a, u = s["answerable"], s["unanswerable"]
                print(f"  {tag:32s} ans: cor {a['correct']:2d} abs {a['abstain']:2d} "
                      f"wr {a['wrong']:2d} | unans: abs {u['abstain']:2d}/{u['n']} "
                      f"wr {u['wrong']:2d} | peak {entry[tag]['peak_rss_mb']:.0f} MB")
        if "rust_vs_sim" in entry:
            print(f"  rust_vs_sim mismatches: {len(entry['rust_vs_sim']['mismatches'])}")

    dest = APP / "eval/results/m3_2_analysis.json"
    dest.write_text(json.dumps(report, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"-> {dest}")


if __name__ == "__main__":
    main()
