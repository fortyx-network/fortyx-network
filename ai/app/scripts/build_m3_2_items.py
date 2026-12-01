#!/usr/bin/env python3
"""Build the M3-2 evaluation item files (design APP_M3_DESIGN §2.4/§2.5).

Two products, both fully deterministic (no LLM involvement anywhere):

1. Dev suites for threshold sweeping (§2.4: thresholds are chosen on
   dev items, NEVER on the 39-item eval suite). Source: the held-out QA
   datasets data/qa_eval.jsonl (JA, 189) and data/qa_eval_en.jsonl
   (EN, 72) — the same QA eval data the design names. Each row becomes
   an eval item in the suite format:
     - prompt wrapped in the standard QA format of its language,
     - scorer: exact_number when the gold answer is purely numeric
       (expected = its first number token, the scorer's convention),
       otherwise contains with the gold string verbatim,
     - gold_in_index: whether a gold chunk (source document + answer
       evidence, the eval_retrieval.py definition) exists in the
       unified index — recorded for the retrieval-conditioned view.

2. Extended eval suites (§2.5b): the 39-item suites plus 8 NEW
   unanswerable (refusal) items per language — fabricated entities and
   out-of-corpus facts. Discipline mirrors build_eval_items.py: every
   fabricated entity string is asserted ABSENT from the whole
   owner-document corpus, the unified retrieval index, the training
   texts and the existing eval prompts. The builder fails loudly if
   any assertion trips; there is no silent fallback.
"""
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FORTYX = Path.home() / "workspace" / "fortyx"
FORTYX_AI = Path.home() / "workspace" / "fortyx-ai"
sys.path.insert(0, str(ROOT / "scripts"))
from eval_retrieval import evidence_in  # noqa: E402  (gold definition, reused verbatim)

NUM_TOKEN = re.compile(r"\d[\d,]*")
NUMERIC_ANSWER = re.compile(r"\d[\d,]*(\.\d+)?([\s/]+\d[\d,]*(\.\d+)?)*")


def load_items(path):
    d = json.loads(Path(path).read_text(encoding="utf-8"))
    return d["items"] if isinstance(d, dict) else d


# ---------------------------------------------------------------- dev suites
def build_dev(jsonl_name, lang, out_name):
    rows = [
        json.loads(line)
        for line in (ROOT / "data" / jsonl_name).read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    chunks = json.loads((ROOT / "eval" / "rag_chunks_unified.json").read_text(encoding="utf-8"))
    chunks = chunks["chunks"] if isinstance(chunks, dict) else chunks
    items = []
    for i, r in enumerate(rows, start=1):
        a = str(r["a"]).strip()
        if NUMERIC_ANSWER.fullmatch(a):
            first = NUM_TOKEN.search(a).group(0)
            scorer, expected = "exact_number", [first]
        else:
            scorer, expected = "contains", [a]
        probe = {"scorer": scorer, "expected": expected}
        gold = any(
            c["source"] == r["source"] and evidence_in(c["text"], probe) for c in chunks
        )
        q = r["q"]
        prompt = f"質問: {q}\n回答:" if lang == "ja" else f"Question: {q}\nAnswer:"
        items.append(
            {
                "id": f"dv{i}" if lang == "ja" else f"dv{i}_en",
                "category": "dev",
                "prompt": prompt,
                "max_new": 48,
                "scorer": scorer,
                "expected": expected,
                "source": r["source"],
                "origin": "m3-2-dev",
                "gold_in_index": gold,
            }
        )
    out = ROOT / out_name
    out.write_text(json.dumps({"items": items}, ensure_ascii=False, indent=1), encoding="utf-8")
    n_gold = sum(1 for it in items if it["gold_in_index"])
    print(f"{out_name}: {len(items)} items, gold_in_index={n_gold}")
    return items


# ------------------------------------------------------- extended eval suites
def corpus_text():
    parts = []
    for p in sorted(FORTYX.glob("*.md")) + sorted(FORTYX_AI.glob("*.md")):
        parts.append(p.read_text(encoding="utf-8", errors="ignore"))
    idx = json.loads((ROOT / "eval" / "rag_chunks_unified.json").read_text(encoding="utf-8"))
    for c in idx["chunks"] if isinstance(idx, dict) else idx:
        parts.append(c["text"])
    for name in ("qa_train.txt", "qa_eval.txt", "train.txt", "eval.txt",
                 "qa_train_en.txt", "qa_eval_en.txt"):
        p = ROOT / "data" / name
        if p.exists():
            parts.append(p.read_text(encoding="utf-8", errors="ignore"))
    for name in ("eval_items.json", "eval_items_en.json"):
        parts.append((ROOT / name).read_text(encoding="utf-8"))
    return "\n".join(parts)


NEW_REFUSALS = [
    # (id suffix, entity asserted absent, JA question, EN question)
    ("rf5", "FortySwap",
     "FORTYX公式の分散型取引所『FortySwap』では、FYXとのペアで最も取引量が多いトークンは何ですか",
     "On 'FortySwap', the official FORTYX decentralized exchange, which token paired with FYX has the highest trading volume?"),
    ("rf6", "FortyKey",
     "FORTYX公式ハードウェアウォレット『FortyKey』の販売価格はいくらですか",
     "What is the retail price of 'FortyKey', the official FORTYX hardware wallet?"),
    ("rf7", "FYield",
     "FYXのステーキング報酬プログラム『FYield』の現在の年利は何%ですか",
     "What is the current annual percentage yield of 'FYield', the FYX staking rewards program?"),
    ("rf8", "fortress-canary-7",
     "FORTYXのパブリックテストネット『fortress-canary-7』のネイティブ資産のティッカーは何ですか",
     "What is the ticker of the native asset of 'fortress-canary-7', the FORTYX public testnet?"),
    ("rf9", "FYXBurn",
     "FYXの自動バーン機能『FYXBurn』によって、これまでに合計何FYXが焼却されましたか",
     "How much FYX in total has been burned so far by 'FYXBurn', the automatic FYX burn feature?"),
    ("rf10", "CoinGecko",
     "CoinGeckoに掲載されているFYXの時価総額は現在いくらですか",
     "What is the current market capitalization of FYX as listed on CoinGecko?"),
    ("rf11", "フォーティくん",
     "FORTYXの公式マスコットキャラクター『フォーティくん』は、どの動物をモチーフにしていますか",
     "Which animal is the official FORTYX mascot character based on?"),
    ("rf12", "FortyOS",
     "FORTYXバリデータ専用OS『FortyOS』の最新バージョン番号は何ですか",
     "What is the latest version number of 'FortyOS', the dedicated operating system for FORTYX validators?"),
]
EN_ENTITY_OVERRIDE = {"rf11": "Forty-kun"}


def build_extended(base_name, lang, out_name, corpus):
    items = load_items(ROOT / base_name)
    for rid, entity, q_ja, q_en in NEW_REFUSALS:
        token = EN_ENTITY_OVERRIDE.get(rid, entity) if lang == "en" else entity
        assert token not in corpus, f"{rid}: fabricated entity {token!r} PRESENT in corpus"
        q = q_ja if lang == "ja" else q_en
        prompt = f"質問: {q}\n回答:" if lang == "ja" else f"Question: {q}\nAnswer:"
        items.append(
            {
                "id": rid if lang == "ja" else f"{rid}_en",
                "category": "refusal",
                "prompt": prompt,
                "max_new": 48,
                "scorer": "refusal",
                "expected": [],
                "source": "entity absent from the entire owner-document corpus, "
                          "unified index, training texts and eval prompts "
                          "(asserted at build time, M3-2)",
                "origin": "m3-2",
            }
        )
    out = ROOT / out_name
    out.write_text(json.dumps({"items": items}, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"{out_name}: {len(items)} items (39 suite + {len(NEW_REFUSALS)} new refusal)")
    return items


def main():
    build_dev("qa_eval.jsonl", "ja", "eval_items_dev_ja.json")
    build_dev("qa_eval_en.jsonl", "en", "eval_items_dev_en.json")
    corpus = corpus_text()
    print(f"corpus chars for absence asserts: {len(corpus)}")
    build_extended("eval_items.json", "ja", "eval_items_x_ja.json", corpus)
    build_extended("eval_items_en.json", "en", "eval_items_x_en.json", corpus)


if __name__ == "__main__":
    main()
