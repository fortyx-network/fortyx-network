#!/usr/bin/env python3
"""English QA dataset builder (milestone 2, owner addendum 2026-11-29).

Same rules as the Japanese builder (make_qa_datasets.py): QA pairs are
produced ONLY by deterministic extraction from document structure
(markdown tables, bold-lead bullets, section headings, bold numeric
spans) with fixed question templates. Every answer is a verbatim span
of the source document. No LLM-generated text is used anywhere.

Differences from the Japanese builder: English question templates,
English sentence splitting, and the output format
"Question: ...\\nAnswer: ...". Sources are the owner's English
documents (app-current-20261120/docs and fortyx-ai design memos).
Train/eval are split by document; overlap is verified mechanically
(normalized line hashes + 50-char shingles) within the English sets
and cross-checked against the Japanese train/eval texts (the English
side yields on any collision).
"""
import hashlib
import json
import random
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DOCS = Path.home() / "workspace" / "fortyx" / "app-current-20261120" / "docs"
FORTYXAI = Path.home() / "workspace" / "fortyx-ai"

TRAIN_SOURCES = [
    DOCS / "ARCHITECTURE.md",
    DOCS / "FORTYX_REBRAND_AND_FYX_GENESIS.md",
    DOCS / "FYX_SERVICES_V130.md",
    DOCS / "AMM_SWAP_20261118.md",
    DOCS / "TX_SLIM_DESIGN_20261118.md",
    DOCS / "STARK_POOL_V2_20261118.md",
    DOCS / "FORTE_LANGUAGE.md",
    FORTYXAI / "CONTINUAL_LEARNING_DESIGN.md",
]
EVAL_SOURCES = [
    DOCS / "DANDELION_20261117.md",
    DOCS / "P2P_BASE_20261117.md",
]

MAX_TRAIN = 420
MAX_EVAL = 220


def clean(s: str) -> str:
    s = s.replace("**", "").replace("`", "")
    s = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", s)
    return re.sub(r"\s+", " ", s).strip()


def first_sentence(s: str) -> str:
    s = clean(s)
    parts = re.split(r"(?<=[.!?])\s+", s)
    out = parts[0] if parts else s
    if len(out) < 10 and len(parts) > 1:
        out = parts[0] + " " + parts[1]
    return out.strip()


def is_hashlike(s: str) -> bool:
    return bool(re.fullmatch(r"[0-9a-f]{44,}", s.strip()))


def extract_tables(lines, srcname):
    pairs = []
    i = 0
    while i < len(lines):
        line = lines[i]
        if line.strip().startswith("|") and i + 1 < len(lines) and re.match(
            r"^\s*\|[\s:|-]+\|\s*$", lines[i + 1]
        ):
            header = [clean(c) for c in line.strip().strip("|").split("|")]
            i += 2
            while i < len(lines) and lines[i].strip().startswith("|"):
                cells = [clean(c) for c in lines[i].strip().strip("|").split("|")]
                if len(cells) == len(header) and len(cells) >= 3:
                    subject = cells[0]
                    if 2 <= len(subject) <= 40:
                        for h, v in zip(header[1:], cells[1:]):
                            if 1 <= len(v) <= 100 and not is_hashlike(v) and h:
                                pairs.append(
                                    {
                                        "q": f"What is the {h} of {subject}?",
                                        "a": v,
                                        "source": srcname,
                                        "pattern": "table",
                                        "lang": "en",
                                    }
                                )
                i += 1
            continue
        i += 1
    return pairs


BOLD_LEAD = re.compile(r"^\s*[-*]\s*\*\*(.+?)\*\*\s*[:—–-]\s*(.+)$")
BOLD_LEAD2 = re.compile(r"^\s*[-*]\s*\*\*(.+?)\*\*\s+(.+)$")


def extract_bold_bullets(lines, srcname):
    pairs = []
    for line in lines:
        m = BOLD_LEAD.match(line) or BOLD_LEAD2.match(line)
        if not m:
            continue
        term, body = clean(m.group(1)), first_sentence(m.group(2))
        if 2 <= len(term) <= 45 and 10 <= len(body) <= 180:
            pairs.append(
                {
                    "q": f"What is {term}?",
                    "a": body,
                    "source": srcname,
                    "pattern": "bold-def",
                    "lang": "en",
                }
            )
    return pairs


def extract_headings(lines, srcname):
    pairs = []
    heading = None
    for line in lines:
        hm = re.match(r"^#{2,3}\s+(.+)$", line)
        if hm:
            heading = clean(hm.group(1))
            heading = re.sub(r"^\d+(\.\d+)*\.?\s*", "", heading).strip()
            continue
        if heading and line.strip() and not line.strip().startswith(
            ("|", "-", "*", "#", "```", ">")
        ):
            sent = first_sentence(line)
            if 20 <= len(sent) <= 200 and len(heading) >= 3:
                pairs.append(
                    {
                        "q": f"Tell me about {heading}",
                        "a": sent,
                        "source": srcname,
                        "pattern": "heading",
                        "lang": "en",
                    }
                )
            heading = None
    return pairs


BOLD_SPAN = re.compile(r"\*\*([^*]{1,60})\*\*")


def extract_cloze(lines, srcname):
    pairs = []
    for line in lines:
        s = line.strip()
        if s.startswith(("|", "#", "```", ">")) or len(s) < 20 or len(s) > 220:
            continue
        for m in BOLD_SPAN.finditer(s):
            span = clean(m.group(1))
            if not re.search(r"\d", span) or is_hashlike(span):
                continue
            blank = clean(s[: m.start()] + "____" + s[m.end():])
            if 15 <= len(blank) <= 200 and 1 <= len(span) <= 40:
                pairs.append(
                    {
                        "q": f"Fill in the blank with the correct value: {blank}",
                        "a": span,
                        "source": srcname,
                        "pattern": "cloze",
                        "lang": "en",
                    }
                )
            break  # one cloze per line
    return pairs


def extract(path: Path):
    srcname = path.name
    text = path.read_text(encoding="utf-8")
    lines = text.splitlines()
    pairs = []
    pairs += extract_tables(lines, srcname)
    pairs += extract_bold_bullets(lines, srcname)
    pairs += extract_headings(lines, srcname)
    pairs += extract_cloze(lines, srcname)
    seen = set()
    out = []
    for p in pairs:
        key = re.sub(r"\s+", "", p["q"])
        if key in seen:
            continue
        seen.add(key)
        out.append(p)
    return out


def norm_lines(text: str):
    return {
        hashlib.sha256(re.sub(r"\s+", " ", ln).strip().encode()).hexdigest()
        for ln in text.splitlines()
        if ln.strip()
    }


def shingles(text: str, n=50):
    t = re.sub(r"\s+", "", text)
    return {
        hashlib.sha256(t[i : i + n].encode()).hexdigest()
        for i in range(max(0, len(t) - n + 1))
    }


def to_text(pairs, seed):
    blocks = [f"Question: {p['q']}\nAnswer: {p['a']}" for p in pairs]
    rng = random.Random(seed)
    rng.shuffle(blocks)
    return "\n\n".join(blocks) + "\n"


def main():
    train_pairs, eval_pairs = [], []
    for p in TRAIN_SOURCES:
        got = extract(p)
        print(f"train src {p.name}: {len(got)} pairs")
        train_pairs += got
    for p in EVAL_SOURCES:
        got = extract(p)
        print(f"eval  src {p.name}: {len(got)} pairs")
        eval_pairs += got
    train_pairs = train_pairs[:MAX_TRAIN]
    eval_pairs = eval_pairs[:MAX_EVAL]

    ja_train_text = (ROOT / "data" / "qa_train.txt").read_text(encoding="utf-8")
    ja_eval_text = (ROOT / "data" / "qa_eval.txt").read_text(encoding="utf-8")

    # EN train must not collide with JA eval (both feed/measure the
    # mixed run); EN eval must not collide with EN train or JA train.
    train_text = to_text(train_pairs, 44)
    ja_eval_hashes = norm_lines(ja_eval_text)
    ja_eval_sh = shingles(ja_eval_text)
    kept, dropped = [], 0
    for p in train_pairs:
        block = f"Question: {p['q']}\nAnswer: {p['a']}"
        if norm_lines(block) & ja_eval_hashes or shingles(block) & ja_eval_sh:
            dropped += 1
            continue
        kept.append(p)
    print(f"en train pairs dropped for JA-eval overlap: {dropped}")
    train_pairs = kept
    train_text = to_text(train_pairs, 44)

    ref_hashes = norm_lines(train_text) | norm_lines(ja_train_text)
    ref_sh = shingles(train_text) | shingles(ja_train_text)
    kept, dropped = [], 0
    for p in eval_pairs:
        block = f"Question: {p['q']}\nAnswer: {p['a']}"
        if norm_lines(block) & ref_hashes or shingles(block) & ref_sh:
            dropped += 1
            continue
        kept.append(p)
    print(f"en eval pairs dropped for overlap: {dropped}")
    eval_pairs = kept
    eval_text = to_text(eval_pairs, 45)

    lo = len(norm_lines(train_text) & norm_lines(eval_text))
    so = len(shingles(train_text) & shingles(eval_text))
    print(f"pairs: train={len(train_pairs)} eval={len(eval_pairs)}")
    print(f"en overlap: lines={lo} shingles50={so}")
    if lo or so:
        print("ERROR: train/eval overlap detected; not writing files", file=sys.stderr)
        sys.exit(1)

    data = ROOT / "data"
    (data / "qa_train_en.jsonl").write_text(
        "".join(json.dumps(p, ensure_ascii=False) + "\n" for p in train_pairs),
        encoding="utf-8",
    )
    (data / "qa_eval_en.jsonl").write_text(
        "".join(json.dumps(p, ensure_ascii=False) + "\n" for p in eval_pairs),
        encoding="utf-8",
    )
    (data / "qa_train_en.txt").write_text(train_text, encoding="utf-8")
    (data / "qa_eval_en.txt").write_text(eval_text, encoding="utf-8")

    # Mixed training text: JA train + EN train, deterministically shuffled.
    ja_pairs = [
        json.loads(ln)
        for ln in (data / "qa_train.jsonl").read_text(encoding="utf-8").splitlines()
        if ln.strip()
    ]
    mix_blocks = [f"質問: {p['q']}\n回答: {p['a']}" for p in ja_pairs]
    mix_blocks += [f"Question: {p['q']}\nAnswer: {p['a']}" for p in train_pairs]
    random.Random(46).shuffle(mix_blocks)
    (data / "qa_train_mix.txt").write_text("\n\n".join(mix_blocks) + "\n", encoding="utf-8")

    prov = [
        "# QA dataset provenance — English (milestone 2 addendum)",
        "",
        "All QA pairs were produced by `scripts/make_qa_datasets_en.py` using ONLY",
        "deterministic extraction from document structure (markdown tables,",
        "bold-lead bullets, section headings, bold numeric spans) with fixed",
        "English question templates. Every answer is a verbatim span of the",
        "source document. No LLM-generated text is used anywhere.",
        "",
        "## Sources",
        "",
    ]
    for p in TRAIN_SOURCES:
        prov.append(
            f"- train: `{p}` sha256 {hashlib.sha256(p.read_bytes()).hexdigest()}"
        )
    for p in EVAL_SOURCES:
        prov.append(
            f"- eval (held out): `{p}` sha256 {hashlib.sha256(p.read_bytes()).hexdigest()}"
        )
    prov += ["", "## Pair counts by (source, pattern)", ""]
    from collections import Counter

    for (src, pat), n in sorted(
        Counter((p["source"], p["pattern"]) for p in train_pairs + eval_pairs).items()
    ):
        prov.append(f"- {src} / {pat}: {n}")
    prov += [
        "",
        f"train pairs: {len(train_pairs)}, eval pairs: {len(eval_pairs)}",
        "Overlap: EN train/eval line-hash and 50-char shingle overlap = 0",
        "(verified in-script); EN train also checked against the Japanese",
        "eval text and EN eval against both train texts (collisions dropped).",
        "Mixed training file data/qa_train_mix.txt = JA train pairs + EN train",
        "pairs, shuffled with a fixed seed.",
    ]
    (data / "QA_PROVENANCE_EN.md").write_text("\n".join(prov) + "\n", encoding="utf-8")
    print("wrote data/qa_train_en.*, data/qa_eval_en.*, data/qa_train_mix.txt, data/QA_PROVENANCE_EN.md")


if __name__ == "__main__":
    main()
