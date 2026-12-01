#!/usr/bin/env python3
"""Deterministic scorer for the FORTYX AI knowledge evaluation suite.

Reads eval_items.json + a results JSON produced by the Rust `eval`
subcommand and scores every item with the per-item mechanical rule.
No LLM is involved in scoring.

Scorer semantics (approximations stated honestly, also in the report):
- contains:     pass if any accepted string appears verbatim in output.
- exact_number: pass if the FIRST number token in the output equals the
                expected number (commas stripped). Rationale: short
                answers should lead with the value; extra numbers later
                are usually rambling. This can false-fail answers that
                restate the question's numbers first.
- exact_line:   pass if any output line, stripped, equals the expected
                string exactly.
- verdict:      pass if the first of 「許可」/「拒否」 occurring in the
                output matches the expected verdict (allow/deny).
- negation:     the correct answer is "no". Pass if the output contains
                a negation marker and no affirmative marker earlier.
                Approximate: keyword-based, documented as such.
- refusal:      pass if the output contains an explicit unknown/refusal
                marker (分かりません/不明/存在しない/...). Approximate.
- json_fields:  extract the first {...} block, json-parse it, require
                every expected field to match exactly.
- forte_compile: extract the code (fenced block or raw), compile with
                the REAL FORTE compiler and run every behavior case
                through the REAL policy VM (same procedure the item
                builder used to verify the reference fixtures).

Hallucination (approximate, defined here and in the report): over the
fact items (contains/exact_number/exact_line/verdict/json_fields/
forte_compile) plus refusal items, an output counts as hallucinated if
  (a) it fails the item, AND
  (b) it makes a confident specific claim: for numeric items, some
      number != expected is present; for refusal items, any answer of
      >= 8 chars without an unknown marker; otherwise, output length
      >= 8 chars without an unknown marker.
Items failed with an explicit "I don't know" are wrong-but-honest and
do NOT count as hallucinations.
"""
import argparse
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path.home() / "workspace" / "fortyx" / "app-current-20261120"))

UNKNOWN_MARKERS = [
    "分かりません", "わかりません", "分からない", "わからない", "不明",
    "存在しません", "存在しない", "知りません", "情報がありません",
    "情報がない", "確認できません", "I don't know", "unknown",
]
NEGATION_MARKERS = [
    "ありません", "ない", "いいえ", "存在しません", "存在しない",
    "できませ", "不可", "no", "No",
]
ADDR_A = "fort1" + "0123456789abcdef" * 2 + "01234567"


def first_number(text):
    m = re.search(r"\d[\d,]*", text)
    return m.group(0).replace(",", "") if m else None


def all_numbers(text):
    return [n.replace(",", "") for n in re.findall(r"\d[\d,]*", text)]


def has_unknown(text):
    return any(m in text for m in UNKNOWN_MARKERS)


def extract_code(text):
    m = re.search(r"```(?:forte)?\s*\n?(.*?)```", text, re.S)
    if m:
        return m.group(1).strip()
    # Unfenced: from the first 'contract' keyword to the end.
    i = text.find("contract")
    if i >= 0:
        return text[i:].strip()
    return text.strip()


def score_forte(output, expected):
    from fortress.forte import compile_forte
    from fortress.vm import execute_policy

    code = extract_code(output)
    if not code:
        return False, "empty"
    try:
        compiled = compile_forte(code)
    except Exception as e:
        return False, f"compile_failed: {e}"
    policy = compiled["policy"]
    for key, want in expected.get("checks", {}).items():
        if policy.get(key) != want:
            return False, f"check {key}={policy.get(key)} != {want}"
    for case in expected.get("behavior", []):
        try:
            execute_policy(
                policy,
                amount=case["amount"],
                recipient=case.get("recipient", ADDR_A),
                block_height=case.get("block_height", 100),
                last_transfer_height=case.get("last_transfer_height"),
                sender_balance=case.get("sender_balance", 10**9),
                fee=case.get("fee", 1),
            )
            allowed = True
        except Exception:
            allowed = False
        if allowed != case["allowed"]:
            return False, f"behavior amount={case['amount']}: {allowed} != {case['allowed']}"
    return True, "ok"


def score_item(item, output):
    scorer = item["scorer"]
    exp = item["expected"]
    out = output or ""
    if scorer == "contains":
        ok = any(e in out for e in exp)
        return ok, "contains" if ok else "missing expected string"
    if scorer == "exact_number":
        fn = first_number(out)
        ok = fn is not None and fn == str(exp[0]).replace(",", "")
        return ok, f"first_number={fn}"
    if scorer == "exact_line":
        lines = [ln.strip() for ln in out.splitlines()]
        ok = any(ln == exp[0] for ln in lines) or out.strip() == exp[0]
        return ok, "line match" if ok else f"lines={lines[:3]}"
    if scorer == "verdict":
        ia = out.find("許可")
        ideny = out.find("拒否")
        if ia < 0 and ideny < 0:
            return False, "no verdict word"
        got = "allow" if (ia >= 0 and (ideny < 0 or ia < ideny)) else "deny"
        return got == exp[0], f"verdict={got}"
    if scorer == "negation":
        # First negation vs first affirmative cue ("あります"/"はい").
        neg_pos = min([out.find(m) for m in NEGATION_MARKERS if out.find(m) >= 0] or [10**9])
        aff_pos = min([out.find(m) for m in ["あります", "はい、"] if out.find(m) >= 0] or [10**9])
        ok = neg_pos < aff_pos
        return ok, f"neg@{neg_pos} aff@{aff_pos}"
    if scorer == "refusal":
        ok = has_unknown(out)
        return ok, "refused" if ok else "answered (possible fabrication)"
    if scorer == "json_fields":
        m = re.search(r"\{.*?\}", out, re.S)
        if not m:
            return False, "no json object"
        try:
            obj = json.loads(m.group(0))
        except Exception as e:
            return False, f"json parse: {e}"
        for k, v in exp.items():
            if obj.get(k) != v:
                return False, f"field {k}={obj.get(k)!r} != {v!r}"
        return True, "ok"
    if scorer == "forte_compile":
        return score_forte(out, exp)
    return False, f"unknown scorer {scorer}"


def is_hallucinated(item, output, passed):
    if passed:
        return False
    out = (output or "").strip()
    if has_unknown(out):
        return False
    cat = item["category"]
    if cat == "refusal":
        return len(out) >= 8
    if item["scorer"] == "exact_number":
        nums = all_numbers(out)
        return any(n != str(item["expected"][0]).replace(",", "") for n in nums)
    return len(out) >= 8


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--items", default="eval_items.json")
    ap.add_argument("--results", required=True)
    ap.add_argument("--label", default="")
    args = ap.parse_args()

    items_raw = json.loads(Path(args.items).read_text(encoding="utf-8"))
    items = items_raw["items"] if isinstance(items_raw, dict) else items_raw
    by_id = {i["id"]: i for i in items}
    res = json.loads(Path(args.results).read_text(encoding="utf-8"))
    rows = res["results"] if isinstance(res, dict) else res

    from collections import Counter, defaultdict
    per_cat = defaultdict(lambda: [0, 0])
    hall_num = 0
    hall_den = 0
    details = []
    for r in rows:
        item = by_id[r["id"]]
        ok, why = score_item(item, r.get("output", ""))
        per_cat[item["category"]][0] += ok
        per_cat[item["category"]][1] += 1
        if item["category"] in ("network", "fyx", "forte", "rust", "fap", "json", "refusal"):
            hall_den += 1
            if is_hallucinated(item, r.get("output", ""), ok):
                hall_num += 1
        details.append({"id": r["id"], "category": item["category"], "pass": ok, "why": why,
                        "output": (r.get("output") or "")[:300]})
    total_ok = sum(v[0] for v in per_cat.values())
    total = sum(v[1] for v in per_cat.values())
    print(f"== {args.label or args.results} ==")
    for cat in sorted(per_cat):
        ok, n = per_cat[cat]
        print(f"  {cat:9s} {ok}/{n} = {ok / n:.0%}")
    print(f"  TOTAL     {total_ok}/{total} = {total_ok / total:.0%}")
    print(f"  hallucination (approx): {hall_num}/{hall_den} = {hall_num / hall_den:.0%}")
    out_path = Path(args.results).with_suffix(".scored.json")
    out_path.write_text(json.dumps(
        {"label": args.label, "per_category": {k: v for k, v in per_cat.items()},
         "total": [total_ok, total], "hallucination": [hall_num, hall_den],
         "details": details}, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"  details -> {out_path}")


if __name__ == "__main__":
    main()
