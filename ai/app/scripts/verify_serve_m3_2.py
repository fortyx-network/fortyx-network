#!/usr/bin/env python3
"""Serve-path verification for the M3-2 abstention integration.

Starts `fortyx-ai-app serve` with the QA pipeline enabled
(--rag-index + --abstain 1 --abstain-preset recommended), drives the
extended M3-2 suite (47 items/language) through POST /api/generate in
the same shape cmd_eval produces (bare QA prompt + the item's
category + num_predict = item.max_new), records rows in cmd_eval's
output format, and classifies them with the unchanged M3-2 analysis
functions (analyze_m3_2.classify / summarize, which use
score_eval.py's mechanical scorer).

Usage:
  verify_serve_m3_2.py --bin <serve binary> --model <gguf path> \
      --port 11499 --langs ja,en --out eval/results/m3_2_serve_<tag>.json

The output file is rewritten after every item and existing rows are
skipped on re-run, so an interrupted verification resumes where it
stopped. Extra non-suite probes (bare out-of-scope questions) can be
appended with --probes probes.json (a list of {"id","prompt"}); they
are recorded but excluded from the suite classification.
"""
import argparse
import json
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

APP = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(APP / "scripts"))


def http_json(port, path, payload=None, timeout=900):
    url = f"http://127.0.0.1:{port}{path}"
    if payload is None:
        with urllib.request.urlopen(url, timeout=timeout) as r:
            return json.loads(r.read().decode("utf-8"))
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=data,
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode("utf-8"))


def wait_ready(port, proc, log_path, timeout=180):
    t0 = time.time()
    while time.time() - t0 < timeout:
        if proc.poll() is not None:
            raise RuntimeError(f"serve exited early rc={proc.returncode}; log: {log_path}")
        try:
            http_json(port, "/api/tags", timeout=5)
            return
        except Exception:
            time.sleep(2)
    raise RuntimeError("serve did not become ready in time")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin", required=True)
    ap.add_argument("--model", required=True)
    ap.add_argument("--port", type=int, required=True)
    ap.add_argument("--langs", default="ja,en")
    ap.add_argument("--out", required=True)
    ap.add_argument("--probes", default="")
    ap.add_argument("--preset", default="recommended")
    args = ap.parse_args()

    out_path = APP / args.out
    rows = {}
    if out_path.exists():
        prev = json.loads(out_path.read_text(encoding="utf-8"))
        for r in prev.get("results", []):
            rows[r["id"]] = r
        print(f"resuming: {len(rows)} rows already present", flush=True)

    log_path = out_path.with_suffix(".serve.log")
    cmd = [str(APP / args.bin) if not args.bin.startswith("/") else args.bin,
           "serve", "--port", str(args.port),
           "--model", args.model,
           "--rag-index", "eval/rag_chunks_unified.json",
           "--abstain", "1", "--abstain-preset", args.preset,
           "--mem-limit-mb", "4096"]
    log = open(log_path, "w", encoding="utf-8")
    proc = subprocess.Popen(cmd, cwd=APP, stdout=log, stderr=subprocess.STDOUT)
    try:
        wait_ready(args.port, proc, log_path)
        print(f"serve ready on :{args.port} model={args.model}", flush=True)

        def save():
            doc = {"backend": "serve", "model": args.model,
                   "abstain": {"preset": args.preset},
                   "results": [rows[k] for k in sorted(rows)]}
            out_path.write_text(json.dumps(doc, ensure_ascii=False, indent=1),
                                encoding="utf-8")

        jobs = []  # (row_id, category, prompt, max_new, is_probe)
        for lang in args.langs.split(","):
            d = json.loads((APP / f"eval_items_x_{lang}.json").read_text(encoding="utf-8"))
            items = d["items"] if isinstance(d, dict) else d
            for it in items:
                jobs.append((f"{lang}:{it['id']}", it["category"], it["prompt"],
                             int(it.get("max_new") or 48), False))
        if args.probes:
            for p in json.loads(Path(args.probes).read_text(encoding="utf-8")):
                jobs.append((f"probe:{p['id']}", None, p["prompt"], 48, True))

        for n, (rid, cat, prompt, max_new, is_probe) in enumerate(jobs, 1):
            if rid in rows:
                continue
            payload = {"prompt": prompt, "stream": False,
                       "options": {"num_predict": max_new}}
            if cat is not None:
                payload["category"] = cat
            t0 = time.time()
            resp = http_json(args.port, "/api/generate", payload)
            row = {"id": rid, "category": cat,
                   "output": resp.get("response", ""),
                   "abstained": bool(resp.get("abstained", False)),
                   "abstain_reason": resp.get("abstain_reason"),
                   "prompt_tokens": resp.get("prompt_eval_count", 0),
                   "gen_tokens": resp.get("eval_count", 0),
                   "rag_hits": resp.get("rag_hits"),
                   "gate_features": resp.get("gate_features"),
                   "probe": is_probe}
            if "raw_output" in resp:
                row["raw_output"] = resp["raw_output"]
            rows[rid] = row
            save()
            print(f"[{n}/{len(jobs)}] {rid} abstained={row['abstained']} "
                  f"reason={row['abstain_reason']} secs={time.time()-t0:.1f}",
                  flush=True)
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except Exception:
            proc.kill()
        log.close()

    # ---- classification with the unchanged M3-2 analysis functions
    from analyze_m3_2 import classify, summarize, load_items
    for lang in args.langs.split(","):
        items = load_items(lang)
        labels = {}
        for iid, item in items.items():
            row = rows.get(f"{lang}:{iid}")
            if row is None:
                print(f"{lang}: MISSING row for {iid}")
                continue
            labels[iid] = classify(item, row["output"], bool(row["abstained"]))
        s = summarize(labels, items)
        a, u = s["answerable"], s["unanswerable"]
        print(f"== {lang}: answerable correct {a['correct']} abstain {a['abstain']} "
              f"wrong {a['wrong']} | unanswerable abstain {u['abstain']}/{u['n']} "
              f"wrong {u['wrong']} | abstain_precision {s['abstain_precision']}")
    print(f"results -> {out_path}")


if __name__ == "__main__":
    main()
