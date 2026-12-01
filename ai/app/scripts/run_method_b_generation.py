#!/usr/bin/env python3
"""Resumable generation driver for the M3 method-B runs.

The sandbox cell has restarted twice during this evaluation, killing
detached processes. cmd_eval writes results incrementally and accepts
an --ids filter, so this driver tracks completed item ids per config
(in the main output and in a temp output), runs only the missing ids,
and merges. Re-invoking it after a kill resumes where things stopped.

Configs: B-e5 and B-e5+F1 fusion, both languages — the configurations
whose retrieval results motivate a generation check. The B-qwen arms
are intentionally not generation-tested: the D1 adoption criterion is
retrieval-based (design §1.6/D1), and B-qwen retrieval is at or below
method A on every metric (EN Recall@2/@5 = 0%/0%, so its delivered-
evidence set is empty by construction).
"""
import json
import subprocess
import sys
import time
from pathlib import Path

APP = Path("/home/hatch/workspace/fortyx-ai/app")
BIN = APP / "target/release/fortyx-ai-app"
IDX = "eval/rag_chunks_unified.json"
LOG = APP / "eval/results/m3b_gen_driver2.log"

CONFIGS = [
    ("ja", "be5", "eval_items.json", "merged/merged_q4_k_m.gguf"),
    ("en", "be5", "eval_items_en.json", "merged_mix/merged_q4_k_m.gguf"),
    ("ja", "be5f1", "eval_items.json", "merged/merged_q4_k_m.gguf"),
    ("en", "be5f1", "eval_items_en.json", "merged_mix/merged_q4_k_m.gguf"),
]


def log(msg):
    with LOG.open("a", encoding="utf-8") as f:
        f.write(f"{time.strftime('%H:%M:%S')} {msg}\n")


def collect(out_path):
    res, peak, meta = {}, 0.0, {}
    for p in [out_path, Path(str(out_path) + ".tmp.json")]:
        if p.exists():
            try:
                d = json.loads(p.read_text(encoding="utf-8"))
            except Exception:
                continue
            for r in d.get("results", []):
                res[r["id"]] = r
            peak = max(peak, float(d.get("peak_rss_mb") or 0))
            meta = {k: d.get(k) for k in
                    ("backend", "model", "adapter", "rag", "rag_index",
                     "rag_method", "rag_ranking") if k in d}
    return res, peak, meta


def main():
    for lang, cfg, items_file, model in CONFIGS:
        items = json.loads((APP / items_file).read_text(encoding="utf-8"))
        if isinstance(items, dict):
            items = items["items"]
        all_ids = [i["id"] for i in items]
        out_path = APP / f"eval/results/m3b_gen_{lang}_{cfg}.json"
        ranking = f"eval/results/m3_rag_{lang}_unified_{cfg}.json"
        res, peak, meta = collect(out_path)
        missing = [i for i in all_ids if i not in res]
        log(f"{lang} {cfg}: {len(res)}/{len(all_ids)} done, {len(missing)} missing")
        attempts = 0
        while missing and attempts < 6:
            attempts += 1
            tmp = Path(str(out_path) + ".tmp.json")
            cmd = [str(BIN), "eval", "--items", items_file, "--model", model,
                   "--rag-index", IDX, "--rag-ranking", ranking,
                   "--ids", ",".join(missing), "--out", str(tmp)]
            with (APP / f"eval/results/m3b_gen_{lang}_{cfg}.log").open("a") as lf:
                rc = subprocess.run(cmd, cwd=APP, stdout=lf,
                                    stderr=subprocess.STDOUT).returncode
            res, peak, meta = collect(out_path)
            new_missing = [i for i in all_ids if i not in res]
            log(f"{lang} {cfg}: attempt {attempts} rc={rc} -> "
                f"{len(res)}/{len(all_ids)} done")
            if len(new_missing) == len(missing):
                log(f"{lang} {cfg}: NO PROGRESS, giving up on this config")
                break
            missing = new_missing
        merged = dict(meta)
        merged.update({
            "peak_rss_mb": peak, "partial": bool(missing),
            "results": [res[i] for i in all_ids if i in res],
        })
        out_path.write_text(json.dumps(merged, ensure_ascii=False, indent=1),
                            encoding="utf-8")
        tmp = Path(str(out_path) + ".tmp.json")
        if tmp.exists():
            tmp.unlink()
        if not missing:
            r = subprocess.run(
                [sys.executable, "scripts/score_eval.py", "--items", items_file,
                 "--results", str(out_path), "--label", f"m3b_{lang}_{cfg}"],
                cwd=APP, capture_output=True, text=True)
            log(f"{lang} {cfg}: scored rc={r.returncode}")
            log(r.stdout.strip().replace("\n", " | "))
        else:
            log(f"{lang} {cfg}: INCOMPLETE, missing={missing}")
    log("driver2 finished")


if __name__ == "__main__":
    main()
