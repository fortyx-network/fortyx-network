#!/usr/bin/env python3
"""Resumable generation driver for the M3-2 RAG-only base runs.

Produces the raw generations that the abstention layers are then
applied to (post-hoc sweep/analysis) and against which the Rust
end-to-end abstention runs are verified:

  - dev suites (threshold sweeping, design §2.4): 189 JA + 72 EN items
  - the 8 new refusal items per language (design §2.5b); the original
    39 items reuse the M3-1 unified-A runs unchanged (same binary
    behaviour, greedy, fresh load per item, labelled context).

cmd_eval writes results incrementally and accepts --ids, so this
driver tracks completed ids per config and re-invokes it for the
missing ones only; re-running the driver after a kill resumes.
All runs: unified index, method A, merged Q4 (JA) / mixed merged Q4
(EN), resource guard defaults (4,096 MB) inside cmd_eval.
"""
import json
import subprocess
import sys
import time
from pathlib import Path

APP = Path("/home/hatch/workspace/fortyx-ai/app")
BIN = APP / "target/release/fortyx-ai-app"
IDX = "eval/rag_chunks_unified.json"
LOG = APP / "eval/results/m3_2_driver.log"

NEW_REFUSAL_IDS = [f"rf{i}" for i in range(5, 13)]

CONFIGS = [
    # (tag, items file, model, only-ids or None, out name)
    ("dev_ja", "eval_items_dev_ja.json", "merged/merged_q4_k_m.gguf", None,
     "m3_2_dev_ja.json"),
    ("dev_en", "eval_items_dev_en.json", "merged_mix/merged_q4_k_m.gguf", None,
     "m3_2_dev_en.json"),
    ("xnew_ja", "eval_items_x_ja.json", "merged/merged_q4_k_m.gguf",
     NEW_REFUSAL_IDS, "m3_2_gen_ja_xnew.json"),
    ("xnew_en", "eval_items_x_en.json", "merged_mix/merged_q4_k_m.gguf",
     [f"{i}_en" for i in NEW_REFUSAL_IDS], "m3_2_gen_en_xnew.json"),
]


def log(msg):
    with LOG.open("a", encoding="utf-8") as f:
        f.write(f"{time.strftime('%H:%M:%S')} {msg}\n")
    print(msg, flush=True)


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
    only_tags = sys.argv[1:] or None
    for tag, items_file, model, only_ids, out_name in CONFIGS:
        if only_tags and tag not in only_tags:
            continue
        items = json.loads((APP / items_file).read_text(encoding="utf-8"))
        if isinstance(items, dict):
            items = items["items"]
        all_ids = [i["id"] for i in items
                   if only_ids is None or i["id"] in only_ids]
        out_path = APP / "eval/results" / out_name
        res, peak, meta = collect(out_path)
        missing = [i for i in all_ids if i not in res]
        log(f"{tag}: {len(res)}/{len(all_ids)} done, {len(missing)} missing")
        attempts = 0
        while missing and attempts < 8:
            attempts += 1
            tmp = Path(str(out_path) + ".tmp.json")
            cmd = [str(BIN), "eval", "--items", items_file, "--model", model,
                   "--rag-index", IDX, "--rag-method", "a",
                   "--ids", ",".join(missing), "--out", str(tmp)]
            with (APP / f"eval/results/m3_2_{tag}.log").open("a") as lf:
                rc = subprocess.run(cmd, cwd=APP, stdout=lf,
                                    stderr=subprocess.STDOUT).returncode
            # Accumulate, never replace: cmd_eval overwrites the tmp
            # file with only the ids it just ran, so a fresh collect()
            # alone would lose earlier batches (this actually happened
            # after a sandbox restart: a 181-item tmp was overwritten
            # by the 8-item remainder batch). The in-memory dict is
            # the union of every batch seen by this invocation, and
            # the initial collect() of a re-invocation picks up the
            # tmp partial before any new eval can overwrite it.
            got, got_peak, got_meta = collect(out_path)
            res.update(got)
            peak = max(peak, got_peak)
            if got_meta:
                meta = got_meta
            new_missing = [i for i in all_ids if i not in res]
            log(f"{tag}: attempt {attempts} rc={rc} -> {len(res)}/{len(all_ids)} done")
            if len(new_missing) == len(missing):
                log(f"{tag}: NO PROGRESS, giving up on this config")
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
                 "--results", str(out_path), "--label", f"m3_2_{tag}"],
                cwd=APP, capture_output=True, text=True)
            log(f"{tag}: scored rc={r.returncode}")
            log(r.stdout.strip().replace("\n", " | "))
        else:
            log(f"{tag}: INCOMPLETE, missing={missing}")
    log("m3_2 driver finished")


if __name__ == "__main__":
    main()
