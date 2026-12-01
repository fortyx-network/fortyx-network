#!/usr/bin/env python3
"""run_p2.py — FORTE P2 acceptance harness for the Rust compiler port.

Runs the corpus (forte-corpus) against the Rust-P2 compiler and judges the
plan's acceptance criteria:

  A1  compile accept/reject == expect.compile (judged cases); error
      category per ERROR_SCHEME v1 (runner/classify.py) equal to the
      SDK-2057 reference; source-offset positions equal when both sides
      carry one.
  A2  generated program canonical bytes == canonical Python program
      (first accepting variant, as in run_corpus.py); code_hash ==
      expect.code_hash where recorded.
  A3  every Rust-P2 program passes the frozen Rust-S forte-verify;
      Rust-P2's own verify agrees with Rust-S on all program fixtures.
  A4  executing Rust-P2 programs through Rust-S forte-call reproduces the
      baseline unanimous outcomes (storage/gas/return/events) exactly.
  A6  J1/J2 probes: D1 cases reject with category 'unreachable'; D3 cases
      accept with byte-identical programs.

Record-only source cases (expect.compile is null) are reported as a
differential against SDK-2057 (the 案B reference for send/helper), not as
A1 pass/fail.

Usage: /tmp/a0venv/bin/python harness/run_p2.py [--out results.json]
"""
import argparse
import json
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
CORPUS = Path.home() / "workspace" / "fortyx" / "forte-corpus"
RUNNER = CORPUS / "runner"
BIN = Path.home() / "workspace" / "fortyx" / "forte-compiler" / "target" / "release" / "forte-compiler"
sys.path.insert(0, str(RUNNER))
from classify import classify, extract_position  # noqa: E402
import run_corpus as rc  # noqa: E402  (reuse batch/verify/call machinery)

PY_VARIANTS = rc.PY_VARIANTS
TMP = Path("/tmp/p2harness")
TMP.mkdir(parents=True, exist_ok=True)


def p2_batch(ops):
    ops_path = TMP / "ops.json"
    out_path = TMP / "out.json"
    ops_path.write_text(json.dumps({"ops": ops}))
    subprocess.run([str(BIN), "driver", "--ops", str(ops_path),
                    "--out", str(out_path)], check=True)
    data = json.loads(out_path.read_text())
    return {r["id"]: r for r in data["results"]}


def canon(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=None)
    args = ap.parse_args()

    cases = []
    for name in ["c1", "c3", "c5", "c6", "policy", "undetermined"]:
        data = json.loads((CORPUS / "cases" / f"{name}.json").read_text())
        cases.extend(data["cases"])
    baseline = json.loads(
        (CORPUS / "results" / "baseline-20261129-j1j2.json").read_text())
    baseline_by_id = {c["id"]: c for c in baseline["cases"]}

    source_cases = [c for c in cases if c["kind"] == "source"]

    # ---- compile: Python variants (for canonical programs) + Rust-P2
    compile_res = {}
    for v in PY_VARIANTS:
        ops = [{"id": c["id"], "op": "compile",
                "source": (CORPUS / c["source"]).read_text()}
               for c in source_cases]
        compile_res[v] = rc.py_batch(v, ops)
    p2_compile = p2_batch([{"id": c["id"], "op": "compile",
                            "source": (CORPUS / c["source"]).read_text()}
                           for c in source_cases])

    def canonical_program(case):
        if case["kind"] == "program":
            return json.loads((CORPUS / case["program"]).read_text())
        for v in PY_VARIANTS:
            r = compile_res[v][case["id"]]
            if r["status"] == "accept":
                return r["program"]
        return None

    programs = {c["id"]: canonical_program(c) for c in cases}

    # ---- verify: Rust-P2 vs Rust-S on canonical programs and fixtures
    verify_ops = [{"id": c["id"], "op": "verify", "program": programs[c["id"]]}
                  for c in cases if programs[c["id"]] is not None]
    p2_verify = p2_batch(verify_ops)
    rusts_verify = {}
    for c in cases:
        if programs[c["id"]] is not None:
            rusts_verify[c["id"]] = rc.rust_verify(rc.RUST_S, "cli", programs[c["id"]])

    # ---- A3 extra: Rust-S verify of the programs Rust-P2 itself produced
    p2_program_rusts = {}
    for c in source_cases:
        r = p2_compile[c["id"]]
        if r["status"] == "accept":
            p2_program_rusts[c["id"]] = rc.rust_verify(rc.RUST_S, "cli", r["program"])

    # ---- A4: execute Rust-P2 programs through Rust-S forte-call
    exec_p2 = {}
    for c in cases:
        if not c.get("calls") or c.get("initial_storage") is None:
            continue
        if c["kind"] == "source":
            r = p2_compile[c["id"]]
            if r["status"] != "accept":
                continue
            prog = r["program"]
        else:
            prog = programs[c["id"]]
        storage = json.loads(json.dumps(c["initial_storage"]))
        steps = []
        for k in c["calls"]:
            caller = rc.CALLERS[k["caller"]]
            call = {"function": k["function"], "args": k["args"]}
            out = rc.rust_s_call(prog, storage, call, caller)
            steps.append(out)
            if out["status"] == "ok":
                storage = out["storage"]
        exec_p2[c["id"]] = steps

    # ---- judging
    report = {"A1": [], "A2": [], "A3": [], "A4": [], "A6": [],
              "differential": [], "cases": {}}
    for c in cases:
        cid = c["id"]
        expect = c.get("expect", {})
        entry = {}
        if c["kind"] == "source":
            mine = p2_compile[cid]
            entry["p2_status"] = mine["status"]
            sdk = compile_res["SDK-2057"][cid]
            judged = expect.get("compile") is not None
            if judged:
                ok = mine["status"] == expect["compile"]
                if not ok:
                    report["A1"].append(
                        f"{cid}: status {mine['status']} != expect {expect['compile']}")
                elif mine["status"] == "reject":
                    if sdk["status"] != "reject":
                        report["A1"].append(
                            f"{cid}: SDK-2057 accepts but expect is reject "
                            f"(reference conflict)")
                    else:
                        my_cat = classify(mine.get("error", ""))
                        ref_cat = classify(sdk.get("error", ""))
                        if my_cat != ref_cat:
                            report["A1"].append(
                                f"{cid}: category {my_cat} != SDK {ref_cat} "
                                f"(mine: {mine.get('error','')[:120]} | "
                                f"sdk: {sdk.get('error','')[:120]})")
                        my_pos = extract_position(mine.get("error", ""))
                        ref_pos = extract_position(sdk.get("error", ""))
                        if (my_pos["kind"] == "source-offset"
                                and ref_pos["kind"] == "source-offset"
                                and my_pos["offset"] != ref_pos["offset"]):
                            report["A1"].append(
                                f"{cid}: offset {my_pos['offset']} != SDK "
                                f"{ref_pos['offset']}")
                # A2
                if mine["status"] == "accept":
                    if programs[cid] is None:
                        report["A2"].append(f"{cid}: no canonical program")
                    elif canon(mine["program"]) != canon(programs[cid]):
                        report["A2"].append(f"{cid}: program bytes differ")
                    if expect.get("code_hash") and \
                            mine["program"]["code_hash"] != expect["code_hash"]:
                        report["A2"].append(f"{cid}: code_hash mismatch")
            else:
                # record-only: differential against SDK-2057
                diffs = []
                if mine["status"] != sdk["status"]:
                    diffs.append(f"status mine={mine['status']} sdk={sdk['status']}")
                elif mine["status"] == "accept":
                    if canon(mine["program"]) != canon(sdk["program"]):
                        diffs.append("program bytes differ from SDK-2057")
                else:
                    my_cat = classify(mine.get("error", ""))
                    ref_cat = classify(sdk.get("error", ""))
                    if my_cat != ref_cat:
                        diffs.append(f"category mine={my_cat} sdk={ref_cat}")
                    my_pos = extract_position(mine.get("error", ""))
                    ref_pos = extract_position(sdk.get("error", ""))
                    if (my_pos["kind"] == "source-offset"
                            and ref_pos["kind"] == "source-offset"
                            and my_pos["offset"] != ref_pos["offset"]):
                        diffs.append(
                            f"offset mine={my_pos['offset']} sdk={ref_pos['offset']}")
                entry["differential"] = diffs
                if diffs:
                    report["differential"].append(f"{cid}: " + "; ".join(diffs))
            # A3 for own programs
            if mine["status"] == "accept":
                if p2_program_rusts[cid]["status"] != "accept":
                    report["A3"].append(
                        f"{cid}: Rust-S rejects Rust-P2 program: "
                        f"{p2_program_rusts[cid].get('error', '')[:160]}")
        # A3 verify agreement (all cases with a program)
        if programs[cid] is not None:
            if p2_verify[cid]["status"] != rusts_verify[cid]["status"]:
                report["A3"].append(
                    f"{cid}: verify mine={p2_verify[cid]['status']} "
                    f"rust-s={rusts_verify[cid]['status']} "
                    f"(mine: {p2_verify[cid].get('error','')[:120]} | "
                    f"rust-s: {rusts_verify[cid].get('error','')[:120]})")
            std = expect.get("verify_standard")
            if std is not None and p2_verify[cid]["status"] != std:
                report["A3"].append(
                    f"{cid}: verify {p2_verify[cid]['status']} != standard {std}")
        report["cases"][cid] = entry

    # A4 against baseline unanimous outcomes
    for c in cases:
        cid = c["id"]
        if cid not in exec_p2:
            if c.get("calls") and c.get("initial_storage") is not None \
                    and c["kind"] == "source" \
                    and p2_compile[cid]["status"] != "accept" \
                    and baseline_by_id.get(cid, {}).get("execute"):
                report["A4"].append(f"{cid}: no Rust-P2 program to execute")
            continue
        base = baseline_by_id.get(cid, {})
        base_steps = base.get("execute", [])
        for idx, step in enumerate(exec_p2[cid]):
            mine_outcome = rc.exec_outcome(step)
            if idx < len(base_steps):
                ref_outcomes = base_steps[idx]["outcomes"]
                ref = ref_outcomes.get("Rust-S")
                if ref is not None and mine_outcome != ref:
                    report["A4"].append(
                        f"{cid} call {idx} ({c['calls'][idx]['function']}): "
                        f"outcome differs from baseline Rust-S")
            else:
                report["A4"].append(f"{cid}: baseline has no step {idx}")

    # A6 explicit probes
    for cid, want in [("c5-d1-straight", "reject"), ("c5-d1-branch", "reject"),
                      ("c5-d1-control", "accept"), ("c5-d3-asym", "accept"),
                      ("c5-d3-sym", "accept")]:
        mine = p2_compile[cid]
        if mine["status"] != want:
            report["A6"].append(f"{cid}: status {mine['status']} != {want}")
        elif want == "reject" and classify(mine.get("error", "")) != "unreachable":
            report["A6"].append(
                f"{cid}: category {classify(mine.get('error',''))} != unreachable")
        elif want == "accept" and programs[cid] is not None and \
                canon(mine["program"]) != canon(programs[cid]):
            report["A6"].append(f"{cid}: program bytes differ")

    summary = {k: {"failures": len(v)} for k, v in report.items()
               if isinstance(v, list)}
    print(json.dumps(summary, indent=1))
    for key in ["A1", "A2", "A3", "A4", "A6", "differential"]:
        for line in report[key]:
            print(f"[{key}] {line}")
    if args.out:
        Path(args.out).write_text(json.dumps(report, indent=1, ensure_ascii=False))
        print("wrote", args.out)
    total_fail = sum(len(report[k]) for k in ["A1", "A2", "A3", "A4", "A6"])
    return 1 if total_fail else 0


if __name__ == "__main__":
    sys.exit(main())
