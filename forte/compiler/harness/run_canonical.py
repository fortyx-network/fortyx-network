#!/usr/bin/env python3
"""run_canonical.py — post-P3 verification harness: the Rust compiler in
the canonical role.

Since the P3 canonical switch (owner instruction 2026-11-30, recorded in
forte-corpus/DECISIONS.md), the Rust forte-compiler is the canonical FORTE
source compiler of the development toolchain. This harness judges the
corpus with that framing inverted relative to run_p2.py:

  K1  canonical compile accept/reject == expect.compile (judged cases);
      error category per ERROR_SCHEME v1 equal to the SDK-2057 reference;
      source-offset positions equal when both sides carry one.
  K2  the canonical program of record is the Rust compiler's output.
      code_hash == expect.code_hash where recorded; every Python variant
      that accepts a judged case must produce byte-identical program
      bytes to the canonical program (byte mismatch = hard failure).
      Python status divergences (a variant accepting/rejecting against
      the canonical result) are listed, not failed: the known set is
      D1/D3/send/E3 as recorded in DECISIONS.md and the P2 report.
  K3  every canonical program passes the frozen Rust-S forte-verify; the
      canonical verify agrees with Rust-S on all program fixtures and
      with expect.verify_standard where recorded.
  K4  executing canonical programs through Rust-S forte-call reproduces
      the baseline unanimous outcomes (storage/gas/return/events)
      exactly.
  K6  J1/J2 probes: D1 cases reject with category 'unreachable'; D3
      cases accept.

Record-only source cases (expect.compile is null) are reported as a
differential against SDK-2057, not as pass/fail (same rule as run_p2.py).

Usage: /tmp/a0venv/bin/python harness/run_canonical.py [--out results.json]
Exit code is 1 iff any of K1/K2/K3/K4/K6 has a hard failure.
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
TMP = Path("/tmp/p3harness")
TMP.mkdir(parents=True, exist_ok=True)


def rust_batch(ops):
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

    # ---- compile: canonical (Rust) + Python variants (observers)
    compile_res = {}
    for v in PY_VARIANTS:
        ops = [{"id": c["id"], "op": "compile",
                "source": (CORPUS / c["source"]).read_text()}
               for c in source_cases]
        compile_res[v] = rc.py_batch(v, ops)
    can_compile = rust_batch([{"id": c["id"], "op": "compile",
                               "source": (CORPUS / c["source"]).read_text()}
                              for c in source_cases])

    def canonical_program(case):
        if case["kind"] == "program":
            return json.loads((CORPUS / case["program"]).read_text())
        r = can_compile[case["id"]]
        return r["program"] if r["status"] == "accept" else None

    programs = {c["id"]: canonical_program(c) for c in cases}

    # ---- verify: canonical vs Rust-S on canonical programs and fixtures
    verify_ops = [{"id": c["id"], "op": "verify", "program": programs[c["id"]]}
                  for c in cases if programs[c["id"]] is not None]
    can_verify = rust_batch(verify_ops)
    rusts_verify = {}
    for c in cases:
        if programs[c["id"]] is not None:
            rusts_verify[c["id"]] = rc.rust_verify(rc.RUST_S, "cli", programs[c["id"]])

    # ---- K4: execute canonical programs through Rust-S forte-call
    exec_can = {}
    for c in cases:
        if not c.get("calls") or c.get("initial_storage") is None:
            continue
        prog = programs[c["id"]]
        if prog is None:
            continue
        storage = json.loads(json.dumps(c["initial_storage"]))
        steps = []
        for k in c["calls"]:
            caller = rc.CALLERS[k["caller"]]
            call = {"function": k["function"], "args": k["args"]}
            out = rc.rust_s_call(prog, storage, call, caller)
            steps.append(out)
            if out["status"] == "ok":
                storage = out["storage"]
        exec_can[c["id"]] = steps

    # ---- judging
    report = {"K1": [], "K2": [], "K3": [], "K4": [], "K6": [],
              "python_divergences": [], "record_only_differential": [],
              "cases": {}}
    for c in cases:
        cid = c["id"]
        expect = c.get("expect", {})
        entry = {}
        if c["kind"] == "source":
            mine = can_compile[cid]
            entry["canonical_status"] = mine["status"]
            sdk = compile_res["SDK-2057"][cid]
            judged = expect.get("compile") is not None
            if judged:
                # K1 (same anchoring as run_p2 A1)
                ok = mine["status"] == expect["compile"]
                if not ok:
                    report["K1"].append(
                        f"{cid}: status {mine['status']} != expect {expect['compile']}")
                elif mine["status"] == "reject":
                    if sdk["status"] != "reject":
                        report["K1"].append(
                            f"{cid}: SDK-2057 accepts but expect is reject "
                            f"(reference conflict)")
                    else:
                        my_cat = classify(mine.get("error", ""))
                        ref_cat = classify(sdk.get("error", ""))
                        if my_cat != ref_cat:
                            report["K1"].append(
                                f"{cid}: category {my_cat} != SDK {ref_cat} "
                                f"(mine: {mine.get('error','')[:120]} | "
                                f"sdk: {sdk.get('error','')[:120]})")
                        my_pos = extract_position(mine.get("error", ""))
                        ref_pos = extract_position(sdk.get("error", ""))
                        if (my_pos["kind"] == "source-offset"
                                and ref_pos["kind"] == "source-offset"
                                and my_pos["offset"] != ref_pos["offset"]):
                            report["K1"].append(
                                f"{cid}: offset {my_pos['offset']} != SDK "
                                f"{ref_pos['offset']}")
                # K2: canonical program of record; Python byte cross-check
                if mine["status"] == "accept":
                    if expect.get("code_hash") and \
                            mine["program"]["code_hash"] != expect["code_hash"]:
                        report["K2"].append(f"{cid}: code_hash mismatch")
                    for v in PY_VARIANTS:
                        r = compile_res[v][cid]
                        if r["status"] == "accept" and \
                                canon(r["program"]) != canon(mine["program"]):
                            report["K2"].append(
                                f"{cid}: {v} program bytes differ from canonical")
                # Python status divergences (informational, known set)
                for v in PY_VARIANTS:
                    r = compile_res[v][cid]
                    if r["status"] != mine["status"]:
                        report["python_divergences"].append(
                            f"{cid}: {v}={r['status']} canonical={mine['status']}")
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
                    report["record_only_differential"].append(
                        f"{cid}: " + "; ".join(diffs))
            # K3 for own programs: Rust-S must accept canonical output
            if mine["status"] == "accept":
                if rusts_verify[cid]["status"] != "accept":
                    report["K3"].append(
                        f"{cid}: Rust-S rejects canonical program: "
                        f"{rusts_verify[cid].get('error', '')[:160]}")
        # K3 verify agreement (all cases with a program)
        if programs[cid] is not None:
            if can_verify[cid]["status"] != rusts_verify[cid]["status"]:
                report["K3"].append(
                    f"{cid}: verify canonical={can_verify[cid]['status']} "
                    f"rust-s={rusts_verify[cid]['status']} "
                    f"(canonical: {can_verify[cid].get('error','')[:120]} | "
                    f"rust-s: {rusts_verify[cid].get('error','')[:120]})")
            std = expect.get("verify_standard")
            if std is not None and can_verify[cid]["status"] != std:
                report["K3"].append(
                    f"{cid}: verify {can_verify[cid]['status']} != standard {std}")
        report["cases"][cid] = entry

    # K4 against baseline unanimous outcomes
    for c in cases:
        cid = c["id"]
        if cid not in exec_can:
            if c.get("calls") and c.get("initial_storage") is not None \
                    and c["kind"] == "source" \
                    and can_compile[cid]["status"] != "accept" \
                    and baseline_by_id.get(cid, {}).get("execute"):
                report["K4"].append(f"{cid}: no canonical program to execute")
            continue
        base = baseline_by_id.get(cid, {})
        base_steps = base.get("execute", [])
        for idx, step in enumerate(exec_can[cid]):
            mine_outcome = rc.exec_outcome(step)
            if idx < len(base_steps):
                ref_outcomes = base_steps[idx]["outcomes"]
                ref = ref_outcomes.get("Rust-S")
                if ref is not None and mine_outcome != ref:
                    report["K4"].append(
                        f"{cid} call {idx} ({c['calls'][idx]['function']}): "
                        f"outcome differs from baseline Rust-S")
            else:
                report["K4"].append(f"{cid}: baseline has no step {idx}")

    # K6 explicit probes (J1/J2)
    for cid, want in [("c5-d1-straight", "reject"), ("c5-d1-branch", "reject"),
                      ("c5-d1-control", "accept"), ("c5-d3-asym", "accept"),
                      ("c5-d3-sym", "accept")]:
        mine = can_compile[cid]
        if mine["status"] != want:
            report["K6"].append(f"{cid}: status {mine['status']} != {want}")
        elif want == "reject" and classify(mine.get("error", "")) != "unreachable":
            report["K6"].append(
                f"{cid}: category {classify(mine.get('error',''))} != unreachable")

    summary = {k: {"failures": len(v)} for k, v in report.items()
               if isinstance(v, list) and k.startswith("K")}
    summary["python_divergences"] = {"count": len(report["python_divergences"])}
    summary["record_only_differential"] = {
        "failures": len(report["record_only_differential"])}
    print(json.dumps(summary, indent=1))
    for key in ["K1", "K2", "K3", "K4", "K6", "record_only_differential"]:
        for line in report[key]:
            print(f"[{key}] {line}")
    if args.out:
        Path(args.out).write_text(json.dumps(report, indent=1, ensure_ascii=False))
        print("wrote", args.out)
    total_fail = sum(len(report[k]) for k in ["K1", "K2", "K3", "K4", "K6"])
    return 1 if total_fail else 0


if __name__ == "__main__":
    sys.exit(main())
