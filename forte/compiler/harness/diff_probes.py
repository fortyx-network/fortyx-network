#!/usr/bin/env python3
"""diff_probes.py — ad-hoc differential probes vs SDK-2057 for the 案B
features (send / helper / repeat / while) including error paths, plus the
A7 non-ASCII offset-unit measurement.

Usage: /tmp/a0venv/bin/python harness/diff_probes.py
"""
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path.home() / "workspace" / "fortyx"
CORPUS = ROOT / "forte-corpus"
RUNNER = CORPUS / "runner"
BIN = ROOT / "forte-compiler" / "target" / "release" / "forte-compiler"
sys.path.insert(0, str(RUNNER))
from classify import classify, extract_position  # noqa: E402
import run_corpus as rc  # noqa: E402

TMP = Path("/tmp/p2probes")
TMP.mkdir(parents=True, exist_ok=True)

ADDR = "fort1" + "a" * 40

PROBES = {
    "repeat-resource-cycle": """
contract C {
  state vault: resource = 100;
  state sink: resource = 0;
  pub fn cycle() {
    let part: resource = take vault(3);
    repeat 2 { put part -> sink; let part2: resource = take vault(1); put part2 -> sink; let part: resource = take vault(0); }
    put part -> sink;
  }
}
""",
    "repeat-zero": """
contract C {
  state count: u64 = 0;
  pub fn f() { repeat 0 { set count = 1; } }
}
""",
    "repeat-33": """
contract C {
  state count: u64 = 0;
  pub fn f() { repeat 33 { set count = 1; } }
}
""",
    "repeat-var-count": """
contract C {
  state count: u64 = 0;
  pub fn f(n: u64) { repeat n { set count = 1; } }
}
""",
    "while-two-gates": """
contract C {
  state count: u64 = 0;
  pub fn f(limit: u64) {
    while (count < limit) limit 3 { set count = count + 1; }
    while (count > 0) limit 2 { set count = count - 1; }
  }
}
""",
    "while-nonbool": """
contract C {
  state count: u64 = 0;
  pub fn f() { while (count) limit 2 { set count = 1; } }
}
""",
    "while-missing-limit": """
contract C {
  state count: u64 = 0;
  pub fn f() { while (count < 3) { set count = 1; } }
}
""",
    "nested-repeat": """
contract C {
  state count: u64 = 0;
  pub fn f() { repeat 3 { repeat 2 { set count = count + 1; } } }
}
""",
    "repeat-budget": """
contract C {
  state count: u64 = 0;
  pub fn f() { repeat 32 { set count = count + 1; set count = count + 2; set count = count + 3; set count = count + 4; set count = count + 5; set count = count + 6; set count = count + 7; set count = count + 8; set count = count + 9; } }
}
""",
    "helper-branch-return": """
contract C {
  state count: u64 = 0;
  helper fn pick(flag: bool, a: u64, b: u64) -> u64 {
    if (flag) { return a; } else { return b; }
  }
  pub fn f(flag: bool) -> u64 {
    let v: u64 = call pick(flag, 1, 2);
    set count = v;
    return count;
  }
}
""",
    "helper-resource": """
contract C {
  state vault: resource = 50;
  state sink: resource = 0;
  helper fn stash(r: resource) { put r -> sink; }
  pub fn f() {
    let part: resource = take vault(5);
    call stash(part);
  }
}
""",
    "helper-chain": """
contract C {
  state count: u64 = 0;
  helper fn double(n: u64) -> u64 { return n * 2; }
  helper fn quad(n: u64) -> u64 { let d: u64 = call double(n); return d * 2; }
  pub fn f() -> u64 { let q: u64 = call quad(3); set count = q; return count; }
}
""",
    "helper-forward-ref": """
contract C {
  state count: u64 = 0;
  helper fn first(n: u64) -> u64 { let d: u64 = call second(n); return d; }
  helper fn second(n: u64) -> u64 { return n + 1; }
  pub fn f() -> u64 { let q: u64 = call first(3); return q; }
}
""",
    "helper-self-recursion": """
contract C {
  state count: u64 = 0;
  helper fn loop(n: u64) -> u64 { let d: u64 = call loop(n); return d; }
  pub fn f() -> u64 { let q: u64 = call loop(3); return q; }
}
""",
    "helper-unconsumed-param": """
contract C {
  state vault: resource = 50;
  helper fn hold(r: resource) { }
  pub fn f() {
    let part: resource = take vault(5);
    call hold(part);
  }
}
""",
    "helper-statement-scalar-return": """
contract C {
  state count: u64 = 0;
  helper fn val() -> u64 { return 7; }
  pub fn f() { call val(); }
}
""",
    "send-live-local": """
contract C {
  state vault: resource = 50;
  state sink: resource = 0;
  fn f() {
    let part: resource = take vault(5);
    send vault -> "ADDR".dest(1);
  }
}
""".replace("ADDR", ADDR),
    "send-public-fn": """
contract C {
  state vault: resource = 50;
  pub fn f() { send vault -> "ADDR".dest(1); }
}
""".replace("ADDR", ADDR),
    "send-bad-target": """
contract C {
  state vault: resource = 50;
  fn f() { send vault -> vault.dest(1); }
}
""",
    "invoke-basic": """
contract C {
  state count: u64 = 0;
  fn f(x: u64) { invoke "ADDR".ping(value = x); }
}
""".replace("ADDR", ADDR),
    "nonascii-offset": """
contract C {
  // コメントです。これはテストです。
  state count: u64 = 0;
  pub fn f() -> u64 { return missing_name; }
}
""",
}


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
    ids = sorted(PROBES)
    sdk = rc.py_batch("SDK-2057", [{"id": i, "op": "compile",
                                    "source": PROBES[i]} for i in ids])
    mine = p2_batch([{"id": i, "op": "compile", "source": PROBES[i]} for i in ids])
    failures = 0
    for i in ids:
        a, b = sdk[i], mine[i]
        problems = []
        if a["status"] != b["status"]:
            problems.append(f"status sdk={a['status']} mine={b['status']}")
        elif a["status"] == "accept":
            if canon(a["program"]) != canon(b["program"]):
                problems.append("program bytes differ")
        else:
            ca, cb = classify(a.get("error", "")), classify(b.get("error", ""))
            if ca != cb:
                problems.append(f"category sdk={ca} mine={cb}")
            pa, pb = extract_position(a.get("error", "")), extract_position(b.get("error", ""))
            if pa["kind"] == "source-offset" and pb["kind"] == "source-offset" \
                    and pa["offset"] != pb["offset"]:
                problems.append(f"offset sdk={pa['offset']} mine={pb['offset']}")
        status = "OK " if not problems else "FAIL"
        if problems:
            failures += 1
        print(f"[{status}] {i}: sdk={a['status']} mine={b['status']} "
              f"{'; '.join(problems)}")
        if a["status"] == "reject":
            print(f"       sdk : {a.get('error','')}")
            print(f"       mine: {b.get('error','')}")
    # A7 evidence: byte offset vs code-point offset for the non-ASCII probe
    src = PROBES["nonascii-offset"]
    pos = extract_position(sdk["nonascii-offset"].get("error", ""))
    idx = src.index("missing_name")
    byte_idx = len(src[:idx].encode("utf-8"))
    print(f"A7: SDK offset={pos.get('offset')} char-index={idx} byte-index={byte_idx}")
    print(f"{failures} failures")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
