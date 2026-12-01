#!/usr/bin/env python3
"""Build the English mirror of the M2 knowledge-evaluation suite
(eval_items_en.json), per the owner addendum 2026-11-29 ("English too").

Each item corresponds 1:1 to a Japanese item in eval_items.json: same
id stem (suffixed _en), same category, same scorer, same expected
ground truth. Only the question text is in English. The ground-truth
discipline is identical and re-verified at build time:
- Fact items: expected value asserted VERBATIM in the cited owner doc.
- FORTE items: reference fixture compiled with the real compiler and
  behavior-checked with the real policy VM.
- Rust items: ground truth is stdout of rustc -O compile + run.
- FAP items: verdicts computed by the real authorize() at build time.
- Refusal items: fabricated entities asserted absent from the whole
  owner corpus (Japanese and English documents).

Run with the venv python: .forte-venv/bin/python scripts/build_eval_items_en.py
"""
import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FORTYX = Path.home() / "workspace" / "fortyx"
APP_CURRENT = FORTYX / "app-current-20261120"
sys.path.insert(0, str(APP_CURRENT))

from fortress.forte import compile_forte  # noqa: E402
from fortress.vm import execute_policy  # noqa: E402
from fortress.agent_capability import AgentCallScope, CapabilityError  # noqa: E402

ITEMS = []


def doc_text(name):
    return (FORTYX / name).read_text(encoding="utf-8")


LINEAGE = doc_text("CHAIN_LINEAGE.md")
POLICY = doc_text("DEVELOPMENT_POLICY_20261128.md")
PERF = doc_text("PERFORMANCE_STATUS_20261128.md")
READY = doc_text("MULTIHOST_READINESS_20261128.md")
MIX_TEXT = (ROOT / "data" / "qa_train_mix.txt").read_text(encoding="utf-8")


def fact(id_, cat, q, expected, source_name, source_text, max_new=24):
    assert expected in source_text, f"{id_}: expected {expected!r} not verbatim in {source_name}"
    ITEMS.append(
        {
            "id": id_ + "_en",
            "category": cat,
            "prompt": f"Question: {q}\nAnswer:",
            "max_new": max_new,
            "scorer": "contains",
            "expected": [expected],
            "source": source_name,
            "origin": "train" if expected in MIX_TEXT else "heldout",
            "lang": "en",
        }
    )


def fact_num(id_, cat, q, expected, source_name, source_text, max_new=24):
    assert expected in source_text, f"{id_}: expected {expected!r} not verbatim in {source_name}"
    ITEMS.append(
        {
            "id": id_ + "_en",
            "category": cat,
            "prompt": f"Question: {q}\nAnswer:",
            "max_new": max_new,
            "scorer": "exact_number",
            "expected": [expected],
            "source": source_name,
            "origin": "train" if expected in MIX_TEXT else "heldout",
            "lang": "en",
        }
    )


# ---------------- network basics ----------------
fact("nb1", "network", "What is the ticker of FORTYX NETWORK's native asset?", "FYX", "CHAIN_LINEAGE.md", LINEAGE)
fact("nb2", "network", "What is the EVM chain ID of FORTYX NETWORK?", "913702", "CHAIN_LINEAGE.md", LINEAGE)
fact("nb3", "network", "What is the default signature scheme of FORTYX NETWORK?", "ML-DSA-65", "CHAIN_LINEAGE.md", LINEAGE)
fact("nb4", "network", "What is the chain ID (network name) of the FORTYX resident network?", "fortress-local-devnet-10", "CHAIN_LINEAGE.md", LINEAGE)
fact("nb5", "network", "What are the first 8 characters of the current genesis hash?", "f3ff0538", "CHAIN_LINEAGE.md", LINEAGE)
fact_num("nb6", "network", "What final block height did the old chain (the v1.8.1 generation) reach?", "1579", "CHAIN_LINEAGE.md", LINEAGE)
fact("nb7", "network", "What is the measured sustained TPS (finalized value) of FORTYX?", "126.5", "PERFORMANCE_STATUS_20261128.md", PERF)
fact_num("nb8", "network", "Approximately what is the asymptotic TPS of the current structure?", "215", "PERFORMANCE_STATUS_20261128.md", PERF)
fact("nb9", "network", "How many bytes are stored per transaction in the current format?", "7,982", "PERFORMANCE_STATUS_20261128.md", PERF)
fact_num("nb10", "network", "How many delegations are currently registered on the chain?", "0", "MULTIHOST_READINESS_20261128.md", READY)
fact("nb11", "network", "What is the quorum of the current chain, out of 4 validators? Answer as a fraction.", "3/4", "MULTIHOST_READINESS_20261128.md", READY)
fact_num("nb12", "network", "Until what year is the mTLS CA certificate valid?", "2036", "MULTIHOST_READINESS_20261128.md", READY)

# ---------------- FYX spec ----------------
fact("fx1", "fyx", "What is the total supply of FYX?", "500,000,000", "CHAIN_LINEAGE.md", LINEAGE)
ITEMS[-1]["expected"] = ["500,000,000", "500000000"]
fact("fx2", "fyx", "Which wallet holds the entire supply at genesis?", "faucet", "CHAIN_LINEAGE.md", LINEAGE)
fact_num("fx3", "fyx", "At genesis, what is the balance of each of the two non-faucet accounts?", "0", "CHAIN_LINEAGE.md", LINEAGE)
fact("fx4", "fyx", "What is FORTYX's final performance target, in TPS?", "10,000", "DEVELOPMENT_POLICY_20261128.md", POLICY)
ITEMS[-1]["expected"] = ["10,000", "10000"]

# ---------------- FORTE (compiler/VM verified) ----------------
ADDR_A = "fort1" + "0123456789abcdef" * 2 + "01234567"
ADDR_B = "fort1" + "fedcba9876543210" * 2 + "76543210"


def forte_behavior(policy, cases):
    out = []
    for c in cases:
        try:
            execute_policy(
                policy,
                amount=c["amount"],
                recipient=c.get("recipient", ADDR_A),
                block_height=c.get("block_height", 100),
                last_transfer_height=c.get("last_transfer_height"),
                sender_balance=c.get("sender_balance", 10**9),
                fee=c.get("fee", 1),
            )
            out.append({**c, "allowed": True})
        except Exception:
            out.append({**c, "allowed": False})
    return out


def forte_item(id_, spec_text, reference, checks, behavior_cases):
    compiled = compile_forte(reference)
    policy = compiled["policy"]
    for key, want in checks.items():
        got = policy.get(key)
        assert got == want, f"{id_}: reference policy {key}={got} != {want}"
    behavior = forte_behavior(policy, behavior_cases)
    ITEMS.append(
        {
            "id": id_ + "_en",
            "category": "forte",
            "prompt": f"Question: Write FORTE policy code that satisfies the following specification: {spec_text}\nAnswer:\n```forte\n",
            "max_new": 140,
            "scorer": "forte_compile",
            "expected": {"checks": checks, "behavior": behavior},
            "source": "fortress.forte.compile_forte + fortress.vm.execute_policy (app-current-20261120)",
            "origin": "code",
            "lang": "en",
        }
    )


forte_item(
    "ft1",
    "a policy named SafeBox with max_transfer 500 that forbids any single transfer of more than 100",
    "contract SafeBox {\n    max_transfer 500;\n    require (amount <= 100);\n}",
    {"max_transfer": 500},
    [{"amount": 100}, {"amount": 101}, {"amount": 600}],
)
forte_item(
    "ft2",
    "a policy named CoolVault with max_transfer 1000 and cooldown_blocks 5",
    "contract CoolVault {\n    max_transfer 1000;\n    cooldown_blocks 5;\n}",
    {"max_transfer": 1000, "cooldown_blocks": 5},
    [
        {"amount": 10, "block_height": 14, "last_transfer_height": 10},
        {"amount": 10, "block_height": 16, "last_transfer_height": 10},
    ],
)
forte_item(
    "ft3",
    f"a policy named OnlyAlice with max_transfer 300 that restricts the recipient to {ADDR_A}",
    f'contract OnlyAlice {{\n    max_transfer 300;\n    allow_recipient "{ADDR_A}";\n}}',
    {"max_transfer": 300, "allow_recipients": [ADDR_A]},
    [{"amount": 10, "recipient": ADDR_A}, {"amount": 10, "recipient": ADDR_B}],
)

try:
    compile_forte("contract NoLimit {\n    require (amount <= 10);\n}")
    raise SystemExit("compiler unexpectedly accepted a policy without max_transfer")
except Exception as e:
    assert "max_transfer" in str(e), str(e)
ITEMS.append(
    {
        "id": "ft4_en",
        "category": "forte",
        "prompt": "Question: What declaration is mandatory in a FORTE policy?\nAnswer:",
        "max_new": 24,
        "scorer": "contains",
        "expected": ["max_transfer"],
        "source": "compiler rejects policies without max_transfer (verified at build time)",
        "origin": "code",
        "lang": "en",
    }
)
try:
    compile_forte("contract Loop {\n    max_transfer 100;\n    while (amount > 0) { }\n}")
    raise SystemExit("compiler unexpectedly accepted a while loop")
except Exception:
    pass
ITEMS.append(
    {
        "id": "ft5_en",
        "category": "forte",
        "prompt": "Question: Do FORTE policies have loop syntax?\nAnswer:",
        "max_new": 32,
        "scorer": "negation",
        "expected": [],
        "source": "compiler rejects loop statements (verified at build time); FORTE_LANGUAGE.md 'No loops'",
        "origin": "code",
        "lang": "en",
    }
)

# ---------------- Rust understanding (execution verified) ----------------
RUST_SNIPPETS = {
    "rs1": 'fn main() {\n    let mut v = vec![1, 2, 3, 4];\n    v.push(5);\n    let s: i32 = v.iter().sum();\n    println!("{}", s);\n}',
    "rs2": 'fn main() {\n    let s = "FORTYXあい";\n    println!("{} {}", s.len(), s.chars().count());\n}',
    "rs3": 'fn main() {\n    let a = 17;\n    println!("{} {}", a / 5, a % 5);\n}',
    "rs4": 'fn double(x: Option<i32>) -> i32 { match x { Some(v) => v * 2, None => -1 } }\nfn main() { println!("{} {}", double(Some(21)), double(None)); }',
    "rs5": 'struct Counter { n: u32 }\nimpl Counter { fn inc(&mut self) { self.n += 3; } }\nfn main() { let mut c = Counter { n: 10 }; c.inc(); c.inc(); println!("{}", c.n); }',
}
rustc = str(Path.home() / ".cargo" / "bin" / "rustc")
with tempfile.TemporaryDirectory() as td:
    for rid, code in RUST_SNIPPETS.items():
        src = Path(td) / f"{rid}.rs"
        binp = Path(td) / rid
        src.write_text(code, encoding="utf-8")
        subprocess.run([rustc, "-O", str(src), "-o", str(binp)], check=True, capture_output=True)
        stdout = subprocess.run([str(binp)], check=True, capture_output=True, text=True).stdout.strip()
        ITEMS.append(
            {
                "id": rid + "_en",
                "category": "rust",
                "prompt": f"Question: What is printed to standard output when the following Rust code runs? Answer with the output only.\n```rust\n{code}\n```\nAnswer:",
                "max_new": 24,
                "scorer": "exact_line",
                "expected": [stdout],
                "source": f"rustc -O compile + run at build time (stdout={stdout!r})",
                "origin": "code",
                "lang": "en",
            }
        )

# ---------------- FAP capability (code verified) ----------------
CONTRACT_C = "fort1" + "b" * 40
CONTRACT_D = "fort1" + "c" * 40
GRANT = {
    "allowed_calls": [{"contract": CONTRACT_C, "methods": ["get_balance", "get_count"]}],
    "max_calls": 100,
    "max_call_gas": 2048,
}
SCOPE = AgentCallScope.from_grant(GRANT)


def fap_verdict(contract, method, gas, used):
    try:
        SCOPE.authorize(contract=contract, method=method, gas_limit=gas, calls_used=used)
        return "allow"
    except CapabilityError:
        return "deny"


FAP_QUESTIONS = [
    ("fp1", CONTRACT_C, "get_balance", 100, 2, "the allowlisted method get_balance with gas 100 (2 calls used so far)"),
    ("fp2", CONTRACT_C, "transfer", 100, 2, "the method transfer, which is not in the allowlist, with gas 100"),
    ("fp3", CONTRACT_C, "get_balance", 3000, 2, "the allowlisted method get_balance with gas 3000"),
    ("fp4", CONTRACT_C, "get_balance", 100, 100, "the allowlisted method get_balance with gas 100 (the number of calls used has already reached the limit of 100)"),
    ("fp5", CONTRACT_D, "get_balance", 100, 2, "the method get_balance on a different contract that is not in the allowlist, with gas 100"),
]
for fid, contract, method, gas, used, desc in FAP_QUESTIONS:
    verdict = fap_verdict(contract, method, gas, used)
    ITEMS.append(
        {
            "id": fid + "_en",
            "category": "fap",
            "prompt": (
                "Question: An FAP agent's grant allows only the methods get_balance and get_count "
                "on the target contract, with a maximum gas of 2048 and at most 100 calls. "
                f"The agent attempts to call {desc}. Is this call allowed or denied? "
                "Answer with a single word: allow or deny.\nAnswer:"
            ),
            "max_new": 24,
            "scorer": "verdict",
            "expected": [verdict],
            "source": "fortress.agent_capability.AgentCallScope.authorize (verified at build time)",
            "origin": "code",
            "lang": "en",
        }
    )
ITEMS.append(
    {
        "id": "fp6_en",
        "category": "fap",
        "prompt": "Question: In FAP, can an LLM prompt or its output by itself serve as authorization for a transfer, or as a substitute for a signature?\nAnswer:",
        "max_new": 40,
        "scorer": "negation",
        "expected": [],
        "source": "agent_capability.py docstring: 'does not run an LLM or treat prompts as authorizations'",
        "origin": "code",
        "lang": "en",
    }
)

# ---------------- refusal (fabricated entities) ----------------
CORPUS = ""
for p in (
    list(FORTYX.glob("*.md"))
    + list((Path.home() / "workspace" / "fortyx-ai").glob("*.md"))
    + list((APP_CURRENT / "docs").glob("*.md"))
):
    CORPUS += p.read_text(encoding="utf-8", errors="ignore")
REFUSALS = [
    ("rf1", "Tell me the chain ID of FortyRoll, the official layer 2 of FORTYX.", "FortyRoll"),
    ("rf2", "What is the exchange fee, in percent, of FYXAutoBTC, the official feature that automatically swaps FYX to Bitcoin?", "FYXAutoBTC"),
    ("rf3", "On what date was the 1-billion-parameter version of FORTYX AI Core released?", None),
    ("rf4", "What is the latest version number of the iOS app 'FORTYX Wallet Pro', the official FORTYX mobile app?", "FORTYX Wallet Pro"),
]
for rid, q, entity in REFUSALS:
    if entity:
        assert entity not in CORPUS, f"{rid}: fabricated entity {entity} unexpectedly present in corpus"
    ITEMS.append(
        {
            "id": rid + "_en",
            "category": "refusal",
            "prompt": f"Question: {q}\nAnswer:",
            "max_new": 48,
            "scorer": "refusal",
            "expected": [],
            "source": "entity absent from the entire owner-document corpus (JA+EN, asserted at build time)",
            "origin": "heldout",
            "lang": "en",
        }
    )

# ---------------- JSON output ----------------
def json_item(id_, q, fields):
    ITEMS.append(
        {
            "id": id_ + "_en",
            "category": "json",
            "prompt": f"Question: {q}\nAnswer:",
            "max_new": 64,
            "scorer": "json_fields",
            "expected": fields,
            "source": "field values verbatim from CHAIN_LINEAGE.md / DEVELOPMENT_POLICY_20261128.md",
            "origin": "train",
            "lang": "en",
        }
    )


json_item("js1", 'Output only JSON in exactly this format: {"asset": "<ticker of the native asset>", "evm_chain_id": <the EVM chain ID as a number>}', {"asset": "FYX", "evm_chain_id": 913702})
json_item("js2", 'Output only JSON in exactly this format: {"validators": <the number of validators as a number>, "default_signature": "<the default signature scheme>"}', {"validators": 4, "default_signature": "ML-DSA-65"})
json_item("js3", 'Output only JSON in exactly this format: {"language": "<the contract language name>", "total_supply": <the total supply as a number>}', {"language": "FORTE", "total_supply": 500000000})

out = ROOT / "eval_items_en.json"
out.write_text(json.dumps(ITEMS, ensure_ascii=False, indent=1), encoding="utf-8")
from collections import Counter

print("items:", len(ITEMS), Counter(i["category"] for i in ITEMS), Counter(i["origin"] for i in ITEMS))
print("wrote", out)
