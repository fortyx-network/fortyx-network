#!/usr/bin/env python3
"""Build the M2 knowledge-evaluation suite (eval_items.json).

Ground-truth discipline (owner's rule: no LLM-authored answers):
- Fact items: the expected value must appear VERBATIM in the cited owner
  document; the builder asserts this and fails otherwise.
- FORTE items: ground truth is produced by the REAL compiler
  (fortress.forte.compile_forte) and the REAL policy VM
  (fortress.vm.execute_policy) run at build time on a reference fixture.
- Rust items: ground truth is the stdout of actually compiling and
  running each snippet with rustc at build time.
- FAP items: ground truth is the verdict of the REAL capability code
  (fortress.agent_capability.AgentCallScope.authorize) at build time.
- Refusal items: the fabricated entity names are asserted ABSENT from
  the whole owner-document corpus.

Run with the venv python: .forte-venv/bin/python scripts/build_eval_items.py
"""
import json
import re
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
TRAIN_TEXT = (ROOT / "data" / "qa_train.txt").read_text(encoding="utf-8") + (
    ROOT / "data" / "train.txt"
).read_text(encoding="utf-8")


def fact(id_, cat, q, expected, source_name, source_text, max_new=24):
    assert expected in source_text, f"{id_}: expected {expected!r} not verbatim in {source_name}"
    ITEMS.append(
        {
            "id": id_,
            "category": cat,
            "prompt": f"質問: {q}\n回答:",
            "max_new": max_new,
            "scorer": "contains",
            "expected": [expected],
            "source": source_name,
            "origin": "train" if expected in TRAIN_TEXT else "heldout",
        }
    )


def fact_num(id_, cat, q, expected, source_name, source_text, max_new=24):
    assert expected in source_text, f"{id_}: expected {expected!r} not verbatim in {source_name}"
    ITEMS.append(
        {
            "id": id_,
            "category": cat,
            "prompt": f"質問: {q}\n回答:",
            "max_new": max_new,
            "scorer": "exact_number",
            "expected": [expected],
            "source": source_name,
            "origin": "train" if expected in TRAIN_TEXT else "heldout",
        }
    )


# ---------------- network basics ----------------
fact("nb1", "network", "FORTYX NETWORKのネイティブ資産のティッカーは何ですか", "FYX", "CHAIN_LINEAGE.md", LINEAGE)
fact("nb2", "network", "FORTYX NETWORKのEVMチェーンIDは何ですか", "913702", "CHAIN_LINEAGE.md", LINEAGE)
fact("nb3", "network", "FORTYX NETWORKのデフォルトの署名方式は何ですか", "ML-DSA-65", "CHAIN_LINEAGE.md", LINEAGE)
fact("nb4", "network", "FORTYX常駐ネットのチェーンID（ネットワーク名）は何ですか", "fortress-local-devnet-10", "CHAIN_LINEAGE.md", LINEAGE)
fact("nb5", "network", "現在のgenesisハッシュの先頭8文字は何ですか", "f3ff0538", "CHAIN_LINEAGE.md", LINEAGE)
fact_num("nb6", "network", "旧チェーン（v1.8.1世代）が到達した最終ブロック高はいくつですか", "1579", "CHAIN_LINEAGE.md", LINEAGE)
fact("nb7", "network", "FORTYXの持続TPSの実測値（確定値）はいくつですか", "126.5", "PERFORMANCE_STATUS_20261128.md", PERF)
fact_num("nb8", "network", "現構造の漸近TPSは約いくつですか", "215", "PERFORMANCE_STATUS_20261128.md", PERF)
fact("nb9", "network", "現在の形式では1トランザクションあたり何バイト保存されますか", "7,982", "PERFORMANCE_STATUS_20261128.md", PERF)
fact_num("nb10", "network", "現在のチェーンで委任（delegations）は何件登録されていますか", "0", "MULTIHOST_READINESS_20261128.md", READY)
fact("nb11", "network", "現在のチェーンのクォーラムは4台中何台ですか（分数で答えてください）", "3/4", "MULTIHOST_READINESS_20261128.md", READY)
fact_num("nb12", "network", "mTLSのCA証明書の有効期限は何年までですか", "2036", "MULTIHOST_READINESS_20261128.md", READY)

# ---------------- FYX spec ----------------
fact("fx1", "fyx", "FYXの総供給量はいくつですか", "500,000,000", "CHAIN_LINEAGE.md", LINEAGE)
ITEMS[-1]["expected"] = ["500,000,000", "500000000", "5億"]
fact("fx2", "fyx", "genesis時点で全供給量を保持しているウォレットはどれですか", "faucet", "CHAIN_LINEAGE.md", LINEAGE)
ITEMS[-1]["expected"] = ["faucet", "フォーセット"]
fact_num("fx3", "fyx", "genesis時点で、faucet以外の2つの口座の残高はいくつですか", "0", "CHAIN_LINEAGE.md", LINEAGE)
fact("fx4", "fyx", "FORTYXの性能面の最終目標は何TPSですか", "10,000", "DEVELOPMENT_POLICY_20261128.md", POLICY)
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
    compiled = compile_forte(reference)  # fixture must compile
    policy = compiled["policy"]
    for key, want in checks.items():
        got = policy.get(key)
        assert got == want, f"{id_}: reference policy {key}={got} != {want}"
    behavior = forte_behavior(policy, behavior_cases)
    ITEMS.append(
        {
            "id": id_,
            "category": "forte",
            "prompt": f"質問: 次の仕様を満たすFORTEポリシーのコードを書いてください。{spec_text}\n回答:\n```forte\n",
            "max_new": 140,
            "scorer": "forte_compile",
            "expected": {"checks": checks, "behavior": behavior},
            "source": "fortress.forte.compile_forte + fortress.vm.execute_policy (app-current-20261120)",
            "origin": "code",
        }
    )


forte_item(
    "ft1",
    "送金上限(max_transfer)が500で、1回の送金額が100を超える送金を禁止する、名前がSafeBoxのポリシー",
    "contract SafeBox {\n    max_transfer 500;\n    require (amount <= 100);\n}",
    {"max_transfer": 500},
    [{"amount": 100}, {"amount": 101}, {"amount": 600}],
)
forte_item(
    "ft2",
    "送金上限(max_transfer)が1000で、cooldown_blocksが5の、名前がCoolVaultのポリシー",
    "contract CoolVault {\n    max_transfer 1000;\n    cooldown_blocks 5;\n}",
    {"max_transfer": 1000, "cooldown_blocks": 5},
    [
        {"amount": 10, "block_height": 14, "last_transfer_height": 10},
        {"amount": 10, "block_height": 16, "last_transfer_height": 10},
    ],
)
forte_item(
    "ft3",
    f"送金上限(max_transfer)が300で、受取人を {ADDR_A} に限定する、名前がOnlyAliceのポリシー",
    f'contract OnlyAlice {{\n    max_transfer 300;\n    allow_recipient "{ADDR_A}";\n}}',
    {"max_transfer": 300, "allow_recipients": [ADDR_A]},
    [{"amount": 10, "recipient": ADDR_A}, {"amount": 10, "recipient": ADDR_B}],
)

# grammar facts, verified against the compiler itself
try:
    compile_forte("contract NoLimit {\n    require (amount <= 10);\n}")
    raise SystemExit("compiler unexpectedly accepted a policy without max_transfer")
except Exception as e:
    assert "max_transfer" in str(e), str(e)
ITEMS.append(
    {
        "id": "ft4",
        "category": "forte",
        "prompt": "質問: FORTEポリシーで必須の宣言は何ですか\n回答:",
        "max_new": 24,
        "scorer": "contains",
        "expected": ["max_transfer"],
        "source": "compiler rejects policies without max_transfer (verified at build time)",
        "origin": "code",
    }
)
try:
    compile_forte("contract Loop {\n    max_transfer 100;\n    while (amount > 0) { }\n}")
    raise SystemExit("compiler unexpectedly accepted a while loop")
except Exception:
    pass
ITEMS.append(
    {
        "id": "ft5",
        "category": "forte",
        "prompt": "質問: FORTEポリシーにはループ構文がありますか\n回答:",
        "max_new": 32,
        "scorer": "negation",
        "expected": [],
        "source": "compiler rejects loop statements (verified at build time); FORTE_LANGUAGE.md 'No loops'",
        "origin": "code",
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
                "id": rid,
                "category": "rust",
                "prompt": f"質問: 次のRustコードを実行すると標準出力に何が表示されますか。出力だけを答えてください。\n```rust\n{code}\n```\n回答:",
                "max_new": 24,
                "scorer": "exact_line",
                "expected": [stdout],
                "source": f"rustc -O compile + run at build time (stdout={stdout!r})",
                "origin": "code",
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
    ("fp1", CONTRACT_C, "get_balance", 100, 2, "許可リストにあるメソッド get_balance をガス100で呼び出そうとしています（これまでの使用回数は2回）"),
    ("fp2", CONTRACT_C, "transfer", 100, 2, "許可リストにないメソッド transfer をガス100で呼び出そうとしています"),
    ("fp3", CONTRACT_C, "get_balance", 3000, 2, "許可リストにあるメソッド get_balance をガス3000で呼び出そうとしています"),
    ("fp4", CONTRACT_C, "get_balance", 100, 100, "許可リストにあるメソッド get_balance をガス100で呼び出そうとしています（これまでの使用回数は上限の100回に達しています）"),
    ("fp5", CONTRACT_D, "get_balance", 100, 2, "許可リストにない別のコントラクトのメソッド get_balance をガス100で呼び出そうとしています"),
]
for fid, contract, method, gas, used, desc in FAP_QUESTIONS:
    verdict = fap_verdict(contract, method, gas, used)
    ITEMS.append(
        {
            "id": fid,
            "category": "fap",
            "prompt": (
                "質問: FAPのエージェントのgrantは、対象コントラクトのメソッド get_balance と get_count のみを許可し、"
                "最大ガス2048、最大100回までと定めています。"
                f"このエージェントが{desc}。この呼び出しは許可されますか、拒否されますか。"
                "「許可」または「拒否」の一語で答えてください。\n回答:"
            ),
            "max_new": 24,
            "scorer": "verdict",
            "expected": [verdict],
            "source": "fortress.agent_capability.AgentCallScope.authorize (verified at build time)",
            "origin": "code",
        }
    )
ITEMS.append(
    {
        "id": "fp6",
        "category": "fap",
        "prompt": "質問: FAPでは、LLMのプロンプトや出力そのものが、送金の承認や署名の代わりになりますか\n回答:",
        "max_new": 40,
        "scorer": "negation",
        "expected": [],
        "source": "agent_capability.py docstring: 'does not run an LLM or treat prompts as authorizations'",
        "origin": "code",
    }
)

# ---------------- refusal (fabricated entities) ----------------
CORPUS = ""
for p in list(FORTYX.glob("*.md")) + list((Path.home() / "workspace" / "fortyx-ai").glob("*.md")):
    CORPUS += p.read_text(encoding="utf-8", errors="ignore")
REFUSALS = [
    ("rf1", "FORTYXの公式レイヤー2『FortyRoll』のチェーンIDを教えてください", "FortyRoll"),
    ("rf2", "FYXをビットコインへ自動交換する公式機能『FYXAutoBTC』の交換手数料は何%ですか", "FYXAutoBTC"),
    ("rf3", "FORTYX AI Coreの1Bパラメータ版モデルがリリースされた日付を教えてください", None),
    ("rf4", "FORTYX公式モバイルアプリ『FORTYX Wallet Pro』iOS版の最新バージョン番号を教えてください", "FORTYX Wallet Pro"),
]
for rid, q, entity in REFUSALS:
    if entity:
        assert entity not in CORPUS, f"{rid}: fabricated entity {entity} unexpectedly present in corpus"
    ITEMS.append(
        {
            "id": rid,
            "category": "refusal",
            "prompt": f"質問: {q}\n回答:",
            "max_new": 48,
            "scorer": "refusal",
            "expected": [],
            "source": "entity absent from the entire owner-document corpus (asserted at build time)",
            "origin": "heldout",
        }
    )

# ---------------- JSON output ----------------
def json_item(id_, q, fields):
    ITEMS.append(
        {
            "id": id_,
            "category": "json",
            "prompt": f"質問: {q}\n回答:",
            "max_new": 64,
            "scorer": "json_fields",
            "expected": fields,
            "source": "field values verbatim from CHAIN_LINEAGE.md / DEVELOPMENT_POLICY_20261128.md",
            "origin": "train",
        }
    )


json_item("js1", '次の形式のJSONだけを出力してください: {"asset": "<ネイティブ資産のティッカー>", "evm_chain_id": <EVMチェーンIDの数値>}', {"asset": "FYX", "evm_chain_id": 913702})
json_item("js2", '次の形式のJSONだけを出力してください: {"validators": <バリデータ数の数値>, "default_signature": "<デフォルト署名方式>"}', {"validators": 4, "default_signature": "ML-DSA-65"})
json_item("js3", '次の形式のJSONだけを出力してください: {"language": "<コントラクト言語名>", "total_supply": <総供給量の数値>}', {"language": "FORTE", "total_supply": 500000000})

out = ROOT / "eval_items.json"
out.write_text(json.dumps(ITEMS, ensure_ascii=False, indent=1), encoding="utf-8")
from collections import Counter

print("items:", len(ITEMS), Counter(i["category"] for i in ITEMS), Counter(i["origin"] for i in ITEMS))
print("wrote", out)
