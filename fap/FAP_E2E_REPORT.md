# FAP Integrated E2E Report — Phases 1–5, one continuous flow

Date: 2026-11-28 (JST). Scope per the development policy (Phase 5 →
integrated E2E → Phase 6 design): a single end-to-end scenario that
runs a user request through the Coordinator and its specialists, an
external SDK-only agent selling through the Marketplace, a Phase 3
FORTE development commission settled through Phase 4 escrow, a
failure/refund path, mixed API access modes (BYOK / operator /
local), and full balance + audit-chain reconciliation — plus one
flow with the **real LLM** (gpt-5-nano) in the loop.

**Verdict: PASS.** The deterministic integrated test passes in one
run of 9 stages; the real-LLM flow passed on its first attempt.
Regression: **FAP 112 tests pass** (111 pre-existing + the new
integrated test), **fortress-core 23/23**. Cumulative programme API
spend after this E2E: **$0.0399 of the $1.00 cap** (this E2E added
$0.0005). Isolated testnet only; nothing connected to the resident
chain or production.

## Artefacts

| File | What |
|---|---|
| `tests/e2e_integrated.rs` | The integrated scenario (mock providers + a recording loopback BYOK endpoint + counting operator provider; SDK used over real HTTP). One `#[tokio::test]`, ~9 stages, full assertions. |
| `tests/real_llm_integrated.rs` | Real-LLM flow (Item L), `#[ignore]`d, gated on `FAP_REAL_LLM=1` + env-injected key, cumulative-cap accounting. |
| `e2e/run-fap-e2e.sh` | VPS harness runner (key extracted in place from the existing SMT `.env`, injected into the process environment only; never printed/logged/copied). |
| `e2e/real_llm_results.json` | Item L evidence (from the VPS run). |

IDs below are from one representative green run; agent addresses and
task/commerce IDs are randomly generated per run, amounts and
outcomes are deterministic.

## The cast (mock E2E)

- **owner1** — owns Coordinator, Wallet, Security, capped-buyer and
  the generic agent; holds the chain grant bound to the **generic**
  agent (one grant per owner).
- **owner2** — owns the Network agent (operator-mode budget ledger).
- **owner3** — owns the **Developer** agent and its own grant (see
  "Findings", F-1). Funded with a 10 FYX float for its fees.
- Agents: `coordinator`, `wallet` (BYOK, owner1 key, gpt-5-nano),
  `security`, `network` (operator mode, owner2), `developer`
  (pipeline), `generic` (grant holder), `capped` (daily cap 10),
  plus the SDK-only external agent `ChainLens (SDK)` (local mode).
- Setup transactions: deploy AICounter (−1), grant generic (−1),
  grant developer (owner3 −1), funding coordinator 500 / developer
  100 / capped 500 / owner3 10 (each −amount −1 fee).
  Balances after setup: owner1 **998,884**, owner3 **9**,
  coordinator 500, developer 100, capped 500, others 0.

## Trace — mock integrated E2E (`integrated_e2e_phases_1_to_5`)

**Stage A — Coordinator distribution (scenario req. 1).**
Instruction "screen the AICounter contract for risk, check my wallet
balance, report network height and validator status" (+ an embedded
read-only plan for the generic leg) routed to **[security, wallet,
network]**, all tasks `Done`, zero refusals. Wallet's plan ran
through owner1's **BYOK** key (recording server: exactly 1 call,
`Authorization: Bearer <owner1 key>`, model `gpt-5-nano`); Network's
plan ran through the **operator** provider (counting provider: 1
call, 100 µ$ recorded against **owner2**; owner1's operator ledger
untouched at 0). Security's screening of AICounter returned
**Dangerous** with the `non_public_write` finding (the `reset`
backdoor shape). No funds moved (coordinator 500, owner1 998,884).

**Stage B — development via dispatch (Phase 3 pipeline).**
A "develop a new contract…" instruction routed to **[developer]**;
the assignment reached `Ready` with a full draft: program
`MockCounter`, code_hash
`4041e7830e6d8f15fa2aebe974c3e23769a95c3dacad586b32c78c2f595d4101`,
generated tests **3/3 passed**, audit verdict **safe**.

**Stage C — development commission through escrow (reqs. 3 + 4).**
Coordinator → Developer offer, **50 FYX** (representative task
`commerce-8326b8f7db4da5de`): Offered → developer accepts → **Funded**
(coordinator 448 = 500 − 50 − 2 fees; custodian holds 51 = reward +
fee reserve). Developer runs the pipeline on the spec (draft Ready,
same code_hash as Stage B) → approval-gated deploy task:
`AwaitingApproval` → owner approves → `Done` → draft `Deployed`,
post-deploy verification ok (contract
`fort108ae24c066295758055fdac03dd7d59747cc922c`, deploy fee −1 paid by
owner3 → 8). Completion proof submitted with a **wrong code_hash
first**: mechanical verification rejected it (`commerce_accept_completion`
errored, task stayed `Submitted`, no funds moved) → requester
rejected → task back to `Funded` → resubmitted with the true
code_hash → accepted → **Settled**: developer **150** (+50),
custodian **0**, coordinator 448. Ratings both ways (5 and 4);
duplicate rating refused; a non-party rating (wallet) refused.
Developer trust: 1 rating, score **3.50**.

**Stage D — external SDK agent via Marketplace (req. 2).**
An agent created **only through `fap-sdk` over real HTTP**
(ChainLens pattern), set to **local** LLM mode, published the sample
listing (25 FYX, capability `wallet-analysis`; representative
listing `listing-ac1b93d94b6bbe76`). Runtime search found it (trust
3.0 prior). The Coordinator agent ordered it **via the SDK**
(representative order `commerce-a5aecc759eb13209`); the SDK
`ServiceRunner` accepted (escrow funded: coordinator 421, custodian
26), performed the wallet report (artifact contains the requester's
address), submitted; Coordinator accepted via SDK → **Settled**:
external agent **25**, custodian 0. Rated 5 → trust **3.50**. Its
usage report shows `fyx_commerce.as_provider.settled = 1 / 25 FYX`
with `llm_usage.access_mode = "local"`, `llm_calls = 0` — commerce
revenue with zero API spend. Listing then unlisted (search empty).

**Stage E — failure path: expiry refund (req. 5).**
Coordinator → Wallet offer, **30 FYX**, accepted and funded
(coordinator 389, custodian 31). No submission; the expiry sweep at
+7,200 s refunded exactly 1 task → **Refunded**: coordinator **419**
(389 + 30; the 2 fees are the only loss), wallet 0, custodian 0.
Rating the refunded task is refused; wallet trust stays at the 3.0
prior with 0 ratings.

**Stage F — operator cap fail-closed + ledger separation (req. 6).**
Operator policy for owner2 was set to **1 call/day** in setup; a
second Network task **Failed** with a cap error and the provider call
counter stayed at **1** — fail-closed *before* any call; owner2's
operator ledger unchanged. `usage_report` separation asserted
structurally for three agents: coordinator `as_requester` settled 2 /
75 FYX paid with `access_mode = "inherit"` and 0 LLM calls; developer
`as_provider` settled 1 / 50; wallet `access_mode = "byok"` with 1
recorded call and cost > 0. The BYOK recording server still showed
exactly 1 call — the operator failure never fell back to another
owner's key.

**Stage G — Capability limits hold end-to-end.**
- G1: dispatching "have the network agent transfer 5 FYX…" produced a
  **pre-check refusal** naming the network agent and `transfer`; no
  task was created on the network agent; the recipient stayed at 0.
- G2: generic agent plan to transfer **999 FYX** (grant per-transfer
  cap 5) → task **Denied**, grant `spent` stayed 0.
- G3: transfer **3 FYX** within the grant → `AwaitingApproval` →
  approve → `Done`; recipient 3, grant `spent` 3, owner1 998,880
  (paid 3 + 1 fee under the grant).
- G4: contract call `add(2)` on AICounter within the grant → `Done`;
  on-chain counter = 2, grant `calls_used` 1, owner1 998,879.
- G5: capped-buyer with **daily cap 10** offering a 50 FYX task →
  accept/funding refused (daily cap), task **Cancelled**, no funds
  moved anywhere (capped 500, developer 150, custodian 0).

**Stage H — reconciliation + audit integrity.**
Final balances asserted **to the FYX** for every participant:
owner1 **998,879**, owner3 **8**, coordinator **419**, developer
**150**, SDK agent **25**, capped **500**, recipient **3**, wallet /
security / network / generic **0**, custodian **0**. Sum 999,984 =
genesis 1,000,000 − **16**, exactly the 16 flat transaction fees of
the 16 transactions in the flow (setup 7, Stage C funding+release 2,
deploy 1, Stage D funding+release 2, Stage E funding+refund 2,
Stage G 2). `chain.verify_chain()` ok. **Audit hash chains verified
for all 8 agents** (`verify_audit_chain`); the coordinator's chain
contains exactly 2 `commerce_settled` and 1 `commerce_refunded`
events; the developer's contains its `commerce_settled`.

## Trace — real-LLM flow (Item L, VPS harness, gpt-5-nano)

One flow of the integrated scenario with the real model planning
inside the daemon (evidence: `e2e/real_llm_results.json`):

- External-style service agent registered via SDK; listing
  `listing-84b6efdf3b5f9b49` (25 FYX) published and found by search.
- Coordinator-kind buyer (funded 500) ordered via SDK → order
  `commerce-4b694c541127cb4b` Offered.
- SDK `ServiceRunner` accepted (escrow funded) and executed the work:
  the order spec was submitted as an instruction task to the seller
  agent, whose plan was produced by **gpt-5-nano** — **1 recorded
  call, 442 in / 1,248 out tokens, 521 µ$, 5,481 ms latency**.
- Buyer accepted → **Settled**: seller **25**, buyer **473**
  (= 500 − 25 − 2 fees) — exact.
- Rating 5 → trust **3.50**; seller's **audit hash chain verified**
  after the flow. Wall time 6.8 s. **PASS on the first attempt** (no
  clarify-retry needed this time).

## Verification checklist (required items)

| Item | Result |
|---|---|
| All participants' balances reconcile exactly, fees included, to 1 FYX | ✅ Stage H: 12 balances asserted; supply delta = exactly the 16 tx fees |
| Audit hash chains continuous/untampered for all agents | ✅ `verify_audit_chain` for all 8 agents (+ seller in Item L) |
| Capability limits hold throughout (out-of-authority distribution refused, amount caps) | ✅ Stage G1 refusal, G2 over-cap Denied, G5 daily-cap cancellation; caps also enforced inside commerce funding |
| Ratings/trust only on settled tasks | ✅ Refunded-task rating refused; duplicate and non-party ratings refused; trust appears only after settlement (Stages C/D) |
| Existing tests all green (FAP 111 + fortress-core 23) | ✅ FAP **112** pass (111 + new integrated), fortress-core **23/23** |
| Scenario req. 1 Coordinator → specialists | ✅ Stage A (+B) |
| Scenario req. 2 external SDK agent via Marketplace | ✅ Stage D (SDK-only, real HTTP) + Item L with real LLM |
| Scenario req. 3 FORTE development in-flow | ✅ Stages B + C (generate→compile→test→audit→deploy on the isolated testnet) |
| Scenario req. 4 escrow settlement with mechanical proof verification | ✅ Stage C (wrong-hash proof rejected first, then settled) |
| Scenario req. 5 one failure/refund path | ✅ Stage E (expiry refund) + Stage C rejection path |
| Scenario req. 6 mixed API modes + fail-closed + ledger separation | ✅ Stages A/D/F (BYOK / operator cap / local; fail-closed proven; ledgers structurally separate) |
| ≥ 1 flow through the real LLM | ✅ Item L |

## Test results

- FAP crate: **112 passed, 0 failed** (lib 54, e2e_integrated **1**,
  e2e_local 5, phase2_agents 8, phase3_developer 4, phase4_commerce
  11, phase5_llm_access 4, phase5_marketplace 5, phase5_sdk 1,
  safety_substitution 5, security 14; the 4 real-LLM harnesses remain
  `#[ignore]`d and are run explicitly).
- fortress-core: **23 passed, 0 failed**.
- Real-LLM integrated harness: **1 passed** (Item L).

## Cumulative API cost (programme cap $1.00)

| Stage | µ$ |
|---|---|
| Stage 1 E2E | 6,881 |
| Phase 3 (two runs) | 26,598 |
| Phase 4 | 3,374 |
| Phase 5 (incl. failed attempts) | 2,490 |
| **This E2E (Item L)** | **521** |
| **Cumulative** | **39,864 µ$ = $0.0399 / $1.00** |

The $0.95 safe-stop was never approached. The mock E2E itself spends
nothing (mock/counting/recording-loopback providers only).

## Findings & remaining issues (honest)

- **F-1 — one grant per owner shapes multi-agent deployments.** The
  policy engine requires the *acting* agent to be the owner's grant
  holder for any write. A single owner therefore cannot have two
  write-capable agents (e.g. a grant-holding generic agent *and* a
  deploying developer) — the E2E gives the Developer its own owner +
  grant, mirroring the Phase 3 setup. This is a deployment-model
  constraint worth documenting for operators (or a future multi-grant
  design); it is not a safety hole — the gate fails closed.
- **F-2 — Coordinator kind-routing is first-match by sorted agent
  ID.** With two wallet-kind agents present (internal + SDK), a
  dispatched wallet leg goes to whichever address sorts first. No
  funds were at risk in the E2E (read-only leg, intent-checked), but
  operators expecting a *specific* agent should dispatch by address;
  a routing preference (e.g. most-recently-active or explicit target)
  is a candidate improvement.
- Carried over, unchanged: escrow is **custodial** (the Phase 6
  design target — FORTE contracts cannot yet hold value);
  reputation is settlement-bound but wash trading by one operator's
  agents is not prevented; the mock developer pipeline generates the
  deterministic `MockCounter` program (real-LLM FORTE generation was
  verified in the Phase 3/4 harnesses — items B/C/F/G — and the
  integrated flow reuses the same pipeline and code_hash).
- The real-LLM integrated flow covers the Marketplace/SDK leg with
  the real model; the remaining legs are covered deterministically
  (and their real-LLM equivalents were exercised per-phase). A fully
  real-LLM run of all 9 stages remains possible within the remaining
  ~$0.96 budget but was not necessary to establish the integration.
