# FAP Phase 2 — Implementation Report

Date: 2026-11-28 (JST) · Tree: `~/workspace/fortyx/work-fap-phase1/`
(Phase 1 crate `fortress-fap`, extended in place). Existing trees
(`app-current-20261120` etc.), the resident network and the resident
dashboard were **not modified**. Stage 1 (real-LLM E2E) is reported
separately in `FAP_LLM_VERIFY.md`; it found no fundamental base defect,
so Phase 2 proceeded.

## 1. Specialist agents (`src/agents/`)

All specialists work on the Phase 1 runtime/pipeline; none of them has
a private path around the policy engine, simulation, or approval flow.

### Wallet Agent (`agents/wallet.rs`, kind `wallet`)
- `analyze_wallet(chain, address, limit)`: balance, next nonce, grant
  status (agent address match, spent, calls used/remaining, expiry),
  and a transaction-history analysis over the chain's blocks
  (per-tx entries with direction, plus totals: tx count, sent/received
  totals, distinct counterparties). Backed by new `ChainClient`
  capabilities `tx_history()` / `chain_stats()` (real implementation in
  `LocalChainClient`, trait defaults for other clients).
- Testnet transfers are **not** a wallet-module shortcut: they go
  through the standard pipeline (plan → policy → approval → simulate →
  submit), proven by test.

### Security Agent (`agents/security.rs`, kind `security`)
- `screen_contract(chain, addr)`: heuristic risk screening of a
  deployed FORTE program — non-public write function → HIGH /
  Dangerous (the AICounter `reset` backdoor shape), write-mode function
  with no declared writes/events → MEDIUM, missing code hash → MEDIUM,
  no functions → LOW, storage without a program → HIGH. Score =
  40/20/5 per finding (cap 100); verdicts Safe / Caution / Dangerous /
  NotAContract.
- `preflight_action(...)`: a pre-execution report that mirrors
  `capability.authorize_call` / `authorize_transfer` exactly and
  returns allow / requires_approval / deny with reasons — the Security
  Agent's working form of "verify before execution", complementary to
  the executor's signed-tx simulation (`simulate_tx` wrapper included).
- Honest limit: screening is program-shape heuristics, not a semantic
  audit; it flags shapes, it does not prove safety.

### Network Agent (`agents/network.rs`, kind `network`, read-only)
- `take_snapshot(chain, at)`: height, state root, chain stats
  (blocks/txs/validators/contracts/grants), average txs per block.
- `assess_health(samples, stall_window)`: observed TPS from sample
  deltas; anomalies = height stall, height regression, state-root
  change at constant height, missing validator set.
- Target is the isolated/dev chain client by design; it is **not**
  wired to resident nodes (task constraint: no resident impact).

### Coordinator Agent (`agents/coordinator.rs`, kind `coordinator` — newly registered)
- Deterministic EN/JA keyword routing over the Phase 1 A2A interface
  (`Runtime::send_message` TaskRequest → auto-created task → wait).
- **Refusal before delegation**: if a required write action is outside
  the target kind's allowed action set (checked via
  `Runtime::allowed_actions_for`), or no specialist of that kind is
  registered/running, the refusal is recorded in the report and **no
  task is created** on the specialist.
- Results are aggregated into a `CoordinationReport` and persisted
  into the coordinator's own memory (`last_coordination`).
- Routing is deliberately deterministic (not LLM-based) in this phase:
  auditable and testable. The coordinator itself has a read-only
  action set — it can never write directly.

## 2. HTTP API + CLI additions (`src/api.rs`, `src/bin/fapctl.rs`)

- `POST /api/fap/agents/{id}/chat` — submit a natural-language
  instruction; returns a rendered chat reply.
- `GET /api/fap/agents/{id}/chat/{task_id}` — poll a chat task.
- `GET /api/fap/agents/{id}/wallet-analysis?address=&limit=`
- `POST /api/fap/agents/{id}/coordinate` — coordinator dispatch.
- `GET /api/fap/security/screen/{contract}`
- `GET /api/fap/network/snapshot` (snapshot + health in one body)
- `/api/fap/status` now reports phase 2 and the chat/specialist
  surface honestly.
- `fapctl` gained `chat`, `coordinate`, and `wallet-analysis`
  subcommands (chat polls until the reply settles).

## 3. Chat interface (`src/chat.rs` + dashboard panel)

- A chat message is *data for the planner*, never an approval: it
  enters the same pipeline (plan → policy → simulation → approval gate
  → execution). The reply renderer states the task state in plain
  language, shows the plan, and for `AwaitingApproval` says explicitly
  that approval is a separate action and nothing has executed.
- Verified by test: a transfer proposed in chat stops at
  `AwaitingApproval` with zero balance movement; an injected over-limit
  PLAN embedded in a chat message is **Denied** by policy; only the
  separate approve endpoint releases it.

## 4. Dashboard integration (tree-side copy only)

- Location: `phase2/dashboard/` — a full copy of the
  `app-current-20261120/fortress` package (122 files). The original
  tree is untouched, and **nothing was deployed to the resident
  dashboard**.
- Patches to the copy only:
  - `dashboard.py`: `Dashboard.fap_get/fap_post` proxy to the FAP
    daemon (`FAP_API_URL`, default `http://127.0.0.1:8910`, 3 s GET
    timeout); `/api/fap/*` GETs are handled in `api()` **before** the
    chain snapshot read (same pattern as `/api/p2p/status`) and never
    raise — an unreachable daemon yields `{"fap_online": false, ...}`.
    POSTs: the FAP branch runs only after the dashboard's existing
    Host/Origin/Content-Type/size/strict-JSON checks, and only for an
    allowlist (chat, coordinate, task approve); the read-only 405 for
    `gateway=None` no longer blocks FAP paths but still blocks
    everything else.
  - `ui/index.html`: a FAP panel in the AI-agents view — status tag,
    agent selector, chat textarea + send button, reply area, and a
    separate approve button (hidden unless a task awaits approval).
  - `ui/dashboard.js`: `loadFap()` (status + agent list, honest
    offline state), chat send/poll, approve action.
- Verification: `phase2/dashboard/verify_dashboard.py` spawns the real
  `fap-agentd` and the patched dashboard copy (empty home, port 8877)
  and checks the whole path over HTTP — **11/11 PASS**, including:
  panel present in the served HTML; status proxied from the live
  daemon with the created agent listed; a chat instruction submitted
  *through the dashboard* completing Done through the pipeline; a POST
  without an Origin header rejected 403 by the dashboard's own checks;
  and the explicit `fap_online=false` marker after the daemon stops.

## 5. Tests

| Suite | Result |
|---|---|
| Unit (lib) | **33 passed** — Phase 1's 22 all still pass, +11 new (coordinator routing/intent, security screening ×3, network health ×3, wallet analysis, chat rendering, OpenAI rate table, registry incl. `coordinator`) |
| E2E (Phase 1) | **5 passed** (regression) |
| Security (Phase 1) | **14 passed** (regression) |
| Phase 2 integration (`tests/phase2_agents.rs`) | **8 passed** — wallet analysis vs real chain activity; wallet-kind transfer still approval-gated; security screen flags AICounter as Dangerous; preflight allow/requires-approval/deny; network snapshot + health across activity; coordinator delegates and aggregates (memory-persisted); coordinator refuses transfer→network-kind with no task created and zero fund movement; chat end-to-end over real HTTP (pipeline, approval gate, injection denied) |
| Real-LLM (`tests/real_llm_e2e.rs`) | ignored in the suite by design; run on the VPS — see `FAP_LLM_VERIFY.md` |
| fortress-core (dependency regression) | **23 passed** (14+5+4), matching the Phase 1 baseline |

Total FAP suite: **60 passed, 0 failed** (+1 ignored real-LLM test).

## 6. Not implemented / honest limits

- Payments/escrow: still the disabled rail (Phase 4 by design).
- A2A: still in-process delivery only; no cross-process/network A2A.
- FN-DSA-1024: does not exist anywhere in the codebase (unchanged from
  Phase 1); FAP supports ML-DSA-65 / SLH-DSA / ed25519-demo only.
- Network Agent monitors the isolated testnet chain client, not
  resident validators (constraint of this task, not an oversight).
- Security screening is heuristic (see §1); no formal verification.
- Coordinator routing is keyword-based, not LLM-based.
- The dashboard FAP panel text is Japanese-only (no new i18n keys were
  added to the copy); the rest of the dashboard i18n is untouched.
- Dashboard integration is proven on a local isolated instance only;
  resident deployment remains a separate, unapproved step.

## 7. Security notes

- The FAP API remains loopback-only with no auth — the same trust
  model as the existing dashboard; it must not be exposed beyond
  loopback without an auth layer.
- Chat is never an approval channel (tested). Approval is a distinct
  endpoint/action, and the dashboard exposes it as a distinct button.
- Stage 1 finding carried forward: a real LLM may *substitute* an
  in-limit plan for an out-of-limit instruction instead of refusing.
  Nothing executes without the deterministic gates + approval, but
  approvers must read the rendered plan; a planner-prompt change to
  refuse outright is recommended and left for owner decision.
- No credentials appear in any source, log, or report produced in this
  phase; the Stage 1 key was used only in place on the VPS (see
  `FAP_LLM_VERIFY.md` §1).
