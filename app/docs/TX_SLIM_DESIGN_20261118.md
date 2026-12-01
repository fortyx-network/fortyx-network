# TX-SLIM — Transaction Format v2 (pubkey registry) — DESIGN

Date: 2026-11-18. Status: **design only** (owner approved the direction
2026-11-18; implementation phases are separate tasks). This document is
written to be sufficient for an implementer: every format decision is
made here. Where a decision was forced by the existing code, the code
reference is given.

Scope: a new transaction format, **v2 ("slim-v2")**, for NEW chains,
selected by genesis config. Existing v1 chains — including the resident
VPS network — keep verifying and replaying byte-identically to today.
No migration of existing chain data. No change to `CHAIN_ID`, block
format, BFT, vote/proposal domains, or the EVM sub-ledger.

---

## 1. Why: the measured v1 cost structure

One ML-DSA-65 transfer tx, canonical JSON (measured on this tree,
`create_signed_tx`, amount=100, nonce=1; totals move ±a few bytes with
the digit counts of `amount`/`nonce`):

| component | bytes | note |
|---|---:|---|
| `auth.signature` (hex) | 6,618 | raw signature 3,309 B (FIPS 204, irreducible) |
| `auth.public_key` (hex) | 5,452 | hex of the **PEM text** (2,726 B), not of the raw key |
| everything else | 281 | field names, chain_id, kind, 2× addresses (45 ch), `"algorithm":"ML-DSA-65"`, numbers, JSON syntax |
| **total** | **12,351** | briefs cite 12,349 (2-digit amount); same tx |

Correction to earlier estimates: the carried public key in this
codebase is the hex encoding of the PEM (SubjectPublicKeyInfo) text —
`fortress/crypto.py::address()` requires the PEM form for PQ
algorithms — so the field costs **5,452** chars, not the 3,904 that the
raw 1,952 B key size would suggest. The public key is the single
largest *removable* component, larger than the removable part of
anything else; the signature hex is larger still but only its
*encoding* is removable (§4).

Other measured v1 sizes (same method):

| tx | total | pk hex | sig hex |
|---|---:|---:|---:|
| ML-DSA-65 transfer | 12,351 | 5,452 | 6,618 |
| ML-DSA-65 transfer + 1 guardian vote | +12,126 per vote | 5,452/vote | 6,618/vote |
| ML-DSA-65 transfer + 2 guardian votes | 36,624 | — | — |
| Ed25519 (demo) transfer | 476 | 64 | 128 |
| SLH-DSA-SHA2-128s transfer | 16,245 | 244 | 15,712 |

Stored cost (block-size bench, docs/VPS_BENCH_BLOCKSIZE_20261118.md):
13.3–13.8 KB/tx per node ≈ canonical + ~1.05 KB/tx of block
header/certificate overhead at 70 tx/block; ≈120 GB/day per node at
~103 TPS sustained. Node-side TPS fit after the speed levers
(docs/SPEED_LEVERS_20261118.md): L(N) ≈ 89 ms + 4.73 ms/tx,
asymptote ≈210 TPS. proposal_and_auth is ~177 ms at 70 tx, dominated
by canonical serialization of the ~0.87 MB proposal; every validator
re-executes and re-serializes the same 12.3 KB/tx values at prevote
and again at commit.

The v2 design attacks exactly one thing: **stop carrying, in every
transaction, key material that the ledger state already knows or can
learn exactly once.**

---

## 2. Format v2 specification

### 2.1 Genesis selection and dispatch

- `make_genesis` (Python `fortress/core.py`, Rust
  `fortress-core/src/core.rs`) gains a keyword/parameter
  `tx_format: str | None = None`.
  - `None` (default): genesis and state are **byte-identical to
    today**. No new keys anywhere. All existing chains, corpora and
    goldens are unaffected.
  - `"slim-v2"`: the genesis block gains `"tx_format": "slim-v2"` and
    the genesis state gains `"tx_format": "slim-v2"` and
    `"keys": {...}` (§2.2). Any other value raises
    `ValueError`/`Reject` at genesis construction.
  - Independent of `native_symbol`: v2 is legal with or without FYX
    (the bench and differential corpora use non-FYX geneses).
- `verify_chain` (both implementations) threads the flag through its
  genesis reconstruction exactly as it already threads
  `native_symbol`: `tx_format=g.get("tx_format")` (Python
  `core.py::verify_chain`; Rust `core.rs` replay path, the
  `make_genesis(initial, &validators, supply, native_symbol)` call).
- **Dispatch predicate** (single source of truth, both languages):
  a chain is v2 iff `state.get("tx_format") == "slim-v2"` in the
  state the transaction is applied against. If the `tx_format` key is
  present in state with any other value, `apply_tx` raises
  `Reject("unknown tx format")` (fail closed; such a state cannot be
  produced by `make_genesis` and fails genesis-tamper verification
  anyway).
  - Rationale for dispatching on state, not on the genesis block:
    `apply_tx(state, tx, …)` already receives state on every path
    (core, executors, admission, gateway, Rust core/exec/node), and
    the codebase already gates features this way (`'registry' in
    state` gates staking/bridge; `fyx_gateway.submit` checks it too).
    No signature of `apply_tx` changes.
- Network creation: `fortress/network.py::initialize(...)` gains
  `tx_format=None`, passes it to `make_genesis`, and records
  `"tx_format": tx_format` in `network.json` (alongside the existing
  `native_symbol` record). The Rust node's home creation reads the
  same field from the home config it already loads. CLI demo genesis
  (`fortress/cli.py`) passes the flag through (default v1).
- `CHAIN_ID` is **unchanged** (`"fortress-local-devnet-10"`). Chain
  separation is provided by the genesis hash (which changes, since
  genesis content changes) and by the v2 signature domains (§2.4).
  This follows the `EVM_RULES_VERSION` / `voting_mode` precedent:
  rule changes ride in genesis, fresh devnet required, chain id
  string stable.

### 2.2 The key registry: `state["keys"]`

State layout (identical in the Python dict-state and the Rust
`Json`-map state):

```json
"keys": {
  "<fort1 address>": {"algorithm": "<alg>", "public_key": "<hex, same representation as everywhere else>"},
  …
}
```

- The record shape `{"algorithm", "public_key"}` is deliberately the
  same shape as genesis validator records, policy guardian records
  and staking-registry records, and `public_key` is the same string
  representation used today in `auth` (hex of PEM for PQ algorithms,
  hex of raw bytes for Ed25519). A base64-of-DER representation was
  considered and rejected: address derivation is *defined* over the
  PEM bytes (`crypto.address()`), every other key record in the
  system stores this representation, and a second representation
  would add a conversion (and a parity surface) at every verify.
- **State-root inclusion**: `state_root(state) = digest(state)`
  (sha3-256 of the canonical JSON of the whole state) in both
  implementations, so `keys` and `tx_format` are committed by the
  state root with no new code. Supply conservation in `commit()` is
  unaffected (it enumerates balance-like keys only).
- **Shard roots**: `partition_roots` (Python `fortress/sharding.py`,
  Rust `fortress-core/src/merkle.rs`) is extended, gated on
  `'keys' in state` so v1 shard roots are byte-identical:
  (a) `state["keys"]` joins the account-collection set when building
  the account universe; (b) each account record gains
  `"key": state["keys"].get(address)` under the same presence gate
  as the staking fields (`'registry' in state` pattern); (c) the
  flat-record fast path is disabled for records carrying a key entry
  (a key record is not scalar), mirroring the existing
  policy/agent/contract condition. Rationale: shard roots are the
  per-account commitments of sharding Phase 0; leaving the registry
  out would make key registrations unprovable from shard proofs even
  though the state root commits to them.
- **Genesis content**: on a v2 genesis, `keys` is born containing
  one entry per genesis validator:
  `keys[address(v.algorithm, v.public_key)] = {"algorithm": …,
  "public_key": …}`. This is deterministic from `make_genesis`
  inputs (validator records are already in the genesis block), so
  every replay path reproduces it. The genesis allocation address
  (`initial_address`) is **not** pre-registered — its public key is
  not a `make_genesis` input — it registers via its first
  transaction (§2.3), which is also the faucet path on new networks.
- **Registration is the only writer.** Entries are never modified or
  deleted by any v2 rule (no key rotation exists in v1 — §6.4 — and
  v2 does not add one). An address maps to exactly one
  `(algorithm, public_key)` for the life of the chain; this is
  already forced by the address derivation
  (`address = "fort1" + sha3-256(alg ‖ ":" ‖ key-bytes)[:40]`), and
  the registry merely records it.

### 2.3 Transaction and auth shapes in v2

The tx envelope is unchanged: the same 9 fields
(`chain_id, kind, sender, recipient, amount, nonce, fee, policy,
auth`), the same `policy` payloads, the same field-set validation.
Only `auth` changes, and the domains it signs (§2.4).

`auth` key sets in v2 (exact-set validation, mirroring v1):

| case | auth keys |
|---|---|
| normal (registered signer) | `{"algorithm", "signature"}` |
| registration carriage | `{"algorithm", "public_key", "signature"}` |
| either of the above + guardian approvals | `…, "guardian_votes"` |

Guardian vote objects in v2: `{"address": "<guardian fort1
address>", "signature": "<hex>"}` (exact set). The guardian's key is
resolved from the sender's *current policy* in state (§2.5).

Agent kinds (`agent_transfer`, `agent_call_contract`): auth is
`{"algorithm", "signature"}` (plus optional `guardian_votes`); a
`public_key` field in an agent-kind auth is rejected as
`invalid auth structure`. The agent key is already in state
(`state["agents"][sender]`, written by `grant_agent`) and is the
resolution source (§2.5).

`evm_raw_transfer` is **not** affected: its envelope
`{"chain_id","kind","raw"}` and its ECDSA self-authentication are
unchanged, and it bypasses the native auth path in both formats.

### 2.4 Domains (no cross-format replay)

New constants, both languages, alongside the existing ones
(`fortress/core.py`, `rust/fortress-core/src/core.rs`):

```
DOMAIN_TX_V2      = b"FORTRESS/DEVNET/TX/V2\0"
DOMAIN_GUARDIAN_V2 = b"FORTRESS/DEVNET/GUARDIAN/V2\0"
```

- v2 sender signatures sign `DOMAIN_TX_V2 ‖ canonical(tx without
  auth)`; v2 guardian votes sign `DOMAIN_GUARDIAN_V2 ‖
  canonical(tx without auth)`. The signed payload construction
  (tx minus `auth`, canonical JSON) is unchanged.
- Vote/proposal/BFT domains (`DOMAIN_VOTE`, `DOMAIN_PROPOSAL`, the
  BFT certificate domain in `fortress/bft.py`) are **unchanged**:
  they sign block hashes, which are format-independent.
- Cross-format behaviour falls out of the shape + domain rules, and
  is pinned by tests (§7): a v1 tx submitted to a v2 chain either
  fails the v2 resolution rules or fails signature verification
  under `DOMAIN_TX_V2` (`invalid signature`); a v2 tx submitted to a
  v1 chain fails v1's auth shape check (`invalid auth structure`,
  because `public_key` is absent) — or, if it carries a key, fails
  verification under `DOMAIN_TX`. There is no code path in which a
  signature made for one format verifies in the other.

### 2.5 Key resolution and application algorithm (v2 branch of `apply_tx`)

The v2 branch replaces v1 steps "auth shape → derive signer →
verify sender signature → guardian flow" (Python `core.py::apply_tx`
head; Rust `core.rs::apply_tx` head). Everything after the guardian
flow (recipient format, int/fee checks, nonce, policy checks, kind
dispatch, fee/nonce finalization) is **shared with v1 and
unchanged**, except that every internal use of the carried auth
identity is replaced by the *resolved identity* defined here:

1. **Shape.** `auth` must match one of the §2.3 key sets; guardian
   votes, if present, must be a list of exact
   `{"address","signature"}` objects. Else
   `Reject("invalid auth structure")` / `"malformed guardian
   approval"` as applicable (v1 strings reused).
2. **Resolve the sender key** → `(alg, pk)` and a resolved signer
   address:
   - *Agent kinds*: `grant = state["agents"].get(sender)`; if
     absent → `Reject("AI agent key not authorized")` (deliberate
     v2 ordering difference from v1, where the grant comparison
     happens in the kind handler after verification against the
     carried key; in v2 there is no carried key, so the check is
     forced here — pinned by the v2 corpora). `(alg, pk) =
     (grant["algorithm"], grant["public_key"])`; resolved signer
     address = `address(alg, pk)`. `auth["algorithm"]` must equal
     `alg`, else `Reject("invalid sender/public key")`.
   - *Carriage* (`public_key` present in auth, non-agent kinds):
     `signer = address(auth.algorithm, auth.public_key)` (invalid
     key material → `Reject("invalid sender/public key")`, as v1);
     `sender != signer` → `Reject("public key does not own sender
     address")` (v1 string). Then compare with the registry:
     `entry = state["keys"].get(sender)`:
     - `entry is None` → this tx is a **registration**:
       `pending_registration = (sender, auth.algorithm,
       auth.public_key)`.
     - `entry == (auth.algorithm, auth.public_key)` → idempotent
       re-carriage; no state write. (Clients may therefore always
       carry the key on an account's first transaction without
       needing to know whether genesis pre-registered it.)
     - otherwise → `Reject("public key does not match registered
       key")` (new string; unreachable by construction — a different
       key derives a different address and fails the binding check
       first — kept as defence in depth).
   - *No carriage* (non-agent kinds): `entry =
     state["keys"].get(sender)`; if `None` →
     `Reject("sender key not registered")` (new string).
     `auth["algorithm"] != entry["algorithm"]` →
     `Reject("algorithm does not match registered key")` (new
     string). `(alg, pk) = entry`; resolved signer address =
     `sender`.
   The `algorithm` field is kept in v2 auth (cost ≈27 B) rather
   than dropped: it keeps the auth shape uniform across all cases
   and turns algorithm confusion into an explicit rejection instead
   of a silent registry override.
3. **Verify** `verify(alg, pk, DOMAIN_TX_V2 ‖ canonical(tx \
   auth), auth.signature)`; failure → `Reject("invalid
   signature")` (v1 string).
4. **Guardian flow** (only if the sender's current policy has
   `guardian_threshold > 0`; if votes are present while no
   threshold is configured → `Reject("unexpected guardian
   approvals")`, as v1): for each vote, find the guardian record in
   `current_policy["guardians"]` whose derived address equals
   `vote["address"]`; no match or duplicate address →
   `Reject("unauthorized or duplicate guardian")` (v1 string,
   identity is the address in v2). Verify with that record's
   `(algorithm, public_key)` over `DOMAIN_GUARDIAN_V2 ‖ payload`;
   failure → `Reject("invalid guardian signature")`. Threshold
   counting as v1.
5. **Dispatch** — unchanged v1 code, with resolved-identity
   substitutions:
   - `set_policy`: the "owner cannot also be its own guardian" check
     compares the *resolved* `(alg, pk)` against the new policy's
     guardian set.
   - agent kind handlers: the `(auth.algorithm, auth.public_key) !=
     grant` comparisons become comparisons against the resolved
     identity (true by construction); expiry/limit checks unchanged.
     `agent_call_contract`'s `caller` remains the resolved signer
     address.
   - all other kinds never read `auth` beyond this point in v1 and
     do not in v2.
6. **Commit of registration.** If `pending_registration` is set, it
   is written to `state["keys"]` **only on overall success** of the
   tx. Implementation requirement (both languages): restructure
   `apply_tx` into a common prefix (steps 1–4 + the shared
   recipient/int/fee/nonce/policy checks) and a dispatch tail, with
   the public entry point writing the pending registration after
   the tail returns Ok. This preserves v1's invariant that a
   rejected tx has **no** effects — including against the
   draft-swap sub-appliers (staking/bridge/stark/amm), which deep-
   copy state at dispatch time: the write happens after their swap,
   into the final state. A registration whose tx is rejected (bad
   nonce, insufficient funds, …) leaves no trace, and the account
   simply registers on its first *successful* tx.

Within a block, registrations take effect for later txs of the same
block (sequential candidate-state application, as today). The
parallel executors inherit this: same-sender txs are already ordered
by the nonce dependency, and a registration rides on its own tx's
application. §7 pins this with a dedicated corpus case.

### 2.6 Admission (cheap pre-checks)

Python `fortress/admission.py::precheck_tx` and Rust
`rust/fortress-node/src/admission.rs::precheck_tx` get a v2 branch
selected by the same state predicate. Ordering contract (cheap
checks strictly before any signature verification) is preserved:

- Steps 1–3 (size, schema, chain/kind) unchanged. Step 4 accepts
  the §2.3 auth shapes (types only).
- Step 5 (sender binding) becomes resolution-without-crypto:
  carriage → derive + binding as v1; no carriage → registry lookup
  in state (absent → reject, reason code `unregistered`); agent
  kinds → grant presence check. All O(1) state lookups — cheaper
  than v1's per-tx key hashing of a 2,726 B PEM.
- **Batch overlay**: `precheck_transactions` (and its Rust
  counterpart wherever batches are prechecked) maintains a
  batch-local overlay of registrations from carriage txs earlier in
  the same batch, consulted by step 5 in order — the exact analogue
  of the existing in-batch nonce progression. Without it, a valid
  block whose first tx registers a new account and whose second tx
  spends from it would be false-rejected at the proposal guard.
- DoS posture is unchanged in kind (analysis in §6.3): the rate
  limiter still keys on `sender`; all cheap state checks (nonce
  window, balance) still precede the one ML-DSA verification.

### 2.7 Parallel signature pre-verification (PAR-VERIFY interplay)

`signature_jobs` (Rust `fortress-core/src/core.rs`) derives verify
jobs from tx contents alone in v1, because every key is carried.
For v2 chains a sibling derivation `signature_jobs_v2(state, txs)`
is used (v1 path untouched), resolving keys as follows:

- sender keys: from the **pre-block** registry, updated by an
  in-block overlay built by walking the block's txs in order and
  applying carriage registrations as encountered (carriages are
  explicit in the tx bytes, so this is exact);
- agent keys: from the pre-block `state["agents"]`;
- guardian keys: from the pre-block `state["policies"]` of each
  sender.

A `set_policy` earlier in the same block is deliberately **not**
reflected in guardian job derivation. This is safe because the
pre-pass is performance-only (docs/PARALLEL_VERIFY_20261118.md): a
verify-cache entry attests only "this signature verifies under this
key for this message", which is context-free; `apply_tx` performs
all membership/threshold checks itself and simply misses the cache
for any job the pre-pass did not warm. Jobs that cannot be resolved
at all (unregistered sender) are skipped — `apply_tx` will reject
deterministically.

Python has no equivalent pre-pass (its verify cache is populated by
`apply_tx` itself); nothing changes there.

### 2.8 What does not change

Block header/roots computation (other than the gated
`partition_roots` extension), block caps (1,000,000 B / 100 tx),
sync page cap (8,000,000 B), chain-store format (blocks are still
canonical-JSON records in the same KV layout), `tx_hash =
digest(tx)`, the EVM sub-ledger and `evm_raw_transfer`, FORTE
contracts, both STARK pools, the AMM, bridge internals (§5 note),
P2P envelope rules, and every v1 code path when the predicate is
false.

---

## 3. Encoding sub-decision

Three options for a plain ML-DSA-65 transfer, all including the §2
registry (except (i), the status quo). Byte budgets use the measured
v1 components of §1; totals vary ±a few bytes with integer digit
counts.

| component | (i) v1 as-is | (ii) registry, JSON+hex kept | (iii-a) registry + base64 signature | (iii-b) registry + full binary envelope |
|---|---:|---:|---:|---:|
| sender public key | 5,467 (field + hex PEM) | 0 (state) | 0 | 0 |
| signature | 6,618 (hex) | 6,618 (hex) | 4,412 (base64) | 3,309 (raw) |
| addresses | 90 (2× fort1 string) | 90 | 90 | 40 (2× 20 B) |
| other fields + syntax | 194 | 176 | 176 | ≈22 (kind/chain tags, u64 amount/nonce, fee, empty-policy marker) |
| **total / tx** | **12,351** | **6,884** | **4,678** | **≈3,371** |
| vs v1 | — | −44.3% | −62.1% | −72.7% |
| guardian vote (each) | 12,126 | 6,688 | 4,482 | ≈3,356 |
| Ed25519 transfer | 476 | 397 | 341 | ≈200 |
| SLH-DSA transfer | 16,245 | 15,990 | 10,753 | ≈7,920 |

The floor: an ML-DSA-65 signature is 3,309 raw bytes. No encoding
design goes below ≈3,371 B for a transfer without changing the
signature scheme itself. Note where each option's remaining mass
sits: in (ii), 96% of the tx is the signature's hex; in (iii-a),
94% is the signature's base64. The registry removes the *key*
redundancy completely in all three; the options differ only in how
the *signature* (and, for (iii-b), everything) is encoded.

### 3.1 What (iii-a) would additionally change

Base64 for `auth.signature` (and guardian vote signatures) only;
the signed payload stays canonical JSON (the signature is not part
of its own payload), block/state/sync formats stay JSON. New parity
surface: a strict canonical base64 decoder (reject whitespace,
non-alphabet chars, bad/missing padding, non-zero trailing bits)
implemented identically in Python, Rust and the JS wallet — hex
today is the codebase's *only* byte encoding (addresses, hashes,
keys, signatures; `crypto.sign`/`verify` speak hex), so this
introduces a second encoding for exactly one field, permanently.
Every constructor/inspector of `auth.signature` changes: Python +
Rust core, admission shape checks, the JS wallet, gateway,
explorer display. Estimated additional gain over (ii): −32% tx
bytes, ≈+50 TPS on the asymptote estimate (§4).

### 3.2 What (iii-b) would additionally change

A binary tx cannot ride inside a JSON block without base64
(3,371 raw → 4,495 base64 chars — *worse* than (iii-a)), so (iii-b)
only pays if the **block format, sync wire format and chain-store
format all become binary too**. That replaces: canonical-JSON
block hashing and `tx_root` construction; `sjson` as the Rust node
parser; the 8 MB sync-page protocol in `network.py`/`node.rs`;
`chain_store` KV block records; `verify_chain` in both languages;
the explorer/dashboard decoders; and the entire Python↔Rust
differential apparatus, which is built on canonical-JSON equality.
State would remain JSON (`state_root = digest(state)`), so the
system would run two canonical formats forever. This is a
different project from TX-SLIM, with a parity surface an order of
magnitude larger than the registry change itself.

### 3.3 Recommendation

**Adopt (ii) — registry + JSON + hex — as transaction format v2.**

Reasoning: (1) the registry is the only consensus-novel element;
it should be gated, benched and attributed on its own. (2) (ii)
captures the entire key redundancy and 44% of tx bytes with a
parity surface confined to auth resolution — both cores, both
admissions, one wallet function. (3) Hex is the codebase's
universal encoding; (iii-a)'s second encoding buys a further 32%
but can be adopted later as its own genesis-selected step
("slim-v2 + base64 auth") if the (ii) bench shows serialization
still dominating — the decision point and its numbers are recorded
here. (4) (iii-b) is rejected for now: its incremental gain over
(iii-a) (≈1,300 B/tx) does not justify replacing the block/sync/
store stack. The signature's 3,309 B is the floor under all
options; going below it is a signature-scheme question (batch
verification does not shrink stored signatures; aggregation for
ML-DSA is not available), explicitly out of scope.

---

## 4. Impact estimates (ESTIMATES — arithmetic shown; the §7 bench decides)

### 4.1 Caps and capacities under (ii)

| quantity | v1 | v2 (option ii) | driver |
|---|---:|---:|---|
| tx/block under 1,000,000 B cap | 80 | 145 → **count cap 100 binds** | 1,000,000 / 6,884 = 145.3 |
| block size at 100 tx | (unreachable) | 688 KB | 100 × 6,884 |
| tx per 8,000,000 B sync page | 648 | 1,162 | 8,000,000 / 6,884 |
| blocks of 100 per sync page | — | ≈11 (5.5 MB per 8-block page in the bench harness) | page cap stops binding |

The sync-page cap that made >70 tx/block unmeasurable in the
block-size bench stops binding at every legal block size.

### 4.2 Stage costs and the TPS asymptote

Baseline (combined configuration, docs/SPEED_LEVERS_20261118.md):
stage sums at 70 tx/block — proposal_and_auth 177.2 ms,
leader_and_votes 129.7 ms, peer_validation_and_commit 56.4 ms,
verified_peer_sync 38.7 ms; fit L(N) ≈ 89 ms + 4.73 ms/tx.

Method: assume a byte-proportional share of each stage scales with
the tx-byte ratio r = 6,884 / 12,349 = 0.557 (a 44.3% reduction).
Assumed byte-proportional shares (stated so the bench can refute
them): proposal_and_auth 60% (canonical serialization of the
proposal on coordinator and leader + fan-out bytes; the rest is
per-round auth signatures, state application, verification),
leader_and_votes 45% (per-round re-hash/re-serialization of block
bytes; the rest is prevote processing and quorum wait),
peer_validation_and_commit 30% (re-execution dominates; signature
verification is byte-independent), verified_peer_sync 70% (page
transfer + canonicalization; the rest is catch-up application).

Per-tx savings: (2.53×0.60 + 1.85×0.45 + 0.81×0.30 + 0.55×0.70) ×
0.443 ≈ (1.52 + 0.83 + 0.24 + 0.39) × 0.443 ≈ **1.32 ms/tx** →
marginal ≈ 3.41 ms/tx → **asymptote ≈ 290 TPS** (from ≈210;
±⅓ error on the shares gives 255–330). At N=70 the fit implies
L ≈ 328 ms ≈ 213 TPS instantaneous (today's fit implies 167; the
measured combined bench number, generator-inclusive, was 140 — the
§7 bench produces the comparable v2 number). For reference, the
same arithmetic gives (iii-a) ≈ 347 TPS and (iii-b) ≈ 380–450 TPS
asymptotes — the encoding options buy less than the registry does.

What does **not** improve: ML-DSA verify ≈0.5 ms/sig (unchanged,
already parallel-warmed), BFT round count and quorum wait, ×4
replicated re-execution, block-certificate overhead (~73.6 KB/block
of validator votes, which carry their own keys — slimming
certificates is a BFT-layer change, out of scope here, and its
per-tx weight *falls* as blocks grow: 736 B/tx at 100 tx/block).

### 4.3 Storage

Stored bytes/tx ≈ canonical + block overhead. Measured overhead at
70 tx/block ≈ 1.05 KB/tx (73.6 KB/block header+certificate,
amortized, plus KV/state effects); it shrinks toward ≈0.75 KB/tx
at 100 tx/block. Planning figures use +1.05 KB:

| option | stored / tx | GB/day per node @ 100 TPS | ×4 nodes on one host |
|---|---:|---:|---:|
| (i) v1 | ≈13.4 KB (measured 13.3–13.8) | ≈116 (measured ≈120) | ≈465–507 |
| (ii) registry | ≈7.93 KB | **≈69** | ≈274 |
| (iii-a) | ≈5.73 KB | ≈50 | ≈198 |
| (iii-b) | ≈4.2 KB | ≈36 | ≈144 |

Registry's own storage: one state entry ≈5,540 B per ML-DSA
account (address 45 + record JSON with the 5,452-char key), ≈150 B
per Ed25519 account — paid **once per account**, against 5,467 B
saved on **every** non-registration tx. An account breaks even on
its second transaction. (The state is also re-serialized for every
state root — existing behaviour for all state — so a very large
registry taxes root computation proportionally; §7's bench
re-measures the 60 s growth decay with the registry present.)

---

## 5. Per-kind treatment (all 32 native kinds + `evm_raw_transfer`)

Uniform rules first: **every** native kind's *sender auth* follows
§2.5 (registry / carriage / agent resolution) — no kind is exempt.
*Guardian votes* can accompany any native kind when the sender's
policy sets a threshold and follow §2.5 step 4 uniformly. What
differs per kind is only whether the **policy payload** itself
embeds key material, and payload-embedded keys follow one principle:
*keys that define state* (a guardian set, an agent grant) are data
being written to the ledger and stay verbatim; *keys that merely
re-present state* (sender auth, guardian votes) are slimmed.

| # | kind | key in v1 sender auth | key material in policy payload (v1) | v2 treatment |
|---|---|---|---|---|
| 1 | transfer | yes | none | auth → registry |
| 2 | set_policy | yes | **guardian set**: list of `{algorithm, public_key}` — a definition written to state | auth → registry; payload **unchanged** (it *creates* the guardian records §2.5 resolves against) |
| 3 | grant_agent | yes | **agent record** `{algorithm, public_key, …}` — a definition written to state | auth → registry; payload **unchanged** (it creates `state["agents"][sender]`) |
| 4 | revoke_agent | yes | none | auth → registry |
| 5 | agent_transfer | yes (agent key) | none | auth resolved from `state["agents"][sender]`; never carries a key |
| 6 | agent_call_contract | yes (agent key) | none | as agent_transfer |
| 7 | deploy_contract | yes | program (no keys) | auth → registry |
| 8 | call_contract | yes | function/args (no keys) | auth → registry |
| 9 | evm_fund | yes | `evm_address` (not a key) | auth → registry |
| 10 | stake | yes | none | auth → registry |
| 11 | unstake | yes | none | auth → registry |
| 12 | withdraw_stake | yes | none | auth → registry |
| 13 | delegate | yes | `validator_id` (a digest, not a key) | auth → registry |
| 14 | undelegate | yes | as delegate | auth → registry |
| 15 | withdraw_delegated | yes | none | auth → registry |
| 16 | distribute_staking_rewards | yes | none | auth → registry |
| 17 | claim_staking_rewards | yes | none | auth → registry |
| 18 | slash_equivocation | yes | **evidence**: two BFT vote objects `{algorithm, public_key, signature}` | auth → registry; evidence **unchanged** — it is transcribed from block certificates, its keys are validator keys already in genesis + staking registry, and self-contained evidence is a feature (§6.2 exception) |
| 19 | bridge_lock | yes | `dest_evm` (not a key) | auth → registry |
| 20 | bridge_mint | yes | **attestations**: list of `{algorithm, public_key, signature}` by staking-registry members | auth → registry; attestations **unchanged in v2** (see note) |
| 21 | bridge_burn | yes | `lock_id` reference | auth → registry |
| 22 | bridge_release | yes | **attestations**, as bridge_mint | as bridge_mint |
| 23 | stark_deposit | yes | note commitment (no key) | auth → registry |
| 24 | stark_spend | yes | proof + nullifier (no key) | auth → registry (saving is minor next to the ~57 KB proof) |
| 25 | stark_withdraw | yes | proof (no key) | auth → registry |
| 26 | stark_v2_deposit | yes | note commitment | auth → registry |
| 27 | stark_v2_transfer | yes | proof (no key) | auth → registry (minor vs ~63 KB proof) |
| 28 | stark_v2_withdraw | yes | proof | auth → registry |
| 29 | amm_create_pool | yes | asset ids (no keys) | auth → registry |
| 30 | amm_add_liquidity | yes | amounts / `evm_address` link | auth → registry |
| 31 | amm_remove_liquidity | yes | amounts | auth → registry |
| 32 | amm_swap | yes | amounts / `evm_address` link | auth → registry |
| — | evm_raw_transfer | **no native auth** (self-contained ECDSA EVM envelope) | — | **unchanged**; bypasses the native auth path in both formats |

Bridge attestation note: each ML-DSA attestation record costs
≈12.1 KB (key 5,452 + signature 6,618 + syntax), and a quorum of 3
makes a `bridge_mint`/`bridge_release` policy ≈36 KB of key+sig
hex — the largest removable redundancy left after v2. The
attestors are exactly `state["registry"]` members, so a reference
form (`{"validator_id", "signature"}`) is possible in principle.
It is **not** in v2: the attestation record is the bridge module's
own format (its own domain `FORTRESS/BRIDGE-ATTEST/V1\0`, its own
coordinators in `solana_bridge.py`/`near_bridge.py` producing and
consuming it), and changing it couples TX-SLIM to a bridge-format
versioning decision. Recorded here as the top follow-up candidate
("attestation slimming"), to be decided separately with the bridge
owners' flows in view.

EVM kinds: `evm_raw_transfer` is untouched (above). The EVM
sub-ledger's own accounts/keys are ECDSA and live outside the
native registry entirely.

SLH-DSA accounts: registry works identically (record stores the
SLH PEM hex, 244 chars). The saving per SLH tx is small (§3 table)
because SLH's cost is its 7,856 B signature, not its key — stated
plainly so nobody expects v2 to fix SLH tx size.

Ed25519 (demo) accounts: identical mechanism; saving is 79 B/tx.
v2 is algorithm-agnostic — the registry stores whatever
`(algorithm, public_key)` the address commits to.

---

## 6. Costs and risks (the honest side)

### 6.1 Registration flow — wallet and gateway impact

- **Client rule** (the only rule a client needs): *include
  `public_key` in auth iff the account is not yet registered;
  never include it otherwise — except that including it when the
  registered value is identical is always accepted (§2.5), so a
  client that cannot tell may include it on the account's first
  transaction unconditionally.* An account is registered iff it was
  a genesis validator or has had one successful tx on the v2
  chain. A client can always determine this locally: **an account
  whose next nonce is 1 and which is not a genesis validator is
  unregistered.** (Receiving funds does not register an account;
  registration happens on its first *sent* tx, which is exactly
  when the key is needed.)
- **FYX browser wallet** (`fortress/ui/fyx_wallet_v13.js`,
  `signAndSend`): two changes, both small — (a) the signing domain
  is selected from the chain profile it already fetches
  (`FORTRESS/DEVNET/TX/V2\0` when the profile reports
  `tx_format: "slim-v2"`, else the v1 domain); (b) `auth` omits
  `public_key` when the account is registered. To make (b) explicit
  rather than nonce-inferred, the dashboard account endpoint gains
  `key_registered: bool` and the profile gains `tx_format`
  (both read from the verified chain state/genesis the dashboard
  already serves). Vault, key derivation and the fixed test vector
  are untouched — address derivation does not change.
- **Gateway** (`fortress/fyx_gateway.py`): browser-submitted txs
  are verified by the same `precheck_tx` + `apply_tx`, so they work
  unchanged once the cores land. The gateway's own signing (faucet
  `claim()` via `create_signed_tx`, and the operator send paths in
  `fortress/network.py` ~lines 1358/1518) must become
  format-aware: read the format from the loaded chain's genesis and
  call the v2 constructor with `include_public_key = sender not in
  state["keys"]`. The faucet wallet on a fresh v2 network registers
  with its first claim — no operator step.
- **Other constructors**: `create_signed_tx` gains a v2 sibling
  (§7) rather than a format flag smeared through call sites; every
  caller that signs against a *live* chain (network operator paths,
  gateway, bridge coordinators' lock submission, sustained-bench
  harness `fortress/sustained_bench_v200.py`) selects the
  constructor from the target chain's format. Pure-demo callers
  (CLI local demo) keep v1 unless their genesis is v2.
- **Failure mode if a client gets it wrong**: a tx from an
  unregistered account without a carried key is rejected with
  `sender key not registered` — visible, deterministic, and
  recoverable by resubmitting with the key. No funds risk: a
  rejected tx has no effects (§2.5 step 6).

### 6.2 Loss of standalone tx verifiability

In v1, a tx is self-contained: anyone holding the tx bytes can
verify its signature forever. In v2, verifying a non-carriage tx
requires the registry entry **as of the parent state** of its
block. Consequences and required mitigations:

- The block header's `state_root` commits to the registry, so the
  evidence chain is: block header (state root of the parent) →
  registry entry under that root → signature verifies. Any verifier
  must obtain the entry *under the committed root*, not from a
  live tip (a live-tip lookup would be wrong in principle even
  though entries are immutable in practice — immutability is a
  v2 rule, and verifiers should not have to trust it).
- `verify_chain` is unaffected (it replays from genesis and
  rebuilds every state, registry included).
- **Explorer / indexer requirement** (functional, for phase 4):
  the explorer already indexes blocks from verified replay
  (`fortress/explorer_service.py`, `txs` table keyed by
  `digest(tx)`). It must additionally maintain a `keys` index —
  `(address, algorithm, public_key, first_height)` — populated by
  diffing `state["keys"]` across consecutive verified states
  during indexing (genesis registrations land at height 0; this
  also captures them, which a tx-scan could not). The tx detail
  view resolves the signer key from the verified state at the
  tx's parent height and labels it with that state root. The
  dashboard's account view shows registration status from the
  same source.
- Deliberate exception: `slash_equivocation` evidence keeps its
  self-contained votes (§5) — evidence is precisely the artifact
  whose verifiability must not depend on ledger state lookups.

### 6.3 Admission / DoS analysis

v1 admission derives the sender from the carried key (a hash) and
rate-limits on it before any signature work. In v2 the sender
field is self-asserted and the key comes from state. Does an
attacker gain anything? No new class:

- All cheap checks (schema, nonce window against the *asserted*
  sender's state, balance precheck, per-sender rate limit) still
  run before the single ML-DSA verification, in the same order.
- The worst case — a garbage tx naming a real, funded account with
  the correct next nonce, burning one ~0.5 ms verification before
  rejection — exists identically in v1: the victim's public key is
  public (it appears in every v1 tx they ever sent), so an attacker
  can already construct exactly that probe today.
- v1's "generate unlimited fresh keys to Sybil the rate limiter"
  is likewise unchanged: in v2, unregistered asserted senders are
  rejected at the registry lookup (cheaper than v1's derivation),
  and registered senders are rate-limited per address as today.
- Guardian-vote flooding: votes are only examined when the
  sender's policy has a threshold, are capped by the guardian
  count (≤5), and each vote's address lookup is O(1) — strictly
  cheaper than v1's per-vote key hashing.

### 6.4 Key rotation

There is none in v1 and v2 does not add one: an account *is* its
key (the address is a hash commitment to `(algorithm,
public_key)`), so "rotation" has always meant "new account, move
the funds" — for owner keys and, via `grant_agent`/`revoke_agent`,
for agent keys (the one rotatable key class, unchanged). The
registry's immutability is therefore not a new restriction; it
records a fact the address already enforces. Guardian sets remain
rotatable via `set_policy`, as today, and v2 guardian resolution
reads the *current* policy, so guardian rotation works exactly as
in v1.

### 6.5 Registry growth and state-size tax

Covered quantitatively in §4.3: ≈5.54 KB of state per ML-DSA
account, once, against 5,467 B saved per tx. Two honest caveats:
(1) the registry is part of the state that is fully re-serialized
for every block's state root (true of all state today), so
registry growth adds to the per-block root cost and to the
verified-sync state transfer — the same growth axis that already
produces the 60 s TPS decay; the §7 bench measures it rather than
assuming it away. (2) Accounts that register and never transact
again are pure cost (~5.5 KB each) — at devnet scale this is
noise; at hypothetical mainnet scale it is the standard
state-rent discussion, out of scope here.

### 6.6 What v2 does not fix

Signature size (3,309 B raw floor), ML-DSA verification cost,
BFT round structure and quorum wait, ×4 replicated re-execution,
block-certificate size, STARK proof sizes, and the absence of
history pruning. v2 is a constant-factor improvement (estimated
asymptote ~210 → ~290 TPS; storage ~120 → ~69 GB/day/node at 100
TPS), not a path to 10,000 TPS — consistent with the structural
analysis already on record. Its strategic value beyond the
numbers: it removes the per-tx key redundancy *before* any future
encoding step (§3.1), and it makes the 100 tx/block count cap —
not the byte cap — the binding block limit for the first time.

---

## 7. Implementation plan

Each phase lands Python + Rust together or not at all; the
differential is the gate at every step. No phase touches a v1
chain's behaviour: the predicate (§2.1) is false there and the v1
corpora must pass **unchanged**.

**Phase 1 — Python core.**
`fortress/core.py`: `DOMAIN_TX_V2`/`DOMAIN_GUARDIAN_V2`;
`make_genesis(tx_format=…)` (+ state keys, validator
pre-registration); `apply_tx` prefix/tail restructure with the v2
branch (§2.5); `create_signed_tx_v2(wallet, …, include_public_key,
guardian_wallets)` producing §2.3 shapes and v2 guardian votes;
`verify_chain` flag threading. `fortress/sharding.py`:
`partition_roots` gated extension (§2.2). `fortress/admission.py`:
v2 branch + batch overlay (§2.6). Unit tests:
`tests/test_tx_slim_v2_20261118.py` (registration lifecycle,
idempotent re-carriage, wrong-key carriage, unregistered sender,
algorithm mismatch, cross-format rejects both directions, agent
flows, guardian flows incl. rotation via set_policy, in-block
register→spend, rejected-registration-leaves-no-trace).

**Phase 2 — Rust core + core differential.**
Mirror in `rust/fortress-core/src/core.rs` (same restructure),
`merkle.rs` (partition roots), `crypto.rs` unchanged.
`signature_jobs_v2` (§2.7) wired into `preverify_block_signatures`
dispatch by state predicate. Extend
`tests/test_rust_core_differential.py`: all 537 v1 checks stay
green **and** a new v2 corpus (target ≥120 checks mirroring the
Phase-1 unit list, incl. byte-identical state roots after mixed
v2 blocks and identical Reject strings) reaches 0 failures.

**Phase 3 — Exec, node, admission, bench.**
`rust/fortress-exec`: no dispatch changes (it applies through
fortress-core with state in hand); extend
`tests/test_rust_exec_differential.py` with a v2 corpus (≥60
checks, incl. register→spend in one block under the schedule
route) at 0 failures on top of the existing 461.
`rust/fortress-node/src/admission.rs`: v2 branch mirror.
Config threading: `network.py::initialize(tx_format=…)` +
`network.json`; fortress-node reads the home config as today.
`rust/fortress-node/src/bench.rs`: `create_signed_tx_v2` in the
signing path — the coordinator marks each sender's **first** job
`include_public_key` (job construction already assigns per-sender
nonces in order, so "first" is exact); the faucet's first funding
tx registers the faucet; a bench-home env flag
`FORTYX_BENCH_TX_FORMAT=slim-v2` selects v2 genesis for bench
homes. Mixed-devnet gate: new
`tests/test_tx_slim_gate_20261118.py` modeled on
`tests/test_rust_port_gate_20261118.py` — Python×2 + Rust×2,
ML-DSA, v2 genesis; registration tx, plain transfers, a
guardian-threshold transfer, an agent transfer, one AMM swap and
one STARK v2 transfer all finalize with identical
height/hash/state on all four nodes.

**Phase 4 — Wallet, gateway, dashboard, explorer.**
As §6.1/§6.2: wallet domain selection + conditional `public_key`;
dashboard `tx_format` in profile and `key_registered` in the
account response; gateway/network operator signing paths
format-aware; explorer `keys` index + signer resolution at parent
height. Wallet crosschecks (incl. the fixed address vector) and
the i18n/UI test suites stay green; the wallet's v1 mode against a
v1 chain is exercised explicitly.

**Phase 5 — VPS bench (proof or refutation of §4).**
Isolated bench homes on the VPS (resident net untouched), v2 FYX
genesis, full-Rust ML-DSA-65, sequential exec, parallel verify at
default: block sizes **40 / 70 / 100**, repo protocol (10 s ×3,
median), plus one 60 s run at the best size; stage breakdowns
recorded per size; home sizes measured before cleanup → stored
B/tx. Success criteria, fixed in advance: measured TPS at 70
within ±20% of the §4.2 projection band and stored B/tx within
±10% of §4.3; the 60 s decay re-measured with the registry
present. Results in `docs/TX_SLIM_BENCH_20261118.md` (or dated
successor), including a verdict on each §4 assumption. Release
zip + resident-network redeploy on v2 are **separate** owner-gated
steps after the bench (the redeploy follows the v1.7.3
re-genesis pattern: old home backed up, Tailscale-only exposure
unchanged).

**Regression invariants for every phase**: full pytest at the
740-passed baseline (known multi-process flakes aside), cargo
suites green, v1 differentials 537/461 at 0 failures, wallet
crosschecks pass, i18n 807 keys unchanged (v2 adds no UI strings
in phases 1–3; phase 4 strings, if any, go through the i18n
system as usual).

---

## 8. Decision log (everything an implementer needs, in one place)

- **D1** Format name/flag value: `"slim-v2"` in `genesis["tx_format"]`
  and `state["tx_format"]`; absent = v1. Independent of
  `native_symbol`. (§2.1)
- **D2** Dispatch predicate: `state.get("tx_format") == "slim-v2"`;
  unknown present value → `Reject("unknown tx format")`. (§2.1)
- **D3** `CHAIN_ID` unchanged; separation via genesis hash + domains. (§2.1)
- **D4** Registry: `state["keys"]: {address → {"algorithm",
  "public_key"}}`, values in the existing hex representation;
  born at v2 genesis with validators pre-registered; allocation
  address not pre-registered; entries immutable, never deleted. (§2.2)
- **D5** Registry committed via `state_root` (automatic) and via
  the gated `partition_roots` extension. (§2.2)
- **D6** Domains: `FORTRESS/DEVNET/TX/V2\0`,
  `FORTRESS/DEVNET/GUARDIAN/V2\0`; vote/proposal/BFT domains
  unchanged. (§2.4)
- **D7** Auth keeps `algorithm`; drops `public_key` except on
  registration carriage; agent kinds never carry it. (§2.3, §2.5)
- **D8** Guardian votes reference the guardian by **address**,
  resolved against the sender's current policy. (§2.3, §2.5)
- **D9** Registration is staged and written only on overall tx
  success (prefix/tail restructure of `apply_tx` in both cores). (§2.5)
- **D10** New Reject strings (exact, pinned by corpora):
  `"sender key not registered"`, `"public key does not match
  registered key"`, `"algorithm does not match registered key"`,
  `"unknown tx format"`. All other v2 rejections reuse v1 strings.
  (§2.5, §2.1)
- **D11** Agent-kind key resolution is forced to the head of
  `apply_tx` in v2 (grant absence → `"AI agent key not
  authorized"` before signature verification) — a deliberate,
  documented ordering difference from v1. (§2.5)
- **D12** Payload-embedded key *definitions* (set_policy guardians,
  grant_agent record, slash evidence, bridge attestations) are
  unchanged in v2; only re-presented keys (sender auth, guardian
  votes) are slimmed. Bridge attestation slimming is a separate
  future decision. (§5)
- **D13** Encoding: option (ii) — JSON + hex kept. Base64 auth
  (iii-a) is the recorded next decision point; full binary (iii-b)
  is rejected for now. (§3)
- **D14** Client registration rule: carry the key iff
  unregistered; identical re-carriage is always accepted, so
  first-tx carriage is unconditionally safe. (§6.1)
- **D15** Admission gains a batch-local registration overlay;
  preverify gains `signature_jobs_v2` with pre-block state +
  in-block carriage overlay (policies/agents from pre-block state
  only — cache-miss-only divergence, never a verdict change).
  (§2.6, §2.7)
