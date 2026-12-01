# FORTYX STARK Pool v2 — Hidden-Amount Transfers (2026-11-18)

RESEARCH DEVNET ONLY — UNAUDITED, NO REAL ASSETS. This document
records the design and implementation of the FORTYX shielded-pool
**v2**: a 1-in / 2-out STARK statement with hidden transfer amounts,
living **alongside** the v1 pool (`docs/ZK_STARK_DESIGN_20261117.md`,
`docs/ZK_STARK_IMPL_20261117.md`). The v1 pool, its AIR, its tx
kinds and its tests are unchanged.

The design is a port of the ZERONYTH pool-v2 design
(`POOL-V2-DESIGN.md`, written for a Cairo/EVM stack) to FORTYX's own
stack — Rescue-Prime hashing, the Winterfell prover, the existing
v1 note structure, and the Python pool layer. No ZERONYTH code was
copied; the design (statement shape, mode mux, conservation
argument, privacy boundary) was re-implemented fresh, with the
adaptations in §4 where the two stacks genuinely differ.

---

## 1. What v2 adds over v1

| | v1 pool | v2 pool |
|---|---|---|
| Spend shape | 1-in / 1-out | **1-in / 2-out** (payee + change) |
| Payee | same owner only (AIR binds output to input `sk`) | **any owner key** |
| Transfer amounts | public (`v_out`, `payout`, `fee` are public inputs) | **hidden** — no amount in any public output |
| Conservation | `v_in = v_out + payout + fee`, amounts < 2^32 | `v_in = amt_payee + amt_change` over the **integers**, amounts < field modulus (≈ 2^64) |
| In-proof fee | yes (public) | **none** (exact identity; the ledger `MIN_FEE` still applies per tx) |
| Withdraw | payout + change note in one proof | full-amount payout, **no** change note (`aux2` pinned to zero) |
| Pool state | `state["stark_pool"]` | `state["stark_pool_v2"]` (own tree / nullifiers / account) |
| Tx kinds | `stark_deposit/spend/withdraw` | `stark_v2_deposit/transfer/withdraw` |

## 2. The v2 statement

One AIR, two modes, following the reference design's six-output
discipline. Public inputs (20 field elements):

```
(mode, root, nullifier, out_amount, aux1, aux2, recipient, depth)
   1     4        4          1        4     4        1        1
```

* **Transfer (mode 1)** — `out_amount = 0`, `recipient = 0`,
  `aux1 = C_payee`, `aux2 = C_change`. The two output commitments
  are the *only* trace of the split; neither amount is public.
* **Withdraw (mode 2)** — `out_amount = v_in` (the note's full
  value, public), `aux1 = (recipient_id, 0, 0, 0)`,
  `aux2 = (0, 0, 0, 0)` pinned. A withdraw can never create a note.

Proven in the AIR (`rust/fortress-stark/src/air_v2.rs`):

1. **Membership + nullifier** (as v1): the input commitment
   `C = H(DOM_C, sk, r, v_in)` (Rescue-Prime Rp64_256, the existing
   v1 note hash — no change) is a leaf of the tree with the public
   root at the public depth; the public nullifier is
   `H(DOM_N, sk, leaf_index)`.
2. **Both output commitments computed unconditionally**:
   `C_payee = H(DOM_C, sk_payee, r_payee, amt_payee)` and
   `C_change = H(DOM_C, sk_change, r_change, amt_change)` are
   evaluated as full Rescue blocks in the trace for prover-chosen
   owner keys. The mode mux `t = 2 − mode` (a boolean constant
   column, pinned by assertion to the public `mode`) then selects
   what the public aux outputs must equal: transfer → the two
   commitments; withdraw → `(recipient, 0, 0, 0)` and the zero
   digest. Because the commitments are computed either way, the
   withdraw prover convention of the reference design applies:
   `amt_payee = v_in`, `amt_change = 0`, outputs discarded by the mux.
3. **Integer conservation** `v_in = amt_payee + amt_change`,
   proven by the ripple-carry adder of §4.2 — *not* by bare field
   equality.
4. **Out-amount mux**: `out_amount = v_in · (1 − t)`, i.e. exactly
   0 for a transfer and exactly the full note value for a withdraw.

Nullifier freshness and root freshness remain pool-state checks on
the public values (same as v1); the pool additionally enforces the
mode discipline (a transfer proof cannot be submitted as a withdraw
or vice versa — and the mode is bound into the proof itself, so
flipping it in the public inputs fails verification).

## 3. Design mapping (reference → FORTYX)

| Reference (POOL-V2-DESIGN.md) | FORTYX v2 |
|---|---|
| Note `(amount, sk, r)`, `npk = H(sk, r)`, `C = H(amount, npk)` | FORTYX v1 note structure kept verbatim: `C = H(DOM_C, sk, r, v)` (Rescue-Prime). No `npk` layer exists in this codebase; the commitment scheme was never the leak (see §4.1 for the consequence at deposit time) |
| `nf = H(sk, leaf_index)` | identical: `H(DOM_N, sk, leaf_index)` |
| Six public outputs `(mode, root, nf, out_amount, aux1, aux2)` | identical discipline; this codebase's conventions add `recipient` (the withdraw binding v1 already used) and `depth` (selects the AIR layout) as public inputs |
| Mode 1: `out_amount = 0`, aux = (C_payee, C_change) | identical |
| Mode 2: `out_amount` public, aux1 = recipient, aux2 = 0 | identical (aux1 = `(recipient_id, 0, 0, 0)` in digest form) |
| Conservation as field equality + range checks `< 2^64` | **adapted** — ripple-carry adder proving integer equality (§4.2); the reference's field argument does not hold in Goldilocks |
| Cairo `range_check` builtin | Winterfell has no such builtin → bit-decomposition columns + carry chain in the AIR (§4.2) |
| Deposits/withdrawals public-amount (shielding boundary) | identical |
| Soundness by induction back to public deposits | identical argument (§6), with the deposit caveat of §6.1 |
| §8 migration: v1 stays live, withdraw → deposit, no in-pool conversion | identical (§7) |

## 4. Adaptations

### 4.1 Hash and note structure: Rescue stays

The reference is stated over an algebraic (Poseidon-style) hash.
FORTYX's existing choice is Rescue-Prime Rp64_256 over Goldilocks,
shared by the v1 pool, the Python tree implementation
(`fortress/rescue.py`) and the Rust prover; v2 reuses it and the
v1 note/nullifier formulas unchanged, so the Python tree code,
root computation and cross-verification carry over directly (the
v2 pool reuses v1's `_insert` / `_subtree_root` / digest helpers).

### 4.2 Range enforcement: why a ripple-carry adder (the important one)

The reference argues: range-check both summands to `< 2^64`; then
their sum is `< 2^65 ≪ p` (its field has `p ≈ 2^251`), so field
equality `amt_payee + amt_change = v_in` *is* integer equality and
no wraparound minting is possible.

**That argument fails in this crate's field.** FORTYX uses
Goldilocks, `p = 2^64 − 2^32 + 1 < 2^64`. Two consequences:

* Every field element is `< 2^64` automatically, so a "64-bit
  decomposition" of a summand proves nothing by itself.
* Bare field equality admits the wraparound split
  `amt_payee + amt_change = v_in + p` (e.g. payee `p − 500_000`,
  change `v_in + 500_000`): the commitments are well-formed, the
  field identity holds, and the pool's public balance checks do
  not save it — the phantom change note can be split again and
  withdrawn against real deposits. This is a concrete mint, not a
  theoretical one; the Rust test-suite carries it as a regression
  test (`wraparound_split_cannot_produce_a_verifying_proof`).

The sound Winterfell substitute implemented here is a **ripple-carry
adder segment** in the AIR (Winterfell has no range-check builtin):

* three bit columns decompose `amt_payee`, `amt_change`, `v_in`
  bit-by-bit (LSB first), each bit boolean-constrained;
* three weighted accumulators reconstruct the amounts from the bits
  against a cycle-64 power-of-two periodic column and are checked
  against link columns carrying the amounts from their commitment
  blocks — so the decomposed values *are* the committed values;
* a carry column chains `a_j + b_j + carry_j = v_j + 2·carry_{j+1}`
  for all 64 bits, with carry-in asserted 0 and the final carry-out
  asserted 0.

Bit equality at every position plus zero carry-out is exactly
integer equality of the canonical representatives. Amounts are
field elements, hence `< p` by construction, and witness validation
rejects anything `≥ p` before proving.

**Cost of the technique** (measured, §5): the adder needs 64 rows
and 9 extra columns (3 bits, 3 accumulators, carry, plus the link
and mux columns the 2-out shape needs anyway). The trace *length*
does not grow — the segment runs under the dummy-permutation blocks
the v1 layout already carries (the segment start is aligned to the
cycle-64 column) — so the cost lands in trace *width*: 25 → 39
columns (+56%), assertions 29 → 34, constraints 22 → 37. Prove time
grows ~10–20%, proof size ~5–10% (§5). Note the v1 AIR already used
a (weaker) version of this idea — 4 MSB-first range segments of 33
rows for its 32-bit checks; v2's segment replaces that pattern for
the 64-bit integer-equality statement.

### 4.3 The §5 wei-cap does not bind for FYX

The reference's §5 flags that a 2^64 cap is a real constraint for
wei-denominated assets (2^64 − 1 wei ≈ 18.45 ZNYT), forcing deposit
splitting. FYX pool amounts are plain integers and the total FYX
supply is 500,000,000 ≪ 2^64, so no realistic note approaches the
bound; the effective per-note cap here is the field modulus minus
one (`2^64 − 2^32`), enforced at deposit
(`MAX_NOTE_VALUE_V2 = MODULUS − 1`). No deposit-splitting UX is
needed.

### 4.4 No in-proof fee in v2

v1's statement carries a public in-proof `fee`
(`v_in = v_out + payout + fee`). The reference design's statement
has no fee, and v2 follows it exactly: conservation is the pure
identity `v_in = amt_payee + amt_change`. Fees are not lost — the
ledger-level `MIN_FEE` is charged to the transaction sender's
public balance at dispatch, as for every v1 operation — but no
value leaves a note as a fee inside a v2 proof. The pool invariant
simplifies accordingly (§5 of the pool description below).

## 5. Pool layer (Python)

`fortress/stark_pool_v2.py`, a sibling module; v1's module is
untouched. The v2 pool has its own state key
(`state["stark_pool_v2"]`), tree, nullifier set, roots window and
pool account (`fort1…` derived from `{"fortyx": "stark-pool/v2"}`),
initialized by `init_pool_v2` at devnet setup exactly like v1's
`init_pool` (never in `make_genesis`).

Operations:

* `stark_v2_deposit` — public amount moves from the sender into the
  pool account; the depositor's commitment is inserted.
  `total_in += amount`.
* `stark_v2_transfer` — verifies a mode-1 proof (fail-closed Rust
  bridge, as v1), records the nullifier, inserts `aux1` then
  `aux2`. **No balance and no total changes.**
* `stark_v2_withdraw` — verifies a mode-2 proof, checks
  `aux1 = (recipient_id(account), 0, 0, 0)`, `aux2 = 0`,
  `recipient = recipient_id(account)`, records the nullifier and
  pays `out_amount` to the bound account. `total_out += out_amount`.

Accounting invariant, asserted after every operation:

```
balances[pool_v2_address] == total_in − total_out
```

Transfers move no value across the pool boundary, so the identity
stays exact *without the pool learning anything about transfer
amounts* — this is the reference design's accounting property,
preserved.

Wiring (additive only): the three kinds were added to the
`core.apply_tx` kind whitelist and dispatch (routing to
`apply_stark_v2`), to `admission._KINDS`, and to
`parallel_exec._BARRIER_KINDS` (pool ops stay serial barriers, as
in v1). The unified exec engine routes through the same lists.

## 6. Security argument

**Conservation (no minting).** By induction over pool history.
Base: the only way value enters is a deposit, which moves a public
amount from a public balance into the pool account and inserts one
commitment. Step: a transfer consumes one note (nullifier) and
creates two whose values sum *over the integers* to the consumed
value (the AIR's adder + membership + commitment binding); a
withdraw consumes one note and pays out exactly its value
(`out_amount = v_in` is in the statement, and the pool checks the
pool balance covers it). Hence the sum of all live note values
never exceeds `total_in − total_out = balances[pool]`, and no
withdraw can pay out more than was deposited. The Goldilocks
wraparound of §4.2 is excluded by the carry chain, not by field
arithmetic.

**No double-spend.** A note's nullifier is determined by
`(sk, leaf_index)`; the pool records it on first use and rejects
any second presentation, in either mode (tested both ways).

**Mode binding.** `mode` is a public input bound into the AIR via
the mux column (`t = 2 − mode` asserted at row 0, booleanity
constraining `mode ∈ {1, 2}`); flipping the mode in the public
inputs fails verification, and the pool independently rejects a
proof whose mode does not match the operation. The withdraw shape
is pinned twice: in the AIR (mux forces `aux2 = 0`,
`aux1 = (recipient, 0, 0, 0)`) and in the pool's own checks.

**Recipient binding.** A withdraw pays only the account whose
`recipient_id` the proof carries in both `recipient` and `aux1`;
the pool recomputes the id from the claimed account.

### 6.1 Known limitation (inherited from v1): deposit commitments are depositor-supplied

The pool cannot verify that a deposited commitment actually
encodes the deposited amount: the commitment
`H(DOM_C, sk, r, v)` hides `(sk, r, v)` by design, and this
codebase's note structure has no public `npk`-style component the
pool could recompute the commitment from (the reference design's
`C = H(amount, npk)` with a public `npk` is precisely what makes
its deposit binding checkable). The induction in §6 therefore
starts from *honestly formed* deposit commitments — the same
property the v1 pool has. A malicious depositor can overstate a
note's value at deposit; the damage is bounded by the pool balance
at withdraw time, and the pool-balance check prevents paying out
more than the pool holds, but other depositors' funds are not
protected against it. Fixing this requires the two-level commitment
(a note-structure change) or a deposit proof, both out of scope
here; it is recorded so the devnet threat model is honest.

## 7. What v2 does NOT hide

Following the reference's §6, stated for this implementation:

* **Deposit and withdrawal amounts are public** — that is the
  shielding boundary, inherent to the design.
* **Transfer existence and timing are public**: every transfer is a
  visible transaction appending exactly two commitments and one
  nullifier. Counts and timing leak; amounts and the payee/change
  split do not.
* **The anonymity set is the set of notes under one accepted root**
  — small on a devnet; a transfer among few notes is weakly
  anonymous regardless of the cryptography.
* **Boundary linkability is reduced, not eliminated**: depositing 5
  and later withdrawing 2 from a small pool is suggestive even
  though no public data connects them.
* **Metadata** (who submits transactions, network-level observers)
  is out of scope for the pool; see the P2P privacy work for that
  layer's (separate, limited) guarantees.
* The sender of a v2 transaction pays the public `MIN_FEE` from a
  public account, so the *submitter* is public (relaying is not
  implemented).

## 8. Migration (mirrors reference §8)

The v1 pool stays live and unchanged. There is **no in-pool
conversion**: migration is withdraw-from-v1 (public amount, v1
rules — including v1's change note and fee shape) followed by
deposit-to-v2 (public amount). The boundary crossing is public, as
in the reference. The two pools' proofs are not interchangeable:
different AIRs, different runner ops (`prove`/`verify` vs
`prove_v2`/`verify_v2`), different state keys, pool accounts and tx
kinds.

## 9. Measured costs (v1 vs v2)

Same prover options, hash and coin for both (v2 reuses v1's
`default_options`: 48 queries, blowup 16, quadratic extension, FRI
folding 8). Depth 20 (the pool depth), this sandbox (1.5 shared
vCPUs — relative figures only). Proof sizes are exact; times are
medians (quiet run: median of 3; loaded run, taken during a full
test-suite pass: median of 5).

| | v1 spend | v1 withdraw | v2 transfer | v2 withdraw |
|---|---|---|---|---|
| Trace | 512 × 25 | 512 × 25 | **512 × 39** | **512 × 39** |
| Assertions / constraints | 29 / 22 | 29 / 22 | 34 / 37 | 34 / 37 |
| Proof size | 57,092 B | 56,993 B | **62,942 B (+10.2%)** | **59,891 B (+4.9%)** |
| Prove (quiet) | 89 ms | — | 109 ms | 101 ms |
| Prove (loaded) | 195–207 ms | 194–195 ms | 183–215 ms | 169–222 ms |
| Verify | 1.6–1.9 ms | 1.7–1.9 ms | 1.7 ms | 1.7–1.9 ms |

Reading: the 2-out hidden-amount statement costs roughly a tenth
more proof size and prove time than the 1-out public-amount
statement, at the same trace length and the same ~120-bit-class
conjectured security parameters. Verify time is unchanged in
practice. As with v1, a ~60 KB proof bounds how many pool proofs
fit a 1 MB block (≈ 16), a devnet-acceptable rate.

## 10. Files

Rust (`rust/fortress-stark/`, all additive — no v1 file changed
except `lib.rs` re-exports and the runner's op table):

* `src/air_v2.rs` — `PoolV2Air`, `LayoutV2` (512×39 trace, adder
  segment, mode mux).
* `src/note_v2.rs` — `WitnessV2`, `PoolV2PublicInputs`, trace
  construction, witness validation, demo witnesses.
* `src/prover_v2.rs` — `SpendV2Prover`, `prove_spend_v2`,
  `verify_spend_v2`.
* `src/bin/stark_runner.rs` — new ops `prove_v2`, `verify_v2`,
  `bench_v2`, `demo_witness_v2` (v1 ops untouched).
* `tests/spend_v2_proof.rs` — 8 Rust tests.

Python:

* `fortress/stark_pool_v2.py` — the v2 pool (new module).
* `fortress/stark_lab.py` — `prove_v2` / `verify_proof_v2` /
  `bench_v2` / `demo_witness_v2` wrappers (additive).
* `fortress/core.py`, `fortress/admission.py`,
  `fortress/parallel_exec.py` — the three new tx kinds added to the
  kind lists / dispatch (additive).
* `tests/test_stark_pool_v2_20261118.py` — 10 Python tests.

## 11. Test results

* Rust: `cargo test --release` in `rust/fortress-stark` — v1 suite
  18/18 and v2 suite 8/8 green. The v2 suite covers: transfer and
  withdraw prove+verify at depth 8 and 20; trace public cells;
  tampered `aux1`/`aux2`/`out_amount`/`recipient` rejected; **mode
  confusion rejected both directions**; **unbalanced split**
  (`payee + change = v_in + 1`) produces no verifying proof even
  when witness validation is bypassed; **wraparound split**
  (`payee + change = v_in + p`) likewise; out-of-field amounts
  rejected.
* Python: `tests/test_stark_pool_v2_20261118.py` — 10/10 green:
  the §-described E2E (deposit 3 + 5 → hidden transfer of the
  5-note paying 2 to a different owner with 3 change → withdraw of
  the 2-note with exact +2 balance delta; pool total unchanged by
  the transfer; two commitments appended; v1 pool untouched in the
  same state); the privacy check (the transfer's scalar public
  inputs are exactly `{mode 1, out_amount 0, recipient 0, depth
  20}` — neither 2 nor 3 appears — and the state diff moves no
  balance and no total); negatives (unbalanced split unprovable,
  amounts ≥ 2^64 rejected at prover and pool, double-spend in both
  modes, mode confusion at pool and crypto layers, tampered proof,
  stale/unknown root, verifier-bridge failure fails closed); the
  real `core.apply_tx` dispatch for all three new kinds.
* Full regression: solo full-suite run — **736 passed / 1
  skipped / 1 failed**, where the single failure
  (`test_parallel_network.py::test_batch_quorum_explorer_and_parallel_cli`,
  a multi-process timing test) passes in isolation (2.8 s) and is
  the known sandbox-contention flake class, unrelated to this
  change; the v1 pool suite is among the passing. (An earlier
  background run executed concurrently with other suites showed 6
  failures in the same multi-process timing tests; every one of
  them was re-run in isolation and passed.)
