# Dandelion++ for the FORTYX Public Plane — 2026-11-17

Task P2 deliverable: Dandelion++ origin obfuscation for **locally
originated tx announcements** on the public plane, implemented in
`rust/fortress-p2p` (`src/dandelion.rs` + driver wiring in
`src/node.rs`) on top of the P1 overlay. Additive: no changes to
`fortress-node`, `fortress-core`, or any Python file; chain id, genesis,
signature specs and consensus rules are unchanged. Block announcements,
the validator plane, and the disabled-Dandelion code path are untouched.

## 1. Construction

### 1.1 The object that travels is the payload, not the origin's envelope

The P1 envelope discipline binds every announcement to its author: an
envelope is signed by the announcing peer, gossipsub authorship must
equal the envelope author, and receivers enforce it. Two consequences
drive the design:

* A relay **cannot** fluff somebody else's envelope — gossipsub would
  author the message as the relay and every receiver would reject it
  as a peer mismatch.
* Forwarding the origin's signed envelope verbatim along a stem would
  print the origin's PeerId in the `peer` field for every stem hop to
  read — the stem would obfuscate nothing at the identity level.

So the stem phase uses the construction the envelope discipline forces,
which is also the faithful Dandelion one: **the origin-independent
object is the tx payload; every transmission is an ordinary signed
envelope authored by the transmitting node.**

* The origin signs its envelope (author = origin) and sends it over
  the stem protocol to its stem peer.
* A stem relay validates the incoming envelope with the *same* gate
  used for gossip (see §3), then discards it and authors a **fresh
  envelope under its own identity** carrying the same payload. That
  envelope is what it stems onward or fluffs.
* The fluff phase is the unchanged GossipSub broadcast of the fluffing
  node's own envelope.

A receiver of a stem envelope therefore sees a self-authored envelope
from its predecessor — exactly what an originator's envelope looks
like. Nothing in the protocol data distinguishes "predecessor
originated this payload" from "predecessor is relaying it": both are
the same wire object. The origin's identity appears in an envelope
only on the first stem hop (transport-level: the first hop knows who
sent it, as any direct peer does) and, in the failure case, in the
origin's own embargo fluff (§2). It never appears downstream.

### 1.2 Stem graph: one successor per node per epoch

Each node with Dandelion++ active picks a single stem peer (its stem
successor) per **epoch**:

* Candidates = currently connected peers, minus banned peers, minus
  peers that refused/failed stem traffic earlier in the epoch.
* Candidates are ranked by `H(epoch ‖ self ‖ candidate)` (FNV-1a fold
  + splitmix64 finaliser; the ranking needs only intra-process,
  intra-epoch stability, not cross-node agreement) and the
  best-ranked candidate wins.
* Ranking is consistent-hashing style: removing a candidate that was
  not chosen does not change the choice; removing the chosen one
  falls through to the next-ranked. A peer that dies mid-epoch
  therefore perturbs the stem graph minimally.
* A relay never stems straight back to its predecessor: it takes the
  best-ranked candidate *other than* the predecessor, and fluffs if
  none exists. This kills 2-cycles by construction; longer cycles are
  terminated by the seen-payload rule (§3).
* Epochs rotate the successor (default 600 s), so over time an
  origin's first hops are spread across its peers.

### 1.3 Stem transport

Stem traffic uses a dedicated libp2p request-response protocol,
`/fortyx/stem/0.1.0`, with a raw-bytes codec: the request is the
sender's envelope in the same JSON wire form gossip carries; the
response is a single code byte:

| Code | Meaning | Sender's reaction |
|---|---|---|
| 0 | accepted (relayed or fluffed by the receiver) | done; embargo stays armed as a safety net |
| 1 | invalid envelope / throttled | embargo stays armed |
| 2 | receiver has Dandelion++ disabled | peer marked stem-unavailable for the epoch; embargo stays armed |
| 3 | receiver already knows this payload | embargo cancelled — the payload is already spreading |

Stem traffic is thus distinguishable from fluff traffic *internally*
(different protocol, explicit responses) while a stem frame itself
carries no origin marker, no hop count, and no path information — a
hop count would leak path position to every relay, so there is none.
The behaviour is composed into every node (even Dandelion-disabled
ones) precisely so a disabled node answers with code 2 instead of
leaving the sender to a protocol timeout: refusals are fast and
explicit in a mixed-version network.

### 1.4 Fluff decision

On accepting a stem envelope, a relay flips a coin:

* with probability `q` it **fluffs**: publishes its own envelope via
  the existing GossipSub path;
* with probability `1 − q` it **stems onward** to its own stem peer.

If the fluff publish fails (no gossip mesh yet), the relay arms its
embargo instead (§2) — the announcement is never dropped on the
floor. The origin never coin-flips: when it has a stem candidate it
always stems first. If it has no stem candidate at all (isolated
node) it fluffs its own envelope immediately — there is nobody to
hide behind and delay would buy nothing.

## 2. Embargo: the only failure-recovery mechanism

Every node that stems a payload — origin and relays alike — arms an
**embargo** for it: `(payload hash → own envelope, deadline)`, the
deadline being `now + U[embargo_min, embargo_max]` (default
30–60 s). The embargo is cancelled when the payload is seen back via
fluff (any author's gossip copy, including the node's own stemmed
envelope returning as a duplicate). If the deadline expires first,
the node fluffs its own envelope itself.

There is deliberately **no stem retry**. A stem request that fails
(peer killed mid-stem, connection drop, protocol timeout), is refused
(code 2), or is rejected (code 1) leaves the embargo armed, and the
embargo is what recovers the announcement. This is the Dandelion++
design point: stems are expected to fail sometimes, and a single,
simple, randomised recovery timer is harder to fingerprint than
immediate retry behaviour. Consequences worth stating plainly:

* A stem peer killed before relaying cannot lose the tx: the
  origin's (and any earlier relay's) embargo fires and fluffs it.
  Tested both by refusal injection and by an actual mid-scenario
  kill (`stem_peer_killed_delivery`).
* The embargo trades latency for cover: worst-case delivery of an
  announcement whose stem path died is one embargo window.
* If the **origin's** embargo fires, the fluff copy is authored by
  the origin — the failure case partially de-obfuscates that one
  announcement (see §5). Relay embargoes usually fire first (they are
  armed on the same schedule and any relay's fluff cancels the
  origin's embargo), so the origin's own embargo firing is the
  last-resort path, not the common one.

## 3. Validation discipline on the stem

Inbound stem envelopes go through the *same* `Validator` instance and
the same ordering as gossip messages: structure → genesis → topic →
payload cap → signer/author binding → signature → height window →
per-author rate limit → per-author monotonic sequence/replay gate.
Hard failures strike the sender and feed the same ban path
(`penalise`) as gossip abuse. Notes specific to the stem:

* Stem is tx-only. A block envelope over the stem protocol is a
  protocol violation (hard failure): blocks are never stemmed.
* The sequence gate keys on the envelope author, and a stem envelope
  is always authored by its transmitter, so the gate works unchanged
  — a relay cannot burn a third party's sequence space.
* A stem envelope for a payload the node already knows (seen via
  fluff or stem) is answered with code 3 and dropped. This terminates
  stem cycles and prevents re-stemming public payloads.
* The mirror race — a node stem-accepts envelope *E*, and *E* itself
  later arrives via fluff (its author's embargo fired) — is handled
  explicitly: `(author, seq)` pairs accepted via stem are remembered,
  and a gossip copy matching one is reported **Accept** to gossipsub
  (so the fluff forwards onward through this node), cancels the local
  embargo for the payload, and is delivered to the application —
  instead of being misread by the sequence gate as a replay (which
  would have struck an honest peer).

## 4. Activation

`Config::dandelion_enabled()` resolution:

* `Mode::Privacy` — ON by default (origin obfuscation is part of what
  Privacy mode means). Privacy mode still fails closed at startup
  until the Arti/Tor transport lands (P3); the Dandelion layer does
  not weaken that gate, and its tests here exercise the HighSpeed
  route plus the unit-level mode matrix.
* `Mode::HighSpeed` — OFF by default; explicit opt-in via
  `Config::dandelion = Some(true)` or `FORTYX_P2P_DANDELION=on`.
  With it off, `publish_tx` takes the pre-existing direct-gossip
  path and every Dandelion code path in the driver is inert — the
  P1 test suite (17 tests) passes unmodified as the regression proof.

## 5. Attacker model and known limits

What Dandelion++ here does: it breaks the *direct* link between a
tx announcement's network origin and the announcement that the public
network sees. The fluff copy is authored by a relay several hops
removed from the origin; the origin's identity is exposed only to
its first stem hop (as its transport peer — unavoidable for any
first hop in any protocol) and in the origin-embargo failure case.

What it does **not** do — stated as plainly as the claims:

* **It is announcement-layer origin obfuscation, not transaction
  anonymity.** The tx payload itself is unchanged and public once
  fluffed. Nothing here hides the transaction graph, amounts,
  sender/recipient chain addresses, or links a wallet to a payload
  beyond the announcement-origin question.
* **First-hop circumstantial evidence.** The first stem hop cannot
  *prove* its predecessor is the origin (protocol data is identical
  for originators and relays, §1.1), but a first hop that receives a
  payload it has never seen anywhere, at the moment of the payload's
  first appearance network-wide, has strong circumstantial evidence.
  Dandelion++ raises the bar from "proof by authorship" to
  "inference under uncertainty"; it does not make the first hop
  blind. An origin whose stem peer is malicious should assume the
  stem peer can *guess* it originated the payloads it stems first —
  with the guess's confidence falling as the payload's prior
  circulation rises.
* **Global passive adversary.** An observer watching *all* links
  with precise timing can correlate the stem path (stem traffic is a
  distinct protocol; its timing chain is visible to someone who sees
  every connection). Dandelion++ is designed against, and evaluated
  here against, a *local* observer (a peer or a few peers), not a
  global one. Timing correlation is reduced — randomised embargoes,
  geometric stem lengths, epoch rotation — not eliminated.
* **Sybil / eclipse.** If an adversary controls most of an origin's
  connected peers, the stem peer is probably adversarial and relays
  may be too; no stem construction survives the origin being
  surrounded. Peer diversity is an operational property, not
  something this module can manufacture.
* **Malicious relays** can drop stems (recovered by embargoes, at
  latency cost), delay them (ditto), or fluff immediately (turning
  that announcement's obfuscation off for that tx — indistinguishable
  from an honest `q` roll, so undetectable in principle; bounded by
  choosing `q` small and by the fact that only the *first* relay's
  behaviour matters most).
* **The origin-embargo tell.** When every stem route fails and the
  origin's own embargo fires, the resulting gossip copy is authored
  by the origin. This is the price of guaranteed delivery; the
  alternative (silent drop) loses transactions.
* **Loopback evidence.** All tests run in-process on loopback in a
  shared-CPU sandbox, like P1. The observer fractions in §6 are
  harness measurements of this construction, **not** an anonymity
  proof and not a prediction for a wide-area deployment with real
  latency distributions and churn.

## 6. Tests and measured results

`cargo test --release` in `rust/fortress-p2p`: all 17 pre-existing
P1 tests pass unmodified; new unit tests cover the activation matrix,
stem-choice stability/rotation/consistent-ranking, embargo
arm/expire/cancel and jitter bounds, and the coin distribution.
New integration tests (`tests/dandelion.rs`):

1. **Stem path taken** (`stem_path_before_gossip`): 5 nodes,
   `q = 0`, embargo 300 s. Six originated txs produce zero gossip
   publishes by the origin and zero origin-authored announcements
   anywhere; every tx traverses ≥ 1 stem hop, at least one traverses
   ≥ 2.
2. **Fluff delivers to all** (`fluff_delivers_to_all`): `q = 0.25`,
   embargo 2–4 s. Every non-origin node learns the tx; ≥ 2 receive
   it as a public `Announcement` (fluff really happened).
3. **Embargo vs refused stem** (`embargo_recovers_refused_stem`):
   the origin's epoch-selected stem peer is a Dandelion-disabled
   node that refuses (code 2). The origin's embargo fires
   (`embargo_fluffed ≥ 1`) and the origin's own fluff delivers the tx
   to all nodes, refuser included.
4. **Embargo vs killed stem peer** (`stem_peer_killed_delivery`):
   the origin's probed stem peer is aborted mid-scenario and a tx is
   originated immediately; all survivors learn it. When the stem
   provably went to the killed peer, the origin's embargo is
   asserted to have fired.
5. **Epoch rotation** (`stem_peer_rotates_across_epochs`): 1 s
   epochs; the selection takes ≥ 2 distinct values, and txs
   originated in two epochs with different selections are observed
   arriving from the origin at two different first hops.
6. **Observer fractions** (`observer_first_seen_fractions`): a
   full-mesh observer node records the first-seen source of 16
   originated txs (stem sender for stem copies, envelope author for
   gossip copies). Direct gossip: fraction of txs whose first-seen
   source is the origin = **1.000** (by construction — the author is
   the origin). Dandelion++ (`q = 0.2`, epochs 2 s, embargo 2–5 s):
   fraction = **0.312** (measured 2026-11-17, n = 16; the test
   asserts ≤ 0.5 and strictly below the direct-gossip fraction).
   Reported as a harness result
   under the §5 attacker model, not as an anonymity guarantee.

## 7. Parameters

| Parameter | Default | Rationale |
|---|---|---|
| `q` (per-hop fluff probability) | 0.15 | In the 0.1–0.2 band used by Dandelion++ deployments; geometric stem length, mean ≈ 5.7 hops before fluff (in practice bounded by the connected set), so the fluff point is typically several hops from the origin while embargo recovery stays rare. |
| `epoch_secs` | 600 | Stem-successor stability within an epoch (the stem graph is a per-epoch structure, as in Dandelion++); rotation across epochs spreads first-hop exposure. |
| `embargo_min_ms` / `embargo_max_ms` | 30 000 / 60 000 | Far above normal stem+fluff latency (sub-second to seconds), so embargoes signal failure rather than racing honest diffusion; the uniform jitter keeps the recovery time from becoming a fingerprint. |
| stem request timeout | 30 s | Transport-level backstop only; the embargo is the designed recovery path and normally fires on its own schedule. |
| seen-payload cache | 8 192 hashes, FIFO | Session-scoped, like bans and replay windows; bounds memory while covering any realistic stem cycle. |
