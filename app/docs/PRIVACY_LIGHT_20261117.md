# Privacy-Light Mode: Circuit-Relay-Only Tier for the FORTYX Public Plane — 2026-11-17

> **Status note (owner decision, 2026-11-17, after this task was
> delivered):** Arti/Tor integration is STOPPED. The product's final
> mode set is High-Speed plus a single Privacy mode defined as
> *Dandelion++ + Circuit Relay v2 only, no direct connections,
> fail-closed, DCUtR disabled* — i.e. exactly the design in this
> document. At integration, `Mode::PrivacyLight` is to become that
> Privacy mode and the partial Arti code is to be removed (the Tor
> research notes in `docs/PRIVACY_TOR_20261117.md` stay for a possible
> future restart). The Tor column in §3's comparison is kept as the
> record of what was traded away.

Task P3b deliverable: a third public-plane mode, **`Mode::PrivacyLight`**
(`FORTYX_P2P_MODE=privacy-light`), for `rust/fortress-p2p`. Where
`Mode::Privacy` hides a node's network origin behind Tor (Arti), this
tier hides it behind **Circuit Relay v2** — a much lighter mechanism —
and keeps **Dandelion++** on by default for transaction origin.
Additive: no changes to `fortress-node`, `fortress-core`, or any
Python file; chain id, genesis, signature specs and consensus rules
are unchanged. The validator BFT plane is untouched, as in every
other mode: the public plane carries signed `tx`/`block`
announcements only, and joining it confers no consensus rights.

## 1. The model in one paragraph

A PrivacyLight node talks to **exactly one category of party
directly: its configured relays** (today: the bootnodes). To everyone
else it is reachable only at relayed addresses
(`<relay>/p2p/<relay>/p2p-circuit/p2p/<self>`), and it reaches
everyone else only by dialling their relayed addresses. It opens **no
direct listener** and **never dials a peer directly**. If no relay
reservation can be obtained or maintained, the node is simply
unreachable and cannot reach anyone — the plane is *down*, never
degraded to direct connections (fail-closed, the same discipline as
the Tor tier).

## 2. What this tier hides — and what it does not

**Hidden:**

* **Your IP address from other peers.** A peer you transact with
  sees a connection whose remote address is the relay's circuit
  endpoint. Your direct address is never dialled, never listened on,
  and never advertised (Identify only ever carries your reservation
  addresses — those are the node's only listen addresses).
* **Transaction origin (probabilistically).** Originated tx
  announcements go through Dandelion++ stem first (default ON in this
  mode): the first hop sees a stem relay, not a broadcast. The
  measured harness numbers and the attacker model are in
  `docs/DANDELION_20261117.md` — Dandelion++ reduces a *local*
  observer's first-seen accuracy; it is not an anonymity proof.

**Not hidden — read this before trusting the tier:**

* **The relay sees your IP and your connection metadata.** This is
  the fundamental difference from Tor. Tor separates knowledge across
  hops (guard / middle / exit each know one side); here trust is
  **concentrated in the relay**: it knows your real IP, that you are
  a FORTYX node, when you are online, how much traffic you push, and
  the circuit endpoints of everyone you talk to (it can observe
  which peer circuits you open and when). A relay that logs can hand
  a complete picture to anyone who asks or compels it.
* **A colluding relay + peer can correlate you.** The relay knows
  your IP; the peer knows what you sent it and when. Together (or one
  party operating both) they can join the two views trivially.
* **A global passive observer can still correlate by timing.** The
  relay does not mix or pad traffic; packet timing in and out of the
  relay is strongly correlated.
* **Your relay choice is itself information.** Connecting to a relay
  at all reveals that you run a node on this network.
* Stem-phase privacy inherits Dandelion++'s limits exactly
  (single stem peer per epoch, embargo recovery, no protection
  against a global adversary).

**Operational consequence:** run your own relay, or use one operated
by someone you actually trust with your IP — the same trust you would
place in a VPN provider, because that is the correct mental model:
**PrivacyLight is to the public plane what a VPN is to web traffic;
the Tor tier is Tor.**

## 3. Comparison

| | HighSpeed | **PrivacyLight** | Privacy (Tor) |
|---|---|---|---|
| Transports | QUIC + TCP | TCP only, to relays only | Tor (Arti) only; no direct transport in the swarm |
| Direct peer connections | yes | **never** (transport-enforced) | never (nothing direct exists) |
| Your IP visible to peers | yes | **no** (peers see the relay) | no |
| Your IP visible to infrastructure | n/a | **yes — the relay** | guard node sees IP, not destination; no single party sees both sides |
| Tx origin protection | Dandelion++ opt-in | **Dandelion++ default ON** | Dandelion++ default ON |
| Extra latency | — | +1 relay hop on every peer connection | +Tor circuit latency (largest) |
| Extra dependencies | — | none (relay crates already in the stack) | Arti stack (`privacy-tor` feature) |
| Failure mode | n/a | relay lost ⇒ plane **closed**, no fallback | Tor lost ⇒ plane **closed**, no fallback |
| Trust assumption | none | **the relay operator** | Tor network / Arti implementation |
| Availability | direct + relay-assisted | only while ≥1 configured relay is reachable and grants a reservation | only while Tor bootstraps |

## 4. How it is enforced

Convention ("the driver just won't dial directly") was not
considered sufficient: Kademlia dials learned addresses by peer id,
DCUtR exists precisely to upgrade relayed connections into direct
ones, and AutoNAT asks peers to dial you back. Any of those, left
alone, would create a direct connection and leak the node's IP. The
mode is therefore enforced at the **transport layer**:

* `src/privacy_light.rs` — new module.
  * `RelayOnlyPolicy`: the configured relays as `(peer id, transport
    address)` pairs parsed from the bootnode list, and a pure
    classification of multiaddrs. A dial is permitted only to (a) a
    configured relay's own address — matched **exactly**, peer id
    *and* transport address, so an attacker advertising the relay's
    peer id at their own address is not dialled (the TCP connect
    itself would be the leak) — or (b) a circuit address of the exact
    form `<relay transport>/p2p/<relay>/p2p-circuit/p2p/<target>`
    through a configured relay. A listen is permitted only in
    reservation form (`…/p2p-circuit` last, through a configured
    relay). Everything else is denied.
  * `RelayOnlyTransport<T>`: wraps the composed transport and returns
    `TransportError::MultiaddrNotSupported` for denied dials/listens.
    The swarm treats that as an ordinary per-address dial failure, so
    behaviour layers may *ask* for direct connections as much as they
    like; the answer is always no.
  * `build_relay_only_transport`: TCP (tokio) + relay-client
    transport, Noise/yamux, wrapped in the policy transport. **No
    QUIC stack exists in this tier** — fewer transports, smaller leak
    surface, and relay circuits are TCP-shaped anyway.
  * `assess_plane(listen_addrs) -> PlaneHealth::{Up, Closed}`: the
    plane is Up iff the node holds at least one reservation (a
    circuit listen address). There is no third state.
* `node.rs::build_swarm` gains one match arm
  (`Mode::PrivacyLight => build_swarm_privacy_light(...)`), `spawn()`
  one startup branch (seed Kademlia with the relays, dial them — the
  reservations themselves are requested by the driver, see the
  second bullet below), and the driver two small PrivacyLight-gated
  additions (`ConnectionEstablished` reservation issuance and
  `ListenerClosed` self-healing, sharing one rate-limit field).
  Two relay-crate behaviours discovered while bringing this up are
  worth recording, because both will surprise anyone operating it:
  * **A relay only accepts reservations once it is *enabled*, and it
    enables only when it has a confirmed external address.** The
    relay server starts in `Status::Disable`; a reservation request
    to a disabled relay is denied (`Unsupported`) and the client's
    reservation listener dies with it. On a public deployment
    AutoNAT eventually confirms an address; the driver now also
    confirms each of the node's own listen addresses as external
    (`add_external_address` in the `NewListenAddr` handler — the
    standard rust-libp2p relay pattern, one additive line, all
    modes), which enables the relay server deterministically from
    the moment it listens.
  * **A reservation must be requested while already connected to
    the relay.** Requesting one while disconnected makes the relay
    client behaviour start its own dial, and that dial races every
    other dial to the same peer (the driver's bootnode reconnect is
    always in the running): it can fail — the behaviour then *drops
    the pending reservation and its listener* — or wedge in the dial
    pool behind the winning connection, leaving the reservation
    pending forever. The driver therefore issues the reservation
    `listen_on` from its `ConnectionEstablished` handler for the
    relay, which takes the behaviour's deterministic
    already-connected path. The driver also **self-heals**: on
    `ListenerClosed` in this mode it re-issues the reservation
    listens, rate-limited to one attempt per 2 s (a shared clock with
    the connection-triggered issuance). That arm covers relay-side
    denial and relay death (the connection handler holding the
    reservation channel dies with the connection, which also closes
    the listener), so reservations recover from every transient
    loss — while never producing anything but circuit addresses via
    configured relays.
* `config.rs`: `Mode::PrivacyLight` (parsed from `privacy-light`,
  `privacy_light`, `privacylight`, `light`), and
  `Config::validate()` gains a fail-closed PrivacyLight branch:
  bootnodes must be non-empty relay addresses ending in
  `/p2p/<relay-peer-id>`, must not be circuit or onion addresses, and
  `listen` may be empty or contain only the bare `/p2p-circuit`
  marker — any direct listen address is a startup error.

## 5. Per-behaviour decisions in this mode

* **Kademlia / discovery:** queries run over whatever connections
  exist — the relay connection and circuits — because those are the
  only connections the transport allows. Discovered *direct*
  addresses of peers are learned but unusable: dialling them is
  refused by the transport, while their circuit addresses (learned
  via Identify, see below) dial fine. Discovery therefore works, but
  can only ever produce relay-mediated connectivity.
* **Identify:** the node's listen set contains only reservation
  addresses, so those are the only addresses Identify can advertise.
  Listen-address updates are now pushed
  (`with_push_listen_addr_updates(true)`, all modes — it only adds
  messages when the listen set changes) because a reservation address
  exists only *after* the relay connection is up; without the push, a
  relay's Kademlia table would never learn where its clients can be
  reached, and peer discovery through the relay would not work.
* **AutoNAT:** client probing is parked (boot/refresh/retry delays
  set to ~10 years) for this mode. An AutoNAT probe asks a peer to
  dial us at a candidate address — for a direct candidate that is an
  IP-exposure attempt by design; for a circuit address it is
  meaningless. Reachability in this tier is defined by holding a
  reservation, not by NAT status. (Server-side dial-backs toward
  non-relay addresses would additionally be refused by the
  transport.)
* **DCUtR:** **disabled by construction, deliberately.** DCUtR's
  purpose is to convert a relayed connection into a direct one —
  exactly what this mode forbids. The behaviour remains in the shared
  composition (removing it per-mode would fork the behaviour set),
  but every direct dial it attempts is refused by the relay-only
  transport, and it can only ever learn the node's circuit addresses
  to negotiate with. This is a privacy-over-connectivity choice: two
  PrivacyLight nodes behind hostile NATs still talk — through the
  relay, which is the point of the tier.
* **Relay server:** reservation capacity is zero in this mode (same
  as the Tor tier). A PrivacyLight node is a relay *client* only: it
  has no direct listener for reservation requests to arrive on, and
  it does not carry other peers' circuits.
* **GossipSub / Dandelion++:** unchanged machinery. Dandelion++
  defaults ON (`Config::dandelion == None` resolves to true for
  PrivacyLight exactly as for Privacy), stem runs over the
  circuit-connected peer set, and blocks are never stemmed.

## 6. Fail-closed rules (summary)

1. No relay configured → startup error, node does not start.
2. A configured "relay" whose address is a circuit/onion address, or
   lacks the `/p2p/<relay-peer-id>` suffix → startup error.
3. Any direct listen address in config → startup error.
4. Relay refuses a reservation or is unreachable → no reservation,
   no listen address, plane Closed; nothing else is dialled or bound
   instead. (The relay client retries with the relay connection; the
   driver's bootnode reconnect keeps trying the relay — the *relay*,
   never a peer directly.)
5. Relay dies at runtime → circuits through it collapse, the
   reservation listener is removed by the relay client, plane
   reports Closed; announcements stop until a relay is back.
6. Any component (Kad, DCUtR, AutoNAT, a future behaviour) attempts
   a direct dial/listen at runtime → transport refusal, per-address
   failure, no connection.

## 7. Tests

`tests/privacy_light.rs` (loopback) plus unit tests in
`src/privacy_light.rs` and `src/config.rs`:

* Policy classification matrix (unit): relay itself (both address
  forms) allowed; circuit through a configured relay allowed;
  direct peer dial denied — including at the relay's own transport
  address; the relay's peer id at a *different* transport address
  denied; circuit through an unconfigured relay denied; malformed
  circuits denied; reservation listen allowed, direct/bare/dial-form
  listens denied; advertised-address filter keeps circuits only;
  plane health from listen addresses.
* Transport wrapper (unit, dummy transport): direct dial and direct
  listen are refused *synchronously* with
  `MultiaddrNotSupported`; relay dial, circuit dial and reservation
  listen pass through.
* Config validation (unit): mode parsing, Dandelion++ default ON,
  valid relay setups accepted (including a DNS-named relay — the name
  is resolved locally to reach the relay itself, the one party this
  tier exposes the IP to by design), missing relay / direct listen /
  circuit-or-onion bootnode all fail closed.
* (a) *Relay-only connectivity*: two PrivacyLight swarms (raw, for
  endpoint inspection) + one relay node. Both obtain reservations;
  their only listen address is the circuit address; A dials B's
  circuit address; **every** established connection endpoint on both
  nodes is asserted to be either the relay's configured address or a
  `/p2p-circuit` address. A direct listen attempt is refused
  synchronously and a direct dial attempt produces a dial error and
  no connection. Tx (A→B) and block (B→A) announcements are
  delivered.
* (b) *Relay death*: after killing the relay, the circuit collapses,
  the reservation listener disappears, `assess_plane` reports
  Closed, fresh dial attempts (circuit or direct) establish nothing,
  new announcements reach nobody, and the full connection history
  still contains no direct endpoint.
* (c) *Driver path*: two `spawn()`ed PrivacyLight nodes + relay.
  Reservations appear via the driver (circuit-only listen sets),
  Kademlia discovery through the relay connects each node to the
  relay and to each other, and an originated tx takes the stem path
  (`stem_sent ≥ 1`) and reaches the peer — with `dandelion` left at
  its mode default.
* (d) *Fail-closed spawns*: no-relay and direct-listen configs are
  rejected at startup; a node pointed at a dead relay address starts
  but stays Closed (no listen addresses, no peers) indefinitely.
* HighSpeed behaviour is unchanged: the full pre-existing
  fortress-p2p suite passes with default features — lib unit tests
  35 passed (20 pre-existing + 11 new from this task + 4 added by
  the parallel Tor work), overlay 7/7, privacy (feature-gated) suite
  green, privacy_light 6/6, dandelion 5/6 under full parallel load
  with the sixth (`observer_first_seen_fractions`, a known
  load-sensitive harness test that also failed in the pre-change
  baseline run on this 1.5-vCPU sandbox) passing in isolation
  (21.6 s; first-seen fraction 0.250 this run vs 0.312 recorded —
  sampling noise, n=16).

## 8. What remains for the integration phase

Nothing for `build_swarm`/`spawn` — the mode is fully wired in this
crate. Deliberately not done here (integration-phase candidates, not
gaps in the mode itself):

* The node driver does not emit a dedicated "plane degraded" event
  when a reservation is lost; health is observable today via
  `listen_addrs()` / `assess_plane`, and the dashboard P2P panel can
  surface it from the node's `p2p_status.json` writer when that is
  integrated (P5).
* Multi-relay operation is supported by the policy and the startup
  branch (one reservation per configured relay), but the tests
  exercise a single relay; a relay-failover test (two relays, kill
  one, plane stays Up on the other) is a natural P5 addition.
* NAT traversal and multi-host behaviour are unverified, as with the
  rest of the crate (loopback only in this environment).
