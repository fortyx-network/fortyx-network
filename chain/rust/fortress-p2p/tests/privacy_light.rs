//! Integration tests for `Mode::Privacy` (loopback only).
//!
//! Two harnesses:
//!
//! * **Raw swarms** built with the exact Privacy transport stack
//!   ([`fortress_p2p::privacy_light::build_relay_only_transport`]) so
//!   the tests can inspect `ConnectionEstablished` endpoints directly
//!   and prove that peer connections are relayed (`/p2p-circuit`) and
//!   that no direct endpoint ever appears.
//! * **Spawned nodes** (`fortress_p2p::spawn`, the real driver) for
//!   the end-to-end path: reservation via the driver, Kademlia
//!   discovery over the relay connection, Dandelion++ stemming by
//!   default, and fail-closed behaviour with a dead/absent relay.

use fortress_p2p::behaviour::{block_topic, tx_topic, Behaviour, BehaviourEvent};
use fortress_p2p::envelope::{encode, Envelope, TopicKind};
use fortress_p2p::privacy_light::{
    assess_plane, build_relay_only_transport, PlaneHealth, RelayOnlyPolicy,
};
use fortress_p2p::{spawn, Config, DandelionParams, Mode, NodeEvent, NodeHandle};
use futures::StreamExt;
use libp2p::core::transport::{DialOpts, ListenerId, TransportError};
use libp2p::core::{Endpoint, Transport};
use libp2p::gossipsub;
use libp2p::identity::Keypair;
use libp2p::multiaddr::Protocol;
use libp2p::core::connection::ConnectedPoint;
use libp2p::swarm::SwarmEvent;
use libp2p::{Multiaddr, PeerId, Swarm};
use std::time::{Duration, Instant};
use tokio::sync::mpsc::UnboundedReceiver;
use tokio::task::JoinHandle;

const GENESIS: [u8; 32] = [7u8; 32];
const LONG: Duration = Duration::from_secs(120);

// ---------------------------------------------------------------------
// Spawned relay (a plain HighSpeed node whose relay-server behaviour
// is on by default — the devnet bootnode-doubles-as-relay setup).
// ---------------------------------------------------------------------

struct SpawnedRelay {
    handle: NodeHandle,
    join: Option<JoinHandle<()>>,
    peer_id: PeerId,
    /// `<transport>/p2p/<relay-peer-id>` — the bootnode form.
    full_addr: Multiaddr,
    /// The transport part only.
    transport_addr: Multiaddr,
}

async fn start_relay() -> SpawnedRelay {
    let kp = Keypair::generate_ed25519();
    let mut cfg = Config::default();
    cfg.genesis_hash = GENESIS;
    cfg.keypair = Some(kp);
    cfg.listen = vec!["/ip4/127.0.0.1/tcp/0".parse().unwrap()];
    cfg.heartbeat_ms = 500;
    cfg.reconnect_base_secs = 1;
    let (handle, mut events, join) = spawn(cfg).expect("spawn relay");
    let peer_id = handle.peer_id();
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut transport_addr = None;
    while Instant::now() < deadline {
        match tokio::time::timeout(Duration::from_secs(3), events.recv()).await {
            Ok(Some(NodeEvent::Listening(a))) => {
                transport_addr = Some(a);
                break;
            }
            Ok(Some(_)) => {}
            _ => break,
        }
    }
    let transport_addr = transport_addr.expect("relay should listen");
    let full_addr: Multiaddr = format!("{transport_addr}/p2p/{peer_id}").parse().unwrap();
    SpawnedRelay {
        handle,
        join: Some(join),
        peer_id,
        full_addr,
        transport_addr,
    }
}

impl SpawnedRelay {
    fn kill(mut self) {
        if let Some(join) = self.join.take() {
            join.abort();
        }
    }
}

// ---------------------------------------------------------------------
// Raw Privacy swarm (endpoint inspection).
// ---------------------------------------------------------------------

struct RawNode {
    swarm: Swarm<Behaviour>,
    keypair: Keypair,
    established: Vec<(PeerId, ConnectedPoint)>,
    closed: Vec<PeerId>,
    dial_errors: Vec<String>,
    gossip_msgs: Vec<(PeerId, Vec<u8>)>,
}

fn pl_config(keypair: &Keypair, relay_full: &Multiaddr) -> Config {
    let mut cfg = Config::default();
    cfg.genesis_hash = GENESIS;
    cfg.keypair = Some(keypair.clone());
    cfg.mode = Mode::Privacy;
    cfg.listen = Vec::new();
    cfg.bootnodes = vec![relay_full.clone()];
    cfg.heartbeat_ms = 500;
    cfg
}

async fn raw_privacy_light_node(relay_full: &Multiaddr, relay_peer: PeerId) -> RawNode {
    let keypair = Keypair::generate_ed25519();
    let cfg = pl_config(&keypair, relay_full);
    let policy = RelayOnlyPolicy::from_config(&cfg).expect("policy");
    let reservation = policy.reservation_addr(&policy.relays()[0]);
    let (transport, relay_client) =
        build_relay_only_transport(&keypair, policy).expect("transport");
    let behaviour = Behaviour::new(&keypair, relay_client, &cfg).expect("behaviour");
    let peer_id = keypair.public().to_peer_id();
    let swarm_cfg = libp2p::swarm::Config::with_tokio_executor()
        .with_idle_connection_timeout(Duration::from_secs(120));
    let mut swarm = Swarm::new(transport, behaviour, peer_id, swarm_cfg);
    swarm.dial(relay_full.clone()).expect("dial relay");
    let mut node = RawNode {
        swarm,
        keypair,
        established: Vec::new(),
        closed: Vec::new(),
        dial_errors: Vec::new(),
        gossip_msgs: Vec::new(),
    };
    // Mirror the production ordering (node.rs spawn + driver): the
    // reservation listen_on is issued only once the relay connection
    // exists. Issued earlier, the relay client behaviour starts its
    // own dial, which races other dials to the same peer and can
    // lose the pending reservation (or wedge behind the winner).
    let connected = pump_until(&mut [&mut node], LONG, |ns| {
        ns[0].swarm.is_connected(&relay_peer)
    })
    .await;
    assert!(connected, "raw node should connect to its relay");
    node.swarm
        .listen_on(reservation)
        .expect("reservation listen");
    node
}

impl RawNode {
    fn peer_id(&self) -> PeerId {
        self.keypair.public().to_peer_id()
    }

    fn record(&mut self, ev: SwarmEvent<BehaviourEvent>) {
        match ev {
            SwarmEvent::ConnectionEstablished {
                peer_id, endpoint, ..
            } => {
                self.established.push((peer_id, endpoint));
            }
            SwarmEvent::ConnectionClosed { peer_id, .. } => {
                if !self.swarm.is_connected(&peer_id) {
                    self.closed.push(peer_id);
                }
            }
            SwarmEvent::OutgoingConnectionError { error, .. } => {
                self.dial_errors.push(format!("{error}"));
            }
            SwarmEvent::Behaviour(BehaviourEvent::Gossipsub(gossipsub::Event::Message {
                propagation_source,
                message_id,
                message,
            })) => {
                if let Some(src) = message.source {
                    self.gossip_msgs.push((src, message.data.clone()));
                }
                // Emulate the driver's validation reporting so
                // messages also forward onward through this node.
                let _ = self
                    .swarm
                    .behaviour_mut()
                    .gossipsub
                    .report_message_validation_result(
                        &message_id,
                        &propagation_source,
                        gossipsub::MessageAcceptance::Accept,
                    );
            }
            _ => {}
        }
    }

    fn has_circuit_connection_to(&self, peer: &PeerId) -> bool {
        self.established.iter().any(|(p, ep)| {
            p == peer && RelayOnlyPolicy::is_relayed(&endpoint_addr(ep))
        })
    }

    fn got_payload(&self, payload: &[u8]) -> bool {
        self.gossip_msgs.iter().any(|(_, data)| {
            fortress_p2p::envelope::decode(data)
                .map(|env| env.payload_bytes().map(|p| p == payload).unwrap_or(false))
                .unwrap_or(false)
        })
    }
}

fn endpoint_addr(ep: &ConnectedPoint) -> Multiaddr {
    match ep {
        ConnectedPoint::Dialer { address, .. } => address.clone(),
        ConnectedPoint::Listener { local_addr, .. } => local_addr.clone(),
    }
}

/// Poll every node's swarm, recording events, for `dur`.
async fn pump(nodes: &mut [&mut RawNode], dur: Duration) {
    let deadline = Instant::now() + dur;
    while Instant::now() < deadline {
        let futs: Vec<_> = nodes
            .iter_mut()
            .map(|n| n.swarm.select_next_some())
            .collect();
        match tokio::time::timeout(
            Duration::from_millis(50),
            futures::future::select_all(futs),
        )
        .await
        {
            Ok((ev, idx, _)) => nodes[idx].record(ev),
            Err(_) => {}
        }
    }
}

/// Pump in short slices until `cond` holds or the deadline passes.
async fn pump_until(
    nodes: &mut [&mut RawNode],
    timeout: Duration,
    mut cond: impl FnMut(&[&mut RawNode]) -> bool,
) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        if cond(nodes) {
            return true;
        }
        if Instant::now() > deadline {
            return cond(nodes);
        }
        pump(nodes, Duration::from_millis(300)).await;
    }
}

fn publish_signed(node: &mut RawNode, kind: TopicKind, seq: u64, payload: &[u8]) {
    let env = Envelope::sign(&node.keypair, &GENESIS, kind, 0, seq, payload).unwrap();
    let topic = match kind {
        TopicKind::Tx => tx_topic(&GENESIS),
        TopicKind::Block => block_topic(&GENESIS),
    };
    let _ = node
        .swarm
        .behaviour_mut()
        .gossipsub
        .publish(topic, encode(&env));
}

/// The endpoint invariant of the whole tier, checked over a node's
/// full connection history: every established connection is either
/// the connection to the relay itself (at the relay's configured
/// transport address) or a relayed (circuit) connection.
fn assert_no_direct_endpoints(
    node: &RawNode,
    relay_peer: PeerId,
    relay_transport: &Multiaddr,
    who: &str,
) {
    assert!(
        !node.established.is_empty(),
        "{who} should have established connections"
    );
    // The relay's full address (transport + /p2p/<relay>): established
    // endpoints are reported in this form.
    let mut relay_full = relay_transport.clone();
    relay_full.push(Protocol::P2p(relay_peer));
    for (peer, ep) in &node.established {
        let addr = endpoint_addr(ep);
        if *peer == relay_peer {
            assert!(
                addr == *relay_transport || addr == relay_full,
                "{who}: connection to the relay must use its configured address, got {addr}"
            );
        } else {
            assert!(
                RelayOnlyPolicy::is_relayed(&addr),
                "{who}: connection to peer {peer} used non-relayed endpoint {addr} — IP leak"
            );
        }
    }
}

// ---------------------------------------------------------------------
// (a) Two Privacy nodes talk through the relay — circuits only.
// ---------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn relay_only_connectivity_and_gossip() {
    let relay = start_relay().await;
    let mut a = raw_privacy_light_node(&relay.full_addr, relay.peer_id).await;
    let mut b = raw_privacy_light_node(&relay.full_addr, relay.peer_id).await;
    let a_id = a.peer_id();
    let b_id = b.peer_id();

    // Reservations land: each node's only listen address is its
    // circuit address through the relay.
    let up = pump_until(&mut [&mut a, &mut b], LONG, |ns| {
        ns.iter().all(|n| !n.swarm.listeners().next().is_none())
    })
    .await;
    assert!(up, "both nodes should obtain relay reservations");
    for n in [&a, &b] {
        let addrs: Vec<Multiaddr> = n.swarm.listeners().cloned().collect();
        assert_eq!(addrs.len(), 1, "exactly one (reservation) listener");
        assert!(
            RelayOnlyPolicy::is_relayed(&addrs[0]),
            "listen addr must be relayed: {}", addrs[0]
        );
        assert!(
            addrs[0].to_string().contains(&n.peer_id().to_string()),
            "reservation addr names the node itself: {}", addrs[0]
        );
        assert_eq!(assess_plane(&addrs), PlaneHealth::Up);
    }

    // A dials B through the relay circuit.
    let policy = RelayOnlyPolicy::from_config(&pl_config(&a.keypair, &relay.full_addr)).unwrap();
    let circuit = policy.circuit_addr(&policy.relays()[0], &b_id);
    a.swarm.dial(circuit).expect("dial B via circuit");
    let connected = pump_until(&mut [&mut a, &mut b], LONG, |ns| {
        ns[0].has_circuit_connection_to(&b_id) && ns[1].has_circuit_connection_to(&a_id)
    })
    .await;
    assert!(connected, "A and B should connect via a relay circuit");
    assert_no_direct_endpoints(&a, relay.peer_id, &relay.transport_addr, "A");
    assert_no_direct_endpoints(&b, relay.peer_id, &relay.transport_addr, "B");

    // Transport-level denials from inside a live node: a direct
    // listen is refused synchronously, and a direct dial at B
    // produces a dial error and no connection.
    let direct_listen: Multiaddr = "/ip4/127.0.0.1/tcp/0".parse().unwrap();
    assert!(
        a.swarm.listen_on(direct_listen).is_err(),
        "direct listen must be refused by the relay-only transport"
    );
    let mut b_direct = relay.transport_addr.clone();
    b_direct.push(Protocol::P2p(b_id));
    let errors_before = a.dial_errors.len();
    let _ = a.swarm.dial(b_direct);
    pump(&mut [&mut a, &mut b], Duration::from_secs(4)).await;
    assert!(
        a.dial_errors.len() > errors_before,
        "direct dial must surface a dial error (transport refusal)"
    );
    // The invariant that matters is endpoint form, not connection
    // count: background machinery (DCUtR coordinating over the
    // existing circuit, the relay's AutoNAT) may add connections
    // during the wait, but every A→B endpoint in the whole history
    // must be relayed — the transport permits nothing else.
    for (p, ep) in &a.established {
        if *p == b_id {
            assert!(
                RelayOnlyPolicy::is_relayed(&endpoint_addr(ep)),
                "A→B connection with non-relayed endpoint {} — IP leak",
                endpoint_addr(ep)
            );
        }
    }

    // Announcements flow both ways (tx A→B, block B→A) over the
    // relay-connected mesh.
    let deadline = Instant::now() + LONG;
    let mut seq = 0u64;
    while !b.got_payload(b"light-tx") && Instant::now() < deadline {
        publish_signed(&mut a, TopicKind::Tx, seq, b"light-tx");
        seq += 1;
        pump(&mut [&mut a, &mut b], Duration::from_secs(2)).await;
    }
    assert!(b.got_payload(b"light-tx"), "B should receive A's tx announcement");
    let deadline = Instant::now() + LONG;
    while !a.got_payload(b"light-block") && Instant::now() < deadline {
        publish_signed(&mut b, TopicKind::Block, seq, b"light-block");
        seq += 1;
        pump(&mut [&mut a, &mut b], Duration::from_secs(2)).await;
    }
    assert!(
        a.got_payload(b"light-block"),
        "A should receive B's block announcement"
    );
    relay.kill();
}

// ---------------------------------------------------------------------
// (b) Relay death: no direct fallback, announcements stop, plane
// reports Closed.
// ---------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn relay_death_fails_closed() {
    let relay = start_relay().await;
    let relay_peer = relay.peer_id;
    let relay_full = relay.full_addr.clone();
    let mut a = raw_privacy_light_node(&relay_full, relay_peer).await;
    let mut b = raw_privacy_light_node(&relay_full, relay_peer).await;
    let a_id = a.peer_id();
    let b_id = b.peer_id();

    let up = pump_until(&mut [&mut a, &mut b], LONG, |ns| {
        ns.iter().all(|n| !n.swarm.listeners().next().is_none())
    })
    .await;
    assert!(up, "reservations up");
    let policy = RelayOnlyPolicy::from_config(&pl_config(&a.keypair, &relay_full)).unwrap();
    a.swarm
        .dial(policy.circuit_addr(&policy.relays()[0], &b_id))
        .expect("dial B via circuit");
    let connected = pump_until(&mut [&mut a, &mut b], LONG, |ns| {
        ns[0].has_circuit_connection_to(&b_id)
    })
    .await;
    assert!(connected, "circuit up before the kill");
    // Sanity: traffic flows before the kill.
    let deadline = Instant::now() + LONG;
    let mut seq = 0u64;
    while !b.got_payload(b"before-kill") && Instant::now() < deadline {
        publish_signed(&mut a, TopicKind::Tx, seq, b"before-kill");
        seq += 1;
        pump(&mut [&mut a, &mut b], Duration::from_secs(2)).await;
    }
    assert!(b.got_payload(b"before-kill"));

    // Kill the relay. Every path between A and B ran through it.
    relay.kill();
    tokio::time::sleep(Duration::from_millis(200)).await;

    // The circuit collapses and the reservation listener goes away.
    let down = pump_until(&mut [&mut a, &mut b], Duration::from_secs(60), |ns| {
        ns.iter().all(|n| {
            !n.swarm.is_connected(&relay_peer)
                && n.swarm.listeners().next().is_none()
        })
    })
    .await;
    assert!(
        down,
        "after relay death: no relay connection and no reservation listener may remain"
    );
    assert!(!a.swarm.is_connected(&b_id), "A–B circuit must be gone");
    assert_eq!(
        assess_plane(&a.swarm.listeners().cloned().collect::<Vec<_>>()),
        PlaneHealth::Closed,
        "plane must report Closed, never degraded-to-direct"
    );

    // No fallback: fresh dial attempts — circuit (dead relay) and
    // direct (policy) alike — establish nothing, and a new
    // announcement reaches nobody.
    let established_before = a.established.len();
    let _ = a
        .swarm
        .dial(policy.circuit_addr(&policy.relays()[0], &b_id));
    let mut b_direct: Multiaddr = "/ip4/127.0.0.1/tcp/9".parse().unwrap();
    b_direct.push(Protocol::P2p(b_id));
    let _ = a.swarm.dial(b_direct);
    publish_signed(&mut a, TopicKind::Tx, 999, b"after-kill");
    pump(&mut [&mut a, &mut b], Duration::from_secs(8)).await;
    assert_eq!(
        a.established.len(),
        established_before,
        "no new connection of any kind may appear after relay death"
    );
    assert!(
        !b.got_payload(b"after-kill"),
        "announcements must stop when the relay dies"
    );
    // Even across the kill, A's whole connection history contains no
    // direct endpoint.
    assert_no_direct_endpoints(&a, relay_peer, &policy.relays()[0].1, "A");
    let _ = a_id;
}

// ---------------------------------------------------------------------
// Transport wrapper: synchronous denials (no network).
// ---------------------------------------------------------------------

/// A permissive stub transport: accepts every dial/listen, so the
/// only refusals observed in the wrapper test come from the
/// relay-only policy itself. (libp2p's DummyTransport refuses
/// everything on its own and cannot serve this purpose.)
struct AcceptAll;

impl Transport for AcceptAll {
    type Output = ();
    type Error = std::io::Error;
    type ListenerUpgrade = futures::future::Ready<Result<(), std::io::Error>>;
    type Dial = futures::future::Ready<Result<(), std::io::Error>>;

    fn listen_on(
        &mut self,
        _id: ListenerId,
        _addr: Multiaddr,
    ) -> Result<(), TransportError<Self::Error>> {
        Ok(())
    }

    fn remove_listener(&mut self, _id: ListenerId) -> bool {
        true
    }

    fn dial(
        &mut self,
        _addr: Multiaddr,
        _opts: DialOpts,
    ) -> Result<Self::Dial, TransportError<Self::Error>> {
        Ok(futures::future::ready(Ok(())))
    }

    fn poll(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<
        libp2p::core::transport::TransportEvent<Self::ListenerUpgrade, Self::Error>,
    > {
        std::task::Poll::Pending
    }
}

#[test]
fn transport_wrapper_denies_direct_synchronously() {
    use fortress_p2p::privacy_light::RelayOnlyTransport;

    let relay_kp = Keypair::generate_ed25519();
    let relay_peer = relay_kp.public().to_peer_id();
    let transport_addr: Multiaddr = "/ip4/198.51.100.23/tcp/4001".parse().unwrap();
    let mut full = transport_addr.clone();
    full.push(Protocol::P2p(relay_peer));
    let mut cfg = Config::default();
    cfg.mode = Mode::Privacy;
    cfg.bootnodes = vec![full.clone()];
    let policy = RelayOnlyPolicy::from_config(&cfg).unwrap();
    let mut t = RelayOnlyTransport::new(AcceptAll, policy.clone());
    let opts = DialOpts {
        role: Endpoint::Dialer,
        port_use: Default::default(),
    };

    // Direct dial at a peer: refused synchronously.
    let victim = Keypair::generate_ed25519().public().to_peer_id();
    let mut direct = transport_addr.clone();
    direct.push(Protocol::P2p(victim));
    assert!(matches!(
        t.dial(direct, opts),
        Err(TransportError::MultiaddrNotSupported(_))
    ));
    // Dial the relay itself: allowed (a future is returned).
    assert!(t.dial(full, opts).is_ok());
    // Dial a peer through the relay: allowed.
    assert!(t
        .dial(policy.circuit_addr(&policy.relays()[0], &victim), opts)
        .is_ok());
    // Direct listen: refused synchronously.
    assert!(matches!(
        t.listen_on(ListenerId::next(), "/ip4/0.0.0.0/tcp/0".parse().unwrap()),
        Err(TransportError::MultiaddrNotSupported(_))
    ));
    // Reservation listen: allowed.
    assert!(t
        .listen_on(
            ListenerId::next(),
            policy.reservation_addr(&policy.relays()[0])
        )
        .is_ok());
}

// ---------------------------------------------------------------------
// Spawn-level: fail-closed configs, dead relay, and the full driver
// path with Dandelion++ on by default.
// ---------------------------------------------------------------------

struct SpawnedNode {
    handle: NodeHandle,
    events: UnboundedReceiver<NodeEvent>,
    join: Option<JoinHandle<()>>,
    inbox: Vec<NodeEvent>,
}

async fn spawn_node(cfg: Config) -> SpawnedNode {
    let (handle, events, join) = spawn(cfg).expect("spawn node");
    SpawnedNode {
        handle,
        events,
        join: Some(join),
        inbox: Vec::new(),
    }
}

impl SpawnedNode {
    fn drain(&mut self) {
        while let Ok(ev) = self.events.try_recv() {
            self.inbox.push(ev);
        }
    }

    fn knows(&mut self, payload: &[u8]) -> bool {
        self.drain();
        self.inbox.iter().any(|ev| match ev {
            NodeEvent::Announcement { payload: p, .. } => p == payload,
            NodeEvent::StemReceived { payload: p, .. } => p == payload,
            _ => false,
        })
    }

    async fn wait_knows(&mut self, payload: &[u8], timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        loop {
            if self.knows(payload) {
                return true;
            }
            if Instant::now() > deadline {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    async fn stop(mut self) {
        let _ = self.handle.shutdown().await;
        if let Some(join) = self.join.take() {
            let _ = tokio::time::timeout(Duration::from_secs(10), join).await;
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn spawn_rejects_fail_closed_configs() {
    // No relay at all.
    let kp = Keypair::generate_ed25519();
    let mut cfg = pl_config(&kp, &"/ip4/127.0.0.1/tcp/1".parse().unwrap());
    cfg.bootnodes = Vec::new();
    match spawn(cfg) {
        Err(e) => assert!(e.contains("fail-closed"), "{e}"),
        Ok(_) => panic!("privacy-light without a relay must not start"),
    }
    // A direct listen address.
    let kp = Keypair::generate_ed25519();
    let relay_kp = Keypair::generate_ed25519();
    let relay_full: Multiaddr = format!(
        "/ip4/127.0.0.1/tcp/4001/p2p/{}",
        relay_kp.public().to_peer_id()
    )
    .parse()
    .unwrap();
    let mut cfg = pl_config(&kp, &relay_full);
    cfg.listen = vec!["/ip4/127.0.0.1/tcp/0".parse().unwrap()];
    match spawn(cfg) {
        Err(e) => assert!(e.contains("fail-closed"), "{e}"),
        Ok(_) => panic!("privacy-light with a direct listen must not start"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dead_relay_plane_stays_closed() {
    // A relay address where nothing listens: the node starts (the
    // reservation request is queued with the relay transport), but
    // no reservation ever lands and no peer is ever reached — and,
    // critically, nothing direct is bound or dialled instead.
    let kp = Keypair::generate_ed25519();
    let relay_kp = Keypair::generate_ed25519();
    let relay_full: Multiaddr = format!(
        "/ip4/127.0.0.1/tcp/1/p2p/{}",
        relay_kp.public().to_peer_id()
    )
    .parse()
    .unwrap();
    let cfg = pl_config(&kp, &relay_full);
    let node = spawn_node(cfg).await;
    tokio::time::sleep(Duration::from_secs(6)).await;
    let addrs = node.handle.listen_addrs().await.unwrap();
    assert!(
        addrs.is_empty(),
        "no listen address may exist without a relay reservation: {addrs:?}"
    );
    assert_eq!(assess_plane(&addrs), PlaneHealth::Closed);
    assert!(
        node.handle.peers().await.unwrap().is_empty(),
        "no peer may be reached without the relay"
    );
    node.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn driver_path_with_dandelion_default_on() {
    let relay = start_relay().await;
    // Two Privacy nodes through the real driver. Dandelion++ is
    // left at its mode default (None → ON) with test-fast embargo
    // parameters.
    let fast = DandelionParams {
        q: 0.25,
        epoch_secs: 600,
        embargo_min_ms: 2_000,
        embargo_max_ms: 5_000,
    };
    let mut nodes = Vec::new();
    for _ in 0..2 {
        let kp = Keypair::generate_ed25519();
        let mut cfg = pl_config(&kp, &relay.full_addr);
        cfg.dandelion_params = fast;
        assert!(cfg.dandelion_enabled(), "privacy-light default: dandelion on");
        nodes.push(spawn_node(cfg).await);
    }

    // Reservations appear via the driver and are circuit-only.
    for node in nodes.iter_mut() {
        let deadline = Instant::now() + LONG;
        let mut addrs = Vec::new();
        while Instant::now() < deadline {
            addrs = node.handle.listen_addrs().await.unwrap();
            if !addrs.is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        assert_eq!(addrs.len(), 1, "one reservation address per node");
        assert!(RelayOnlyPolicy::is_relayed(&addrs[0]));
        assert_eq!(assess_plane(&addrs), PlaneHealth::Up);
    }

    // Discovery through the relay: each node ends up connected to
    // the relay and (via Kademlia + circuit dial) to each other.
    let a_id = nodes[0].handle.peer_id();
    let b_id = nodes[1].handle.peer_id();
    for node in nodes.iter_mut() {
        let deadline = Instant::now() + LONG;
        let mut ok = false;
        while Instant::now() < deadline {
            let peers = node.handle.peers().await.unwrap();
            if peers.contains(&relay.peer_id)
                && (peers.contains(&a_id) || peers.contains(&b_id))
                && peers.len() >= 2
            {
                ok = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        assert!(ok, "node should discover relay + peer through the relay");
    }

    // An originated tx takes the stem path (Dandelion++ default) and
    // still reaches the other node.
    nodes[0]
        .handle
        .publish_tx(b"light-stem-tx".to_vec())
        .await
        .expect("originate");
    assert!(
        nodes[1].wait_knows(b"light-stem-tx", LONG).await,
        "peer should learn the stemmed tx"
    );
    let stats = nodes[0].handle.stats().await.unwrap();
    assert!(
        stats.stem_sent >= 1,
        "origin must stem, not gossip directly (stem_sent={})",
        stats.stem_sent
    );

    for node in nodes {
        node.stop().await;
    }
    relay.kill();
}
