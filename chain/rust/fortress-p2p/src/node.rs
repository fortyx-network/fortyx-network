//! Public-plane node driver: owns the libp2p swarm and turns swarm events
//! into application events, and application commands into gossip.
//!
//! Transport selection lives in [`build_swarm`]: `Mode::HighSpeed`
//! uses the direct transports (QUIC + TCP); `Mode::Privacy` uses the
//! relay-only transport of [`crate::privacy_light`] and never silently
//! degrades to direct connections (fail-closed).

use crate::behaviour::{block_topic, peer_score_for_strikes, tx_topic, Behaviour};
use crate::config::{is_quic, split_bootnode, Config, DandelionParams, Mode};
use crate::dandelion::{
    self, EmbargoTable, Rng, RESP_ACCEPTED, RESP_DISABLED, RESP_DUPLICATE, RESP_INVALID,
};
use crate::envelope::{
    self, Envelope, RejectReason, TopicKind, Validator, Verdict,
};
use futures::StreamExt;
use libp2p::gossipsub;
use libp2p::identity::Keypair;
use libp2p::kad;
use libp2p::request_response;
use libp2p::swarm::SwarmEvent;
use libp2p::{Multiaddr, PeerId, Swarm, SwarmBuilder};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, oneshot};

#[derive(Debug, Clone, Default)]
pub struct Stats {
    pub accepted: u64,
    pub rate_limited: u64,
    pub published: u64,
    pub banned: u64,
    pub rejected: BTreeMap<String, u64>,
    pub connected_peers: usize,
    /// Peers discovered so far (Kademlia / identify), connected or not.
    /// Filled in by the driver when answering a `Stats` command.
    pub known_peers: usize,
    /// Stem requests sent (originations + relay forwards).
    pub stem_sent: u64,
    /// Stem requests accepted from peers.
    pub stem_received: u64,
    /// Stemmed announcements fluffed by per-hop decision.
    pub stem_fluffed: u64,
    /// Stemmed announcements fluffed by an expired embargo.
    pub embargo_fluffed: u64,
    /// Gossip copies recognised as duplicates of stem-accepted
    /// envelopes (accepted for forwarding, not re-delivered).
    pub stem_duplicates: u64,
}

#[derive(Debug, Clone)]
pub enum NodeEvent {
    Listening(Multiaddr),
    PeerConnected(PeerId),
    PeerDisconnected(PeerId),
    PeerDiscovered(PeerId),
    Announcement {
        peer: PeerId,
        topic: TopicKind,
        height: u64,
        seq: u64,
        payload: Vec<u8>,
    },
    PeerBanned {
        peer: PeerId,
        strikes: u32,
    },
    /// A tx announcement was sent along the stem. `from` is `None` when
    /// this node originated the announcement, or the stem predecessor
    /// when this node is relaying.
    StemForwarded {
        from: Option<PeerId>,
        to: PeerId,
        payload: Vec<u8>,
    },
    /// A tx announcement arrived via the stem from `from` and was
    /// accepted for relaying. Stem receipt is not application
    /// delivery: the payload reaches the application via the usual
    /// `Announcement` event once a fluff copy reaches this node
    /// (including the case where the fluff copy is the very envelope
    /// this node stem-accepted, recognised as a known duplicate).
    StemReceived {
        from: PeerId,
        payload: Vec<u8>,
    },
    /// This node fluffed a previously stemmed announcement (published
    /// its own envelope via GossipSub). `embargo` is true when the
    /// fluff was triggered by an expired embargo rather than the
    /// per-hop fluff decision.
    StemFluffed {
        payload: Vec<u8>,
        embargo: bool,
    },
}

enum Command {
    PublishTx {
        payload: Vec<u8>,
        reply: oneshot::Sender<Result<(), String>>,
    },
    PublishBlock {
        height: u64,
        payload: Vec<u8>,
        reply: oneshot::Sender<Result<(), String>>,
    },
    PublishRawTopic {
        topic: String,
        data: Vec<u8>,
        reply: oneshot::Sender<Result<(), String>>,
    },
    Dial {
        addr: Multiaddr,
        reply: oneshot::Sender<Result<(), String>>,
    },
    Peers {
        reply: oneshot::Sender<Vec<PeerId>>,
    },
    ListenAddrs {
        reply: oneshot::Sender<Vec<Multiaddr>>,
    },
    Stats {
        reply: oneshot::Sender<Stats>,
    },
    SetHeight {
        height: u64,
    },
    StemPeer {
        reply: oneshot::Sender<Option<PeerId>>,
    },
    Shutdown,
}

#[derive(Clone)]
pub struct NodeHandle {
    cmd: mpsc::Sender<Command>,
    peer_id: PeerId,
}

impl NodeHandle {
    pub fn peer_id(&self) -> PeerId {
        self.peer_id
    }

    async fn call<T>(
        &self,
        make: impl FnOnce(oneshot::Sender<T>) -> Command,
    ) -> Result<T, String> {
        let (tx, rx) = oneshot::channel();
        self.cmd
            .send(make(tx))
            .await
            .map_err(|_| "p2p node task is gone".to_string())?;
        rx.await.map_err(|_| "p2p node task dropped reply".to_string())
    }

    pub async fn publish_tx(&self, payload: Vec<u8>) -> Result<(), String> {
        self.call(|reply| Command::PublishTx { payload, reply })
            .await?
    }

    pub async fn publish_block(&self, height: u64, payload: Vec<u8>) -> Result<(), String> {
        self.call(|reply| Command::PublishBlock {
            height,
            payload,
            reply,
        })
        .await?
    }

    /// Publish raw bytes to an arbitrary gossipsub topic name. Interop /
    /// testing surface (used by the negative-path integration tests to put
    /// malformed envelopes on the wire); production callers should use
    /// `publish_tx` / `publish_block`, which build signed envelopes.
    pub async fn publish_raw_topic(&self, topic: String, data: Vec<u8>) -> Result<(), String> {
        self.call(|reply| Command::PublishRawTopic { topic, data, reply })
            .await?
    }

    /// Ask the swarm to dial an address (e.g. a seed learned out of
    /// band). The dial goes through the mode's transport policy: in
    /// Privacy mode a direct address is refused by the relay-only
    /// transport, so this can never create a direct connection there.
    pub async fn dial(&self, addr: Multiaddr) -> Result<(), String> {
        self.call(|reply| Command::Dial { addr, reply }).await?
    }

    pub async fn peers(&self) -> Result<Vec<PeerId>, String> {
        self.call(|reply| Command::Peers { reply }).await
    }

    pub async fn listen_addrs(&self) -> Result<Vec<Multiaddr>, String> {
        self.call(|reply| Command::ListenAddrs { reply }).await
    }

    pub async fn stats(&self) -> Result<Stats, String> {
        self.call(|reply| Command::Stats { reply }).await
    }

    /// The node's current stem peer (Dandelion++): the peer a locally
    /// originated tx announcement would be stemmed to right now.
    /// `None` when Dandelion++ is inactive or no stem candidate exists.
    pub async fn stem_peer(&self) -> Result<Option<PeerId>, String> {
        self.call(|reply| Command::StemPeer { reply }).await
    }

    pub async fn set_height(&self, height: u64) -> Result<(), String> {
        self.cmd
            .send(Command::SetHeight { height })
            .await
            .map_err(|_| "p2p node task is gone".to_string())
    }

    pub async fn shutdown(&self) -> Result<(), String> {
        self.cmd
            .send(Command::Shutdown)
            .await
            .map_err(|_| "p2p node task is gone".to_string())
    }
}

/// Connected peers eligible as stem candidates right now: connected,
/// not banned, not stem-unavailable this epoch. A free function over
/// disjoint field places so callers can hold a borrow of the
/// `DandelionState` while computing it.
fn stem_candidates(
    connected: &HashSet<PeerId>,
    banned: &HashSet<PeerId>,
    stem_unavailable: &HashSet<PeerId>,
) -> Vec<PeerId> {
    connected
        .iter()
        .copied()
        .filter(|p| !banned.contains(p) && !stem_unavailable.contains(p))
        .collect()
}

/// Spawn a public-plane node on the current tokio runtime.
pub fn spawn(
    cfg: Config,
) -> Result<
    (
        NodeHandle,
        mpsc::UnboundedReceiver<NodeEvent>,
        tokio::task::JoinHandle<()>,
    ),
    String,
> {
    // Fail-closed configuration gate (in Privacy mode: a relay is
    // required and no direct listen address is accepted) — before
    // anything is built or bound.
    cfg.validate()?;
    let keypair = cfg.keypair.clone().unwrap_or_else(Keypair::generate_ed25519);
    let peer_id = keypair.public().to_peer_id();
    let built = build_swarm(&cfg, &keypair)?;
    let mut swarm = built.swarm;
    // Parse bootnodes (pure validation; no network activity).
    let mut bootnodes: Vec<(PeerId, Multiaddr)> = Vec::new();
    for bn in &cfg.bootnodes {
        match split_bootnode(bn) {
            Some((peer, _addr)) => bootnodes.push((peer, bn.clone())),
            None => {
                return Err(format!(
                    "bootnode {bn} must end with /p2p/<peer-id> (fail-closed config)"
                ));
            }
        }
    }
    if cfg.mode == Mode::Privacy {
        // Privacy startup: connect to the configured relays;
        // the Circuit Relay v2 reservations are requested by the
        // driver once a relay connection exists (see below).
        // `cfg.listen` carries no bind addresses in this mode
        // (validation accepted only the bare /p2p-circuit marker):
        // the node's only listen addresses will be the reservation
        // addresses. The relay-only transport refuses any other
        // dial/listen the behaviours may attempt later, so discovery
        // and gossip can only ever flow over the relay connections
        // and circuits.
        for (peer, full) in &bootnodes {
            if let Some((_, addr)) = split_bootnode(full) {
                swarm.behaviour_mut().kademlia.add_address(peer, addr);
            }
        }
        // NOTE: the relays are dialled here, but the reservation
        // listen_on is NOT issued here — the driver issues it when
        // the relay connection is established (see the
        // ConnectionEstablished arm of handle_swarm_event).
        // Requesting a reservation while not yet connected makes
        // the relay client behaviour start its own dial, and that
        // dial races any other dial to the same peer: it can fail
        // (dropping the pending reservation and its listener) or
        // wedge in the dial pool behind the winning connection.
        // Issuing listen_on while connected takes the behaviour's
        // deterministic already-connected path instead.
        for (_, full) in &bootnodes {
            let _ = swarm.dial(full.clone());
        }
        let _ = swarm.behaviour_mut().kademlia.bootstrap();
    } else {
        for addr in &cfg.listen {
            swarm
                .listen_on(addr.clone())
                .map_err(|e| format!("listen_on {addr}: {e}"))?;
        }
        for (peer, full) in &bootnodes {
            if let Some((_, addr)) = split_bootnode(full) {
                swarm.behaviour_mut().kademlia.add_address(peer, addr);
            }
        }
        for (_, full) in &bootnodes {
            let _ = swarm.dial(full.clone());
        }
        let _ = swarm.behaviour_mut().kademlia.bootstrap();
    }

    let (cmd_tx, cmd_rx) = mpsc::channel::<Command>(256);
    let (event_tx, event_rx) = mpsc::unbounded_channel::<NodeEvent>();
    let validator = Validator::new(
        cfg.genesis_hash,
        cfg.max_height_gap,
        cfg.rate_burst,
        cfg.rate_per_sec,
    );
    let local_height = cfg.initial_height;
    let dandelion = if cfg.dandelion_enabled() {
        Some(DandelionState::new(cfg.dandelion_params))
    } else {
        None
    };
    let driver = Driver {
        swarm,
        cfg,
        keypair,
        validator,
        local_height,
        seq: 0,
        banned: HashSet::new(),
        connected: HashSet::new(),
        known_peers: HashSet::new(),
        bootnodes,
        reconnect: HashMap::new(),
        stats: Stats::default(),
        events: event_tx,
        dandelion,
        shutdown_requested: false,
        pl_reserve_next_retry: Instant::now(),
    };
    let join = tokio::spawn(driver.run(cmd_rx));
    Ok((
        NodeHandle {
            cmd: cmd_tx,
            peer_id,
        },
        event_rx,
        join,
    ))
}

/// Cap on remembered payload hashes (FIFO eviction). Session-scoped,
/// like bans and replay windows.
const SEEN_PAYLOAD_CAP: usize = 8192;

/// Dandelion++ runtime state. Present only when
/// `Config::dandelion_enabled()` resolved true at spawn; every code
/// path that touches it is gated on that, so the disabled path through
/// the driver is byte-for-byte the pre-Dandelion behaviour.
struct DandelionState {
    params: DandelionParams,
    rng: Rng,
    embargo: EmbargoTable,
    /// Payload hashes this node already knows (originated, accepted
    /// via stem, or accepted via fluff).
    seen_payloads: HashSet<[u8; 32]>,
    seen_order: VecDeque<[u8; 32]>,
    /// Envelopes `(author, seq)` accepted via the stem protocol. The
    /// same envelope arriving later via fluff is a known duplicate,
    /// not a replay (its sequence is already spent in the gate).
    stem_envelopes: HashSet<(PeerId, u64)>,
    /// Peers that refused or failed stem traffic in the current epoch;
    /// excluded from stem-peer selection until the epoch rolls.
    stem_unavailable: HashSet<PeerId>,
    epoch: u64,
    /// In-flight stem requests: id → (payload key, stem peer).
    pending: HashMap<request_response::OutboundRequestId, ([u8; 32], PeerId)>,
}

impl DandelionState {
    fn new(params: DandelionParams) -> Self {
        DandelionState {
            params,
            rng: Rng::from_entropy(),
            embargo: EmbargoTable::new(),
            seen_payloads: HashSet::new(),
            seen_order: VecDeque::new(),
            stem_envelopes: HashSet::new(),
            stem_unavailable: HashSet::new(),
            epoch: dandelion::current_epoch(&params),
            pending: HashMap::new(),
        }
    }

    fn note_seen_payload(&mut self, key: [u8; 32]) {
        if self.seen_payloads.insert(key) {
            self.seen_order.push_back(key);
            while self.seen_order.len() > SEEN_PAYLOAD_CAP {
                if let Some(old) = self.seen_order.pop_front() {
                    self.seen_payloads.remove(&old);
                }
            }
        }
    }
}

struct Driver {
    swarm: Swarm<Behaviour>,
    cfg: Config,
    keypair: Keypair,
    validator: Validator,
    local_height: u64,
    seq: u64,
    banned: HashSet<PeerId>,
    connected: HashSet<PeerId>,
    known_peers: HashSet<PeerId>,
    bootnodes: Vec<(PeerId, Multiaddr)>,
    reconnect: HashMap<PeerId, (u32, Instant)>,
    stats: Stats,
    events: mpsc::UnboundedSender<NodeEvent>,
    dandelion: Option<DandelionState>,
    shutdown_requested: bool,
    /// Privacy: earliest time the driver may re-issue relay
    /// reservation listens after one was lost (rate limit for the
    /// self-healing in `handle_swarm_event`).
    pl_reserve_next_retry: Instant,
}

impl Driver {
    async fn run(mut self, mut cmd_rx: mpsc::Receiver<Command>) {
        let mut ticker = tokio::time::interval(Duration::from_secs(2));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // Embargo deadlines need finer resolution than the 2 s
        // maintenance tick; 200 ms keeps embargo jitter honest.
        let mut embargo_ticker = tokio::time::interval(Duration::from_millis(200));
        embargo_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut tick_count: u64 = 0;
        loop {
            tokio::select! {
                cmd = cmd_rx.recv() => {
                    match cmd {
                        None | Some(Command::Shutdown) => break,
                        Some(c) => self.handle_command(c),
                    }
                }
                event = self.swarm.select_next_some() => {
                    self.handle_swarm_event(event);
                }
                _ = ticker.tick() => {
                    tick_count += 1;
                    self.maintenance(tick_count);
                    if self.shutdown_requested {
                        break;
                    }
                }
                _ = embargo_ticker.tick() => {
                    self.check_embargoes();
                }
            }
        }
    }

    fn maintenance(&mut self, tick_count: u64) {
        // Reconnect to bootnodes with exponential backoff.
        let now = Instant::now();
        let base = self.cfg.reconnect_base_secs.max(1);
        for (peer, full) in self.bootnodes.clone() {
            if self.connected.contains(&peer) || self.banned.contains(&peer) {
                continue;
            }
            let (attempts, next) = self
                .reconnect
                .get(&peer)
                .copied()
                .unwrap_or((0, now));
            if now >= next {
                let _ = self.swarm.dial(full);
                let backoff = base
                    .saturating_mul(1u64 << attempts.min(6))
                    .min(300);
                self.reconnect
                    .insert(peer, (attempts + 1, now + Duration::from_secs(backoff)));
            }
        }
        // Re-run Kademlia bootstrap while the routing table is thin.
        if tick_count % 5 == 0 && self.known_peers.len() < 3 {
            let _ = self.swarm.behaviour_mut().kademlia.bootstrap();
        }
    }

    fn handle_command(&mut self, cmd: Command) {
        match cmd {
            Command::PublishTx { payload, reply } => {
                let _ = reply.send(self.originate_tx(payload));
            }
            Command::PublishBlock {
                height,
                payload,
                reply,
            } => {
                let _ = reply.send(self.publish(TopicKind::Block, height, payload));
            }
            Command::PublishRawTopic { topic, data, reply } => {
                let t = gossipsub::IdentTopic::new(topic);
                let res = self
                    .swarm
                    .behaviour_mut()
                    .gossipsub
                    .publish(t, data)
                    .map(|_| ())
                    .map_err(|e| format!("gossipsub publish: {e}"));
                if res.is_ok() {
                    self.stats.published += 1;
                }
                let _ = reply.send(res);
            }
            Command::Dial { addr, reply } => {
                // Seed the routing table too when the address carries
                // a peer id, so Kademlia can use it for discovery.
                if let Some((peer, bare)) = split_bootnode(&addr) {
                    self.swarm
                        .behaviour_mut()
                        .kademlia
                        .add_address(&peer, bare);
                }
                let res = self
                    .swarm
                    .dial(addr.clone())
                    .map_err(|e| format!("dial {addr}: {e}"));
                let _ = reply.send(res);
            }
            Command::Peers { reply } => {
                let _ = reply.send(self.connected.iter().copied().collect());
            }
            Command::ListenAddrs { reply } => {
                let _ = reply.send(self.swarm.listeners().cloned().collect());
            }
            Command::Stats { reply } => {
                let mut s = self.stats.clone();
                s.connected_peers = self.connected.len();
                s.known_peers = self.known_peers.len();
                let _ = reply.send(s);
            }
            Command::SetHeight { height } => {
                self.local_height = self.local_height.max(height);
            }
            Command::StemPeer { reply } => {
                let _ = reply.send(self.current_stem_peer());
            }
            Command::Shutdown => unreachable!("handled in run loop"),
        }
    }

    fn publish(&mut self, kind: TopicKind, height: u64, payload: Vec<u8>) -> Result<(), String> {
        let env = Envelope::sign(
            &self.keypair,
            &self.cfg.genesis_hash,
            kind,
            height,
            self.seq,
            &payload,
        )?;
        self.seq += 1;
        self.gossip_publish_envelope(&env)?;
        if kind == TopicKind::Block {
            self.local_height = self.local_height.max(height);
        }
        Ok(())
    }

    /// Publish a pre-built envelope (authored by this node) via
    /// GossipSub. Used by the plain publish path and by every Dandelion++
    /// fluff transition.
    fn gossip_publish_envelope(&mut self, env: &Envelope) -> Result<(), String> {
        let kind = TopicKind::parse(&env.topic).ok_or("envelope topic not public-plane")?;
        let topic = match kind {
            TopicKind::Tx => tx_topic(&self.cfg.genesis_hash),
            TopicKind::Block => block_topic(&self.cfg.genesis_hash),
        };
        self.swarm
            .behaviour_mut()
            .gossipsub
            .publish(topic, envelope::encode(env))
            .map_err(|e| format!("gossipsub publish: {e}"))?;
        self.stats.published += 1;
        Ok(())
    }

    // ---- Dandelion++ driver logic -------------------------------------
    //
    // Everything below in this section is inert unless `self.dandelion`
    // is `Some`, which happens exactly when the config resolved
    // Dandelion++ active at spawn.

    fn my_peer_id(&self) -> PeerId {
        self.keypair.public().to_peer_id()
    }

    fn current_stem_peer(&self) -> Option<PeerId> {
        let ds = self.dandelion.as_ref()?;
        let epoch = dandelion::current_epoch(&ds.params);
        let candidates = stem_candidates(&self.connected, &self.banned, &ds.stem_unavailable);
        dandelion::choose_stem_peer(epoch, &self.my_peer_id(), &candidates, None)
    }

    /// Originate a tx announcement: direct gossip when Dandelion++ is
    /// off (the pre-existing path, unchanged), stem-first when on.
    fn originate_tx(&mut self, payload: Vec<u8>) -> Result<(), String> {
        if self.dandelion.is_none() {
            return self.publish(TopicKind::Tx, self.local_height, payload);
        }
        let env = Envelope::sign(
            &self.keypair,
            &self.cfg.genesis_hash,
            TopicKind::Tx,
            self.local_height,
            self.seq,
            &payload,
        )?;
        self.seq += 1;
        let key = dandelion::payload_key(&payload);
        let env_bytes = envelope::encode(&env);
        let my_id = self.my_peer_id();
        let target = {
            let ds = self.dandelion.as_mut().expect("checked active");
            ds.note_seen_payload(key);
            let epoch = dandelion::current_epoch(&ds.params);
            let candidates =
                stem_candidates(&self.connected, &self.banned, &ds.stem_unavailable);
            let target = dandelion::choose_stem_peer(epoch, &my_id, &candidates, None);
            if target.is_some() {
                let params = ds.params;
                ds.embargo
                    .arm(key, env_bytes.clone(), &params, &mut ds.rng, Instant::now());
            }
            target
        };
        match target {
            Some(peer) => {
                self.send_stem(peer, key, env_bytes);
                self.stats.stem_sent += 1;
                let _ = self.events.send(NodeEvent::StemForwarded {
                    from: None,
                    to: peer,
                    payload,
                });
                Ok(())
            }
            None => {
                // No stem candidate (isolated node): fluff our own
                // envelope immediately — there is nobody to hide
                // behind, and the embargo could not do better.
                self.gossip_publish_envelope(&env)?;
                self.stats.stem_fluffed += 1;
                let _ = self.events.send(NodeEvent::StemFluffed {
                    payload,
                    embargo: false,
                });
                Ok(())
            }
        }
    }

    fn send_stem(&mut self, peer: PeerId, key: [u8; 32], bytes: Vec<u8>) {
        let id = self.swarm.behaviour_mut().stem.send_request(&peer, bytes);
        if let Some(ds) = self.dandelion.as_mut() {
            ds.pending.insert(id, (key, peer));
        }
    }

    fn handle_stem_event(
        &mut self,
        ev: request_response::Event<Vec<u8>, Vec<u8>>,
    ) {
        match ev {
            request_response::Event::Message {
                peer,
                message:
                    request_response::Message::Request {
                        request, channel, ..
                    },
                ..
            } => {
                let code = self.process_stem_request(peer, &request);
                let _ = self
                    .swarm
                    .behaviour_mut()
                    .stem
                    .send_response(channel, vec![code]);
            }
            request_response::Event::Message {
                message:
                    request_response::Message::Response {
                        request_id,
                        response,
                    },
                ..
            } => {
                self.process_stem_response(request_id, &response);
            }
            request_response::Event::OutboundFailure {
                request_id, ..
            } => {
                // The stem request did not result in a relay (peer
                // died, connection dropped, protocol timeout). Mark
                // the peer stem-unavailable for this epoch and let the
                // armed embargo recover the announcement — no retry.
                if let Some(ds) = self.dandelion.as_mut() {
                    if let Some((_key, peer)) = ds.pending.remove(&request_id) {
                        ds.stem_unavailable.insert(peer);
                    }
                }
            }
            _ => {}
        }
    }

    fn process_stem_response(
        &mut self,
        request_id: request_response::OutboundRequestId,
        response: &[u8],
    ) {
        let Some(ds) = self.dandelion.as_mut() else {
            return;
        };
        let Some((key, peer)) = ds.pending.remove(&request_id) else {
            return;
        };
        match response.first().copied() {
            Some(RESP_ACCEPTED) => {}
            Some(RESP_DUPLICATE) => {
                // The payload is already spreading without us.
                ds.embargo.cancel(&key);
            }
            Some(RESP_DISABLED) => {
                ds.stem_unavailable.insert(peer);
            }
            _ => {
                // Invalid / throttled / unknown: keep the embargo
                // armed; it is the recovery mechanism.
            }
        }
    }

    /// Validate and relay one inbound stem request. Returns the
    /// response code byte. Validation discipline is the gossip gate's:
    /// the same `Validator` instance, keyed by the envelope author —
    /// which for stem traffic is the transport peer itself, because a
    /// stem envelope is always authored by its transmitter.
    fn process_stem_request(&mut self, peer: PeerId, bytes: &[u8]) -> u8 {
        if self.dandelion.is_none() {
            return RESP_DISABLED;
        }
        if self.banned.contains(&peer) {
            return RESP_INVALID;
        }
        let env = match envelope::decode(bytes) {
            Ok(e) => e,
            Err(reason) => {
                self.validator.note_strike(&peer);
                self.note_reject(reason);
                self.penalise(&peer);
                return RESP_INVALID;
            }
        };
        if TopicKind::parse(&env.topic) != Some(TopicKind::Tx) {
            // The stem carries tx announcements only; block
            // announcements are never stemmed.
            self.validator.note_strike(&peer);
            self.note_reject(RejectReason::BadTopic);
            self.penalise(&peer);
            return RESP_INVALID;
        }
        let payload = env.payload_bytes().unwrap_or_default();
        let key = dandelion::payload_key(&payload);
        if let Some(ds) = self.dandelion.as_ref() {
            if ds.seen_payloads.contains(&key) {
                return RESP_DUPLICATE;
            }
        }
        match self
            .validator
            .accept(&env, &peer, self.local_height, Instant::now())
        {
            Verdict::Accept => {}
            Verdict::RateLimited => {
                self.stats.rate_limited += 1;
                return RESP_INVALID;
            }
            Verdict::Reject(reason) => {
                self.note_reject(reason);
                if reason.is_hard() || reason == RejectReason::Replay {
                    self.penalise(&peer);
                }
                return RESP_INVALID;
            }
        }
        self.stats.stem_received += 1;
        let _ = self.events.send(NodeEvent::StemReceived {
            from: peer,
            payload: payload.clone(),
        });
        // Re-author: our stem/fluff transmissions carry our own
        // envelope for this payload, never the predecessor's.
        let my_env = match Envelope::sign(
            &self.keypair,
            &self.cfg.genesis_hash,
            TopicKind::Tx,
            self.local_height,
            self.seq,
            &payload,
        ) {
            Ok(e) => e,
            Err(_) => return RESP_INVALID,
        };
        self.seq += 1;
        let my_bytes = envelope::encode(&my_env);
        // Decide: fluff now with probability q, else stem onward to
        // our own stem peer (never straight back to the predecessor).
        let my_id = self.my_peer_id();
        let (fluff_roll, target) = {
            let ds = self.dandelion.as_mut().expect("checked active");
            ds.stem_envelopes.insert((peer, env.seq));
            ds.note_seen_payload(key);
            let epoch = dandelion::current_epoch(&ds.params);
            let candidates =
                stem_candidates(&self.connected, &self.banned, &ds.stem_unavailable);
            let target =
                dandelion::choose_stem_peer(epoch, &my_id, &candidates, Some(&peer));
            let roll = ds.rng.coin(ds.params.q);
            (roll, target)
        };
        match target {
            Some(next) if !fluff_roll => {
                if let Some(ds) = self.dandelion.as_mut() {
                    let params = ds.params;
                    ds.embargo.arm(
                        key,
                        my_bytes.clone(),
                        &params,
                        &mut ds.rng,
                        Instant::now(),
                    );
                }
                self.send_stem(next, key, my_bytes);
                self.stats.stem_sent += 1;
                let _ = self.events.send(NodeEvent::StemForwarded {
                    from: Some(peer),
                    to: next,
                    payload,
                });
            }
            _ => {
                // Fluff: decision roll, or no stem candidate other
                // than the predecessor.
                match self.gossip_publish_envelope(&my_env) {
                    Ok(()) => {
                        self.stats.stem_fluffed += 1;
                        let _ = self.events.send(NodeEvent::StemFluffed {
                            payload,
                            embargo: false,
                        });
                    }
                    Err(_) => {
                        // No gossip mesh to fluff into yet: fall back
                        // to the embargo, which retries as fluff.
                        if let Some(ds) = self.dandelion.as_mut() {
                            let params = ds.params;
                            ds.embargo.arm(
                                key,
                                my_bytes,
                                &params,
                                &mut ds.rng,
                                Instant::now(),
                            );
                        }
                    }
                }
            }
        }
        RESP_ACCEPTED
    }

    /// Periodic embargo sweep (also rolls the stem epoch). An expired
    /// embargo fluffs the stemming node's own envelope via GossipSub;
    /// if the publish fails (no mesh yet) the embargo re-arms and the
    /// fluff is retried at the next expiry.
    fn check_embargoes(&mut self) {
        let expired: Vec<Vec<u8>> = {
            let Some(ds) = self.dandelion.as_mut() else {
                return;
            };
            let epoch = dandelion::current_epoch(&ds.params);
            if epoch != ds.epoch {
                ds.epoch = epoch;
                ds.stem_unavailable.clear();
            }
            ds.embargo.take_expired(Instant::now())
        };
        let mut failed: Vec<([u8; 32], Vec<u8>)> = Vec::new();
        for bytes in expired {
            let Some(env) = envelope::decode(&bytes).ok() else {
                continue;
            };
            let payload = env.payload_bytes().unwrap_or_default();
            match self.gossip_publish_envelope(&env) {
                Ok(()) => {
                    self.stats.embargo_fluffed += 1;
                    let _ = self.events.send(NodeEvent::StemFluffed {
                        payload,
                        embargo: true,
                    });
                }
                Err(_) => {
                    failed.push((dandelion::payload_key(&payload), bytes));
                }
            }
        }
        if !failed.is_empty() {
            if let Some(ds) = self.dandelion.as_mut() {
                let params = ds.params;
                for (key, bytes) in failed {
                    ds.embargo
                        .arm(key, bytes, &params, &mut ds.rng, Instant::now());
                }
            }
        }
    }

    fn penalise(&mut self, peer: &PeerId) {
        let strikes = self.validator.strikes(peer);
        self.swarm
            .behaviour_mut()
            .gossipsub
            .set_application_score(peer, peer_score_for_strikes(strikes));
        if strikes >= self.cfg.strike_limit && !self.banned.contains(peer) {
            self.banned.insert(*peer);
            self.stats.banned += 1;
            let _ = self.events.send(NodeEvent::PeerBanned {
                peer: *peer,
                strikes,
            });
            let _ = self.swarm.disconnect_peer_id(*peer);
        }
    }

    fn note_reject(&mut self, reason: RejectReason) {
        *self
            .stats
            .rejected
            .entry(reason.label().to_string())
            .or_insert(0) += 1;
    }

    fn report(
        &mut self,
        message_id: &gossipsub::MessageId,
        propagation_source: &PeerId,
        acceptance: gossipsub::MessageAcceptance,
    ) {
        let _ = self.swarm.behaviour_mut().gossipsub.report_message_validation_result(
            message_id,
            propagation_source,
            acceptance,
        );
    }

    fn handle_gossip_message(
        &mut self,
        propagation_source: PeerId,
        message_id: gossipsub::MessageId,
        message: gossipsub::Message,
    ) {
        let Some(author) = message.source else {
            // Unattributable message: reject at the gossip layer, no strike
            // can be assigned.
            self.note_reject(RejectReason::BadStructure);
            self.report(
                &message_id,
                &propagation_source,
                gossipsub::MessageAcceptance::Reject,
            );
            return;
        };
        if self.banned.contains(&author) {
            self.report(
                &message_id,
                &propagation_source,
                gossipsub::MessageAcceptance::Reject,
            );
            return;
        }
        let env = match envelope::decode(&message.data) {
            Ok(e) => e,
            Err(reason) => {
                self.validator.note_strike(&author);
                self.note_reject(reason);
                self.report(
                    &message_id,
                    &propagation_source,
                    gossipsub::MessageAcceptance::Reject,
                );
                self.penalise(&author);
                return;
            }
        };
        // Dandelion++: an envelope this node already accepted via the
        // stem (e.g. its author is now embargo-fluffing it) is a known
        // duplicate, not a replay — its sequence is already spent in
        // the gate, so a second `accept` would misread it. Report
        // Accept so the fluff forwards onward through this node,
        // cancel any embargo we hold for the payload, and still
        // deliver the announcement to the application (this copy is
        // the payload's public arrival here).
        if let Some(ds) = self.dandelion.as_ref() {
            if ds.stem_envelopes.contains(&(author, env.seq)) {
                if let Ok(payload) = env.payload_bytes() {
                    let key = dandelion::payload_key(&payload);
                    self.stats.accepted += 1;
                    self.stats.stem_duplicates += 1;
                    self.report(
                        &message_id,
                        &propagation_source,
                        gossipsub::MessageAcceptance::Accept,
                    );
                    if let Some(ds) = self.dandelion.as_mut() {
                        ds.embargo.cancel(&key);
                        ds.note_seen_payload(key);
                    }
                    let _ = self.events.send(NodeEvent::Announcement {
                        peer: author,
                        topic: TopicKind::Tx,
                        height: env.height,
                        seq: env.seq,
                        payload,
                    });
                    return;
                }
            }
        }
        match self
            .validator
            .accept(&env, &author, self.local_height, Instant::now())
        {
            Verdict::Accept => {
                self.stats.accepted += 1;
                let kind = TopicKind::parse(&env.topic).expect("validated topic");
                if kind == TopicKind::Block {
                    self.local_height = self.local_height.max(env.height);
                }
                let payload = env.payload_bytes().unwrap_or_default();
                // Dandelion++ bookkeeping: seeing a payload via fluff
                // cancels our embargo for it and marks it known.
                if kind == TopicKind::Tx {
                    if let Some(ds) = self.dandelion.as_mut() {
                        let key = dandelion::payload_key(&payload);
                        ds.embargo.cancel(&key);
                        ds.note_seen_payload(key);
                    }
                }
                self.report(
                    &message_id,
                    &propagation_source,
                    gossipsub::MessageAcceptance::Accept,
                );
                let _ = self.events.send(NodeEvent::Announcement {
                    peer: author,
                    topic: kind,
                    height: env.height,
                    seq: env.seq,
                    payload,
                });
            }
            Verdict::RateLimited => {
                self.stats.rate_limited += 1;
                self.report(
                    &message_id,
                    &propagation_source,
                    gossipsub::MessageAcceptance::Ignore,
                );
            }
            Verdict::Reject(reason) => {
                self.note_reject(reason);
                self.report(
                    &message_id,
                    &propagation_source,
                    gossipsub::MessageAcceptance::Reject,
                );
                if reason.is_hard() || reason == RejectReason::Replay {
                    self.penalise(&author);
                }
            }
        }
    }

    fn handle_swarm_event(&mut self, event: SwarmEvent<crate::behaviour::BehaviourEvent>) {
        match event {
            SwarmEvent::NewListenAddr { address, .. } => {
                // Confirm our own listen addresses as external
                // addresses. This is what switches the Circuit Relay
                // v2 *server* behaviour from Status::Disable to
                // Status::Enable: the relay crate only accepts
                // reservations once the node has at least one
                // confirmed external address (on a public deployment
                // AutoNAT would eventually provide one; a manually
                // confirmed listen address is the documented
                // equivalent, and it is the address peers are already
                // reaching us on). Without this, every reservation
                // request — e.g. from Privacy nodes, for whom a
                // reservation is their only way to be reachable — is
                // denied with `Unsupported`. (P3b, additive.)
                self.swarm.add_external_address(address.clone());
                let _ = self.events.send(NodeEvent::Listening(address));
            }
            SwarmEvent::ConnectionEstablished { peer_id, .. } => {
                if self.banned.contains(&peer_id) {
                    let _ = self.swarm.disconnect_peer_id(peer_id);
                    return;
                }
                if self.connected.insert(peer_id) {
                    self.reconnect.remove(&peer_id);
                    let _ = self.events.send(NodeEvent::PeerConnected(peer_id));
                }
                if self.connected.len() > self.cfg.max_peers {
                    let _ = self.swarm.disconnect_peer_id(peer_id);
                }
                // Privacy (P3b, additive): a relay connection
                // just came up — request the Circuit Relay v2
                // reservation now, while connected. (Issuing the
                // listen_on before the connection exists makes the
                // relay client behaviour dial on its own, and that
                // dial races other dials to the same relay — see the
                // spawn() Privacy branch.) Skipped when a
                // reservation address is already held (in this mode
                // the listen set contains nothing else), and
                // rate-limited through the same clock as the
                // ListenerClosed self-healing so parallel connections
                // to the relay cannot pile up duplicate listeners.
                if self.cfg.mode == Mode::Privacy
                    && self.bootnodes.iter().any(|(p, _)| *p == peer_id)
                    && self.swarm.listeners().next().is_none()
                {
                    let now = Instant::now();
                    if now >= self.pl_reserve_next_retry {
                        self.pl_reserve_next_retry = now + Duration::from_secs(2);
                        if let Ok(policy) =
                            crate::privacy_light::RelayOnlyPolicy::from_config(&self.cfg)
                        {
                            for relay in policy.relays() {
                                if relay.0 == peer_id {
                                    let addr = policy.reservation_addr(relay);
                                    let _ = self.swarm.listen_on(addr);
                                }
                            }
                        }
                    }
                }
            }
            SwarmEvent::ConnectionClosed { peer_id, .. } => {
                if !self.swarm.is_connected(&peer_id) && self.connected.remove(&peer_id) {
                    let _ = self.events.send(NodeEvent::PeerDisconnected(peer_id));
                }
            }
            SwarmEvent::Behaviour(crate::behaviour::BehaviourEvent::Gossipsub(
                gossipsub::Event::Message {
                    propagation_source,
                    message_id,
                    message,
                },
            )) => {
                self.handle_gossip_message(propagation_source, message_id, message);
            }
            SwarmEvent::Behaviour(crate::behaviour::BehaviourEvent::Stem(ev)) => {
                self.handle_stem_event(ev);
            }
            SwarmEvent::Behaviour(crate::behaviour::BehaviourEvent::Kademlia(
                kad::Event::RoutingUpdated {
                    peer,
                    is_new_peer,
                    addresses,
                    ..
                },
            )) => {
                self.known_peers.insert(peer);
                if is_new_peer {
                    let _ = self.events.send(NodeEvent::PeerDiscovered(peer));
                    // QUIC addresses first: with dial concurrency the faster
                    // (and preferred) transport wins the race.
                    let mut addrs: Vec<Multiaddr> = addresses.iter().cloned().collect();
                    addrs.sort_by_key(|a| !is_quic(a));
                    for addr in addrs {
                        self.swarm.add_peer_address(peer, addr);
                    }
                    if !self.connected.contains(&peer) && !self.banned.contains(&peer) {
                        let _ = self.swarm.dial(peer);
                    }
                }
            }
            SwarmEvent::Behaviour(crate::behaviour::BehaviourEvent::Identify(
                libp2p::identify::Event::Received { peer_id, info, .. },
            )) => {
                self.known_peers.insert(peer_id);
                for addr in info.listen_addrs {
                    self.swarm
                        .behaviour_mut()
                        .kademlia
                        .add_address(&peer_id, addr);
                }
                let _ = self.events.send(NodeEvent::PeerDiscovered(peer_id));
            }
            SwarmEvent::ListenerClosed { .. }
                if self.cfg.mode == Mode::Privacy && !self.shutdown_requested =>
            {
                // Privacy self-healing (P3b, additive). A
                // reservation listener closes whenever the relay
                // client's pending/active reservation is dropped:
                // its internal reservation dial lost a race with
                // another dial to the same relay (the behaviour
                // drops the pending reservation on DialFailure), the
                // relay denied the request (e.g. it had not enabled
                // its relay server yet), or the relay connection died
                // (the connection handler holding the reservation
                // channel goes with it). A reservation is this mode's
                // only reachability, so re-issue the reservation
                // listens — rate-limited to one attempt per 2 s so a
                // dead relay cannot spin the driver. Fail-closed is
                // preserved: re-listening can only ever produce
                // circuit addresses via configured relays, and while
                // no reservation is held the plane simply stays down.
                let now = Instant::now();
                if now >= self.pl_reserve_next_retry {
                    self.pl_reserve_next_retry = now + Duration::from_secs(2);
                    if let Ok(policy) =
                        crate::privacy_light::RelayOnlyPolicy::from_config(&self.cfg)
                    {
                        for relay in policy.relays() {
                            let addr = policy.reservation_addr(relay);
                            let _ = self.swarm.listen_on(addr);
                        }
                    }
                }
            }
            _ => {}
        }
    }
}

/// Result of [`build_swarm`].
struct BuiltSwarm {
    swarm: Swarm<Behaviour>,
}

/// Build the swarm. This is the transport-selection slot:
///
/// * `Mode::HighSpeed` — TCP + Noise (authenticated encryption) with yamux,
///   QUIC (native TLS 1.3) preferred on dial, Circuit Relay v2 client
///   transport composed in so relay addresses (`/p2p-circuit`) work.
/// * `Mode::Privacy` — TCP + Circuit Relay v2 client, wrapped in the
///   relay-only policy transport ([`build_swarm_privacy`]): the only
///   reachable parties are the configured relays and peers behind
///   their circuits. There is no direct fallback.
fn build_swarm(cfg: &Config, keypair: &Keypair) -> Result<BuiltSwarm, String> {
    match cfg.mode {
        Mode::HighSpeed => {}
        Mode::Privacy => return build_swarm_privacy(cfg, keypair),
    }
    let swarm = SwarmBuilder::with_existing_identity(keypair.clone())
        .with_tokio()
        .with_tcp(
            libp2p::tcp::Config::default().nodelay(true),
            libp2p::noise::Config::new,
            libp2p::yamux::Config::default,
        )
        .map_err(|e| format!("tcp transport: {e}"))?
        // v1.7.7: dial-only QUIC sockets bind to the listen address
        // family's configured IP (127.0.0.1 on loopback-only nodes)
        // instead of 0.0.0.0; port stays OS-chosen. See
        // config::quic_dial_bind.
        .with_quic_config(|mut quic| {
            let (v4, v6) = crate::config::quic_dial_bind(&cfg.listen);
            quic.dial_bind_ipv4 = v4;
            quic.dial_bind_ipv6 = v6;
            quic
        })
        .with_relay_client(
            libp2p::noise::Config::new,
            libp2p::yamux::Config::default,
        )
        .map_err(|e| format!("relay client transport: {e}"))?
        .with_behaviour(|key, relay_client| {
            Behaviour::new(key, relay_client, cfg)
                .map_err(|e| Box::<dyn std::error::Error + Send + Sync>::from(e))
        })
        .map_err(|e| format!("behaviour: {e}"))?
        .with_swarm_config(|c| {
            c.with_idle_connection_timeout(Duration::from_secs(120))
                .with_dial_concurrency_factor(
                    std::num::NonZeroU8::new(2).expect("nonzero"),
                )
        })
        .build();
    Ok(BuiltSwarm { swarm })
}

/// Privacy-mode swarm construction: TCP (to reach the relays) plus
/// the Circuit Relay v2 client transport, wrapped in the relay-only
/// transport policy (see [`crate::privacy_light`]). The swarm *can*
/// physically dial TCP — that is how it talks to its relays — but the
/// wrapper refuses every dial/listen that is not a configured relay
/// or a circuit through one, so no behaviour-layer request can turn
/// it into a direct peer connection. There is no QUIC transport in
/// this mode at all.
fn build_swarm_privacy(cfg: &Config, keypair: &Keypair) -> Result<BuiltSwarm, String> {
    let policy = crate::privacy_light::RelayOnlyPolicy::from_config(cfg)?;
    let (transport, relay_client) =
        crate::privacy_light::build_relay_only_transport(keypair, policy)?;
    let behaviour = Behaviour::new(keypair, relay_client, cfg)?;
    let peer_id = keypair.public().to_peer_id();
    let swarm_cfg = libp2p::swarm::Config::with_tokio_executor()
        .with_idle_connection_timeout(Duration::from_secs(120))
        .with_dial_concurrency_factor(std::num::NonZeroU8::new(2).expect("nonzero"));
    let swarm = Swarm::new(transport, behaviour, peer_id, swarm_cfg);
    Ok(BuiltSwarm { swarm })
}
