//! libp2p behaviour composition for the public plane.
//!
//! Planes stay separated by construction: this behaviour set contains no
//! request/response protocol for consensus data and the gossipsub topics are
//! announcement-only (`tx` / `block`). Votes never appear here.

use crate::config::Config;
use crate::dandelion::{stem_behaviour, StemBehaviour};
use crate::envelope::{topic_name, TopicKind};
use libp2p::gossipsub;
use libp2p::identity::Keypair;
use libp2p::kad::store::MemoryStore;
use libp2p::swarm::NetworkBehaviour;
use libp2p::{autonat, connection_limits, dcutr, identify, kad, ping, relay, PeerId};
use std::time::Duration;

// The NetworkBehaviour derive emits a spurious "unreachable call" warning
// in its generated poll code with this behaviour combination.
#[allow(unreachable_code)]
#[derive(NetworkBehaviour)]
pub struct Behaviour {
    pub gossipsub: gossipsub::Behaviour,
    pub kademlia: kad::Behaviour<MemoryStore>,
    pub identify: identify::Behaviour,
    pub ping: ping::Behaviour,
    pub autonat: autonat::Behaviour,
    pub dcutr: dcutr::Behaviour,
    pub relay_client: relay::client::Behaviour,
    pub relay_server: relay::Behaviour,
    pub limits: connection_limits::Behaviour,
    /// Dandelion++ stem relaying (request-response). Always composed in,
    /// so a node with Dandelion++ disabled can still answer stem
    /// requests with an explicit refusal byte instead of leaving the
    /// sender to time out; the driver decides whether to serve stems.
    pub stem: StemBehaviour,
}

impl Behaviour {
    pub fn new(
        key: &Keypair,
        relay_client: relay::client::Behaviour,
        cfg: &Config,
    ) -> Result<Self, String> {
        let peer_id = key.public().to_peer_id();

        // --- GossipSub: strict validation; every message is reported back
        // through `report_message_validation_result` by the node driver
        // after envelope validation. Peer scoring is enabled with an
        // application-specific component driven by our strike counter.
        let mut gs_builder = gossipsub::ConfigBuilder::default();
        gs_builder
            .heartbeat_interval(Duration::from_millis(cfg.heartbeat_ms.max(100)))
            .validation_mode(gossipsub::ValidationMode::Strict)
            .max_transmit_size(cfg.max_transmit_size)
            .mesh_n_low(2)
            .mesh_n(6)
            .mesh_n_high(12)
            .gossip_lazy(6)
            .history_length(5)
            .history_gossip(3)
            .duplicate_cache_time(Duration::from_secs(60));
        let gs_config = gs_builder.build().map_err(|e| format!("gossipsub config: {e}"))?;
        let mut gossipsub = gossipsub::Behaviour::new(
            gossipsub::MessageAuthenticity::Signed(key.clone()),
            gs_config,
        )
        .map_err(|e| format!("gossipsub behaviour: {e}"))?;
        let score_params = gossipsub::PeerScoreParams {
            app_specific_weight: 10.0,
            ..Default::default()
        };
        let score_thresholds = gossipsub::PeerScoreThresholds {
            gossip_threshold: -50.0,
            publish_threshold: -100.0,
            graylist_threshold: -200.0,
            ..Default::default()
        };
        gossipsub
            .with_peer_score(score_params, score_thresholds)
            .map_err(|e| format!("gossipsub peer score: {e}"))?;
        for kind in [TopicKind::Tx, TopicKind::Block] {
            let topic = gossipsub::IdentTopic::new(topic_name(&cfg.genesis_hash, kind));
            gossipsub
                .subscribe(&topic)
                .map_err(|e| format!("gossipsub subscribe: {e}"))?;
        }

        // --- Kademlia: peer discovery. Server mode so every node can answer
        // queries; bootnodes are seeded by the node driver.
        let mut kademlia = kad::Behaviour::new(peer_id, MemoryStore::new(peer_id));
        kademlia.set_mode(Some(kad::Mode::Server));

        // --- Identify: protocol + agent strings; listen addresses learned
        // here are fed into Kademlia by the driver. Listen-address
        // updates are pushed to connected peers: a relay client's
        // reservation address only exists *after* the connection to the
        // relay is up, and peers (and the relay's own Kademlia table)
        // can only learn it if the change is pushed.
        let identify = identify::Behaviour::new(
            identify::Config::new("/fortyx/pub/0.1.0".to_string(), key.public())
                .with_push_listen_addr_updates(true),
        );

        let ping = ping::Behaviour::new(
            ping::Config::new().with_interval(Duration::from_secs(30)),
        );

        // --- AutoNAT: probe our own reachability via connected peers.
        // `only_global_ips: false` so loopback/devnet nodes still run the
        // state machine (they will simply stay "private").
        // Privacy: probing is disabled by construction — a probe
        // asks a peer to dial us back at a candidate address, which is
        // either a direct dial at us (an IP-exposure attempt by design
        // of the protocol) or meaningless for a circuit address. The
        // client probe loop is parked with ~10-year delays; the node's
        // reachability in this mode is defined by holding a relay
        // reservation, not by NAT status. (Any dial-back the *server*
        // side attempts toward a non-relay address is additionally
        // refused by the relay-only transport.)
        const PARKED: Duration = Duration::from_secs(86_400 * 365 * 10);
        let autonat = if cfg.mode == crate::config::Mode::Privacy {
            autonat::Behaviour::new(
                peer_id,
                autonat::Config {
                    boot_delay: PARKED,
                    refresh_interval: PARKED,
                    retry_interval: PARKED,
                    only_global_ips: false,
                    ..Default::default()
                },
            )
        } else {
            autonat::Behaviour::new(
                peer_id,
                autonat::Config {
                    only_global_ips: false,
                    ..Default::default()
                },
            )
        };

        // --- DCUtR: direct-connection upgrade through relays (uses the
        // relay client behaviour injected by the transport builder).
        // Privacy note: DCUtR's whole purpose is turning a relayed
        // connection into a direct one, which is exactly what this mode
        // forbids. The behaviour stays in the shared composition, but
        // in Privacy every direct dial it attempts is refused by
        // the relay-only transport, so it can never succeed — disabled
        // by construction. See docs/PRIVACY_LIGHT_20261117.md.
        let dcutr = dcutr::Behaviour::new(peer_id);

        // --- Circuit Relay v2 server: any node *can* serve reservations
        // (cheap, and lets a devnet bootnode double as relay).
        // Privacy mode: reservation capacity is set to zero — a
        // relay-only node has no direct listener for reservation
        // requests to arrive on, and serving circuits for others would
        // make it infrastructure for peers whose traffic it cannot see
        // a reason to carry. It is a relay *client* only. See
        // docs/PRIVACY_LIGHT_20261117.md.
        let relay_cfg = if matches!(cfg.mode, crate::config::Mode::Privacy) {
            relay::Config {
                max_reservations: 0,
                ..Default::default()
            }
        } else {
            relay::Config::default()
        };
        let relay_server = relay::Behaviour::new(peer_id, relay_cfg);

        // --- Connection limits (DoS hygiene at the swarm edge).
        let limits = connection_limits::Behaviour::new(
            connection_limits::ConnectionLimits::default()
                .with_max_pending_incoming(Some(32))
                .with_max_pending_outgoing(Some(32))
                .with_max_established_incoming(Some(96))
                .with_max_established_outgoing(Some(96))
                .with_max_established_per_peer(Some(4)),
        );

        Ok(Behaviour {
            gossipsub,
            kademlia,
            identify,
            ping,
            autonat,
            dcutr,
            relay_client,
            relay_server,
            limits,
            stem: stem_behaviour(),
        })
    }
}

pub fn peer_score_for_strikes(strikes: u32) -> f64 {
    // Application score fed into gossipsub: -1 per strike, weighted x10 by
    // `app_specific_weight`, i.e. -10 per strike in the weighted sum. The
    // default strike limit (5) therefore bans a peer locally while its
    // gossipsub score (-50) is still at the gossip threshold — evidence
    // keeps flowing to the validator until the ban decision is made,
    // instead of gossipsub silently graylisting the peer first.
    -(strikes as f64)
}

pub fn tx_topic(genesis_hash: &[u8; 32]) -> gossipsub::IdentTopic {
    gossipsub::IdentTopic::new(topic_name(genesis_hash, TopicKind::Tx))
}

pub fn block_topic(genesis_hash: &[u8; 32]) -> gossipsub::IdentTopic {
    gossipsub::IdentTopic::new(topic_name(genesis_hash, TopicKind::Block))
}

pub fn _assert_peer_id(_: PeerId) {}
