//! Relay-only policy and transport for `Mode::Privacy`
//! (see `docs/PRIVACY_LIGHT_20261117.md`).
//!
//! `Mode::Privacy` hides the node's network origin behind Circuit
//! Relay v2 (this module implements the design of
//! `docs/PRIVACY_LIGHT_20261117.md`, written when the mode carried
//! the development name "PrivacyLight"; the Arti/Tor tier that once
//! shared the privacy name was removed by owner decision
//! 2026-11-17). The node's *only* connections are
//!
//! * one (or a few) direct connections to its configured relays — the
//!   relays are trusted infrastructure and necessarily see the node's
//!   real IP (hiding the IP from the relay itself would require a
//!   Tor-class transport, which is out of scope for this mode); and
//! * relayed connections (`/p2p-circuit`) to other peers, made and
//!   received through those relays. A peer beyond the relay sees only
//!   the relay's address, never the node's.
//!
//! Enforcement is at the transport layer, not by convention:
//! [`RelayOnlyTransport`] wraps the composed TCP + relay-client
//! transport and refuses every `dial` / `listen_on` that is not
//! (a) a configured relay's own address, or (b) a circuit address
//! through a configured relay. Behaviour-level machinery that tries
//! to create direct connections anyway — Kademlia dial-by-peer over
//! learned addresses, DCUtR upgrade attempts, AutoNAT dial-backs —
//! is refused here, so no code path in the swarm can produce a
//! direct peer connection in this mode. If every relay is lost, the
//! node can reach nobody and nobody can reach it: the plane is down,
//! never degraded-to-direct (fail-closed).
//!
//! This module is deliberately self-contained: the policy
//! ([`RelayOnlyPolicy`]) is a pure function set over multiaddrs so it
//! can be unit-tested without a network, and
//! [`build_relay_only_transport`] composes the exact transport stack
//! the node driver uses, so integration tests can build the same
//! stack and inspect connection endpoints directly.

use crate::config::{split_bootnode, Config};
use libp2p::core::muxing::StreamMuxerBox;
use libp2p::core::transport::{Boxed, DialOpts, ListenerId, TransportError, TransportEvent};
use libp2p::core::Transport;
use libp2p::identity::Keypair;
use libp2p::multiaddr::Protocol;
use libp2p::{relay, Multiaddr, PeerId};
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

/// What a permitted dial target is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DialClass {
    /// The configured relay itself (its own address). The relay sees
    /// our real IP on this connection — by design; it is the trusted
    /// party of this tier.
    Relay,
    /// A peer reached through a configured relay's circuit.
    Relayed,
}

/// Why a dial/listen was refused by the relay-only policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DenyReason {
    /// A direct peer address (not a relay, not a circuit).
    DirectPeer,
    /// A direct listen address (anything without a valid circuit
    /// reservation form).
    DirectListen,
    /// A circuit address whose relay prefix is not a configured relay.
    UnconfiguredRelay,
    /// A circuit address that does not have the exact
    /// `<relay>/p2p-circuit[/p2p/<target>]` shape.
    MalformedCircuit,
}

/// The relay-only policy: the set of configured relays, and the
/// address classification rules built on it.
///
/// A relay is identified by the pair `(peer id, transport address)`
/// taken verbatim from a bootnode entry (`<transport>/p2p/<peer-id>`
/// splits into exactly those two parts). Matching is exact on
/// purpose: an address that merely *claims* a relay's peer id at a
/// different transport address is not dialled — the TCP connect
/// itself would leak our IP to whoever runs that address, before
/// Noise authentication could reject them. (Configured relay
/// addresses are operator input, like bootnodes everywhere.)
#[derive(Debug, Clone)]
pub struct RelayOnlyPolicy {
    relays: Vec<(PeerId, Multiaddr)>,
}

impl RelayOnlyPolicy {
    /// Build the policy from a config's bootnode list (the relays of
    /// this tier). Fails closed: at least one well-formed relay is
    /// required.
    pub fn from_config(cfg: &Config) -> Result<Self, String> {
        let mut relays = Vec::new();
        for bn in &cfg.bootnodes {
            match split_bootnode(bn) {
                Some((peer, transport)) => relays.push((peer, transport)),
                None => {
                    return Err(format!(
                        "privacy-light: bootnode {bn} must end with /p2p/<relay-peer-id> \
                         (fail-closed)"
                    ));
                }
            }
        }
        if relays.is_empty() {
            return Err(
                "privacy-light: no relay configured; without a relay no connection \
                 is possible (fail-closed)"
                    .to_string(),
            );
        }
        Ok(RelayOnlyPolicy { relays })
    }

    /// The configured relays as `(peer id, transport address)` pairs.
    pub fn relays(&self) -> &[(PeerId, Multiaddr)] {
        &self.relays
    }

    fn is_relay(&self, peer: &PeerId, transport: &Multiaddr) -> bool {
        self.relays
            .iter()
            .any(|(p, t)| p == peer && t == transport)
    }

    /// The listen address that requests a reservation on `relay`:
    /// `<transport>/p2p/<relay>/p2p-circuit`.
    pub fn reservation_addr(&self, relay: &(PeerId, Multiaddr)) -> Multiaddr {
        let mut addr = relay.1.clone();
        addr.push(Protocol::P2p(relay.0));
        addr.push(Protocol::P2pCircuit);
        addr
    }

    /// The dial address that reaches `target` through `relay`:
    /// `<transport>/p2p/<relay>/p2p-circuit/p2p/<target>`.
    pub fn circuit_addr(&self, relay: &(PeerId, Multiaddr), target: &PeerId) -> Multiaddr {
        let mut addr = self.reservation_addr(relay);
        addr.push(Protocol::P2p(*target));
        addr
    }

    /// True when the address contains a `/p2p-circuit` component.
    pub fn is_relayed(addr: &Multiaddr) -> bool {
        addr.iter().any(|p| matches!(p, Protocol::P2pCircuit))
    }

    /// Classify a dial target. Only two shapes are permitted:
    ///
    /// * a configured relay's own address (with or without the
    ///   trailing `/p2p/<relay>`), and
    /// * a circuit address through a configured relay, of the exact
    ///   form `<relay transport>/p2p/<relay>/p2p-circuit/p2p/<target>`.
    ///
    /// Everything else — a peer's direct address, a circuit through
    /// somebody else's relay, a bare transport address that is not a
    /// configured relay — is denied.
    pub fn classify_dial(&self, addr: &Multiaddr) -> Result<DialClass, DenyReason> {
        let protos: Vec<Protocol> = addr.iter().collect();
        if let Some(cpos) = protos
            .iter()
            .position(|p| matches!(p, Protocol::P2pCircuit))
        {
            let rest = &protos[cpos + 1..];
            if rest.len() != 1 || !matches!(rest[0], Protocol::P2p(_)) {
                return Err(DenyReason::MalformedCircuit);
            }
            let prefix = multiaddr_from_protocols(&protos[..cpos]);
            let (transport, id) = split_trailing_p2p(&prefix);
            return match id {
                Some(id) if self.is_relay(&id, &transport) => Ok(DialClass::Relayed),
                _ => Err(DenyReason::UnconfiguredRelay),
            };
        }
        let (transport, id) = split_trailing_p2p(addr);
        match id {
            Some(id) => {
                if self.is_relay(&id, &transport) {
                    Ok(DialClass::Relay)
                } else {
                    Err(DenyReason::DirectPeer)
                }
            }
            None => {
                if self.relays.iter().any(|(_, t)| *t == transport) {
                    Ok(DialClass::Relay)
                } else {
                    Err(DenyReason::DirectPeer)
                }
            }
        }
    }

    /// Classify a listen target. The only permitted listen is a
    /// reservation request: `<relay transport>/p2p/<relay>/p2p-circuit`
    /// with the circuit component last. There is no direct listener in
    /// this mode, ever.
    pub fn classify_listen(&self, addr: &Multiaddr) -> Result<(), DenyReason> {
        let protos: Vec<Protocol> = addr.iter().collect();
        let Some(cpos) = protos
            .iter()
            .position(|p| matches!(p, Protocol::P2pCircuit))
        else {
            return Err(DenyReason::DirectListen);
        };
        if cpos != protos.len() - 1 {
            return Err(DenyReason::MalformedCircuit);
        }
        let prefix = multiaddr_from_protocols(&protos[..cpos]);
        let (transport, id) = split_trailing_p2p(&prefix);
        match id {
            Some(id) if self.is_relay(&id, &transport) => Ok(()),
            _ => Err(DenyReason::UnconfiguredRelay),
        }
    }

    /// Filter an address set down to the addresses this tier may
    /// advertise: circuit (relayed) addresses only. Direct addresses
    /// — e.g. a socket address a relay observed for us — must never
    /// be published via Identify, or peers would learn where to reach
    /// us directly. (In the current composition the node's listen set
    /// already contains only reservation addresses; this filter is
    /// the explicit statement of the invariant, used by tests and by
    /// the integration phase's status reporting.)
    pub fn filter_advertised(addrs: &[Multiaddr]) -> Vec<Multiaddr> {
        addrs
            .iter()
            .filter(|a| Self::is_relayed(a))
            .cloned()
            .collect()
    }
}

/// Observable health of the relay-only plane, derived from the
/// node's listen set: holding at least one relay reservation
/// (a circuit listen address) means peers can reach us and we can
/// be dialled; none means the plane is closed. There is no third
/// state — in particular no "degraded to direct" state exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlaneHealth {
    Up,
    Closed,
}

/// Assess plane health from the swarm's current listen addresses.
pub fn assess_plane(listen_addrs: &[Multiaddr]) -> PlaneHealth {
    if listen_addrs.iter().any(|a| RelayOnlyPolicy::is_relayed(a)) {
        PlaneHealth::Up
    } else {
        PlaneHealth::Closed
    }
}

fn multiaddr_from_protocols(protos: &[Protocol]) -> Multiaddr {
    let mut addr = Multiaddr::empty();
    for p in protos {
        addr.push(p.clone());
    }
    addr
}

/// Split off a trailing `/p2p/<peer-id>` component, if present.
fn split_trailing_p2p(addr: &Multiaddr) -> (Multiaddr, Option<PeerId>) {
    let mut addr = addr.clone();
    if let Some(Protocol::P2p(id)) = addr.iter().last() {
        addr.pop();
        (addr, Some(id))
    } else {
        (addr, None)
    }
}

/// A `Transport` wrapper that enforces [`RelayOnlyPolicy`] on every
/// dial and listen. Denied operations fail with
/// `TransportError::MultiaddrNotSupported` — the standard "this
/// transport cannot handle that address" signal, which the swarm
/// treats as a failed dial / rejected listener rather than a fatal
/// error. That is the point: behaviour layers may *ask* for direct
/// connections (Kademlia dial-by-peer over learned addresses, DCUtR
/// upgrade attempts); the answer is simply always no.
pub struct RelayOnlyTransport<T> {
    inner: T,
    policy: RelayOnlyPolicy,
}

impl<T> RelayOnlyTransport<T> {
    pub fn new(inner: T, policy: RelayOnlyPolicy) -> Self {
        RelayOnlyTransport { inner, policy }
    }

    pub fn policy(&self) -> &RelayOnlyPolicy {
        &self.policy
    }
}

impl<T: Transport + Unpin> Transport for RelayOnlyTransport<T> {
    type Output = T::Output;
    type Error = T::Error;
    type ListenerUpgrade = T::ListenerUpgrade;
    type Dial = T::Dial;

    fn listen_on(
        &mut self,
        id: ListenerId,
        addr: Multiaddr,
    ) -> Result<(), TransportError<Self::Error>> {
        if self.policy.classify_listen(&addr).is_err() {
            return Err(TransportError::MultiaddrNotSupported(addr));
        }
        self.inner.listen_on(id, addr)
    }

    fn remove_listener(&mut self, id: ListenerId) -> bool {
        self.inner.remove_listener(id)
    }

    fn dial(
        &mut self,
        addr: Multiaddr,
        opts: DialOpts,
    ) -> Result<Self::Dial, TransportError<Self::Error>> {
        if self.policy.classify_dial(&addr).is_err() {
            return Err(TransportError::MultiaddrNotSupported(addr));
        }
        self.inner.dial(addr, opts)
    }

    fn poll(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<TransportEvent<Self::ListenerUpgrade, Self::Error>> {
        Pin::new(&mut self.inner).poll(cx)
    }
}

/// Compose the Privacy-mode transport stack: TCP (to reach the
/// relays — this tier deliberately has no QUIC: fewer transports,
/// smaller leak surface, and relay circuits are TCP-shaped anyway)
/// plus the Circuit Relay v2 client transport, wrapped in
/// [`RelayOnlyTransport`]. This is the exact stack
/// `node::build_swarm` uses for `Mode::Privacy`; it is public
/// so integration tests can build the same stack and inspect
/// connection endpoints at the swarm level.
pub fn build_relay_only_transport(
    keypair: &Keypair,
    policy: RelayOnlyPolicy,
) -> Result<(Boxed<(PeerId, StreamMuxerBox)>, relay::client::Behaviour), String> {
    use libp2p::core::transport::upgrade;
    use libp2p::core::Transport as _;
    let peer_id = keypair.public().to_peer_id();
    let tcp = libp2p::tcp::tokio::Transport::new(libp2p::tcp::Config::default().nodelay(true))
        .upgrade(upgrade::Version::V1)
        .authenticate(
            libp2p::noise::Config::new(keypair).map_err(|e| format!("noise: {e}"))?,
        )
        .multiplex(libp2p::yamux::Config::default())
        .timeout(Duration::from_secs(60))
        .boxed();
    let (relay_transport, relay_client) = relay::client::new(peer_id);
    let relay = relay_transport
        .upgrade(upgrade::Version::V1)
        .authenticate(
            libp2p::noise::Config::new(keypair).map_err(|e| format!("noise: {e}"))?,
        )
        .multiplex(libp2p::yamux::Config::default())
        .timeout(Duration::from_secs(60))
        .boxed();
    let combined = tcp
        .or_transport(relay)
        .map(|either, _| either.into_inner())
        .boxed();
    let transport = RelayOnlyTransport::new(combined, policy).boxed();
    Ok((transport, relay_client))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Mode;

    fn relay_pair() -> (PeerId, Multiaddr) {
        let kp = Keypair::generate_ed25519();
        let peer = kp.public().to_peer_id();
        let transport: Multiaddr = "/ip4/198.51.100.23/tcp/4001".parse().unwrap();
        (peer, transport)
    }

    fn other_peer() -> PeerId {
        Keypair::generate_ed25519().public().to_peer_id()
    }

    fn policy() -> (RelayOnlyPolicy, (PeerId, Multiaddr)) {
        let relay = relay_pair();
        let mut cfg = Config::default();
        cfg.mode = Mode::Privacy;
        let mut full = relay.1.clone();
        full.push(Protocol::P2p(relay.0));
        cfg.bootnodes = vec![full];
        (RelayOnlyPolicy::from_config(&cfg).unwrap(), relay)
    }

    #[test]
    fn policy_requires_a_relay() {
        let cfg = Config::default();
        assert!(RelayOnlyPolicy::from_config(&cfg).is_err());
    }

    #[test]
    fn dial_classification_matrix() {
        let (pol, relay) = policy();
        let target = other_peer();
        // The relay itself, both address forms.
        let mut full = relay.1.clone();
        full.push(Protocol::P2p(relay.0));
        assert_eq!(pol.classify_dial(&full), Ok(DialClass::Relay));
        assert_eq!(pol.classify_dial(&relay.1), Ok(DialClass::Relay));
        // A peer through the relay.
        let circuit = pol.circuit_addr(&relay, &target);
        assert_eq!(pol.classify_dial(&circuit), Ok(DialClass::Relayed));
        // A peer directly: denied.
        let mut direct = relay.1.clone();
        direct.push(Protocol::P2p(target));
        assert_eq!(
            pol.classify_dial(&direct),
            Err(DenyReason::DirectPeer),
            "dialing a peer at the relay's transport address is still direct"
        );
        let direct2: Multiaddr = "/ip4/203.0.113.5/tcp/9999".parse().unwrap();
        assert_eq!(pol.classify_dial(&direct2), Err(DenyReason::DirectPeer));
        // The relay's peer id at a different (attacker-supplied)
        // transport address: denied — the connect itself would leak.
        let mut impostor: Multiaddr = "/ip4/203.0.113.66/tcp/4001".parse().unwrap();
        impostor.push(Protocol::P2p(relay.0));
        assert_eq!(
            pol.classify_dial(&impostor),
            Err(DenyReason::DirectPeer)
        );
        // A circuit through an unconfigured relay: denied.
        let stranger = relay_pair();
        let foreign_circuit = pol.circuit_addr(&stranger, &target);
        assert_eq!(
            pol.classify_dial(&foreign_circuit),
            Err(DenyReason::UnconfiguredRelay)
        );
        // Malformed circuits: no target, or extra components.
        let no_target = pol.reservation_addr(&relay);
        assert_eq!(
            pol.classify_dial(&no_target),
            Err(DenyReason::MalformedCircuit),
            "a reservation address is a listen form, not a dial form"
        );
        let mut extra = circuit.clone();
        extra.push(Protocol::Tcp(1234));
        assert_eq!(
            pol.classify_dial(&extra),
            Err(DenyReason::MalformedCircuit)
        );
    }

    #[test]
    fn listen_classification_matrix() {
        let (pol, relay) = policy();
        // The reservation form is the only permitted listen.
        assert!(pol.classify_listen(&pol.reservation_addr(&relay)).is_ok());
        // Direct listens: denied.
        let direct: Multiaddr = "/ip4/0.0.0.0/tcp/0".parse().unwrap();
        assert_eq!(
            pol.classify_listen(&direct),
            Err(DenyReason::DirectListen)
        );
        // Bare circuit marker: denied at the transport (the driver
        // expands it to per-relay reservation addresses first).
        let bare: Multiaddr = "/p2p-circuit".parse().unwrap();
        assert_eq!(
            pol.classify_listen(&bare),
            Err(DenyReason::UnconfiguredRelay)
        );
        // A dial-form circuit address is not a listen form.
        let dial_form = pol.circuit_addr(&relay, &other_peer());
        assert_eq!(
            pol.classify_listen(&dial_form),
            Err(DenyReason::MalformedCircuit)
        );
        // Reservation on an unconfigured relay: denied.
        let stranger = relay_pair();
        assert_eq!(
            pol.classify_listen(&pol.reservation_addr(&stranger)),
            Err(DenyReason::UnconfiguredRelay)
        );
    }

    #[test]
    fn advertised_filter_keeps_only_circuits() {
        let (pol, relay) = policy();
        let circuit = pol.circuit_addr(&relay, &other_peer());
        let direct: Multiaddr = "/ip4/203.0.113.5/tcp/9999".parse().unwrap();
        let kept = RelayOnlyPolicy::filter_advertised(&[circuit.clone(), direct]);
        assert_eq!(kept, vec![circuit]);
    }

    #[test]
    fn plane_health_from_listen_addrs() {
        let (pol, relay) = policy();
        assert_eq!(assess_plane(&[]), PlaneHealth::Closed);
        let direct: Multiaddr = "/ip4/127.0.0.1/tcp/4001".parse().unwrap();
        assert_eq!(assess_plane(&[direct]), PlaneHealth::Closed);
        let reservation = pol.reservation_addr(&relay);
        // The swarm's listen address for a reservation carries our
        // own peer id after the circuit component.
        let mut ours = reservation.clone();
        ours.push(Protocol::P2p(other_peer()));
        assert_eq!(assess_plane(&[ours]), PlaneHealth::Up);
    }
}
