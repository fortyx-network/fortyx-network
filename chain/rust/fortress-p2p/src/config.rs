//! Runtime configuration for the public-plane P2P node.
//!
//! Two network planes exist in FORTYX and must stay separated:
//! the *validator plane* (BFT votes over mTLS HTTP, `fortress-node`) and this
//! *public plane* (libp2p overlay). Nothing in this crate touches the
//! validator plane, and joining this overlay confers zero consensus rights.

use libp2p::multiaddr::Protocol;
use libp2p::{identity::Keypair, Multiaddr, PeerId};

/// Operating mode selector. The final mode set (owner decision
/// 2026-11-17) is exactly these two:
///
/// * `HighSpeed` — direct transports (QUIC preferred, TCP fallback),
///   Dandelion++ opt-in.
/// * `Privacy` — the relay privacy design (see
///   `docs/PRIVACY_LIGHT_20261117.md` and [`crate::privacy_light`]):
///   all peer connections are made through Circuit Relay v2 relays
///   only, the node never binds a direct listener and never dials a
///   peer directly, and Dandelion++ is on by default. If no relay
///   reservation can be obtained or maintained the mode fails
///   closed — there is no direct fallback.
///
/// The Arti/Tor tier that an earlier `Mode::Privacy` referred to was
/// removed by the same owner decision; the Tor research notes stay
/// in `docs/PRIVACY_TOR_20261117.md` for a possible future restart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    HighSpeed,
    Privacy,
}

impl Mode {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "highspeed" | "high-speed" | "high_speed" => Ok(Mode::HighSpeed),
            "privacy" => Ok(Mode::Privacy),
            // Deprecated alias from the tier's development name; maps
            // to the same mode. Logged so stale operator configs are
            // visible instead of silently renamed.
            "privacy-light" | "privacy_light" | "privacylight" | "light" => {
                eprintln!(
                    "fortress-p2p: FORTYX_P2P_MODE value {s:?} is a deprecated alias; \
                     it now selects the (only) privacy mode — use \"privacy\""
                );
                Ok(Mode::Privacy)
            }
            "tor" => Err(
                "Tor privacy mode was removed (owner decision 2026-11-17); \
                 use \"privacy\" (Circuit Relay v2 + Dandelion++)"
                    .to_string(),
            ),
            other => Err(format!("unknown FORTYX_P2P_MODE: {other:?}")),
        }
    }
}

/// Dandelion++ tuning parameters (see `docs/DANDELION_20261117.md`).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct DandelionParams {
    /// Per-hop probability that a stem relay switches to fluff instead of
    /// forwarding along the stem. `0.15` gives a geometric stem-length
    /// distribution with mean ≈ 5.7 hops before fluff (capped in practice
    /// by the size of the connected set): long enough that the origin is
    /// several hops away from the fluff point, short enough that embargo
    /// recovery is rarely needed. This sits inside the 0.1–0.2 band the
    /// Dandelion++ literature uses for the per-hop diffusion probability.
    pub q: f64,
    /// Stem-graph epoch length. Within an epoch a node's stem peer (its
    /// single stem successor) is fixed; across epochs it rotates. 600 s
    /// matches the epoch scale discussed for Dandelion++ deployments.
    pub epoch_secs: u64,
    /// Embargo window: a stemmed announcement that has not been seen back
    /// via fluff within a uniformly randomised delay in
    /// `[embargo_min_ms, embargo_max_ms]` is fluffed by the stemming node
    /// itself. 30–60 s is far above normal stem+fluff latency (sub-second
    /// to seconds) so embargoes fire on failure, not in the common case.
    pub embargo_min_ms: u64,
    pub embargo_max_ms: u64,
}

impl Default for DandelionParams {
    fn default() -> Self {
        DandelionParams {
            q: 0.15,
            epoch_secs: 600,
            embargo_min_ms: 30_000,
            embargo_max_ms: 60_000,
        }
    }
}

#[derive(Clone)]
pub struct Config {
    /// Genesis hash this node belongs to. Topics and envelopes are bound to
    /// it; announcements for any other genesis are dropped.
    pub genesis_hash: [u8; 32],
    /// Listen addresses (TCP and/or QUIC multiaddrs).
    pub listen: Vec<Multiaddr>,
    /// Bootnodes as full multiaddrs ending in `/p2p/<peer-id>`.
    pub bootnodes: Vec<Multiaddr>,
    pub mode: Mode,
    /// Node identity. `None` generates a fresh ephemeral keypair.
    pub keypair: Option<Keypair>,
    /// Host chain tip at startup; feeds the envelope height-gap gate.
    pub initial_height: u64,
    /// Envelopes whose height is further than this from the local tip are
    /// rejected (port of the lab's `max_height_gap`; the lab used 32 for a
    /// pre-synced committee, the public plane defaults wider because nodes
    /// join unsynced — the host keeps the tip current via block
    /// announcements and `NodeHandle::set_height`).
    pub max_height_gap: u64,
    /// Per-peer announcement token bucket: burst capacity.
    pub rate_burst: u32,
    /// Per-peer announcement token bucket: refill per second.
    pub rate_per_sec: f64,
    /// Hard validation failures (bad signature, oversize, wrong genesis,
    /// replay, ...) after which a peer is disconnected and banned locally.
    pub strike_limit: u32,
    /// gossipsub max transmit size (envelope cap is 64 KiB payload; this
    /// leaves room for JSON framing + signature).
    pub max_transmit_size: usize,
    /// gossipsub heartbeat interval in milliseconds (mesh maintenance).
    pub heartbeat_ms: u64,
    /// Soft cap on simultaneously connected peers (application level, on top
    /// of the swarm connection-limits behaviour).
    pub max_peers: usize,
    /// Base delay (seconds) for bootnode reconnect backoff.
    pub reconnect_base_secs: u64,
    /// Dandelion++ activation override. `None` means "use the mode
    /// default": ON in `Mode::Privacy`, OFF in `Mode::HighSpeed`.
    /// `Some(true/false)` is the explicit operator choice (the
    /// HighSpeed opt-in). Resolution lives in
    /// [`Config::dandelion_enabled`].
    pub dandelion: Option<bool>,
    /// Dandelion++ tuning (stem probability, epoch, embargo window).
    pub dandelion_params: DandelionParams,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            genesis_hash: [0u8; 32],
            listen: vec![
                "/ip4/0.0.0.0/tcp/0".parse().expect("static multiaddr"),
                "/ip4/0.0.0.0/udp/0/quic-v1".parse().expect("static multiaddr"),
            ],
            bootnodes: Vec::new(),
            mode: Mode::HighSpeed,
            keypair: None,
            initial_height: 0,
            max_height_gap: 4096,
            rate_burst: 100,
            rate_per_sec: 20.0,
            strike_limit: 5,
            max_transmit_size: 2_621_440, // STAGE4 PORT (Stage 2 S2)
            heartbeat_ms: 1000,
            max_peers: 50,
            reconnect_base_secs: 5,
            dandelion: None,
            dandelion_params: DandelionParams::default(),
        }
    }
}

impl Config {
    /// Whether Dandelion++ stem/fluff relaying is active for locally
    /// originated tx announcements.
    ///
    /// * `Mode::Privacy` — ON unless explicitly disabled: the tier
    ///   exists to hide the origin (IP via relay circuits, tx origin
    ///   via Dandelion++).
    /// * `Mode::HighSpeed` — OFF unless explicitly enabled: the fast path
    ///   keeps the plain direct-gossip behaviour byte-for-byte.
    pub fn dandelion_enabled(&self) -> bool {
        match self.dandelion {
            Some(v) => v,
            None => matches!(self.mode, Mode::Privacy),
        }
    }

    /// Fail-closed configuration validation. In `Mode::HighSpeed` this
    /// is a no-op (the pre-existing behaviour). In `Mode::Privacy` it
    /// delegates to [`Config::validate_privacy`].
    ///
    /// Called by [`crate::node::spawn`] before anything is built, so a
    /// violation is a clean startup error, never a runtime surprise.
    pub fn validate(&self) -> Result<(), String> {
        if self.mode == Mode::Privacy {
            return self.validate_privacy();
        }
        Ok(())
    }

    /// Fail-closed configuration validation for `Mode::Privacy`
    /// (see `docs/PRIVACY_LIGHT_20261117.md`). The rules:
    ///
    /// * at least one bootnode is required — in this mode the bootnodes
    ///   ARE the Circuit Relay v2 relays; with no relay there is no
    ///   possible connection, so the configuration is refused up front
    ///   instead of starting a plane that can only ever be down;
    /// * every bootnode must be a relay's own address: it must end in
    ///   `/p2p/<relay-peer-id>` (checked again at spawn), must not
    ///   contain `/p2p-circuit` (that is a dial-through address, not a
    ///   relay address), and must not contain an onion component (this
    ///   mode has no Tor transport to reach one with);
    /// * `listen` carries no bind addresses in this mode: the only
    ///   accepted entry is the bare marker `/p2p-circuit`, meaning
    ///   "hold a reservation on every configured relay" (an empty list
    ///   means the same). Anything else would be a direct listener —
    ///   an IP leak — and is rejected.
    pub fn validate_privacy(&self) -> Result<(), String> {
        if self.bootnodes.is_empty() {
            return Err(
                "privacy mode: at least one bootnode (relay) is required; \
                 without a relay no connection is possible (fail-closed)"
                    .to_string(),
            );
        }
        for addr in &self.bootnodes {
            validate_privacy_bootnode(addr)?;
        }
        for addr in &self.listen {
            let protos: Vec<Protocol> = addr.iter().collect();
            let is_marker = protos.len() == 1 && matches!(protos[0], Protocol::P2pCircuit);
            if !is_marker {
                return Err(format!(
                    "privacy mode: listen address {addr} would bind a direct \
                     transport; the only accepted listen entry is the bare \
                     /p2p-circuit reservation marker (fail-closed)"
                ));
            }
        }
        Ok(())
    }
}

/// Privacy bootnode rule (see [`Config::validate_privacy`]).
fn validate_privacy_bootnode(addr: &Multiaddr) -> Result<(), String> {
    for p in addr.iter() {
        match p {
            Protocol::P2pCircuit => {
                return Err(format!(
                    "privacy mode: bootnode {addr} contains /p2p-circuit; \
                     a bootnode must be the relay's own address (fail-closed)"
                ));
            }
            Protocol::Onion3(_) => {
                return Err(format!(
                    "privacy mode: bootnode {addr} is an onion address; \
                     this mode has no Tor transport (fail-closed)"
                ));
            }
            _ => {}
        }
    }
    if split_bootnode(addr).is_none() {
        return Err(format!(
            "privacy mode: bootnode {addr} must end with /p2p/<relay-peer-id> \
             (fail-closed)"
        ));
    }
    Ok(())
}

impl Config {
    /// Build a config from `FORTYX_P2P_*` environment variables.
    ///
    /// Returns `Ok(None)` when `FORTYX_P2P=off` (the default state until the
    /// integration task flips it), `Ok(Some(cfg))` when enabled, and `Err`
    /// on malformed values — configuration errors fail closed, never guess.
    pub fn from_env() -> Result<Option<Config>, String> {
        let enabled = std::env::var("FORTYX_P2P").unwrap_or_else(|_| "off".into());
        match enabled.trim().to_ascii_lowercase().as_str() {
            "off" | "0" | "false" => return Ok(None),
            "on" | "1" | "true" => {}
            other => return Err(format!("unknown FORTYX_P2P value: {other:?}")),
        }
        let mut cfg = Config::default();
        if let Ok(g) = std::env::var("FORTYX_P2P_GENESIS") {
            let bytes = hex::decode(g.trim())
                .map_err(|e| format!("FORTYX_P2P_GENESIS is not hex: {e}"))?;
            if bytes.len() != 32 {
                return Err("FORTYX_P2P_GENESIS must be 32 bytes (64 hex chars)".into());
            }
            cfg.genesis_hash.copy_from_slice(&bytes);
        }
        if let Ok(l) = std::env::var("FORTYX_P2P_LISTEN") {
            cfg.listen = parse_multiaddrs(&l, "FORTYX_P2P_LISTEN")?;
        }
        if let Ok(b) = std::env::var("FORTYX_P2P_BOOTNODES") {
            if !b.trim().is_empty() {
                cfg.bootnodes = parse_multiaddrs(&b, "FORTYX_P2P_BOOTNODES")?;
            }
        }
        if let Ok(m) = std::env::var("FORTYX_P2P_MODE") {
            cfg.mode = Mode::parse(&m)?;
        }
        if let Ok(h) = std::env::var("FORTYX_P2P_HEIGHT") {
            cfg.initial_height = h
                .trim()
                .parse()
                .map_err(|e| format!("FORTYX_P2P_HEIGHT is not a number: {e}"))?;
        }
        if let Ok(d) = std::env::var("FORTYX_P2P_DANDELION") {
            cfg.dandelion = Some(match d.trim().to_ascii_lowercase().as_str() {
                "on" | "1" | "true" => true,
                "off" | "0" | "false" => false,
                other => {
                    return Err(format!("unknown FORTYX_P2P_DANDELION value: {other:?}"));
                }
            });
        }
        Ok(Some(cfg))
    }
}

fn parse_multiaddrs(csv: &str, var: &str) -> Result<Vec<Multiaddr>, String> {
    csv.split(',')
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(|s| {
            s.parse::<Multiaddr>()
                .map_err(|e| format!("{var}: invalid multiaddr {s:?}: {e}"))
        })
        .collect()
}

/// Split a bootnode multiaddr ending in `/p2p/<peer-id>` into (peer, addr).
pub fn split_bootnode(addr: &Multiaddr) -> Option<(PeerId, Multiaddr)> {
    let mut addr = addr.clone();
    let mut peer = None;
    if let Some(libp2p::multiaddr::Protocol::P2p(id)) = addr.iter().last() {
        peer = Some(id);
        addr.pop();
    }
    peer.map(|p| (p, addr))
}

/// True when the multiaddr contains a QUIC protocol component.
pub fn is_quic(addr: &Multiaddr) -> bool {
    addr.iter()
        .any(|p| matches!(p, libp2p::multiaddr::Protocol::QuicV1))
}

/// Local bind addresses for dial-only QUIC UDP sockets (v1.7.7).
///
/// libp2p-quic reuses a listener's socket for most dials, but a dial
/// that needs a fresh socket (`PortUse::New`, e.g. AutoNAT dial-backs,
/// or no matching listener) used to bind `0.0.0.0:0` / `[::]:0`. This
/// derives the bind IP from the configured listen addresses so that a
/// loopback-only node never binds a wildcard UDP socket:
///
/// * a family with a wildcard listen (`0.0.0.0` / `::`) keeps upstream
///   behaviour (`None`) — the operator already opted into all
///   interfaces;
/// * otherwise the family's first specific listen IP is used
///   (QUIC listen addresses preferred);
/// * a family with no listen address at all gets its loopback address
///   when every configured listen IP is loopback, else `None`.
///
/// The port is always left to the OS (ephemeral). Circuit-relay listen
/// markers carry no IP and are ignored.
pub fn quic_dial_bind(
    listen: &[Multiaddr],
) -> (Option<std::net::Ipv4Addr>, Option<std::net::Ipv6Addr>) {
    use std::net::{Ipv4Addr, Ipv6Addr};
    let mut v4: Vec<(Ipv4Addr, bool)> = Vec::new();
    let mut v6: Vec<(Ipv6Addr, bool)> = Vec::new();
    for addr in listen {
        let quic = is_quic(addr);
        match addr.iter().next() {
            Some(Protocol::Ip4(ip)) => v4.push((ip, quic)),
            Some(Protocol::Ip6(ip)) => v6.push((ip, quic)),
            _ => {}
        }
    }
    let all_loopback = (!v4.is_empty() || !v6.is_empty())
        && v4.iter().all(|(ip, _)| ip.is_loopback())
        && v6.iter().all(|(ip, _)| ip.is_loopback());
    let pick4 = if v4.iter().any(|(ip, _)| ip.is_unspecified()) {
        None
    } else if let Some((ip, _)) = v4.iter().find(|(_, q)| *q).or(v4.first()) {
        Some(*ip)
    } else if all_loopback {
        Some(Ipv4Addr::LOCALHOST)
    } else {
        None
    };
    let pick6 = if v6.iter().any(|(ip, _)| ip.is_unspecified()) {
        None
    } else if let Some((ip, _)) = v6.iter().find(|(_, q)| *q).or(v6.first()) {
        Some(*ip)
    } else if all_loopback {
        Some(Ipv6Addr::LOCALHOST)
    } else {
        None
    };
    (pick4, pick6)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dandelion_activation_matrix() {
        // HighSpeed: default OFF, explicit opt-in ON, explicit OFF wins.
        let mut cfg = Config::default();
        assert_eq!(cfg.mode, Mode::HighSpeed);
        assert!(!cfg.dandelion_enabled());
        cfg.dandelion = Some(true);
        assert!(cfg.dandelion_enabled());
        cfg.dandelion = Some(false);
        assert!(!cfg.dandelion_enabled());
        // Privacy: default ON, explicit OFF wins.
        let mut cfg = Config::default();
        cfg.mode = Mode::Privacy;
        cfg.dandelion = None;
        assert!(cfg.dandelion_enabled());
        cfg.dandelion = Some(false);
        assert!(!cfg.dandelion_enabled());
    }

    #[test]
    fn dandelion_param_defaults_are_in_documented_bands() {
        let p = DandelionParams::default();
        assert!((0.1..=0.2).contains(&p.q), "q in the 0.1-0.2 band");
        assert!(p.embargo_min_ms < p.embargo_max_ms);
        assert!(p.epoch_secs >= 1);
    }

    // An onion address, used below only as an example of a bootnode
    // this mode must refuse (there is no Tor transport anymore).
    const ONION: &str =
        "/onion3/vww6ybal4bd7szmgncyruucpgfkqahzddi37ktceo3ah7ngmcopnpyyd:9049";

    fn peer_suffix() -> String {
        let kp = Keypair::generate_ed25519();
        format!("/p2p/{}", kp.public().to_peer_id())
    }

    #[test]
    fn highspeed_validation_is_unrestricted() {
        // HighSpeed keeps the pre-existing behaviour: validate() is a
        // no-op there.
        let cfg = Config::default();
        assert_eq!(cfg.mode, Mode::HighSpeed);
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn mode_parse_privacy_and_aliases() {
        assert_eq!(Mode::parse("privacy").unwrap(), Mode::Privacy);
        // Deprecated development-name aliases map to the same mode.
        for s in ["privacy-light", "privacy_light", "privacylight", "light", " Privacy-Light "] {
            assert_eq!(Mode::parse(s).unwrap(), Mode::Privacy, "{s}");
        }
        assert_eq!(Mode::parse("highspeed").unwrap(), Mode::HighSpeed);
        // The removed Tor tier is an explicit error, not an alias.
        assert!(Mode::parse("tor").is_err());
    }

    #[test]
    fn dandelion_default_on_in_privacy() {
        let mut cfg = Config::default();
        cfg.mode = Mode::Privacy;
        cfg.dandelion = None;
        assert!(cfg.dandelion_enabled());
        cfg.dandelion = Some(false);
        assert!(!cfg.dandelion_enabled());
    }

    fn privacy_cfg() -> Config {
        let mut cfg = Config::default();
        cfg.mode = Mode::Privacy;
        cfg.listen = Vec::new();
        cfg.bootnodes = Vec::new();
        cfg
    }

    #[test]
    fn privacy_validation_accepts_relay_setup() {
        let mut cfg = privacy_cfg();
        let relay = format!("/ip4/203.0.113.9/tcp/4001{}", peer_suffix());
        cfg.bootnodes = vec![relay.parse().unwrap()];
        assert!(cfg.validate().is_ok());
        // The bare /p2p-circuit marker is the only listen entry allowed.
        cfg.listen = vec!["/p2p-circuit".parse().unwrap()];
        assert!(cfg.validate().is_ok());
        // A DNS-named relay is fine in this mode: the name is
        // resolved locally to reach the relay itself, which is the one
        // party this tier deliberately exposes the node's IP to.
        cfg.bootnodes =
            vec![format!("/dns4/relay.example.com/tcp/4001{}", peer_suffix()).parse().unwrap()];
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn quic_dial_bind_loopback_only_never_wildcard() {
        use std::net::{Ipv4Addr, Ipv6Addr};
        let listen: Vec<Multiaddr> = vec![
            "/ip4/127.0.0.1/tcp/19401".parse().unwrap(),
            "/ip4/127.0.0.1/udp/19401/quic-v1".parse().unwrap(),
        ];
        assert_eq!(
            quic_dial_bind(&listen),
            (Some(Ipv4Addr::LOCALHOST), Some(Ipv6Addr::LOCALHOST))
        );
    }

    #[test]
    fn quic_dial_bind_wildcard_listen_keeps_upstream() {
        // Config::default() listens on 0.0.0.0: unchanged behaviour.
        assert_eq!(quic_dial_bind(&Config::default().listen), (None, None));
        let mixed: Vec<Multiaddr> = vec![
            "/ip4/192.0.2.7/udp/4001/quic-v1".parse().unwrap(),
            "/ip6/::/udp/0/quic-v1".parse().unwrap(),
        ];
        assert_eq!(
            quic_dial_bind(&mixed),
            ("192.0.2.7".parse().ok(), None)
        );
        // Circuit markers (privacy) carry no IP.
        let circuit: Vec<Multiaddr> = vec!["/p2p-circuit".parse().unwrap()];
        assert_eq!(quic_dial_bind(&circuit), (None, None));
    }

    #[test]
    fn privacy_validation_requires_a_relay() {
        let cfg = privacy_cfg();
        let err = cfg.validate().expect_err("no relay must fail closed");
        assert!(err.contains("fail-closed"), "{err}");
    }

    #[test]
    fn privacy_validation_rejects_direct_listen() {
        let relay = format!("/ip4/203.0.113.9/tcp/4001{}", peer_suffix());
        let mut bads: Vec<String> = [
            "/ip4/0.0.0.0/tcp/0",
            "/ip4/127.0.0.1/tcp/4001",
            "/ip4/0.0.0.0/udp/0/quic-v1",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        // A circuit listen naming a specific relay is also not the
        // bare marker (reservations are taken on all configured
        // relays by the node driver, not via the listen list).
        bads.push(format!("/p2p-circuit{}", peer_suffix()));
        for bad in bads {
            let mut cfg = privacy_cfg();
            cfg.bootnodes = vec![relay.parse().unwrap()];
            cfg.listen = vec![bad.parse().unwrap()];
            let err = cfg.validate().expect_err("direct listen must fail closed");
            assert!(err.contains("fail-closed"), "{bad}: {err}");
        }
    }

    #[test]
    fn privacy_validation_rejects_bad_bootnodes() {
        let suffix = peer_suffix();
        for bad in [
            // dial-through address, not a relay's own address
            format!("/ip4/203.0.113.9/tcp/4001{suffix}/p2p-circuit{suffix}"),
            // onion address: no Tor transport in this tier
            format!("{ONION}{suffix}"),
            // missing /p2p/<relay-peer-id>
            "/ip4/203.0.113.9/tcp/4001".to_string(),
        ] {
            let mut cfg = privacy_cfg();
            cfg.bootnodes = vec![bad.parse().unwrap()];
            let err = cfg.validate().expect_err("bad bootnode must fail closed");
            assert!(err.contains("fail-closed"), "{bad}: {err}");
        }
    }
}
