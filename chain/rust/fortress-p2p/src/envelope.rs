//! Signed announcement envelopes for the public plane.
//!
//! This is the Rust port of the discipline in
//! `fortress/p2p_envelope_lab.py`: every announcement is signed, bound to a
//! chain (here: the genesis hash), carries a per-peer monotonic sequence
//! number gated by a replay window, and is size-capped. Two deliberate
//! differences from the lab:
//!
//! * Topics are restricted to the public plane: `tx` and `block`
//!   announcements only. The lab's `vote` / `receipt` topics are rejected —
//!   consensus traffic never travels on this overlay.
//! * The signer identity is the libp2p PeerId (the same identity Noise /
//!   QUIC-TLS authenticate at the transport layer), so the envelope signer,
//!   the gossipsub message author and the encrypted-channel peer are one
//!   and the same principal. The envelope carries the signer's public key,
//!   mirroring the lab's `public_key` field, and validation re-derives the
//!   PeerId from it.

use libp2p::identity::{Keypair, PublicKey};
use libp2p::PeerId;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::time::{Duration, Instant};

/// Domain separator for envelope signatures. Versioned independently of the
/// Python lab domain so lab signatures can never be replayed here or the
/// reverse.
pub const DOMAIN: &[u8] = b"FORTRESS/P2P-GOSSIP/V1\0";
/// Maximum announcement payload, identical to the lab's cap.
pub const MAX_PAYLOAD: usize = 1_048_576; // STAGE4 PORT (Stage 2 S2): statement-size payloads.
/// Envelope format version.
pub const ENVELOPE_VERSION: u32 = 1;

/// Public-plane topics. There is deliberately no `Vote` variant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TopicKind {
    #[serde(rename = "tx")]
    Tx,
    #[serde(rename = "block")]
    Block,
}

impl TopicKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            TopicKind::Tx => "tx",
            TopicKind::Block => "block",
        }
    }
    fn topic_byte(&self) -> u8 {
        match self {
            TopicKind::Tx => 0,
            TopicKind::Block => 1,
        }
    }
    /// Strict parse: anything that is not a public-plane topic is rejected,
    /// including the lab's consensus-flavoured topics.
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "tx" => Some(TopicKind::Tx),
            "block" => Some(TopicKind::Block),
            _ => None,
        }
    }
}

/// gossipsub topic name, bound to the genesis hash (first 8 bytes, hex).
pub fn topic_name(genesis_hash: &[u8; 32], kind: TopicKind) -> String {
    format!("fortyx/{}/{}", kind.as_str(), hex::encode(&genesis_hash[..8]))
}

/// A signed announcement. Wire format is JSON (mirroring the lab envelope's
/// field set), payload and signature hex-encoded.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Envelope {
    pub v: u32,
    /// Genesis hash, hex (64 chars).
    pub genesis: String,
    pub height: u64,
    pub seq: u64,
    pub topic: String,
    /// Payload, hex.
    pub payload: String,
    /// Signer PeerId (base58 string form).
    pub peer: String,
    /// Signer public key, libp2p protobuf encoding, hex.
    pub public_key: String,
    /// Ed25519 signature over [`Envelope::signing_bytes`], hex.
    pub signature: String,
}

impl Envelope {
    /// Deterministic signed byte layout:
    /// `DOMAIN ‖ genesis(32) ‖ topic_byte ‖ seq u64be ‖ height u64be ‖
    ///  pubkey_len u16be ‖ pubkey ‖ payload_len u32be ‖ payload`
    pub fn signing_bytes(
        genesis: &[u8; 32],
        kind: TopicKind,
        seq: u64,
        height: u64,
        public_key_protobuf: &[u8],
        payload: &[u8],
    ) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            DOMAIN.len() + 32 + 1 + 8 + 8 + 2 + public_key_protobuf.len() + 4 + payload.len(),
        );
        out.extend_from_slice(DOMAIN);
        out.extend_from_slice(genesis);
        out.push(kind.topic_byte());
        out.extend_from_slice(&seq.to_be_bytes());
        out.extend_from_slice(&height.to_be_bytes());
        out.extend_from_slice(&(public_key_protobuf.len() as u16).to_be_bytes());
        out.extend_from_slice(public_key_protobuf);
        out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        out.extend_from_slice(payload);
        out
    }

    /// Create and sign an envelope with the node's identity keypair.
    pub fn sign(
        keypair: &Keypair,
        genesis_hash: &[u8; 32],
        kind: TopicKind,
        height: u64,
        seq: u64,
        payload: &[u8],
    ) -> Result<Envelope, String> {
        if payload.len() > MAX_PAYLOAD {
            return Err(format!(
                "payload {} bytes exceeds cap {MAX_PAYLOAD}",
                payload.len()
            ));
        }
        let pubkey = keypair.public();
        let pubkey_bytes = pubkey.encode_protobuf();
        let bytes = Self::signing_bytes(genesis_hash, kind, seq, height, &pubkey_bytes, payload);
        let signature = keypair
            .sign(&bytes)
            .map_err(|e| format!("signing failed: {e}"))?;
        Ok(Envelope {
            v: ENVELOPE_VERSION,
            genesis: hex::encode(genesis_hash),
            height,
            seq,
            topic: kind.as_str().to_string(),
            payload: hex::encode(payload),
            peer: keypair.public().to_peer_id().to_string(),
            public_key: hex::encode(pubkey_bytes),
            signature: hex::encode(signature),
        })
    }

    pub fn payload_bytes(&self) -> Result<Vec<u8>, hex::FromHexError> {
        hex::decode(&self.payload)
    }

    pub fn peer_id(&self) -> Result<PeerId, String> {
        self.peer.parse().map_err(|e| format!("bad peer id: {e}"))
    }
}

/// Why an envelope was rejected. `Replay`, `BadSignature`, `Oversize`,
/// `WrongGenesis`, `BadTopic`, `PeerMismatch` and `BadStructure` are hard
/// failures (they increment the sender's strike count); height-window
/// failures are soft (an honest peer can be briefly out of sync).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RejectReason {
    BadStructure,
    BadTopic,
    WrongGenesis,
    Oversize,
    BadPublicKey,
    PeerMismatch,
    BadSignature,
    Replay,
    StaleHeight,
    FutureHeight,
}

impl RejectReason {
    pub fn is_hard(&self) -> bool {
        !matches!(self, RejectReason::StaleHeight | RejectReason::FutureHeight)
    }
    pub fn label(&self) -> &'static str {
        match self {
            RejectReason::BadStructure => "bad_structure",
            RejectReason::BadTopic => "bad_topic",
            RejectReason::WrongGenesis => "wrong_genesis",
            RejectReason::Oversize => "oversize",
            RejectReason::BadPublicKey => "bad_public_key",
            RejectReason::PeerMismatch => "peer_mismatch",
            RejectReason::BadSignature => "bad_signature",
            RejectReason::Replay => "replay",
            RejectReason::StaleHeight => "stale_height",
            RejectReason::FutureHeight => "future_height",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Accept,
    Reject(RejectReason),
    RateLimited,
}

/// Per-peer token bucket.
#[derive(Debug, Clone)]
struct Bucket {
    tokens: f64,
    last: Instant,
}

impl Bucket {
    fn new(burst: u32, now: Instant) -> Self {
        Bucket {
            tokens: burst as f64,
            last: now,
        }
    }
    fn take(&mut self, burst: u32, rate_per_sec: f64, now: Instant) -> bool {
        let elapsed = now.duration_since(self.last).as_secs_f64();
        self.tokens = (self.tokens + elapsed * rate_per_sec).min(burst as f64);
        self.last = now;
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

#[derive(Debug, Default)]
struct PeerGate {
    last_seq: Option<u64>,
    strikes: u32,
    bucket: Option<Bucket>,
}

/// Stateful envelope gate: replay window + rate limiting + strike counting
/// per peer. Mirrors the lab's `GossipReplayWindow.accept` ordering —
/// structure, chain, signature, then the monotonic sequence gate — with the
/// rate limiter applied before the sequence gate so a flood of *valid*
/// envelopes cannot burn sequence state either.
pub struct Validator {
    genesis_hash: [u8; 32],
    max_height_gap: u64,
    rate_burst: u32,
    rate_per_sec: f64,
    peers: HashMap<PeerId, PeerGate>,
}

impl Validator {
    pub fn new(
        genesis_hash: [u8; 32],
        max_height_gap: u64,
        rate_burst: u32,
        rate_per_sec: f64,
    ) -> Self {
        Validator {
            genesis_hash,
            max_height_gap,
            rate_burst,
            rate_per_sec,
            peers: HashMap::new(),
        }
    }

    pub fn strikes(&self, peer: &PeerId) -> u32 {
        self.peers.get(peer).map(|g| g.strikes).unwrap_or(0)
    }

    /// Record a hard failure that could not go through the full envelope
    /// path (e.g. undecodable wire bytes attributed to a known author).
    pub fn note_strike(&mut self, peer: &PeerId) {
        self.peers.entry(*peer).or_default().strikes += 1;
    }

    /// Validate one envelope received from `source` (the transport- and
    /// gossipsub-authenticated author). On `Accept` the replay window and
    /// rate bucket are updated.
    pub fn accept(
        &mut self,
        env: &Envelope,
        source: &PeerId,
        local_height: u64,
        now: Instant,
    ) -> Verdict {
        match self.validate(env, source, local_height) {
            Err(reason) => {
                if reason.is_hard() {
                    self.peers.entry(*source).or_default().strikes += 1;
                }
                Verdict::Reject(reason)
            }
            Ok((kind, payload_len)) => {
                let _ = (kind, payload_len);
                let gate = self.peers.entry(*source).or_default();
                let bucket = gate
                    .bucket
                    .get_or_insert_with(|| Bucket::new(self.rate_burst, now));
                if !bucket.take(self.rate_burst, self.rate_per_sec, now) {
                    return Verdict::RateLimited;
                }
                if let Some(last) = gate.last_seq {
                    if env.seq <= last {
                        gate.strikes += 1;
                        return Verdict::Reject(RejectReason::Replay);
                    }
                }
                gate.last_seq = Some(env.seq);
                Verdict::Accept
            }
        }
    }

    /// Pure structural + cryptographic validation (no state mutation).
    fn validate(
        &self,
        env: &Envelope,
        source: &PeerId,
        local_height: u64,
    ) -> Result<(TopicKind, usize), RejectReason> {
        if env.v != ENVELOPE_VERSION {
            return Err(RejectReason::BadStructure);
        }
        let kind = TopicKind::parse(&env.topic).ok_or(RejectReason::BadTopic)?;
        // Genesis binding: envelope must name our chain.
        let genesis = hex::decode(&env.genesis).map_err(|_| RejectReason::BadStructure)?;
        if genesis.len() != 32 || genesis[..] != self.genesis_hash[..] {
            return Err(RejectReason::WrongGenesis);
        }
        let payload = env.payload_bytes().map_err(|_| RejectReason::BadStructure)?;
        if payload.len() > MAX_PAYLOAD {
            return Err(RejectReason::Oversize);
        }
        // Signer identity: public key must derive the claimed PeerId, and
        // the claimed PeerId must be the authenticated message author.
        let pubkey_bytes =
            hex::decode(&env.public_key).map_err(|_| RejectReason::BadStructure)?;
        let public_key =
            PublicKey::try_decode_protobuf(&pubkey_bytes).map_err(|_| RejectReason::BadPublicKey)?;
        let claimed = env.peer_id().map_err(|_| RejectReason::BadStructure)?;
        if public_key.to_peer_id() != claimed || claimed != *source {
            return Err(RejectReason::PeerMismatch);
        }
        let signature = hex::decode(&env.signature).map_err(|_| RejectReason::BadStructure)?;
        let bytes = Envelope::signing_bytes(
            &self.genesis_hash,
            kind,
            env.seq,
            env.height,
            &pubkey_bytes,
            &payload,
        );
        if !public_key.verify(&bytes, &signature) {
            return Err(RejectReason::BadSignature);
        }
        // Height window (lab rule, saturating arithmetic).
        if env.height > local_height.saturating_add(self.max_height_gap) {
            return Err(RejectReason::FutureHeight);
        }
        if local_height > env.height.saturating_add(self.max_height_gap) {
            return Err(RejectReason::StaleHeight);
        }
        Ok((kind, payload.len()))
    }
}

/// Decode a wire envelope (JSON) — structural errors only.
pub fn decode(data: &[u8]) -> Result<Envelope, RejectReason> {
    serde_json::from_slice(data).map_err(|_| RejectReason::BadStructure)
}

pub fn encode(env: &Envelope) -> Vec<u8> {
    serde_json::to_vec(env).expect("envelope serialization is infallible")
}

/// Convenience: an idle duration used by tests/callers for bucket refill
/// maths.
pub const ONE_SECOND: Duration = Duration::from_secs(1);

#[cfg(test)]
mod tests {
    use super::*;

    fn genesis() -> [u8; 32] {
        [7u8; 32]
    }

    fn validator() -> Validator {
        Validator::new(genesis(), 32, 100, 20.0)
    }

    fn signed(kp: &Keypair, seq: u64, height: u64, payload: &[u8]) -> Envelope {
        Envelope::sign(kp, &genesis(), TopicKind::Tx, height, seq, payload).unwrap()
    }

    #[test]
    fn sign_verify_roundtrip_and_accept() {
        let kp = Keypair::generate_ed25519();
        let peer = kp.public().to_peer_id();
        let env = signed(&kp, 0, 10, b"hello");
        let mut v = validator();
        assert_eq!(v.accept(&env, &peer, 10, Instant::now()), Verdict::Accept);
    }

    #[test]
    fn replay_rejected() {
        let kp = Keypair::generate_ed25519();
        let peer = kp.public().to_peer_id();
        let env = signed(&kp, 3, 10, b"x");
        let mut v = validator();
        let now = Instant::now();
        assert_eq!(v.accept(&env, &peer, 10, now), Verdict::Accept);
        assert_eq!(
            v.accept(&env, &peer, 10, now),
            Verdict::Reject(RejectReason::Replay)
        );
        // An older sequence after a newer one is also replay.
        let older = signed(&kp, 2, 10, b"x");
        assert_eq!(
            v.accept(&older, &peer, 10, now),
            Verdict::Reject(RejectReason::Replay)
        );
    }

    #[test]
    fn bad_signature_rejected() {
        let kp = Keypair::generate_ed25519();
        let peer = kp.public().to_peer_id();
        let mut env = signed(&kp, 0, 10, b"x");
        let mut sig = hex::decode(&env.signature).unwrap();
        sig[0] ^= 0xff;
        env.signature = hex::encode(sig);
        let mut v = validator();
        assert_eq!(
            v.accept(&env, &peer, 10, Instant::now()),
            Verdict::Reject(RejectReason::BadSignature)
        );
        assert_eq!(v.strikes(&peer), 1);
    }

    #[test]
    fn tampered_payload_rejected() {
        let kp = Keypair::generate_ed25519();
        let peer = kp.public().to_peer_id();
        let mut env = signed(&kp, 0, 10, b"abc");
        env.payload = hex::encode(b"abd");
        let mut v = validator();
        assert_eq!(
            v.accept(&env, &peer, 10, Instant::now()),
            Verdict::Reject(RejectReason::BadSignature)
        );
    }

    #[test]
    fn peer_mismatch_rejected() {
        let kp = Keypair::generate_ed25519();
        let other = Keypair::generate_ed25519();
        let env = signed(&kp, 0, 10, b"x");
        let mut v = validator();
        // Envelope authored by kp but delivered as if from `other`.
        assert_eq!(
            v.accept(&env, &other.public().to_peer_id(), 10, Instant::now()),
            Verdict::Reject(RejectReason::PeerMismatch)
        );
    }

    #[test]
    fn consensus_topics_rejected() {
        let kp = Keypair::generate_ed25519();
        let peer = kp.public().to_peer_id();
        let mut env = signed(&kp, 0, 10, b"x");
        for t in ["vote", "receipt", "prevote", "precommit"] {
            env.topic = t.to_string();
            let mut v = validator();
            assert_eq!(
                v.accept(&env, &peer, 10, Instant::now()),
                Verdict::Reject(RejectReason::BadTopic),
                "topic {t} must be rejected"
            );
        }
    }

    #[test]
    fn wrong_genesis_rejected() {
        let kp = Keypair::generate_ed25519();
        let peer = kp.public().to_peer_id();
        let env = Envelope::sign(&kp, &[9u8; 32], TopicKind::Tx, 10, 0, b"x").unwrap();
        let mut v = validator();
        assert_eq!(
            v.accept(&env, &peer, 10, Instant::now()),
            Verdict::Reject(RejectReason::WrongGenesis)
        );
    }

    #[test]
    fn oversize_rejected() {
        let kp = Keypair::generate_ed25519();
        let peer = kp.public().to_peer_id();
        // Sign() refuses oversize payloads, so build one by hand: sign a
        // small payload, then swap in a big one and re-sign manually is not
        // possible — instead craft with a raw signature over the big
        // payload using the same signing layout.
        let payload = vec![1u8; MAX_PAYLOAD + 1];
        let pubkey_bytes = kp.public().encode_protobuf();
        let bytes = Envelope::signing_bytes(
            &genesis(),
            TopicKind::Tx,
            0,
            10,
            &pubkey_bytes,
            &payload,
        );
        let sig = kp.sign(&bytes).unwrap();
        let env = Envelope {
            v: ENVELOPE_VERSION,
            genesis: hex::encode(genesis()),
            height: 10,
            seq: 0,
            topic: "tx".into(),
            payload: hex::encode(&payload),
            peer: peer.to_string(),
            public_key: hex::encode(pubkey_bytes),
            signature: hex::encode(sig),
        };
        let mut v = validator();
        assert_eq!(
            v.accept(&env, &peer, 10, Instant::now()),
            Verdict::Reject(RejectReason::Oversize)
        );
    }

    #[test]
    fn height_window_enforced() {
        let kp = Keypair::generate_ed25519();
        let peer = kp.public().to_peer_id();
        let mut v = validator(); // gap 32
        let future = signed(&kp, 0, 10_000, b"x");
        assert_eq!(
            v.accept(&future, &peer, 10, Instant::now()),
            Verdict::Reject(RejectReason::FutureHeight)
        );
        let stale = signed(&kp, 1, 0, b"x");
        assert_eq!(
            v.accept(&stale, &peer, 10_000, Instant::now()),
            Verdict::Reject(RejectReason::StaleHeight)
        );
        // Soft failures do not strike.
        assert_eq!(v.strikes(&peer), 0);
    }

    #[test]
    fn rate_limit_kicks_in() {
        let kp = Keypair::generate_ed25519();
        let peer = kp.public().to_peer_id();
        let mut v = Validator::new(genesis(), 32, 5, 0.0); // burst 5, no refill
        let now = Instant::now();
        for seq in 0..5 {
            let env = signed(&kp, seq, 10, b"x");
            assert_eq!(v.accept(&env, &peer, 10, now), Verdict::Accept);
        }
        let env = signed(&kp, 5, 10, b"x");
        assert_eq!(v.accept(&env, &peer, 10, now), Verdict::RateLimited);
        // After a refill interval the same envelope is acceptable (its
        // sequence was not burned by the rate-limited attempt).
        let mut v2 = Validator::new(genesis(), 32, 5, 10.0);
        for seq in 0..5 {
            let env = signed(&kp, seq, 10, b"x");
            assert_eq!(v2.accept(&env, &peer, 10, now), Verdict::Accept);
        }
        let env = signed(&kp, 5, 10, b"x");
        assert_eq!(v2.accept(&env, &peer, 10, now), Verdict::RateLimited);
        assert_eq!(
            v2.accept(&env, &peer, 10, now + ONE_SECOND),
            Verdict::Accept
        );
    }
}
