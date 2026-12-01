//! Dandelion++ stem/fluff relaying for locally originated tx
//! announcements on the public plane.
//!
//! Construction (see `docs/DANDELION_20261117.md` for the full design,
//! attacker model and measured limits):
//!
//! * A locally originated tx announcement is NOT gossiped. It is sent,
//!   over the dedicated request-response protocol [`STEM_PROTOCOL`], to
//!   a single *stem peer*: the node's one stem successor for the current
//!   epoch, chosen by ranking connected peers by
//!   `H(epoch ‖ self ‖ candidate)` and taking the best-ranked reachable
//!   candidate (consistent-hashing style, so removing a non-chosen peer
//!   does not change the choice).
//! * Every stem transmission is an ordinary signed envelope **authored
//!   by the transmitting node**. A relay never forwards the envelope it
//!   received; it validates it (same gate as gossip), then re-authors a
//!   fresh envelope carrying the same payload under its own identity.
//!   The payload — the origin-independent object — is what travels; the
//!   origin's identity appears in no envelope beyond the first hop, and
//!   a receiver cannot distinguish "my predecessor originated this
//!   payload" from "my predecessor is relaying it", because both look
//!   exactly like a self-authored envelope.
//! * Each relay, on accepting a stem envelope, flips a coin: with
//!   probability `q` it *fluffs* — publishes its own envelope via the
//!   unchanged GossipSub path — and with probability `1 - q` it stems
//!   onward to its own stem peer. A relay whose stem peer is its
//!   predecessor, or which has no other stem candidate, fluffs instead
//!   (no 2-cycles, no dead ends).
//! * Every node that stems a payload arms an *embargo*: if the payload
//!   is not seen back via fluff within a randomised timeout, the node
//!   fluffs its own envelope itself. The embargo is the only failure
//!   recovery mechanism — there is deliberately no stem retry — so a
//!   stem peer that dies, refuses, or stalls mid-stem cannot lose the
//!   announcement.
//! * Block announcements never stem; they always take the direct gossip
//!   path.
//!
//! This module holds the protocol codec, the stem-peer selection, the
//! embargo table and the small self-contained PRNG used for coin flips
//! and embargo jitter. The node driver (`node.rs`) owns the state
//! machine that uses them.

use crate::config::DandelionParams;
use libp2p::request_response;
use libp2p::swarm::StreamProtocol;
use libp2p::PeerId;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::time::{Duration, Instant};

/// Dedicated stem protocol. Stem traffic is distinguishable from fluff
/// traffic internally (different protocol), but a stem frame is just an
/// ordinary envelope — it carries no origin marker and no hop count
/// (a hop count would leak path position to every relay).
pub const STEM_PROTOCOL: &str = "/fortyx/stem/0.1.0";

/// Stem response codes (single byte).
/// The stem was accepted and will be relayed or fluffed by the receiver.
pub const RESP_ACCEPTED: u8 = 0;
/// The envelope failed validation (or the receiver is throttling).
/// The sender's embargo stays armed and will recover the announcement.
pub const RESP_INVALID: u8 = 1;
/// The receiver has Dandelion++ disabled and refuses stem traffic.
/// The sender marks the peer stem-unavailable for the rest of the
/// epoch; the embargo stays armed.
pub const RESP_DISABLED: u8 = 2;
/// The receiver already knows this payload (seen via fluff or stem).
/// The sender may cancel its embargo: the payload is already spreading.
pub const RESP_DUPLICATE: u8 = 3;

/// Raw-bytes codec for the stem protocol: requests are envelope bytes
/// (the same JSON wire form gossip carries), responses are one byte.
/// Framing is read-to-end, mirroring libp2p's own cbor codec.
#[derive(Debug, Clone, Default)]
pub struct StemCodec;

impl request_response::Codec for StemCodec {
    type Protocol = StreamProtocol;
    type Request = Vec<u8>;
    type Response = Vec<u8>;

    async fn read_request<T>(
        &mut self,
        _: &Self::Protocol,
        io: &mut T,
    ) -> std::io::Result<Vec<u8>>
    where
        T: futures::io::AsyncRead + Unpin + Send,
    {
        use futures::io::AsyncReadExt;
        let mut buf = Vec::with_capacity(1024);
        io.read_to_end(&mut buf).await?;
        Ok(buf)
    }

    async fn read_response<T>(
        &mut self,
        _: &Self::Protocol,
        io: &mut T,
    ) -> std::io::Result<Vec<u8>>
    where
        T: futures::io::AsyncRead + Unpin + Send,
    {
        use futures::io::AsyncReadExt;
        let mut buf = Vec::with_capacity(1);
        io.read_to_end(&mut buf).await?;
        Ok(buf)
    }

    async fn write_request<T>(
        &mut self,
        _: &Self::Protocol,
        io: &mut T,
        req: Vec<u8>,
    ) -> std::io::Result<()>
    where
        T: futures::io::AsyncWrite + Unpin + Send,
    {
        use futures::io::AsyncWriteExt;
        io.write_all(&req).await?;
        io.close().await?;
        Ok(())
    }

    async fn write_response<T>(
        &mut self,
        _: &Self::Protocol,
        io: &mut T,
        res: Vec<u8>,
    ) -> std::io::Result<()>
    where
        T: futures::io::AsyncWrite + Unpin + Send,
    {
        use futures::io::AsyncWriteExt;
        io.write_all(&res).await?;
        io.close().await?;
        Ok(())
    }
}

pub type StemBehaviour = request_response::Behaviour<StemCodec>;

pub fn stem_behaviour() -> StemBehaviour {
    StemBehaviour::new(
        [(StreamProtocol::new(STEM_PROTOCOL), request_response::ProtocolSupport::Full)],
        request_response::Config::default().with_request_timeout(Duration::from_secs(30)),
    )
}

/// Payload identity for embargo / duplicate bookkeeping: SHA-256 of the
/// announcement payload. (The tx payload is the origin-independent
/// object; two announcements carry "the same tx" iff their payloads are
/// byte-identical.)
pub fn payload_key(payload: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(payload);
    h.finalize().into()
}

/// Current stem-graph epoch for a given epoch length.
pub fn current_epoch(params: &DandelionParams) -> u64 {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    secs / params.epoch_secs.max(1)
}

/// Deterministic 64-bit mixing (splitmix64 finaliser over an FNV-1a
/// fold). Used for stem-peer ranking: the ranking must be stable within
/// an epoch *inside one process*, so the std `RandomState` hasher
/// (random keys per process) cannot be used. Cross-node agreement is
/// neither needed nor wanted — each node's stem edge is its own choice.
fn mix64(mut x: u64) -> u64 {
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

fn rank(epoch: u64, self_id: &PeerId, candidate: &PeerId) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325; // FNV offset basis
    let mut fold = |bytes: &[u8]| {
        for &b in bytes {
            h ^= b as u64;
            h = h.wrapping_mul(0x0000_0100_0000_01b3); // FNV prime
        }
    };
    fold(&epoch.to_be_bytes());
    fold(&self_id.to_bytes());
    fold(&candidate.to_bytes());
    mix64(h)
}

/// Rank `candidates` (already filtered: connected, not banned, not
/// stem-unavailable, not self) by this epoch's stem ranking, best first.
pub fn rank_candidates(epoch: u64, self_id: &PeerId, candidates: &[PeerId]) -> Vec<PeerId> {
    let mut scored: Vec<(u64, PeerId)> = candidates
        .iter()
        .map(|c| (rank(epoch, self_id, c), *c))
        .collect();
    scored.sort();
    scored.into_iter().map(|(_, p)| p).collect()
}

/// The node's stem peer for this epoch: the best-ranked candidate, or
/// the next-ranked one when the best is `avoid` (a relay never stems
/// straight back to its predecessor). `None` when no candidate remains.
pub fn choose_stem_peer(
    epoch: u64,
    self_id: &PeerId,
    candidates: &[PeerId],
    avoid: Option<&PeerId>,
) -> Option<PeerId> {
    let ranked = rank_candidates(epoch, self_id, candidates);
    ranked
        .iter()
        .find(|p| Some(*p) != avoid)
        .copied()
        .or_else(|| ranked.first().copied().filter(|_| avoid.is_none()))
}

/// One armed embargo: the envelope this node stemmed, to be fluffed by
/// this node itself if the payload is not seen back via fluff in time.
struct EmbargoEntry {
    envelope_bytes: Vec<u8>,
    deadline: Instant,
}

/// Embargo table keyed by payload hash.
pub struct EmbargoTable {
    entries: HashMap<[u8; 32], EmbargoEntry>,
}

impl EmbargoTable {
    pub fn new() -> Self {
        EmbargoTable {
            entries: HashMap::new(),
        }
    }

    /// Arm (or re-arm) an embargo for `key`. The deadline is `now` plus
    /// a uniform jitter in the configured window, drawn from `rng`.
    pub fn arm(
        &mut self,
        key: [u8; 32],
        envelope_bytes: Vec<u8>,
        params: &DandelionParams,
        rng: &mut Rng,
        now: Instant,
    ) {
        let lo = params.embargo_min_ms;
        let hi = params.embargo_max_ms.max(lo);
        let jitter = if hi > lo {
            lo + rng.next_below(hi - lo + 1)
        } else {
            lo
        };
        self.entries.insert(
            key,
            EmbargoEntry {
                envelope_bytes,
                deadline: now + Duration::from_millis(jitter),
            },
        );
    }

    /// Cancel the embargo for `key` (payload seen back via fluff).
    /// Returns true when an entry was actually pending.
    pub fn cancel(&mut self, key: &[u8; 32]) -> bool {
        self.entries.remove(key).is_some()
    }

    pub fn contains(&self, key: &[u8; 32]) -> bool {
        self.entries.contains_key(key)
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Remove and return the envelopes whose embargo has expired.
    pub fn take_expired(&mut self, now: Instant) -> Vec<Vec<u8>> {
        let expired: Vec<[u8; 32]> = self
            .entries
            .iter()
            .filter(|(_, e)| e.deadline <= now)
            .map(|(k, _)| *k)
            .collect();
        expired
            .into_iter()
            .filter_map(|k| self.entries.remove(&k))
            .map(|e| e.envelope_bytes)
            .collect()
    }
}

/// Small self-contained PRNG (xoshiro256++) for coin flips and embargo
/// jitter. Seeded from OS entropy (`/dev/urandom`) mixed with the wall
/// clock and the process id. This is *decision* randomness, not key
/// material; the construction does not rely on it for cryptographic
/// secrecy, only for unpredictability of fluff points and embargo
/// deadlines to a passive observer.
pub struct Rng {
    s: [u64; 4],
}

impl Rng {
    pub fn from_entropy() -> Self {
        let mut seed = [0u8; 32];
        let filled = std::fs::File::open("/dev/urandom")
            .and_then(|mut f| {
                use std::io::Read;
                f.read_exact(&mut seed)
            })
            .is_ok();
        if !filled {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let mut x = (now as u64) ^ ((std::process::id() as u64) << 32) ^ 0x9e37_79b9_7f4a_7c15;
            for chunk in seed.chunks_mut(8) {
                x = mix64(x);
                chunk.copy_from_slice(&x.to_le_bytes()[..chunk.len()]);
            }
        }
        let mut s = [0u64; 4];
        for (i, chunk) in seed.chunks(8).enumerate() {
            s[i] = u64::from_le_bytes(chunk.try_into().expect("8-byte chunk"));
        }
        if s.iter().all(|&v| v == 0) {
            s[0] = 0x2545_f491_4f6c_dd1d;
        }
        Rng { s }
    }

    #[cfg(test)]
    fn from_seed(seed: u64) -> Self {
        let mut s = [0u64; 4];
        let mut x = seed;
        for v in s.iter_mut() {
            x = mix64(x);
            *v = x;
        }
        Rng { s }
    }

    pub fn next_u64(&mut self) -> u64 {
        let result = (self.s[1].wrapping_mul(5)).rotate_left(7).wrapping_mul(9);
        let t = self.s[1] << 17;
        self.s[2] ^= self.s[0];
        self.s[3] ^= self.s[1];
        self.s[1] ^= self.s[2];
        self.s[0] ^= self.s[3];
        self.s[2] ^= t;
        self.s[3] = self.s[3].rotate_left(45);
        result
    }

    /// Uniform value in `0..n` (n > 0) via rejection sampling.
    pub fn next_below(&mut self, n: u64) -> u64 {
        debug_assert!(n > 0);
        let zone = u64::MAX - u64::MAX % n;
        loop {
            let v = self.next_u64();
            if v < zone {
                return v % n;
            }
        }
    }

    /// True with probability `p`.
    pub fn coin(&mut self, p: f64) -> bool {
        if p <= 0.0 {
            return false;
        }
        if p >= 1.0 {
            return true;
        }
        let v = (self.next_u64() >> 11) as f64 / (1u64 << 53) as f64;
        v < p
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use libp2p::identity::Keypair;

    fn peers(n: usize) -> Vec<PeerId> {
        (0..n)
            .map(|_| Keypair::generate_ed25519().public().to_peer_id())
            .collect()
    }

    #[test]
    fn stem_choice_is_stable_within_an_epoch() {
        let self_id = Keypair::generate_ed25519().public().to_peer_id();
        let cands = peers(5);
        let a = choose_stem_peer(42, &self_id, &cands, None);
        let b = choose_stem_peer(42, &self_id, &cands, None);
        assert_eq!(a, b);
        assert!(a.is_some());
    }

    #[test]
    fn stem_choice_avoids_predecessor_when_alternatives_exist() {
        let self_id = Keypair::generate_ed25519().public().to_peer_id();
        let cands = peers(4);
        let first = choose_stem_peer(7, &self_id, &cands, None).unwrap();
        let second = choose_stem_peer(7, &self_id, &cands, Some(&first)).unwrap();
        assert_ne!(first, second);
        // With only the predecessor available, there is no stem peer:
        // the caller must fluff instead of stemming back.
        assert_eq!(
            choose_stem_peer(7, &self_id, &[first], Some(&first)),
            None
        );
    }

    #[test]
    fn stem_choice_rotates_across_epochs() {
        let self_id = Keypair::generate_ed25519().public().to_peer_id();
        let cands = peers(4);
        let mut seen = std::collections::HashSet::new();
        for epoch in 0..60u64 {
            seen.insert(choose_stem_peer(epoch, &self_id, &cands, None).unwrap());
        }
        assert!(
            seen.len() >= 2,
            "stem peer should rotate across epochs, got {} distinct",
            seen.len()
        );
    }

    #[test]
    fn removal_of_unchosen_peer_keeps_choice() {
        // Consistent-ranking property: dropping a candidate that was not
        // chosen must not change the choice; dropping the chosen one
        // falls through to the next-ranked candidate.
        let self_id = Keypair::generate_ed25519().public().to_peer_id();
        let cands = peers(5);
        let chosen = choose_stem_peer(3, &self_id, &cands, None).unwrap();
        let ranked = rank_candidates(3, &self_id, &cands);
        assert_eq!(ranked[0], chosen);
        let without_last: Vec<PeerId> = cands
            .iter()
            .copied()
            .filter(|p| *p != *ranked.last().unwrap())
            .collect();
        assert_eq!(
            choose_stem_peer(3, &self_id, &without_last, None),
            Some(chosen)
        );
        let without_chosen: Vec<PeerId> =
            cands.iter().copied().filter(|p| *p != chosen).collect();
        assert_eq!(
            choose_stem_peer(3, &self_id, &without_chosen, None),
            Some(ranked[1])
        );
    }

    #[test]
    fn embargo_arm_expire_cancel() {
        let params = DandelionParams {
            q: 0.15,
            epoch_secs: 600,
            embargo_min_ms: 50,
            embargo_max_ms: 50,
        };
        let mut rng = Rng::from_seed(1234);
        let mut table = EmbargoTable::new();
        let key = payload_key(b"payload-1");
        let now = Instant::now();
        table.arm(key, vec![1, 2, 3], &params, &mut rng, now);
        assert!(table.contains(&key));
        assert!(table.take_expired(now).is_empty());
        let expired = table.take_expired(now + Duration::from_millis(60));
        assert_eq!(expired, vec![vec![1, 2, 3]]);
        assert!(!table.contains(&key));
        // Cancel removes a pending entry exactly once.
        table.arm(key, vec![9], &params, &mut rng, now);
        assert!(table.cancel(&key));
        assert!(!table.cancel(&key));
    }

    #[test]
    fn embargo_jitter_stays_in_window() {
        let params = DandelionParams {
            q: 0.15,
            epoch_secs: 600,
            embargo_min_ms: 100,
            embargo_max_ms: 200,
        };
        let mut rng = Rng::from_seed(99);
        let now = Instant::now();
        for i in 0..200u64 {
            let mut table = EmbargoTable::new();
            let key = payload_key(&i.to_be_bytes());
            table.arm(key, vec![], &params, &mut rng, now);
            // Not expired before the minimum...
            assert!(table.take_expired(now + Duration::from_millis(99)).is_empty());
            // ...and always expired after the maximum.
            assert_eq!(
                table.take_expired(now + Duration::from_millis(201)).len(),
                1
            );
        }
    }

    #[test]
    fn coin_respects_extremes_and_rough_rate() {
        let mut rng = Rng::from_seed(7);
        assert!(!rng.coin(0.0));
        assert!(rng.coin(1.0));
        let mut rng = Rng::from_seed(8);
        let hits = (0..10_000).filter(|_| rng.coin(0.15)).count();
        assert!(
            (1200..=1800).contains(&hits),
            "q=0.15 coin should land near 1500/10000, got {hits}"
        );
    }

    #[test]
    fn payload_key_distinguishes_payloads() {
        assert_ne!(payload_key(b"a"), payload_key(b"b"));
        assert_eq!(payload_key(b"same"), payload_key(b"same"));
    }
}
